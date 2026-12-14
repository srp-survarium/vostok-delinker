# Vostok Delinker

Vostok reconstructs per-translation-unit COFF object files from a linked PE
executable and a matching PDB. The executable supplies the linked bytes and PE
base relocations retained in its data directory, when present. The PDB supplies
the symbol and module topology used to split those bytes into objects.

## Building

The dev flake pins the nightly Rust the crate builds with:

```sh
nix develop --command cargo test
nix develop --command cargo build --release
```

### With blaze

[blaze](https://github.com/indexable-inc/blaze) builds Rust without cargo or
rustc. Install it as its README says (`curl -fsSL https://ix.dev/blaze | sh`, a
user-local install under `~/.blaze`), then in this directory:

```sh
blaze check
blaze test
```

blaze publishes builds for macOS (Apple silicon) and ARM64 Linux only, and this
crate has not been tried with it there. On x86-64 Linux it built nothing when
tried on 2026-12-14; use cargo there, as above:

- Releases from v0.20261127 on, the stable channel's 0.20261203.1 included,
  publish no x86-64 Linux build, so the installer fails on such a machine.
- The last x86-64 build, v0.20261122.0, generates AArch64 code only, and its
  `blaze check` refuses the target: `std's build-script cfg is not known for
  x86_64-unknown-linux-gnu`.
- v0.20261105.4 placed every output of 16 KiB or more as a reflink and never
  copied. It works only on btrfs or XFS: on ext4 it stops with `cannot share
  blocks ... Operation not supported`.

## Synthetic PDB

Vostok expects a PDB that describes the executable being delinked. An original
PDB is not always available: a shipped executable may be stripped, may contain
only an older embedded debug format, or may have no surviving project PDB.

**PDB format.** Vostok reads the modern PDB 7.0 container introduced with Visual
Studio .NET 2002 (MSVC 13.0). PDBs from that toolset onward are supported
(verified through Visual Studio 2008); PDBs produced by Visual C++ 6.0 and
earlier (MSVC 4.2, 5.0, 6.0) use the legacy format and are rejected with
`ancient DBI header` or `UnexpectedEof`. A synthetic PDB is always written in the
modern format, so this limit applies only when delinking against an original
compiler PDB.

A reconstruction project can generate a synthetic PDB from its recovered symbol
inventory. This solves four immediate problems for the delinker:

- **Symbol identity:** function and data addresses regain their exact recovered
  names instead of being emitted as anonymous addresses.
- **Function boundaries:** procedure records provide the RVA and byte extent
  needed to extract individual functions from the linked `.text` section.
- **Translation-unit attribution:** module, source-file, and line records tell
  Vostok which output object should receive each function.
- **Symbolic relocations:** named function and data targets let Vostok turn
  linked addresses back into COFF relocations against symbols.

Conceptually, a project supplies these records:

```text
procedure: RVA + size + name + module/source file
data:      RVA + name
```

The exact recovery process belongs to the reconstruction project. It may use
surviving debug records, trusted library objects, executable analysis, or
reviewed source identities. Vostok does not generate the synthetic PDB and does
not treat invented symbol-name encodings as metadata.

```text
recovered symbol and unit records ──> synthetic PDB ──┐
                                                       ├──> Vostok ──> COFF objects
linked executable ─────────────────────────────────────┘
```

Invoke Vostok with the resulting PDB exactly as with an original PDB:

```sh
cargo run --release -- \
  --pdb-path build/game.synthetic.pdb \
  --exe-path build/game.exe \
  --output-path build/delink \
  --engine-path 'c:\project\sources'
```

Run `vostok-delinker --help` for the complete option list.

## Frontend and backend

Delinking happens in two steps. The frontend reads the executable, the PDB
and the manifests and decides how the image splits into objects; it records
each object as a plan of sections with their bytes, symbols, relocations and
COMDAT groups. The backend writes each plan as a COFF object without reading
any input.

By default one run does both. `--plan-path DIR` also writes each plan as
`DIR/<object>.plan`, and `--plan-path` without `--output-path` stops after the
frontend. `--from-plan-path DIR --output-path OUT` runs only the backend,
writing the object of every plan under `DIR`. Writing plans and then objects
from them yields the same bytes as one run.

A plan is a text file of tab-separated records: a `vostok-object-plan 1`
header, the checksum policy, then `section`, `symbol`, `reloc`, and `comdat`
records, with names escaped and section bytes in hex. Sections and symbols
are numbered by their order in the file. A relocation's addend lives in its
field's bytes, as in a COFF object, so a `reloc` record names only the site,
the symbol, and `absolute` or `relative`. A frontend other than the PDB one
can produce plans for the same backend.

## Output objects

Each function goes to the object named by its PDB source file, less the first
`--engine-path` prefix that matches it, compared without regard to ASCII case;
the rest keeps the PDB's spelling. The option is repeatable for a build
that draws compilands from several source trees; give each tree the prefix that
leaves the same relative path for the target image and for a rebuilt one, so
their objects pair. Functions from files under no prefix are not emitted.

## Code

A function is copied from `.text` at its PDB extent. The x86 decoder rebuilds
relative branches: a call or jump that leaves the function becomes a relocation
against the target function's symbol, and so does a call to the function
itself, since the compiler emits recursion as a relocation too. Other internal
branches keep their linked displacement.

Switch jump tables that the compiler placed inside a function are not decoded
as instructions. Their entries are found from the retained base relocations
that hold a label of the function itself; because a label found late can show
that bytes taken for a table are code, labels are collected until none is
added.

A PDB may also name data records inside `.text`, such as a hand-written table
between functions. A reference to such a record becomes a relocation against
it, unless a function covers its address; a function without a known extent is
taken to reach the next function.

## Incremental-link trampolines

An incremental linker may redirect calls, jumps, and stored function addresses
through linker-created trampolines. CodeView represents these with
`S_TRAMPOLINE` records containing the exact trampoline and target offsets.
Vostok validates every incremental trampoline record against the corresponding
five-byte `JMP rel32` in the PE, requires a PDB function at its target (a
procedure, or only a public symbol for library code built without debug
information), and then reconstructs both relative and absolute references
against that target. The linker-generated entry is not emitted as an object function.

Named `S_THUNK32` records remain ordinary object code. A synthetic PDB should
therefore describe incremental-link entries with `S_TRAMPOLINE`, rather than as
procedures or named thunks. Vostok does not infer a trampoline table by scanning
for address-looking jump instructions.

## PE base relocation input

Vostok locates retained base relocations through
`IMAGE_DIRECTORY_ENTRY_BASERELOC`, then reads exactly its RVA and size from one
raw-backed PE section. The section name is irrelevant; `.reloc` is conventional
but not required.

When the directory is absent, Vostok distinguishes an image carrying
`IMAGE_FILE_RELOCS_STRIPPED` from an image with no directory and no stripped
flag. For a `Stripped` image, Vostok can recover an absolute code relocation only
when a decoded x86 instruction has a four-byte operand whose linked value is the
exact address of a known PDB function, data symbol, string, or import slot. It
does not scan arbitrary address-sized words, and it does not treat a nearby PDB
address as a target. Relocation aliases, data-manifest ownership, and strict
manifest coverage retain their normal precedence. An `Absent` image receives no
such recovery because it does not provide evidence that relocations were
stripped.

## Import address table

Vostok recovers absolute references to imported functions and data without a
project manifest. It locates the import address table from the PE data directory,
so the table may use the conventional `.idata` section or be merged into a
differently named section. An exact PDB symbol at the referenced IAT slot supplies
the undefined COFF symbol name, such as `__imp__Function@4`; the linked slot
address is replaced with a zero addend and an absolute relocation.

The reference site comes from a PE `HIGHLOW` base-relocation entry, a reviewed
`--reloc-manifest` site, or a recovered instruction operand of a stripped image.
When a retained or reviewed site targets the IAT, the supplied PDB must name
that exact slot; Vostok reports an error instead of guessing a missing symbol
identity. `--rediscover-relocations-from-pdb` accepts only the named slots and
skips the others. IAT references are separate from reviewed data definitions and
are unaffected by `--strict`.

## Relocations without a `.reloc` section

A fixed-base or stripped executable (`IMAGE_FILE_RELOCS_STRIPPED`) carries no
base-relocation directory. Vostok still recovers relative branches from the
instruction decoder; the absolute relocations the `.reloc` directory would have
listed come from one of two recovery inputs, which may be combined:

- `--reloc-manifest` -- a reviewed TSV of exact `site_rva`/`kind` rows (see
  [docs/reloc-rediscovery.md](docs/reloc-rediscovery.md)). Authoritative.
- `--rediscover-relocations-from-pdb` -- the best-effort scan described below;
  when combined with a manifest it fills only the sites the manifest omits.

A present `.reloc` directory is already complete, so passing either recovery
input alongside it is rejected; an image that lacks `.reloc` and is given neither
is a hard error, not a silent partial delink. The scan itself locates 4-byte
fields in `.text`/`.rdata`/`.data` that hold the address of a known PDB symbol
and reconstructs a relocation for each.

Most relocations point *inside* a symbol, not at its start (`&table[i]`,
`&s.field`, a jump-table entry). Because PDB data symbols often lack sizes,
`--rediscovery-interior-bound` (default 32) stands in for the symbol's extent: a
scanned address is trusted when it lands in the half-open window `[S, S + bound)`
of the nearest known symbol start `S`.

```text
     S (known symbol start)                 S + bound
     |                                      |
     |========== trusted window ===========|  . . . not trusted
     |   accept a target in [ S, S+bound ) |
     |                                      |
     S+0            S+0x10                  S+bound          far off
     exact start    interior pointer        just past        no nearby
     -> ACCEPT      -> ACCEPT               -> REJECT         symbol
                                                              -> REJECT
```

A larger bound catches deeper interior pointers (more recall) but trusts more
coincidental in-range words (lower precision); `0` accepts exact starts only.

This is a best-effort bootstrap. Measured against the real `.reloc` on games that
still have one, the default captures roughly 78-86% of relocations at 98-99%
precision (about 1-2% of the emitted relocations are false). A project past
bootstrapping supplies those sites via `--reloc-manifest` instead of relying on
the scan.

A relocation the scan misses surfaces in objdiff as a raw absolute address; see
[docs/reloc-rediscovery.md](docs/reloc-rediscovery.md).

## Data manifest

The data manifest is an independent, optional input. It is useful with both an
original PDB and a synthetic PDB.

A PDB data symbol identifies a name and address, but it does not reliably give
Vostok every property of the original COFF allocation. Even a real project PDB
may have incomplete types, optimized-away private definitions, or insufficient
information to reproduce the original object layout. Vostok therefore cannot
always determine:

- the complete byte extent of a standalone data definition;
- whether the original allocation was `.data`, `.rdata`, or `.bss`;
- its original alignment;
- the translation unit that should own the complete definition;
- its position in the candidate object's storage section;
- whether the definition has external or internal linkage — a non-`static`
  global versus a `static` (or anonymous-namespace) one.

A reconstruction project that has reviewed those facts supplies them with
`--data-manifest`. The PDB continues to provide symbol and module topology; the
manifest adds explicit allocation topology.

```text
linked executable ─────────────────────┐
original or synthetic PDB ─────────────┼──> Vostok ──> COFF objects
reviewed data allocations ─> manifest ─┘
```

Vostok does not generate the manifest. A project may derive it from original
source, trusted rebuilt vendor objects, debug types, or other reviewed evidence.
This makes it directly applicable to statically linked vendor code such as zlib,
where pristine source and a matching compiler object can prove allocation size,
storage, alignment, and owner object.

```sh
cargo run --release -- \
  --pdb-path build/game.pdb \
  --exe-path build/game.exe \
  --output-path build/delink \
  --engine-path 'c:\project\sources' \
  --data-manifest build/data-manifest.tsv \
  --data-section-manifest build/data-sections.tsv
```

Add `--strict` to require every retained or recovered absolute relocation whose
target is in `.data` or `.rdata` to be covered by a manifest definition.
Function targets continue to use PDB procedure symbols. `--strict` requires
`--data-manifest` and reports both the relocation-site RVA and uncovered target
RVA on failure. Without `--strict`, a target the manifest does not cover is
recovered from the PDB, as described under
[Data the manifest does not cover](#data-the-manifest-does-not-cover).

### Manifest format

Every manifest Vostok reads is a byte-oriented, tab-separated file with LF or
CRLF line endings. Empty lines and lines beginning with `#` are ignored. The
first other line is a header, which must match one of the manifest's schemas
exactly and selects it; each later line is one row with exactly the schema's
columns. Numbers are decimal or `0x` hexadecimal, `-` marks an absent optional
value, and an error names the file and line.

The data manifest has two schemas. With the PDB schema, a PDB data symbol must
begin at each row's RVA and supplies its identity:

```text
object	rva	size	storage	alignment	section_ordinal	section_offset	scope
```

The named schema states each identity itself, for an image whose PDB is
synthetic or incomplete, and the evidence for the row:

```text
name	object	rva	size	storage	alignment	section_ordinal	section_offset	scope	provenance
```

Each row defines one complete allocation:

| Field | Meaning |
| --- | --- |
| `name` | Named schema only: the COFF symbol name of the definition. |
| `object` | UTF-8 relative output object path. `/` is normalized to `\`; absolute paths and `.` or `..` components are rejected. |
| `rva` | Allocation start relative to the PE image base. With the PDB schema, a compatible PDB data symbol must begin at this exact RVA; that existing symbol supplies the identity. |
| `size` | Complete allocation extent in bytes, in decimal or `0x` hexadecimal notation. |
| `storage` | `data`, `rdata`, or `bss`. |
| `alignment` | Required byte alignment; it must be a non-zero power of two. |
| `section_ordinal` | One-based ordinal from the data section manifest, or `-` to use the object's default storage section. A numeric ordinal requires a numeric section offset. |
| `section_offset` | Expected byte offset in the selected candidate section, or `-` when that topology has not been reviewed. Numeric offsets control emission order and are verified against the emitted COFF object. |
| `scope` | The definition's source-level linkage: `local` for a `static` (internal linkage) definition, `external` for a non-`static` global (external linkage). A global is `external` even when only its own TU uses it -- scope follows the declaration, not usage. See [docs/scope.md](docs/scope.md). |
| `provenance` | Named schema only: non-empty free text recording the evidence. A value starting with `provisional-` marks the row as a hypothesis, described below. |

Start RVAs must be unique. Extents must be non-zero, non-overlapping,
non-overflowing, and contained in the corresponding linked PE section. Storage
must agree with the PDB symbol's PE section. A `bss` definition cannot contain a
PE base relocation. An external name is defined once, a local name once per
object, and an object cannot define a name both ways. The exception is a folded
COMDAT: several objects may define the same external name at the same RVA with
the same extent, storage, and alignment, and each receives a copy.

A provisional row is emitted like any other, but it proves nothing about the
addresses it spans: it does not take part in the uniqueness and overlap checks,
and it owns a relocation target only when no proven row does. Its extent must
still lie within the linked PE section.

Example:

```text
object	rva	size	storage	alignment	section_ordinal	section_offset	scope
vendor\zlib\infutil.c	0x00123450	0x44	data	0x4	3	0x20	local
```

This says that the existing PDB data symbol at RVA `0x00123450` is a 68-byte
initialized definition, aligned to four bytes, compilation-local, located at
offset `0x20` in candidate section 3, and owned by
`vendor\zlib\infutil.c.obj`. The manifest does not supply or invent its name.

### Data section manifest

The optional data section manifest records the candidate COFF section table
independently of symbol identity. It has two schemas, which differ in one
column. With the checksum schema each row states the section-definition
checksum to replay:

```text
object	ordinal	name	rva	size	alignment	characteristics	checksum	comdat_selection	associative_ordinal	storage
```

With the provenance schema each row states its evidence instead, and every
section-definition checksum of every emitted object is written as zero:

```text
object	ordinal	name	rva	size	alignment	characteristics	comdat_selection	associative_ordinal	storage	provenance
```

Each object's ordinals must be unique, contiguous, and start at one. The fields
have these meanings:

| Field | Meaning |
| --- | --- |
| `object` | Relative output object path, normalized by the same rules as the data manifest. |
| `ordinal` | One-based position in the original COFF section table. |
| `name` | Original one-to-eight-byte COFF section name. |
| `rva` | Start RVA of an affine linked data range, or `-` when definitions must be copied independently into candidate offsets. |
| `size` | Original section extent in bytes. |
| `alignment` | Original non-zero, power-of-two section alignment. |
| `characteristics` | Complete COFF section characteristics in decimal or `0x` hexadecimal notation. |
| `checksum` | Checksum schema only: exact checksum from the COFF section-definition auxiliary record. |
| `comdat_selection` | COFF selection value: `0` none, `1` no duplicates, `2` any, `3` same size, `4` exact match, `5` associative, `6` largest, or `7` newest. |
| `associative_ordinal` | Leader section ordinal for selection `5`, otherwise `-`. The leader must precede the associative section and be a COMDAT that is not itself associative. |
| `storage` | `data`, `rdata`, or `bss` for a data-bearing candidate section, otherwise `-`. Names compare by their group, the part before any `$`: `data` accepts `.data` and `.CRT`, `rdata` accepts `.rdata` and `.xdata`, and `bss` accepts `.bss`. An RVA requires storage, while storage may be present without an affine RVA. |
| `provenance` | Provenance schema only: non-empty free text recording the evidence. |

The manifest owns section order, names, characteristics, alignment, and linked
data ranges. The PDB still owns symbol names. Data-manifest rows bind definitions
to these sections by ordinal and offset; the section manifest never creates or
renames a definition.

When this manifest is supplied, its section table is exact for every object,
including objects it does not list: Vostok does not add unused `.data`,
`.rdata`, or `.text` sections that are absent from its rows. A section needed by
emitted content is created only when that content is actually encountered.
Without the manifest, Vostok synthesizes its default section set. The checksum
schema replaces the object writer's generated section-definition checksums only
for manifest-declared sections, using each row's reviewed value; the provenance
schema zeroes them all.

Content the manifests do not place goes to the object's default `.data`,
`.rdata`, or `.bss` section: a manifest section named exactly that, with no
COMDAT selection, or one Vostok creates.

Vostok materializes affine `.data`, `.rdata`, and `.bss` ranges directly from
the linked image. For a storage-assigned section without an affine RVA, it
creates the complete candidate extent, places every reviewed data-manifest
definition at its section offset, copies initialized payloads from each
definition's independent retail RVA, and retains zero-filled gaps and `.bss`.
Definition ranges in one candidate section may not overlap.

The implementation preserves the order, names, and characteristics of non-data
rows as empty section records. A section with a COMDAT selection is emitted as
a COMDAT whose leader is its section symbol; an associative section joins its
leader's group. Vostok warns about a COMDAT section that defines no symbol, since
a linker cannot select it by name.

Assigned data sections are checked before emission. Affine RVA placement must
satisfy the declared alignment; the numeric alignment must agree with the COFF
characteristics; storage must agree with the section name and initialized,
uninitialized, and writable flags; and COMDAT flags must agree with the
selection value. Placed ranges cannot overlap unless two different objects
describe the same foldable COMDAT range with identical topology. Every bound
definition must fit inside its selected section and agree with its section-local
RVA.

### What the manifest improves

For each row Vostok copies the complete `.data` or `.rdata` payload, or allocates
the complete `.bss` extent, in the named object. It defines the existing PDB
symbol at that location with the reviewed size, alignment, and scope and keeps
references from other objects external. Numeric candidate offsets order
definitions within each selected section and reject a layout that emits a
different offset. A reference to an interior address is represented as that PDB
symbol plus its in-place COFF addend.

Relocation sites are not invented by the manifest. Vostok starts from existing
PE `HIGHLOW` base-relocation entries or, for a `Stripped` image, from the
evidence-gated instruction operands described above. It resolves their data
targets through the manifest allocation ranges to existing PDB symbols and
serializes the recovered relationships as COFF relocations in the output
objects. The final COFF records must be emitted because linking consumed the
originals; a retained PE base-relocation entry preserves only its site and
linked target address.

When a candidate section has an assigned linked range, Vostok replays every PE
base relocation in that complete range. This includes relocation sites in
padding or in bytes not covered by an individual definition row, and repeats
the relocation topology for each compatible folded COMDAT copy.

Without a manifest row, Vostok may only materialize a small referenced fragment
in the referring function's object. In a tested VC4.2 example, a 1,024-byte
table was emitted as a four-byte fragment and matched its compiler definition at
`0.7782101%`. Supplying its single reviewed manifest row emitted all 1,024 bytes
in the owner object and matched the definition at `100.0%`.

The data manifest restores reviewed definitions and their position within each
emitted storage section. The data section manifest separately restores reviewed
same-name sections and their COMDAT groups.

## Data the manifest does not cover

Without `--strict`, a data relocation target that no manifest row owns is
recovered from the nearest PDB data symbol before it, as that symbol plus an
addend. When the PDB types give the symbol a size that the target lies beyond,
the relocation is still recovered from it and counted in a summary.

The referring object then receives a private copy of the bytes it references,
named after the PDB symbol: a string literal, a constant, or a static. An
object holds one copy per target, which every later reference reuses, as the
compiler's single definition would. A copy becomes a reference instead when a
manifest defines the name as external, or as a definition at that symbol's own
RVA. A zero-filled static gets no copy; it becomes an undefined external
reference, since a copy would only grow the object's `.bss`. A COMMON symbol of
the same name in the object takes precedence over a copy.

A PDB synthesizer can mark an address whose original identity it knows exists
but cannot yet spell by placing a fence symbol there. Give its name prefix with
`--fence-prefix` (repeatable): a relocation that would be recovered through a
fence fails the delink instead of inventing an identity.

## COMMON symbol manifest

An uninitialized global that an object declares COMMON owns no section bytes;
the linker allocates the largest size any object asks for. The optional
`--common-symbol-manifest` lists such declarations, with this header:

```text
object	name	size
```

Each row declares `name` COMMON with a non-zero `size` in `object`. A name is
declared once per object.

## Relocation alias manifest

An absolute relocation identifies its site and final linked target address, but
linking consumed the original COFF symbol/addend spelling. When multiple PDB
data symbols can describe that address, nearest-symbol selection may choose an
interior or anonymous symbol even though the source object used a different
existing owner symbol plus an addend.

The optional relocation alias manifest records reviewed spellings for data and
function references in PDB functions:

```sh
cargo run --release -- \
  --pdb-path build/game.pdb \
  --exe-path build/game.exe \
  --output-path build/delink \
  --engine-path 'c:\project\sources' \
  --reloc-alias-manifest build/reloc-aliases.tsv
```

Its header selects one of two schemas, which differ only in a final column of
evidence:

```text
function_rva	target_rva	site_rva	owner	addend	occurrences
function_rva	target_rva	site_rva	owner	addend	occurrences	provenance
```

| Field | Meaning |
| --- | --- |
| `function_rva` | Exact start RVA of the PDB function containing the relocation sites. |
| `target_rva` | Exact linked RVA encoded at those retained PE relocation sites. |
| `site_rva` | Exact RVA of one four-byte relocation field, or `*` for every matching site not covered by an exact row. |
| `owner` | Existing PDB data symbol or function alias that the candidate COFF relocations should reference. |
| `addend` | Unsigned 32-bit COFF addend bits, including two's-complement encodings such as `0xfffffff8`. |
| `occurrences` | Exact number of distinct matching relocation sites expected in that function. A function body that several objects share counts each site once. |
| `provenance` | Second schema only: non-empty free text recording the evidence. |

Example:

```text
function_rva	target_rva	site_rva	owner	addend	occurrences
0xd3910	0x134de0	*	?hSequence@@3PAPAU_SEQUENCE@@A	0	5
0xd3910	0x134de0	0xd3aa5	?pMIDIWrap@@3PAPAVMIDIWrap@@A	0xf0	1
```

Data aliases apply only to existing `HIGHLOW` relocation sites inside `.text`.
The owner must occur exactly once in the applicable PDB data-symbol table, and
`owner RVA + addend` must wrap to the declared target RVA. A function-local
static may be spelled without the ordinal its PDB name ends in, as `name$S`
for `name$S12`, since the ordinal changes whenever its function does; of the
statics with that spelling, the one that the addend carries to the target
answers. Function aliases
also apply to decoded external `call`, `jmp`, and conditional-branch targets,
and to exact absolute function references retained by `HIGHLOW`; their owner
must be one of the PDB aliases at the target RVA and their addend must be zero.
Every manifest row must be observed exactly `occurrences` times; a stale or
overly broad row stops the delink. An exact site row takes precedence over a
wildcard row with the same function and target and must declare one occurrence.
Its four-byte relocation field must lie entirely within the declared PDB
function's exact Procedure/Thunk extent. A Public-only function remains a valid
target name, but cannot own reviewed relocation sites without a known extent.
The manifest neither invents sites nor names.

Recovered external function references use the COFF derived-function type for
both relative branches and absolute function pointers. Data references remain
untyped COFF symbols.

## PDB data indexes

Two options write an index instead of delinking, for a project building its
manifests:

- `--write-data-index FILE` writes every PDB data symbol in `.rdata` and `.data`
  with its RVA, storage, type-derived size, scope, module, and public name.
- `--write-missing-data-index FILE` writes every base-relocation target in
  `.text`, `.rdata`, or `.data` that no PDB symbol starts at and no function or
  string literal of known extent contains, with the compiland contributions that
  hold its site and its target.
