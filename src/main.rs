mod common_symbol_manifest;
mod data_index;
mod data_manifest;
mod data_section_manifest;
mod manifest_tsv;
mod missing_data_index;
mod object_files;
mod pdb_symbols;
mod plan;
mod reloc_alias_manifest;
mod reloc_manifest;
mod relocs;
mod symbol_matcher;
mod utils;

use crate::object_files::ObjectFiles;
use crate::pdb_symbols::PdbSymbols;
use crate::symbol_matcher::SymbolMatcher;
use crate::utils::{ToUsize, leak};

use clap::Parser;
use object::LittleEndian;
use object::{Object, ObjectSection};

#[derive(clap::Parser)]
pub struct Cli {
    #[arg(
        long,
        value_hint = clap::ValueHint::FilePath,
        required_unless_present = "from_plan_path"
    )]
    pub pdb_path: Option<std::path::PathBuf>,

    #[arg(
        long,
        value_hint = clap::ValueHint::FilePath,
        required_unless_present = "from_plan_path"
    )]
    pub exe_path: Option<std::path::PathBuf>,

    /// Directory to write the COFF objects to.
    #[arg(
        long,
        value_hint = clap::ValueHint::DirPath,
        required_unless_present_any = ["write_data_index", "write_missing_data_index", "plan_path"]
    )]
    pub output_path: Option<std::path::PathBuf>,

    /// Directory to write each object's plan to, as `<object>.plan`: the
    /// sections, symbols, relocations and COMDATs the delinker decided on,
    /// which `--from-plan-path` writes as objects.
    #[arg(long, value_hint = clap::ValueHint::DirPath)]
    pub plan_path: Option<std::path::PathBuf>,

    /// Write the objects of the plans under this directory to `--output-path`,
    /// reading no executable, PDB or manifest.
    #[arg(
        long,
        value_hint = clap::ValueHint::DirPath,
        requires = "output_path",
        conflicts_with_all = [
            "pdb_path", "exe_path", "engine_path", "plan_path", "write_symbol_map",
            "read_symbol_map", "data_manifest", "data_section_manifest",
            "common_symbol_manifest", "reloc_alias_manifest", "reloc_manifest",
            "write_data_index", "write_missing_data_index",
        ]
    )]
    pub from_plan_path: Option<std::path::PathBuf>,

    /// Source-tree prefix to strip from PDB file paths, compared without regard
    /// to ASCII case; the rest of a matching path names the output object. Repeatable, for a build that draws
    /// compilands from several trees: prefixes are tried in order and the first
    /// that matches wins. Functions from files under no prefix are skipped.
    #[arg(
        long,
        value_hint = clap::ValueHint::FilePath,
        required_unless_present_any = ["from_plan_path", "write_data_index", "write_missing_data_index"]
    )]
    pub engine_path: Vec<String>,

    /// Pad each empty object's `.rdata` with 4 bytes. objdiff treats two
    /// allocations as matching when their name OR their offset into the reloc
    /// table is equal, so distinct relocations can match purely on a shared
    /// offset; this padding shifts those offsets apart and prevents it.
    #[arg(long)]
    pub pad_empty_rdata: bool,

    /// Target side: record the name chosen for every folded symbol group to this
    /// file, so the base delink can reproduce the same choices.
    #[arg(long, value_hint = clap::ValueHint::FilePath)]
    pub write_symbol_map: Option<std::path::PathBuf>,

    /// Base side: reconcile folded symbol names against the target choices
    /// recorded here. Missing file is tolerated (no reconciliation).
    #[arg(long, value_hint = clap::ValueHint::FilePath)]
    pub read_symbol_map: Option<std::path::PathBuf>,

    /// Project-supplied TSV of data owner objects, RVAs, sizes, storage, and
    /// alignment. Symbol identities come from the PDB. See README.md, "Data
    /// manifest".
    #[arg(long, value_hint = clap::ValueHint::FilePath)]
    pub data_manifest: Option<std::path::PathBuf>,

    /// Project-supplied candidate COFF section table and COMDAT topology. Its
    /// header selects the section-definition checksums: a `checksum` column
    /// replays reviewed values, a `provenance` column zeroes every checksum of
    /// every object.
    #[arg(long, value_hint = clap::ValueHint::FilePath)]
    pub data_section_manifest: Option<std::path::PathBuf>,

    /// Project-supplied TSV of COMMON symbols (`object`, `name`, `size`) that an
    /// object declares instead of defining storage.
    #[arg(long, value_hint = clap::ValueHint::FilePath)]
    pub common_symbol_manifest: Option<std::path::PathBuf>,

    /// Reviewed function/target/site selections whose data or function
    /// relocations use a specific existing PDB owner symbol and addend.
    #[arg(long, value_hint = clap::ValueHint::FilePath)]
    pub reloc_alias_manifest: Option<std::path::PathBuf>,

    /// Require every retained or recovered absolute relocation targeting
    /// `.data` or `.rdata` to resolve to a definition in `--data-manifest`.
    #[arg(long, requires = "data_manifest")]
    pub strict: bool,

    /// Accepted for compatibility; it changes nothing. Data relocations the
    /// data manifest does not cover are recovered from the nearest PDB symbol
    /// whenever `--strict` is absent.
    #[arg(long, conflicts_with = "strict")]
    pub recover_data_relocs_from_pdb: bool,

    /// Refuse to recover a data relocation through a PDB symbol whose name
    /// starts with this prefix: a fence that a PDB synthesizer placed where it
    /// knows an identity exists but cannot yet spell it. Repeatable.
    #[arg(long, value_name = "PREFIX", conflicts_with = "strict")]
    pub fence_prefix: Vec<String>,

    /// Reviewed list of absolute relocation sites (`site_rva`, `kind`), for an
    /// image whose `.reloc` directory is missing. Combines with
    /// `--rediscover-relocations-from-pdb`: manifest sites are authoritative and
    /// rediscovery fills the rest.
    #[arg(long, value_hint = clap::ValueHint::FilePath)]
    pub reloc_manifest: Option<std::path::PathBuf>,

    /// Rediscover absolute relocation sites from the PDB by scanning the image for
    /// fields that hold a known symbol address. For images whose `.reloc`
    /// directory is missing or incomplete. Best-effort — may introduce a few false
    /// relocations; superseded by a reviewed reloc manifest.
    #[arg(long)]
    pub rediscover_relocations_from_pdb: bool,

    /// When rediscovering, accept a target within this many bytes after a known
    /// symbol start (to catch interior pointers). 0 = exact symbol starts only.
    #[arg(long, default_value_t = 32)]
    pub rediscovery_interior_bound: usize,

    /// Instead of delinking, write every PDB data symbol with its location and
    /// type-derived size as TSV.
    #[arg(
        long,
        value_hint = clap::ValueHint::FilePath,
        conflicts_with_all = ["output_path", "plan_path", "write_missing_data_index"]
    )]
    pub write_data_index: Option<std::path::PathBuf>,

    /// Instead of delinking, write as TSV every base-relocation target in
    /// `.text`, `.rdata` or `.data` that no PDB symbol names or contains, with
    /// the compiland contributions of its site and target.
    #[arg(
        long,
        value_hint = clap::ValueHint::FilePath,
        conflicts_with_all = ["output_path", "plan_path"]
    )]
    pub write_missing_data_index: Option<std::path::PathBuf>,
}

#[derive(Clone, Debug, Default, Copy)]
pub struct SecInfo<'a> {
    pub rva: usize,
    pub va: usize,

    pub size: usize,
    pub id: u16,

    pub data: &'a [u8],
}

#[derive(Clone, Debug, Copy)]
pub struct IatInfo<'a> {
    pub rva: usize,
    pub size: usize,
    pub section: SecInfo<'a>,
}

impl IatInfo<'_> {
    pub fn contains_rva(self, rva: usize) -> bool {
        (self.rva..self.rva + self.size).contains(&rva)
    }

    pub fn rva_for_offset(self, offset: pdb2::PdbInternalSectionOffset) -> Option<usize> {
        if offset.section != self.section.id {
            return None;
        }
        let rva = self.section.rva.checked_add(offset.offset.to_usize())?;
        self.contains_rva(rva).then_some(rva)
    }
}

// # Notes
//
// 1. Figure out how to not leak memory excessively with `pdb2` crate.
// Why does tie lifetime of `RawString` to a module info?
// This doesn't make sense, since it should tie it to `pdb` file itself.

fn main() -> anyhow::Result<()> {
    let Cli {
        pdb_path,
        exe_path,
        output_path,
        plan_path,
        from_plan_path,
        engine_path,
        pad_empty_rdata,
        write_symbol_map,
        read_symbol_map,
        data_manifest,
        data_section_manifest,
        common_symbol_manifest,
        reloc_alias_manifest,
        strict,
        recover_data_relocs_from_pdb: _,
        fence_prefix,
        reloc_manifest,
        rediscover_relocations_from_pdb,
        rediscovery_interior_bound,
        write_data_index,
        write_missing_data_index,
    } = Cli::parse();

    if let Some(directory) = from_plan_path {
        let output_path = output_path.expect("clap requires --output-path with --from-plan-path");
        let plans = plan::read_plans(&directory)?;
        return plan::write_objects(
            plans.iter().map(|(object, plan)| (object.as_slice(), plan)),
            &output_path,
        );
    }
    let exe_path = exe_path.expect("clap requires --exe-path without --from-plan-path");
    let pdb_path = pdb_path.expect("clap requires --pdb-path without --from-plan-path");

    let exe: &[u8] = std::fs::read(exe_path)?.leak();
    let exe = object::read::pe::PeFile32::parse(exe)?;
    let exe: &'static object::read::pe::PeFile32 = leak(exe);

    let pdb = std::fs::read(pdb_path)?.leak();
    let pdb = std::io::Cursor::new(pdb);
    let mut pdb = pdb2::PDB::open(pdb)?;

    if let Some(path) = write_data_index {
        let env = Env::build(exe, &mut pdb)?;
        return data_index::write(&env, &mut pdb, &path);
    }
    if let Some(path) = write_missing_data_index {
        let env = Env::build(exe, &mut pdb)?;
        let pdb_symbols = PdbSymbols::parse(&env, &mut pdb)?;
        return missing_data_index::write(&env, exe, &mut pdb, &pdb_symbols, &path);
    }

    let engine_paths: Vec<Vec<u8>> = engine_path
        .iter()
        .map(|path| {
            let mut path = path.replace('/', "\\");
            if !path.ends_with('\\') {
                path.push('\\');
            }
            path.into_bytes()
        })
        .collect();
    let manifest_coverage = if strict {
        relocs::ManifestCoverage::RequireComplete
    } else {
        relocs::ManifestCoverage::AllowPartial {
            fences: fence_prefix
                .into_iter()
                .map(String::into_bytes)
                .collect::<Vec<_>>()
                .leak(),
        }
    };

    process_executable(
        exe,
        pdb,
        &engine_paths,
        pad_empty_rdata,
        output_path.as_deref(),
        plan_path.as_deref(),
        write_symbol_map.as_deref(),
        read_symbol_map.as_deref(),
        data_manifest.as_deref(),
        data_section_manifest.as_deref(),
        common_symbol_manifest.as_deref(),
        reloc_alias_manifest.as_deref(),
        manifest_coverage,
        reloc_manifest.as_deref(),
        rediscover_relocations_from_pdb,
        rediscovery_interior_bound,
    )?;

    Ok(())
}

fn process_executable<S: pdb2::Source<'static> + 'static>(
    exe: &'static object::read::pe::PeFile32<'static>,
    mut pdb: pdb2::PDB<'static, S>,
    engine_paths: &[Vec<u8>],
    pad_empty_rdata: bool,
    output_path: Option<&std::path::Path>,
    plan_path: Option<&std::path::Path>,
    write_symbol_map: Option<&std::path::Path>,
    read_symbol_map: Option<&std::path::Path>,
    data_manifest_path: Option<&std::path::Path>,
    data_section_manifest_path: Option<&std::path::Path>,
    common_symbol_manifest_path: Option<&std::path::Path>,
    reloc_alias_manifest_path: Option<&std::path::Path>,
    manifest_coverage: relocs::ManifestCoverage,
    reloc_manifest_path: Option<&std::path::Path>,
    rediscover_relocations_from_pdb: bool,
    rediscovery_interior_bound: usize,
) -> anyhow::Result<()> {
    let env = Env::build(exe, &mut pdb)?;

    let pdb_symbols = PdbSymbols::parse(&env, &mut pdb)?;
    let data_manifest = data_manifest::DataManifest::load(data_manifest_path, &pdb_symbols)?;
    let reloc_manifest = reloc_manifest::RelocManifest::load(reloc_manifest_path)?;
    let data_section_manifest =
        data_section_manifest::DataSectionManifest::load(data_section_manifest_path)?;
    let common_symbol_manifest =
        common_symbol_manifest::CommonSymbolManifest::load(common_symbol_manifest_path)?;
    let reloc_alias_manifest =
        reloc_alias_manifest::RelocAliasManifest::load(reloc_alias_manifest_path)?;
    reloc_alias_manifest.validate_site_membership(&pdb_symbols)?;
    let relocs::ResolvedRelocations {
        coff_data,
        by_rva: relocs_rva,
        mut observed_aliases,
        source: base_relocation_source,
    } = relocs::resolve_absolute_relocations(
        &env,
        exe,
        &pdb_symbols,
        &data_manifest,
        &reloc_alias_manifest,
        manifest_coverage,
        reloc_manifest.as_ref(),
        rediscover_relocations_from_pdb,
        rediscovery_interior_bound,
    )?;
    let code_relocation_recovery = base_relocation_source.code_relocation_recovery();
    match base_relocation_source {
        relocs::BaseRelocationSource::Directory { rva, size } => {
            eprintln!(
                "[relocs] using PE base relocation directory at RVA {rva:#x}, size {size:#x}"
            );
        }
        relocs::BaseRelocationSource::Stripped => {
            eprintln!(
                "[relocs] PE base relocation directory is absent with RELOCS_STRIPPED; recovering exact PDB instruction-operand relocations"
            );
        }
        relocs::BaseRelocationSource::Absent => {
            eprintln!(
                "[relocs] PE base relocation directory is absent without RELOCS_STRIPPED; absolute sites come from the recovery inputs"
            );
        }
    }

    // Base side reconciles its folded names against the target's recorded
    // choices; the target side (and a plain run) just emits local defaults.
    let matcher = match read_symbol_map {
        Some(path) if path.is_file() => SymbolMatcher::load(path)?,
        Some(path) => {
            eprintln!(
                "[symbol-matcher] no target symbol map at {} yet; emitting local defaults",
                path.display()
            );
            SymbolMatcher::off()
        }
        None => SymbolMatcher::off(),
    };

    let object_files = ObjectFiles::parse(
        &env,
        &mut pdb,
        &pdb_symbols,
        &coff_data,
        relocs_rva,
        engine_paths,
        pad_empty_rdata,
        &matcher,
        &data_manifest,
        &data_section_manifest,
        &common_symbol_manifest,
        &reloc_alias_manifest,
        &mut observed_aliases,
        manifest_coverage,
        code_relocation_recovery,
    )?;
    reloc_alias_manifest.validate_occurrences(&observed_aliases)?;
    let plans = object_files.into_plans();
    if let Some(directory) = plan_path {
        plan::write_plans(
            plans.iter().map(|(object, plan)| (*object, plan)),
            directory,
        )?;
    }
    if let Some(directory) = output_path {
        plan::write_objects(
            plans.iter().map(|(object, plan)| (*object, plan)),
            directory,
        )?;
    }

    // Target side: record the choices base will later try to reproduce.
    if let Some(path) = write_symbol_map {
        let groups = symbol_matcher::write_function_map(path, &pdb_symbols.functions)?;
        eprintln!(
            "[symbol-matcher] recorded {groups} folded function groups -> {}",
            path.display()
        );
    }

    // Base side: report how many folded references were pulled into agreement
    // with the target (`became_same` is the verification number).
    if let Some(stats) = matcher.stats() {
        eprintln!(
            "[symbol-matcher] reconciled {} folded references against target \
             ({} became the same as target, {} fell back: target's choice absent in base)",
            stats.reconciled, stats.became_same, stats.fallback_missing
        );
    }

    Ok(())
}

pub struct Env<'a> {
    pub image_base: u32,
    pub text: SecInfo<'a>,
    pub rdata: SecInfo<'a>,
    pub data: SecInfo<'a>,
    pub iat: Option<IatInfo<'a>>,

    pub dbi: &'static pdb2::DebugInformation<'static>,
    pub string_table: &'static pdb2::StringTable<'static>,
    pub symbol_table: &'static pdb2::SymbolTable<'static>,
}

impl Env<'_> {
    fn build<S>(
        exe: &'static object::read::pe::PeFile32<'static>,
        pdb: &mut pdb2::PDB<'static, S>,
    ) -> anyhow::Result<Self>
    where
        S: pdb2::Source<'static> + 'static,
    {
        let image_base = exe
            .nt_headers()
            .optional_header
            .image_base
            .get(LittleEndian);

        let dbi = leak(pdb.debug_information()?);
        let string_table: &'static pdb2::StringTable<'static> = leak(pdb.string_table()?);
        let symbol_table: &'static pdb2::SymbolTable = leak(pdb.global_symbols()?);

        let build_sec_info = |sec: object::read::pe::PeSection<'static, 'static, _>| {
            Ok::<_, anyhow::Error>(SecInfo {
                rva: sec.address().to_usize() - image_base.to_usize(),
                va: sec.address().to_usize(),

                size: sec.size().to_usize(),
                id: u16::try_from(sec.index().0)?,

                data: sec.data()?,
            })
        };

        let Some(text_sec) = exe.section_by_name(".text") else {
            anyhow::bail!("Missing .text section");
        };
        let Some(rdata_sec) = exe.section_by_name(".rdata") else {
            anyhow::bail!("Missing .rdata section");
        };
        let Some(data_sec) = exe.section_by_name(".data") else {
            anyhow::bail!("Missing .data section");
        };

        let text = build_sec_info(text_sec)?;
        let rdata = build_sec_info(rdata_sec)?;
        let data = build_sec_info(data_sec)?;

        let iat = exe
            .data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_IAT)
            .map(|directory| {
                let rva = directory.virtual_address.get(LittleEndian).to_usize();
                let size = directory.size.get(LittleEndian).to_usize();
                let end = rva
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("IAT extent overflows"))?;
                let section = exe
                    .sections()
                    .find(|section| {
                        let section_rva = section.address().to_usize() - image_base.to_usize();
                        let Some(section_end) = section_rva.checked_add(section.size().to_usize())
                        else {
                            return false;
                        };
                        section_rva <= rva && end <= section_end
                    })
                    .ok_or_else(|| anyhow::anyhow!("IAT is not contained in one PE section"))?;

                Ok::<_, anyhow::Error>(IatInfo {
                    rva,
                    size,
                    section: build_sec_info(section)?,
                })
            })
            .transpose()?;

        Ok(Self {
            image_base,
            text,
            rdata,
            data,
            iat,

            dbi,
            string_table,
            symbol_table,
        })
    }

    pub fn iat_rva(&self, offset: pdb2::PdbInternalSectionOffset) -> Option<usize> {
        self.iat?.rva_for_offset(offset)
    }
}

#[cfg(test)]
mod tests {
    use super::{IatInfo, SecInfo};

    fn iat() -> IatInfo<'static> {
        IatInfo {
            rva: 0x2200,
            size: 0x20,
            section: SecInfo {
                rva: 0x2000,
                va: 0x402000,
                size: 0x1000,
                id: 4,
                data: &[],
            },
        }
    }

    #[test]
    fn iat_range_is_half_open() {
        let iat = iat();
        assert!(iat.contains_rva(0x2200));
        assert!(iat.contains_rva(0x221f));
        assert!(!iat.contains_rva(0x21ff));
        assert!(!iat.contains_rva(0x2220));
    }

    #[test]
    fn pdb_offset_must_resolve_inside_iat_range() {
        let iat = iat();
        assert_eq!(
            iat.rva_for_offset(pdb2::PdbInternalSectionOffset {
                section: 4,
                offset: 0x210,
            }),
            Some(0x2210)
        );
        assert_eq!(
            iat.rva_for_offset(pdb2::PdbInternalSectionOffset {
                section: 3,
                offset: 0x210,
            }),
            None
        );
        assert_eq!(
            iat.rva_for_offset(pdb2::PdbInternalSectionOffset {
                section: 4,
                offset: 0x220,
            }),
            None
        );
    }
}
