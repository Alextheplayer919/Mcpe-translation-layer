use mcpe_ghidra_rust::name_proposals::{
    build_name_proposals, NameProposal, ProposalOptions, ProposalSlot, ProposalSymbol,
    ProposalVtable, ReferenceNameMap, SlotSymbolCoverage,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::PathBuf;

#[derive(Deserialize)]
struct OldBundle {
    #[serde(default)]
    vtables: Vec<OldVtable>,
}

#[derive(Deserialize)]
struct OldVtable {
    #[serde(rename = "className")]
    class_name: String,
    #[serde(default)]
    slots: Vec<OldSlot>,
}

#[derive(Deserialize)]
struct OldSlot {
    #[serde(rename = "slotIndex")]
    slot_index: usize,
    #[serde(rename = "demangledSymbol")]
    demangled_symbol: Option<String>,
}

#[derive(Deserialize)]
struct ModernBundle {
    #[serde(default)]
    vtables: Vec<ModernVtable>,
    #[serde(default)]
    symbols: Vec<ModernSymbol>,
}

#[derive(Deserialize)]
struct ModernVtable {
    #[serde(default)]
    class_name: String,
    #[serde(default)]
    ancestry_chain: Vec<String>,
    #[serde(default)]
    offset_to_top: i64,
    #[serde(default)]
    is_secondary: bool,
    #[serde(default)]
    slots: Vec<ModernSlot>,
}

#[derive(Deserialize)]
struct ModernSlot {
    #[serde(default)]
    slot_index: usize,
    #[serde(default)]
    target_vaddr_hex: String,
    #[serde(default)]
    is_pure_virtual: bool,
    #[serde(default)]
    resolved_name: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    confidence: String,
    #[serde(default)]
    other_vtable_associations: usize,
}

#[derive(Deserialize)]
struct ModernSymbol {
    #[serde(default)]
    vaddr_hex: String,
    #[serde(default)]
    demangled: String,
}

#[derive(Serialize)]
struct SummaryClass<'a> {
    class_name: &'a str,
    proposal_count: usize,
}

#[derive(Serialize)]
struct ProposalSummary<'a> {
    schema_version: &'a str,
    reference_version: &'a str,
    modern_vtable_count: usize,
    modern_slot_count: usize,
    symbol_backed_slot_count: usize,
    proposal_count: usize,
    classes_with_proposals: usize,
    coverage_pct: f64,
    proposal_counts_by_source: &'a BTreeMap<String, usize>,
    proposal_counts_by_confidence: &'a BTreeMap<String, usize>,
    symbol_origin_counts: &'a BTreeMap<String, usize>,
    slot_target_symbol_coverage: &'a SlotSymbolCoverage,
    recommended_is_stripped_dynsym: bool,
    top_classes: Vec<SummaryClass<'a>>,
    samples: BTreeMap<String, Vec<&'a NameProposal>>,
}

struct Args {
    reference: PathBuf,
    modern: PathBuf,
    out: PathBuf,
    summary_out: PathBuf,
    reference_version: String,
    max_slot_count_delta: usize,
    include_secondary: bool,
    include_inherited: bool,
}

fn usage() -> ! {
    eprintln!(
        "usage: name_proposals --reference <0.15.10.json> --modern <06_vtables_and_symbols.json> \
         [--out names_proposed.json] [--summary-out names_proposed_summary.json] \
         [--reference-version 0.15.10] [--max-slot-delta 16] \
         [--include-secondary] [--no-inherited]"
    );
    std::process::exit(2)
}

fn parse_args() -> Args {
    let mut reference = None;
    let mut modern = None;
    let mut out = PathBuf::from("names_proposed.json");
    let mut summary_out = PathBuf::from("names_proposed_summary.json");
    let mut reference_version = "0.15.10".to_string();
    let mut max_slot_count_delta = 16usize;
    let mut include_secondary = false;
    let mut include_inherited = true;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--reference" => {
                reference = Some(PathBuf::from(args.next().unwrap_or_else(|| usage())))
            }
            "--modern" => modern = Some(PathBuf::from(args.next().unwrap_or_else(|| usage()))),
            "--out" => out = PathBuf::from(args.next().unwrap_or_else(|| usage())),
            "--summary-out" => {
                summary_out = PathBuf::from(args.next().unwrap_or_else(|| usage()))
            }
            "--reference-version" => {
                reference_version = args.next().unwrap_or_else(|| usage())
            }
            "--max-slot-delta" => {
                max_slot_count_delta = args
                    .next()
                    .unwrap_or_else(|| usage())
                    .parse()
                    .expect("--max-slot-delta must be a number")
            }
            "--include-secondary" => include_secondary = true,
            "--no-inherited" => include_inherited = false,
            "-h" | "--help" => usage(),
            other => {
                eprintln!("unknown argument: {other}");
                usage();
            }
        }
    }

    Args {
        reference: reference.unwrap_or_else(|| usage()),
        modern: modern.unwrap_or_else(|| usage()),
        out,
        summary_out,
        reference_version,
        max_slot_count_delta,
        include_secondary,
        include_inherited,
    }
}

fn parse_hex(value: &str) -> u64 {
    u64::from_str_radix(
        value
            .trim_start_matches("0x")
            .trim_start_matches("0X"),
        16,
    )
    .unwrap_or(0)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args();

    eprintln!("loading reference {}", args.reference.display());
    let old: OldBundle =
        serde_json::from_reader(BufReader::new(File::open(&args.reference)?))?;
    let mut reference = ReferenceNameMap::new(args.reference_version);
    for vtable in old.vtables {
        for slot in vtable.slots {
            reference.insert(&vtable.class_name, slot.slot_index, slot.demangled_symbol);
        }
    }
    eprintln!("reference classes: {}", reference.class_count());

    eprintln!(
        "loading modern {} (large files can take a minute)",
        args.modern.display()
    );
    let modern: ModernBundle =
        serde_json::from_reader(BufReader::new(File::open(&args.modern)?))?;
    let vtables: Vec<ProposalVtable> = modern
        .vtables
        .into_iter()
        .map(|vtable| ProposalVtable {
            class_name: vtable.class_name,
            ancestry_chain: vtable.ancestry_chain,
            offset_to_top: vtable.offset_to_top,
            is_secondary: vtable.is_secondary,
            slots: vtable
                .slots
                .into_iter()
                .map(|slot| ProposalSlot {
                    slot_index: slot.slot_index,
                    target_vaddr: parse_hex(&slot.target_vaddr_hex),
                    is_pure_virtual: slot.is_pure_virtual,
                    current_name: slot.name,
                    resolved_name: slot.resolved_name,
                    status: slot.status,
                    confidence: slot.confidence,
                    other_vtable_associations: slot.other_vtable_associations,
                })
                .collect(),
        })
        .collect();
    let symbols: Vec<ProposalSymbol> = modern
        .symbols
        .into_iter()
        .map(|symbol| ProposalSymbol {
            vaddr: parse_hex(&symbol.vaddr_hex),
            demangled: symbol.demangled,
        })
        .collect();

    let options = ProposalOptions {
        max_slot_count_delta: args.max_slot_count_delta,
        include_secondary: args.include_secondary,
        include_inherited: args.include_inherited,
        ..ProposalOptions::default()
    };
    let report = build_name_proposals(&vtables, &reference, &symbols, &options);

    let out = File::create(&args.out)?;
    serde_json::to_writer_pretty(BufWriter::new(out), &report)?;

    let mut class_counts = BTreeMap::<&str, usize>::new();
    for proposal in &report.proposals {
        *class_counts.entry(proposal.class_name.as_str()).or_insert(0) += 1;
    }
    let mut top: Vec<(&str, usize)> = class_counts.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    top.truncate(25);
    let top_classes: Vec<SummaryClass<'_>> = top
        .into_iter()
        .map(|(class_name, proposal_count)| SummaryClass {
            class_name,
            proposal_count,
        })
        .collect();

    let mut samples = BTreeMap::new();
    for class_name in [
        "Player",
        "Actor",
        "Mob",
        "Animal",
        "CarrotBlock",
        "MovePlayerPacket",
        "LoginPacket",
        "Level",
    ] {
        let rows: Vec<&NameProposal> = report
            .proposals
            .iter()
            .filter(|proposal| proposal.class_name == class_name)
            .take(12)
            .collect();
        if !rows.is_empty() {
            samples.insert(class_name.to_string(), rows);
        }
    }

    let summary = ProposalSummary {
        schema_version: &report.schema_version,
        reference_version: &report.reference_version,
        modern_vtable_count: report.modern_vtable_count,
        modern_slot_count: report.modern_slot_count,
        symbol_backed_slot_count: report.symbol_backed_slot_count,
        proposal_count: report.proposals.len(),
        classes_with_proposals: report.classes_with_proposals,
        coverage_pct: report.coverage_pct,
        proposal_counts_by_source: &report.proposal_counts_by_source,
        proposal_counts_by_confidence: &report.proposal_counts_by_confidence,
        symbol_origin_counts: &report.symbol_origin_counts,
        slot_target_symbol_coverage: &report.slot_target_symbol_coverage,
        recommended_is_stripped_dynsym: report.recommended_is_stripped_dynsym,
        top_classes,
        samples,
    };
    serde_json::to_writer_pretty(
        BufWriter::new(File::create(&args.summary_out)?),
        &summary,
    )?;

    println!("proposals: {}", report.proposals.len());
    println!("by source: {:?}", report.proposal_counts_by_source);
    println!("by confidence: {:?}", report.proposal_counts_by_confidence);
    println!("classes with proposals: {}", report.classes_with_proposals);
    println!(
        "coverage: {:.2}% ({} symbol-backed + {} proposed of {} slots)",
        report.coverage_pct,
        report.symbol_backed_slot_count,
        report.proposals.len(),
        report.modern_slot_count
    );
    println!("symbol origins: {:?}", report.symbol_origin_counts);
    println!(
        "slot target symbols: any {:.2}%, game {:.2}%",
        report.slot_target_symbol_coverage.any_symbol_pct,
        report.slot_target_symbol_coverage.game_symbol_pct
    );
    println!(
        "recommended is_stripped_dynsym: {}",
        report.recommended_is_stripped_dynsym
    );
    println!("wrote {}", args.out.display());
    println!("wrote summary {}", args.summary_out.display());

    Ok(())
}
