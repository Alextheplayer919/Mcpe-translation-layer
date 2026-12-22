//! Read-only name proposals for recovered vtables.
//!
//! This module does not change the analyzer output. It aligns a modern vtable
//! catalogue against a reference catalogue that still has real symbol names,
//! then propagates those names down RTTI ancestry chains. Every proposal carries
//! its source and confidence so callers can review before accepting it.

use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolOrigin {
    Game,
    ThirdParty,
    Unknown,
}

impl SymbolOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Game => "game",
            Self::ThirdParty => "third_party",
            Self::Unknown => "unknown",
        }
    }
}

const THIRD_PARTY_ROOTS: &[&str] = &[
    "v8",
    "v8_inspector",
    "cohtml",
    "webrtc",
    "rtc",
    "boost",
    "std",
    "__gnu_cxx",
    "pplx",
    "cricket",
    "Xal",
    "xbox",
    "renoir",
    "csl",
    "ska",
    "dcsctp",
    "bx",
    "bimg",
    "leveldb",
    "astc_codec",
    "qrcodegen",
    "FT",
    "YG",
    "GameActivity",
    "web",
    "microsoft",
    "winrt",
    "angle",
    "gl",
    "skia",
    "cereal",
    "cppgc",
    "heap",
];

const GAME_ROOTS: &[&str] = &[
    "SharedConstants",
    "Actor",
    "Entity",
    "Player",
    "Mob",
    "Packet",
    "Level",
    "Block",
    "Item",
    "Biome",
    "Chunk",
    "Dimension",
    "ServerNetworkHandler",
    "NetworkIdentifier",
    "ServerInstance",
    "BlockSource",
    "Container",
    "Inventory",
    "ItemStack",
    "Recipe",
    "LootTable",
    "Scoreboard",
    "Projectile",
    "Vehicle",
    "Monster",
    "Animal",
    "Villager",
    "Warden",
    "EnderDragon",
    "Command",
    "Options",
    "Screen",
    "Gui",
    "Renderer",
    "Sound",
    "Texture",
    "Material",
    "Camera",
    "Physics",
    "World",
    "GameSession",
    "ClientInstance",
    "LevelChunk",
    "SubChunk",
    "BlockActor",
    "ActorDefinition",
    "PlayerMovement",
    "MovementCorrection",
    "IMovementCorrection",
];

fn root_component(demangled: &str) -> &str {
    let name = demangled
        .trim_start_matches("typeinfo name for ")
        .trim_start_matches("typeinfo for ")
        .trim_start_matches("vtable for ")
        .trim_start_matches("(anonymous namespace)::");
    name.split("::").next().unwrap_or("").trim()
}

pub fn classify_symbol_origin(demangled: &str) -> SymbolOrigin {
    let root = root_component(demangled);
    if root.is_empty() {
        return SymbolOrigin::Unknown;
    }
    if THIRD_PARTY_ROOTS.contains(&root) {
        return SymbolOrigin::ThirdParty;
    }
    if root.starts_with("Minecraft")
        || root.starts_with("Bedrock")
        || GAME_ROOTS.contains(&root)
    {
        return SymbolOrigin::Game;
    }
    SymbolOrigin::Unknown
}

pub fn is_game_like_class_name(class_name: &str) -> bool {
    classify_symbol_origin(class_name) == SymbolOrigin::Game
}

fn is_synthetic_name(name: &str) -> bool {
    name.is_empty()
        || name.starts_with("shared_vtable_impl_")
        || name.starts_with("sub_")
        || name.starts_with("0x")
        || name.contains("::vslot_")
}

fn is_reference_pollution(name: &str) -> bool {
    name.starts_with("typeinfo for ")
        || name.starts_with("vtable for ")
        || name.starts_with("sub_")
        || name.starts_with("0x")
}

fn usable_reference_name(name: &str) -> bool {
    !name.is_empty()
        && name != "__cxa_pure_virtual"
        && !is_reference_pollution(name)
}

fn confidence_rank(confidence: &str) -> u8 {
    match confidence {
        "high" => 3,
        "medium" => 2,
        _ => 1,
    }
}

#[derive(Clone, Debug, Default)]
pub struct ReferenceNameMap {
    pub version: String,
    names: HashMap<String, Vec<Option<String>>>,
    polluted_classes: HashSet<String>,
}

impl ReferenceNameMap {
    pub fn new(version: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            names: HashMap::new(),
            polluted_classes: HashSet::new(),
        }
    }

    pub fn insert(&mut self, class_name: &str, slot_index: usize, name: Option<String>) {
        let slot_index = slot_index.min(4095);
        let entry = self.names.entry(class_name.to_string()).or_default();
        if entry.len() <= slot_index {
            entry.resize(slot_index + 1, None);
        }
        if let Some(name) = &name {
            if is_reference_pollution(name) {
                self.polluted_classes.insert(class_name.to_string());
            }
        }
        entry[slot_index] = name;
    }

    pub fn class_count(&self) -> usize {
        self.names.len()
    }

    pub fn class_is_usable(&self, class_name: &str) -> bool {
        self.names.contains_key(class_name) && !self.polluted_classes.contains(class_name)
    }

    pub fn slot_names(&self, class_name: &str) -> Option<&[Option<String>]> {
        self.names.get(class_name).map(Vec::as_slice)
    }
}

#[derive(Clone, Debug)]
pub struct ProposalSlot {
    pub slot_index: usize,
    pub target_vaddr: u64,
    pub is_pure_virtual: bool,
    pub current_name: String,
    pub resolved_name: String,
    pub status: String,
    pub confidence: String,
    pub other_vtable_associations: usize,
}

#[derive(Clone, Debug)]
pub struct ProposalVtable {
    pub class_name: String,
    pub ancestry_chain: Vec<String>,
    pub offset_to_top: i64,
    pub is_secondary: bool,
    pub slots: Vec<ProposalSlot>,
}

#[derive(Clone, Debug)]
pub struct ProposalSymbol {
    pub vaddr: u64,
    pub demangled: String,
}

#[derive(Clone, Debug)]
pub struct ProposalOptions {
    pub max_slot_count_delta: usize,
    pub include_secondary: bool,
    pub include_inherited: bool,
    pub min_stable_prefix: usize,
}

impl Default for ProposalOptions {
    fn default() -> Self {
        Self {
            max_slot_count_delta: 16,
            include_secondary: false,
            include_inherited: true,
            min_stable_prefix: 8,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct NameProposal {
    pub class_name: String,
    pub slot_index: usize,
    pub target_vaddr_hex: String,
    pub current_name: String,
    pub proposed_name: String,
    pub name_source: String,
    pub confidence: String,
    pub evidence: Vec<String>,
    pub reference_version: Option<String>,
    pub reference_symbol: Option<String>,
    pub slot_count_delta: Option<usize>,
    pub inherited_from: Option<String>,
    pub ancestry_chain: Vec<String>,
    pub other_vtable_associations: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct SlotSymbolCoverage {
    pub total_slots: usize,
    pub slots_with_any_symbol: usize,
    pub slots_with_game_symbol: usize,
    pub any_symbol_pct: f64,
    pub game_symbol_pct: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProposalReport {
    pub schema_version: String,
    pub reference_version: String,
    pub modern_vtable_count: usize,
    pub modern_slot_count: usize,
    pub symbol_backed_slot_count: usize,
    pub proposals: Vec<NameProposal>,
    pub proposal_counts_by_source: BTreeMap<String, usize>,
    pub proposal_counts_by_confidence: BTreeMap<String, usize>,
    pub classes_with_proposals: usize,
    pub remaining_synthetic_slot_count: usize,
    pub coverage_pct: f64,
    pub symbol_origin_counts: BTreeMap<String, usize>,
    pub slot_target_symbol_coverage: SlotSymbolCoverage,
    pub recommended_is_stripped_dynsym: bool,
}

fn slot_is_symbol_backed(slot: &ProposalSlot) -> bool {
    slot.status == "symbol_name"
        || slot.confidence == "symbol_backed"
        || (!is_synthetic_name(&slot.resolved_name) && slot.resolved_name != slot.current_name)
}

fn insert_preferred(
    proposals: &mut HashMap<(String, usize), NameProposal>,
    proposal: NameProposal,
) {
    let key = (proposal.class_name.clone(), proposal.slot_index);
    let replace = proposals
        .get(&key)
        .map(|existing| {
            confidence_rank(&proposal.confidence) > confidence_rank(&existing.confidence)
        })
        .unwrap_or(true);
    if replace {
        proposals.insert(key, proposal);
    }
}

fn ancestry_bases(vtable: &ProposalVtable) -> &[String] {
    if vtable
        .ancestry_chain
        .first()
        .map(|first| first == &vtable.class_name)
        .unwrap_or(false)
    {
        &vtable.ancestry_chain[1..]
    } else {
        &vtable.ancestry_chain
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BaseRelation {
    Exact,
    Alias,
}

fn reference_owner_class(name: &str) -> Option<String> {
    let before_args = name.split('(').next()?.trim();
    if let Some((owner, _method)) = before_args.rsplit_once("::") {
        return Some(owner.to_string());
    }
    let destructor_owner = before_args.trim_start_matches('~');
    if destructor_owner.len() != before_args.len() && !destructor_owner.is_empty() {
        return Some(destructor_owner.to_string());
    }
    None
}

fn strict_base_relation(owner: &str, vtable: &ProposalVtable) -> Option<BaseRelation> {
    let bases = ancestry_bases(vtable);
    if bases.iter().any(|base| base == owner) {
        return Some(BaseRelation::Exact);
    }
    const ALIASES: &[(&str, &str)] = &[
        ("Entity", "Actor"),
        ("Actor", "Entity"),
        ("Block", "BlockType"),
        ("BlockType", "Block"),
    ];
    for (alias, base) in ALIASES {
        if owner == *alias && bases.iter().any(|candidate| candidate == base) {
            return Some(BaseRelation::Alias);
        }
    }
    None
}

pub fn build_name_proposals(
    modern: &[ProposalVtable],
    reference: &ReferenceNameMap,
    symbols: &[ProposalSymbol],
    options: &ProposalOptions,
) -> ProposalReport {
    let mut symbol_by_addr = HashMap::<u64, SymbolOrigin>::new();
    let mut symbol_origin_counts = BTreeMap::<String, usize>::new();
    for symbol in symbols {
        let origin = classify_symbol_origin(&symbol.demangled);
        *symbol_origin_counts
            .entry(origin.as_str().to_string())
            .or_insert(0) += 1;
        symbol_by_addr
            .entry(symbol.vaddr)
            .and_modify(|current| {
                if *current != SymbolOrigin::Game {
                    *current = origin;
                }
            })
            .or_insert(origin);
    }

    let modern_vtable_count = modern.len();
    let modern_slot_count: usize = modern.iter().map(|vtable| vtable.slots.len()).sum();
    let symbol_backed_slot_count = modern
        .iter()
        .flat_map(|vtable| vtable.slots.iter())
        .filter(|slot| slot_is_symbol_backed(slot))
        .count();

    let mut slots_with_any_symbol = 0usize;
    let mut slots_with_game_symbol = 0usize;
    for slot in modern.iter().flat_map(|vtable| vtable.slots.iter()) {
        if let Some(origin) = symbol_by_addr.get(&slot.target_vaddr) {
            slots_with_any_symbol += 1;
            if *origin == SymbolOrigin::Game {
                slots_with_game_symbol += 1;
            }
        }
    }
    let any_symbol_pct = if modern_slot_count == 0 {
        0.0
    } else {
        slots_with_any_symbol as f64 * 100.0 / modern_slot_count as f64
    };
    let game_symbol_pct = if modern_slot_count == 0 {
        0.0
    } else {
        slots_with_game_symbol as f64 * 100.0 / modern_slot_count as f64
    };
    let game_symbol_count = *symbol_origin_counts.get("game").unwrap_or(&0);
    let recommended_is_stripped_dynsym = game_symbol_count < 50 || game_symbol_pct < 1.0;

    let mut proposals = HashMap::<(String, usize), NameProposal>::new();

    for vtable in modern {
        if vtable.is_secondary && !options.include_secondary {
            continue;
        }
        if !reference.class_is_usable(&vtable.class_name) {
            continue;
        }
        let Some(reference_names) = reference.slot_names(&vtable.class_name) else {
            continue;
        };
        let slot_count_delta = vtable.slots.len().abs_diff(reference_names.len());

        for slot in &vtable.slots {
            if slot.is_pure_virtual || slot.target_vaddr == 0 || slot_is_symbol_backed(slot) {
                continue;
            }
            let Some(Some(reference_name)) = reference_names.get(slot.slot_index) else {
                continue;
            };
            if !usable_reference_name(reference_name) {
                continue;
            }

            let reference_owner = reference_owner_class(reference_name);
            let base_relation = reference_owner
                .as_deref()
                .and_then(|owner| strict_base_relation(owner, vtable));
            let is_self_destructor = slot.slot_index < 2
                && reference_owner.as_deref() == Some(vtable.class_name.as_str());
            if slot.slot_index < 2 && !is_self_destructor {
                continue;
            }
            if slot_count_delta > options.max_slot_count_delta
                && base_relation.is_none()
                && !is_self_destructor
            {
                continue;
            }

            let in_stable_prefix = slot.slot_index < options.min_stable_prefix;
            let confidence = if slot_count_delta > options.max_slot_count_delta {
                if is_self_destructor {
                    "medium"
                } else {
                    match base_relation {
                        Some(BaseRelation::Exact) => "medium",
                        Some(BaseRelation::Alias) => "low",
                        None => "low",
                    }
                }
            } else if slot_count_delta == 0
                && (slot.slot_index < 2 || in_stable_prefix)
            {
                "high"
            } else if slot_count_delta <= 4 || in_stable_prefix {
                "medium"
            } else {
                "low"
            };

            let mut evidence = vec![
                format!(
                    "same class and slot index in {} reference",
                    reference.version
                ),
                format!("slot count delta: {slot_count_delta}"),
                format!("reference symbol: {reference_name}"),
            ];
            if in_stable_prefix {
                evidence.push("slot is in the stable prefix".to_string());
            }
            if slot_count_delta == 0 {
                evidence.push("exact slot count match".to_string());
            }
            if is_self_destructor && slot_count_delta > options.max_slot_count_delta {
                evidence.push("self destructor slot is ABI-stable".to_string());
            }
            match base_relation {
                Some(BaseRelation::Exact) => evidence.push(format!(
                    "reference owner is an exact base of {}",
                    vtable.class_name
                )),
                Some(BaseRelation::Alias) => evidence.push(format!(
                    "reference owner is an alias of a base of {}",
                    vtable.class_name
                )),
                None => {}
            }

            insert_preferred(
                &mut proposals,
                NameProposal {
                    class_name: vtable.class_name.clone(),
                    slot_index: slot.slot_index,
                    target_vaddr_hex: format!("0x{:x}", slot.target_vaddr),
                    current_name: slot.current_name.clone(),
                    proposed_name: reference_name.clone(),
                    name_source: "cross_version".to_string(),
                    confidence: confidence.to_string(),
                    evidence,
                    reference_version: Some(reference.version.clone()),
                    reference_symbol: Some(reference_name.clone()),
                    slot_count_delta: Some(slot_count_delta),
                    inherited_from: None,
                    ancestry_chain: vtable.ancestry_chain.clone(),
                    other_vtable_associations: slot.other_vtable_associations,
                },
            );
        }
    }

    if options.include_inherited {
        let mut seed_names = HashMap::<(String, usize), (String, String, String)>::new();
        for vtable in modern {
            for slot in &vtable.slots {
                if !slot_is_symbol_backed(slot) {
                    continue;
                }
                let name = if is_synthetic_name(&slot.resolved_name) {
                    slot.current_name.clone()
                } else {
                    slot.resolved_name.clone()
                };
                if usable_reference_name(&name) {
                    seed_names
                        .entry((vtable.class_name.clone(), slot.slot_index))
                        .or_insert((name, "symbol".to_string(), "high".to_string()));
                }
            }
        }
        for proposal in proposals.values() {
            seed_names
                .entry((proposal.class_name.clone(), proposal.slot_index))
                .or_insert((
                    proposal.proposed_name.clone(),
                    proposal.name_source.clone(),
                    proposal.confidence.clone(),
                ));
        }

        let mut ordered: Vec<&ProposalVtable> = modern.iter().collect();
        ordered.sort_by_key(|vtable| vtable.ancestry_chain.len());

        for vtable in ordered {
            if vtable.is_secondary && !options.include_secondary {
                continue;
            }
            let mut new_proposals = Vec::new();
            for slot in &vtable.slots {
                if slot.is_pure_virtual
                    || slot.target_vaddr == 0
                    || slot.slot_index < 2
                    || slot_is_symbol_backed(slot)
                    || proposals.contains_key(&(vtable.class_name.clone(), slot.slot_index))
                {
                    continue;
                }
                for ancestor in ancestry_bases(vtable) {
                    let Some((name, source, confidence)) =
                        seed_names.get(&(ancestor.clone(), slot.slot_index))
                    else {
                        continue;
                    };
                    if !usable_reference_name(name) || name.starts_with('~') {
                        continue;
                    }
                    let inherited_confidence = match confidence.as_str() {
                        "high" => "medium",
                        "medium" => "low",
                        _ => "low",
                    };
                    new_proposals.push(NameProposal {
                        class_name: vtable.class_name.clone(),
                        slot_index: slot.slot_index,
                        target_vaddr_hex: format!("0x{:x}", slot.target_vaddr),
                        current_name: slot.current_name.clone(),
                        proposed_name: name.clone(),
                        name_source: "inherited".to_string(),
                        confidence: inherited_confidence.to_string(),
                        evidence: vec![
                            format!(
                                "nearest ancestor {ancestor} has slot {} named {name}",
                                slot.slot_index
                            ),
                            format!("ancestor name source: {source}"),
                        ],
                        reference_version: None,
                        reference_symbol: Some(name.clone()),
                        slot_count_delta: None,
                        inherited_from: Some(ancestor.clone()),
                        ancestry_chain: vtable.ancestry_chain.clone(),
                        other_vtable_associations: slot.other_vtable_associations,
                    });
                    break;
                }
            }
            for proposal in new_proposals {
                proposals.insert(
                    (proposal.class_name.clone(), proposal.slot_index),
                    proposal,
                );
            }
            for slot in &vtable.slots {
                if let Some(proposal) =
                    proposals.get(&(vtable.class_name.clone(), slot.slot_index))
                {
                    seed_names
                        .entry((vtable.class_name.clone(), slot.slot_index))
                        .or_insert((
                            proposal.proposed_name.clone(),
                            proposal.name_source.clone(),
                            proposal.confidence.clone(),
                        ));
                }
            }
        }
    }

    let mut proposals: Vec<NameProposal> = proposals.into_values().collect();
    proposals.sort_by(|a, b| {
        a.class_name
            .cmp(&b.class_name)
            .then(a.slot_index.cmp(&b.slot_index))
    });

    let mut proposal_counts_by_source = BTreeMap::<String, usize>::new();
    let mut proposal_counts_by_confidence = BTreeMap::<String, usize>::new();
    let mut classes_with_proposals = HashSet::<String>::new();
    for proposal in &proposals {
        *proposal_counts_by_source
            .entry(proposal.name_source.clone())
            .or_insert(0) += 1;
        *proposal_counts_by_confidence
            .entry(proposal.confidence.clone())
            .or_insert(0) += 1;
        classes_with_proposals.insert(proposal.class_name.clone());
    }

    let remaining_synthetic_slot_count = modern_slot_count
        .saturating_sub(symbol_backed_slot_count)
        .saturating_sub(proposals.len());
    let coverage_pct = if modern_slot_count == 0 {
        0.0
    } else {
        (symbol_backed_slot_count + proposals.len()) as f64 * 100.0
            / modern_slot_count as f64
    };

    ProposalReport {
        schema_version: "1.0.0".to_string(),
        reference_version: reference.version.clone(),
        modern_vtable_count,
        modern_slot_count,
        symbol_backed_slot_count,
        proposals,
        proposal_counts_by_source,
        proposal_counts_by_confidence,
        classes_with_proposals: classes_with_proposals.len(),
        remaining_synthetic_slot_count,
        coverage_pct,
        symbol_origin_counts,
        slot_target_symbol_coverage: SlotSymbolCoverage {
            total_slots: modern_slot_count,
            slots_with_any_symbol,
            slots_with_game_symbol,
            any_symbol_pct,
            game_symbol_pct,
        },
        recommended_is_stripped_dynsym,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(index: usize, status: &str, resolved: &str) -> ProposalSlot {
        ProposalSlot {
            slot_index: index,
            target_vaddr: 0x1000 + index as u64 * 8,
            is_pure_virtual: false,
            current_name: format!("Class::vslot_{index}"),
            resolved_name: resolved.to_string(),
            status: status.to_string(),
            confidence: if status == "symbol_name" {
                "symbol_backed".to_string()
            } else {
                "unverified".to_string()
            },
            other_vtable_associations: 0,
        }
    }

    fn vtable(class_name: &str, ancestry: &[&str], slots: Vec<ProposalSlot>) -> ProposalVtable {
        ProposalVtable {
            class_name: class_name.to_string(),
            ancestry_chain: ancestry.iter().map(|name| name.to_string()).collect(),
            offset_to_top: 0,
            is_secondary: false,
            slots,
        }
    }

    #[test]
    fn classifies_symbol_origin() {
        assert_eq!(
            classify_symbol_origin("Player::remove()"),
            SymbolOrigin::Game
        );
        assert_eq!(
            classify_symbol_origin("MinecraftGame::update()"),
            SymbolOrigin::Game
        );
        assert_eq!(
            classify_symbol_origin("v8::internal::Assembler::add()"),
            SymbolOrigin::ThirdParty
        );
        assert_eq!(
            classify_symbol_origin("leveldb::Block::Iter::status() const"),
            SymbolOrigin::ThirdParty
        );
        assert_eq!(
            classify_symbol_origin("SomeVendor::Thing::run()"),
            SymbolOrigin::Unknown
        );
    }

    #[test]
    fn cross_version_proposals_respect_delta_and_symbols() {
        let mut reference = ReferenceNameMap::new("old");
        for class_name in ["A", "B"] {
            reference.insert(class_name, 0, Some(format!("~{class_name}()")));
            reference.insert(class_name, 1, Some(format!("~{class_name}()")));
            reference.insert(class_name, 2, Some(format!("{class_name}::tick()")));
        }
        reference.insert("C", 0, Some("~Base()".to_string()));
        reference.insert("C", 1, Some("~Base()".to_string()));
        reference.insert("C", 2, Some("C::tick()".to_string()));

        let modern = vec![
            vtable(
                "A",
                &["A"],
                vec![
                    slot(0, "candidate", "A::vslot_0"),
                    slot(1, "candidate", "A::vslot_1"),
                    slot(2, "candidate", "A::vslot_2"),
                ],
            ),
            vtable(
                "B",
                &["B"],
                vec![
                    slot(0, "candidate", "B::vslot_0"),
                    slot(1, "candidate", "B::vslot_1"),
                    slot(2, "symbol_name", "B::alreadyNamed()"),
                ],
            ),
            vtable(
                "C",
                &["C"],
                (0..30).map(|index| slot(index, "candidate", "C::vslot")).collect(),
            ),
        ];

        let report = build_name_proposals(
            &modern,
            &reference,
            &[],
            &ProposalOptions::default(),
        );

        assert_eq!(report.proposals.len(), 5);
        assert!(report.proposals.iter().any(|proposal| {
            proposal.class_name == "A"
                && proposal.slot_index == 2
                && proposal.proposed_name == "A::tick()"
                && proposal.confidence == "high"
        }));
        assert!(!report
            .proposals
            .iter()
            .any(|proposal| proposal.class_name == "B" && proposal.slot_index == 2));
        assert!(!report
            .proposals
            .iter()
            .any(|proposal| proposal.class_name == "C"));
    }

    #[test]
    fn inheritance_uses_nearest_ancestor() {
        let mut reference = ReferenceNameMap::new("old");
        reference.insert("Base", 2, Some("Base::tick()".to_string()));

        let modern = vec![
            vtable(
                "Base",
                &["Base"],
                vec![
                    slot(0, "candidate", "Base::vslot_0"),
                    slot(1, "candidate", "Base::vslot_1"),
                    slot(2, "candidate", "Base::vslot_2"),
                ],
            ),
            vtable(
                "Derived",
                &["Derived", "Base"],
                vec![
                    slot(0, "candidate", "Derived::vslot_0"),
                    slot(1, "candidate", "Derived::vslot_1"),
                    slot(2, "candidate", "Derived::vslot_2"),
                ],
            ),
        ];

        let report = build_name_proposals(
            &modern,
            &reference,
            &[],
            &ProposalOptions::default(),
        );

        let inherited = report
            .proposals
            .iter()
            .find(|proposal| {
                proposal.class_name == "Derived" && proposal.slot_index == 2
            })
            .expect("expected inherited proposal");
        assert_eq!(inherited.name_source, "inherited");
        assert_eq!(inherited.inherited_from.as_deref(), Some("Base"));
        assert_eq!(inherited.proposed_name, "Base::tick()");
        assert_eq!(inherited.confidence, "medium");
    }

    #[test]
    fn polluted_reference_class_is_skipped() {
        let mut reference = ReferenceNameMap::new("old");
        reference.insert("Bad", 0, Some("typeinfo for Bad".to_string()));
        reference.insert("Bad", 1, Some("Bad::method()".to_string()));

        let modern = vec![vtable(
            "Bad",
            &["Bad"],
            vec![
                slot(0, "candidate", "Bad::vslot_0"),
                slot(1, "candidate", "Bad::vslot_1"),
            ],
        )];

        let report = build_name_proposals(
            &modern,
            &reference,
            &[],
            &ProposalOptions::default(),
        );
        assert!(report.proposals.is_empty());
    }

    #[test]
    fn pure_virtual_reference_slots_do_not_pollute_the_class() {
        let mut reference = ReferenceNameMap::new("old");
        reference.insert("C", 0, Some("~C()".to_string()));
        reference.insert("C", 1, Some("C::method()".to_string()));
        reference.insert("C", 2, Some("__cxa_pure_virtual".to_string()));

        let modern = vec![vtable(
            "C",
            &["C"],
            vec![
                slot(0, "candidate", "C::vslot_0"),
                slot(1, "candidate", "C::vslot_1"),
                slot(2, "candidate", "C::vslot_2"),
            ],
        )];

        let report = build_name_proposals(
            &modern,
            &reference,
            &[],
            &ProposalOptions::default(),
        );
        assert_eq!(report.proposals.len(), 2);
        assert!(!report
            .proposals
            .iter()
            .any(|proposal| proposal.slot_index == 2));
    }

    #[test]
    fn large_delta_still_transfers_exact_base_slots() {
        let mut reference = ReferenceNameMap::new("old");
        reference.insert("Derived", 0, Some("~Derived()".to_string()));
        reference.insert("Derived", 1, Some("~Derived()".to_string()));
        reference.insert("Derived", 2, Some("Base::tick()".to_string()));
        reference.insert("Derived", 3, Some("Derived::own()".to_string()));

        let mut slots: Vec<ProposalSlot> = (0..30)
            .map(|index| {
                slot(
                    index,
                    "candidate",
                    &format!("Derived::vslot_{index}"),
                )
            })
            .collect();
        slots[2] = slot(2, "candidate", "Derived::vslot_2");
        slots[3] = slot(3, "candidate", "Derived::vslot_3");

        let modern = vec![vtable("Derived", &["Derived", "Base"], slots)];

        let report = build_name_proposals(
            &modern,
            &reference,
            &[],
            &ProposalOptions::default(),
        );
        assert_eq!(report.proposals.len(), 3);
        let proposal = report
            .proposals
            .iter()
            .find(|proposal| proposal.slot_index == 2)
            .expect("expected base-prefix proposal");
        assert_eq!(proposal.proposed_name, "Base::tick()");
        assert_eq!(proposal.confidence, "medium");
        assert!(proposal
            .evidence
            .iter()
            .any(|line| line.contains("exact base")));
        assert!(report.proposals.iter().any(|proposal| {
            proposal.slot_index == 0
                && proposal.proposed_name == "~Derived()"
                && proposal.confidence == "medium"
        }));
    }

    #[test]
    fn entity_alias_is_treated_as_actor_base() {
        let mut reference = ReferenceNameMap::new("old");
        reference.insert("Mob", 0, Some("Mob::~Mob()".to_string()));
        reference.insert("Mob", 1, Some("Mob::~Mob()".to_string()));
        reference.insert("Mob", 2, Some("Entity::_postInit()".to_string()));

        let slots: Vec<ProposalSlot> = (0..30)
            .map(|index| {
                slot(
                    index,
                    "candidate",
                    &format!("Mob::vslot_{index}"),
                )
            })
            .collect();
        let modern = vec![vtable("Mob", &["Mob", "Actor"], slots)];

        let report = build_name_proposals(
            &modern,
            &reference,
            &[],
            &ProposalOptions::default(),
        );
        let proposal = report
            .proposals
            .iter()
            .find(|proposal| proposal.slot_index == 2)
            .expect("expected alias base proposal");
        assert_eq!(proposal.proposed_name, "Entity::_postInit()");
        assert_eq!(proposal.confidence, "low");
        assert!(proposal
            .evidence
            .iter()
            .any(|line| line.contains("alias of a base")));
    }

    #[test]
    fn destructor_slots_do_not_borrow_a_base_destructor_name() {
        let mut reference = ReferenceNameMap::new("old");
        reference.insert("D", 0, Some("B::~B()".to_string()));
        reference.insert("D", 1, Some("D::~D()".to_string()));
        reference.insert("D", 2, Some("B::tick()".to_string()));

        let modern = vec![vtable(
            "D",
            &["D", "B"],
            vec![
                slot(0, "candidate", "D::vslot_0"),
                slot(1, "candidate", "D::vslot_1"),
                slot(2, "candidate", "D::vslot_2"),
            ],
        )];

        let report = build_name_proposals(
            &modern,
            &reference,
            &[],
            &ProposalOptions::default(),
        );
        assert!(!report
            .proposals
            .iter()
            .any(|proposal| proposal.slot_index == 0));
        assert!(report
            .proposals
            .iter()
            .any(|proposal| proposal.slot_index == 1
                && proposal.proposed_name == "D::~D()"));
        assert!(report
            .proposals
            .iter()
            .any(|proposal| proposal.slot_index == 2
                && proposal.proposed_name == "B::tick()"));
    }
}
