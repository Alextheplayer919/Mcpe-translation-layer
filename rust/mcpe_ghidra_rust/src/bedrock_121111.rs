use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::Serialize;

use crate::arm64_analyzer::{
    eval_aarch64_get_id, eval_aarch64_get_name, inspect_aarch64_function, AArch64XrefIndex,
};
use crate::elf_mapper::{read_u32_le, MappedElf, EM_AARCH64};
use crate::ghidra_engine::{
    decompile_function_with_ghidra, format_hex, GhidraDecompiledFunction, WireOpRecord,
};
use crate::name_proposals::{classify_symbol_origin, SymbolOrigin};
use crate::rtti_vtables::{RecoveredVtable, RttiVtableDatabase};

pub const BEDROCK_121111_PROTOCOL_VERSION: i32 = 844;
pub const BEDROCK_121111_RAKNET_VERSION: i32 = 11;

#[derive(Clone, Debug, Serialize)]
pub struct ModernPacketSpec {
    pub class_name: String,
    pub packet_id: Option<i32>,
    pub packet_id_hex: Option<String>,
    pub packet_name_literal: Option<String>,
    pub id_source: String,
    pub serialization_kind: String, // "BinaryStream", "CerealPayload", or "Hybrid"
    pub cereal_payload_class: Option<String>,
    pub parent_class: Option<String>,
    pub ancestry: Vec<String>,
    pub vtable_address_hex: Option<String>,
    pub struct_field_offsets: Vec<String>,
    pub write_layout: Vec<WireOpRecord>,
    pub read_layout: Vec<WireOpRecord>,
    pub methods: Vec<GhidraDecompiledFunction>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CerealSchemaEntry {
    pub type_name: String,
    pub raw_zts: String,
    pub category: String,
    pub linked_packet: Option<String>,
    pub rtti_vaddr_hex: String,
    pub vtable_vaddr_hex: Option<String>,
    pub reflected_fields: Vec<String>,
    pub decompiled_bind_or_codec: Option<GhidraDecompiledFunction>,
}

#[derive(Clone, Debug, Serialize)]
pub struct NamespacedRegistryEntry {
    pub identifier: String,
    pub short_name: String,
    pub domain: String, // "block", "item", "entity", "biome", "attribute", "block_state", "other"
    pub rodata_vaddr_hex: String,
    pub xref_function_hex: Option<String>,
    pub xref_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct Bedrock121111AnalysisReport {
    pub detected_version_hint: String,
    pub network_protocol_version: i32,
    pub raknet_protocol_version: i32,
    pub abi: String,
    pub is_stripped_dynsym: bool,
    pub dynsym_count: usize,
    pub eh_frame_functions_count: usize,
    pub recovered_rtti_classes_count: usize,
    /// All recovered vtable address points, including secondary base-subobject tables.
    pub recovered_vtables_count: usize,
    /// Primary per-class vtables retained for class-level lookup.
    pub primary_vtables_count: usize,
    /// Secondary multiple-inheritance vtables retained in the complete vtable catalogue.
    pub secondary_vtables_count: usize,
    pub inferred_stream_helpers_count: usize,
    pub detected_version_strings: Vec<String>,
    pub packet_slot_calibration: BTreeMap<String, usize>,
    pub packets: Vec<ModernPacketSpec>,
    pub inner_stream_helpers: Vec<GhidraDecompiledFunction>,
    pub cereal_schemas: Vec<CerealSchemaEntry>,
    pub blocks: Vec<NamespacedRegistryEntry>,
    pub block_states: Vec<NamespacedRegistryEntry>,
    pub block_actors: Vec<String>,
    pub world_and_chunk_methods: Vec<GhidraDecompiledFunction>,
    pub items: Vec<NamespacedRegistryEntry>,
    pub inventory_methods: Vec<GhidraDecompiledFunction>,
    pub entities: Vec<NamespacedRegistryEntry>,
    pub attributes: Vec<NamespacedRegistryEntry>,
    pub biomes: Vec<NamespacedRegistryEntry>,
    pub entity_and_movement_methods: Vec<GhidraDecompiledFunction>,
    /// Explicit coverage for the bounded Player/Mob/Actor vtable-method pass.
    pub entity_focus_class_coverage: Vec<EntityFocusClassCoverage>,
    /// Cross-method receiver-relative field candidates; never a complete source-level class layout.
    pub class_field_candidates: Vec<ClassFieldCandidateAggregate>,
}


#[derive(Clone, Debug, Serialize)]
pub struct EntityFocusClassCoverage {
    pub class_name: String,
    pub concrete_vtable_method_candidates: usize,
    pub analysed_method_bodies: usize,
    pub per_class_decompile_cap: usize,
    pub truncated_by_cap: bool,
    pub selection_policy: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ClassFieldCandidateAggregate {
    pub class_name: String,
    pub offset: u64,
    pub offset_hex: String,
    pub read_count: usize,
    pub write_count: usize,
    pub read_widths: Vec<u32>,
    pub write_widths: Vec<u32>,
    pub observed_methods_count: usize,
    pub analysed_methods_count: usize,
    pub sample_methods: Vec<String>,
    pub confidence: String,
    pub status: String,
    pub analysis_scope: String,
    pub evidence: Vec<String>,
}

#[derive(Default)]
struct ClassFieldCandidateAccumulator {
    read_count: usize,
    write_count: usize,
    read_widths: BTreeSet<u32>,
    write_widths: BTreeSet<u32>,
    observed_methods: BTreeSet<u64>,
    sample_methods: BTreeSet<String>,
}

pub struct Bedrock121111Analyzer;

impl Bedrock121111Analyzer {
    pub fn analyze(
        elf: &MappedElf,
        rtti_db: &RttiVtableDatabase,
        xref_idx: &AArch64XrefIndex,
        apk_version_hint: Option<&str>,
        decompile_packets: bool,
        extract_registries: bool,
    ) -> (Bedrock121111AnalysisReport, HashMap<u64, String>) {
        let mut custom_fn_names: HashMap<u64, String> = HashMap::new();

        // 1. Collect all Packet subclasses from RTTI inheritance & class naming
        let mut packet_vtables: Vec<&RecoveredVtable> = rtti_db
            .primary_vtables_by_class
            .values()
            .filter(|vt| {
                vt.class_name != "Packet"
                    && !vt.class_name.starts_with("ll::PayloadPacket<")
                    && (rtti_db.inherits_from(vt, "Packet")
                        || (vt.class_name.ends_with("Packet")
                            && !vt.class_name.contains("Handler")
                            && !vt.class_name.contains("Observer")
                            && !vt.class_name.contains("Sender")
                            && !vt.class_name.contains("Dispatcher")
                            && !vt.class_name.contains("Controller")))
            })
            .collect();
        packet_vtables.sort_by(|a, b| a.class_name.cmp(&b.class_name));

        // 2. Dynamic vtable slot voter across all Packet subclasses
        let calibration = calibrate_packet_vtable_slots(elf, rtti_db, &packet_vtables);
        let get_id_slot = calibration.get("getId").copied().unwrap_or(2);
        let get_name_slot = calibration.get("getName").copied().unwrap_or(3);
        let write_ctx_slot = calibration.get("writeWithCtx").copied().unwrap_or(6);
        let write_raw_slot = calibration.get("write").copied().unwrap_or(7);
        let read_ctx_slot = calibration.get("_readWithCtx").copied().unwrap_or(10);
        let read_raw_slot = calibration.get("_read").copied().unwrap_or(11);

        let base_packet_vt = rtti_db.primary_vtables_by_class.get("Packet");

        // Pre-populate custom_fn_names with every recovered Packet virtual method!
        for vt in &packet_vtables {
            let short_cls = short_class_name(&vt.class_name);
            for &(slot_idx, role_suffix) in &[
                (get_id_slot, "getId"),
                (get_name_slot, "getName"),
                (write_ctx_slot, "writeWithCtx"),
                (write_raw_slot, "write"),
                (read_ctx_slot, "_readWithCtx"),
                (read_raw_slot, "_read"),
            ] {
                if let Some(slot) = vt.slots.get(slot_idx) {
                    if !slot.is_pure_virtual && slot.target_vaddr != 0 {
                        let inherited_from_base = base_packet_vt
                            .and_then(|b| b.slots.get(slot_idx))
                            .map(|bs| bs.target_vaddr == slot.target_vaddr)
                            .unwrap_or(false);
                        if !inherited_from_base {
                            custom_fn_names
                                .insert(slot.target_vaddr, format!("{short_cls}::{role_suffix}"));
                        }
                    }
                }
            }
        }

        // 3. Fingerprint stripped BinaryStream & ReadOnlyBinaryStream wire helpers by cross-packet call frequency!
        let inferred_stream_helpers = infer_stripped_stream_helpers(
            elf,
            xref_idx,
            &packet_vtables,
            base_packet_vt,
            write_raw_slot,
            write_ctx_slot,
            read_raw_slot,
            read_ctx_slot,
            &mut custom_fn_names,
        );

        // 4. Build Packet specifications + run Ghidra 12.2 C++ decompilation on packet codecs
        let known_844_ids = canonical_protocol_844_packet_ids();
        let mut packets = Vec::with_capacity(packet_vtables.len());

        // Cap full Ghidra C-AST decompilations to keep mobile runtime snappy (~3-8s on phone) while
        // inspecting 100% of packets and prioritizing high-value translation-layer packets!
        let max_ghidra_packet_decomps = if decompile_packets { 260usize } else { 0usize };
        let mut ghidra_decomps_used = 0usize;

        for vt in &packet_vtables {
            let short_cls = short_class_name(&vt.class_name);
            let mut resolved_id: Option<i32> = None;
            let mut id_source = "unresolved".to_string();

            if let Some(slot) = vt.slots.get(get_id_slot) {
                if slot.is_pure_virtual {
                    id_source = "abstract_base_packet".to_string();
                } else if let Some(id_val) = eval_aarch64_get_id(elf, slot.target_vaddr) {
                    if (0..=600).contains(&id_val) {
                        resolved_id = Some(id_val);
                        id_source = format!("vtable_slot_{get_id_slot}_aarch64_eval");
                    }
                }
            }

            let mut literal_name: Option<String> = None;
            if let Some(slot) = vt.slots.get(get_name_slot) {
                if !slot.is_pure_virtual && slot.target_vaddr != 0 {
                    literal_name = eval_aarch64_get_name(elf, slot.target_vaddr);
                }
            }

            if resolved_id.is_none() && id_source != "abstract_base_packet" {
                let lookup_key = literal_name.as_deref().unwrap_or(short_cls);
                if let Some(&known_id) = known_844_ids.get(lookup_key).or_else(|| known_844_ids.get(short_cls)) {
                    resolved_id = Some(known_id);
                    id_source = "protocol_844_canonical_table".to_string();
                }
            }

            let cereal_payload = vt
                .ancestry_chain
                .iter()
                .find_map(|anc| extract_template_arg(anc, "PayloadPacket<"));

            let mut methods_to_decompile: Vec<(&str, usize)> = Vec::new();
            for &(role_name, s_idx) in &[
                ("write", write_raw_slot),
                ("writeWithCtx", write_ctx_slot),
                ("_read", read_raw_slot),
                ("_readWithCtx", read_ctx_slot),
            ] {
                if let Some(slot) = vt.slots.get(s_idx) {
                    if !slot.is_pure_virtual && slot.target_vaddr != 0 {
                        let same_as_base = base_packet_vt
                            .and_then(|b| b.slots.get(s_idx))
                            .map(|bs| bs.target_vaddr == slot.target_vaddr)
                            .unwrap_or(false);
                        if !same_as_base {
                            methods_to_decompile.push((role_name, s_idx));
                        }
                    }
                }
            }

            let is_priority_packet = is_essential_translation_packet(short_cls);
            let mut methods = Vec::new();
            let mut field_offsets = BTreeSet::new();
            let mut write_layout = Vec::new();
            let mut read_layout = Vec::new();
            let mut saw_cereal = cereal_payload.is_some();
            let mut saw_stream = false;

            if decompile_packets {
                for (role_name, s_idx) in methods_to_decompile {
                    if ghidra_decomps_used >= max_ghidra_packet_decomps && !is_priority_packet {
                        continue;
                    }
                    let slot = &vt.slots[s_idx];
                    let fn_disp = format!("{short_cls}::{role_name}");
                    if let Ok(dec) = decompile_function_with_ghidra(
                        elf,
                        rtti_db,
                        xref_idx,
                        &custom_fn_names,
                        slot.target_vaddr,
                        slot.is_thumb,
                        role_name,
                        &fn_disp,
                        slot.symbol_name.as_deref(),
                        elf.eh_frame_function_size(slot.target_vaddr),
                    ) {
                        ghidra_decomps_used += 1;
                        for off in &dec.accessed_this_offsets {
                            field_offsets.insert(off.clone());
                        }
                        for w in &dec.wire_operations {
                            if w.wire_type == "CerealSchemaPayload" {
                                saw_cereal = true;
                            } else {
                                saw_stream = true;
                            }
                        }
                        if role_name.starts_with("write") && write_layout.is_empty() && !dec.wire_operations.is_empty()
                        {
                            write_layout = dec.wire_operations.clone();
                        } else if role_name.starts_with("_read")
                            && read_layout.is_empty()
                            && !dec.wire_operations.is_empty()
                        {
                            read_layout = dec.wire_operations.clone();
                        }
                        methods.push(dec);
                    }
                }
            }

            let serialization_kind = match (saw_cereal, saw_stream) {
                (true, true) => "Hybrid (BinaryStream + Cereal)",
                (true, false) => "CerealPayload (ReflectionCtx)",
                (false, _) => "BinaryStream",
            }
            .to_string();

            packets.push(ModernPacketSpec {
                class_name: vt.class_name.clone(),
                packet_id: resolved_id,
                packet_id_hex: resolved_id.map(|id| format!("0x{id:02x}")),
                packet_name_literal: literal_name,
                id_source,
                serialization_kind,
                cereal_payload_class: cereal_payload,
                parent_class: vt.base_classes.first().cloned(),
                ancestry: vt.ancestry_chain.clone(),
                vtable_address_hex: Some(format_hex(vt.address_point_vaddr, elf.is_64bit)),
                struct_field_offsets: field_offsets.into_iter().collect(),
                write_layout,
                read_layout,
                methods,
            });
        }

        packets.sort_by(|a, b| {
            a.packet_id
                .unwrap_or(i32::MAX)
                .cmp(&b.packet_id.unwrap_or(i32::MAX))
                .then_with(|| a.class_name.cmp(&b.class_name))
        });

        // 5. Decompile top inferred BinaryStream / ReadOnlyBinaryStream helpers with Ghidra
        let mut inner_stream_helpers = Vec::new();
        for &(helper_vaddr, ref helper_name) in inferred_stream_helpers.iter().take(24) {
            if let Ok(dec) = decompile_function_with_ghidra(
                elf,
                rtti_db,
                xref_idx,
                &custom_fn_names,
                helper_vaddr,
                false,
                "stream_codec_helper",
                helper_name,
                None,
                elf.eh_frame_function_size(helper_vaddr),
            ) {
                inner_stream_helpers.push(dec);
            }
        }

        // 6. Cereal ReflectionCtx & Payload Schema Harvesting
        let cereal_schemas = extract_cereal_schemas(elf, rtti_db, xref_idx, &custom_fn_names, &packets);

        // 7. Extract "minecraft:*" Blocks, BlockStates, Items, Entities, Attributes & Biomes
        let (blocks, block_states, items, entities, attributes, biomes) = if extract_registries {
            classify_minecraft_namespaced_registries(elf, xref_idx)
        } else {
            (
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
        };

        let block_actors: Vec<String> = rtti_db
            .primary_vtables_by_class
            .values()
            .filter(|vt| {
                (rtti_db.inherits_from(vt, "BlockActor") || vt.class_name.ends_with("BlockActor"))
                    && vt.class_name != "BlockActor"
            })
            .map(|vt| vt.class_name.clone())
            .take(128)
            .collect();

        // 8. Decompile key World/Chunk, Inventory, and Entity/Movement classes via RTTI + String Xrefs
        let (world_and_chunk_methods, inventory_methods, mut entity_and_movement_methods) = if extract_registries {
            decompile_domain_subsystems(elf, rtti_db, xref_idx, &custom_fn_names)
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };

        let (entity_focus_methods, entity_focus_class_coverage) = if extract_registries {
            decompile_focus_entity_methods(
                elf,
                rtti_db,
                xref_idx,
                &custom_fn_names,
                &entity_and_movement_methods,
            )
        } else {
            (Vec::new(), Vec::new())
        };
        entity_and_movement_methods.extend(entity_focus_methods);

        // 9. Version strings from .rodata
        let detected_version_strings: Vec<String> = xref_idx
            .interesting_strings
            .values()
            .filter(|s| s.starts_with("1.21.") || s.starts_with("1.20.") || s.contains("844"))
            .take(16)
            .cloned()
            .collect();

        let version_hint = apk_version_hint
            .map(|s| s.to_string())
            .or_else(|| {
                detected_version_strings
                    .iter()
                    .find(|s| s.starts_with("1.21."))
                    .cloned()
            })
            .unwrap_or_else(|| "1.21.111".to_string());

        let game_dynsyms = elf
            .dynsyms
            .iter()
            .filter(|s| classify_symbol_origin(&s.demangled) == SymbolOrigin::Game)
            .count();

        let class_field_candidates = aggregate_class_field_candidates(
            &packets,
            &inner_stream_helpers,
            &cereal_schemas,
            &world_and_chunk_methods,
            &inventory_methods,
            &entity_and_movement_methods,
        );

        let report = Bedrock121111AnalysisReport {
            detected_version_hint: version_hint,
            network_protocol_version: BEDROCK_121111_PROTOCOL_VERSION,
            raknet_protocol_version: BEDROCK_121111_RAKNET_VERSION,
            abi: elf.abi_name().to_string(),
            is_stripped_dynsym: game_dynsyms < 50,
            dynsym_count: elf.dynsyms.len(),
            eh_frame_functions_count: elf.eh_frame_funcs.len(),
            recovered_rtti_classes_count: rtti_db.rtti_by_vaddr.len(),
            recovered_vtables_count: rtti_db.all_vtables.len(),
            primary_vtables_count: rtti_db.primary_vtables_by_class.len(),
            secondary_vtables_count: rtti_db
                .all_vtables
                .iter()
                .filter(|vt| vt.offset_to_top != 0)
                .count(),
            inferred_stream_helpers_count: inferred_stream_helpers.len(),
            detected_version_strings,
            packet_slot_calibration: calibration,
            packets,
            inner_stream_helpers,
            cereal_schemas,
            blocks,
            block_states,
            block_actors,
            world_and_chunk_methods,
            items,
            inventory_methods,
            entities,
            attributes,
            biomes,
            entity_and_movement_methods,
            entity_focus_class_coverage,
            class_field_candidates,
        };

        (report, custom_fn_names)
    }
}

fn calibrate_packet_vtable_slots(
    elf: &MappedElf,
    rtti_db: &RttiVtableDatabase,
    packet_vtables: &[&RecoveredVtable],
) -> BTreeMap<String, usize> {
    let mut id_votes = [0usize; 16];
    let mut name_votes = [0usize; 16];

    for vt in packet_vtables.iter().take(120) {
        for slot_idx in 0..vt.slots.len().min(10) {
            let slot = &vt.slots[slot_idx];
            if slot.is_pure_virtual || slot.target_vaddr == 0 {
                continue;
            }
            if let Some(id) = eval_aarch64_get_id(elf, slot.target_vaddr) {
                if (1..=450).contains(&id) {
                    id_votes[slot_idx] += 1;
                }
            }
            if let Some(name) = eval_aarch64_get_name(elf, slot.target_vaddr) {
                if name.ends_with("Packet") {
                    name_votes[slot_idx] += 1;
                }
            }
        }
    }

    let get_id_slot = id_votes
        .iter()
        .enumerate()
        .max_by_key(|&(_, &v)| v)
        .filter(|&(_, &v)| v > 0)
        .map(|(i, _)| i)
        .unwrap_or(2);

    let get_name_slot = name_votes
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != get_id_slot)
        .max_by_key(|&(_, &v)| v)
        .filter(|&(_, &v)| v > 0)
        .map(|(i, _)| i)
        .unwrap_or(get_id_slot + 1);

    // Inspect base `Packet` vtable pure-virtual slots & override frequencies for write / _read
    let base_vt = rtti_db.primary_vtables_by_class.get("Packet");
    let max_slot_len = packet_vtables
        .iter()
        .map(|vt| vt.slots.len())
        .max()
        .unwrap_or(12)
        .min(16);

    let mut override_counts = vec![0usize; max_slot_len];
    for vt in packet_vtables {
        for s in (get_name_slot + 1)..vt.slots.len().min(max_slot_len) {
            let slot = &vt.slots[s];
            if slot.is_pure_virtual || slot.target_vaddr == 0 {
                continue;
            }
            let differs = base_vt
                .and_then(|b| b.slots.get(s))
                .map(|bs| bs.is_pure_virtual || bs.target_vaddr != slot.target_vaddr)
                .unwrap_or(true);
            if differs {
                override_counts[s] += 1;
            }
        }
    }

    // Collect top overridden slots after getName: in Bedrock 1.21.111, write slots come before _read slots.
    let mut active_slots: Vec<usize> = ((get_name_slot + 1)..max_slot_len)
        .filter(|&s| override_counts[s] > 0)
        .collect();
    active_slots.sort_unstable();

    let (write_ctx_slot, write_raw_slot, read_ctx_slot, read_raw_slot) = if active_slots.len() >= 4 {
        (
            active_slots[0],
            active_slots[1],
            active_slots[active_slots.len() - 2],
            active_slots[active_slots.len() - 1],
        )
    } else if active_slots.len() == 2 {
        // Compact Packet vtable with single write + single _read
        (active_slots[0], active_slots[0], active_slots[1], active_slots[1])
    } else {
        (6, 7, 10, 11)
    };

    let mut map = BTreeMap::new();
    map.insert("getId".to_string(), get_id_slot);
    map.insert("getName".to_string(), get_name_slot);
    map.insert("writeWithCtx".to_string(), write_ctx_slot);
    map.insert("write".to_string(), write_raw_slot);
    map.insert("_readWithCtx".to_string(), read_ctx_slot);
    map.insert("_read".to_string(), read_raw_slot);
    map
}

fn infer_stripped_stream_helpers(
    elf: &MappedElf,
    xref_idx: &AArch64XrefIndex,
    packet_vtables: &[&RecoveredVtable],
    base_packet_vt: Option<&RecoveredVtable>,
    write_raw_slot: usize,
    write_ctx_slot: usize,
    read_raw_slot: usize,
    read_ctx_slot: usize,
    custom_fn_names: &mut HashMap<u64, String>,
) -> Vec<(u64, String)> {
    let mut write_callee_freq: HashMap<u64, usize> = HashMap::new();
    let mut read_callee_freq: HashMap<u64, usize> = HashMap::new();

    for vt in packet_vtables {
        let mut seen_w = HashSet::new();
        for &ws in &[write_raw_slot, write_ctx_slot] {
            if let Some(slot) = vt.slots.get(ws) {
                let same_as_base = base_packet_vt
                    .and_then(|b| b.slots.get(ws))
                    .map(|bs| bs.target_vaddr == slot.target_vaddr)
                    .unwrap_or(false);
                if !slot.is_pure_virtual && slot.target_vaddr != 0 && !same_as_base {
                    let sz = xref_idx.estimate_function_size(slot.target_vaddr, elf);
                    let facts = inspect_aarch64_function(elf, slot.target_vaddr, sz);
                    for (_, callee) in facts.called_targets {
                        if seen_w.insert(callee) {
                            *write_callee_freq.entry(callee).or_insert(0) += 1;
                        }
                    }
                }
            }
        }

        let mut seen_r = HashSet::new();
        for &rs in &[read_raw_slot, read_ctx_slot] {
            if let Some(slot) = vt.slots.get(rs) {
                let same_as_base = base_packet_vt
                    .and_then(|b| b.slots.get(rs))
                    .map(|bs| bs.target_vaddr == slot.target_vaddr)
                    .unwrap_or(false);
                if !slot.is_pure_virtual && slot.target_vaddr != 0 && !same_as_base {
                    let sz = xref_idx.estimate_function_size(slot.target_vaddr, elf);
                    let facts = inspect_aarch64_function(elf, slot.target_vaddr, sz);
                    for (_, callee) in facts.called_targets {
                        if seen_r.insert(callee) {
                            *read_callee_freq.entry(callee).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
    }

    let min_packets_threshold = if packet_vtables.len() >= 20 { 4usize } else { 1usize };
    let mut inferred = Vec::new();

    let mut w_list: Vec<(u64, usize)> = write_callee_freq
        .iter()
        .filter(|&(addr, &cnt)| {
            cnt >= min_packets_threshold
                && read_callee_freq.get(addr).copied().unwrap_or(0) == 0
                && !elf.plt_stubs.contains_key(addr)
                && !elf.symbol_by_vaddr.contains_key(addr)
        })
        .map(|(&a, &c)| (a, c))
        .collect();
    w_list.sort_by(|a, b| b.1.cmp(&a.1));

    for (addr, _cnt) in w_list.into_iter().take(32) {
        let kind_suffix = fingerprint_aarch64_stream_helper(elf, xref_idx, addr, true);
        let name = format!("BinaryStream::write{kind_suffix}_{addr:x}");
        custom_fn_names.entry(addr).or_insert_with(|| name.clone());
        inferred.push((addr, name));
    }

    let mut r_list: Vec<(u64, usize)> = read_callee_freq
        .iter()
        .filter(|&(addr, &cnt)| {
            cnt >= min_packets_threshold
                && write_callee_freq.get(addr).copied().unwrap_or(0) == 0
                && !elf.plt_stubs.contains_key(addr)
                && !elf.symbol_by_vaddr.contains_key(addr)
        })
        .map(|(&a, &c)| (a, c))
        .collect();
    r_list.sort_by(|a, b| b.1.cmp(&a.1));

    for (addr, _cnt) in r_list.into_iter().take(32) {
        let kind_suffix = fingerprint_aarch64_stream_helper(elf, xref_idx, addr, false);
        let name = format!("ReadOnlyBinaryStream::get{kind_suffix}_{addr:x}");
        custom_fn_names.entry(addr).or_insert_with(|| name.clone());
        inferred.push((addr, name));
    }

    inferred
}

/// Inspects a stripped AArch64 `BinaryStream` / `ReadOnlyBinaryStream` helper's instructions and strings
/// to infer whether it encodes `UnsignedVarInt`, `VarInt`, `String`, `Float`, `Bool`, `Byte`, etc.
fn fingerprint_aarch64_stream_helper(
    elf: &MappedElf,
    xref_idx: &AArch64XrefIndex,
    fn_vaddr: u64,
    is_write: bool,
) -> &'static str {
    if elf.machine != EM_AARCH64 {
        return if is_write { "StreamField" } else { "StreamField" };
    }
    let sz = xref_idx.estimate_function_size(fn_vaddr, elf).min(512);
    let facts = inspect_aarch64_function(elf, fn_vaddr, sz);

    for (_, _, s) in &facts.string_refs {
        let l = s.to_ascii_lowercase();
        if l.contains("unsignedvarint64") {
            return "UnsignedVarInt64";
        } else if l.contains("varint64") {
            return "VarInt64";
        } else if l.contains("unsignedvarint") {
            return "UnsignedVarInt";
        } else if l.contains("varint") {
            return "VarInt";
        } else if l.contains("string") {
            return "String";
        } else if l.contains("float") {
            return "Float";
        } else if l.contains("bool") {
            return "Bool";
        }
    }

    // Inspect raw AArch64 instructions for VarInt 7-bit shift (`lsr #7` / `0x80` / `0x7f`), FP reg `s0`, or zig-zag `asr #31` / `asr #63`
    if let Some(off) = elf.vaddr_to_offset(fn_vaddr) {
        let end = (off + sz as usize).min(elf.bytes().len());
        let slice = &elf.bytes()[off..end];
        let mut has_fp_arg = false;
        let mut has_shift_7 = false;
        let mut has_zigzag_asr = false;
        for idx in 0..(slice.len() / 4) {
            let insn = read_u32_le(slice, idx * 4).unwrap_or(0);
            // FMOV Wd, Sn (`0x1e260000`) or FMOV Sd, Wn (`0x1e270000`) or STR Sn / LDR Sn
            if (insn & 0xffe0_fc00) == 0x1e26_0000
                || (insn & 0xffe0_fc00) == 0x1e27_0000
                || (insn & 0xffc0_0000) == 0xbd00_0000
                || (insn & 0xffc0_0000) == 0xbd40_0000
            {
                has_fp_arg = true;
            }
            // UBFM / LSR by 7 (`immr == 7`)
            if (insn & 0x7f80_0000) == 0x5300_0000 && ((insn >> 16) & 0x3f) == 7 {
                has_shift_7 = true;
            }
            // ASR by 31 or 63 (`SBFM` `0x1300_0000` / `0x9340_0000` with `imms == 31` or `63` and `immr == 31` or `63`)
            if (insn & 0x7f80_0000) == 0x1300_0000 {
                let immr = (insn >> 16) & 0x3f;
                if immr == 31 || immr == 63 {
                    has_zigzag_asr = true;
                }
            }
        }
        if has_fp_arg {
            return "Float";
        }
        if has_shift_7 && has_zigzag_asr {
            return "VarInt";
        }
        if has_shift_7 {
            return "UnsignedVarInt";
        }
    }

    // Function size is not semantic evidence: a tiny helper is not necessarily
    // a byte serializer, and a larger helper is not necessarily a generic value.
    // Keep the result explicitly unknown until instruction/data-flow evidence exists.
    "Unknown"
}

fn extract_cereal_schemas(
    elf: &MappedElf,
    rtti_db: &RttiVtableDatabase,
    xref_idx: &AArch64XrefIndex,
    custom_fn_names: &HashMap<u64, String>,
    packets: &[ModernPacketSpec],
) -> Vec<CerealSchemaEntry> {
    let mut packet_by_payload: HashMap<String, String> = HashMap::new();
    for p in packets {
        if let Some(ref payload) = p.cereal_payload_class {
            packet_by_payload.insert(payload.clone(), p.class_name.clone());
        }
    }

    let mut entries = Vec::new();
    let mut decomp_budget = 24usize;

    for rtti in rtti_db.rtti_by_vaddr.values() {
        let cls = &rtti.class_name;
        let is_cereal_related = cls.contains("Payload")
            || cls.contains("cereal::")
            || cls.contains("ReflectionCtx")
            || cls.contains("SerializerTraits")
            || cls.contains("BindType")
            || cls.contains("SharedTypes::");

        if !is_cereal_related {
            continue;
        }

        let category = if cls.contains("PayloadPacket<") {
            "PayloadPacketAdapter"
        } else if cls.ends_with("Payload") {
            "PacketPayloadStruct"
        } else if cls.contains("cereal::") {
            "CerealReflectionBinding"
        } else {
            "SharedSchemaType"
        };

        let vt = rtti_db.primary_vtables_by_class.get(cls);
        let mut reflected_fields = Vec::new();
        let mut decompiled_fn = None;

        if let Some(v) = vt {
            if let Some(slot) = v.slots.iter().find(|s| !s.is_pure_virtual && s.target_vaddr != 0) {
                let sz = xref_idx.estimate_function_size(slot.target_vaddr, elf);
                let facts = inspect_aarch64_function(elf, slot.target_vaddr, sz);
                for (_, _, s) in facts.string_refs {
                    if !reflected_fields.contains(&s) && reflected_fields.len() < 32 {
                        reflected_fields.push(s);
                    }
                }
                if decomp_budget > 0 && category == "PacketPayloadStruct" {
                    if let Ok(dec) = decompile_function_with_ghidra(
                        elf,
                        rtti_db,
                        xref_idx,
                        custom_fn_names,
                        slot.target_vaddr,
                        slot.is_thumb,
                        "cereal_schema",
                        &format!("{}::vslot_{}", short_class_name(cls), slot.slot_index),
                        slot.symbol_name.as_deref(),
                        Some(sz),
                    ) {
                        decomp_budget -= 1;
                        decompiled_fn = Some(dec);
                    }
                }
            }
        }

        let linked_packet = packet_by_payload
            .get(cls)
            .cloned()
            .or_else(|| extract_template_arg(cls, "PayloadPacket<"));

        entries.push(CerealSchemaEntry {
            type_name: cls.clone(),
            raw_zts: rtti.raw_zts.clone(),
            category: category.to_string(),
            linked_packet,
            rtti_vaddr_hex: format_hex(rtti.rtti_vaddr, elf.is_64bit),
            vtable_vaddr_hex: vt.map(|v| format_hex(v.address_point_vaddr, elf.is_64bit)),
            reflected_fields,
            decompiled_bind_or_codec: decompiled_fn,
        });

        if entries.len() >= 600 {
            break;
        }
    }

    entries
}

fn classify_minecraft_namespaced_registries(
    elf: &MappedElf,
    xref_idx: &AArch64XrefIndex,
) -> (
    Vec<NamespacedRegistryEntry>,
    Vec<NamespacedRegistryEntry>,
    Vec<NamespacedRegistryEntry>,
    Vec<NamespacedRegistryEntry>,
    Vec<NamespacedRegistryEntry>,
    Vec<NamespacedRegistryEntry>,
) {
    // Group "minecraft:*" strings by the function that references them so co-registered IDs
    // (e.g. inside VanillaBlockTypes::registerBlocks vs VanillaItems::registerItems) share domain votes!
    let mut fn_votes: HashMap<u64, [usize; 6]> = HashMap::new(); // [block, state, item, entity, attr, biome]
    let mut raw_records: Vec<(u64, String, Option<u64>, usize)> = Vec::new();

    for (&str_vaddr, text) in &xref_idx.interesting_strings {
        let Some(short) = text.strip_prefix("minecraft:") else {
            continue;
        };
        if short.is_empty() || short.len() > 96 || short.contains(' ') || short.contains('/') {
            continue;
        }
        let xrefs = xref_idx.string_xrefs.get(&str_vaddr);
        let first_fn = xrefs
            .and_then(|list| list.first())
            .and_then(|&pc| xref_idx.containing_function_start(pc, elf));
        let xref_count = xrefs.map(|l| l.len()).unwrap_or(0);

        if let Some(fn_start) = first_fn {
            if let Some(seed_cat) = seed_domain_for_identifier(short) {
                let votes = fn_votes.entry(fn_start).or_insert([0; 6]);
                votes[seed_cat] += 1;
            }
        }
        raw_records.push((str_vaddr, text.clone(), first_fn, xref_count));
    }

    let mut blocks = Vec::new();
    let mut block_states = Vec::new();
    let mut items = Vec::new();
    let mut entities = Vec::new();
    let mut attributes = Vec::new();
    let mut biomes = Vec::new();

    for (str_vaddr, full_id, fn_opt, xref_count) in raw_records {
        let short = full_id.strip_prefix("minecraft:").unwrap_or(&full_id).to_string();
        let cat_idx = seed_domain_for_identifier(&short).or_else(|| {
            if let Some(fn_start) = fn_opt {
                if let Some(votes) = fn_votes.get(&fn_start) {
                    if let Some((best_i, &best_v)) =
                        votes.iter().enumerate().max_by_key(|&(_, v)| v)
                    {
                        // Require a clear, repeated signal. Ties and weak votes stay unknown.
                        let tied_for_best = votes.iter().filter(|&&v| v == best_v).count() > 1;
                        if best_v >= 2 && !tied_for_best {
                            return Some(best_i);
                        }
                    }
                }
            }
            guess_fallback_domain(&short)
        });

        // Do not silently classify unknown registry identifiers as blocks.
        let Some(cat_idx) = cat_idx else {
            continue;
        };

        let domain_str = match cat_idx {
            0 => "block",
            1 => "block_state",
            2 => "item",
            3 => "entity",
            4 => "attribute",
            5 => "biome",
            _ => continue,
        };

        let entry = NamespacedRegistryEntry {
            identifier: full_id,
            short_name: short,
            domain: domain_str.to_string(),
            rodata_vaddr_hex: format_hex(str_vaddr, elf.is_64bit),
            xref_function_hex: fn_opt.map(|f| format_hex(f, elf.is_64bit)),
            xref_count,
        };

        match cat_idx {
            0 if blocks.len() < 2000 => blocks.push(entry),
            1 if block_states.len() < 600 => block_states.push(entry),
            2 if items.len() < 2000 => items.push(entry),
            3 if entities.len() < 600 => entities.push(entry),
            4 if attributes.len() < 128 => attributes.push(entry),
            5 if biomes.len() < 400 => biomes.push(entry),
            _ => {}
        }
    }

    (blocks, block_states, items, entities, attributes, biomes)
}

fn decompile_domain_subsystems(
    elf: &MappedElf,
    rtti_db: &RttiVtableDatabase,
    xref_idx: &AArch64XrefIndex,
    custom_fn_names: &HashMap<u64, String>,
) -> (
    Vec<GhidraDecompiledFunction>,
    Vec<GhidraDecompiledFunction>,
    Vec<GhidraDecompiledFunction>,
) {
    let decompile_first_slots = |class_keywords: &[&str], role: &str, max_fns: usize| -> Vec<GhidraDecompiledFunction> {
        let mut out = Vec::new();
        for vt in rtti_db.primary_vtables_by_class.values() {
            if out.len() >= max_fns {
                break;
            }
            if !class_keywords.iter().any(|kw| vt.class_name.contains(kw)) {
                continue;
            }
            // Skip destructor slots [0..2], pick first concrete method slot
            let slot_opt = vt
                .slots
                .iter()
                .skip(2)
                .find(|s| !s.is_pure_virtual && s.target_vaddr != 0)
                .or_else(|| vt.slots.iter().find(|s| !s.is_pure_virtual && s.target_vaddr != 0));

            if let Some(slot) = slot_opt {
                let disp = format!("{}::vslot_{}", short_class_name(&vt.class_name), slot.slot_index);
                if let Ok(dec) = decompile_function_with_ghidra(
                    elf,
                    rtti_db,
                    xref_idx,
                    custom_fn_names,
                    slot.target_vaddr,
                    slot.is_thumb,
                    role,
                    &disp,
                    slot.symbol_name.as_deref(),
                    elf.eh_frame_function_size(slot.target_vaddr),
                ) {
                    out.push(dec);
                }
            }
        }
        out
    };

    let world_methods = decompile_first_slots(
        &[
            "LevelChunk",
            "SubChunkPacket",
            "BlockLegacy",
            "BlockPalette",
            "BiomeRegistry",
        ],
        "world_chunk_mechanics",
        16,
    );

    let inv_methods = decompile_first_slots(
        &[
            "ItemStackRequest",
            "ItemStackNetManager",
            "InventoryTransaction",
            "ContainerManagerModel",
            "Item",
        ],
        "inventory_item_mechanics",
        16,
    );

    let entity_methods = decompile_first_slots(
        &[
            "PlayerAuthInputPacket",
            "SynchedActorData",
            "Actor",
            "Mob",
            "Player",
            "MovePlayerPacket",
        ],
        "entity_movement_mechanics",
        16,
    );

    (world_methods, inv_methods, entity_methods)
}


/// Performs a bounded, explicit semantic-analysis sample of the three core actor classes.
/// The cap is deliberate for on-device cost; coverage is exported so the sample cannot be
/// mistaken for complete analysis of the vtable or class.
fn decompile_focus_entity_methods(
    elf: &MappedElf,
    rtti_db: &RttiVtableDatabase,
    xref_idx: &AArch64XrefIndex,
    custom_fn_names: &HashMap<u64, String>,
    existing_methods: &[GhidraDecompiledFunction],
) -> (Vec<GhidraDecompiledFunction>, Vec<EntityFocusClassCoverage>) {
    const PER_CLASS_CAP: usize = 48;
    const TOTAL_CAP: usize = 144;

    let focus_names = ["Actor", "Mob", "Player"];
    let mut candidates_by_class = Vec::<(String, Vec<(usize, u64, bool)>)>::new();

    for focus_name in focus_names {
        let mut vtables: Vec<&RecoveredVtable> = rtti_db
            .primary_vtables_by_class
            .values()
            .filter(|vtable| short_class_name(&vtable.class_name) == focus_name)
            .collect();
        vtables.sort_by(|a, b| a.class_name.cmp(&b.class_name));

        for vtable in vtables {
            let mut candidates = Vec::new();
            let mut seen_for_class = HashSet::new();
            for slot in vtable.slots.iter().skip(2) {
                if slot.is_pure_virtual || slot.target_vaddr == 0 {
                    continue;
                }
                if seen_for_class.insert(slot.target_vaddr) {
                    candidates.push((slot.slot_index, slot.target_vaddr, slot.is_thumb));
                }
            }
            candidates_by_class.push((vtable.class_name.clone(), candidates));
        }
    }

    let existing_addresses: HashSet<u64> =
        existing_methods.iter().map(|method| method.virtual_address).collect();
    let mut attempted = existing_addresses.clone();
    let mut analysed_addresses = existing_addresses;
    let mut decompiled = Vec::<GhidraDecompiledFunction>::new();

    for (class_name, candidates) in &candidates_by_class {
        if decompiled.len() >= TOTAL_CAP {
            break;
        }
        let mut new_count = 0usize;
        for (slot_index, target_vaddr, is_thumb) in candidates {
            if decompiled.len() >= TOTAL_CAP || new_count >= PER_CLASS_CAP {
                break;
            }
            if !attempted.insert(*target_vaddr) {
                continue;
            }

            let display_name = format!("{class_name}::vslot_{slot_index}");
            let size_hint = elf.eh_frame_function_size(*target_vaddr);
            if let Ok(function) = decompile_function_with_ghidra(
                elf,
                rtti_db,
                xref_idx,
                custom_fn_names,
                *target_vaddr,
                *is_thumb,
                "entity_class_focus",
                &display_name,
                None,
                size_hint,
            ) {
                analysed_addresses.insert(*target_vaddr);
                decompiled.push(function);
                new_count += 1;
            }
        }
    }

    let mut coverage = Vec::new();
    for (class_name, candidates) in candidates_by_class {
        let analysed_method_count = candidates
            .iter()
            .filter(|(_, address, _)| analysed_addresses.contains(address))
            .count();
        let candidate_count = candidates.len();
        coverage.push(EntityFocusClassCoverage {
            class_name: class_name.clone(),
            concrete_vtable_method_candidates: candidate_count,
            analysed_method_bodies: analysed_method_count,
            per_class_decompile_cap: PER_CLASS_CAP,
            truncated_by_cap: analysed_method_count < candidate_count,
            selection_policy: "unique concrete virtual methods in slot order after the first two destructor slots; bounded on-device sample".to_string(),
        });
    }

    (decompiled, coverage)
}

fn aggregate_class_field_candidates(
    packets: &[ModernPacketSpec],
    stream_helpers: &[GhidraDecompiledFunction],
    cereal_schemas: &[CerealSchemaEntry],
    world_methods: &[GhidraDecompiledFunction],
    inventory_methods: &[GhidraDecompiledFunction],
    entity_methods: &[GhidraDecompiledFunction],
) -> Vec<ClassFieldCandidateAggregate> {
    let mut functions = Vec::<&GhidraDecompiledFunction>::new();
    for packet in packets {
        functions.extend(packet.methods.iter());
    }
    functions.extend(stream_helpers.iter());
    functions.extend(
        cereal_schemas
            .iter()
            .filter_map(|schema| schema.decompiled_bind_or_codec.as_ref()),
    );
    functions.extend(world_methods.iter());
    functions.extend(inventory_methods.iter());
    functions.extend(entity_methods.iter());

    let mut analysed_by_class = BTreeMap::<String, BTreeSet<u64>>::new();
    let mut aggregates = BTreeMap::<(String, u64), ClassFieldCandidateAccumulator>::new();
    let mut seen_observations = HashSet::<(String, u64, u64)>::new();

    for function in functions {
        for class_name in &function.class_associations {
            analysed_by_class
                .entry(class_name.clone())
                .or_default()
                .insert(function.virtual_address);

            for access in &function.field_accesses {
                if access.access_kind != "field_candidate" {
                    continue;
                }
                let observation_key = (
                    class_name.clone(),
                    function.virtual_address,
                    access.offset,
                );
                if !seen_observations.insert(observation_key) {
                    continue;
                }

                let aggregate = aggregates
                    .entry((class_name.clone(), access.offset))
                    .or_default();
                aggregate.read_count += access.read_count;
                aggregate.write_count += access.write_count;
                aggregate.read_widths.extend(access.read_widths.iter().copied());
                aggregate.write_widths.extend(access.write_widths.iter().copied());
                aggregate.observed_methods.insert(function.virtual_address);
                if aggregate.sample_methods.len() < 20 {
                    aggregate.sample_methods.insert(function.demangled_symbol.clone());
                }
            }
        }
    }

    aggregates
        .into_iter()
        .map(|((class_name, offset), aggregate)| {
            let observed_methods_count = aggregate.observed_methods.len();
            let analysed_methods_count = analysed_by_class
                .get(&class_name)
                .map(BTreeSet::len)
                .unwrap_or(0);
            let mut evidence = vec![
                "receiver-relative P-code LOAD/STORE observations".to_string(),
                format!("observed in {observed_methods_count} distinct decompiled method bodies"),
            ];
            if analysed_methods_count > 0 {
                evidence.push(format!(
                    "class coverage: {analysed_methods_count} method bodies analysed in this report"
                ));
            }

            ClassFieldCandidateAggregate {
                class_name,
                offset,
                offset_hex: format!("0x{offset:x}"),
                read_count: aggregate.read_count,
                write_count: aggregate.write_count,
                read_widths: aggregate.read_widths.into_iter().collect(),
                write_widths: aggregate.write_widths.into_iter().collect(),
                observed_methods_count,
                analysed_methods_count,
                sample_methods: aggregate.sample_methods.into_iter().collect(),
                confidence: if observed_methods_count >= 3 { "medium" } else { "low" }.to_string(),
                status: "candidate".to_string(),
                analysis_scope: "decompiled_methods_only_not_complete_class_layout".to_string(),
                evidence,
            }
        })
        .collect()
}

fn seed_domain_for_identifier(short: &str) -> Option<usize> {
    // 4: SharedAttributes
    if matches!(
        short,
        "movement"
            | "health"
            | "attack_damage"
            | "follow_range"
            | "knockback_resistance"
            | "lava_movement"
            | "underwater_movement"
            | "luck"
            | "absorption"
            | "fall_damage"
    ) || short.starts_with("player.")
        || short.starts_with("horse.")
        || short.starts_with("zombie.")
    {
        return Some(4);
    }

    // 1: BlockState properties
    if short.ends_with("_direction")
        || short.ends_with("_axis")
        || short.ends_with("_bit")
        || matches!(
            short,
            "cardinal_direction" | "facing_direction" | "block_face" | "vertical_half" | "pillar_axis"
        )
    {
        return Some(1);
    }

    // 5: Biomes
    if short.ends_with("_peaks")
        || short.ends_with("_hills")
        || short.ends_with("_ocean")
        || short.ends_with("_forest")
        || short.ends_with("_wastes")
        || matches!(
            short,
            "plains"
                | "desert"
                | "swamp"
                | "taiga"
                | "savanna"
                | "badlands"
                | "jungle"
                | "cherry_grove"
                | "pale_garden"
                | "deep_dark"
                | "lush_caves"
                | "dripstone_caves"
                | "meadow"
                | "the_end"
                | "hell"
        )
    {
        return Some(5);
    }

    // 3: Entities (Actors)
    if matches!(
        short,
        "player"
            | "chicken"
            | "cow"
            | "pig"
            | "sheep"
            | "wolf"
            | "villager"
            | "villager_v2"
            | "zombie"
            | "skeleton"
            | "creeper"
            | "spider"
            | "enderman"
            | "blaze"
            | "ghast"
            | "warden"
            | "breeze"
            | "bogged"
            | "armadillo"
            | "creaking"
            | "allay"
            | "sniffer"
            | "camel"
            | "axolotl"
            | "frog"
            | "armor_stand"
            | "xp_orb"
    ) {
        return Some(3);
    }

    // 2: Items
    if short.ends_with("_sword")
        || short.ends_with("_pickaxe")
        || short.ends_with("_shovel")
        || short.ends_with("_axe")
        || short.ends_with("_hoe")
        || short.ends_with("_helmet")
        || short.ends_with("_chestplate")
        || short.ends_with("_leggings")
        || short.ends_with("_boots")
        || short.ends_with("_ingot")
        || short.ends_with("_spawn_egg")
        || short.ends_with("_potion")
        || short.ends_with("_bucket")
        || short.ends_with("_smithing_template")
    {
        return Some(2);
    }

    // 0: Blocks
    if short.ends_with("_ore")
        || short.ends_with("_planks")
        || short.ends_with("_slab")
        || short.ends_with("_stairs")
        || short.ends_with("_log")
        || short.ends_with("_leaves")
        || short.ends_with("_wall")
        || short.ends_with("_fence")
        || short.ends_with("_trapdoor")
        || short.ends_with("_bricks")
        || short.ends_with("_terracotta")
        || short.ends_with("_concrete")
        || matches!(short, "air" | "stone" | "grass_block" | "dirt" | "bedrock" | "water" | "lava")
    {
        return Some(0);
    }

    None
}

fn guess_fallback_domain(short: &str) -> Option<usize> {
    // Only classify identifiers with a relatively specific item-name signal.
    // Unknown names must not default to the block registry.
    if short.contains("sword")
        || short.contains("shovel")
        || short.contains("pickaxe")
        || short.contains("axe")
        || short.contains("hoe")
        || short.contains("apple")
        || short.contains("arrow")
    {
        Some(2)
    } else {
        None
    }
}

fn short_class_name(cls: &str) -> &str {
    let without_tpl = cls.split('<').next().unwrap_or(cls);
    without_tpl.rsplit("::").next().unwrap_or(without_tpl)
}

fn extract_template_arg(cls: &str, prefix: &str) -> Option<String> {
    let idx = cls.find(prefix)?;
    let rest = &cls[idx + prefix.len()..];
    let end = rest.rfind('>')?;
    Some(rest[..end].trim().to_string())
}

fn is_essential_translation_packet(short_cls: &str) -> bool {
    matches!(
        short_cls,
        "LoginPacket"
            | "PlayStatusPacket"
            | "ServerToClientHandshakePacket"
            | "ClientToServerHandshakePacket"
            | "DisconnectPacket"
            | "ResourcePacksInfoPacket"
            | "ResourcePackStackPacket"
            | "ResourcePackClientResponsePacket"
            | "TextPacket"
            | "SetTimePacket"
            | "StartGamePacket"
            | "AddPlayerPacket"
            | "AddActorPacket"
            | "RemoveActorPacket"
            | "AddItemActorPacket"
            | "TakeItemActorPacket"
            | "MoveActorAbsolutePacket"
            | "MoveActorDeltaPacket"
            | "MovePlayerPacket"
            | "UpdateBlockPacket"
            | "LevelEventPacket"
            | "BlockEventPacket"
            | "ActorEventPacket"
            | "MobEffectPacket"
            | "UpdateAttributesPacket"
            | "InventoryTransactionPacket"
            | "MobEquipmentPacket"
            | "MobArmorEquipmentPacket"
            | "InteractPacket"
            | "BlockPickRequestPacket"
            | "PlayerActionPacket"
            | "SetActorDataPacket"
            | "SetActorMotionPacket"
            | "SetActorLinkPacket"
            | "SetHealthPacket"
            | "SetSpawnPositionPacket"
            | "AnimatePacket"
            | "RespawnPacket"
            | "ContainerOpenPacket"
            | "ContainerClosePacket"
            | "PlayerHotbarPacket"
            | "InventoryContentPacket"
            | "InventorySlotPacket"
            | "ContainerSetDataPacket"
            | "CraftingDataPacket"
            | "BlockActorDataPacket"
            | "LevelChunkPacket"
            | "SetCommandsEnabledPacket"
            | "SetDifficultyPacket"
            | "ChangeDimensionPacket"
            | "SetPlayerGameTypePacket"
            | "PlayerListPacket"
            | "RequestChunkRadiusPacket"
            | "ChunkRadiusUpdatedPacket"
            | "TransferPacket"
            | "AvailableCommandsPacket"
            | "CommandRequestPacket"
            | "NetworkChunkPublisherUpdatePacket"
            | "BiomeDefinitionListPacket"
            | "NetworkSettingsPacket"
            | "PlayerAuthInputPacket"
            | "CreativeContentPacket"
            | "ItemStackRequestPacket"
            | "ItemStackResponsePacket"
            | "RequestNetworkSettingsPacket"
            | "SubChunkPacket"
            | "SubChunkRequestPacket"
            | "UpdateSubChunkBlocksPacket"
            | "UnlockedRecipesPacket"
            | "CompressedBiomeDefinitionListPacket"
    )
}

/// Canonical Minecraft Bedrock 1.21.111 (Protocol 844) `MinecraftPacketIds` fallback table.
pub fn canonical_protocol_844_packet_ids() -> HashMap<&'static str, i32> {
    HashMap::from([
        ("LoginPacket", 1),
        ("PlayStatusPacket", 2),
        ("ServerToClientHandshakePacket", 3),
        ("ClientToServerHandshakePacket", 4),
        ("DisconnectPacket", 5),
        ("ResourcePacksInfoPacket", 6),
        ("ResourcePackStackPacket", 7),
        ("ResourcePackClientResponsePacket", 8),
        ("TextPacket", 9),
        ("SetTimePacket", 10),
        ("StartGamePacket", 11),
        ("AddPlayerPacket", 12),
        ("AddActorPacket", 13),
        ("RemoveActorPacket", 14),
        ("AddItemActorPacket", 15),
        ("TakeItemActorPacket", 17),
        ("MoveActorAbsolutePacket", 18),
        ("MovePlayerPacket", 19),
        ("RiderJumpPacket", 20),
        ("UpdateBlockPacket", 21),
        ("AddPaintingPacket", 22),
        ("TickSyncPacket", 23),
        ("LevelSoundEventPacketV1", 24),
        ("LevelEventPacket", 25),
        ("BlockEventPacket", 26),
        ("ActorEventPacket", 27),
        ("MobEffectPacket", 28),
        ("UpdateAttributesPacket", 29),
        ("InventoryTransactionPacket", 30),
        ("MobEquipmentPacket", 31),
        ("MobArmorEquipmentPacket", 32),
        ("InteractPacket", 33),
        ("BlockPickRequestPacket", 34),
        ("ActorPickRequestPacket", 35),
        ("PlayerActionPacket", 36),
        ("HurtArmorPacket", 38),
        ("SetActorDataPacket", 39),
        ("SetActorMotionPacket", 40),
        ("SetActorLinkPacket", 41),
        ("SetHealthPacket", 42),
        ("SetSpawnPositionPacket", 43),
        ("AnimatePacket", 44),
        ("RespawnPacket", 45),
        ("ContainerOpenPacket", 46),
        ("ContainerClosePacket", 47),
        ("PlayerHotbarPacket", 48),
        ("InventoryContentPacket", 49),
        ("InventorySlotPacket", 50),
        ("ContainerSetDataPacket", 51),
        ("CraftingDataPacket", 52),
        ("GuiDataPickItemPacket", 54),
        ("BlockActorDataPacket", 56),
        ("PlayerInputPacket", 57),
        ("LevelChunkPacket", 58),
        ("SetCommandsEnabledPacket", 59),
        ("SetDifficultyPacket", 60),
        ("ChangeDimensionPacket", 61),
        ("SetPlayerGameTypePacket", 62),
        ("PlayerListPacket", 63),
        ("SimpleEventPacket", 64),
        ("LegacyTelemetryEventPacket", 65),
        ("SpawnExperienceOrbPacket", 66),
        ("ClientboundMapItemDataPacket", 67),
        ("MapInfoRequestPacket", 68),
        ("RequestChunkRadiusPacket", 69),
        ("ChunkRadiusUpdatedPacket", 70),
        ("GameRulesChangedPacket", 72),
        ("CameraPacket", 73),
        ("BossEventPacket", 74),
        ("ShowCreditsPacket", 75),
        ("AvailableCommandsPacket", 76),
        ("CommandRequestPacket", 77),
        ("CommandBlockUpdatePacket", 78),
        ("CommandOutputPacket", 79),
        ("UpdateTradePacket", 80),
        ("UpdateEquipPacket", 81),
        ("ResourcePackDataInfoPacket", 82),
        ("ResourcePackChunkDataPacket", 83),
        ("ResourcePackChunkRequestPacket", 84),
        ("TransferPacket", 85),
        ("PlaySoundPacket", 86),
        ("StopSoundPacket", 87),
        ("SetTitlePacket", 88),
        ("AddBehaviorTreePacket", 89),
        ("StructureBlockUpdatePacket", 90),
        ("ShowStoreOfferPacket", 91),
        ("PurchaseReceiptPacket", 92),
        ("PlayerSkinPacket", 93),
        ("SubClientLoginPacket", 94),
        ("AutomationClientConnectPacket", 95),
        ("SetLastHurtByPacket", 96),
        ("BookEditPacket", 97),
        ("NpcRequestPacket", 98),
        ("PhotoTransferPacket", 99),
        ("ModalFormRequestPacket", 100),
        ("ModalFormResponsePacket", 101),
        ("ServerSettingsRequestPacket", 102),
        ("ServerSettingsResponsePacket", 103),
        ("ShowProfilePacket", 104),
        ("SetDefaultGameTypePacket", 105),
        ("RemoveObjectivePacket", 106),
        ("SetDisplayObjectivePacket", 107),
        ("SetScorePacket", 108),
        ("LabTablePacket", 109),
        ("UpdateBlockSyncedPacket", 110),
        ("MoveActorDeltaPacket", 111),
        ("SetScoreboardIdentityPacket", 112),
        ("SetLocalPlayerAsInitializedPacket", 113),
        ("UpdateSoftEnumPacket", 114),
        ("NetworkStackLatencyPacket", 115),
        ("SpawnParticleEffectPacket", 118),
        ("AvailableActorIdentifiersPacket", 119),
        ("NetworkChunkPublisherUpdatePacket", 121),
        ("BiomeDefinitionListPacket", 122),
        ("LevelSoundEventPacket", 123),
        ("LevelEventGenericPacket", 124),
        ("LecternUpdatePacket", 125),
        ("ClientCacheStatusPacket", 129),
        ("OnScreenTextureAnimationPacket", 130),
        ("MapCreateLockedCopyPacket", 131),
        ("StructureTemplateDataRequestPacket", 132),
        ("StructureTemplateDataResponsePacket", 133),
        ("ClientCacheBlobStatusPacket", 135),
        ("ClientCacheMissResponsePacket", 136),
        ("EducationSettingsPacket", 137),
        ("EmotePacket", 138),
        ("MultiplayerSettingsPacket", 139),
        ("SettingsCommandPacket", 140),
        ("AnvilDamagePacket", 141),
        ("CompletedUsingItemPacket", 142),
        ("NetworkSettingsPacket", 143),
        ("PlayerAuthInputPacket", 144),
        ("CreativeContentPacket", 145),
        ("PlayerEnchantOptionsPacket", 146),
        ("ItemStackRequestPacket", 147),
        ("ItemStackResponsePacket", 148),
        ("PlayerArmorDamagePacket", 149),
        ("CodeBuilderPacket", 150),
        ("UpdatePlayerGameTypePacket", 151),
        ("EmoteListPacket", 152),
        ("PositionTrackingDBServerBroadcastPacket", 153),
        ("PositionTrackingDBClientRequestPacket", 154),
        ("DebugInfoPacket", 155),
        ("PacketViolationWarningPacket", 156),
        ("MotionPredictionHintsPacket", 157),
        ("AnimateEntityPacket", 158),
        ("CameraShakePacket", 159),
        ("PlayerFogPacket", 160),
        ("CorrectPlayerMovePredictionPacket", 161),
        ("ItemComponentPacket", 162),
        ("ClientboundDebugRendererPacket", 164),
        ("SyncActorPropertyPacket", 165),
        ("AddVolumeEntityPacket", 166),
        ("RemoveVolumeEntityPacket", 167),
        ("SimulationTypePacket", 168),
        ("NpcDialoguePacket", 169),
        ("EduUriResourcePacket", 170),
        ("CreatePhotoPacket", 171),
        ("UpdateSubChunkBlocksPacket", 172),
        ("SubChunkPacket", 174),
        ("SubChunkRequestPacket", 175),
        ("PlayerStartItemCooldownPacket", 176),
        ("ScriptMessagePacket", 177),
        ("CodeBuilderSourcePacket", 178),
        ("TickingAreasLoadStatusPacket", 179),
        ("DimensionDataPacket", 180),
        ("AgentActionEventPacket", 181),
        ("ChangeMobPropertyPacket", 182),
        ("LessonProgressPacket", 183),
        ("RequestAbilityPacket", 184),
        ("RequestPermissionsPacket", 185),
        ("ToastRequestPacket", 186),
        ("UpdateAbilitiesPacket", 187),
        ("UpdateAdventureSettingsPacket", 188),
        ("DeathInfoPacket", 189),
        ("EditorNetworkPacket", 190),
        ("FeatureRegistryPacket", 191),
        ("ServerStatsPacket", 192),
        ("RequestNetworkSettingsPacket", 193),
        ("GameTestRequestPacket", 194),
        ("GameTestResultsPacket", 195),
        ("UpdateClientInputLocksPacket", 196),
        ("CameraPresetsPacket", 198),
        ("UnlockedRecipesPacket", 199),
        ("CameraInstructionPacket", 300),
        ("CompressedBiomeDefinitionListPacket", 301),
        ("TrimDataPacket", 302),
        ("OpenSignPacket", 303),
        ("AgentAnimationPacket", 304),
        ("RefreshEntitlementsPacket", 305),
        ("PlayerToggleCrafterSlotRequestPacket", 306),
        ("SetPlayerInventoryOptionsPacket", 307),
        ("SetHudPacket", 308),
        ("AwardAchievementPacket", 309),
        ("ClientboundCloseFormPacket", 310),
        ("ServerboundLoadingScreenPacket", 312),
        ("JigsawStructureDataPacket", 313),
        ("CurrentStructureFeaturePacket", 314),
        ("ServerboundDiagnosticsPacket", 315),
        ("CameraAimAssistPacket", 316),
        ("ContainerRegistryCleanupPacket", 317),
        ("MovementEffectPacket", 318),
        ("SetMovementAuthorityPacket", 319),
        ("CameraAimAssistPresetsPacket", 320),
        ("ClientCameraAimAssistPacket", 321),
        ("ClientMovementPredictionSyncPacket", 322),
        ("UpdateClientOptionsPacket", 323),
        ("PlayerVideoCapturePacket", 324),
        ("PlayerUpdateEntityOverridesPacket", 325),
        ("PlayerLocationPacket", 326),
        ("ClientboundControlSchemeSetPacket", 327),
        ("DebugDrawerPacket", 328),
    ])
}


#[cfg(test)]
mod confidence_regression_tests {
    use super::{aggregate_class_field_candidates, guess_fallback_domain};
    use crate::ghidra_engine::GhidraDecompiledFunction;

    #[test]
    fn unknown_registry_identifiers_are_not_assumed_to_be_blocks() {
        assert_eq!(guess_fallback_domain("unrecognised_identifier_987"), None);
    }

    #[test]
    fn specific_item_name_signals_remain_classifiable() {
        assert_eq!(guess_fallback_domain("diamond_sword"), Some(2));
        assert_eq!(guess_fallback_domain("iron_pickaxe"), Some(2));
    }
    fn synthetic_decompiled_function(
        address: u64,
        class_name: &str,
        display_name: &str,
        field_accesses: Vec<crate::ghidra_engine::ThisFieldAccess>,
    ) -> GhidraDecompiledFunction {
        GhidraDecompiledFunction {
            role: "test".to_string(),
            mangled_symbol: format!("sub_{address:x}"),
            demangled_symbol: display_name.to_string(),
            class_associations: vec![class_name.to_string()],
            virtual_address: address,
            virtual_address_hex: format!("0x{address:x}"),
            file_offset_hex: None,
            size_bytes: 8,
            instruction_mode: "AArch64".to_string(),
            accessed_this_offsets: field_accesses.iter().map(|field| field.offset_hex.clone()).collect(),
            field_accesses,
            method_shape: None,
            pcode_instructions_analyzed: 2,
            pcode_analysis_scope: "test".to_string(),
            int_constants: Vec::new(),
            float_constants: Vec::new(),
            wire_operations: Vec::new(),
            called_functions: Vec::new(),
            referenced_strings: Vec::new(),
            pcode_op_count: 2,
            pcode_preview: Vec::new(),
            pseudocode: Vec::new(),
            disassembly: Vec::new(),
        }
    }

    fn synthetic_field_access(offset: u64, reads: usize, writes: usize, kind: &str) -> crate::ghidra_engine::ThisFieldAccess {
        crate::ghidra_engine::ThisFieldAccess {
            offset,
            offset_hex: format!("0x{offset:x}"),
            access_kind: kind.to_string(),
            layout_evidence: Vec::new(),
            read_count: reads,
            write_count: writes,
            read_widths: if reads > 0 { vec![4] } else { Vec::new() },
            write_widths: if writes > 0 { vec![4] } else { Vec::new() },
            read_sites_hex: Vec::new(),
            write_sites_hex: Vec::new(),
        }
    }

    #[test]
    fn class_field_aggregate_counts_distinct_methods_and_excludes_vptrs() {
        let functions = vec![
            synthetic_decompiled_function(
                0x1000, "Player", "Player::method_a",
                vec![synthetic_field_access(0x28, 1, 0, "field_candidate"),
                     synthetic_field_access(0, 1, 0, "vptr_candidate")],
            ),
            synthetic_decompiled_function(
                0x2000, "Player", "Player::method_b",
                vec![synthetic_field_access(0x28, 2, 1, "field_candidate")],
            ),
            // This duplicate address models the same function appearing in two report sections.
            synthetic_decompiled_function(
                0x2000, "Player", "Player::method_b",
                vec![synthetic_field_access(0x28, 2, 1, "field_candidate")],
            ),
            synthetic_decompiled_function(
                0x3000, "Player", "Player::method_c",
                vec![synthetic_field_access(0, 1, 0, "ambiguous_vptr_or_field")],
            ),
        ];

        let aggregate = aggregate_class_field_candidates(
            &[], &[], &[], &[], &[], &functions
        );
        assert_eq!(aggregate.len(), 1);
        assert_eq!(aggregate[0].class_name, "Player");
        assert_eq!(aggregate[0].offset, 0x28);
        assert_eq!(aggregate[0].read_count, 3);
        assert_eq!(aggregate[0].write_count, 1);
        assert_eq!(aggregate[0].observed_methods_count, 2);
        assert_eq!(aggregate[0].analysed_methods_count, 3);
        assert_eq!(aggregate[0].status, "candidate");
        assert_eq!(
            aggregate[0].analysis_scope,
            "decompiled_methods_only_not_complete_class_layout"
        );
    }

}
