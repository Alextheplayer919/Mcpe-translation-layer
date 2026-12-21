use std::collections::{BTreeMap, HashMap, HashSet};

use rayon::prelude::*;
use serde::Serialize;

use crate::elf_mapper::{demangle_type_name, MappedElf, EM_ARM};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum RttiKind {
    Class,
    SingleInheritance,
    VirtualMultiInheritance,
}

#[derive(Clone, Debug, Serialize)]
pub struct RecoveredRtti {
    pub rtti_vaddr: u64,
    pub raw_zts: String,
    pub class_name: String,
    pub kind: RttiKind,
    pub base_rtti_vaddrs: Vec<u64>,
    pub base_class_names: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RecoveredVtableSlot {
    pub slot_index: usize,
    pub slot_vaddr: u64,
    pub target_vaddr: u64,
    pub is_thumb: bool,
    pub is_pure_virtual: bool,
    pub symbol_name: Option<String>,
    pub demangled_name: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RecoveredVtable {
    pub class_name: String,
    pub raw_zts: String,
    pub vtable_header_vaddr: u64,
    pub address_point_vaddr: u64, // _ZTV + 2*ptr_size (what C++ constructors store in *this)
    pub rtti_vaddr: u64,
    pub offset_to_top: i64,
    pub base_classes: Vec<String>,
    pub ancestry_chain: Vec<String>,
    pub slots: Vec<RecoveredVtableSlot>,
}

pub struct RttiVtableDatabase {
    pub rtti_by_vaddr: BTreeMap<u64, RecoveredRtti>,
    /// All recovered vtables, including secondary tables for multiple-inheritance subobjects.
    pub all_vtables: Vec<RecoveredVtable>,
    /// Best primary (offset_to_top == 0) vtable per class for legacy/simple lookups.
    pub primary_vtables_by_class: BTreeMap<String, RecoveredVtable>,
    pub vtable_by_address_point: BTreeMap<u64, String>,
    /// Every class/slot association for a shared implementation; never collapse aliases to one arbitrary owner.
    pub method_owner_candidates: HashMap<u64, Vec<(String, usize)>>,
    /// Legacy single-owner view, populated only where an implementation has exactly one owner.
    pub method_owner_hints: HashMap<u64, (String, usize)>,
}

impl RttiVtableDatabase {
    pub fn recover(elf: &MappedElf) -> Self {
        let ptr_sz = elf.ptr_size();
        let data_ranges = elf.data_rel_ro_ranges();

        // Step 1: Parallel scan across .data.rel.ro / .data for candidate _ZTI structs:
        // [ +0: cxxabi_typeinfo_vptr, +ptr_sz: rodata_ptr_to_zts_cstr ]
        let candidate_rttis: Vec<(u64, String, String, Option<RttiKind>)> = data_ranges
            .par_iter()
            .flat_map(|&(sec_vaddr, _sec_off, sec_len)| {
                let mut local = Vec::new();
                let step = ptr_sz as usize;
                let count = sec_len / step;
                // Chunk in blocks of 8192 pointers for parallel throughput on 180 MB .so
                let chunk_ptrs = 8192usize;
                let num_chunks = (count + chunk_ptrs - 1) / chunk_ptrs;
                let chunk_results: Vec<Vec<(u64, String, String, Option<RttiKind>)>> = (0..num_chunks)
                    .into_par_iter()
                    .map(|ci| {
                        let mut found = Vec::new();
                        let start_idx = ci * chunk_ptrs;
                        let end_idx = ((ci + 1) * chunk_ptrs).min(count);
                        for idx in start_idx..end_idx {
                            let rtti_vaddr = sec_vaddr + (idx * step) as u64;
                            if rtti_vaddr + 2 * ptr_sz > sec_vaddr + sec_len as u64 {
                                break;
                            }
                            let explicit_kind = elf.relocation_symbol_at(rtti_vaddr).and_then(|(sym, _)| {
                                if sym.contains("17__class_type_info") {
                                    Some(RttiKind::Class)
                                } else if sym.contains("20__si_class_type_info") {
                                    Some(RttiKind::SingleInheritance)
                                } else if sym.contains("21__vmi_class_type_info") {
                                    Some(RttiKind::VirtualMultiInheritance)
                                } else {
                                    None
                                }
                            });

                            if explicit_kind.is_none() {
                                let vptr = elf.read_relocated_ptr(rtti_vaddr).unwrap_or(0);
                                if vptr == 0 || !elf.is_mapped_vaddr(vptr) {
                                    continue;
                                }
                            }

                            let name_ptr = match elf.read_relocated_ptr(rtti_vaddr + ptr_sz) {
                                Some(p) if p != 0 => p,
                                _ => continue,
                            };
                            let raw_zts = match elf.read_cstr_at_vaddr(name_ptr, 768) {
                                Some(s) if is_plausible_itanium_zts(&s) => s,
                                _ => continue,
                            };
                            if let Some(demangled_cls) = demangle_type_name(&raw_zts) {
                                found.push((rtti_vaddr, raw_zts, demangled_cls, explicit_kind));
                            }
                        }
                        found
                    })
                    .collect();
                for mut c in chunk_results {
                    local.append(&mut c);
                }
                local
            })
            .collect();

        let mut rtti_by_vaddr: BTreeMap<u64, RecoveredRtti> = BTreeMap::new();
        for (vaddr, raw_zts, class_name, explicit_kind) in candidate_rttis {
            rtti_by_vaddr.insert(
                vaddr,
                RecoveredRtti {
                    rtti_vaddr: vaddr,
                    raw_zts,
                    class_name,
                    kind: explicit_kind.unwrap_or(RttiKind::Class),
                    base_rtti_vaddrs: Vec::new(),
                    base_class_names: Vec::new(),
                },
            );
        }

        // Also seed from explicit _ZTI* symbols in .dynsym (covers 0.15.10 / partially unstripped builds)
        for sym in &elf.all_symbols {
            if sym.name.starts_with("_ZTI") && sym.vaddr != 0 && !rtti_by_vaddr.contains_key(&sym.vaddr) {
                let raw_zts = sym.name.trim_start_matches("_ZTI").to_string();
                if let Some(class_name) = demangle_type_name(&raw_zts) {
                    rtti_by_vaddr.insert(
                        sym.vaddr,
                        RecoveredRtti {
                            rtti_vaddr: sym.vaddr,
                            raw_zts,
                            class_name,
                            kind: RttiKind::Class,
                            base_rtti_vaddrs: Vec::new(),
                            base_class_names: Vec::new(),
                        },
                    );
                }
            }
        }

        let rtti_addrs: HashSet<u64> = rtti_by_vaddr.keys().copied().collect();
        let mut rtti_interior_slots: HashSet<u64> = HashSet::with_capacity(rtti_addrs.len() * 4);

        // Step 2: Resolve inheritance edges (__si_class_type_info and __vmi_class_type_info)
        let rtti_keys: Vec<u64> = rtti_by_vaddr.keys().copied().collect();
        let mut resolved_bases: HashMap<u64, (RttiKind, Vec<u64>)> = HashMap::with_capacity(rtti_keys.len());

        for &rtti_vaddr in &rtti_keys {
            rtti_interior_slots.insert(rtti_vaddr);
            rtti_interior_slots.insert(rtti_vaddr + ptr_sz);

            let preset_kind = rtti_by_vaddr[&rtti_vaddr].kind.clone();
            let third_slot = rtti_vaddr + 2 * ptr_sz;

            if preset_kind == RttiKind::SingleInheritance {
                if let Some(base_ptr) = elf.read_relocated_ptr(third_slot) {
                    if rtti_addrs.contains(&base_ptr) && base_ptr != rtti_vaddr {
                        rtti_interior_slots.insert(third_slot);
                        resolved_bases.insert(rtti_vaddr, (RttiKind::SingleInheritance, vec![base_ptr]));
                        continue;
                    }
                }
            } else if preset_kind == RttiKind::VirtualMultiInheritance {
                if let Some(bases) = try_parse_vmi_bases(elf, rtti_vaddr, ptr_sz, &rtti_addrs, &mut rtti_interior_slots)
                {
                    resolved_bases.insert(rtti_vaddr, (RttiKind::VirtualMultiInheritance, bases));
                    continue;
                }
            } else {
                // Auto-detect SI vs VMI vs root Class structurally!
                if let Some(base_ptr) = elf.read_relocated_ptr(third_slot) {
                    if rtti_addrs.contains(&base_ptr) && base_ptr != rtti_vaddr {
                        rtti_interior_slots.insert(third_slot);
                        resolved_bases.insert(rtti_vaddr, (RttiKind::SingleInheritance, vec![base_ptr]));
                        continue;
                    }
                }
                if let Some(bases) = try_parse_vmi_bases(elf, rtti_vaddr, ptr_sz, &rtti_addrs, &mut rtti_interior_slots)
                {
                    resolved_bases.insert(rtti_vaddr, (RttiKind::VirtualMultiInheritance, bases));
                    continue;
                }
            }
        }

        let name_snapshot: HashMap<u64, String> = rtti_by_vaddr
            .iter()
            .map(|(&k, v)| (k, v.class_name.clone()))
            .collect();

        for (rtti_vaddr, (kind, base_vaddrs)) in resolved_bases {
            if let Some(entry) = rtti_by_vaddr.get_mut(&rtti_vaddr) {
                entry.kind = kind;
                entry.base_class_names = base_vaddrs
                    .iter()
                    .filter_map(|b| name_snapshot.get(b).cloned())
                    .collect();
                entry.base_rtti_vaddrs = base_vaddrs;
            }
        }

        // Step 3: Scan .data.rel.ro / .data for vtables:
        // [ vtable_header_vaddr: offset_to_top (0 for primary), +ptr_sz: rtti_ptr, +2*ptr_sz: slot[0], ... ]
        let mut all_vtables: Vec<RecoveredVtable> = Vec::new();
        let mut primary_vtables_by_class: BTreeMap<String, RecoveredVtable> = BTreeMap::new();
        let mut vtable_by_address_point: BTreeMap<u64, String> = BTreeMap::new();

        for &(sec_vaddr, _sec_off, sec_len) in &data_ranges {
            let step = ptr_sz as usize;
            let count = sec_len / step;
            let mut idx = 1usize;
            while idx + 1 < count {
                let rtti_slot_vaddr = sec_vaddr + (idx * step) as u64;
                if rtti_interior_slots.contains(&rtti_slot_vaddr) {
                    idx += 1;
                    continue;
                }
                let rtti_ptr = match elf.read_relocated_ptr(rtti_slot_vaddr) {
                    Some(p) if rtti_addrs.contains(&p) => p,
                    _ => {
                        idx += 1;
                        continue;
                    }
                };

                let header_vaddr = rtti_slot_vaddr - ptr_sz;
                let raw_top = elf.read_raw_ptr_at_vaddr(header_vaddr).unwrap_or(0);
                let offset_to_top = if elf.is_64bit {
                    raw_top as i64
                } else {
                    (raw_top as u32 as i32) as i64
                };

                // Valid primary vtable has offset_to_top == 0; secondary MI vtables have small negative offset
                if offset_to_top > 0 || offset_to_top < -0x10_0000 {
                    idx += 1;
                    continue;
                }

                let address_point = rtti_slot_vaddr + ptr_sz;
                let mut slots = Vec::new();
                let mut slot_idx = 0usize;
                let max_slots = 512usize;

                while slot_idx < max_slots && (idx + 1 + slot_idx) < count {
                    let slot_vaddr = address_point + (slot_idx as u64) * ptr_sz;
                    if rtti_interior_slots.contains(&slot_vaddr) {
                        break;
                    }
                    // Stop if the next slot looks like the next vtable's rtti_ptr with a plausible offset_to_top
                    if slot_idx > 0 && idx + 1 + slot_idx + 1 < count {
                        let next_vaddr = slot_vaddr + ptr_sz;
                        if !rtti_interior_slots.contains(&next_vaddr) {
                            if let Some(next_ptr) = elf.read_relocated_ptr(next_vaddr) {
                                if rtti_addrs.contains(&next_ptr) {
                                    let maybe_top = if elf.is_64bit {
                                        elf.read_raw_ptr_at_vaddr(slot_vaddr).unwrap_or(1) as i64
                                    } else {
                                        (elf.read_raw_ptr_at_vaddr(slot_vaddr).unwrap_or(1) as u32 as i32) as i64
                                    };
                                    if maybe_top <= 0 && maybe_top >= -0x10_0000 {
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    let reloc_sym = elf.relocation_symbol_at(slot_vaddr);
                    let is_pure = reloc_sym
                        .map(|(s, _)| s.contains("__cxa_pure_virtual") || s.contains("__cxa_deleted_virtual"))
                        .unwrap_or(false);

                    let raw_target = elf.read_relocated_ptr(slot_vaddr).unwrap_or(0);
                    let is_thumb = elf.machine == EM_ARM && (raw_target & 1) != 0;
                    let target_vaddr = if is_thumb { raw_target & !1 } else { raw_target };

                    if !is_pure && (target_vaddr == 0 || !elf.is_executable_vaddr(target_vaddr)) {
                        break;
                    }

                    let (symbol_name, demangled_name) = if is_pure {
                        (
                            Some("__cxa_pure_virtual".to_string()),
                            Some("__cxa_pure_virtual".to_string()),
                        )
                    } else if let Some(&sym_i) = elf.symbol_by_vaddr.get(&target_vaddr) {
                        let s = &elf.all_symbols[sym_i];
                        (Some(s.name.clone()), Some(s.demangled.clone()))
                    } else if let Some((s, _)) = reloc_sym {
                        (Some(s.to_string()), Some(crate::elf_mapper::demangle_symbol(s)))
                    } else {
                        (None, None)
                    };

                    slots.push(RecoveredVtableSlot {
                        slot_index: slot_idx,
                        slot_vaddr,
                        target_vaddr,
                        is_thumb,
                        is_pure_virtual: is_pure,
                        symbol_name,
                        demangled_name,
                    });
                    slot_idx += 1;
                }

                if !slots.is_empty() {
                    if let Some(rtti) = rtti_by_vaddr.get(&rtti_ptr) {
                        let ancestry = build_ancestry_chain(rtti_ptr, &rtti_by_vaddr);
                        vtable_by_address_point.insert(address_point, rtti.class_name.clone());
                        let recovered = RecoveredVtable {
                            class_name: rtti.class_name.clone(),
                            raw_zts: rtti.raw_zts.clone(),
                            vtable_header_vaddr: header_vaddr,
                            address_point_vaddr: address_point,
                            rtti_vaddr: rtti_ptr,
                            offset_to_top,
                            base_classes: rtti.base_class_names.clone(),
                            ancestry_chain: ancestry,
                            slots,
                        };
                        // Keep every address point. Secondary vtables describe distinct base
                        // subobjects and can contain useful overrides/this-adjusting thunks.
                        all_vtables.push(recovered.clone());
                        if offset_to_top == 0 {
                            let replace = primary_vtables_by_class
                                .get(&rtti.class_name)
                                .map(|existing| recovered.slots.len() > existing.slots.len())
                                .unwrap_or(true);
                            if replace {
                                primary_vtables_by_class.insert(rtti.class_name.clone(), recovered);
                            }
                        }
                    }
                    idx += 1 + slot_idx;
                    continue;
                }
                idx += 1;
            }
        }

        // Step 4: Fallback for unstripped _ZTV* symbols whose RTTI pointer was 0 (-fno-rtti builds)
        for sym in &elf.all_symbols {
            if sym.name.starts_with("_ZTV") && sym.vaddr != 0 {
                let raw_zts = sym.name.trim_start_matches("_ZTV").to_string();
                let Some(class_name) = demangle_type_name(&raw_zts) else {
                    continue;
                };
                if primary_vtables_by_class.contains_key(&class_name) {
                    continue;
                }
                let address_point = sym.vaddr + 2 * ptr_sz;
                let max_slots = if sym.size > 2 * ptr_sz {
                    ((sym.size - 2 * ptr_sz) / ptr_sz) as usize
                } else {
                    64
                }
                .min(256);
                let mut slots = Vec::new();
                for slot_idx in 0..max_slots {
                    let slot_vaddr = address_point + (slot_idx as u64) * ptr_sz;
                    let reloc_sym = elf.relocation_symbol_at(slot_vaddr);
                    let is_pure = reloc_sym
                        .map(|(s, _)| s.contains("__cxa_pure_virtual"))
                        .unwrap_or(false);
                    let raw_target = elf.read_relocated_ptr(slot_vaddr).unwrap_or(0);
                    let is_thumb = elf.machine == EM_ARM && (raw_target & 1) != 0;
                    let target_vaddr = if is_thumb { raw_target & !1 } else { raw_target };
                    if !is_pure && (target_vaddr == 0 || !elf.is_executable_vaddr(target_vaddr)) {
                        break;
                    }
                    let (symbol_name, demangled_name) = if is_pure {
                        (
                            Some("__cxa_pure_virtual".to_string()),
                            Some("__cxa_pure_virtual".to_string()),
                        )
                    } else if let Some(&sym_i) = elf.symbol_by_vaddr.get(&target_vaddr) {
                        let s = &elf.all_symbols[sym_i];
                        (Some(s.name.clone()), Some(s.demangled.clone()))
                    } else {
                        (None, None)
                    };
                    slots.push(RecoveredVtableSlot {
                        slot_index: slot_idx,
                        slot_vaddr,
                        target_vaddr,
                        is_thumb,
                        is_pure_virtual: is_pure,
                        symbol_name,
                        demangled_name,
                    });
                }
                if !slots.is_empty() {
                    vtable_by_address_point.insert(address_point, class_name.clone());
                    let recovered = RecoveredVtable {
                        class_name: class_name.clone(),
                        raw_zts,
                        vtable_header_vaddr: sym.vaddr,
                        address_point_vaddr: address_point,
                        rtti_vaddr: elf.read_relocated_ptr(sym.vaddr + ptr_sz).unwrap_or(0),
                        offset_to_top: 0,
                        base_classes: Vec::new(),
                        ancestry_chain: vec![class_name.clone()],
                        slots,
                    };
                    all_vtables.push(recovered.clone());
                    primary_vtables_by_class.insert(class_name, recovered);
                }
            }
        }

        // Step 5: Attribute virtual method entry addresses to the MOST-BASE class that introduces them!
        // By sorting vtables from shallowest ancestry to deepest ancestry, the root/base class claims
        // shared inherited methods (like `Packet::checkSize`), while overrides in derived classes
        // (`StartGamePacket::_read`) have unique addresses claimed directly by `StartGamePacket`!
        let mut ordered_vtables: Vec<&RecoveredVtable> = primary_vtables_by_class.values().collect();
        ordered_vtables.sort_by_key(|vt| (vt.ancestry_chain.len(), vt.class_name.len()));

        let method_owner_candidates = collect_method_owner_candidates(ordered_vtables);
        let method_owner_hints = method_owner_candidates
            .iter()
            .filter_map(|(&addr, owners)| {
                (owners.len() == 1).then(|| (addr, owners[0].clone()))
            })
            .collect();

        RttiVtableDatabase {
            rtti_by_vaddr,
            all_vtables,
            primary_vtables_by_class,
            vtable_by_address_point,
            method_owner_candidates,
            method_owner_hints,
        }
    }

    pub fn inherits_from(&self, vt: &RecoveredVtable, ancestor_name: &str) -> bool {
        vt.ancestry_chain
            .iter()
            .any(|c| c == ancestor_name || c.ends_with(&format!("::{ancestor_name}")))
    }
}

fn try_parse_vmi_bases(
    elf: &MappedElf,
    rtti_vaddr: u64,
    ptr_sz: u64,
    rtti_addrs: &HashSet<u64>,
    rtti_interior_slots: &mut HashSet<u64>,
) -> Option<Vec<u64>> {
    let header_off = rtti_vaddr + 2 * ptr_sz;
    let flags = elf.read_u32_at_vaddr(header_off)?;
    let base_count = elf.read_u32_at_vaddr(header_off + 4)?;
    if flags > 0x0f || base_count == 0 || base_count > 16 {
        return None;
    }
    let array_start = header_off + 8;
    let entry_stride = 2 * ptr_sz;
    let mut bases = Vec::with_capacity(base_count as usize);
    for i in 0..(base_count as usize) {
        let base_slot = array_start + (i as u64) * entry_stride;
        let base_ptr = elf.read_relocated_ptr(base_slot)?;
        if !rtti_addrs.contains(&base_ptr) || base_ptr == rtti_vaddr {
            return None;
        }
        bases.push(base_ptr);
    }
    rtti_interior_slots.insert(header_off);
    for i in 0..(base_count as usize) {
        let base_slot = array_start + (i as u64) * entry_stride;
        rtti_interior_slots.insert(base_slot);
        rtti_interior_slots.insert(base_slot + ptr_sz);
    }
    Some(bases)
}

fn build_ancestry_chain(start_rtti: u64, map: &BTreeMap<u64, RecoveredRtti>) -> Vec<String> {
    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    let mut stack = vec![start_rtti];
    while let Some(cur) = stack.pop() {
        if !visited.insert(cur) {
            continue;
        }
        if let Some(info) = map.get(&cur) {
            chain.push(info.class_name.clone());
            for &b in info.base_rtti_vaddrs.iter().rev() {
                stack.push(b);
            }
        }
    }
    chain
}

fn is_plausible_itanium_zts(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 2 || bytes.len() > 768 {
        return false;
    }
    let first = bytes[0];
    let starts_ok = first.is_ascii_digit() && first != b'0'
        || (first == b'N' && bytes.last() == Some(&b'E'))
        || s.starts_with("St");
    if !starts_ok {
        return false;
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
    {
        return false;
    }
    if first.is_ascii_digit() {
        // Verify leading decimal length doesn't exceed remaining string length
        let mut idx = 0usize;
        let mut len_val = 0usize;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            len_val = len_val.saturating_mul(10).saturating_add((bytes[idx] - b'0') as usize);
            idx += 1;
            if len_val > bytes.len() {
                return false;
            }
        }
        if len_val == 0 || idx + len_val > bytes.len() {
            return false;
        }
    }
    true
}


/// Preserve every vtable class/slot association for a concrete implementation address.
/// Shared base-class implementations intentionally keep multiple owners.
fn collect_method_owner_candidates<'a>(
    vtables: impl IntoIterator<Item = &'a RecoveredVtable>,
) -> HashMap<u64, Vec<(String, usize)>> {
    let mut candidates: HashMap<u64, Vec<(String, usize)>> = HashMap::new();
    for vt in vtables {
        for slot in &vt.slots {
            if slot.is_pure_virtual || slot.target_vaddr == 0 {
                continue;
            }
            let owners = candidates.entry(slot.target_vaddr).or_default();
            let association = (vt.class_name.clone(), slot.slot_index);
            if !owners.contains(&association) {
                owners.push(association);
            }
        }
    }
    candidates
}

#[cfg(test)]
mod method_owner_candidate_tests {
    use super::{collect_method_owner_candidates, RecoveredVtable, RecoveredVtableSlot};

    fn vtable(class_name: &str, target: u64, slot_index: usize) -> RecoveredVtable {
        RecoveredVtable {
            class_name: class_name.to_string(),
            raw_zts: String::new(),
            vtable_header_vaddr: 0,
            address_point_vaddr: 0,
            rtti_vaddr: 0,
            offset_to_top: 0,
            base_classes: Vec::new(),
            ancestry_chain: vec![class_name.to_string()],
            slots: vec![RecoveredVtableSlot {
                slot_index,
                slot_vaddr: 0,
                target_vaddr: target,
                is_thumb: false,
                is_pure_virtual: false,
                symbol_name: None,
                demangled_name: None,
            }],
        }
    }

    #[test]
    fn shared_implementation_keeps_all_class_associations() {
        let base = vtable("Base", 0x1234, 3);
        let derived = vtable("Derived", 0x1234, 3);
        let candidates = collect_method_owner_candidates([&base, &derived]);
        let owners = candidates.get(&0x1234).expect("candidate owners");
        assert_eq!(owners.len(), 2);
        assert!(owners.contains(&("Base".to_string(), 3)));
        assert!(owners.contains(&("Derived".to_string(), 3)));
    }

    #[test]
    fn pure_virtual_and_null_targets_are_not_function_candidates() {
        let mut pure = vtable("Abstract", 0x2222, 0);
        pure.slots[0].is_pure_virtual = true;
        let null = vtable("Null", 0, 1);
        let candidates = collect_method_owner_candidates([&pure, &null]);
        assert!(candidates.is_empty());
    }
}
