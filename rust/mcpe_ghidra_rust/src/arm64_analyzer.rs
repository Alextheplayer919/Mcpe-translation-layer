use std::collections::{BTreeMap, BTreeSet, HashMap};

use rayon::prelude::*;
use serde::Serialize;

use crate::elf_mapper::{read_u32_le, MappedElf, EM_AARCH64};
use crate::rtti_vtables::RttiVtableDatabase;

#[derive(Clone, Debug, Default, Serialize)]
pub struct AArch64FunctionFacts {
    pub entry_vaddr: u64,
    pub size_bytes: u64,
    pub called_targets: Vec<(u64, u64)>, // (call_site_vaddr, callee_vaddr)
    pub string_refs: Vec<(u64, u64, String)>, // (insn_vaddr, rodata_vaddr, text)
    pub data_refs: Vec<(u64, u64)>, // (insn_vaddr, target_vaddr)
    pub this_offsets: Vec<u64>,
    pub int_constants: Vec<i64>,
    pub float_constants: Vec<f32>,
}

pub struct AArch64XrefIndex {
    pub function_starts: Vec<u64>,
    pub string_xrefs: HashMap<u64, Vec<u64>>, // rodata_str_vaddr -> [code_insn_vaddr]
    pub vtable_xrefs: HashMap<u64, Vec<u64>>, // vtable_address_point -> [code_insn_vaddr]
    pub callee_call_counts: HashMap<u64, u32>, // callee_vaddr -> total BL count
    pub interesting_strings: BTreeMap<u64, String>, // rodata_str_vaddr -> string
}

impl AArch64XrefIndex {
    pub fn build(elf: &MappedElf, rtti_db: &RttiVtableDatabase) -> Self {
        // 1. Scan .rodata for Minecraft / Cereal / Protocol / Attribute strings
        let ro_ranges = elf.rodata_ranges();
        let interesting_vecs: Vec<Vec<(u64, String)>> = ro_ranges
            .par_iter()
            .map(|&(sec_vaddr, sec_off, sec_len)| {
                let data = &elf.bytes()[sec_off..sec_off + sec_len];
                let mut found = Vec::new();
                let mut i = 0usize;
                while i < data.len() {
                    if data[i] == 0 {
                        i += 1;
                        continue;
                    }
                    let start = i;
                    while i < data.len() && data[i] != 0 && (i - start) < 512 {
                        i += 1;
                    }
                    let len = i - start;
                    if i < data.len() && data[i] == 0 && (3..512).contains(&len) {
                        let raw = &data[start..i];
                        if raw.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                            if let Ok(s) = std::str::from_utf8(raw) {
                                if is_interesting_bedrock_string(s) {
                                    found.push((sec_vaddr + start as u64, s.to_string()));
                                }
                            }
                        }
                    }
                    while i < data.len() && data[i] != 0 {
                        i += 1;
                    }
                    i += 1;
                }
                found
            })
            .collect();

        let mut interesting_strings = BTreeMap::new();
        for vec in interesting_vecs {
            for (addr, s) in vec {
                interesting_strings.insert(addr, s);
            }
        }

        if elf.machine != EM_AARCH64 {
            let mut fn_starts: BTreeSet<u64> = elf.eh_frame_funcs.iter().map(|f| f.start).collect();
            for sym in &elf.all_symbols {
                if sym.st_type == 2 && sym.vaddr != 0 {
                    fn_starts.insert(sym.vaddr);
                }
            }
            for vt in rtti_db.primary_vtables_by_class.values() {
                for slot in &vt.slots {
                    if !slot.is_pure_virtual && slot.target_vaddr != 0 {
                        fn_starts.insert(slot.target_vaddr);
                    }
                }
            }
            return AArch64XrefIndex {
                function_starts: fn_starts.into_iter().collect(),
                string_xrefs: HashMap::new(),
                vtable_xrefs: HashMap::new(),
                callee_call_counts: HashMap::new(),
                interesting_strings,
            };
        }

        // 2. Parallel scan of .text in 256 KB chunks for AArch64 xrefs, calls, and prologues
        let exec_ranges = elf.executable_ranges();
        let chunk_bytes = 256 * 1024usize;
        let mut work_chunks: Vec<(u64, usize, usize)> = Vec::new();
        for (sec_vaddr, sec_off, sec_len) in exec_ranges {
            let mut off = 0usize;
            while off < sec_len {
                let len = (sec_len - off).min(chunk_bytes);
                work_chunks.push((sec_vaddr + off as u64, sec_off + off, len));
                off += len;
            }
        }

        #[derive(Default)]
        struct ChunkScan {
            prologues: Vec<u64>,
            calls: Vec<u64>,
            str_refs: Vec<(u64, u64)>, // (target_str, code_pc)
            vt_refs: Vec<(u64, u64)>,  // (vtable_addr_point, code_pc)
        }

        let scanned: Vec<ChunkScan> = work_chunks
            .par_iter()
            .map(|&(base_vaddr, base_off, len)| {
                let slice = &elf.bytes()[base_off..base_off + len];
                let mut out = ChunkScan::default();
                let mut reg_page: [Option<u64>; 32] = [None; 32];
                let mut reg_val: [Option<u64>; 32] = [None; 32];
                let mut prev_was_ret_or_b = true;

                let n_insns = slice.len() / 4;
                for idx in 0..n_insns {
                    let pc = base_vaddr + (idx * 4) as u64;
                    let insn = read_u32_le(slice, idx * 4).unwrap_or(0);

                    // Detect function prologues: PACIASP, PACIBSP, BTI c, or STP x29, x30, [sp, #-imm]!
                    if insn == 0xd503_233f || insn == 0xd503_237f {
                        out.prologues.push(pc);
                        reg_page = [None; 32];
                        reg_val = [None; 32];
                    } else if insn == 0xd503_245f && prev_was_ret_or_b {
                        out.prologues.push(pc);
                        reg_page = [None; 32];
                        reg_val = [None; 32];
                    } else if prev_was_ret_or_b && is_aarch64_prologue_stp_or_sub_sp(insn) {
                        out.prologues.push(pc);
                        reg_page = [None; 32];
                        reg_val = [None; 32];
                    }

                    prev_was_ret_or_b = is_aarch64_unconditional_terminator(insn);

                    // BL imm26
                    if (insn & 0xfc00_0000) == 0x9400_0000 {
                        let target = decode_b_bl_target(pc, insn);
                        out.calls.push(target);
                        // Caller-saved x0..x18 clobbered across call
                        for r in 0..=18 {
                            reg_page[r] = None;
                            reg_val[r] = None;
                        }
                        continue;
                    }

                    // B imm26
                    if (insn & 0xfc00_0000) == 0x1400_0000 {
                        reg_page = [None; 32];
                        reg_val = [None; 32];
                        continue;
                    }

                    // ADRP Xd, page
                    if (insn & 0x9f00_0000) == 0x9000_0000 {
                        let rd = (insn & 0x1f) as usize;
                        if rd < 31 {
                            reg_page[rd] = Some(decode_adrp_page(pc, insn));
                            reg_val[rd] = None;
                        }
                        continue;
                    }

                    // ADR Xd, addr
                    if (insn & 0x9f00_0000) == 0x1000_0000 {
                        let rd = (insn & 0x1f) as usize;
                        let target = decode_adr_addr(pc, insn);
                        if rd < 31 {
                            reg_page[rd] = None;
                            reg_val[rd] = Some(target);
                        }
                        record_target_xref(target, pc, &interesting_strings, rtti_db, &mut out.str_refs, &mut out.vt_refs);
                        continue;
                    }

                    // ADD Xd, Xn, #imm12 (64-bit, shift 0 or 12)
                    if (insn & 0xff00_0000) == 0x9100_0000 {
                        let rd = (insn & 0x1f) as usize;
                        let rn = ((insn >> 5) & 0x1f) as usize;
                        let sh = ((insn >> 22) & 0x3) as u32;
                        let imm12 = ((insn >> 10) & 0xfff) as u64;
                        let addend = if sh == 1 { imm12 << 12 } else if sh == 0 { imm12 } else { u64::MAX };
                        if addend != u64::MAX {
                            let base = reg_val.get(rn).copied().flatten().or_else(|| reg_page.get(rn).copied().flatten());
                            if let Some(b) = base {
                                let target = b.wrapping_add(addend);
                                if rd < 31 {
                                    reg_page[rd] = None;
                                    reg_val[rd] = Some(target);
                                }
                                record_target_xref(
                                    target,
                                    pc,
                                    &interesting_strings,
                                    rtti_db,
                                    &mut out.str_refs,
                                    &mut out.vt_refs,
                                );
                                continue;
                            }
                        }
                        if rd < 31 {
                            reg_page[rd] = None;
                            reg_val[rd] = None;
                        }
                        continue;
                    }

                    // LDR Xt, [Xn, #imm12*8] (64-bit unsigned offset, including GOT loads)
                    if (insn & 0xffc0_0000) == 0xf940_0000 {
                        let rt = (insn & 0x1f) as usize;
                        let rn = ((insn >> 5) & 0x1f) as usize;
                        let imm12 = (((insn >> 10) & 0xfff) as u64) * 8;
                        if let Some(page) = reg_page.get(rn).copied().flatten() {
                            let slot_addr = page.wrapping_add(imm12);
                            let deref = elf.read_relocated_ptr(slot_addr);
                            if rt < 31 {
                                reg_page[rt] = None;
                                reg_val[rt] = deref;
                            }
                            if let Some(d) = deref {
                                record_target_xref(
                                    d,
                                    pc,
                                    &interesting_strings,
                                    rtti_db,
                                    &mut out.str_refs,
                                    &mut out.vt_refs,
                                );
                                // Also check d + 16 (common _ZTV -> address_point when GOT points to _ZTV)
                                if rtti_db.vtable_by_address_point.contains_key(&(d.wrapping_add(16))) {
                                    out.vt_refs.push((d.wrapping_add(16), pc));
                                }
                            }
                            continue;
                        }
                        if rt < 31 {
                            reg_page[rt] = None;
                            reg_val[rt] = None;
                        }
                    }
                }
                out
            })
            .collect();

        let mut fn_starts: BTreeSet<u64> = elf.eh_frame_funcs.iter().map(|f| f.start).collect();
        for sym in &elf.all_symbols {
            if sym.st_type == 2 && sym.vaddr != 0 {
                fn_starts.insert(sym.vaddr);
            }
        }
        for vt in rtti_db.primary_vtables_by_class.values() {
            for slot in &vt.slots {
                if !slot.is_pure_virtual && slot.target_vaddr != 0 {
                    fn_starts.insert(slot.target_vaddr);
                }
            }
        }

        let mut string_xrefs: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut vtable_xrefs: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut callee_call_counts: HashMap<u64, u32> = HashMap::new();

        for chunk in scanned {
            for p in chunk.prologues {
                fn_starts.insert(p);
            }
            for c in chunk.calls {
                if elf.is_executable_vaddr(c) {
                    fn_starts.insert(c);
                    *callee_call_counts.entry(c).or_insert(0) += 1;
                }
            }
            for (s_addr, pc) in chunk.str_refs {
                let list = string_xrefs.entry(s_addr).or_default();
                if list.len() < 128 {
                    list.push(pc);
                }
            }
            for (vt_addr, pc) in chunk.vt_refs {
                let list = vtable_xrefs.entry(vt_addr).or_default();
                if list.len() < 64 {
                    list.push(pc);
                }
            }
        }

        AArch64XrefIndex {
            function_starts: fn_starts.into_iter().collect(),
            string_xrefs,
            vtable_xrefs,
            callee_call_counts,
            interesting_strings,
        }
    }

    pub fn containing_function_start(&self, insn_vaddr: u64, elf: &MappedElf) -> Option<u64> {
        if let Some(eh) = elf.containing_eh_frame_function(insn_vaddr) {
            return Some(eh.start);
        }
        let idx = self.function_starts.partition_point(|&start| start <= insn_vaddr);
        if idx == 0 {
            return None;
        }
        let candidate = self.function_starts[idx - 1];
        if insn_vaddr.saturating_sub(candidate) <= 128 * 1024 {
            Some(candidate)
        } else {
            None
        }
    }

    pub fn estimate_function_size(&self, start_vaddr: u64, elf: &MappedElf) -> u64 {
        if let Some(sz) = elf.eh_frame_function_size(start_vaddr) {
            return sz.clamp(4, 256 * 1024);
        }
        if let Some(&sym_i) = elf.symbol_by_vaddr.get(&start_vaddr) {
            let sz = elf.all_symbols[sym_i].size;
            if sz > 0 {
                return sz.clamp(4, 256 * 1024);
            }
        }
        let idx = self.function_starts.partition_point(|&s| s <= start_vaddr);
        if let Some(&next_start) = self.function_starts.get(idx) {
            let diff = next_start.saturating_sub(start_vaddr);
            if diff >= 4 && diff <= 64 * 1024 {
                return diff;
            }
        }
        512
    }
}

/// Evaluates `virtual MinecraftPacketIds Packet::getId() const` on AArch64 (`mov w0, #id; ret` / `orr w0, wzr, #imm`).
pub fn eval_aarch64_get_id(elf: &MappedElf, fn_vaddr: u64) -> Option<i32> {
    if elf.machine != EM_AARCH64 {
        return None;
    }
    let mut regs = [0u64; 32];
    let mut known = [false; 32];
    let mut cur_pc = fn_vaddr;
    let mut hops = 0usize;

    for _step in 0..24 {
        let insn = elf.read_u32_at_vaddr(cur_pc)?;
        // Unconditional B (single tail-jump hop)
        if (insn & 0xfc00_0000) == 0x1400_0000 && hops < 2 {
            cur_pc = decode_b_bl_target(cur_pc, insn);
            hops += 1;
            continue;
        }
        // RET / RETAA / RETAB
        if is_aarch64_return(insn) {
            if known[0] {
                return Some(regs[0] as u32 as i32);
            }
            return None;
        }
        // Skip BTI / PACIASP / AUTIASP / NOP
        if (insn & 0xffff_f01f) == 0xd503_201f {
            cur_pc += 4;
            continue;
        }
        // MOVZ Wd/Xd, #imm16, LSL #(hw*16)
        if (insn & 0x7f80_0000) == 0x5280_0000 {
            let is64 = (insn >> 31) != 0;
            let rd = (insn & 0x1f) as usize;
            let hw = ((insn >> 21) & 0x3) * 16;
            let imm16 = ((insn >> 5) & 0xffff) as u64;
            if rd < 31 && (is64 || hw < 32) {
                let val = imm16 << hw;
                regs[rd] = if is64 { val } else { val & 0xffff_ffff };
                known[rd] = true;
            }
            cur_pc += 4;
            continue;
        }
        // MOVN Wd/Xd, #imm16, LSL #(hw*16)
        if (insn & 0x7f80_0000) == 0x1280_0000 {
            let is64 = (insn >> 31) != 0;
            let rd = (insn & 0x1f) as usize;
            let hw = ((insn >> 21) & 0x3) * 16;
            let imm16 = ((insn >> 5) & 0xffff) as u64;
            if rd < 31 && (is64 || hw < 32) {
                let val = !(imm16 << hw);
                regs[rd] = if is64 { val } else { val & 0xffff_ffff };
                known[rd] = true;
            }
            cur_pc += 4;
            continue;
        }
        // MOVK Wd/Xd, #imm16, LSL #(hw*16)
        if (insn & 0x7f80_0000) == 0x7280_0000 {
            let is64 = (insn >> 31) != 0;
            let rd = (insn & 0x1f) as usize;
            let hw = ((insn >> 21) & 0x3) * 16;
            let imm16 = ((insn >> 5) & 0xffff) as u64;
            if rd < 31 && known[rd] && (is64 || hw < 32) {
                let mask = !(0xffffu64 << hw);
                let val = (regs[rd] & mask) | (imm16 << hw);
                regs[rd] = if is64 { val } else { val & 0xffff_ffff };
            }
            cur_pc += 4;
            continue;
        }
        // ORR Wd/Xd, WZR/XZR, #bitmask_imm (Clang's `mov w0, #1`, `mov w0, #2`, `mov w0, #3`, etc.)
        if (insn & 0x7f80_0000) == 0x3200_0000 {
            let sf = (insn >> 31) & 1;
            let n = (insn >> 22) & 1;
            let immr = (insn >> 16) & 0x3f;
            let imms = (insn >> 10) & 0x3f;
            let rn = ((insn >> 5) & 0x1f) as usize;
            let rd = (insn & 0x1f) as usize;
            if let Some(bmask) = decode_aarch64_bitmask_imm(sf, n, imms, immr) {
                let base = if rn == 31 { 0 } else if known[rn] { regs[rn] } else { cur_pc += 4; continue; };
                if rd < 31 {
                    let v = base | bmask;
                    regs[rd] = if sf == 1 { v } else { v & 0xffff_ffff };
                    known[rd] = true;
                }
            }
            cur_pc += 4;
            continue;
        }
        // ORR Wd/Xd, WZR/XZR, Wm/Xm (`mov w0, wzr` -> 0!)
        if (insn & 0x7fe0_ffe0) == 0x2a00_03e0 {
            let rd = (insn & 0x1f) as usize;
            let rm = ((insn >> 16) & 0x1f) as usize;
            if rd < 31 {
                if rm == 31 {
                    regs[rd] = 0;
                    known[rd] = true;
                } else if known[rm] {
                    regs[rd] = regs[rm];
                    known[rd] = true;
                }
            }
            cur_pc += 4;
            continue;
        }
        cur_pc += 4;
    }
    None
}

/// Evaluates `Packet::getName() const` on AArch64 (`std::string_view` in `x0/x1` OR `std::string` via `x8`/`x1`).
pub fn eval_aarch64_get_name(elf: &MappedElf, fn_vaddr: u64) -> Option<String> {
    if elf.machine != EM_AARCH64 {
        return None;
    }
    let mut reg_addr: [Option<u64>; 32] = [None; 32];
    let mut candidate_strings: Vec<String> = Vec::new();
    let mut cur_pc = fn_vaddr;

    for _step in 0..32 {
        let Some(insn) = elf.read_u32_at_vaddr(cur_pc) else {
            break;
        };
        if is_aarch64_return(insn) {
            if let Some(a0) = reg_addr[0] {
                if let Some(s) = elf.read_cstr_at_vaddr(a0, 160) {
                    if is_plausible_packet_name_str(&s) {
                        return Some(s);
                    }
                }
            }
            if let Some(a1) = reg_addr[1] {
                if let Some(s) = elf.read_cstr_at_vaddr(a1, 160) {
                    if is_plausible_packet_name_str(&s) {
                        return Some(s);
                    }
                }
            }
            break;
        }
        if (insn & 0x9f00_0000) == 0x9000_0000 {
            let rd = (insn & 0x1f) as usize;
            if rd < 31 {
                reg_addr[rd] = Some(decode_adrp_page(cur_pc, insn));
            }
        } else if (insn & 0x9f00_0000) == 0x1000_0000 {
            let rd = (insn & 0x1f) as usize;
            let addr = decode_adr_addr(cur_pc, insn);
            if rd < 31 {
                reg_addr[rd] = Some(addr);
            }
            if let Some(s) = elf.read_cstr_at_vaddr(addr, 160) {
                if is_plausible_packet_name_str(&s) {
                    candidate_strings.push(s);
                }
            }
        } else if (insn & 0xff00_0000) == 0x9100_0000 {
            let rd = (insn & 0x1f) as usize;
            let rn = ((insn >> 5) & 0x1f) as usize;
            let sh = (insn >> 22) & 0x3;
            let imm12 = ((insn >> 10) & 0xfff) as u64;
            if sh <= 1 {
                if let Some(base) = reg_addr.get(rn).copied().flatten() {
                    let target = base.wrapping_add(if sh == 1 { imm12 << 12 } else { imm12 });
                    if rd < 31 {
                        reg_addr[rd] = Some(target);
                    }
                    if let Some(s) = elf.read_cstr_at_vaddr(target, 160) {
                        if is_plausible_packet_name_str(&s) {
                            candidate_strings.push(s);
                        }
                    }
                }
            }
        } else if (insn & 0xffc0_0000) == 0xf940_0000 {
            let rt = (insn & 0x1f) as usize;
            let rn = ((insn >> 5) & 0x1f) as usize;
            let imm12 = (((insn >> 10) & 0xfff) as u64) * 8;
            if let Some(base) = reg_addr.get(rn).copied().flatten() {
                if let Some(ptr) = elf.read_relocated_ptr(base.wrapping_add(imm12)) {
                    if rt < 31 {
                        reg_addr[rt] = Some(ptr);
                    }
                    if let Some(s) = elf.read_cstr_at_vaddr(ptr, 160) {
                        if is_plausible_packet_name_str(&s) {
                            candidate_strings.push(s);
                        }
                    }
                }
            }
        }
        cur_pc += 4;
    }
    candidate_strings.into_iter().next()
}

/// Inspects an AArch64 function body to extract calls, `.rodata` strings, `this->field` offsets, and constants.
pub fn inspect_aarch64_function(
    elf: &MappedElf,
    entry_vaddr: u64,
    size_bytes: u64,
) -> AArch64FunctionFacts {
    let capped_size = size_bytes.clamp(4, 65536) as usize;
    let mut facts = AArch64FunctionFacts {
        entry_vaddr,
        size_bytes: capped_size as u64,
        ..Default::default()
    };
    if elf.machine != EM_AARCH64 {
        return facts;
    }

    let Some(start_off) = elf.vaddr_to_offset(entry_vaddr) else {
        return facts;
    };
    let avail = elf.bytes().len().saturating_sub(start_off).min(capped_size);
    let slice = &elf.bytes()[start_off..start_off + avail];

    let mut reg_page: [Option<u64>; 32] = [None; 32];
    let mut reg_is_this = [false; 32];
    reg_is_this[0] = true;

    let mut this_set = BTreeSet::new();
    let mut int_set = BTreeSet::new();
    let mut seen_strings = BTreeSet::new();
    let mut seen_floats = Vec::new();

    for idx in 0..(slice.len() / 4) {
        let pc = entry_vaddr + (idx * 4) as u64;
        let insn = read_u32_le(slice, idx * 4).unwrap_or(0);

        // Track `mov x19, x0` (`ORR Xd, XZR, Xm`) saving `this` across calls
        if (insn & 0xffe0_ffe0) == 0xaa00_03e0 {
            let rd = (insn & 0x1f) as usize;
            let rm = ((insn >> 16) & 0x1f) as usize;
            if rd < 31 && rm < 31 {
                reg_is_this[rd] = reg_is_this[rm];
            }
        }

        // BL target
        if (insn & 0xfc00_0000) == 0x9400_0000 {
            let target = decode_b_bl_target(pc, insn);
            facts.called_targets.push((pc, target));
            for r in 0..=18 {
                reg_page[r] = None;
                reg_is_this[r] = false;
            }
            continue;
        }

        // Tail-call B outside function bounds
        if (insn & 0xfc00_0000) == 0x1400_0000 {
            let target = decode_b_bl_target(pc, insn);
            if target < entry_vaddr || target >= entry_vaddr + capped_size as u64 {
                facts.called_targets.push((pc, target));
            }
            reg_page = [None; 32];
            continue;
        }

        // ADRP
        if (insn & 0x9f00_0000) == 0x9000_0000 {
            let rd = (insn & 0x1f) as usize;
            if rd < 31 {
                reg_page[rd] = Some(decode_adrp_page(pc, insn));
                reg_is_this[rd] = false;
            }
            continue;
        }

        // ADD Xd, Xn, #imm12
        if (insn & 0xff00_0000) == 0x9100_0000 {
            let rd = (insn & 0x1f) as usize;
            let rn = ((insn >> 5) & 0x1f) as usize;
            let sh = (insn >> 22) & 0x3;
            let imm12 = ((insn >> 10) & 0xfff) as u64;
            if sh == 0 && rn < 31 && reg_is_this[rn] && imm12 > 0 && imm12 <= 0x4000 {
                this_set.insert(imm12);
            }
            if sh <= 1 {
                if let Some(page) = reg_page.get(rn).copied().flatten() {
                    let target = page.wrapping_add(if sh == 1 { imm12 << 12 } else { imm12 });
                    facts.data_refs.push((pc, target));
                    if let Some(s) = elf.read_cstr_at_vaddr(target, 256) {
                        if seen_strings.insert(s.clone()) && facts.string_refs.len() < 64 {
                            facts.string_refs.push((pc, target, s));
                        }
                    }
                    if rd < 31 {
                        reg_page[rd] = None;
                        reg_is_this[rd] = false;
                    }
                    continue;
                }
            }
            if rd < 31 {
                reg_page[rd] = None;
                reg_is_this[rd] = false;
            }
            continue;
        }

        // Unsigned-offset LDR/STR on `this` (`[X_this, #imm12 << scale]`) or `.rodata` float literal
        if (insn & 0x3b00_0000) == 0x3900_0000 {
            let size_bits = (insn >> 30) & 0x3;
            let is_fp = ((insn >> 26) & 0x1) == 1;
            let rn = ((insn >> 5) & 0x1f) as usize;
            let rt = (insn & 0x1f) as usize;
            let imm12 = ((insn >> 10) & 0xfff) as u64;
            let byte_off = imm12 << size_bits;
            if rn < 31 && reg_is_this[rn] && byte_off <= 0x4000 {
                this_set.insert(byte_off);
            }
            if let Some(page) = reg_page.get(rn).copied().flatten() {
                let target = page.wrapping_add(byte_off);
                if is_fp && size_bits == 2 {
                    if let Some(bits) = elf.read_u32_at_vaddr(target) {
                        let fv = f32::from_bits(bits);
                        if fv.is_finite() && seen_floats.len() < 24 && !seen_floats.contains(&fv) {
                            seen_floats.push(fv);
                        }
                    }
                } else if !is_fp && size_bits == 3 {
                    if let Some(ptr) = elf.read_relocated_ptr(target) {
                        facts.data_refs.push((pc, ptr));
                        if let Some(s) = elf.read_cstr_at_vaddr(ptr, 256) {
                            if seen_strings.insert(s.clone()) && facts.string_refs.len() < 64 {
                                facts.string_refs.push((pc, ptr, s));
                            }
                        }
                    }
                }
            }
            if !is_fp && rt < 31 && ((insn >> 22) & 0x3) != 0 {
                reg_page[rt] = None;
                reg_is_this[rt] = false;
            }
            continue;
        }

        // MOVZ immediate constants
        if (insn & 0x7f80_0000) == 0x5280_0000 {
            let hw = ((insn >> 21) & 0x3) * 16;
            let imm16 = ((insn >> 5) & 0xffff) as u64;
            if hw <= 16 {
                let v = (imm16 << hw) as i64;
                if v > 0 && int_set.len() < 32 {
                    int_set.insert(v);
                }
            }
        }

        // FMOV Sd, #imm8 (single-precision immediate)
        if (insn & 0xffe0_1fe0) == 0x1e20_1000 {
            let imm8 = ((insn >> 13) & 0xff) as u8;
            let fv = decode_aarch64_fmov_f32(imm8);
            if fv.is_finite() && seen_floats.len() < 24 && !seen_floats.contains(&fv) {
                seen_floats.push(fv);
            }
        }
    }

    facts.this_offsets = this_set.into_iter().collect();
    facts.int_constants = int_set.into_iter().collect();
    facts.float_constants = seen_floats;
    facts
}

fn record_target_xref(
    target: u64,
    pc: u64,
    interesting_strings: &BTreeMap<u64, String>,
    rtti_db: &RttiVtableDatabase,
    str_refs: &mut Vec<(u64, u64)>,
    vt_refs: &mut Vec<(u64, u64)>,
) {
    if interesting_strings.contains_key(&target) {
        str_refs.push((target, pc));
    }
    if rtti_db.vtable_by_address_point.contains_key(&target) {
        vt_refs.push((target, pc));
    }
}

fn is_interesting_bedrock_string(s: &str) -> bool {
    if s.starts_with("minecraft:") {
        return true;
    }
    if s.ends_with("Packet") && s.len() <= 96 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return true;
    }
    if s.contains("cereal")
        || s.contains("Payload")
        || s.contains("ReflectionCtx")
        || s.contains("BinaryStream")
        || s.contains("VarInt")
        || s.contains("SharedConstants")
        || s.contains("SubChunk")
        || s.contains("LevelChunk")
        || s.contains("SynchedActorData")
        || s.contains("ItemStackRequest")
        || s.contains("PlayerAuthInput")
        || s.starts_with("1.21.")
        || s.starts_with("tile.")
        || s.starts_with("item.")
        || s.starts_with("entity.")
    {
        return true;
    }
    false
}

fn is_plausible_packet_name_str(s: &str) -> bool {
    s.len() >= 6
        && s.len() <= 96
        && (s.ends_with("Packet") || s.contains("Packet"))
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
}

#[inline]
pub fn decode_adrp_page(pc: u64, insn: u32) -> u64 {
    let immlo = ((insn >> 29) & 0x3) as i64;
    let immhi = (((insn >> 5) & 0x7ffff) as i32) << 13 >> 11;
    let delta = ((immhi as i64) | immlo) << 12;
    ((pc & !0xfff) as i64).wrapping_add(delta) as u64
}

#[inline]
pub fn decode_adr_addr(pc: u64, insn: u32) -> u64 {
    let immlo = ((insn >> 29) & 0x3) as i64;
    let immhi = (((insn >> 5) & 0x7ffff) as i32) << 13 >> 11;
    let delta = (immhi as i64) | immlo;
    (pc as i64).wrapping_add(delta) as u64
}

#[inline]
pub fn decode_b_bl_target(pc: u64, insn: u32) -> u64 {
    let imm26 = (insn & 0x03ff_ffff) as i32;
    let signed = (imm26 << 6) >> 4;
    (pc as i64).wrapping_add(signed as i64) as u64
}

#[inline]
fn is_aarch64_return(insn: u32) -> bool {
    (insn & 0xffff_fc1f) == 0xd65f_0000 || insn == 0xd65f_0bff || insn == 0xd65f_0fff
}

#[inline]
fn is_aarch64_unconditional_terminator(insn: u32) -> bool {
    is_aarch64_return(insn) || (insn & 0xfc00_0000) == 0x1400_0000 || insn == 0xd420_0000
}

#[inline]
fn is_aarch64_prologue_stp_or_sub_sp(insn: u32) -> bool {
    // Pre-indexed STP Xt1, Xt2, [sp, #-imm]! (`1010100110...11111...`) or SUB sp, sp, #imm (`0xd100_03ff` mask)
    ((insn & 0xffc0_03e0) == 0xa980_03e0) || ((insn & 0xff00_03ff) == 0xd100_03ff)
}

pub fn decode_aarch64_bitmask_imm(sf: u32, n: u32, imms: u32, immr: u32) -> Option<u64> {
    if sf == 0 && n != 0 {
        return None;
    }
    let combined = (n << 6) | (!imms & 0x3f);
    if combined == 0 {
        return None;
    }
    let len = 31 - combined.leading_zeros();
    if len < 1 {
        return None;
    }
    let esize = 1u32 << len;
    let levels = esize - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let welem = if s + 1 >= 64 {
        u64::MAX
    } else {
        (1u64 << (s + 1)) - 1
    };
    let rotated = if esize == 64 {
        welem.rotate_right(r)
    } else {
        let mask = (1u64 << esize) - 1;
        let r_mod = r % esize;
        ((welem >> r_mod) | (welem << (esize - r_mod))) & mask
    };
    let mut result = 0u64;
    let total_bits = if sf == 1 { 64 } else { 32 };
    let mut pos = 0u32;
    while pos < total_bits {
        result |= rotated << pos;
        pos += esize;
    }
    Some(result)
}

fn decode_aarch64_fmov_f32(imm8: u8) -> f32 {
    let sign = ((imm8 >> 7) & 1) as u32;
    let exp_b6 = ((imm8 >> 6) & 1) as u32;
    let exp_rest = ((imm8 >> 4) & 0x3) as u32;
    let frac = (imm8 & 0x0f) as u32;
    let exp = if exp_b6 == 0 {
        0x80 | exp_rest
    } else {
        0x7c | exp_rest
    };
    let bits = (sign << 31) | (exp << 23) | (frac << 19);
    f32::from_bits(bits)
}
