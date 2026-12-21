use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use ghidra_decompiler::opcodes::OpCode;
use ghidra_decompiler::{InstructionPcode, PcodeVarnode, Program};
use serde::Serialize;

use crate::arm64_analyzer::{inspect_aarch64_function, AArch64XrefIndex};
use crate::elf_mapper::{demangle_symbol, MappedElf, EM_AARCH64, EM_ARM};
use crate::rtti_vtables::RttiVtableDatabase;

#[derive(Clone, Debug, Serialize)]
pub struct WireOpRecord {
    pub step: usize,
    pub direction: String,
    pub wire_type: String,
    pub helper_symbol: String,
    pub call_site_hex: String,
    pub packet_field_offset: Option<String>,
    pub note: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ThisFieldAccess {
    pub offset: u64,
    pub offset_hex: String,
    /// Structural classification based on RTTI/vtable layout. This is not a source-level field name.
    pub access_kind: String,
    /// Layout evidence supporting a vptr classification; empty for ordinary/ambiguous accesses.
    pub layout_evidence: Vec<String>,
    pub read_count: usize,
    pub write_count: usize,
    pub read_widths: Vec<u32>,
    pub write_widths: Vec<u32>,
    pub read_sites_hex: Vec<String>,
    pub write_sites_hex: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MethodShapeEvidence {
    /// A body-shape hint, not a recovered source-level C++ method name.
    pub classification: String,
    pub confidence: String,
    pub returned_field_offsets: Vec<String>,
    pub analysis_scope: String,
    pub note: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct GhidraDecompiledFunction {
    pub role: String,
    pub mangled_symbol: String,
    pub demangled_symbol: String,
    /// All RTTI/vtable owner classes associated with this implementation address.
    pub class_associations: Vec<String>,
    pub virtual_address: u64,
    pub virtual_address_hex: String,
    pub file_offset_hex: Option<String>,
    pub size_bytes: u64,
    pub instruction_mode: String,
    pub accessed_this_offsets: Vec<String>,
    /// Receiver-relative loads/stores recovered from structured SLEIGH P-code.
    pub field_accesses: Vec<ThisFieldAccess>,
    /// Conservative body-shape evidence; does not assert a semantic C++ name.
    pub method_shape: Option<MethodShapeEvidence>,
    pub pcode_instructions_analyzed: usize,
    pub pcode_analysis_scope: String,
    pub int_constants: Vec<i64>,
    pub float_constants: Vec<f32>,
    pub wire_operations: Vec<WireOpRecord>,
    pub called_functions: Vec<String>,
    pub referenced_strings: Vec<String>,
    pub pcode_op_count: usize,
    pub pcode_preview: Vec<String>,
    pub pseudocode: Vec<String>,
    pub disassembly: Vec<String>,
}

/// Resolves any function VMA to its best human-readable name (from recovered Bedrock pass names,
/// `.plt` imports, `.dynsym` symbols, or RTTI vtable owner hints).
pub fn resolve_callee_display_name(
    callee_vaddr: u64,
    elf: &MappedElf,
    rtti_db: &RttiVtableDatabase,
    custom_fn_names: &HashMap<u64, String>,
) -> String {
    if let Some(custom) = custom_fn_names.get(&callee_vaddr) {
        return custom.clone();
    }
    if let Some(plt_sym) = elf.plt_stubs.get(&callee_vaddr) {
        return demangle_symbol(plt_sym);
    }
    if let Some(&sym_i) = elf.symbol_by_vaddr.get(&callee_vaddr) {
        let s = &elf.all_symbols[sym_i];
        if !s.demangled.is_empty() {
            return s.demangled.clone();
        }
        if !s.name.is_empty() {
            return s.name.clone();
        }
    }
    if let Some(owners) = rtti_db.method_owner_candidates.get(&callee_vaddr) {
        if owners.len() == 1 {
            let (cls, slot) = &owners[0];
            return format!("{cls}::vslot_{slot}");
        }
        // A shared implementation can belong to several base/derived vtables.
        // Do not silently select whichever class happened to be scanned first.
        if owners.len() > 1 {
            return format!("shared_vtable_impl_{}", format_hex(callee_vaddr, elf.is_64bit));
        }
    }
    format_hex(callee_vaddr, elf.is_64bit)
}

/// Classifies Bedrock `BinaryStream` / `ReadOnlyBinaryStream` / `RakNet::BitStream` / `Cereal`
/// wire serialization calls by symbol or inferred helper name.
pub fn classify_bedrock_wire_call(callee_name: &str, role_hint: &str) -> Option<(String, String)> {
    let lower = callee_name.to_ascii_lowercase();
    let default_dir = if role_hint.contains("read") {
        "read"
    } else {
        "write"
    };

    if lower.contains("cereal") || lower.contains("reflectionctx") || lower.contains("bindtype") {
        return Some((default_dir.to_string(), "CerealSchemaPayload".to_string()));
    }

    let is_stream_call = lower.contains("binarystream")
        || lower.contains("bitstream")
        || lower.contains("packetutil")
        || lower.contains("varint")
        || lower.contains("writestring")
        || lower.contains("getstring")
        || lower.contains("writeunsigned")
        || lower.contains("getunsigned")
        || lower.contains("writebyte")
        || lower.contains("getbyte")
        || lower.contains("writebool")
        || lower.contains("getbool")
        || lower.contains("writefloat")
        || lower.contains("getfloat")
        || lower.contains("writesigned")
        || lower.contains("getsigned")
        || lower.contains("serialize<")
        || lower.contains("bed::network");

    if !is_stream_call {
        return None;
    }

    let dir = if lower.contains("readonlybinarystream")
        || lower.contains("::get")
        || lower.contains("::read")
        || lower.starts_with("read")
    {
        "read"
    } else if lower.contains("::write") || lower.starts_with("write") {
        "write"
    } else {
        default_dir
    };

    let wire_type = if lower.contains("unsignedvarint64") {
        "UnsignedVarInt64"
    } else if lower.contains("varint64") {
        "VarInt64"
    } else if lower.contains("unsignedvarint") {
        "UnsignedVarInt"
    } else if lower.contains("varint") {
        "VarInt"
    } else if lower.contains("string") {
        "String (VarInt length + UTF-8)"
    } else if lower.contains("uuid") {
        "mce::UUID (128-bit)"
    } else if lower.contains("vec3") {
        "Vec3 (3x Float32 LE)"
    } else if lower.contains("vec2") {
        "Vec2 (2x Float32 LE)"
    } else if lower.contains("blockpos") || lower.contains("networkblockposition") {
        "NetworkBlockPosition (VarInt x, UnsignedVarInt y, VarInt z)"
    } else if lower.contains("actoruniqueid") {
        "ActorUniqueID (VarInt64)"
    } else if lower.contains("actorruntimeid") {
        "ActorRuntimeID (UnsignedVarInt64)"
    } else if lower.contains("itemstack") || lower.contains("iteminstance") {
        "NetworkItemStackDescriptor"
    } else if lower.contains("compoundtag") || lower.contains("nbt") {
        "NetworkNBT (CompoundTag)"
    } else if lower.contains("double") {
        "Float64"
    } else if lower.contains("float") {
        "Float32"
    } else if lower.contains("unsignedint64") || lower.contains("uint64") {
        "UInt64LE"
    } else if lower.contains("signedint64") || lower.contains("int64") {
        "Int64LE"
    } else if lower.contains("unsignedshort") || lower.contains("uint16") {
        "UInt16LE"
    } else if lower.contains("signedshort") || lower.contains("short") {
        "Int16LE"
    } else if lower.contains("unsignedint") || lower.contains("uint32") {
        "UInt32LE"
    } else if lower.contains("signedint") || lower.contains("int32") {
        "Int32LE"
    } else if lower.contains("bool") {
        "Bool (1 byte)"
    } else if lower.contains("byte") || lower.contains("unsignedchar") {
        "Byte (u8)"
    } else {
        "StreamCodecCall"
    };

    Some((dir.to_string(), wire_type.to_string()))
}

/// Decompiles a single function in `elf` using the embedded pure-Rust Ghidra 12.2 engine (`ghidra-decompiler`),
/// hydrating a bounded virtual-memory window around `raw_entry_vaddr` with recovered RTTI, `.plt`, `.rodata` string,
/// and xref symbols so Ghidra produces readable C++ pseudocode in milliseconds using < 1 MB RAM.
pub fn decompile_function_with_ghidra(
    elf: &MappedElf,
    rtti_db: &RttiVtableDatabase,
    xref_idx: &AArch64XrefIndex,
    custom_fn_names: &HashMap<u64, String>,
    raw_entry_vaddr: u64,
    is_thumb_hint: bool,
    role: &str,
    display_name: &str,
    mangled_name: Option<&str>,
    size_hint: Option<u64>,
) -> Result<GhidraDecompiledFunction, String> {
    let is_thumb = elf.machine == EM_ARM && (is_thumb_hint || (raw_entry_vaddr & 1) != 0);
    let entry_vaddr = if elf.machine == EM_ARM {
        raw_entry_vaddr & !1
    } else {
        raw_entry_vaddr
    };

    if !elf.is_executable_vaddr(entry_vaddr) {
        return Err(format!(
            "Address {} is not inside an executable segment",
            format_hex(entry_vaddr, elf.is_64bit)
        ));
    }

    let est_size = size_hint
        .filter(|&s| s >= 4)
        .unwrap_or_else(|| xref_idx.estimate_function_size(entry_vaddr, elf))
        .clamp(8, 65536);

    // Slice a bounded [entry - 4 KB .. entry + max(est_size + 8 KB, 32 KB)] code window
    let pre_pad = 4096u64.min(entry_vaddr);
    let window_start = (entry_vaddr - pre_pad) & !0xf;
    let post_bytes = (est_size + 8192).max(24576).min(98304);
    let window_len = ((entry_vaddr - window_start) + post_bytes) as usize;
    let window_bytes = elf.read_vaddr_window(window_start, window_len);

    let lang_id = elf.ghidra_language_id();
    let mut program = Program::from_raw_bytes(window_bytes, lang_id, window_start)
        .map_err(|e| format!("Ghidra Program::from_raw_bytes failed: {e}"))?;

    if is_thumb {
        let _ = program.import_context_value(entry_vaddr, "TMode", 1);
    }

    let mut used_idents: HashSet<String> = HashSet::new();
    let entry_ident = make_unique_c_ident(display_name, entry_vaddr, &mut used_idents);
    let _ = program.ensure_function_at(entry_vaddr, Some(&entry_ident));

    // Register a boundary function right after known `.eh_frame` / symbol end so flow stops cleanly
    if let Some(exact_end_sz) = elf.eh_frame_function_size(entry_vaddr).or(size_hint) {
        if exact_end_sz >= 4 && exact_end_sz <= 65536 {
            let boundary_addr = entry_vaddr + exact_end_sz;
            if boundary_addr < window_start + window_len as u64 {
                let b_ident = make_unique_c_ident("next_fn_boundary", boundary_addr, &mut used_idents);
                let _ = program.ensure_function_at(boundary_addr, Some(&b_ident));
            }
        }
    }

    let facts = inspect_aarch64_function(elf, entry_vaddr, est_size);
    let mut called_functions = Vec::new();
    let mut seen_callees = HashSet::new();
    let mut callee_display_by_site: HashMap<u64, String> = HashMap::new();
    let mut wire_operations = Vec::new();

    for &(call_site, callee_vaddr) in &facts.called_targets {
        let disp = resolve_callee_display_name(callee_vaddr, elf, rtti_db, custom_fn_names);
        callee_display_by_site.insert(call_site, disp.clone());
        if seen_callees.insert(disp.clone()) && called_functions.len() < 64 {
            called_functions.push(disp.clone());
        }
        if callee_vaddr != entry_vaddr {
            let c_ident = make_unique_c_ident(&disp, callee_vaddr, &mut used_idents);
            let _ = program.ensure_function_at(callee_vaddr, Some(&c_ident));
        }
        if let Some((dir, wtype)) = classify_bedrock_wire_call(&disp, role) {
            if wire_operations.len() < 96 {
                wire_operations.push(WireOpRecord {
                    step: wire_operations.len() + 1,
                    direction: dir,
                    wire_type: wtype,
                    helper_symbol: disp,
                    call_site_hex: format_hex(call_site, elf.is_64bit),
                    packet_field_offset: None,
                    note: None,
                });
            }
        }
    }

    let mut referenced_strings = Vec::new();
    let mut string_comment_by_pc: HashMap<u64, String> = HashMap::new();
    for (insn_pc, str_vaddr, text) in &facts.string_refs {
        referenced_strings.push(text.clone());
        string_comment_by_pc.insert(*insn_pc, text.clone());
        let str_label = make_unique_c_ident(&format!("STR_{text}"), *str_vaddr, &mut used_idents);
        let _ = program.import_data_symbol(*str_vaddr, &str_label, (text.len() + 1).clamp(1, 512) as u64);
        let _ = program.import_comment(entry_vaddr, *insn_pc, "pre", &format!("rodata: {text:?}"));
    }

    for (_insn_pc, data_vaddr) in &facts.data_refs {
        if let Some(vt_cls) = rtti_db.vtable_by_address_point.get(data_vaddr) {
            let vt_ident = make_unique_c_ident(&format!("vtable__{vt_cls}"), *data_vaddr, &mut used_idents);
            let _ = program.import_data_symbol(*data_vaddr, &vt_ident, elf.ptr_size() * 8);
        }
    }

    // 1. Run Ghidra 12.2 C++ decompiler
    let pseudocode: Vec<String> = match program.decompile(entry_vaddr) {
        Ok(c_text) => c_text
            .lines()
            .take(400)
            .map(|l| l.to_string())
            .collect(),
        Err(err) => vec![format!("/* Ghidra decompile note: {err} */")],
    };

    // 2. Run Ghidra SLEIGH disassembler over the function body
    let disasm_len = est_size.min(2048);
    let disassembly: Vec<String> = match program.disassemble_range(entry_vaddr, disasm_len) {
        Ok(insns) => insns
            .into_iter()
            .take(256)
            .map(|ins| {
                let mut line = format!(
                    "{}: {:<8} {}",
                    format_hex(ins.address, elf.is_64bit),
                    ins.mnemonic,
                    ins.operands
                );
                if let Some(callee) = callee_display_by_site.get(&ins.address) {
                    line.push_str(&format!("  ; -> {callee}"));
                } else if let Some(s) = string_comment_by_pc.get(&ins.address) {
                    line.push_str(&format!("  ; {s:?}"));
                }
                line
            })
            .collect(),
        Err(_) => Vec::new(),
    };

    // 3. Decode P-code for the entire bounded function range, not merely a 64-instruction preview.
    // The range is based on the current function-size hint; this is still a sequential decode,
    // not a path-sensitive CFG/SSA data-flow pass.
    let has_member_context = rtti_db.method_owner_candidates.contains_key(&entry_vaddr)
        || custom_fn_names.contains_key(&entry_vaddr)
        || display_name.contains("::");
    let receiver_register = if elf.machine == EM_AARCH64 && has_member_context {
        program.register_info("x0").ok()
    } else {
        None
    };
    let callee_saved_registers: Vec<PcodeVarnode> = if receiver_register.is_some() {
        (19..=29)
            .filter_map(|index| program.register_info(&format!("x{index}")).ok())
            .collect()
    } else {
        Vec::new()
    };

    let (pcode_op_count, pcode_preview, pcode_instructions_analyzed, pcode_analysis_scope,
        field_accesses, method_shape) =
        match program.pcode_range(entry_vaddr, est_size) {
            Ok(pcodes) => {
                let total: usize = pcodes.iter().map(|p| p.operations.len()).sum();
                let mut preview = Vec::new();
                'outer: for p in &pcodes {
                    for op in &p.operations {
                        preview.push(format!("{}: {op}", format_hex(p.address, elf.is_64bit)));
                        if preview.len() >= 32 {
                            break 'outer;
                        }
                    }
                }
                let (fields, shape) =
                    if let Some(receiver) = receiver_register.as_ref() {
                        let known_vptr_offsets =
                            known_vptr_offsets_for_method(entry_vaddr, display_name, rtti_db);
                        let (fields, returned) = recover_receiver_field_accesses(
                            &pcodes,
                            receiver,
                            &callee_saved_registers,
                            &known_vptr_offsets,
                        );
                        let shape = infer_method_shape(&fields, &returned, elf.is_64bit);
                        (fields, Some(shape))
                    } else {
                        (Vec::new(), None)
                    };
                (
                    total,
                    preview,
                    pcodes.len(),
                    "full_estimated_function_range_linear_pcode".to_string(),
                    fields,
                    shape,
                )
            }
            Err(_) => {
                // Keep the old small preview as a fallback when a malformed or partial
                // function range cannot be translated in full.
                match program.pcode(entry_vaddr, (est_size / 4).clamp(4, 64) as usize) {
                    Ok(pcodes) => {
                        let total: usize = pcodes.iter().map(|p| p.operations.len()).sum();
                        let mut preview = Vec::new();
                        'outer: for p in &pcodes {
                            for op in &p.operations {
                                preview.push(format!("{}: {op}", format_hex(p.address, elf.is_64bit)));
                                if preview.len() >= 32 {
                                    break 'outer;
                                }
                            }
                        }
                        (
                            total,
                            preview,
                            pcodes.len(),
                            "64_instruction_preview_fallback".to_string(),
                            Vec::new(),
                            None,
                        )
                    }
                    Err(_) => (0, Vec::new(), 0, "unavailable".to_string(), Vec::new(), None),
                }
            }
        };

    let mode = match (elf.machine, is_thumb) {
        (EM_AARCH64, _) => "AArch64 (Ghidra SLEIGH v8A)",
        (EM_ARM, true) => "Thumb-2 (Ghidra SLEIGH ARMv8)",
        (EM_ARM, false) => "ARM32 (Ghidra SLEIGH ARMv8)",
        _ => lang_id,
    };

    let mangled = mangled_name
        .map(|s| s.to_string())
        .or_else(|| {
            elf.symbol_by_vaddr
                .get(&entry_vaddr)
                .map(|&i| elf.all_symbols[i].name.clone())
        })
        .unwrap_or_else(|| format!("sub_{:x}", entry_vaddr));

    Ok(GhidraDecompiledFunction {
        role: role.to_string(),
        mangled_symbol: mangled,
        demangled_symbol: display_name.to_string(),
        class_associations: candidate_owner_classes(entry_vaddr, display_name, rtti_db),
        virtual_address: entry_vaddr,
        virtual_address_hex: format_hex(entry_vaddr, elf.is_64bit),
        file_offset_hex: elf
            .vaddr_to_offset(entry_vaddr)
            .map(|o| format_hex(o as u64, elf.is_64bit)),
        size_bytes: est_size,
        instruction_mode: mode.to_string(),
        accessed_this_offsets: if field_accesses.is_empty() {
            facts.this_offsets.iter().map(|o| format!("0x{o:x}")).collect()
        } else {
            field_accesses.iter().map(|field| field.offset_hex.clone()).collect()
        },
        field_accesses,
        method_shape,
        pcode_instructions_analyzed,
        pcode_analysis_scope,
        int_constants: facts.int_constants,
        float_constants: facts.float_constants,
        wire_operations,
        called_functions,
        referenced_strings,
        pcode_op_count,
        pcode_preview,
        pseudocode,
        disassembly,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReceiverProvenance {
    ThisOffset(i64),
    FieldValue { offset: i64 },
}

#[derive(Default)]
struct FieldAccessStats {
    read_count: usize,
    write_count: usize,
    read_widths: Vec<u32>,
    write_widths: Vec<u32>,
    read_sites: Vec<u64>,
    write_sites: Vec<u64>,
}

type PcodeNodeKey = (String, u64, u32);

fn pcode_node_key(node: &PcodeVarnode) -> PcodeNodeKey {
    (node.space.clone(), node.offset, node.size)
}

fn pcode_const_signed(node: &PcodeVarnode) -> Option<i64> {
    if node.space != "const" {
        return None;
    }
    let bits = node.size.saturating_mul(8).min(64);
    if bits == 0 {
        return None;
    }
    if bits == 64 {
        return Some(node.offset as i64);
    }
    let mask = (1u64 << bits) - 1;
    let value = node.offset & mask;
    let sign_bit = 1u64 << (bits - 1);
    Some(((value ^ sign_bit).wrapping_sub(sign_bit)) as i64)
}

fn lookup_receiver_provenance(
    node: &PcodeVarnode,
    state: &HashMap<PcodeNodeKey, ReceiverProvenance>,
) -> Option<ReceiverProvenance> {
    state.get(&pcode_node_key(node)).copied()
}

fn set_receiver_provenance(
    state: &mut HashMap<PcodeNodeKey, ReceiverProvenance>,
    output: &PcodeVarnode,
    value: Option<ReceiverProvenance>,
) {
    let end = output.offset.saturating_add(output.size as u64);
    state.retain(|(space, offset, size), _| {
        if space != &output.space {
            return true;
        }
        let other_end = offset.saturating_add(*size as u64);
        other_end <= output.offset || end <= *offset
    });
    if let Some(value) = value {
        state.insert(pcode_node_key(output), value);
    }
}

fn derive_receiver_provenance(
    opcode: OpCode,
    inputs: &[PcodeVarnode],
    state: &HashMap<PcodeNodeKey, ReceiverProvenance>,
) -> Option<ReceiverProvenance> {
    use ReceiverProvenance::{FieldValue, ThisOffset};

    match opcode {
        OpCode::Copy | OpCode::Cast | OpCode::IntZext | OpCode::IntSext | OpCode::FloatFloat2float => {
            inputs.first().and_then(|input| lookup_receiver_provenance(input, state))
        }
        OpCode::IntAdd => {
            let left_value = inputs.first().and_then(|n| lookup_receiver_provenance(n, state));
            let right_value = inputs.get(1).and_then(|n| lookup_receiver_provenance(n, state));
            if let (Some(ThisOffset(base)), Some(delta)) =
                (left_value, inputs.get(1).and_then(pcode_const_signed))
            {
                return base.checked_add(delta).map(ThisOffset);
            }
            if let (Some(delta), Some(ThisOffset(base))) =
                (inputs.first().and_then(pcode_const_signed), right_value)
            {
                return base.checked_add(delta).map(ThisOffset);
            }
            None
        }
        OpCode::IntSub => {
            let base = inputs.first().and_then(|n| lookup_receiver_provenance(n, state));
            let delta = inputs.get(1).and_then(pcode_const_signed);
            match (base, delta) {
                (Some(ThisOffset(base)), Some(delta)) => base.checked_sub(delta).map(ThisOffset),
                _ => None,
            }
        }
        OpCode::Ptradd => {
            let base = inputs.first().and_then(|n| lookup_receiver_provenance(n, state));
            let index = inputs.get(1).and_then(pcode_const_signed);
            let scale = inputs.get(2).and_then(pcode_const_signed);
            match (base, index, scale) {
                (Some(ThisOffset(base)), Some(index), Some(scale)) => index
                    .checked_mul(scale)
                    .and_then(|delta| base.checked_add(delta))
                    .map(ThisOffset),
                _ => None,
            }
        }
        OpCode::Multiequal => {
            let values: Vec<_> = inputs
                .iter()
                .filter_map(|input| lookup_receiver_provenance(input, state))
                .collect();
            if values.len() == inputs.len()
                && values.first().is_some()
                && values.iter().all(|value| *value == values[0])
            {
                values.first().copied()
            } else {
                None
            }
        }
        _ => {
            let _ = FieldValue { offset: 0 };
            None
        }
    }
}

fn receiver_field_offset(value: ReceiverProvenance) -> Option<u64> {
    match value {
        ReceiverProvenance::ThisOffset(offset) if (0..=0x1_0000).contains(&offset) => {
            Some(offset as u64)
        }
        _ => None,
    }
}

fn push_unique_limited<T: PartialEq>(values: &mut Vec<T>, value: T, limit: usize) {
    if values.len() < limit && !values.contains(&value) {
        values.push(value);
    }
}

/// Returns all plausible owning classes without arbitrarily choosing an alias.
fn candidate_owner_classes(
    entry_vaddr: u64,
    display_name: &str,
    rtti_db: &RttiVtableDatabase,
) -> Vec<String> {
    let mut owners: Vec<String> = rtti_db
        .method_owner_candidates
        .get(&entry_vaddr)
        .map(|candidates| candidates.iter().map(|(class, _)| class.clone()).collect())
        .unwrap_or_default();

    if owners.is_empty() {
        if let Some((class_name, _method_name)) = display_name.rsplit_once("::") {
            if rtti_db.primary_vtables_by_class.contains_key(class_name)
                || rtti_db.all_vtables.iter().any(|vtable| vtable.class_name == class_name)
            {
                owners.push(class_name.to_string());
            }
        }
    }

    owners.sort();
    owners.dedup();
    owners
}

/// Returns receiver offsets supported by the RTTI/vtable layout for every plausible owner.
///
/// A primary vtable proves a vptr at receiver offset zero. Secondary tables contribute
/// possible secondary-vptr offsets, but those remain lower-confidence because a function's
/// incoming `this` may already have been adjusted to a base subobject.
fn known_vptr_offsets_for_method(
    entry_vaddr: u64,
    display_name: &str,
    rtti_db: &RttiVtableDatabase,
) -> BTreeMap<u64, Vec<String>> {
    let owners = candidate_owner_classes(entry_vaddr, display_name, rtti_db);
    if owners.is_empty() {
        return BTreeMap::new();
    }

    // Do not infer a layout from only some of several possible owners. Shared implementations
    // must have the same offset supported by every candidate class before it is classified.
    let mut owner_layouts = Vec::<BTreeMap<u64, String>>::new();
    for owner in &owners {
        let mut offsets = BTreeSet::new();
        for vtable in rtti_db.all_vtables.iter().filter(|vtable| &vtable.class_name == owner) {
            if vtable.offset_to_top <= 0 {
                if let Some(offset) = vtable.offset_to_top.checked_neg().and_then(|n| u64::try_from(n).ok()) {
                    if offset <= 0x1_0000 {
                        offsets.insert(offset);
                    }
                }
            }
        }

        // Compatibility with symbol-only/fallback primary tables if an older database has no
        // entry in all_vtables for this class.
        if offsets.is_empty() && rtti_db.primary_vtables_by_class.contains_key(owner) {
            offsets.insert(0);
        }

        if offsets.is_empty() {
            return BTreeMap::new();
        }
        owner_layouts.push(offsets.into_iter().map(|offset| (offset, owner.clone())).collect());
    }

    let mut result = BTreeMap::<u64, Vec<String>>::new();
    for offset in owner_layouts[0].keys() {
        if owner_layouts.iter().all(|layout| layout.contains_key(offset)) {
            result.insert(*offset, owners.clone());
        }
    }
    result
}

fn recover_receiver_field_accesses(
    instructions: &[InstructionPcode],
    receiver_register: &PcodeVarnode,
    callee_saved_registers: &[PcodeVarnode],
    known_vptr_offsets: &BTreeMap<u64, Vec<String>>,
) -> (Vec<ThisFieldAccess>, Vec<u64>) {
    use ReceiverProvenance::{FieldValue, ThisOffset};

    let mut state = HashMap::<PcodeNodeKey, ReceiverProvenance>::new();
    state.insert(pcode_node_key(receiver_register), ThisOffset(0));
    let mut fields = BTreeMap::<u64, FieldAccessStats>::new();
    let mut returned_fields = BTreeSet::<u64>::new();

    for instruction in instructions {
        let mut flow_barrier = false;
        let mut unconditional_barrier = false;

        for operation in &instruction.operations {
            match operation.opcode {
                OpCode::Load => {
                    let address = operation.inputs.get(1);
                    let receiver_offset = address
                        .and_then(|node| lookup_receiver_provenance(node, &state))
                        .and_then(receiver_field_offset);

                    if operation.space.as_deref() == Some("ram") {
                        if let (Some(offset), Some(output)) = (receiver_offset, operation.output.as_ref()) {
                            let stats = fields.entry(offset).or_default();
                            stats.read_count += 1;
                            push_unique_limited(&mut stats.read_widths, output.size, 8);
                            push_unique_limited(&mut stats.read_sites, instruction.address, 16);
                            set_receiver_provenance(
                                &mut state,
                                output,
                                Some(FieldValue { offset: offset as i64 }),
                            );
                        } else if let Some(output) = operation.output.as_ref() {
                            set_receiver_provenance(&mut state, output, None);
                        }
                    } else if let Some(output) = operation.output.as_ref() {
                        set_receiver_provenance(&mut state, output, None);
                    }
                }
                OpCode::Store => {
                    let address = operation.inputs.get(1);
                    let value = operation.inputs.get(2);
                    if operation.space.as_deref() == Some("ram") {
                        if let (Some(offset), Some(value)) = (
                            address
                                .and_then(|node| lookup_receiver_provenance(node, &state))
                                .and_then(receiver_field_offset),
                            value,
                        ) {
                            let stats = fields.entry(offset).or_default();
                            stats.write_count += 1;
                            push_unique_limited(&mut stats.write_widths, value.size, 8);
                            push_unique_limited(&mut stats.write_sites, instruction.address, 16);
                        }
                    }
                }
                OpCode::Return => {
                    for input in operation.inputs.iter().rev() {
                        if let Some(FieldValue { offset }) = lookup_receiver_provenance(input, &state) {
                            if let Some(offset) = receiver_field_offset(ThisOffset(offset)) {
                                returned_fields.insert(offset);
                            }
                            break;
                        }
                    }
                }
                OpCode::Branch | OpCode::Branchind => {
                    flow_barrier = true;
                    unconditional_barrier = true;
                }
                OpCode::Cbranch | OpCode::Call | OpCode::Callind => {
                    flow_barrier = true;
                }
                _ => {
                    if let Some(output) = operation.output.as_ref() {
                        let provenance =
                            derive_receiver_provenance(operation.opcode, &operation.inputs, &state);
                        set_receiver_provenance(&mut state, output, provenance);
                    }
                }
            }
        }

        if unconditional_barrier {
            state.clear();
        } else if flow_barrier {
            // Sequential decoding cannot merge control-flow paths. Preserve only ABI
            // callee-saved registers (x19-x29); invalidate volatile registers and temporaries.
            state.retain(|(space, offset, size), _| {
                space == "register"
                    && callee_saved_registers.iter().any(|register| {
                        if register.space != "register" {
                            return false;
                        }
                        let node_end = offset.saturating_add(*size as u64);
                        let reg_end = register.offset.saturating_add(register.size as u64);
                        node_end > register.offset && reg_end > *offset
                    })
            });
        }
    }

    let exported_fields = fields
        .into_iter()
        .map(|(offset, stats)| {
            let (access_kind, layout_evidence) = if let Some(classes) = known_vptr_offsets.get(&offset) {
                let kind = if offset == 0 {
                    "vptr_candidate"
                } else {
                    "possible_secondary_vptr_candidate"
                };
                let evidence = classes
                    .iter()
                    .map(|class| {
                        format!(
                            "RTTI vtable layout for {class} supports a vptr at receiver offset 0x{offset:x}"
                        )
                    })
                    .collect();
                (kind.to_string(), evidence)
            } else if offset == 0 {
                // Offset zero is common for the primary vptr, but it is not proof by itself.
                // Keep it visible without allowing it to contaminate field/name inference.
                ("ambiguous_vptr_or_field".to_string(), Vec::new())
            } else {
                ("field_candidate".to_string(), Vec::new())
            };

            ThisFieldAccess {
                offset,
                offset_hex: format!("0x{offset:x}"),
                access_kind,
                layout_evidence,
                read_count: stats.read_count,
                write_count: stats.write_count,
                read_widths: stats.read_widths,
                write_widths: stats.write_widths,
                read_sites_hex: stats.read_sites.iter().map(|site| format!("0x{site:x}")).collect(),
                write_sites_hex: stats.write_sites.iter().map(|site| format!("0x{site:x}")).collect(),
            }
        })
        .collect();

    (exported_fields, returned_fields.into_iter().collect())
}

fn infer_method_shape(
    fields: &[ThisFieldAccess],
    returned_fields: &[u64],
    is_64bit: bool,
) -> MethodShapeEvidence {
    // Vptr observations and unresolved offset-zero accesses are deliberately excluded from
    // semantic field classification. They remain in field_accesses with their access_kind.
    let semantic_fields: Vec<&ThisFieldAccess> = fields
        .iter()
        .filter(|field| field.access_kind == "field_candidate")
        .collect();
    let semantic_offsets: HashSet<u64> = semantic_fields.iter().map(|field| field.offset).collect();
    let semantic_returns: Vec<u64> = returned_fields
        .iter()
        .copied()
        .filter(|offset| semantic_offsets.contains(offset))
        .collect();

    let mut classification = "no_receiver_field_access_observed";
    let mut confidence = "unknown";
    let only_field = semantic_fields.first().copied().filter(|_| semantic_fields.len() == 1);

    if semantic_fields.is_empty() {
        if fields.iter().any(|field| {
            field.access_kind == "vptr_candidate"
                || field.access_kind == "possible_secondary_vptr_candidate"
        }) {
            classification = "vptr_access_only_candidate";
            confidence = "low";
        } else if fields.iter().any(|field| field.access_kind == "ambiguous_vptr_or_field") {
            classification = "ambiguous_receiver_access_only";
        }
    } else if let (Some(field), [returned]) = (only_field, semantic_returns.as_slice()) {
        if field.offset == *returned && field.read_count > 0 && field.write_count == 0 {
            classification = "direct_single_field_return_candidate";
            confidence = "medium";
        }
    }

    if confidence == "unknown" && !semantic_fields.is_empty() {
        if let Some(field) = only_field {
            if field.read_count > 0 && field.write_count == 0 {
                classification = "single_field_read_candidate";
                confidence = "low";
            } else if field.write_count > 0 && field.read_count == 0 {
                classification = "single_field_write_candidate";
                confidence = "low";
            } else if field.read_count > 0 && field.write_count > 0 {
                classification = "single_field_mutator_candidate";
                confidence = "low";
            }
        } else {
            classification = "multi_field_access_candidate";
            confidence = "low";
        }
    }

    let note = if semantic_fields.is_empty() && !fields.is_empty() {
        "No semantic field shape was inferred because the observed receiver-relative accesses were classified as vptr candidates or ambiguous offset-zero accesses. These remain visible for review but are excluded from field/name inference. Other receiver-relative accesses are still candidates, not proven source-level fields."
    } else {
        "Receiver-relative LOAD/STORE evidence is inferred from the AArch64 x0 member-function receiver hypothesis. RTTI/vtable-supported vptr accesses and ambiguous offset-zero accesses are excluded from semantic field-shape inference. Field candidates are not source-level field names or proven C++ types. Branches and calls invalidate volatile provenance; this is not a path-sensitive CFG/SSA merge."
    };

    MethodShapeEvidence {
        classification: classification.to_string(),
        confidence: confidence.to_string(),
        returned_field_offsets: semantic_returns
            .iter()
            .map(|offset| format_hex(*offset, is_64bit))
            .collect(),
        analysis_scope: "sequential_sleigh_pcode_with_receiver_provenance_and_rtti_vptr_filter".to_string(),
        note: note.to_string(),
    }
}

pub fn format_hex(val: u64, is_64bit: bool) -> String {
    if is_64bit {
        format!("0x{val:08x}")
    } else {
        format!("0x{:08x}", val as u32)
    }
}

fn make_unique_c_ident(raw: &str, vaddr: u64, used: &mut HashSet<String>) -> String {
    // Strip function parameter lists so `StartGamePacket::_read(ReadOnlyBinaryStream&)` -> `StartGamePacket___read`
    let base_head = raw.split('(').next().unwrap_or(raw).trim();
    let mut sanitized = String::with_capacity(base_head.len().min(80) + 12);
    for ch in base_head.chars() {
        if sanitized.len() >= 72 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            sanitized.push(ch);
        } else if ch == ':' {
            sanitized.push('_');
        } else if ch == '~' {
            sanitized.push_str("dtor_");
        }
    }
    while sanitized.contains("___") {
        sanitized = sanitized.replace("___", "__");
    }
    let trimmed = sanitized.trim_matches('_');
    let mut candidate = if trimmed.is_empty() {
        format!("sub_{vaddr:x}")
    } else if trimmed.as_bytes()[0].is_ascii_digit() {
        format!("fn_{trimmed}")
    } else {
        trimmed.to_string()
    };

    if !used.insert(candidate.clone()) {
        candidate = format!("{candidate}_{vaddr:x}");
        used.insert(candidate.clone());
    }
    candidate
}

#[cfg(test)]
mod semantic_pcode_tests {
    use super::*;
    use ghidra_decompiler::{InstructionPcode, PcodeOperation, PcodeVarnode};

    fn reg(offset: u64, size: u32) -> PcodeVarnode {
        PcodeVarnode { space: "register".to_string(), offset, size }
    }

    fn unique(offset: u64, size: u32) -> PcodeVarnode {
        PcodeVarnode { space: "unique".to_string(), offset, size }
    }

    fn constant(value: u64, size: u32) -> PcodeVarnode {
        PcodeVarnode { space: "const".to_string(), offset: value, size }
    }

    fn instruction(address: u64, operations: Vec<PcodeOperation>) -> InstructionPcode {
        InstructionPcode { address, length: 4, operations }
    }

    fn operation(
        opcode: OpCode,
        output: Option<PcodeVarnode>,
        inputs: Vec<PcodeVarnode>,
        space: Option<&str>,
    ) -> PcodeOperation {
        PcodeOperation {
            opcode,
            output,
            inputs,
            space: space.map(str::to_string),
        }
    }

    #[test]
    fn recovers_receiver_field_load_return_through_copy_and_add() {
        let receiver = reg(0, 8);
        let instructions = vec![
            instruction(0x1000, vec![operation(
                OpCode::IntAdd, Some(reg(16, 8)), vec![receiver.clone(), constant(0x28, 8)], None
            )]),
            instruction(0x1004, vec![operation(
                OpCode::Load, Some(unique(0x100, 4)), vec![constant(0, 4), reg(16, 8)], Some("ram")
            )]),
            instruction(0x1008, vec![operation(
                OpCode::Copy, Some(reg(0, 4)), vec![unique(0x100, 4)], None
            )]),
            instruction(0x100c, vec![operation(
                OpCode::Return, None, vec![constant(0, 8), reg(0, 4)], None
            )]),
        ];

        let (fields, returned) = recover_receiver_field_accesses(&instructions, &receiver, &[], &BTreeMap::new());
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].offset, 0x28);
        assert_eq!(fields[0].read_count, 1);
        assert_eq!(fields[0].read_widths, vec![4]);
        assert_eq!(fields[0].write_count, 0);
        assert_eq!(returned, vec![0x28]);

        let shape = infer_method_shape(&fields, &returned, true);
        assert_eq!(shape.classification, "direct_single_field_return_candidate");
        assert_eq!(shape.confidence, "medium");
    }

    #[test]
    fn recovers_receiver_field_store_as_write_evidence() {
        let receiver = reg(0, 8);
        let instructions = vec![
            instruction(0x2000, vec![operation(
                OpCode::IntAdd, Some(reg(16, 8)), vec![receiver.clone(), constant(0x34, 8)], None
            )]),
            instruction(0x2004, vec![operation(
                OpCode::Store,
                None,
                vec![constant(0, 4), reg(16, 8), reg(8, 4)],
                Some("ram"),
            )]),
        ];

        let (fields, returned) = recover_receiver_field_accesses(&instructions, &receiver, &[], &BTreeMap::new());
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].offset, 0x34);
        assert_eq!(fields[0].write_count, 1);
        assert_eq!(fields[0].write_widths, vec![4]);
        assert!(returned.is_empty());
        assert_eq!(
            infer_method_shape(&fields, &returned, true).classification,
            "single_field_write_candidate"
        );
    }

    #[test]
    fn conditional_branch_does_not_reuse_volatile_receiver_aliases() {
        let receiver = reg(0, 8);
        let instructions = vec![
            instruction(0x3000, vec![operation(
                OpCode::IntAdd, Some(reg(16, 8)), vec![receiver.clone(), constant(0x18, 8)], None
            )]),
            instruction(0x3004, vec![operation(
                OpCode::Cbranch, None, vec![constant(0x20, 8), constant(1, 1)], None
            )]),
            instruction(0x3008, vec![operation(
                OpCode::Load, Some(reg(24, 4)), vec![constant(0, 4), reg(16, 8)], Some("ram")
            )]),
        ];

        let (fields, _) = recover_receiver_field_accesses(&instructions, &receiver, &[], &BTreeMap::new());
        assert!(fields.is_empty());
    }
    fn test_vptr_layout(offsets: &[(u64, &str)]) -> BTreeMap<u64, Vec<String>> {
        let mut layout = BTreeMap::new();
        for (offset, class_name) in offsets {
            layout.entry(*offset).or_insert_with(Vec::new).push((*class_name).to_string());
        }
        layout
    }

    #[test]
    fn primary_vptr_access_is_excluded_from_field_shape_inference() {
        let receiver = reg(0, 8);
        let instructions = vec![
            instruction(0x4000, vec![operation(
                OpCode::Load, Some(unique(0x400, 8)),
                vec![constant(0, 4), receiver.clone()], Some("ram")
            )]),
            instruction(0x4004, vec![operation(
                OpCode::IntAdd, Some(reg(16, 8)),
                vec![receiver.clone(), constant(0x28, 8)], None
            )]),
            instruction(0x4008, vec![operation(
                OpCode::Load, Some(unique(0x408, 4)),
                vec![constant(0, 4), reg(16, 8)], Some("ram")
            )]),
        ];

        let layout = test_vptr_layout(&[(0, "Player")]);
        let (accesses, returned) =
            recover_receiver_field_accesses(&instructions, &receiver, &[], &layout);

        assert_eq!(accesses.len(), 2);
        assert_eq!(accesses[0].offset, 0);
        assert_eq!(accesses[0].access_kind, "vptr_candidate");
        assert_eq!(accesses[0].layout_evidence.len(), 1);
        assert_eq!(accesses[1].offset, 0x28);
        assert_eq!(accesses[1].access_kind, "field_candidate");
        assert_eq!(
            infer_method_shape(&accesses, &returned, true).classification,
            "single_field_read_candidate"
        );
    }

    #[test]
    fn offset_zero_without_layout_evidence_stays_ambiguous() {
        let receiver = reg(0, 8);
        let instructions = vec![instruction(0x5000, vec![operation(
            OpCode::Load, Some(unique(0x500, 8)),
            vec![constant(0, 4), receiver.clone()], Some("ram")
        )])];

        let (accesses, returned) =
            recover_receiver_field_accesses(&instructions, &receiver, &[], &BTreeMap::new());

        assert_eq!(accesses.len(), 1);
        assert_eq!(accesses[0].access_kind, "ambiguous_vptr_or_field");
        assert_eq!(
            infer_method_shape(&accesses, &returned, true).classification,
            "ambiguous_receiver_access_only"
        );
        assert_eq!(infer_method_shape(&accesses, &returned, true).confidence, "unknown");
    }

    #[test]
    fn secondary_vtable_layout_is_reported_as_possible_vptr_not_field() {
        let receiver = reg(0, 8);
        let instructions = vec![
            instruction(0x6000, vec![operation(
                OpCode::IntAdd, Some(reg(16, 8)),
                vec![receiver.clone(), constant(0x20, 8)], None
            )]),
            instruction(0x6004, vec![operation(
                OpCode::Load, Some(unique(0x600, 8)),
                vec![constant(0, 4), reg(16, 8)], Some("ram")
            )]),
        ];

        let layout = test_vptr_layout(&[(0x20, "Player")]);
        let (accesses, returned) =
            recover_receiver_field_accesses(&instructions, &receiver, &[], &layout);

        assert_eq!(accesses.len(), 1);
        assert_eq!(accesses[0].access_kind, "possible_secondary_vptr_candidate");
        assert_eq!(
            infer_method_shape(&accesses, &returned, true).classification,
            "vptr_access_only_candidate"
        );
    }

    #[test]
    fn shared_owner_layout_requires_an_offset_common_to_all_owners() {
        use crate::rtti_vtables::{RecoveredVtable, RttiVtableDatabase};

        let make_vtable = |class_name: &str, offset_to_top: i64| RecoveredVtable {
            class_name: class_name.to_string(),
            raw_zts: String::new(),
            vtable_header_vaddr: 0,
            address_point_vaddr: 0,
            rtti_vaddr: 0,
            offset_to_top,
            base_classes: Vec::new(),
            ancestry_chain: vec![class_name.to_string()],
            slots: Vec::new(),
        };
        let mut owner_candidates = HashMap::new();
        owner_candidates.insert(0x7000, vec![("Player".to_string(), 1), ("Mob".to_string(), 2)]);
        let db = RttiVtableDatabase {
            rtti_by_vaddr: BTreeMap::new(),
            all_vtables: vec![
                make_vtable("Player", 0),
                make_vtable("Player", -0x20),
                make_vtable("Mob", 0),
            ],
            primary_vtables_by_class: BTreeMap::new(),
            vtable_by_address_point: BTreeMap::new(),
            method_owner_candidates: owner_candidates,
            method_owner_hints: HashMap::new(),
        };

        let offsets = known_vptr_offsets_for_method(0x7000, "shared_vtable_impl", &db);
        assert_eq!(offsets.keys().copied().collect::<Vec<_>>(), vec![0]);
        assert_eq!(offsets.get(&0).unwrap().len(), 2);
    }

}
