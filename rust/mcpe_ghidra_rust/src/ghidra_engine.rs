use std::collections::{HashMap, HashSet};

use ghidra_decompiler::Program;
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
pub struct GhidraDecompiledFunction {
    pub role: String,
    pub mangled_symbol: String,
    pub demangled_symbol: String,
    pub virtual_address: u64,
    pub virtual_address_hex: String,
    pub file_offset_hex: Option<String>,
    pub size_bytes: u64,
    pub instruction_mode: String,
    pub accessed_this_offsets: Vec<String>,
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

    // 3. Extract Ghidra P-code IR summary
    let (pcode_op_count, pcode_preview) = match program.pcode(entry_vaddr, (est_size / 4).clamp(4, 64) as usize) {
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
            (total, preview)
        }
        Err(_) => (0, Vec::new()),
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
        virtual_address: entry_vaddr,
        virtual_address_hex: format_hex(entry_vaddr, elf.is_64bit),
        file_offset_hex: elf
            .vaddr_to_offset(entry_vaddr)
            .map(|o| format_hex(o as u64, elf.is_64bit)),
        size_bytes: est_size,
        instruction_mode: mode.to_string(),
        accessed_this_offsets: facts.this_offsets.iter().map(|o| format!("0x{o:x}")).collect(),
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
