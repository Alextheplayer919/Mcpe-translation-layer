use std::collections::HashMap;
use std::fs::File;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde::Serialize;
use serde_json::json;

use crate::arm64_analyzer::AArch64XrefIndex;
use crate::bedrock_121111::Bedrock121111Analyzer;
use crate::elf_mapper::MappedElf;
use crate::ghidra_engine::{
    decompile_function_with_ghidra, format_hex, resolve_callee_display_name,
};
use crate::rtti_vtables::{RecoveredVtable, RttiVtableDatabase};

pub struct LoadedBedrockSession {
    pub so_path: PathBuf,
    pub file_size: usize,
    pub elf: MappedElf,
    pub rtti_db: RttiVtableDatabase,
    pub xref_idx: AArch64XrefIndex,
    pub custom_fn_names: HashMap<u64, String>,
}

static GLOBAL_SESSION: OnceLock<Mutex<Option<Arc<LoadedBedrockSession>>>> = OnceLock::new();

fn session_slot() -> &'static Mutex<Option<Arc<LoadedBedrockSession>>> {
    GLOBAL_SESSION.get_or_init(|| Mutex::new(None))
}

#[derive(Serialize)]
pub struct SearchHit {
    pub kind: String, // "class_vtable", "function", "symbol", "rodata_string", "address"
    pub title: String,
    pub subtitle: String,
    pub target_spec: String,
    pub address_hex: String,
}

#[derive(Serialize)]
struct VtableExportEntry<'a> {
    class_name: &'a str,
    raw_zts: &'a str,
    vtable_vaddr_hex: String,
    rtti_vaddr_hex: String,
    base_classes: &'a [String],
    ancestry_chain: &'a [String],
    slots: Vec<VtableSlotExport>,
}

#[derive(Serialize)]
struct VtableSlotExport {
    slot_index: usize,
    slot_vaddr_hex: String,
    target_vaddr_hex: String,
    is_thumb: bool,
    is_pure_virtual: bool,
    resolved_name: String,
}

#[derive(Serialize)]
struct SymbolExportEntry<'a> {
    mangled: &'a str,
    demangled: &'a str,
    vaddr_hex: String,
    file_offset_hex: Option<String>,
    size: u64,
    is_thumb: bool,
}

pub fn open_or_reuse_session(so_path: &Path) -> Result<Arc<LoadedBedrockSession>, String> {
    {
        let guard = session_slot()
            .lock()
            .map_err(|_| "Session mutex poisoned".to_string())?;
        if let Some(existing) = guard.as_ref() {
            if existing.so_path == so_path {
                if let Ok(meta) = std::fs::metadata(so_path) {
                    if meta.len() as usize == existing.file_size {
                        return Ok(Arc::clone(existing));
                    }
                }
            }
        }
    }

    let elf = MappedElf::open(so_path)?;
    let file_size = elf.file_size();
    let rtti_db = RttiVtableDatabase::recover(&elf);
    let xref_idx = AArch64XrefIndex::build(&elf, &rtti_db);

    let session = Arc::new(LoadedBedrockSession {
        so_path: so_path.to_path_buf(),
        file_size,
        elf,
        rtti_db,
        xref_idx,
        custom_fn_names: HashMap::new(),
    });

    let mut guard = session_slot()
        .lock()
        .map_err(|_| "Session mutex poisoned".to_string())?;
    *guard = Some(Arc::clone(&session));
    Ok(session)
}

pub fn analyze_121111_and_write_json(
    so_path: &Path,
    apk_version_hint: Option<&str>,
    decompile_packets: bool,
    extract_registries: bool,
    include_all_vtables: bool,
    output_json_path: &Path,
) -> Result<String, String> {
    let elf = MappedElf::open(so_path)?;
    let file_size = elf.file_size();
    let rtti_db = RttiVtableDatabase::recover(&elf);
    let xref_idx = AArch64XrefIndex::build(&elf, &rtti_db);

    let (report, custom_fn_names) = Bedrock121111Analyzer::analyze(
        &elf,
        &rtti_db,
        &xref_idx,
        apk_version_hint,
        decompile_packets,
        extract_registries,
    );

    // Export vtables (prioritize Packet, Block, Item, Actor, Payload, Cereal, Stream, Chunk classes, up to cap)
    let vtable_cap = if include_all_vtables { 6000usize } else { 1500usize };
    let mut selected_vtables: Vec<&RecoveredVtable> = rtti_db
        .primary_vtables_by_class
        .values()
        .filter(|vt| is_relevant_export_class(&vt.class_name))
        .collect();
    if selected_vtables.len() < vtable_cap {
        for vt in rtti_db.primary_vtables_by_class.values() {
            if selected_vtables.len() >= vtable_cap {
                break;
            }
            if !is_relevant_export_class(&vt.class_name) {
                selected_vtables.push(vt);
            }
        }
    } else {
        selected_vtables.truncate(vtable_cap);
    }

    let exported_vtables: Vec<VtableExportEntry<'_>> = selected_vtables
        .iter()
        .map(|vt| {
            let slots = vt
                .slots
                .iter()
                .take(96)
                .map(|s| {
                    let resolved = if s.is_pure_virtual {
                        "__cxa_pure_virtual".to_string()
                    } else {
                        resolve_callee_display_name(s.target_vaddr, &elf, &rtti_db, &custom_fn_names)
                    };
                    VtableSlotExport {
                        slot_index: s.slot_index,
                        slot_vaddr_hex: format_hex(s.slot_vaddr, elf.is_64bit),
                        target_vaddr_hex: format_hex(s.target_vaddr, elf.is_64bit),
                        is_thumb: s.is_thumb,
                        is_pure_virtual: s.is_pure_virtual,
                        resolved_name: resolved,
                    }
                })
                .collect();
            VtableExportEntry {
                class_name: &vt.class_name,
                raw_zts: &vt.raw_zts,
                vtable_vaddr_hex: format_hex(vt.address_point_vaddr, elf.is_64bit),
                rtti_vaddr_hex: format_hex(vt.rtti_vaddr, elf.is_64bit),
                base_classes: &vt.base_classes,
                ancestry_chain: &vt.ancestry_chain,
                slots,
            }
        })
        .collect();

    let exported_dynsyms: Vec<SymbolExportEntry<'_>> = elf
        .all_symbols
        .iter()
        .filter(|s| !s.name.is_empty() && s.vaddr != 0)
        .take(15_000)
        .map(|s| SymbolExportEntry {
            mangled: &s.name,
            demangled: &s.demangled,
            vaddr_hex: format_hex(s.vaddr, elf.is_64bit),
            file_offset_hex: elf
                .vaddr_to_offset(s.vaddr)
                .map(|o| format_hex(o as u64, elf.is_64bit)),
            size: s.size,
            is_thumb: s.is_thumb,
        })
        .collect();

    let full_payload = json!({
        "ok": true,
        "engine": "mcpe_ghidra_rust + ghidra-decompiler 12.2 (pure Rust)",
        "ghidraLanguageId": elf.ghidra_language_id(),
        "report": report,
        "vtables": exported_vtables,
        "dynsyms": exported_dynsyms,
    });

    if let Some(parent) = output_json_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let out_file = File::create(output_json_path)
        .map_err(|e| format!("Failed to create output JSON '{}': {e}", output_json_path.display()))?;
    let writer = BufWriter::with_capacity(256 * 1024, out_file);
    serde_json::to_writer(writer, &full_payload)
        .map_err(|e| format!("Failed to serialize 1.21.111 JSON report: {e}"))?;

    let summary_json = json!({
        "ok": true,
        "abi": elf.abi_name(),
        "ghidraLanguageId": elf.ghidra_language_id(),
        "rttiClassesCount": rtti_db.rtti_by_vaddr.len(),
        "vtablesCount": rtti_db.primary_vtables_by_class.len(),
        "ehFrameCount": elf.eh_frame_funcs.len(),
        "dynsymCount": elf.dynsyms.len(),
    })
    .to_string();

    // Cache hydrated session for instant interactive Ghidra UI inspection!
    let session = Arc::new(LoadedBedrockSession {
        so_path: so_path.to_path_buf(),
        file_size,
        elf,
        rtti_db,
        xref_idx,
        custom_fn_names,
    });
    if let Ok(mut guard) = session_slot().lock() {
        *guard = Some(session);
    }

    Ok(summary_json)
}

pub fn session_status_json() -> String {
    let Ok(guard) = session_slot().lock() else {
        return json!({ "ok": false, "loaded": false, "error": "Session lock poisoned" }).to_string();
    };
    let Some(sess) = guard.as_ref() else {
        return json!({ "ok": true, "loaded": false }).to_string();
    };
    json!({
        "ok": true,
        "loaded": true,
        "soPath": sess.so_path.to_string_lossy(),
        "fileSizeBytes": sess.file_size,
        "abi": sess.elf.abi_name(),
        "is64Bit": sess.elf.is_64bit,
        "ghidraLanguageId": sess.elf.ghidra_language_id(),
        "rttiClassesCount": sess.rtti_db.rtti_by_vaddr.len(),
        "vtablesCount": sess.rtti_db.primary_vtables_by_class.len(),
        "ehFrameFunctionsCount": sess.elf.eh_frame_funcs.len(),
        "dynsymCount": sess.elf.dynsyms.len(),
        "interestingStringsCount": sess.xref_idx.interesting_strings.len(),
    })
    .to_string()
}

pub fn search_session_json(query: &str, limit: usize) -> String {
    let cap = limit.clamp(1, 200);
    let q = query.trim();
    let q_lower = q.to_ascii_lowercase();

    let Ok(guard) = session_slot().lock() else {
        return json!({ "ok": false, "error": "Session lock poisoned" }).to_string();
    };
    let Some(sess) = guard.as_ref() else {
        return json!({ "ok": false, "error": "No libminecraftpe.so session loaded yet" }).to_string();
    };

    let mut hits: Vec<SearchHit> = Vec::new();

    // 1. Direct hex address query (`0x...`)
    if let Some(hex_part) = q_lower.strip_prefix("0x") {
        if let Ok(addr) = u64::from_str_radix(hex_part, 16) {
            if sess.elf.is_executable_vaddr(addr) {
                let disp = resolve_callee_display_name(
                    addr,
                    &sess.elf,
                    &sess.rtti_db,
                    &sess.custom_fn_names,
                );
                let hex_str = format_hex(addr, sess.elf.is_64bit);
                hits.push(SearchHit {
                    kind: "address".to_string(),
                    title: disp,
                    subtitle: format!("Executable VMA ({})", sess.elf.ghidra_language_id()),
                    target_spec: hex_str.clone(),
                    address_hex: hex_str,
                });
            }
        }
    }

    // 2. Recovered RTTI C++ classes & vtables
    for (cls, vt) in &sess.rtti_db.primary_vtables_by_class {
        if hits.len() >= cap {
            break;
        }
        if q_lower.is_empty() || cls.to_ascii_lowercase().contains(&q_lower) {
            let vhex = format_hex(vt.address_point_vaddr, sess.elf.is_64bit);
            let parent_info = if vt.base_classes.is_empty() {
                format!("{} virtual slots", vt.slots.len())
            } else {
                format!(": {} ({} slots)", vt.base_classes.join(", "), vt.slots.len())
            };
            hits.push(SearchHit {
                kind: "class_vtable".to_string(),
                title: cls.clone(),
                subtitle: parent_info,
                target_spec: format!("vtable:{cls}"),
                address_hex: vhex,
            });
        }
    }

    // 3. Custom inferred Packet & BinaryStream methods
    if !q_lower.is_empty() {
        let mut custom_list: Vec<(u64, &String)> = sess
            .custom_fn_names
            .iter()
            .filter(|(_, name)| name.to_ascii_lowercase().contains(&q_lower))
            .map(|(&a, n)| (a, n))
            .collect();
        custom_list.sort_by(|a, b| a.1.cmp(b.1));
        for (addr, name) in custom_list {
            if hits.len() >= cap {
                break;
            }
            let hex_s = format_hex(addr, sess.elf.is_64bit);
            hits.push(SearchHit {
                kind: "function".to_string(),
                title: name.clone(),
                subtitle: format!("Recovered C++ method @ {hex_s}"),
                target_spec: hex_s.clone(),
                address_hex: hex_s,
            });
        }
    }

    // 4. .dynsym / .symtab C++ & JNI functions
    for sym in &sess.elf.all_symbols {
        if hits.len() >= cap {
            break;
        }
        if sym.vaddr == 0 || sym.st_type != 2 || sym.name.is_empty() {
            continue;
        }
        if q_lower.is_empty()
            || sym.demangled.to_ascii_lowercase().contains(&q_lower)
            || sym.name.to_ascii_lowercase().contains(&q_lower)
        {
            let raw_call_addr = if sess.elf.is_64bit {
                sym.vaddr
            } else if sym.is_thumb {
                sym.vaddr | 1
            } else {
                sym.vaddr
            };
            let hex_s = format_hex(sym.vaddr, sess.elf.is_64bit);
            hits.push(SearchHit {
                kind: "symbol".to_string(),
                title: sym.demangled.clone(),
                subtitle: format!("ELF FUNC ({} B) @ {hex_s}", sym.size),
                target_spec: format!("0x{raw_call_addr:x}"),
                address_hex: hex_s,
            });
        }
    }

    // 5. .rodata "minecraft:*" & protocol strings -> jump directly to referencing function!
    if !q_lower.is_empty() {
        for (&str_vaddr, text) in &sess.xref_idx.interesting_strings {
            if hits.len() >= cap {
                break;
            }
            if text.to_ascii_lowercase().contains(&q_lower) {
                let xref_fn = sess
                    .xref_idx
                    .string_xrefs
                    .get(&str_vaddr)
                    .and_then(|v| v.first())
                    .and_then(|&pc| sess.xref_idx.containing_function_start(pc, &sess.elf));
                if let Some(fn_addr) = xref_fn {
                    let fn_hex = format_hex(fn_addr, sess.elf.is_64bit);
                    hits.push(SearchHit {
                        kind: "rodata_string".to_string(),
                        title: format!("{text:?}"),
                        subtitle: format!("String xref -> function {fn_hex}"),
                        target_spec: fn_hex.clone(),
                        address_hex: fn_hex,
                    });
                }
            }
        }
    }

    json!({
        "ok": true,
        "query": q,
        "count": hits.len(),
        "hits": hits,
    })
    .to_string()
}

pub fn inspect_vtable_json(class_name: &str) -> String {
    let Ok(guard) = session_slot().lock() else {
        return json!({ "ok": false, "error": "Session lock poisoned" }).to_string();
    };
    let Some(sess) = guard.as_ref() else {
        return json!({ "ok": false, "error": "No libminecraftpe.so session loaded yet" }).to_string();
    };

    let target_cls = class_name.trim().strip_prefix("vtable:").unwrap_or(class_name.trim());
    let vt_opt = sess
        .rtti_db
        .primary_vtables_by_class
        .get(target_cls)
        .or_else(|| {
            let lower = target_cls.to_ascii_lowercase();
            sess.rtti_db
                .primary_vtables_by_class
                .iter()
                .find(|(k, _)| k.to_ascii_lowercase() == lower || k.to_ascii_lowercase().contains(&lower))
                .map(|(_, v)| v)
        });

    let Some(vt) = vt_opt else {
        return json!({
            "ok": false,
            "error": format!("No RTTI vtable found matching '{target_cls}'")
        })
        .to_string();
    };

    let slots: Vec<serde_json::Value> = vt
        .slots
        .iter()
        .map(|s| {
            let resolved = if s.is_pure_virtual {
                "__cxa_pure_virtual".to_string()
            } else {
                resolve_callee_display_name(
                    s.target_vaddr,
                    &sess.elf,
                    &sess.rtti_db,
                    &sess.custom_fn_names,
                )
            };
            let target_spec = if s.is_pure_virtual {
                "".to_string()
            } else if s.is_thumb {
                format!("0x{:x}", s.target_vaddr | 1)
            } else {
                format!("0x{:x}", s.target_vaddr)
            };
            json!({
                "slotIndex": s.slot_index,
                "slotVaddrHex": format_hex(s.slot_vaddr, sess.elf.is_64bit),
                "targetVaddrHex": format_hex(s.target_vaddr, sess.elf.is_64bit),
                "isThumb": s.is_thumb,
                "isPureVirtual": s.is_pure_virtual,
                "resolvedName": resolved,
                "decompileTarget": target_spec,
            })
        })
        .collect();

    let ctor_xrefs: Vec<String> = sess
        .xref_idx
        .vtable_xrefs
        .get(&vt.address_point_vaddr)
        .map(|pcs| {
            pcs.iter()
                .take(8)
                .filter_map(|&pc| sess.xref_idx.containing_function_start(pc, &sess.elf))
                .map(|f| format_hex(f, sess.elf.is_64bit))
                .collect()
        })
        .unwrap_or_default();

    json!({
        "ok": true,
        "className": vt.class_name,
        "rawZts": vt.raw_zts,
        "vtableAddressPointHex": format_hex(vt.address_point_vaddr, sess.elf.is_64bit),
        "rttiVaddrHex": format_hex(vt.rtti_vaddr, sess.elf.is_64bit),
        "baseClasses": vt.base_classes,
        "ancestryChain": vt.ancestry_chain,
        "constructorCandidatesHex": ctor_xrefs,
        "slots": slots,
    })
    .to_string()
}

pub fn decompile_target_json(target_spec: &str) -> String {
    let sess = {
        let Ok(guard) = session_slot().lock() else {
            return json!({ "ok": false, "error": "Session lock poisoned" }).to_string();
        };
        let Some(s) = guard.as_ref() else {
            return json!({ "ok": false, "error": "No libminecraftpe.so session loaded yet" }).to_string();
        };
        Arc::clone(s)
    };

    let spec = target_spec.trim();
    if let Some(cls) = spec.strip_prefix("vtable:") {
        return inspect_vtable_json(cls);
    }

    // Resolve spec -> (raw_vaddr, is_thumb, display_name, mangled_opt, size_opt)
    let resolved: Option<(u64, bool, String, Option<String>, Option<u64>)> =
        if let Some(hex_part) = spec.strip_prefix("0x").or_else(|| spec.strip_prefix("0X")) {
            u64::from_str_radix(hex_part, 16).ok().map(|raw_addr| {
                let is_thumb = !sess.elf.is_64bit && (raw_addr & 1) != 0;
                let clean_addr = if !sess.elf.is_64bit { raw_addr & !1 } else { raw_addr };
                let sym_opt = sess.elf.symbol_by_vaddr.get(&clean_addr).map(|&i| &sess.elf.all_symbols[i]);
                let disp = resolve_callee_display_name(
                    clean_addr,
                    &sess.elf,
                    &sess.rtti_db,
                    &sess.custom_fn_names,
                );
                let thumb_flag = is_thumb || sym_opt.map(|s| s.is_thumb).unwrap_or(false);
                let sz = sym_opt
                    .and_then(|s| (s.size > 0).then_some(s.size))
                    .or_else(|| sess.elf.eh_frame_function_size(clean_addr));
                (
                    clean_addr,
                    thumb_flag,
                    disp,
                    sym_opt.map(|s| s.name.clone()),
                    sz,
                )
            })
        } else {
            let lower = spec.to_ascii_lowercase();
            // Try custom_fn_names first, then ELF symbols
            sess.custom_fn_names
                .iter()
                .find(|(_, n)| n.to_ascii_lowercase() == lower || n.to_ascii_lowercase().contains(&lower))
                .map(|(&addr, n)| (addr, false, n.clone(), None, sess.elf.eh_frame_function_size(addr)))
                .or_else(|| {
                    sess.elf
                        .all_symbols
                        .iter()
                        .find(|s| {
                            s.vaddr != 0
                                && s.st_type == 2
                                && (s.demangled.to_ascii_lowercase() == lower
                                    || s.name.to_ascii_lowercase() == lower
                                    || s.demangled.to_ascii_lowercase().contains(&lower))
                        })
                        .map(|s| {
                            (
                                s.vaddr,
                                s.is_thumb,
                                s.demangled.clone(),
                                Some(s.name.clone()),
                                (s.size > 0).then_some(s.size),
                            )
                        })
                })
        };

    let Some((addr, is_thumb, disp_name, mangled_opt, size_opt)) = resolved else {
        return json!({
            "ok": false,
            "error": format!("Could not resolve function or address '{spec}'")
        })
        .to_string();
    };

    match decompile_function_with_ghidra(
        &sess.elf,
        &sess.rtti_db,
        &sess.xref_idx,
        &sess.custom_fn_names,
        addr,
        is_thumb,
        "interactive_ghidra",
        &disp_name,
        mangled_opt.as_deref(),
        size_opt,
    ) {
        Ok(dec) => json!({
            "ok": true,
            "ghidraLanguageId": sess.elf.ghidra_language_id(),
            "function": dec,
        })
        .to_string(),
        Err(err) => json!({
            "ok": false,
            "error": err,
        })
        .to_string(),
    }
}

fn is_relevant_export_class(cls: &str) -> bool {
    cls.contains("Packet")
        || cls.contains("Payload")
        || cls.contains("cereal")
        || cls.contains("Block")
        || cls.contains("Item")
        || cls.contains("Actor")
        || cls.contains("Mob")
        || cls.contains("Player")
        || cls.contains("Chunk")
        || cls.contains("Biome")
        || cls.contains("Container")
        || cls.contains("Inventory")
        || cls.contains("BinaryStream")
        || cls.contains("Tag")
        || cls.contains("Network")
}
