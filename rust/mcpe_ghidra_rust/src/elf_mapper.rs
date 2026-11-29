use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::path::Path;

use memmap2::Mmap;
use serde::Serialize;

pub const EM_386: u16 = 3;
pub const EM_ARM: u16 = 40;
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_GNU_EH_FRAME: u32 = 0x6474_e550;

const PF_X: u32 = 0x1;
const PF_W: u32 = 0x2;
const PF_R: u32 = 0x4;

const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const SHT_ANDROID_REL: u32 = 0x6000_0001;
const SHT_ANDROID_RELA: u32 = 0x6000_0002;

const DT_NEEDED: i64 = 1;
const DT_PLTRELSZ: i64 = 2;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_STRSZ: i64 = 10;
const DT_SONAME: i64 = 14;
const DT_REL: i64 = 17;
const DT_RELSZ: i64 = 18;
const DT_PLTREL: i64 = 20;
const DT_JMPREL: i64 = 23;
const DT_ANDROID_REL: i64 = 0x6000_000f;
const DT_ANDROID_RELSZ: i64 = 0x6000_0010;
const DT_ANDROID_RELA: i64 = 0x6000_0011;
const DT_ANDROID_RELASZ: i64 = 0x6000_0012;

// Relocation types
const R_ARM_ABS32: u32 = 2;
const R_ARM_GLOB_DAT: u32 = 21;
const R_ARM_JUMP_SLOT: u32 = 22;
const R_ARM_RELATIVE: u32 = 23;

const R_AARCH64_ABS64: u32 = 257;
const R_AARCH64_GLOB_DAT: u32 = 1025;
const R_AARCH64_JUMP_SLOT: u32 = 1026;
const R_AARCH64_RELATIVE: u32 = 1027;

enum ElfBacking {
    Mmap(Mmap),
    Bytes(Vec<u8>),
}

impl ElfBacking {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            ElfBacking::Mmap(m) => &m[..],
            ElfBacking::Bytes(b) => b.as_slice(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct LoadSegment {
    pub file_offset: u64,
    pub vaddr: u64,
    pub file_size: u64,
    pub mem_size: u64,
    pub flags: u32,
    pub align: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SectionInfo {
    pub index: usize,
    pub name: String,
    pub sh_type: u32,
    pub flags: u64,
    pub vaddr: u64,
    pub file_offset: u64,
    pub size: u64,
    pub entsize: u64,
    pub link: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct ParsedSymbol {
    pub name: String,
    pub demangled: String,
    pub raw_value: u64,
    pub vaddr: u64,
    pub size: u64,
    pub is_thumb: bool,
    pub st_type: u8,
    pub st_bind: u8,
    pub shndx: u16,
}

#[derive(Clone, Debug)]
pub enum RelocTarget {
    Relative(u64),
    Symbol {
        sym_name: String,
        sym_vaddr: u64,
        addend: i64,
    },
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct EhFrameFunc {
    pub start: u64,
    pub size: u64,
}

pub struct MappedElf {
    backing: ElfBacking,
    pub is_64bit: bool,
    pub machine: u16,
    pub entry_point: u64,
    pub soname: Option<String>,
    pub needed_libs: Vec<String>,
    pub load_segments: Vec<LoadSegment>,
    pub sections: Vec<SectionInfo>,
    pub dynsyms: Vec<ParsedSymbol>,
    pub all_symbols: Vec<ParsedSymbol>,
    pub symbol_by_vaddr: BTreeMap<u64, usize>,
    pub relocations: HashMap<u64, RelocTarget>,
    pub plt_stubs: HashMap<u64, String>,
    pub eh_frame_funcs: Vec<EhFrameFunc>,
    eh_frame_by_start: BTreeMap<u64, u64>,
}

impl MappedElf {
    pub fn open(path: &Path) -> Result<Self, String> {
        let file = File::open(path)
            .map_err(|e| format!("Failed to open ELF '{}': {e}", path.display()))?;
        let mmap = unsafe { Mmap::map(&file) }
            .map_err(|e| format!("Failed to mmap ELF '{}': {e}", path.display()))?;
        Self::parse_backing(ElfBacking::Mmap(mmap))
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, String> {
        Self::parse_backing(ElfBacking::Bytes(bytes))
    }

    #[inline]
    pub fn bytes(&self) -> &[u8] {
        self.backing.as_slice()
    }

    #[inline]
    pub fn file_size(&self) -> usize {
        self.bytes().len()
    }

    #[inline]
    pub fn ptr_size(&self) -> u64 {
        if self.is_64bit { 8 } else { 4 }
    }

    pub fn abi_name(&self) -> &'static str {
        match (self.machine, self.is_64bit) {
            (EM_AARCH64, _) => "arm64-v8a",
            (EM_ARM, _) => "armeabi-v7a",
            (EM_X86_64, _) => "x86_64",
            (EM_386, _) => "x86",
            _ => "unknown",
        }
    }

    pub fn ghidra_language_id(&self) -> &'static str {
        match self.machine {
            EM_AARCH64 => "AARCH64:LE:64:v8A:default",
            EM_ARM => "ARM:LE:32:v8:default",
            EM_X86_64 => "x86:LE:64:default:gcc",
            EM_386 => "x86:LE:32:default:gcc",
            _ => "AARCH64:LE:64:v8A:default",
        }
    }

    fn parse_backing(backing: ElfBacking) -> Result<Self, String> {
        let data = backing.as_slice();
        if data.len() < 64 || &data[0..4] != b"\x7fELF" {
            return Err("Not a valid ELF file (missing 0x7F 'ELF' magic)".to_string());
        }
        let elf_class = data[4];
        let endian = data[5];
        if endian != 1 {
            return Err(format!("Unsupported big-endian ELF (EI_DATA={endian})"));
        }
        let is_64bit = match elf_class {
            1 => false,
            2 => true,
            other => return Err(format!("Unsupported ELF class {other}")),
        };

        let machine = read_u16_le(data, 18).ok_or("Truncated ELF header")?;
        let (entry_point, phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) = if is_64bit {
            (
                read_u64_le(data, 24).ok_or("Truncated ELF64 header")?,
                read_u64_le(data, 32).ok_or("Truncated ELF64 phoff")?,
                read_u64_le(data, 40).ok_or("Truncated ELF64 shoff")?,
                read_u16_le(data, 54).unwrap_or(56) as usize,
                read_u16_le(data, 56).unwrap_or(0) as usize,
                read_u16_le(data, 58).unwrap_or(64) as usize,
                read_u16_le(data, 60).unwrap_or(0) as usize,
                read_u16_le(data, 62).unwrap_or(0) as usize,
            )
        } else {
            (
                read_u32_le(data, 24).ok_or("Truncated ELF32 header")? as u64,
                read_u32_le(data, 28).ok_or("Truncated ELF32 phoff")? as u64,
                read_u32_le(data, 32).ok_or("Truncated ELF32 shoff")? as u64,
                read_u16_le(data, 42).unwrap_or(32) as usize,
                read_u16_le(data, 44).unwrap_or(0) as usize,
                read_u16_le(data, 46).unwrap_or(40) as usize,
                read_u16_le(data, 48).unwrap_or(0) as usize,
                read_u16_le(data, 50).unwrap_or(0) as usize,
            )
        };

        let mut load_segments = Vec::new();
        let mut dynamic_phdr: Option<(u64, u64)> = None;
        let mut eh_frame_hdr_phdr: Option<(u64, u64, u64)> = None;

        for i in 0..phnum {
            let off = (phoff as usize).saturating_add(i.saturating_mul(phentsize));
            if off.saturating_add(phentsize) > data.len() {
                break;
            }
            let (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz, p_align) = if is_64bit {
                (
                    read_u32_le(data, off).unwrap_or(0),
                    read_u32_le(data, off + 4).unwrap_or(0),
                    read_u64_le(data, off + 8).unwrap_or(0),
                    read_u64_le(data, off + 16).unwrap_or(0),
                    read_u64_le(data, off + 32).unwrap_or(0),
                    read_u64_le(data, off + 40).unwrap_or(0),
                    read_u64_le(data, off + 48).unwrap_or(0),
                )
            } else {
                (
                    read_u32_le(data, off).unwrap_or(0),
                    read_u32_le(data, off + 24).unwrap_or(0),
                    read_u32_le(data, off + 4).unwrap_or(0) as u64,
                    read_u32_le(data, off + 8).unwrap_or(0) as u64,
                    read_u32_le(data, off + 16).unwrap_or(0) as u64,
                    read_u32_le(data, off + 20).unwrap_or(0) as u64,
                    read_u32_le(data, off + 28).unwrap_or(0) as u64,
                )
            };
            match p_type {
                PT_LOAD => load_segments.push(LoadSegment {
                    file_offset: p_offset,
                    vaddr: p_vaddr,
                    file_size: p_filesz,
                    mem_size: p_memsz,
                    flags: p_flags,
                    align: p_align,
                }),
                PT_DYNAMIC => dynamic_phdr = Some((p_offset, p_filesz)),
                PT_GNU_EH_FRAME => eh_frame_hdr_phdr = Some((p_vaddr, p_offset, p_filesz)),
                _ => {}
            }
        }

        let mut sections = Vec::new();
        if shoff > 0 && shnum > 0 && shentsize >= 40 {
            let mut raw_sections = Vec::with_capacity(shnum.min(65536));
            for i in 0..shnum.min(65536) {
                let off = (shoff as usize).saturating_add(i.saturating_mul(shentsize));
                if off.saturating_add(shentsize) > data.len() {
                    break;
                }
                if is_64bit {
                    raw_sections.push((
                        read_u32_le(data, off).unwrap_or(0),
                        read_u32_le(data, off + 4).unwrap_or(0),
                        read_u64_le(data, off + 8).unwrap_or(0),
                        read_u64_le(data, off + 16).unwrap_or(0),
                        read_u64_le(data, off + 24).unwrap_or(0),
                        read_u64_le(data, off + 32).unwrap_or(0),
                        read_u32_le(data, off + 40).unwrap_or(0),
                        read_u64_le(data, off + 56).unwrap_or(0),
                    ));
                } else {
                    raw_sections.push((
                        read_u32_le(data, off).unwrap_or(0),
                        read_u32_le(data, off + 4).unwrap_or(0),
                        read_u32_le(data, off + 8).unwrap_or(0) as u64,
                        read_u32_le(data, off + 12).unwrap_or(0) as u64,
                        read_u32_le(data, off + 16).unwrap_or(0) as u64,
                        read_u32_le(data, off + 20).unwrap_or(0) as u64,
                        read_u32_le(data, off + 24).unwrap_or(0),
                        read_u32_le(data, off + 36).unwrap_or(0) as u64,
                    ));
                }
            }

            let shstr_range = raw_sections.get(shstrndx).and_then(|s| {
                let start = s.4 as usize;
                let end = start.checked_add(s.5 as usize)?;
                (end <= data.len()).then_some(start..end)
            });

            for (idx, rs) in raw_sections.into_iter().enumerate() {
                let name = shstr_range
                    .as_ref()
                    .and_then(|r| read_cstr_from_slice(&data[r.clone()], rs.0 as usize))
                    .unwrap_or_default();
                sections.push(SectionInfo {
                    index: idx,
                    name,
                    sh_type: rs.1,
                    flags: rs.2,
                    vaddr: rs.3,
                    file_offset: rs.4,
                    size: rs.5,
                    link: rs.6,
                    entsize: rs.7,
                });
            }
        }

        let mut elf = MappedElf {
            backing,
            is_64bit,
            machine,
            entry_point,
            soname: None,
            needed_libs: Vec::new(),
            load_segments,
            sections,
            dynsyms: Vec::new(),
            all_symbols: Vec::new(),
            symbol_by_vaddr: BTreeMap::new(),
            relocations: HashMap::new(),
            plt_stubs: HashMap::new(),
            eh_frame_funcs: Vec::new(),
            eh_frame_by_start: BTreeMap::new(),
        };

        elf.parse_dynamic_and_symbols(dynamic_phdr);
        elf.parse_all_relocations(dynamic_phdr);
        elf.resolve_plt_stubs();
        elf.parse_eh_frame(eh_frame_hdr_phdr);

        Ok(elf)
    }

    #[inline]
    pub fn vaddr_to_offset(&self, vaddr: u64) -> Option<usize> {
        for seg in &self.load_segments {
            if vaddr >= seg.vaddr && vaddr < seg.vaddr.saturating_add(seg.file_size) {
                let off = seg.file_offset.saturating_add(vaddr - seg.vaddr) as usize;
                if off < self.bytes().len() {
                    return Some(off);
                }
            }
        }
        for sec in &self.sections {
            if sec.sh_type != SHT_NOBITS
                && sec.vaddr > 0
                && vaddr >= sec.vaddr
                && vaddr < sec.vaddr.saturating_add(sec.size)
            {
                let off = sec.file_offset.saturating_add(vaddr - sec.vaddr) as usize;
                if off < self.bytes().len() {
                    return Some(off);
                }
            }
        }
        None
    }

    #[inline]
    pub fn is_executable_vaddr(&self, vaddr: u64) -> bool {
        let addr = if self.machine == EM_ARM { vaddr & !1 } else { vaddr };
        for seg in &self.load_segments {
            if (seg.flags & PF_X) != 0 && addr >= seg.vaddr && addr < seg.vaddr.saturating_add(seg.mem_size) {
                return true;
            }
        }
        for sec in &self.sections {
            if (sec.flags & 0x4) != 0 && addr >= sec.vaddr && addr < sec.vaddr.saturating_add(sec.size) {
                return true;
            }
        }
        false
    }

    #[inline]
    pub fn is_mapped_vaddr(&self, vaddr: u64) -> bool {
        for seg in &self.load_segments {
            if vaddr >= seg.vaddr && vaddr < seg.vaddr.saturating_add(seg.mem_size) {
                return true;
            }
        }
        self.vaddr_to_offset(vaddr).is_some()
    }

    pub fn executable_ranges(&self) -> Vec<(u64, usize, usize)> {
        let mut out = Vec::new();
        let text_secs: Vec<&SectionInfo> = self
            .sections
            .iter()
            .filter(|s| s.sh_type != SHT_NOBITS && (s.flags & 0x4) != 0 && s.size > 0)
            .collect();
        if !text_secs.is_empty() {
            for s in text_secs {
                let off = s.file_offset as usize;
                let len = (s.size as usize).min(self.bytes().len().saturating_sub(off));
                if len > 0 {
                    out.push((s.vaddr, off, len));
                }
            }
            return out;
        }
        for seg in &self.load_segments {
            if (seg.flags & PF_X) != 0 && seg.file_size > 0 {
                let off = seg.file_offset as usize;
                let len = (seg.file_size as usize).min(self.bytes().len().saturating_sub(off));
                if len > 0 {
                    out.push((seg.vaddr, off, len));
                }
            }
        }
        out
    }

    pub fn rodata_ranges(&self) -> Vec<(u64, usize, usize)> {
        let mut out = Vec::new();
        for s in &self.sections {
            if s.sh_type != SHT_NOBITS
                && s.size > 0
                && (s.name.starts_with(".rodata") || ((s.flags & 0x2) != 0 && (s.flags & 0x5) == 0))
            {
                let off = s.file_offset as usize;
                let len = (s.size as usize).min(self.bytes().len().saturating_sub(off));
                if len > 0 {
                    out.push((s.vaddr, off, len));
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
        for seg in &self.load_segments {
            if (seg.flags & PF_R) != 0 && (seg.flags & PF_X) == 0 && seg.file_size > 0 {
                let off = seg.file_offset as usize;
                let len = (seg.file_size as usize).min(self.bytes().len().saturating_sub(off));
                if len > 0 {
                    out.push((seg.vaddr, off, len));
                }
            }
        }
        out
    }

    pub fn data_rel_ro_ranges(&self) -> Vec<(u64, usize, usize)> {
        let mut out = Vec::new();
        for s in &self.sections {
            if s.sh_type != SHT_NOBITS
                && s.size > 0
                && (s.name.starts_with(".data.rel.ro") || s.name == ".data")
            {
                let off = s.file_offset as usize;
                let len = (s.size as usize).min(self.bytes().len().saturating_sub(off));
                if len > 0 {
                    out.push((s.vaddr, off, len));
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
        for seg in &self.load_segments {
            if (seg.flags & PF_W) != 0 && seg.file_size > 0 {
                let off = seg.file_offset as usize;
                let len = (seg.file_size as usize).min(self.bytes().len().saturating_sub(off));
                if len > 0 {
                    out.push((seg.vaddr, off, len));
                }
            }
        }
        out
    }

    #[inline]
    pub fn read_u32_at_vaddr(&self, vaddr: u64) -> Option<u32> {
        let off = self.vaddr_to_offset(vaddr)?;
        read_u32_le(self.bytes(), off)
    }

    #[inline]
    pub fn read_u64_at_vaddr(&self, vaddr: u64) -> Option<u64> {
        let off = self.vaddr_to_offset(vaddr)?;
        read_u64_le(self.bytes(), off)
    }

    #[inline]
    pub fn read_raw_ptr_at_vaddr(&self, vaddr: u64) -> Option<u64> {
        if self.is_64bit {
            self.read_u64_at_vaddr(vaddr)
        } else {
            self.read_u32_at_vaddr(vaddr).map(|v| v as u64)
        }
    }

    /// Reads a pointer at `vaddr`, honoring `.rela.dyn` / `APS2` / `.rel.dyn` relocations first
    /// and falling back to the on-disk addend (which covers `SHT_RELR` and static prelinked slots).
    #[inline]
    pub fn read_relocated_ptr(&self, vaddr: u64) -> Option<u64> {
        if let Some(rel) = self.relocations.get(&vaddr) {
            match rel {
                RelocTarget::Relative(target) => return Some(*target),
                RelocTarget::Symbol {
                    sym_vaddr, addend, ..
                } => {
                    if *sym_vaddr != 0 {
                        return Some((*sym_vaddr as i64).wrapping_add(*addend) as u64);
                    }
                }
            }
        }
        self.read_raw_ptr_at_vaddr(vaddr)
    }

    pub fn relocation_symbol_at(&self, vaddr: u64) -> Option<(&str, i64)> {
        match self.relocations.get(&vaddr) {
            Some(RelocTarget::Symbol {
                sym_name, addend, ..
            }) if !sym_name.is_empty() => Some((sym_name.as_str(), *addend)),
            _ => None,
        }
    }

    /// Reads a printable UTF-8 / ASCII C-string at `vaddr` up to `max_len`.
    pub fn read_cstr_at_vaddr(&self, vaddr: u64, max_len: usize) -> Option<String> {
        let off = self.vaddr_to_offset(vaddr)?;
        let data = self.bytes();
        let limit = data.len().min(off.saturating_add(max_len));
        let slice = &data[off..limit];
        let nul_pos = slice.iter().position(|&b| b == 0)?;
        if nul_pos == 0 {
            return None;
        }
        let raw = &slice[..nul_pos];
        if !raw
            .iter()
            .all(|&b| (0x20..=0x7e).contains(&b) || b == b'\t' || b == b'\n' || b == b'\r' || b >= 0x80)
        {
            return None;
        }
        std::str::from_utf8(raw).ok().map(|s| s.to_string())
    }

    /// Copies a mapped virtual address window `[start_vaddr .. start_vaddr + len]` (zero-filling unmapped holes).
    pub fn read_vaddr_window(&self, start_vaddr: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let data = self.bytes();
        for seg in &self.load_segments {
            let seg_start = seg.vaddr;
            let seg_end = seg.vaddr.saturating_add(seg.file_size);
            let req_end = start_vaddr.saturating_add(len as u64);
            let overlap_start = start_vaddr.max(seg_start);
            let overlap_end = req_end.min(seg_end);
            if overlap_start < overlap_end {
                let dst_off = (overlap_start - start_vaddr) as usize;
                let src_off = (seg.file_offset + (overlap_start - seg_start)) as usize;
                let copy_len = (overlap_end - overlap_start) as usize;
                if src_off.saturating_add(copy_len) <= data.len()
                    && dst_off.saturating_add(copy_len) <= out.len()
                {
                    out[dst_off..dst_off + copy_len]
                        .copy_from_slice(&data[src_off..src_off + copy_len]);
                }
            }
        }
        out
    }

    pub fn eh_frame_function_size(&self, start_vaddr: u64) -> Option<u64> {
        self.eh_frame_by_start.get(&start_vaddr).copied()
    }

    pub fn containing_eh_frame_function(&self, vaddr: u64) -> Option<EhFrameFunc> {
        let (&start, &size) = self.eh_frame_by_start.range(..=vaddr).next_back()?;
        if vaddr < start.saturating_add(size) {
            Some(EhFrameFunc { start, size })
        } else {
            None
        }
    }

    fn parse_dynamic_and_symbols(&mut self, dynamic_phdr: Option<(u64, u64)>) {
        let mut dyn_entries = Vec::new();
        let dyn_range = self
            .sections
            .iter()
            .find(|s| s.name == ".dynamic")
            .map(|s| (s.file_offset, s.size))
            .or(dynamic_phdr);

        if let Some((off, sz)) = dyn_range {
            let data = self.bytes();
            let entry_sz = if self.is_64bit { 16usize } else { 8usize };
            let end = (off as usize)
                .saturating_add(sz as usize)
                .min(data.len());
            let mut cur = off as usize;
            while cur.saturating_add(entry_sz) <= end {
                let (d_tag, d_val) = if self.is_64bit {
                    (
                        read_u64_le(data, cur).unwrap_or(0) as i64,
                        read_u64_le(data, cur + 8).unwrap_or(0),
                    )
                } else {
                    (
                        read_u32_le(data, cur).unwrap_or(0) as i32 as i64,
                        read_u32_le(data, cur + 4).unwrap_or(0) as u64,
                    )
                };
                if d_tag == 0 {
                    break;
                }
                dyn_entries.push((d_tag, d_val));
                cur += entry_sz;
            }
        }

        // Parse .dynsym and .symtab from sections first
        let secs = self.sections.clone();
        let mut parsed_dynsym = false;
        for sec in &secs {
            if sec.sh_type == SHT_DYNSYM || sec.sh_type == SHT_SYMTAB {
                if let Some(str_sec) = secs.get(sec.link as usize) {
                    if str_sec.sh_type == SHT_STRTAB {
                        let syms = self.read_symtab_range(
                            sec.file_offset as usize,
                            sec.size as usize,
                            str_sec.file_offset as usize,
                            str_sec.size as usize,
                        );
                        if sec.sh_type == SHT_DYNSYM {
                            self.dynsyms = syms.clone();
                            parsed_dynsym = true;
                        }
                        for sym in syms {
                            if sym.vaddr != 0 && !sym.name.is_empty() && !sym.name.starts_with('$') {
                                let idx = self.all_symbols.len();
                                self.symbol_by_vaddr.entry(sym.vaddr).or_insert(idx);
                                self.all_symbols.push(sym);
                            } else if !sym.name.is_empty() {
                                self.all_symbols.push(sym);
                            }
                        }
                    }
                }
            }
        }

        // Fallback to PT_DYNAMIC DT_SYMTAB + DT_STRTAB when section headers are stripped
        let mut dt_strtab = None;
        let mut dt_strsz = 0usize;
        let mut dt_symtab = None;
        for &(tag, val) in &dyn_entries {
            match tag {
                DT_STRTAB => dt_strtab = self.vaddr_to_offset(val),
                DT_STRSZ => dt_strsz = val as usize,
                DT_SYMTAB => dt_symtab = self.vaddr_to_offset(val),
                _ => {}
            }
        }

        if let Some(str_off) = dt_strtab {
            let (found_soname, found_libs, est_sym_range) = {
                let data = self.backing.as_slice();
                let str_end = str_off.saturating_add(dt_strsz).min(data.len());
                if str_off < str_end {
                    let str_slice = &data[str_off..str_end];
                    let mut soname_opt = None;
                    let mut libs = Vec::new();
                    for &(tag, val) in &dyn_entries {
                        if tag == DT_SONAME {
                            soname_opt = read_cstr_from_slice(str_slice, val as usize);
                        } else if tag == DT_NEEDED {
                            if let Some(lib) = read_cstr_from_slice(str_slice, val as usize) {
                                libs.push(lib);
                            }
                        }
                    }
                    let sym_r = if !parsed_dynsym {
                        dt_symtab.and_then(|sym_off| {
                            if str_off > sym_off {
                                Some((sym_off, str_off - sym_off, str_off, str_end - str_off))
                            } else {
                                None
                            }
                        })
                    } else {
                        None
                    };
                    (soname_opt, libs, sym_r)
                } else {
                    (None, Vec::new(), None)
                }
            };

            if found_soname.is_some() {
                self.soname = found_soname;
            }
            self.needed_libs.extend(found_libs);
            if let Some((sym_off, est_size, s_off, s_len)) = est_sym_range {
                let syms = self.read_symtab_range(sym_off, est_size, s_off, s_len);
                self.dynsyms = syms.clone();
                for sym in syms {
                    if sym.vaddr != 0 && !sym.name.is_empty() && !sym.name.starts_with('$') {
                        let idx = self.all_symbols.len();
                        self.symbol_by_vaddr.entry(sym.vaddr).or_insert(idx);
                        self.all_symbols.push(sym);
                    }
                }
            }
        }
    }

    fn read_symtab_range(
        &self,
        sym_off: usize,
        sym_size: usize,
        str_off: usize,
        str_size: usize,
    ) -> Vec<ParsedSymbol> {
        let data = self.bytes();
        let entry_sz = if self.is_64bit { 24usize } else { 16usize };
        let sym_end = sym_off.saturating_add(sym_size).min(data.len());
        let str_end = str_off.saturating_add(str_size).min(data.len());
        if sym_off >= sym_end || str_off >= str_end {
            return Vec::new();
        }
        let str_slice = &data[str_off..str_end];
        let count = ((sym_end - sym_off) / entry_sz).min(300_000);
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let off = sym_off + i * entry_sz;
            let (st_name, st_info, st_shndx, st_value, st_size) = if self.is_64bit {
                (
                    read_u32_le(data, off).unwrap_or(0) as usize,
                    data[off + 4],
                    read_u16_le(data, off + 6).unwrap_or(0),
                    read_u64_le(data, off + 8).unwrap_or(0),
                    read_u64_le(data, off + 16).unwrap_or(0),
                )
            } else {
                (
                    read_u32_le(data, off).unwrap_or(0) as usize,
                    data[off + 12],
                    read_u16_le(data, off + 14).unwrap_or(0),
                    read_u32_le(data, off + 4).unwrap_or(0) as u64,
                    read_u32_le(data, off + 8).unwrap_or(0) as u64,
                )
            };
            let st_bind = st_info >> 4;
            let st_type = st_info & 0x0f;
            let is_thumb = self.machine == EM_ARM && st_type == 2 && (st_value & 1) != 0;
            let vaddr = if is_thumb { st_value & !1 } else { st_value };
            let name = read_cstr_from_slice(str_slice, st_name).unwrap_or_default();
            let demangled = demangle_symbol(&name);
            out.push(ParsedSymbol {
                name,
                demangled,
                raw_value: st_value,
                vaddr,
                size: st_size,
                is_thumb,
                st_type,
                st_bind,
                shndx: st_shndx,
            });
        }
        out
    }

    fn parse_all_relocations(&mut self, dynamic_phdr: Option<(u64, u64)>) {
        let secs = self.sections.clone();
        let mut parsed_any = false;
        for sec in &secs {
            match sec.sh_type {
                SHT_RELA => {
                    self.parse_standard_relocs(sec.file_offset as usize, sec.size as usize, true);
                    parsed_any = true;
                }
                SHT_REL => {
                    self.parse_standard_relocs(sec.file_offset as usize, sec.size as usize, false);
                    parsed_any = true;
                }
                SHT_ANDROID_RELA => {
                    self.parse_android_aps2_relocs(sec.file_offset as usize, sec.size as usize, true);
                    parsed_any = true;
                }
                SHT_ANDROID_REL => {
                    self.parse_android_aps2_relocs(sec.file_offset as usize, sec.size as usize, false);
                    parsed_any = true;
                }
                _ => {}
            }
        }

        if parsed_any {
            return;
        }

        if let Some((off, sz)) = dynamic_phdr {
            let data = self.bytes();
            let entry_sz = if self.is_64bit { 16usize } else { 8usize };
            let end = (off as usize).saturating_add(sz as usize).min(data.len());
            let mut dt_rela = None;
            let mut dt_relasz = 0usize;
            let mut dt_rel = None;
            let mut dt_relsz = 0usize;
            let mut dt_jmprel = None;
            let mut dt_pltrelsz = 0usize;
            let mut dt_pltrel = if self.is_64bit { DT_RELA } else { DT_REL };
            let mut dt_android_rela = None;
            let mut dt_android_relasz = 0usize;
            let mut dt_android_rel = None;
            let mut dt_android_relsz = 0usize;

            let mut cur = off as usize;
            while cur.saturating_add(entry_sz) <= end {
                let (tag, val) = if self.is_64bit {
                    (
                        read_u64_le(data, cur).unwrap_or(0) as i64,
                        read_u64_le(data, cur + 8).unwrap_or(0),
                    )
                } else {
                    (
                        read_u32_le(data, cur).unwrap_or(0) as i32 as i64,
                        read_u32_le(data, cur + 4).unwrap_or(0) as u64,
                    )
                };
                if tag == 0 {
                    break;
                }
                match tag {
                    DT_RELA => dt_rela = self.vaddr_to_offset(val),
                    DT_RELASZ => dt_relasz = val as usize,
                    DT_REL => dt_rel = self.vaddr_to_offset(val),
                    DT_RELSZ => dt_relsz = val as usize,
                    DT_JMPREL => dt_jmprel = self.vaddr_to_offset(val),
                    DT_PLTRELSZ => dt_pltrelsz = val as usize,
                    DT_PLTREL => dt_pltrel = val as i64,
                    DT_ANDROID_RELA => dt_android_rela = self.vaddr_to_offset(val),
                    DT_ANDROID_RELASZ => dt_android_relasz = val as usize,
                    DT_ANDROID_REL => dt_android_rel = self.vaddr_to_offset(val),
                    DT_ANDROID_RELSZ => dt_android_relsz = val as usize,
                    _ => {}
                }
                cur += entry_sz;
            }
            if let Some(o) = dt_rela {
                self.parse_standard_relocs(o, dt_relasz, true);
            }
            if let Some(o) = dt_rel {
                self.parse_standard_relocs(o, dt_relsz, false);
            }
            if let Some(o) = dt_jmprel {
                self.parse_standard_relocs(o, dt_pltrelsz, dt_pltrel == DT_RELA);
            }
            if let Some(o) = dt_android_rela {
                self.parse_android_aps2_relocs(o, dt_android_relasz, true);
            }
            if let Some(o) = dt_android_rel {
                self.parse_android_aps2_relocs(o, dt_android_relsz, false);
            }
        }
    }

    fn parse_standard_relocs(&mut self, offset: usize, size: usize, is_rela: bool) {
        let data = self.bytes();
        let entry_sz = match (self.is_64bit, is_rela) {
            (true, true) => 24,
            (true, false) => 16,
            (false, true) => 12,
            (false, false) => 8,
        };
        let end = offset.saturating_add(size).min(data.len());
        if offset >= end {
            return;
        }
        // Check if Android APS2 header was stored inside SHT_RELA/SHT_REL
        if end - offset >= 4 && &data[offset..offset + 4] == b"APS2" {
            self.parse_android_aps2_relocs(offset, end - offset, is_rela);
            return;
        }
        let count = (end - offset) / entry_sz;
        let mut records = Vec::with_capacity(count.min(1_000_000));
        for i in 0..count.min(2_000_000) {
            let cur = offset + i * entry_sz;
            let (r_offset, r_sym, r_type, r_addend) = match (self.is_64bit, is_rela) {
                (true, true) => {
                    let roff = read_u64_le(data, cur).unwrap_or(0);
                    let rinfo = read_u64_le(data, cur + 8).unwrap_or(0);
                    let radd = read_u64_le(data, cur + 16).unwrap_or(0) as i64;
                    (roff, (rinfo >> 32) as usize, (rinfo & 0xffff_ffff) as u32, radd)
                }
                (true, false) => {
                    let roff = read_u64_le(data, cur).unwrap_or(0);
                    let rinfo = read_u64_le(data, cur + 8).unwrap_or(0);
                    (roff, (rinfo >> 32) as usize, (rinfo & 0xffff_ffff) as u32, 0i64)
                }
                (false, true) => {
                    let roff = read_u32_le(data, cur).unwrap_or(0) as u64;
                    let rinfo = read_u32_le(data, cur + 4).unwrap_or(0);
                    let radd = read_u32_le(data, cur + 8).unwrap_or(0) as i32 as i64;
                    (roff, (rinfo >> 8) as usize, rinfo & 0xff, radd)
                }
                (false, false) => {
                    let roff = read_u32_le(data, cur).unwrap_or(0) as u64;
                    let rinfo = read_u32_le(data, cur + 4).unwrap_or(0);
                    (roff, (rinfo >> 8) as usize, rinfo & 0xff, 0i64)
                }
            };
            records.push((r_offset, r_sym, r_type, r_addend, is_rela));
        }
        for (r_offset, r_sym, r_type, r_addend, has_rela) in records {
            self.apply_reloc_record(r_offset, r_sym, r_type, r_addend, has_rela);
        }
    }

    /// Decodes Android NDK `APS2` SLEB128 packed relocations (`DT_ANDROID_RELA` / `SHT_ANDROID_RELA`).
    fn parse_android_aps2_relocs(&mut self, offset: usize, size: usize, is_rela: bool) {
        const RELOCATION_GROUPED_BY_INFO_FLAG: u64 = 1;
        const RELOCATION_GROUPED_BY_OFFSET_DELTA_FLAG: u64 = 2;
        const RELOCATION_GROUPED_BY_ADDEND_FLAG: u64 = 4;
        const RELOCATION_GROUP_HAS_ADDEND_FLAG: u64 = 8;

        let end = offset.saturating_add(size).min(self.bytes().len());
        if end.saturating_sub(offset) < 8 || &self.bytes()[offset..offset + 4] != b"APS2" {
            return;
        }
        let mut pos = offset + 4;
        let total_relocs = match read_sleb128(self.bytes(), &mut pos, end) {
            Some(v) if v >= 0 => v as usize,
            _ => return,
        };
        let mut r_offset = match read_sleb128(self.bytes(), &mut pos, end) {
            Some(v) => v as u64,
            None => return,
        };

        let mut decoded = Vec::with_capacity(total_relocs.min(500_000));
        let mut remaining = total_relocs.min(2_000_000);
        while remaining > 0 && pos < end {
            let group_size = match read_sleb128(self.bytes(), &mut pos, end) {
                Some(v) if v > 0 => (v as usize).min(remaining),
                _ => break,
            };
            let group_flags = match read_sleb128(self.bytes(), &mut pos, end) {
                Some(v) => v as u64,
                None => break,
            };
            let group_offset_delta = if (group_flags & RELOCATION_GROUPED_BY_OFFSET_DELTA_FLAG) != 0 {
                read_sleb128(self.bytes(), &mut pos, end).unwrap_or(0)
            } else {
                0
            };
            let mut r_info = if (group_flags & RELOCATION_GROUPED_BY_INFO_FLAG) != 0 {
                read_sleb128(self.bytes(), &mut pos, end).unwrap_or(0) as u64
            } else {
                0
            };
            let mut r_addend = 0i64;
            if is_rela
                && (group_flags & RELOCATION_GROUP_HAS_ADDEND_FLAG) != 0
                && (group_flags & RELOCATION_GROUPED_BY_ADDEND_FLAG) != 0
            {
                r_addend = read_sleb128(self.bytes(), &mut pos, end).unwrap_or(0);
            }

            for _ in 0..group_size {
                if (group_flags & RELOCATION_GROUPED_BY_OFFSET_DELTA_FLAG) != 0 {
                    r_offset = (r_offset as i64).wrapping_add(group_offset_delta) as u64;
                } else {
                    let d = read_sleb128(self.bytes(), &mut pos, end).unwrap_or(0);
                    r_offset = (r_offset as i64).wrapping_add(d) as u64;
                }
                if (group_flags & RELOCATION_GROUPED_BY_INFO_FLAG) == 0 {
                    r_info = read_sleb128(self.bytes(), &mut pos, end).unwrap_or(0) as u64;
                }
                if is_rela
                    && (group_flags & RELOCATION_GROUP_HAS_ADDEND_FLAG) != 0
                    && (group_flags & RELOCATION_GROUPED_BY_ADDEND_FLAG) == 0
                {
                    let ad = read_sleb128(self.bytes(), &mut pos, end).unwrap_or(0);
                    r_addend = r_addend.wrapping_add(ad);
                } else if !is_rela || (group_flags & RELOCATION_GROUP_HAS_ADDEND_FLAG) == 0 {
                    r_addend = 0;
                }

                let (r_sym, r_type) = if self.is_64bit {
                    ((r_info >> 32) as usize, (r_info & 0xffff_ffff) as u32)
                } else {
                    ((r_info >> 8) as usize, (r_info & 0xff) as u32)
                };
                decoded.push((r_offset, r_sym, r_type, r_addend, is_rela));
            }
            remaining -= group_size;
        }

        for (roff, rsym, rtype, radd, has_rela) in decoded {
            self.apply_reloc_record(roff, rsym, rtype, radd, has_rela);
        }
    }

    fn apply_reloc_record(
        &mut self,
        r_offset: u64,
        r_sym: usize,
        r_type: u32,
        r_addend: i64,
        has_rela: bool,
    ) {
        match r_type {
            R_AARCH64_RELATIVE | R_ARM_RELATIVE => {
                let target = if has_rela {
                    r_addend as u64
                } else {
                    self.read_raw_ptr_at_vaddr(r_offset).unwrap_or(0)
                };
                if target != 0 {
                    self.relocations.insert(r_offset, RelocTarget::Relative(target));
                }
            }
            R_AARCH64_ABS64
            | R_AARCH64_GLOB_DAT
            | R_AARCH64_JUMP_SLOT
            | R_ARM_ABS32
            | R_ARM_GLOB_DAT
            | R_ARM_JUMP_SLOT => {
                if let Some(sym) = self.dynsyms.get(r_sym) {
                    let implicit = if has_rela {
                        r_addend
                    } else {
                        self.read_raw_ptr_at_vaddr(r_offset).unwrap_or(0) as i64
                    };
                    self.relocations.insert(
                        r_offset,
                        RelocTarget::Symbol {
                            sym_name: sym.name.clone(),
                            sym_vaddr: sym.vaddr,
                            addend: implicit,
                        },
                    );
                }
            }
            _ => {}
        }
    }

    /// Resolves AArch64 and ARM32 `.plt` entries to their imported symbol names.
    fn resolve_plt_stubs(&mut self) {
        let plt_secs: Vec<(u64, usize, usize)> = self
            .sections
            .iter()
            .filter(|s| s.name == ".plt" && s.size >= 16)
            .map(|s| {
                let off = s.file_offset as usize;
                let len = (s.size as usize).min(self.bytes().len().saturating_sub(off));
                (s.vaddr, off, len)
            })
            .collect();

        let mut new_stubs: Vec<(u64, String)> = Vec::new();
        {
            let data = self.backing.as_slice();
            for (sec_vaddr, sec_off, sec_len) in plt_secs {
                if self.machine == EM_AARCH64 {
                    // Scan 4-byte aligned for AArch64 PLT sequences:
                    // [optional BTI c = 0xd503245f]
                    // ADRP x16, page
                    // LDR  x17, [x16, #imm12]
                    let mut pos = 0usize;
                    while pos + 12 <= sec_len {
                        let stub_vaddr = sec_vaddr + pos as u64;
                        let w0 = read_u32_le(data, sec_off + pos).unwrap_or(0);
                        let (adrp_pc, adrp_insn, ldr_insn) = if w0 == 0xd503_245f && pos + 16 <= sec_len {
                            (
                                stub_vaddr + 4,
                                read_u32_le(data, sec_off + pos + 4).unwrap_or(0),
                                read_u32_le(data, sec_off + pos + 8).unwrap_or(0),
                            )
                        } else {
                            (
                                stub_vaddr,
                                w0,
                                read_u32_le(data, sec_off + pos + 4).unwrap_or(0),
                            )
                        };

                        if (adrp_insn & 0x9f00_001f) == 0x9000_0010
                            && (ldr_insn & 0xffc0_03ff) == 0xf940_0211
                        {
                            let immlo = ((adrp_insn >> 29) & 0x3) as i64;
                            let immhi = (((adrp_insn >> 5) & 0x7ffff) as i32) << 13 >> 11;
                            let page_delta = ((immhi as i64) | immlo) << 12;
                            let page = ((adrp_pc & !0xfff) as i64).wrapping_add(page_delta) as u64;
                            let ldr_off = (((ldr_insn >> 10) & 0xfff) as u64) * 8;
                            let got_vaddr = page.wrapping_add(ldr_off);
                            if let Some((sym_name, _)) = self.relocation_symbol_at(got_vaddr) {
                                let sym_owned = sym_name.to_string();
                                new_stubs.push((stub_vaddr, sym_owned.clone()));
                                if w0 == 0xd503_245f {
                                    new_stubs.push((stub_vaddr + 4, sym_owned));
                                }
                                pos += 16;
                                continue;
                            }
                        }
                        pos += 4;
                    }
                } else if self.machine == EM_ARM {
                    let mut pos = 0usize;
                    while pos + 12 <= sec_len {
                        let stub_vaddr = sec_vaddr + pos as u64;
                        let i0 = read_u32_le(data, sec_off + pos).unwrap_or(0);
                        let i1 = read_u32_le(data, sec_off + pos + 4).unwrap_or(0);
                        let i2 = read_u32_le(data, sec_off + pos + 8).unwrap_or(0);
                        if (i0 & 0xfff0_f000) == 0xe280_c000
                            && (i1 & 0xfff0_f000) == 0xe28c_c000
                            && (i2 & 0xfff0_f000) == 0xe5bc_f000
                        {
                            let add0 = arm_expand_imm(i0 & 0xfff);
                            let add1 = arm_expand_imm(i1 & 0xfff);
                            let off2 = (i2 & 0xfff) as u64;
                            let got_vaddr = (stub_vaddr + 8).wrapping_add(add0).wrapping_add(add1).wrapping_add(off2);
                            if let Some((sym_name, _)) = self.relocation_symbol_at(got_vaddr) {
                                new_stubs.push((stub_vaddr, sym_name.to_string()));
                                pos += 12;
                                continue;
                            }
                        }
                        pos += 4;
                    }
                }
            }
        }
        for (addr, sym) in new_stubs {
            self.plt_stubs.insert(addr, sym);
        }
    }

    /// Parses `.eh_frame` DWARF unwind FDE entries to recover exact `[start_vaddr, size)` function bounds
    /// even when `.dynsym` / `.symtab` are completely stripped (as in Bedrock 1.21.111).
    fn parse_eh_frame(&mut self, eh_frame_hdr_phdr: Option<(u64, u64, u64)>) {
        let eh_sec = self
            .sections
            .iter()
            .find(|s| s.name == ".eh_frame" && s.size >= 16)
            .map(|s| (s.vaddr, s.file_offset as usize, s.size as usize));

        let (base_vaddr, start_off, max_len) = if let Some(s) = eh_sec {
            s
        } else if let Some((hdr_vaddr, hdr_off, _hdr_sz)) = eh_frame_hdr_phdr {
            // Decode .eh_frame_hdr pointer to .eh_frame
            let data = self.bytes();
            let o = hdr_off as usize;
            if o + 12 <= data.len() && data[o] == 1 {
                let eh_ptr_enc = data[o + 1];
                let mut cur = o + 4;
                if let Some(eh_vaddr) =
                    read_dwarf_encoded_ptr(data, &mut cur, data.len(), eh_ptr_enc, hdr_vaddr + 4, self.is_64bit)
                {
                    if let Some(eh_off) = self.vaddr_to_offset(eh_vaddr) {
                        let rem = data.len().saturating_sub(eh_off);
                        (eh_vaddr, eh_off, rem)
                    } else {
                        return;
                    }
                } else {
                    return;
                }
            } else {
                return;
            }
        } else {
            return;
        };

        let data = self.backing.as_slice();
        let end_off = start_off.saturating_add(max_len).min(data.len());
        let mut cie_encodings: HashMap<usize, u8> = HashMap::new();
        let mut pos = start_off;

        while pos + 4 <= end_off {
            let record_start = pos;
            let len32 = match read_u32_le(data, pos) {
                Some(v) => v,
                None => break,
            };
            pos += 4;
            if len32 == 0 {
                break;
            }
            let (body_len, header_bytes) = if len32 == 0xffff_ffff {
                if pos + 8 > end_off {
                    break;
                }
                let l64 = read_u64_le(data, pos).unwrap_or(0) as usize;
                pos += 8;
                (l64, 12usize)
            } else {
                (len32 as usize, 4usize)
            };
            let record_end = pos.saturating_add(body_len);
            if body_len < 4 || record_end > end_off {
                break;
            }
            let cie_id_or_ptr = read_u32_le(data, pos).unwrap_or(0);
            if cie_id_or_ptr == 0 {
                // CIE record
                let mut cpos = pos + 4;
                let _version = data.get(cpos).copied().unwrap_or(1);
                cpos += 1;
                let mut aug = Vec::new();
                while cpos < record_end && data[cpos] != 0 {
                    aug.push(data[cpos]);
                    cpos += 1;
                }
                cpos += 1; // skip NUL
                let _ = read_uleb128(data, &mut cpos, record_end); // code_alignment_factor
                let _ = read_sleb128(data, &mut cpos, record_end); // data_alignment_factor
                let _ = read_uleb128(data, &mut cpos, record_end); // return_address_register

                let mut fde_ptr_enc = if self.is_64bit { 0x1b } else { 0x1b }; // default pcrel|sdata4
                if aug.first() == Some(&b'z') {
                    let aug_len = read_uleb128(data, &mut cpos, record_end).unwrap_or(0) as usize;
                    let aug_end = cpos.saturating_add(aug_len).min(record_end);
                    for &ch in &aug[1..] {
                        if cpos >= aug_end {
                            break;
                        }
                        match ch {
                            b'R' => {
                                fde_ptr_enc = data[cpos];
                                cpos += 1;
                            }
                            b'L' => {
                                cpos += 1;
                            }
                            b'P' => {
                                let p_enc = data[cpos];
                                cpos += 1;
                                let p_pc = base_vaddr + (cpos - start_off) as u64;
                                let _ = read_dwarf_encoded_ptr(data, &mut cpos, aug_end, p_enc, p_pc, self.is_64bit);
                            }
                            _ => {}
                        }
                    }
                }
                let _ = header_bytes;
                cie_encodings.insert(record_start, fde_ptr_enc);
            } else {
                // FDE record: cie_pointer in .eh_frame is relative backwards from (pos)
                let cie_offset = pos.wrapping_sub(cie_id_or_ptr as usize);
                let enc = cie_encodings.get(&cie_offset).copied().unwrap_or(0x1b);
                let mut fpos = pos + 4;
                let field_vaddr = base_vaddr + (fpos - start_off) as u64;
                if let Some(mut func_start) =
                    read_dwarf_encoded_ptr(data, &mut fpos, record_end, enc, field_vaddr, self.is_64bit)
                {
                    // Read range size using the lower-nibble format (non-pcrel)
                    let size_enc = enc & 0x0f;
                    if let Some(func_size) =
                        read_dwarf_encoded_ptr(data, &mut fpos, record_end, size_enc, 0, self.is_64bit)
                    {
                        if self.machine == EM_ARM {
                            func_start &= !1;
                        }
                        if func_start != 0 && func_size > 0 && func_size <= 16 * 1024 * 1024 {
                            self.eh_frame_by_start.insert(func_start, func_size);
                        }
                    }
                }
            }
            pos = record_end;
        }

        self.eh_frame_funcs = self
            .eh_frame_by_start
            .iter()
            .map(|(&start, &size)| EhFrameFunc { start, size })
            .collect();
    }
}

pub fn demangle_symbol(mangled: &str) -> String {
    if mangled.starts_with("_Z") || mangled.starts_with("__Z") {
        if let Ok(sym) = cpp_demangle::Symbol::new(mangled) {
            if let Ok(text) = sym.demangle() {
                return text;
            }
        }
    }
    mangled.to_string()
}

pub fn demangle_type_name(raw_zts_name: &str) -> Option<String> {
    if raw_zts_name.is_empty() || raw_zts_name.len() > 1024 {
        return None;
    }
    let sym_name = if raw_zts_name.starts_with("_ZTS") {
        raw_zts_name.to_string()
    } else {
        format!("_ZTS{raw_zts_name}")
    };
    let sym = cpp_demangle::Symbol::new(&sym_name).ok()?;
    let demangled = sym.demangle().ok()?;
    let cleaned = demangled
        .strip_prefix("typeinfo name for ")
        .unwrap_or(&demangled)
        .trim()
        .to_string();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

#[inline]
pub fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

#[inline]
pub fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
pub fn read_u64_le(data: &[u8], off: usize) -> Option<u64> {
    let b = data.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_cstr_from_slice(slice: &[u8], offset: usize) -> Option<String> {
    if offset >= slice.len() {
        return None;
    }
    let tail = &slice[offset..];
    let len = tail.iter().position(|&b| b == 0).unwrap_or(tail.len().min(2048));
    std::str::from_utf8(&tail[..len]).ok().map(|s| s.to_string())
}

fn read_uleb128(data: &[u8], pos: &mut usize, end: usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < end {
        let byte = data[*pos];
        *pos += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

fn read_sleb128(data: &[u8], pos: &mut usize, end: usize) -> Option<i64> {
    let mut result = 0i64;
    let mut shift = 0u32;
    let mut byte;
    while *pos < end {
        byte = data[*pos];
        *pos += 1;
        result |= ((byte & 0x7f) as i64) << shift;
        shift += 7;
        if (byte & 0x80) == 0 {
            if shift < 64 && (byte & 0x40) != 0 {
                result |= !0i64 << shift;
            }
            return Some(result);
        }
        if shift >= 64 {
            return None;
        }
    }
    None
}

fn read_dwarf_encoded_ptr(
    data: &[u8],
    pos: &mut usize,
    end: usize,
    enc: u8,
    pc_vaddr: u64,
    is_64bit: bool,
) -> Option<u64> {
    if enc == 0xff {
        return None;
    }
    let raw: i64 = match enc & 0x0f {
        0x00 => {
            if is_64bit {
                let v = read_u64_le(data, *pos)? as i64;
                *pos += 8;
                v
            } else {
                let v = read_u32_le(data, *pos)? as i64;
                *pos += 4;
                v
            }
        }
        0x01 => read_uleb128(data, pos, end)? as i64,
        0x02 => {
            let v = read_u16_le(data, *pos)? as i64;
            *pos += 2;
            v
        }
        0x03 => {
            let v = read_u32_le(data, *pos)? as i64;
            *pos += 4;
            v
        }
        0x04 => {
            let v = read_u64_le(data, *pos)? as i64;
            *pos += 8;
            v
        }
        0x09 => read_sleb128(data, pos, end)?,
        0x0a => {
            let v = read_u16_le(data, *pos)? as i16 as i64;
            *pos += 2;
            v
        }
        0x0b => {
            let v = read_u32_le(data, *pos)? as i32 as i64;
            *pos += 4;
            v
        }
        0x0c => {
            let v = read_u64_le(data, *pos)? as i64;
            *pos += 8;
            v
        }
        _ => return None,
    };

    let addr = match enc & 0x70 {
        0x00 => raw as u64,
        0x10 => (pc_vaddr as i64).wrapping_add(raw) as u64,
        _ => return None,
    };
    Some(addr)
}

fn arm_expand_imm(imm12: u32) -> u64 {
    let rot = ((imm12 >> 8) & 0xf) * 2;
    let val = imm12 & 0xff;
    val.rotate_right(rot) as u64
}
