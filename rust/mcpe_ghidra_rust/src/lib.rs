pub mod arm64_analyzer;
pub mod bedrock_121111;
pub mod elf_mapper;
pub mod ghidra_engine;
pub mod inspector;
pub mod jni_bridge;
pub mod name_proposals;
pub mod rtti_vtables;

#[cfg(test)]
mod tests {
    use crate::arm64_analyzer::{
        decode_aarch64_bitmask_imm, eval_aarch64_get_id, eval_aarch64_get_name, AArch64XrefIndex,
    };
    use crate::bedrock_121111::Bedrock121111Analyzer;
    use crate::elf_mapper::{MappedElf, EM_AARCH64};
    use crate::rtti_vtables::RttiVtableDatabase;

    fn put_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn put_cstr(buf: &mut [u8], off: usize, s: &str) -> usize {
        let b = s.as_bytes();
        buf[off..off + b.len()].copy_from_slice(b);
        buf[off + b.len()] = 0;
        off + b.len() + 1
    }

    fn encode_adrp(pc: u64, target_page: u64, rd: u32) -> u32 {
        let page_diff = ((target_page as i64) - ((pc & !0xfff) as i64)) >> 12;
        let immlo = ((page_diff as u32) & 0x3) << 29;
        let immhi = (((page_diff as u32) >> 2) & 0x7ffff) << 5;
        0x9000_0000 | immlo | immhi | (rd & 0x1f)
    }

    fn encode_add_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
        0x9100_0000 | ((imm12 & 0xfff) << 10) | ((rn & 0x1f) << 5) | (rd & 0x1f)
    }

    fn encode_bl(pc: u64, target: u64) -> u32 {
        let delta_words = ((target as i64) - (pc as i64)) / 4;
        0x9400_0000 | ((delta_words as u32) & 0x03ff_ffff)
    }

    /// Builds a realistic stripped `arm64-v8a` ELF64 image with:
    /// - Segment 0 (`0x1000..0x2000`, `PF_R | PF_X`): AArch64 `.text` functions
    /// - Segment 1 (`0x2000..0x3000`, `PF_R`): `.rodata` (`_ZTS*` type names, packet literals, `"minecraft:*"` IDs) + `.eh_frame`
    /// - Segment 2 (`0x3000..0x4000`, `PF_R | PF_W`): `.data.rel.ro` (`_ZTI*` RTTI + vtables, zero `.dynsym` symbols!)
    fn build_synthetic_stripped_121111_elf64() -> Vec<u8> {
        let mut img = vec![0u8; 0x5000];

        // ELF64 header
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 2; // ELFCLASS64
        img[5] = 1; // ELFDATA2LSB
        img[6] = 1; // EV_CURRENT
        put_u16(&mut img, 16, 3); // ET_DYN
        put_u16(&mut img, 18, EM_AARCH64);
        put_u32(&mut img, 20, 1);
        put_u64(&mut img, 24, 0x1000); // e_entry
        put_u64(&mut img, 32, 0x40); // e_phoff
        put_u64(&mut img, 40, 0x4000); // e_shoff
        put_u16(&mut img, 52, 64); // e_ehsize
        put_u16(&mut img, 54, 56); // e_phentsize
        put_u16(&mut img, 56, 3); // e_phnum = 3 PT_LOADs
        put_u16(&mut img, 58, 64); // e_shentsize
        put_u16(&mut img, 60, 5); // e_shnum
        put_u16(&mut img, 62, 4); // e_shstrndx

        let write_phdr = |buf: &mut [u8], idx: usize, flags: u32, off: u64, vaddr: u64, sz: u64| {
            let p = 0x40 + idx * 56;
            put_u32(buf, p, 1); // PT_LOAD
            put_u32(buf, p + 4, flags);
            put_u64(buf, p + 8, off);
            put_u64(buf, p + 16, vaddr);
            put_u64(buf, p + 24, vaddr);
            put_u64(buf, p + 32, sz);
            put_u64(buf, p + 40, sz);
            put_u64(buf, p + 48, 0x1000);
        };
        write_phdr(&mut img, 0, 0x5, 0x1000, 0x1000, 0x1000); // .text (R+X)
        write_phdr(&mut img, 1, 0x4, 0x2000, 0x2000, 0x1000); // .rodata + .eh_frame (R)
        write_phdr(&mut img, 2, 0x6, 0x3000, 0x3000, 0x1000); // .data.rel.ro (R+W)

        // --- Populate .rodata (`0x2000..0x2800`) ---
        let mut ro = 0x2000usize;
        let zts_cxx_class = ro as u64;
        ro = put_cstr(&mut img, ro, "N10__cxxabiv117__class_type_infoE");
        let zts_packet = ro as u64;
        ro = put_cstr(&mut img, ro, "6Packet");
        let zts_login = ro as u64;
        ro = put_cstr(&mut img, ro, "11LoginPacket");
        let zts_payload_struct = ro as u64;
        ro = put_cstr(&mut img, ro, "16StartGamePayload");
        let zts_payload_pkt = ro as u64;
        ro = put_cstr(&mut img, ro, "N2ll13PayloadPacketI16StartGamePayloadEE");
        let zts_start_game = ro as u64;
        ro = put_cstr(&mut img, ro, "15StartGamePacket");

        let str_login_name = ro as u64;
        ro = put_cstr(&mut img, ro, "LoginPacket");
        let str_start_name = ro as u64;
        ro = put_cstr(&mut img, ro, "StartGamePacket");
        let str_version = ro as u64;
        ro = put_cstr(&mut img, ro, "1.21.111");
        let str_stone = ro as u64;
        ro = put_cstr(&mut img, ro, "minecraft:stone");
        let str_sword = ro as u64;
        ro = put_cstr(&mut img, ro, "minecraft:netherite_sword");
        let str_breeze = ro as u64;
        ro = put_cstr(&mut img, ro, "minecraft:breeze");
        let str_biome = ro as u64;
        ro = put_cstr(&mut img, ro, "minecraft:cherry_grove");
        let str_attr = ro as u64;
        let _ = put_cstr(&mut img, ro, "minecraft:movement");

        // --- Populate .text (`0x1000..0x1800`) ---
        // 0x1000: base dtor stub (`ret`)
        put_u32(&mut img, 0x1000, 0xd65f_03c0);
        // 0x1010: base Packet default method (`mov w0, #0; ret`)
        put_u32(&mut img, 0x1010, 0x5280_0000);
        put_u32(&mut img, 0x1014, 0xd65f_03c0);

        // 0x1020: LoginPacket::getId() -> 1 (using Clang bitmask immediate `ORR W0, WZR, #1`)
        put_u32(&mut img, 0x1020, 0x3200_03e0);
        put_u32(&mut img, 0x1024, 0xd65f_03c0);

        // 0x1030: LoginPacket::getName() -> "LoginPacket"
        put_u32(&mut img, 0x1030, encode_adrp(0x1030, str_login_name & !0xfff, 0));
        put_u32(&mut img, 0x1034, encode_add_imm(0, 0, (str_login_name & 0xfff) as u32));
        put_u32(&mut img, 0x1038, 0x5280_0161); // mov w1, #11
        put_u32(&mut img, 0x103c, 0xd65f_03c0);

        // 0x1040: StartGamePacket::getId() -> 11 (`MOVZ W0, #11`)
        put_u32(&mut img, 0x1040, 0x5280_0160);
        put_u32(&mut img, 0x1044, 0xd65f_03c0);

        // 0x1050: StartGamePacket::getName() -> "StartGamePacket"
        put_u32(&mut img, 0x1050, encode_adrp(0x1050, str_start_name & !0xfff, 0));
        put_u32(&mut img, 0x1054, encode_add_imm(0, 0, (str_start_name & 0xfff) as u32));
        put_u32(&mut img, 0x1058, 0x5280_01e1); // mov w1, #15
        put_u32(&mut img, 0x105c, 0xd65f_03c0);

        // 0x1080: stripped BinaryStream::writeUnsignedVarInt(stream, val) with LSR W2, W1, #7 (`0x5307_7c22`)
        put_u32(&mut img, 0x1080, 0x5307_7c22); // lsr w2, w1, #7
        put_u32(&mut img, 0x1084, 0x3900_0002); // strb w2, [x0]
        put_u32(&mut img, 0x1088, 0xd65f_03c0); // ret

        // 0x10a0: stripped ReadOnlyBinaryStream::getUnsignedVarInt(stream) with LSR W2, W1, #7
        put_u32(&mut img, 0x10a0, 0x3940_0001); // ldrb w1, [x0]
        put_u32(&mut img, 0x10a4, 0x5307_7c22); // lsr w2, w1, #7
        put_u32(&mut img, 0x10a8, 0x2a02_03e0); // mov w0, w2
        put_u32(&mut img, 0x10ac, 0xd65f_03c0); // ret

        // 0x1100: LoginPacket::write(BinaryStream&) -> reads `this->protocolVersion` at `[x0, #0x10]`, calls 0x1080
        put_u32(&mut img, 0x1100, 0xa9bf_7bfd); // stp x29, x30, [sp, #-16]!
        put_u32(&mut img, 0x1104, 0xaa01_03e2); // mov x2, x1 (save stream)
        put_u32(&mut img, 0x1108, 0xb940_1001); // ldr w1, [x0, #16]
        put_u32(&mut img, 0x110c, 0xaa02_03e0); // mov x0, x2
        put_u32(&mut img, 0x1110, encode_bl(0x1110, 0x1080)); // bl writeUnsignedVarInt
        put_u32(&mut img, 0x1114, 0xa8c1_7bfd); // ldp x29, x30, [sp], #16
        put_u32(&mut img, 0x1118, 0xd65f_03c0); // ret

        // 0x1140: LoginPacket::_read(ReadOnlyBinaryStream&) -> calls 0x10a0
        put_u32(&mut img, 0x1140, 0xa9bf_7bfd);
        put_u32(&mut img, 0x1144, 0xaa01_03e0); // mov x0, x1
        put_u32(&mut img, 0x1148, encode_bl(0x1148, 0x10a0));
        put_u32(&mut img, 0x114c, 0xa8c1_7bfd);
        put_u32(&mut img, 0x1150, 0xd65f_03c0);

        // 0x1180: StartGamePacket::writeWithCtx -> calls 0x1080
        put_u32(&mut img, 0x1180, 0xa9bf_7bfd);
        put_u32(&mut img, 0x1184, 0xb940_1801); // ldr w1, [x0, #24]
        put_u32(&mut img, 0x1188, 0xaa01_03e0);
        put_u32(&mut img, 0x118c, encode_bl(0x118c, 0x1080));
        put_u32(&mut img, 0x1190, 0xa8c1_7bfd);
        put_u32(&mut img, 0x1194, 0xd65f_03c0);

        // 0x11c0: StartGamePacket::_readWithCtx -> calls 0x10a0
        put_u32(&mut img, 0x11c0, 0xa9bf_7bfd);
        put_u32(&mut img, 0x11c4, 0xaa01_03e0);
        put_u32(&mut img, 0x11c8, encode_bl(0x11c8, 0x10a0));
        put_u32(&mut img, 0x11cc, 0xa8c1_7bfd);
        put_u32(&mut img, 0x11d0, 0xd65f_03c0);

        // 0x1200: Registry init referencing "1.21.111" & "minecraft:*" strings
        let mut pc = 0x1200u64;
        put_u32(&mut img, pc as usize, 0xa9bf_7bfd);
        pc += 4;
        for &s_addr in &[str_version, str_stone, str_sword, str_breeze, str_biome, str_attr] {
            put_u32(&mut img, pc as usize, encode_adrp(pc, s_addr & !0xfff, 0));
            pc += 4;
            put_u32(&mut img, pc as usize, encode_add_imm(0, 0, (s_addr & 0xfff) as u32));
            pc += 4;
        }
        put_u32(&mut img, pc as usize, 0xa8c1_7bfd);
        pc += 4;
        put_u32(&mut img, pc as usize, 0xd65f_03c0);

        // --- Populate `.eh_frame` at `0x2800` ---
        // CIE at 0x2800 (length = 16 -> 0x2800..0x2814): id=0, version=1, aug="zR\0", code_align=4, data_align=0x78(-8), ra=30, aug_len=1, enc=0x1b (pcrel|sdata4)
        put_u32(&mut img, 0x2800, 16);
        put_u32(&mut img, 0x2804, 0); // CIE_id = 0
        img[0x2808..0x2814].copy_from_slice(&[1, b'z', b'R', 0, 4, 0x78, 30, 1, 0x1b, 0, 0, 0]);
        // FDE for LoginPacket::write (`0x1100`, size `0x1c`) at `0x2814`
        put_u32(&mut img, 0x2814, 16);
        put_u32(&mut img, 0x2818, 0x2818 - 0x2800); // cie_pointer relative backwards to 0x2800
        let pcrel_1100 = (0x1100i64 - 0x281ci64) as i32;
        put_u32(&mut img, 0x281c, pcrel_1100 as u32);
        put_u32(&mut img, 0x2820, 0x1c);
        put_u32(&mut img, 0x2824, 0);
        put_u32(&mut img, 0x2828, 0); // terminator

        // --- Populate `.data.rel.ro` (`0x3000..0x3800`) with Itanium RTTI & vtables ---
        let fake_cxx_vptr = 0x3000u64;
        put_u64(&mut img, 0x3000, 0x1000);

        // _ZTI6Packet at 0x3020 (__class_type_info: [vptr, zts_packet])
        let rtti_packet = 0x3020u64;
        put_u64(&mut img, 0x3020, fake_cxx_vptr);
        put_u64(&mut img, 0x3028, zts_packet);

        // _ZTI11LoginPacket at 0x3040 (__si_class_type_info: [vptr, zts_login, rtti_packet])
        let rtti_login = 0x3040u64;
        put_u64(&mut img, 0x3040, fake_cxx_vptr);
        put_u64(&mut img, 0x3048, zts_login);
        put_u64(&mut img, 0x3050, rtti_packet);

        // _ZTI16StartGamePayload at 0x3060
        put_u64(&mut img, 0x3060, fake_cxx_vptr);
        put_u64(&mut img, 0x3068, zts_payload_struct);

        // _ZTIN2ll13PayloadPacketI16StartGamePayloadEE at 0x3080 -> Packet
        let rtti_payload_pkt = 0x3080u64;
        put_u64(&mut img, 0x3080, fake_cxx_vptr);
        put_u64(&mut img, 0x3088, zts_payload_pkt);
        put_u64(&mut img, 0x3090, rtti_packet);

        // _ZTI15StartGamePacket at 0x30a0 -> PayloadPacket<StartGamePayload>
        let rtti_start_game = 0x30a0u64;
        put_u64(&mut img, 0x30a0, fake_cxx_vptr);
        put_u64(&mut img, 0x30a8, zts_start_game);
        put_u64(&mut img, 0x30b0, rtti_payload_pkt);

        // Also _ZTI for __class_type_info at 0x30c0 so static libc++ RTTI is exercised
        put_u64(&mut img, 0x30c0, fake_cxx_vptr);
        put_u64(&mut img, 0x30c8, zts_cxx_class);

        // Vtable for Packet at 0x3100 (slots: 0=dtor1, 1=dtor0, 2=getId, 3=getName, 4=writeCtx, 5=write, 6=_readCtx, 7=_read)
        let write_vt = |buf: &mut [u8], base: usize, rtti: u64, slots: &[u64]| {
            put_u64(buf, base, 0); // offset_to_top = 0
            put_u64(buf, base + 8, rtti);
            for (i, &fn_ptr) in slots.iter().enumerate() {
                put_u64(buf, base + 16 + i * 8, fn_ptr);
            }
        };

        write_vt(
            &mut img,
            0x3100,
            rtti_packet,
            &[0x1000, 0x1000, 0x1010, 0x1010, 0x1010, 0x1010, 0x1010, 0x1010],
        );
        write_vt(
            &mut img,
            0x3180,
            rtti_login,
            &[0x1000, 0x1000, 0x1020, 0x1030, 0x1010, 0x1100, 0x1010, 0x1140],
        );
        write_vt(
            &mut img,
            0x3200,
            rtti_start_game,
            &[0x1000, 0x1000, 0x1040, 0x1050, 0x1180, 0x1010, 0x11c0, 0x1010],
        );

        // Secondary vtable for a StartGamePacket base subobject (`offset_to_top = -8`).
        // Recovery must keep this address point in addition to the primary table.
        put_u64(&mut img, 0x3280, (-8i64) as u64);
        put_u64(&mut img, 0x3288, rtti_start_game);
        for (i, &fn_ptr) in [0x1000u64, 0x1000, 0x1040, 0x1050, 0x1180, 0x1010, 0x11c0, 0x1010]
            .iter()
            .enumerate()
        {
            put_u64(&mut img, 0x3290 + i * 8, fn_ptr);
        }

        // --- Section headers at `0x4000` (`.shstrtab` at `0x4300`) ---
        let mut shstr = 0x4300usize;
        img[shstr] = 0;
        shstr += 1;
        let nm_text = (shstr - 0x4300) as u32;
        shstr = put_cstr(&mut img, shstr, ".text");
        let nm_ro = (shstr - 0x4300) as u32;
        shstr = put_cstr(&mut img, shstr, ".rodata");
        let nm_eh = (shstr - 0x4300) as u32;
        shstr = put_cstr(&mut img, shstr, ".eh_frame");
        let nm_drr = (shstr - 0x4300) as u32;
        shstr = put_cstr(&mut img, shstr, ".data.rel.ro");
        let nm_shstr = (shstr - 0x4300) as u32;
        let shstr_end = put_cstr(&mut img, shstr, ".shstrtab");

        // Re-adjust e_shnum = 6, e_shstrndx = 5
        put_u16(&mut img, 60, 6);
        put_u16(&mut img, 62, 5);

        let write_shdr = |buf: &mut [u8], idx: usize, name: u32, sh_type: u32, flags: u64, vaddr: u64, off: u64, sz: u64| {
            let s = 0x4000 + idx * 64;
            put_u32(buf, s, name);
            put_u32(buf, s + 4, sh_type);
            put_u64(buf, s + 8, flags);
            put_u64(buf, s + 16, vaddr);
            put_u64(buf, s + 24, off);
            put_u64(buf, s + 32, sz);
        };
        write_shdr(&mut img, 1, nm_text, 1, 0x6, 0x1000, 0x1000, 0x0400);
        write_shdr(&mut img, 2, nm_ro, 1, 0x2, 0x2000, 0x2000, 0x0400);
        write_shdr(&mut img, 3, nm_eh, 1, 0x2, 0x2800, 0x2800, 0x0040);
        write_shdr(&mut img, 4, nm_drr, 1, 0x3, 0x3000, 0x3000, 0x0400);
        write_shdr(&mut img, 5, nm_shstr, 3, 0x0, 0, 0x4300, (shstr_end - 0x4300) as u64);

        img
    }

    #[test]
    fn test_aarch64_bitmask_imm_decoder() {
        // `ORR W0, WZR, #1` -> 1
        assert_eq!(decode_aarch64_bitmask_imm(0, 0, 0, 0), Some(1));
        // `ORR W0, WZR, #3` (`imms=1, immr=0`) -> 3
        assert_eq!(decode_aarch64_bitmask_imm(0, 0, 1, 0), Some(3));
    }

    #[test]
    fn test_secondary_vtable_survives_recovery() {
        let bytes = build_synthetic_stripped_121111_elf64();
        let elf = MappedElf::from_bytes(bytes).expect("parse synthetic ELF64");
        let rtti_db = RttiVtableDatabase::recover(&elf);

        let start_game: Vec<_> = rtti_db
            .all_vtables
            .iter()
            .filter(|vtable| vtable.class_name == "StartGamePacket")
            .collect();
        assert_eq!(
            start_game.len(),
            2,
            "primary and secondary StartGamePacket vtables must both survive recovery"
        );
        assert!(start_game.iter().any(|vtable| vtable.offset_to_top == 0));
        assert!(start_game.iter().any(|vtable| vtable.offset_to_top == -8));
        assert_eq!(
            rtti_db.primary_vtables_by_class["StartGamePacket"].offset_to_top,
            0,
            "the primary table lookup must not be replaced by the secondary table"
        );
    }

    #[test]
    fn test_stripped_121111_rtti_packets_cereal_and_ghidra_decompiler() {
        let bytes = build_synthetic_stripped_121111_elf64();
        let elf = MappedElf::from_bytes(bytes).expect("parse synthetic ELF64");
        assert!(elf.is_64bit);
        assert_eq!(elf.abi_name(), "arm64-v8a");
        assert_eq!(elf.eh_frame_function_size(0x1100), Some(0x1c));

        let rtti_db = RttiVtableDatabase::recover(&elf);
        assert!(rtti_db.primary_vtables_by_class.contains_key("Packet"));
        assert!(rtti_db.primary_vtables_by_class.contains_key("LoginPacket"));
        assert!(rtti_db.primary_vtables_by_class.contains_key("StartGamePacket"));

        assert_eq!(eval_aarch64_get_id(&elf, 0x1020), Some(1));
        assert_eq!(eval_aarch64_get_name(&elf, 0x1030).as_deref(), Some("LoginPacket"));
        assert_eq!(eval_aarch64_get_id(&elf, 0x1040), Some(11));
        assert_eq!(
            eval_aarch64_get_name(&elf, 0x1050).as_deref(),
            Some("StartGamePacket")
        );

        let xref_idx = AArch64XrefIndex::build(&elf, &rtti_db);
        let (report, _fn_names) = Bedrock121111Analyzer::analyze(
            &elf,
            &rtti_db,
            &xref_idx,
            Some("1.21.111"),
            true,
            true,
        );

        assert_eq!(report.network_protocol_version, 844);
        assert!(report.is_stripped_dynsym);
        assert_eq!(report.packets.len(), 2);

        let login_pkt = report
            .packets
            .iter()
            .find(|p| p.class_name == "LoginPacket")
            .expect("LoginPacket");
        assert_eq!(login_pkt.packet_id, Some(1));
        assert_eq!(login_pkt.packet_name_literal.as_deref(), Some("LoginPacket"));
        assert!(!login_pkt.write_layout.is_empty());
        assert_eq!(login_pkt.write_layout[0].wire_type, "UnsignedVarInt");

        // Verify Ghidra 12.2 (`ghidra-decompiler`) actually produced C pseudocode + SLEIGH disassembly + P-code!
        let write_method = login_pkt
            .methods
            .iter()
            .find(|m| m.role == "write")
            .expect("LoginPacket::write decompiled");
        let joined_c = write_method.pseudocode.join("\n");
        assert!(
            joined_c.contains("writeUnsignedVarInt") || joined_c.contains("LoginPacket"),
            "Expected Ghidra pseudocode to contain symbol name, got:\n{joined_c}"
        );
        assert!(!write_method.disassembly.is_empty());
        assert!(write_method.pcode_op_count > 0);

        let start_pkt = report
            .packets
            .iter()
            .find(|p| p.class_name == "StartGamePacket")
            .expect("StartGamePacket");
        assert_eq!(start_pkt.packet_id, Some(11));
        assert_eq!(
            start_pkt.cereal_payload_class.as_deref(),
            Some("StartGamePayload")
        );

        assert!(report.cereal_schemas.iter().any(|c| c.type_name == "StartGamePayload"));
        assert!(
            report
                .class_field_candidates
                .iter()
                .any(|candidate| candidate.class_name == "LoginPacket" && candidate.offset == 16),
            "expected the LoginPacket receiver field at 0x10 to reach the class candidate catalogue"
        );
        assert!(report.blocks.iter().any(|b| b.identifier == "minecraft:stone"));
        assert!(report
            .items
            .iter()
            .any(|i| i.identifier == "minecraft:netherite_sword"));
        assert!(report.entities.iter().any(|e| e.identifier == "minecraft:breeze"));
        assert!(report
            .biomes
            .iter()
            .any(|b| b.identifier == "minecraft:cherry_grove"));
        assert!(report
            .attributes
            .iter()
            .any(|a| a.identifier == "minecraft:movement"));
    }
}
