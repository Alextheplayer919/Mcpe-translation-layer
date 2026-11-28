package io.mcpe.extractor.core

/**
 * ARM32 & Thumb-2 disassembler + symbolic register state tracker specifically engineered
 * for Android NDK `armeabi-v7a` C++ binaries (`libminecraftpe.so` in MCPE 0.15.10).
 *
 * Recovers:
 *  - Return constants (`Packet::getId() const`)
 *  - Called functions & tail-calls (both direct `.text` calls and `.plt` `BLX` stubs)
 *  - PC-relative `.rodata` string literals (`ldr rX, [pc, #imm]` + `add rX, pc`)
 *  - Accessed `this` struct member offsets (`[this + 0x...]`)
 *  - Ordered wire read/write operations (`BinaryStream` / `RakNet::BitStream` / `PacketUtil`)
 *  - Readable C++ pseudocode & annotated assembly
 */
object ThumbArmDecompiler {

    private sealed class RegExpr {
        data object Unknown : RegExpr()
        data object ThisPtr : RegExpr()
        data object StreamPtr : RegExpr()
        data class Const(val value: Long) : RegExpr()
        data class ThisOffset(val offset: Int) : RegExpr()
        data class ThisFieldValue(val offset: Int, val widthBits: Int, val isFloat: Boolean = false) : RegExpr()
        data class StringRef(val text: String) : RegExpr()
    }

    data class ReturnIdExtraction(
        val rawReturnValue: Int?,
        val normalizedPacketId: Int?,
        val source: String
    )

    fun decompileMethod(
        elf: ElfBinary,
        symbol: ElfSymbol,
        role: String,
        maxBytesCap: Long = 2048L
    ): DecompiledMethod? {
        val fileOff = symbol.fileOffset ?: return null
        if (fileOff < 0 || fileOff >= elf.fileSize) return null

        val byteLimit = when {
            symbol.size > 0 -> minOf(symbol.size, maxBytesCap)
            else -> minOf(256L, maxBytesCap)
        }

        if (elf.headerSummary.machine == ElfBinary.EM_AARCH64) {
            return decompileAarch64Basic(elf, symbol, role, fileOff, byteLimit)
        }

        return if (symbol.isThumb) {
            decompileThumb2(elf, symbol, role, fileOff, byteLimit)
        } else {
            decompileArm32(elf, symbol, role, fileOff, byteLimit)
        }
    }

    /**
     * Evaluates a `Packet::getId() const` implementation to extract its exact numeric return value.
     */
    fun extractPacketIdFromGetId(elf: ElfBinary, getIdSymbol: ElfSymbol): ReturnIdExtraction {
        val fileOff = getIdSymbol.fileOffset
            ?: return ReturnIdExtraction(null, null, "unresolved")
        val maxScan = if (getIdSymbol.size > 0) minOf(getIdSymbol.size, 64L) else 32L

        val regs = LongArray(16) { Long.MIN_VALUE }
        var pos = 0L

        if (getIdSymbol.isThumb && !elf.is64Bit) {
            while (pos + 2 <= maxScan && fileOff + pos + 2 <= elf.fileSize) {
                val vaddr = getIdSymbol.virtualAddress + pos
                val hw1 = elf.u16(fileOff + pos)
                val is32 = (hw1 and 0xF800) >= 0xE800
                if (is32) {
                    if (pos + 4 > maxScan || fileOff + pos + 4 > elf.fileSize) break
                    val hw2 = elf.u16(fileOff + pos + 2)
                    // MOVW Rd, #imm16
                    if ((hw1 and 0xFBF0) == 0xF240 && (hw2 and 0x8000) == 0) {
                        val rd = (hw2 ushr 8) and 0xF
                        regs[rd] = decodeThumbMovwImm16(hw1, hw2).toLong()
                    } else if ((hw1 and 0xFBEF) == 0xF04F && (hw2 and 0x8000) == 0) {
                        // MOV.W Rd, #const
                        val rd = (hw2 ushr 8) and 0xF
                        regs[rd] = decodeThumbModifiedImm(hw1, hw2)
                    } else if (hw1 == 0xE8BD && (hw2 and 0x8000) != 0) {
                        break // POP.W {..., pc}
                    }
                    pos += 4
                } else {
                    when {
                        // MOVS Rd, #imm8
                        (hw1 and 0xF800) == 0x2000 -> {
                            val rd = (hw1 ushr 8) and 0x7
                            regs[rd] = (hw1 and 0xFF).toLong()
                        }
                        // ADDS Rd, #imm8
                        (hw1 and 0xF800) == 0x3000 -> {
                            val rd = (hw1 ushr 8) and 0x7
                            if (regs[rd] != Long.MIN_VALUE) regs[rd] += (hw1 and 0xFF).toLong()
                        }
                        // LDR Rt, [PC, #imm8*4]
                        (hw1 and 0xF800) == 0x4800 -> {
                            val rt = (hw1 ushr 8) and 0x7
                            val litVaddr = ((vaddr + 4L) and -4L) + ((hw1 and 0xFF) * 4L)
                            elf.vaddrToFileOffset(litVaddr)?.let { litOff ->
                                if (litOff + 4 <= elf.fileSize) regs[rt] = elf.u32(litOff)
                            }
                        }
                        // BX LR (0x4770) or POP {..., PC} (0xBD00)
                        hw1 == 0x4770 || (hw1 and 0xFF00) == 0xBD00 -> break
                    }
                    pos += 2
                }
            }
        } else if (!elf.is64Bit) {
            while (pos + 4 <= maxScan && fileOff + pos + 4 <= elf.fileSize) {
                val insn = elf.u32(fileOff + pos).toInt()
                // MOV Rd, #imm12 (data processing opcode 0xD -> 0xE3A0....)
                if ((insn and 0x0FEF0000) == 0x03A00000) {
                    val rd = (insn ushr 12) and 0xF
                    regs[rd] = decodeArmImm12(insn and 0xFFF)
                } else if ((insn and 0x0FF00000) == 0x03000000) {
                    // MOVW Rd, #imm16
                    val rd = (insn ushr 12) and 0xF
                    val imm16 = ((insn ushr 4) and 0xF000) or (insn and 0xFFF)
                    regs[rd] = imm16.toLong()
                } else if (insn == 0xE12FFF1E.toInt()) {
                    break // BX LR
                }
                pos += 4
            }
        }

        val r0 = regs[0]
        if (r0 != Long.MIN_VALUE) {
            val raw = (r0 and 0xFFFFL).toInt()
            // In MCPE 0.15.x, getId() either returns wire ID (>= 0x8E, e.g. 0x8F for LoginPacket)
            // OR returns offset index (1..70) to which Packet/MinecraftPackets adds 0x8E!
            val normalized = if (raw in 1..0x7F) {
                raw + Mcpe01510ProtocolKnowledge.MCPE_01510_PACKET_ID_BASE
            } else {
                raw
            }
            val src = if (raw in 1..0x7F) {
                "getId_disassembly (0x8e + $raw)"
            } else {
                "getId_disassembly"
            }
            return ReturnIdExtraction(raw, normalized, src)
        }
        return ReturnIdExtraction(null, null, "unresolved")
    }

    private fun decompileThumb2(
        elf: ElfBinary,
        symbol: ElfSymbol,
        role: String,
        fileOff: Long,
        byteLimit: Long
    ): DecompiledMethod {
        val regs = Array<RegExpr>(16) { RegExpr.Unknown }
        regs[0] = RegExpr.ThisPtr
        if (role == "write" || role == "read") {
            regs[1] = RegExpr.StreamPtr
        }

        val disasm = ArrayList<String>()
        val pseudo = ArrayList<String>()
        val calledFunctions = LinkedHashSet<String>()
        val referencedStrings = LinkedHashSet<String>()
        val accessedOffsets = LinkedHashSet<Int>()
        val wireOps = ArrayList<WireFieldOperation>()

        pseudo.add("// ${symbol.demangledName} @ ${symbol.virtualAddress.toHex32()} (Thumb-2)")

        var pos = 0L
        val stopIfSizeUnknown = symbol.size == 0L

        while (pos + 2 <= byteLimit && fileOff + pos + 2 <= elf.fileSize) {
            val vaddr = symbol.virtualAddress + pos
            val hw1 = elf.u16(fileOff + pos)
            val is32 = (hw1 and 0xF800) >= 0xE800

            if (is32) {
                if (pos + 4 > byteLimit || fileOff + pos + 4 > elf.fileSize) break
                val hw2 = elf.u16(fileOff + pos + 2)
                val addrTag = vaddr.toHex32()

                when {
                    // BL / BLX <target> or B.W <target>
                    (hw1 and 0xF800) == 0xF000 && (hw2 and 0x8000) != 0 -> {
                        val opBits = hw2 and 0xD000
                        if (opBits == 0xD000 || opBits == 0xC000 || opBits == 0x9000) {
                            val isBlx = opBits == 0xC000
                            val isTailBranch = opBits == 0x9000
                            val target = decodeThumbBranchTarget(vaddr, hw1, hw2, isBlx)
                            val targetSym = elf.resolveSymbolAtVaddrOrGot(target)

                            // Tail-branch is only an external call if target is outside current function
                            val isExternalBranch = !isTailBranch ||
                                target < symbol.virtualAddress ||
                                (symbol.size > 0 && target >= symbol.virtualAddress + symbol.size)

                            val mnem = when {
                                isTailBranch -> "b.w"
                                isBlx -> "blx"
                                else -> "bl"
                            }

                            if (targetSym != null && isExternalBranch) {
                                val demangled = targetSym.demangledName
                                disasm.add("$addrTag:  $mnem ${target.toHex32()}  ; $demangled")
                                calledFunctions.add(demangled)
                                recordCallEffects(
                                    role = role,
                                    callSiteAddr = vaddr,
                                    targetSym = targetSym,
                                    regs = regs,
                                    wireOps = wireOps,
                                    pseudo = pseudo
                                )
                            } else {
                                disasm.add("$addrTag:  $mnem ${target.toHex32()}")
                            }

                            // Caller-saved registers r0..r3 clobbered after a function call
                            if (!isTailBranch) {
                                regs[0] = RegExpr.Unknown
                                regs[1] = RegExpr.Unknown
                                regs[2] = RegExpr.Unknown
                                regs[3] = RegExpr.Unknown
                            } else if (isExternalBranch && stopIfSizeUnknown) {
                                break
                            }
                        } else {
                            disasm.add("$addrTag:  .thumb32 0x${hw1.toString(16)} 0x${hw2.toString(16)}")
                        }
                    }

                    // MOVW Rd, #imm16
                    (hw1 and 0xFBF0) == 0xF240 && (hw2 and 0x8000) == 0 -> {
                        val rd = (hw2 ushr 8) and 0xF
                        val imm16 = decodeThumbMovwImm16(hw1, hw2)
                        regs[rd] = RegExpr.Const(imm16.toLong())
                        disasm.add("$addrTag:  movw r$rd, #0x${imm16.toString(16)}")
                    }

                    // MOVT Rd, #imm16
                    (hw1 and 0xFBF0) == 0xF2C0 && (hw2 and 0x8000) == 0 -> {
                        val rd = (hw2 ushr 8) and 0xF
                        val imm16 = decodeThumbMovwImm16(hw1, hw2)
                        val low = (regs[rd] as? RegExpr.Const)?.value?.and(0xFFFFL) ?: 0L
                        val combined = low or (imm16.toLong() shl 16)
                        regs[rd] = RegExpr.Const(combined)
                        disasm.add("$addrTag:  movt r$rd, #0x${imm16.toString(16)}  ; =0x${combined.toString(16)}")
                    }

                    // MOV.W Rd, #modified_imm
                    (hw1 and 0xFBEF) == 0xF04F && (hw2 and 0x8000) == 0 -> {
                        val rd = (hw2 ushr 8) and 0xF
                        val imm = decodeThumbModifiedImm(hw1, hw2)
                        regs[rd] = RegExpr.Const(imm)
                        disasm.add("$addrTag:  mov.w r$rd, #0x${imm.toString(16)}")
                    }

                    // ADD.W / ADDW Rd, Rn, #imm12
                    ((hw1 and 0xFBE0) == 0xF100 || (hw1 and 0xFBF0) == 0xF200) && (hw2 and 0x8000) == 0 -> {
                        val rn = hw1 and 0xF
                        val rd = (hw2 ushr 8) and 0xF
                        val imm = if ((hw1 and 0xFBF0) == 0xF200) {
                            decodeThumbMovwImm16(hw1, hw2)
                        } else {
                            decodeThumbModifiedImm(hw1, hw2).toInt()
                        }
                        regs[rd] = addOffsetToExpr(regs[rn], imm, accessedOffsets)
                        disasm.add("$addrTag:  add.w r$rd, r$rn, #0x${imm.toString(16)}")
                    }

                    // LDR.W / LDRB.W / LDRH.W Rt, [Rn, #imm12]
                    (hw1 and 0xFFF0) == 0xF890 || (hw1 and 0xFFF0) == 0xF8B0 || (hw1 and 0xFFF0) == 0xF8D0 -> {
                        val rn = hw1 and 0xF
                        val rt = (hw2 ushr 12) and 0xF
                        val imm12 = hw2 and 0xFFF
                        val sizeKind = (hw1 ushr 5) and 0x3 // 0=byte, 1=half, 2=word
                        val widthBits = when (sizeKind) {
                            0 -> 8
                            1 -> 16
                            else -> 32
                        }
                        val mnem = when (sizeKind) {
                            0 -> "ldrb.w"
                            1 -> "ldrh.w"
                            else -> "ldr.w"
                        }
                        regs[rt] = loadFromExpr(elf, regs[rn], imm12, widthBits, false, accessedOffsets)
                        disasm.add("$addrTag:  $mnem r$rt, [r$rn, #0x${imm12.toString(16)}]")
                    }

                    // STR.W / STRB.W / STRH.W Rt, [Rn, #imm12]
                    (hw1 and 0xFFF0) == 0xF880 || (hw1 and 0xFFF0) == 0xF8A0 || (hw1 and 0xFFF0) == 0xF8C0 -> {
                        val rn = hw1 and 0xF
                        val rt = (hw2 ushr 12) and 0xF
                        val imm12 = hw2 and 0xFFF
                        val sizeKind = (hw1 ushr 5) and 0x3
                        val mnem = when (sizeKind) {
                            0 -> "strb.w"
                            1 -> "strh.w"
                            else -> "str.w"
                        }
                        noteStoreToExpr(regs[rn], imm12, accessedOffsets)
                        disasm.add("$addrTag:  $mnem r$rt, [r$rn, #0x${imm12.toString(16)}]")
                    }

                    // VLDR S/D, [Rn, #imm8*4] (float/double struct fields like Vec3 / pitch / yaw!)
                    (hw1 and 0xFF30) == 0xED10 && ((hw2 and 0x0E00) == 0x0A00) -> {
                        val rn = hw1 and 0xF
                        val addBit = (hw1 and 0x0080) != 0
                        val imm = (hw2 and 0xFF) * 4 * (if (addBit) 1 else -1)
                        val isStore = (hw1 and 0x0010) == 0
                        if (imm >= 0) noteStoreToExpr(regs[rn], imm, accessedOffsets)
                        val mnem = if (isStore) "vstr" else "vldr"
                        disasm.add("$addrTag:  $mnem fp_reg, [r$rn, #0x${imm.toString(16)}]")
                    }

                    // PUSH.W {reglist, lr}
                    hw1 == 0xE92D -> {
                        disasm.add("$addrTag:  push.w {regmask=0x${hw2.toString(16)}}")
                    }

                    // POP.W {reglist, pc}
                    hw1 == 0xE8BD -> {
                        val popsPc = (hw2 and 0x8000) != 0
                        disasm.add("$addrTag:  pop.w {regmask=0x${hw2.toString(16)}${if (popsPc) ", pc" else ""}}")
                        if (popsPc) {
                            emitReturnPseudo(regs[0], pseudo)
                            if (stopIfSizeUnknown || pos + 4 >= byteLimit) break
                        }
                    }

                    else -> {
                        disasm.add("$addrTag:  .hword 0x${hw1.toString(16)}, 0x${hw2.toString(16)}")
                    }
                }
                pos += 4
            } else {
                // 16-bit Thumb instruction
                val addrTag = vaddr.toHex32()
                when {
                    // MOVS Rd, #imm8
                    (hw1 and 0xF800) == 0x2000 -> {
                        val rd = (hw1 ushr 8) and 0x7
                        val imm8 = hw1 and 0xFF
                        regs[rd] = RegExpr.Const(imm8.toLong())
                        disasm.add("$addrTag:  movs r$rd, #0x${imm8.toString(16)} ($imm8)")
                    }

                    // ADDS/SUBS Rd, Rn, #imm3
                    (hw1 and 0xFC00) == 0x1C00 -> {
                        val isSub = ((hw1 ushr 9) and 1) == 1
                        val imm3 = (hw1 ushr 6) and 0x7
                        val rn = (hw1 ushr 3) and 0x7
                        val rd = hw1 and 0x7
                        val delta = if (isSub) -imm3 else imm3
                        regs[rd] = addOffsetToExpr(regs[rn], delta, accessedOffsets)
                        val mnem = if (isSub) "subs" else "adds"
                        disasm.add("$addrTag:  $mnem r$rd, r$rn, #$imm3")
                    }

                    // ADDS / SUBS Rd, #imm8
                    (hw1 and 0xF000) == 0x3000 -> {
                        val isSub = ((hw1 ushr 11) and 1) == 1
                        val rd = (hw1 ushr 8) and 0x7
                        val imm8 = hw1 and 0xFF
                        val delta = if (isSub) -imm8 else imm8
                        regs[rd] = addOffsetToExpr(regs[rd], delta, accessedOffsets)
                        val mnem = if (isSub) "subs" else "adds"
                        disasm.add("$addrTag:  $mnem r$rd, #0x${imm8.toString(16)}")
                    }

                    // MOV Rd, Rm (high & low regs, 0x4600)
                    (hw1 and 0xFF00) == 0x4600 -> {
                        val rd = ((hw1 ushr 4) and 0x8) or (hw1 and 0x7)
                        val rm = (hw1 ushr 3) and 0xF
                        regs[rd] = regs[rm]
                        disasm.add("$addrTag:  mov r$rd, r$rm")
                    }

                    // ADD Rd, Rm (0x4400) -- critical for `add rX, pc` PIC string/GOT references!
                    (hw1 and 0xFF00) == 0x4400 -> {
                        val rd = ((hw1 ushr 4) and 0x8) or (hw1 and 0x7)
                        val rm = (hw1 ushr 3) and 0xF
                        if (rm == 15) {
                            val pcVal = vaddr + 4L
                            val cur = (regs[rd] as? RegExpr.Const)?.value
                            if (cur != null) {
                                val resolvedAddr = (pcVal + cur) and 0xFFFFFFFFL
                                val str = elf.readCStringAtVaddr(resolvedAddr)
                                if (str != null) {
                                    referencedStrings.add(str)
                                    regs[rd] = RegExpr.StringRef(str)
                                    disasm.add("$addrTag:  add r$rd, pc  ; -> \"${escapePreview(str)}\" @ ${resolvedAddr.toHex32()}")
                                } else {
                                    regs[rd] = RegExpr.Const(resolvedAddr)
                                    disasm.add("$addrTag:  add r$rd, pc  ; -> ${resolvedAddr.toHex32()}")
                                }
                            } else {
                                disasm.add("$addrTag:  add r$rd, pc")
                            }
                        } else if (regs[rd] is RegExpr.Const && regs[rm] is RegExpr.Const) {
                            val sum = ((regs[rd] as RegExpr.Const).value + (regs[rm] as RegExpr.Const).value) and 0xFFFFFFFFL
                            regs[rd] = RegExpr.Const(sum)
                            disasm.add("$addrTag:  add r$rd, r$rm  ; =${sum.toHex32()}")
                        } else {
                            disasm.add("$addrTag:  add r$rd, r$rm")
                        }
                    }

                    // LDR Rt, [PC, #imm8*4] (literal pool load!)
                    (hw1 and 0xF800) == 0x4800 -> {
                        val rt = (hw1 ushr 8) and 0x7
                        val litVaddr = ((vaddr + 4L) and -4L) + ((hw1 and 0xFF) * 4L)
                        val litVal = elf.vaddrToFileOffset(litVaddr)?.let { off ->
                            if (off + 4 <= elf.fileSize) elf.u32(off) else null
                        }
                        if (litVal != null) {
                            regs[rt] = RegExpr.Const(litVal)
                            disasm.add("$addrTag:  ldr r$rt, [pc, #0x${((hw1 and 0xFF) * 4).toString(16)}]  ; =${litVal.toHex32()}")
                        } else {
                            regs[rt] = RegExpr.Unknown
                            disasm.add("$addrTag:  ldr r$rt, [pc, #0x${((hw1 and 0xFF) * 4).toString(16)}]")
                        }
                    }

                    // LDR / STR word [Rn, #imm5*4]
                    (hw1 and 0xF000) == 0x6000 -> {
                        val isLoad = ((hw1 ushr 11) and 1) == 1
                        val imm = ((hw1 ushr 6) and 0x1F) * 4
                        val rn = (hw1 ushr 3) and 0x7
                        val rt = hw1 and 0x7
                        if (isLoad) {
                            regs[rt] = loadFromExpr(elf, regs[rn], imm, 32, false, accessedOffsets)
                            disasm.add("$addrTag:  ldr r$rt, [r$rn, #0x${imm.toString(16)}]")
                        } else {
                            noteStoreToExpr(regs[rn], imm, accessedOffsets)
                            disasm.add("$addrTag:  str r$rt, [r$rn, #0x${imm.toString(16)}]")
                        }
                    }

                    // LDRB / STRB [Rn, #imm5]
                    (hw1 and 0xF000) == 0x7000 -> {
                        val isLoad = ((hw1 ushr 11) and 1) == 1
                        val imm = (hw1 ushr 6) and 0x1F
                        val rn = (hw1 ushr 3) and 0x7
                        val rt = hw1 and 0x7
                        if (isLoad) {
                            regs[rt] = loadFromExpr(elf, regs[rn], imm, 8, false, accessedOffsets)
                            disasm.add("$addrTag:  ldrb r$rt, [r$rn, #0x${imm.toString(16)}]")
                        } else {
                            noteStoreToExpr(regs[rn], imm, accessedOffsets)
                            disasm.add("$addrTag:  strb r$rt, [r$rn, #0x${imm.toString(16)}]")
                        }
                    }

                    // LDRH / STRH [Rn, #imm5*2]
                    (hw1 and 0xF000) == 0x8000 -> {
                        val isLoad = ((hw1 ushr 11) and 1) == 1
                        val imm = ((hw1 ushr 6) and 0x1F) * 2
                        val rn = (hw1 ushr 3) and 0x7
                        val rt = hw1 and 0x7
                        if (isLoad) {
                            regs[rt] = loadFromExpr(elf, regs[rn], imm, 16, false, accessedOffsets)
                            disasm.add("$addrTag:  ldrh r$rt, [r$rn, #0x${imm.toString(16)}]")
                        } else {
                            noteStoreToExpr(regs[rn], imm, accessedOffsets)
                            disasm.add("$addrTag:  strh r$rt, [r$rn, #0x${imm.toString(16)}]")
                        }
                    }

                    // PUSH {reglist, lr}
                    (hw1 and 0xFE00) == 0xB400 -> {
                        val hasLr = (hw1 and 0x0100) != 0
                        disasm.add("$addrTag:  push {regmask=0x${(hw1 and 0xFF).toString(16)}${if (hasLr) ", lr" else ""}}")
                    }

                    // POP {reglist, pc}
                    (hw1 and 0xFE00) == 0xBC00 -> {
                        val popsPc = (hw1 and 0x0100) != 0
                        disasm.add("$addrTag:  pop {regmask=0x${(hw1 and 0xFF).toString(16)}${if (popsPc) ", pc" else ""}}")
                        if (popsPc) {
                            emitReturnPseudo(regs[0], pseudo)
                            if (stopIfSizeUnknown || pos + 2 >= byteLimit) break
                        }
                    }

                    // BX Rm / BLX Rm
                    (hw1 and 0xFF00) == 0x4700 -> {
                        val isBlxReg = (hw1 and 0x0080) != 0
                        val rm = (hw1 ushr 3) and 0xF
                        if (!isBlxReg && rm == 14) {
                            disasm.add("$addrTag:  bx lr")
                            emitReturnPseudo(regs[0], pseudo)
                            if (stopIfSizeUnknown || pos + 2 >= byteLimit) break
                        } else {
                            val mnem = if (isBlxReg) "blx" else "bx"
                            disasm.add("$addrTag:  $mnem r$rm")
                            if (isBlxReg) {
                                pseudo.add("  indirect_call(r$rm);")
                                regs[0] = RegExpr.Unknown
                                regs[1] = RegExpr.Unknown
                                regs[2] = RegExpr.Unknown
                                regs[3] = RegExpr.Unknown
                            }
                        }
                    }

                    else -> {
                        disasm.add("$addrTag:  .thumb16 0x${hw1.toString(16)}")
                    }
                }
                pos += 2
            }
        }

        val sortedOffsets = accessedOffsets
            .filter { it in 4..4096 } // skip offset 0 which is vtable ptr
            .sorted()
            .map { "0x${it.toString(16)}" }

        return DecompiledMethod(
            methodRole = role,
            mangledSymbol = symbol.mangledName,
            demangledSymbol = symbol.demangledName,
            virtualAddress = symbol.virtualAddress,
            fileOffset = symbol.fileOffset,
            sizeBytes = pos,
            instructionMode = "Thumb-2",
            calledFunctions = calledFunctions.toList(),
            referencedStrings = referencedStrings.toList(),
            accessedThisOffsets = sortedOffsets,
            wireOperations = wireOps,
            pseudocode = pseudo,
            disassembly = disasm
        )
    }

    private fun decompileArm32(
        elf: ElfBinary,
        symbol: ElfSymbol,
        role: String,
        fileOff: Long,
        byteLimit: Long
    ): DecompiledMethod {
        val regs = Array<RegExpr>(16) { RegExpr.Unknown }
        regs[0] = RegExpr.ThisPtr
        if (role == "write" || role == "read") {
            regs[1] = RegExpr.StreamPtr
        }

        val disasm = ArrayList<String>()
        val pseudo = ArrayList<String>()
        val calledFunctions = LinkedHashSet<String>()
        val referencedStrings = LinkedHashSet<String>()
        val accessedOffsets = LinkedHashSet<Int>()
        val wireOps = ArrayList<WireFieldOperation>()

        pseudo.add("// ${symbol.demangledName} @ ${symbol.virtualAddress.toHex32()} (ARM32)")

        var pos = 0L
        val stopIfSizeUnknown = symbol.size == 0L

        while (pos + 4 <= byteLimit && fileOff + pos + 4 <= elf.fileSize) {
            val vaddr = symbol.virtualAddress + pos
            val insn = elf.u32(fileOff + pos).toInt()
            val addrTag = vaddr.toHex32()
            val cond = (insn ushr 28) and 0xF

            when {
                // BL / B (cond != 0xF) or BLX immediate (cond == 0xF, 0xFA......)
                (cond == 0xF && (insn and 0x0E000000) == 0x0A000000) ||
                    (cond != 0xF && (insn and 0x0E000000) == 0x0A000000) -> {
                    val isBlx = cond == 0xF
                    val isLink = isBlx || ((insn and 0x01000000) != 0)
                    var imm24 = insn and 0x00FFFFFF
                    if ((imm24 and 0x00800000) != 0) imm24 = imm24 or -0x01000000
                    val hBit = if (isBlx) ((insn ushr 23) and 0x2) else 0
                    val target = (vaddr + 8L + (imm24.toLong() shl 2) + hBit) and 0xFFFFFFFFL
                    val targetSym = elf.resolveSymbolAtVaddrOrGot(target)
                    val mnem = when {
                        isBlx -> "blx"
                        isLink -> "bl"
                        else -> "b"
                    }
                    if (targetSym != null && (isLink || target != symbol.virtualAddress)) {
                        calledFunctions.add(targetSym.demangledName)
                        disasm.add("$addrTag:  $mnem ${target.toHex32()}  ; ${targetSym.demangledName}")
                        recordCallEffects(role, vaddr, targetSym, regs, wireOps, pseudo)
                    } else {
                        disasm.add("$addrTag:  $mnem ${target.toHex32()}")
                    }
                    if (isLink) {
                        regs[0] = RegExpr.Unknown
                        regs[1] = RegExpr.Unknown
                        regs[2] = RegExpr.Unknown
                        regs[3] = RegExpr.Unknown
                    } else if (cond == 0xE && stopIfSizeUnknown) {
                        break
                    }
                }

                // MOV Rd, #imm12
                (insn and 0x0FEF0000) == 0x03A00000 -> {
                    val rd = (insn ushr 12) and 0xF
                    val imm = decodeArmImm12(insn and 0xFFF)
                    regs[rd] = RegExpr.Const(imm)
                    disasm.add("$addrTag:  mov r$rd, #0x${imm.toString(16)}")
                }

                // MOV Rd, Rm
                (insn and 0x0FEF0FF0) == 0x01A00000 -> {
                    val rd = (insn ushr 12) and 0xF
                    val rm = insn and 0xF
                    regs[rd] = regs[rm]
                    disasm.add("$addrTag:  mov r$rd, r$rm")
                }

                // ADD Rd, Rn, #imm12
                (insn and 0x0FE00000) == 0x02800000 -> {
                    val rn = (insn ushr 16) and 0xF
                    val rd = (insn ushr 12) and 0xF
                    val imm = decodeArmImm12(insn and 0xFFF).toInt()
                    regs[rd] = addOffsetToExpr(regs[rn], imm, accessedOffsets)
                    disasm.add("$addrTag:  add r$rd, r$rn, #0x${imm.toString(16)}")
                }

                // LDR Rt, [Rn, #imm12]
                (insn and 0x0F700000) == 0x05100000 -> {
                    val isAdd = (insn and 0x00800000) != 0
                    val isByte = (insn and 0x00400000) != 0
                    val rn = (insn ushr 16) and 0xF
                    val rt = (insn ushr 12) and 0xF
                    val imm = (insn and 0xFFF) * (if (isAdd) 1 else -1)
                    if (rn == 15) {
                        val litAddr = vaddr + 8L + imm
                        val litVal = elf.vaddrToFileOffset(litAddr)?.let { off ->
                            if (off + 4 <= elf.fileSize) elf.u32(off) else null
                        }
                        regs[rt] = if (litVal != null) RegExpr.Const(litVal) else RegExpr.Unknown
                    } else if (imm >= 0) {
                        regs[rt] = loadFromExpr(elf, regs[rn], imm, if (isByte) 8 else 32, false, accessedOffsets)
                    }
                    disasm.add("$addrTag:  ${if (isByte) "ldrb" else "ldr"} r$rt, [r$rn, #0x${imm.toString(16)}]")
                }

                // BX LR
                insn == 0xE12FFF1E.toInt() -> {
                    disasm.add("$addrTag:  bx lr")
                    emitReturnPseudo(regs[0], pseudo)
                    if (stopIfSizeUnknown || pos + 4 >= byteLimit) break
                }

                else -> {
                    disasm.add("$addrTag:  .word 0x${(insn.toLong() and 0xFFFFFFFFL).toString(16)}")
                }
            }
            pos += 4
        }

        val sortedOffsets = accessedOffsets
            .filter { it in 4..4096 }
            .sorted()
            .map { "0x${it.toString(16)}" }

        return DecompiledMethod(
            methodRole = role,
            mangledSymbol = symbol.mangledName,
            demangledSymbol = symbol.demangledName,
            virtualAddress = symbol.virtualAddress,
            fileOffset = symbol.fileOffset,
            sizeBytes = pos,
            instructionMode = "ARM32",
            calledFunctions = calledFunctions.toList(),
            referencedStrings = referencedStrings.toList(),
            accessedThisOffsets = sortedOffsets,
            wireOperations = wireOps,
            pseudocode = pseudo,
            disassembly = disasm
        )
    }

    private fun decompileAarch64Basic(
        elf: ElfBinary,
        symbol: ElfSymbol,
        role: String,
        fileOff: Long,
        byteLimit: Long
    ): DecompiledMethod {
        val disasm = ArrayList<String>()
        val pseudo = ArrayList<String>()
        val calledFunctions = LinkedHashSet<String>()
        val wireOps = ArrayList<WireFieldOperation>()
        val regs = Array<RegExpr>(32) { RegExpr.Unknown }
        regs[0] = RegExpr.ThisPtr
        if (role == "write" || role == "read") regs[1] = RegExpr.StreamPtr

        var pos = 0L
        while (pos + 4 <= byteLimit && fileOff + pos + 4 <= elf.fileSize) {
            val vaddr = symbol.virtualAddress + pos
            val insn = elf.u32(fileOff + pos).toInt()
            // AArch64 BL <imm26> (0x94000000)
            if ((insn and 0xFC000000.toInt()) == 0x94000000.toInt()) {
                var imm26 = insn and 0x03FFFFFF
                if ((imm26 and 0x02000000) != 0) imm26 = imm26 or -0x04000000
                val target = vaddr + (imm26.toLong() shl 2)
                val targetSym = elf.resolveSymbolAtVaddrOrGot(target)
                if (targetSym != null) {
                    calledFunctions.add(targetSym.demangledName)
                    disasm.add("${vaddr.toHexAddr(true)}:  bl ${target.toHexAddr(true)}  ; ${targetSym.demangledName}")
                    recordCallEffects(role, vaddr, targetSym, regs, wireOps, pseudo)
                } else {
                    disasm.add("${vaddr.toHexAddr(true)}:  bl ${target.toHexAddr(true)}")
                }
            } else if (insn == 0xD65F03C0.toInt()) {
                disasm.add("${vaddr.toHexAddr(true)}:  ret")
                if (symbol.size == 0L) break
            }
            pos += 4
        }

        return DecompiledMethod(
            methodRole = role,
            mangledSymbol = symbol.mangledName,
            demangledSymbol = symbol.demangledName,
            virtualAddress = symbol.virtualAddress,
            fileOffset = symbol.fileOffset,
            sizeBytes = pos,
            instructionMode = "AArch64",
            calledFunctions = calledFunctions.toList(),
            referencedStrings = emptyList(),
            accessedThisOffsets = emptyList(),
            wireOperations = wireOps,
            pseudocode = pseudo,
            disassembly = disasm
        )
    }

    private fun recordCallEffects(
        role: String,
        callSiteAddr: Long,
        targetSym: ElfSymbol,
        regs: Array<RegExpr>,
        wireOps: MutableList<WireFieldOperation>,
        pseudo: MutableList<String>
    ) {
        val arg1 = formatExpr(regs.getOrElse(1) { RegExpr.Unknown })
        val arg2 = formatExpr(regs.getOrElse(2) { RegExpr.Unknown })
        val fieldOffHex = extractThisOffsetHex(regs.getOrElse(1) { RegExpr.Unknown })
            ?: extractThisOffsetHex(regs.getOrElse(0) { RegExpr.Unknown })
            ?: extractThisOffsetHex(regs.getOrElse(2) { RegExpr.Unknown })

        val streamClass = Mcpe01510ProtocolKnowledge.classifyStreamCall(
            targetSym.demangledName,
            targetSym.mangledName
        )
        if (streamClass != null && (role == "write" || role == "read")) {
            wireOps.add(
                WireFieldOperation(
                    stepIndex = wireOps.size,
                    direction = streamClass.direction,
                    wireType = streamClass.wireType,
                    helperSymbol = targetSym.demangledName,
                    callSiteAddress = callSiteAddr,
                    packetFieldOffsetHex = fieldOffHex,
                    note = streamClass.note
                )
            )
            val fieldExpr = fieldOffHex?.let { "this->$it" } ?: arg1
            if (streamClass.direction == "write") {
                pseudo.add("  stream.write<${streamClass.wireType}>($fieldExpr);")
            } else {
                pseudo.add("  $fieldExpr = stream.read<${streamClass.wireType}>();")
            }
        } else {
            val shortCall = targetSym.demangledName.substringBefore('(')
            pseudo.add("  $shortCall($arg1${if (arg2 != "?") ", $arg2" else ""});")
        }
    }

    private fun extractThisOffsetHex(expr: RegExpr): String? = when (expr) {
        is RegExpr.ThisOffset -> if (expr.offset > 0) "field_0x${expr.offset.toString(16)}" else null
        is RegExpr.ThisFieldValue -> if (expr.offset > 0) "field_0x${expr.offset.toString(16)}" else null
        else -> null
    }

    private fun formatExpr(expr: RegExpr): String = when (expr) {
        is RegExpr.ThisPtr -> "this"
        is RegExpr.StreamPtr -> "stream"
        is RegExpr.Const -> "0x${expr.value.toString(16)}"
        is RegExpr.ThisOffset -> "&this->field_0x${expr.offset.toString(16)}"
        is RegExpr.ThisFieldValue -> "this->field_0x${expr.offset.toString(16)}"
        is RegExpr.StringRef -> "\"${escapePreview(expr.text)}\""
        is RegExpr.Unknown -> "?"
    }

    private fun emitReturnPseudo(r0: RegExpr, pseudo: MutableList<String>) {
        when (r0) {
            is RegExpr.Const -> pseudo.add("  return 0x${r0.value.toString(16)} (${r0.value});")
            is RegExpr.StringRef -> pseudo.add("  return \"${escapePreview(r0.text)}\";")
            else -> pseudo.add("  return;")
        }
    }

    private fun addOffsetToExpr(
        base: RegExpr,
        delta: Int,
        accessedOffsets: MutableSet<Int>
    ): RegExpr = when (base) {
        is RegExpr.ThisPtr -> {
            if (delta > 0) accessedOffsets.add(delta)
            RegExpr.ThisOffset(delta)
        }
        is RegExpr.ThisOffset -> {
            val next = base.offset + delta
            if (next > 0) accessedOffsets.add(next)
            RegExpr.ThisOffset(next)
        }
        is RegExpr.Const -> RegExpr.Const((base.value + delta) and 0xFFFFFFFFL)
        else -> RegExpr.Unknown
    }

    private fun loadFromExpr(
        elf: ElfBinary,
        base: RegExpr,
        offset: Int,
        widthBits: Int,
        isFloat: Boolean,
        accessedOffsets: MutableSet<Int>
    ): RegExpr = when (base) {
        is RegExpr.ThisPtr -> {
            if (offset > 0) accessedOffsets.add(offset)
            RegExpr.ThisFieldValue(offset, widthBits, isFloat)
        }
        is RegExpr.ThisOffset -> {
            val total = base.offset + offset
            if (total > 0) accessedOffsets.add(total)
            RegExpr.ThisFieldValue(total, widthBits, isFloat)
        }
        is RegExpr.Const -> {
            val addr = (base.value + offset) and 0xFFFFFFFFL
            val ptr = if (widthBits == 32) elf.readPointerAtVaddr(addr) else null
            if (ptr != null) RegExpr.Const(ptr) else RegExpr.Unknown
        }
        else -> RegExpr.Unknown
    }

    private fun noteStoreToExpr(
        base: RegExpr,
        offset: Int,
        accessedOffsets: MutableSet<Int>
    ) {
        when (base) {
            is RegExpr.ThisPtr -> if (offset > 0) accessedOffsets.add(offset)
            is RegExpr.ThisOffset -> if (base.offset + offset > 0) accessedOffsets.add(base.offset + offset)
            else -> {}
        }
    }

    private fun decodeThumbBranchTarget(vaddr: Long, hw1: Int, hw2: Int, isBlx: Boolean): Long {
        val s = (hw1 ushr 10) and 1
        val imm10 = hw1 and 0x3FF
        val j1 = (hw2 ushr 13) and 1
        val j2 = (hw2 ushr 11) and 1
        val imm11 = hw2 and 0x7FF

        val i1 = (j1 xor s) xor 1
        val i2 = (j2 xor s) xor 1
        var offset = (i1 shl 23) or (i2 shl 22) or (imm10 shl 12) or (imm11 shl 1)
        if (s != 0) {
            offset = offset or -0x01000000 // sign-extend from bit 24
        }
        val basePc = if (isBlx) ((vaddr + 4L) and -4L) else (vaddr + 4L)
        return (basePc + offset.toLong()) and 0xFFFFFFFFL
    }

    private fun decodeThumbMovwImm16(hw1: Int, hw2: Int): Int {
        val i = (hw1 ushr 10) and 1
        val imm4 = hw1 and 0xF
        val imm3 = (hw2 ushr 12) and 0x7
        val imm8 = hw2 and 0xFF
        return (imm4 shl 12) or (i shl 11) or (imm3 shl 8) or imm8
    }

    private fun decodeThumbModifiedImm(hw1: Int, hw2: Int): Long {
        val i = (hw1 ushr 10) and 1
        val imm3 = (hw2 ushr 12) and 0x7
        val imm8 = hw2 and 0xFF
        val imm12 = (i shl 11) or (imm3 shl 8) or imm8
        val top4 = (imm12 ushr 8) and 0xF
        if ((top4 and 0xC) == 0) {
            return when (top4 and 0x3) {
                0 -> imm8.toLong()
                1 -> ((imm8 shl 16) or imm8).toLong() and 0xFFFFFFFFL
                2 -> ((imm8 shl 24) or (imm8 shl 8)).toLong() and 0xFFFFFFFFL
                else -> ((imm8 shl 24) or (imm8 shl 16) or (imm8 shl 8) or imm8).toLong() and 0xFFFFFFFFL
            }
        }
        val unrotated = 0x80 or (imm8 and 0x7F)
        val rot = (imm12 ushr 7) and 0x1F
        return Integer.rotateRight(unrotated, rot).toLong() and 0xFFFFFFFFL
    }

    private fun decodeArmImm12(imm12: Int): Long {
        val rot = ((imm12 ushr 8) and 0xF) * 2
        val imm8 = imm12 and 0xFF
        val res = if (rot == 0) imm8 else Integer.rotateRight(imm8, rot)
        return res.toLong() and 0xFFFFFFFFL
    }

    private fun escapePreview(s: String): String =
        s.replace("\n", "\\n").replace("\r", "\\r").take(80)
}
