package io.mcpe.extractor.core

/**
 * ARM32 & Thumb-2 disassembler + symbolic register state tracker specifically engineered
 * for Android NDK `armeabi-v7a` C++ binaries (`libminecraftpe.so` in MCPE 0.15.10).
 *
 * Recovers:
 *  - Exact return constants (`Packet::getId() const` -> 0x01..0x41)
 *  - Direct `.text` calls, `.plt` `BLX` stubs, AND GNU gold long-branch veneers (`b.w`)
 *  - PC-relative & GOTOFF `.rodata` string literals (`ldr`/`ldr.w [pc]` + `add pc`/`add got`)
 *  - Post-indexed vptr loads (`ldr r0, [r6], #0xc`) & struct member offsets (`this->field_0x...`)
 *  - Deduplicated Big-Endian `RakNet::BitStream` `IsNetworkOrderInternal` + `WriteBits`/`ReadBits`
 *    + `ReverseBytes` wire operations with exact bit widths (8, 16, 32, 64)
 *  - Readable C++ pseudocode & clean Thumb-2/ARM32 assembly
 */
object ThumbArmDecompiler {

    private sealed class RegExpr {
        data object Unknown : RegExpr()
        data object ThisPtr : RegExpr()
        data object VtablePtr : RegExpr()
        data object GetIdFnPtr : RegExpr()
        data object PacketIdVal : RegExpr()
        data object StackPacketIdPtr : RegExpr()
        data object StreamPtr : RegExpr()
        data class StackTempPtr(val spOffset: Int) : RegExpr()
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

    private val COND_NAMES = arrayOf(
        "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
        "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"
    )

    fun decompileMethod(
        elf: ElfBinary,
        symbol: ElfSymbol,
        role: String,
        maxBytesCap: Long = 3072L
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
     * In MCPE 0.15.10, `getId()` returns `0x01..0x41` (`1..65`), which is written directly as the
     * 1-byte MCPE packet ID inside the `0xFE` RakNet game-packet wrapper / `BatchPacket`.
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
                    if ((hw1 and 0xFBF0) == 0xF240 && (hw2 and 0x8000) == 0) {
                        val rd = (hw2 ushr 8) and 0xF
                        regs[rd] = decodeThumbMovwImm16(hw1, hw2).toLong()
                    } else if ((hw1 and 0xFBEF) == 0xF04F && (hw2 and 0x8000) == 0) {
                        val rd = (hw2 ushr 8) and 0xF
                        regs[rd] = decodeThumbModifiedImm(hw1, hw2)
                    } else if (hw1 == 0xE8BD && (hw2 and 0x8000) != 0) {
                        break
                    }
                    pos += 4
                } else {
                    when {
                        (hw1 and 0xF800) == 0x2000 -> {
                            val rd = (hw1 ushr 8) and 0x7
                            regs[rd] = (hw1 and 0xFF).toLong()
                        }
                        (hw1 and 0xF800) == 0x3000 -> {
                            val rd = (hw1 ushr 8) and 0x7
                            if (regs[rd] != Long.MIN_VALUE) regs[rd] += (hw1 and 0xFF).toLong()
                        }
                        (hw1 and 0xF800) == 0x4800 -> {
                            val rt = (hw1 ushr 8) and 0x7
                            val litVaddr = ((vaddr + 4L) and -4L) + ((hw1 and 0xFF) * 4L)
                            elf.vaddrToFileOffset(litVaddr)?.let { litOff ->
                                if (litOff + 4 <= elf.fileSize) regs[rt] = elf.u32(litOff)
                            }
                        }
                        hw1 == 0x4770 || (hw1 and 0xFF00) == 0xBD00 -> break
                    }
                    pos += 2
                }
            }
        } else if (!elf.is64Bit) {
            while (pos + 4 <= maxScan && fileOff + pos + 4 <= elf.fileSize) {
                val insn = elf.u32(fileOff + pos).toInt()
                if ((insn and 0x0FEF0000) == 0x03A00000) {
                    val rd = (insn ushr 12) and 0xF
                    regs[rd] = decodeArmImm12(insn and 0xFFF)
                } else if ((insn and 0x0FF00000) == 0x03000000) {
                    val rd = (insn ushr 12) and 0xF
                    val imm16 = ((insn ushr 4) and 0xF000) or (insn and 0xFFF)
                    regs[rd] = imm16.toLong()
                } else if (insn == 0xE12FFF1E.toInt()) {
                    break
                }
                pos += 4
            }
        }

        val r0 = regs[0]
        if (r0 != Long.MIN_VALUE) {
            val raw = (r0 and 0xFFFFL).toInt()
            return ReturnIdExtraction(raw, raw, "getId_disassembly")
        }
        return ReturnIdExtraction(null, null, "unresolved")
    }

    private class CallTrackerState {
        var stackPacketIdOffset: Int? = null
        var pendingNetworkOrderBlock: Boolean = false
        var lastReversedFieldOffsetHex: String? = null
        var skipNextElseBranchReadBitsCount: Int? = null
        val floatOffsets = HashSet<String>()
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

        val state = CallTrackerState()
        val disasm = ArrayList<String>()
        val pseudo = ArrayList<String>()
        val calledFunctions = LinkedHashSet<String>()
        val referencedStrings = LinkedHashSet<String>()
        val accessedOffsets = LinkedHashSet<Int>()
        val intConstants = LinkedHashSet<Int>()
        val floatConstants = LinkedHashSet<Float>()
        val wireOps = ArrayList<WireFieldOperation>()

        val emitFullDisasm = byteLimit <= 8192L
        if (emitFullDisasm) {
            pseudo.add("// ${symbol.demangledName} @ ${symbol.virtualAddress.toHex32()} (Thumb-2)")
        }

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
                    // BL / BLX <target> or B.W / B<cond>.W <target>
                    (hw1 and 0xF800) == 0xF000 && (hw2 and 0x8000) != 0 -> {
                        val opBits = hw2 and 0xD000
                        if (opBits == 0xD000 || opBits == 0xC000 || opBits == 0x9000) {
                            val isBlx = opBits == 0xC000
                            val isTailBranch = opBits == 0x9000
                            val target = decodeThumbBranchTarget(vaddr, hw1, hw2, isBlx)
                            val isExternalBranch = !isTailBranch ||
                                target < symbol.virtualAddress ||
                                (symbol.size > 0 && target >= symbol.virtualAddress + symbol.size)

                            val targetSym = if (isExternalBranch) {
                                elf.resolveSymbolAtVaddrOrGot(target)
                            } else {
                                null
                            }

                            val mnem = when {
                                isTailBranch -> "b.w"
                                isBlx -> "blx"
                                else -> "bl"
                            }

                            if (targetSym != null && isExternalBranch) {
                                val demangled = targetSym.demangledName
                                if (emitFullDisasm) {
                                    disasm.add("$addrTag:  $mnem ${target.toHex32()}  ; $demangled")
                                }
                                calledFunctions.add(demangled)
                                recordCallEffects(
                                    role = role,
                                    callSiteAddr = vaddr,
                                    targetSym = targetSym,
                                    regs = regs,
                                    state = state,
                                    wireOps = wireOps,
                                    pseudo = pseudo,
                                    emitPseudo = emitFullDisasm
                                )
                            } else if (emitFullDisasm) {
                                disasm.add("$addrTag:  $mnem ${target.toHex32()}")
                            }

                            if (!isTailBranch) {
                                regs[0] = RegExpr.Unknown
                                regs[1] = RegExpr.Unknown
                                regs[2] = RegExpr.Unknown
                                regs[3] = RegExpr.Unknown
                            } else if (isExternalBranch && stopIfSizeUnknown) {
                                break
                            }
                        } else if ((hw2 and 0xD000) == 0x8000 && ((hw1 ushr 6) and 0xF) < 14) {
                            val cond = COND_NAMES[(hw1 ushr 6) and 0xF]
                            if (emitFullDisasm) disasm.add("$addrTag:  b$cond.w ...")
                        } else if (emitFullDisasm) {
                            disasm.add("$addrTag:  .thumb32 0x${hw1.toString(16)} 0x${hw2.toString(16)}")
                        }
                    }

                    // MOVW Rd, #imm16
                    (hw1 and 0xFBF0) == 0xF240 && (hw2 and 0x8000) == 0 -> {
                        val rd = (hw2 ushr 8) and 0xF
                        val imm16 = decodeThumbMovwImm16(hw1, hw2)
                        regs[rd] = RegExpr.Const(imm16.toLong())
                        if (intConstants.size < 128) intConstants.add(imm16)
                        if (emitFullDisasm) disasm.add("$addrTag:  movw r$rd, #0x${imm16.toString(16)}")
                    }

                    // MOVT Rd, #imm16
                    (hw1 and 0xFBF0) == 0xF2C0 && (hw2 and 0x8000) == 0 -> {
                        val rd = (hw2 ushr 8) and 0xF
                        val imm16 = decodeThumbMovwImm16(hw1, hw2)
                        val low = (regs[rd] as? RegExpr.Const)?.value?.and(0xFFFFL) ?: 0L
                        val combined = low or (imm16.toLong() shl 16)
                        regs[rd] = RegExpr.Const(combined)
                        if (emitFullDisasm) {
                            disasm.add("$addrTag:  movt r$rd, #0x${imm16.toString(16)}  ; =0x${combined.toString(16)}")
                        }
                    }

                    // MOV.W Rd, #modified_imm
                    (hw1 and 0xFBEF) == 0xF04F && (hw2 and 0x8000) == 0 -> {
                        val rd = (hw2 ushr 8) and 0xF
                        val imm = decodeThumbModifiedImm(hw1, hw2)
                        regs[rd] = RegExpr.Const(imm)
                        if (emitFullDisasm) disasm.add("$addrTag:  mov.w r$rd, #0x${imm.toString(16)}")
                    }

                    // ADD.W / ADDW Rd, Rn, #imm12  or  SUB.W / SUBW Rd, Rn, #imm12
                    ((hw1 and 0xFBE0) == 0xF100 || (hw1 and 0xFBF0) == 0xF200 ||
                        (hw1 and 0xFBE0) == 0xF1A0 || (hw1 and 0xFBF0) == 0xF2A0) && (hw2 and 0x8000) == 0 -> {
                        val isSub = (hw1 and 0x00A0) == 0x00A0
                        val rn = hw1 and 0xF
                        val rd = (hw2 ushr 8) and 0xF
                        val rawImm = if ((hw1 and 0xFB50) == 0xF200) {
                            decodeThumbMovwImm16(hw1, hw2)
                        } else {
                            decodeThumbModifiedImm(hw1, hw2).toInt()
                        }
                        val signedDelta = if (isSub) -rawImm else rawImm
                        if (rn == 13) {
                            regs[rd] = if (signedDelta == state.stackPacketIdOffset) {
                                RegExpr.StackPacketIdPtr
                            } else {
                                RegExpr.StackTempPtr(signedDelta)
                            }
                        } else {
                            regs[rd] = addOffsetToExpr(elf, regs[rn], signedDelta, accessedOffsets, referencedStrings)
                        }
                        if (emitFullDisasm) {
                            val mnem = if (isSub) "sub.w" else "add.w"
                            disasm.add("$addrTag:  $mnem r$rd, r$rn, #0x${rawImm.toString(16)}")
                        }
                    }

                    // 32-bit PC-relative literal pool load: LDR.W Rt, [PC, #+-imm12] (0xF8DF / 0xF85F)
                    hw1 == 0xF8DF || hw1 == 0xF85F -> {
                        val isAdd = hw1 == 0xF8DF
                        val rt = (hw2 ushr 12) and 0xF
                        val imm12 = (hw2 and 0xFFF) * (if (isAdd) 1 else -1)
                        val litVaddr = ((vaddr + 4L) and -4L) + imm12
                        val litVal = elf.vaddrToFileOffset(litVaddr)?.let { off ->
                            if (off in 0..(elf.fileSize - 4)) elf.u32(off) else null
                        }
                        if (litVal != null) {
                            regs[rt] = RegExpr.Const(litVal)
                            if (emitFullDisasm) {
                                disasm.add("$addrTag:  ldr.w r$rt, [pc, #${if (isAdd) "" else "-"}0x${(hw2 and 0xFFF).toString(16)}]  ; =${litVal.toHex32()}")
                            }
                        } else {
                            regs[rt] = RegExpr.Unknown
                            if (emitFullDisasm) disasm.add("$addrTag:  ldr.w r$rt, [pc, #0x${imm12.toString(16)}]")
                        }
                    }

                    // Post-indexed / Pre-indexed / Register-offset LDR(.W)/LDRB/LDRH:
                    // 0xF850 (word), 0xF810 (byte), 0xF830 (half) — e.g. `ldr r0, [r6], #0xc` (0xf856 0x0b0c)!
                    (hw1 and 0xFFF0) == 0xF850 || (hw1 and 0xFFF0) == 0xF810 || (hw1 and 0xFFF0) == 0xF830 -> {
                        val rn = hw1 and 0xF
                        val rt = (hw2 ushr 12) and 0xF
                        val widthBits = when (hw1 and 0xFFF0) {
                            0xF810 -> 8
                            0xF830 -> 16
                            else -> 32
                        }
                        if ((hw2 and 0x0800) != 0) {
                            val p = (hw2 ushr 10) and 1
                            val u = (hw2 ushr 9) and 1
                            val w = (hw2 ushr 8) and 1
                            val imm8 = (hw2 and 0xFF) * (if (u == 1) 1 else -1)
                            val baseBefore = regs[rn]
                            val loadOff = if (p == 1) imm8 else 0
                            val loaded = loadFromExpr(elf, baseBefore, loadOff, widthBits, false, accessedOffsets)
                            if (w == 1 && rn != rt) {
                                regs[rn] = addOffsetToExpr(elf, baseBefore, imm8, accessedOffsets, referencedStrings)
                            }
                            regs[rt] = loaded
                            if (emitFullDisasm) {
                                val syntax = if (p == 0) "[r$rn], #0x${imm8.toString(16)}" else "[r$rn, #0x${imm8.toString(16)}]${if (w == 1) "!" else ""}"
                                disasm.add("$addrTag:  ldr.w r$rt, $syntax")
                            }
                        } else {
                            // Register offset: ldr.w rt, [rn, rm, lsl #shift]
                            val rm = hw2 and 0xF
                            val shift = (hw2 ushr 4) and 0x3
                            if (regs[rn] is RegExpr.Const && regs[rm] is RegExpr.Const && shift == 0) {
                                val addr = ((regs[rn] as RegExpr.Const).value + (regs[rm] as RegExpr.Const).value) and 0xFFFFFFFFL
                                val ptr = elf.readPointerAtVaddr(addr)
                                regs[rt] = if (ptr != null) RegExpr.Const(ptr) else RegExpr.Unknown
                            } else {
                                regs[rt] = RegExpr.Unknown
                            }
                            if (emitFullDisasm) {
                                disasm.add("$addrTag:  ldr.w r$rt, [r$rn, r$rm, lsl #$shift]")
                            }
                        }
                    }

                    // Unsigned immediate LDR.W / LDRB.W / LDRH.W Rt, [Rn, #imm12]
                    (hw1 and 0xFFF0) == 0xF890 || (hw1 and 0xFFF0) == 0xF8B0 || (hw1 and 0xFFF0) == 0xF8D0 -> {
                        val rn = hw1 and 0xF
                        val rt = (hw2 ushr 12) and 0xF
                        val imm12 = hw2 and 0xFFF
                        val sizeKind = (hw1 ushr 5) and 0x3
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
                        if (emitFullDisasm) disasm.add("$addrTag:  $mnem r$rt, [r$rn, #0x${imm12.toString(16)}]")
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
                        if (rn == 13 && regs[rt] is RegExpr.PacketIdVal) {
                            state.stackPacketIdOffset = imm12
                        } else {
                            noteStoreToExpr(regs[rn], imm12, accessedOffsets)
                        }
                        if (emitFullDisasm) disasm.add("$addrTag:  $mnem r$rt, [r$rn, #0x${imm12.toString(16)}]")
                    }

                    // VLDR / VSTR S/D, [Rn, #imm8*4] (float/double struct fields AND PC literal floats!)
                    (hw1 and 0xFF30) == 0xED10 && ((hw2 and 0x0E00) == 0x0A00) -> {
                        val rn = hw1 and 0xF
                        val addBit = (hw1 and 0x0080) != 0
                        val imm = (hw2 and 0xFF) * 4 * (if (addBit) 1 else -1)
                        val isStore = (hw1 and 0x0010) == 0
                        val isDouble = (hw2 and 0x0100) != 0
                        if (!isStore && rn == 15) {
                            val litVaddr = ((vaddr + 4L) and -4L) + imm
                            elf.vaddrToFileOffset(litVaddr)?.let { litOff ->
                                if (!isDouble && litOff + 4 <= elf.fileSize) {
                                    val f = Float.fromBits(elf.u32(litOff).toInt())
                                    if (f.isFinite() && (f == 0f || kotlin.math.abs(f) in 1e-5f..1e7f) && floatConstants.size < 96) {
                                        floatConstants.add(f)
                                    }
                                    if (emitFullDisasm) {
                                        disasm.add("$addrTag:  vldr s_reg, [pc, #0x${imm.toString(16)}]  ; =$f")
                                    }
                                } else if (isDouble && litOff + 8 <= elf.fileSize) {
                                    val d = Double.fromBits(elf.i64(litOff))
                                    if (d.isFinite() && (d == 0.0 || kotlin.math.abs(d) in 1e-5..1e7) && floatConstants.size < 96) {
                                        floatConstants.add(d.toFloat())
                                    }
                                    if (emitFullDisasm) {
                                        disasm.add("$addrTag:  vldr d_reg, [pc, #0x${imm.toString(16)}]  ; =$d")
                                    }
                                }
                            }
                        } else {
                            if (imm >= 0) {
                                noteStoreToExpr(regs[rn], imm, accessedOffsets)
                                val offHex = when (val b = regs[rn]) {
                                    is RegExpr.ThisPtr -> if (imm > 0) "field_0x${imm.toString(16)}" else null
                                    is RegExpr.ThisOffset -> if (b.offset + imm > 0) "field_0x${(b.offset + imm).toString(16)}" else null
                                    else -> null
                                }
                                if (offHex != null) state.floatOffsets.add(offHex)
                            }
                            if (emitFullDisasm) {
                                val mnem = if (isStore) "vstr" else "vldr"
                                disasm.add("$addrTag:  $mnem fp_reg, [r$rn, #0x${imm.toString(16)}]")
                            }
                        }
                    }

                    // VMOV.F32 / VMOV.F64 Sd/Dd, #imm8
                    (hw1 and 0xFFB0) == 0xEEB0 && (hw2 and 0x0EF0) == 0x0A00 -> {
                        val imm8 = ((hw1 and 0xF) shl 4) or (hw2 and 0xF)
                        val f = decodeVfpFloatImm8(imm8)
                        if (f.isFinite() && floatConstants.size < 96) floatConstants.add(f)
                        if (emitFullDisasm) disasm.add("$addrTag:  vmov.f32 fp_reg, #$f")
                    }

                    // TBB / TBH [Rn, Rm] jump table
                    (hw1 and 0xFFF0) == 0xE8D0 && (hw2 and 0xFFE0) == 0xF000 -> {
                        val isTbh = (hw2 and 0x0010) != 0
                        val rn = hw1 and 0xF
                        val rm = hw2 and 0xF
                        if (emitFullDisasm) {
                            disasm.add("$addrTag:  ${if (isTbh) "tbh" else "tbb"} [r$rn, r$rm${if (isTbh) ", lsl #1" else ""}]")
                        }
                    }

                    // STRD / LDRD Rt, Rt2, [Rn, #+-imm8*4]
                    (hw1 and 0xFE40) == 0xE840 && (hw1 and 0x0120) != 0 -> {
                        val isLoad = (hw1 and 0x0010) != 0
                        val addBit = (hw1 and 0x0080) != 0
                        val rn = hw1 and 0xF
                        val rt = (hw2 ushr 12) and 0xF
                        val rt2 = (hw2 ushr 8) and 0xF
                        val imm = (hw2 and 0xFF) * 4 * (if (addBit) 1 else -1)
                        if (isLoad) {
                            regs[rt] = loadFromExpr(elf, regs[rn], imm, 32, false, accessedOffsets)
                            regs[rt2] = loadFromExpr(elf, regs[rn], imm + 4, 32, false, accessedOffsets)
                            if (emitFullDisasm) disasm.add("$addrTag:  ldrd r$rt, r$rt2, [r$rn, #0x${imm.toString(16)}]")
                        } else {
                            noteStoreToExpr(regs[rn], imm, accessedOffsets)
                            noteStoreToExpr(regs[rn], imm + 4, accessedOffsets)
                            if (emitFullDisasm) disasm.add("$addrTag:  strd r$rt, r$rt2, [r$rn, #0x${imm.toString(16)}]")
                        }
                    }

                    // UBFX / SBFX Rd, Rn, #lsb, #width
                    ((hw1 and 0xFBF0) == 0xF3C0 || (hw1 and 0xFBF0) == 0xF340) && (hw2 and 0x8000) == 0 -> {
                        val isUnsigned = (hw1 and 0x0080) != 0
                        val rn = hw1 and 0xF
                        val rd = (hw2 ushr 8) and 0xF
                        val lsb = (((hw2 ushr 12) and 0x7) shl 2) or ((hw2 ushr 6) and 0x3)
                        val width = (hw2 and 0x1F) + 1
                        regs[rd] = RegExpr.Unknown
                        if (emitFullDisasm) {
                            disasm.add("$addrTag:  ${if (isUnsigned) "ubfx" else "sbfx"} r$rd, r$rn, #$lsb, #$width")
                        }
                    }

                    // Bitwise immediate: AND.W / BIC.W / ORR.W / EOR.W / TST.W
                    (hw1 and 0xFB00) == 0xF000 && (hw2 and 0x8000) == 0 && ((hw1 ushr 5) and 0x7) in intArrayOf(0, 1, 2, 4) -> {
                        val opKind = (hw1 ushr 5) and 0x7
                        val rn = hw1 and 0xF
                        val rd = (hw2 ushr 8) and 0xF
                        val imm = decodeThumbModifiedImm(hw1, hw2).toInt()
                        if (intConstants.size < 128) intConstants.add(imm)
                        val mnem = when (opKind) {
                            0 -> if (rd == 15) "tst.w" else "and.w"
                            1 -> "bic.w"
                            2 -> "orr.w"
                            else -> "eor.w"
                        }
                        if (rd != 15) regs[rd] = RegExpr.Unknown
                        if (emitFullDisasm) {
                            if (rd == 15) {
                                disasm.add("$addrTag:  $mnem r$rn, #0x${imm.toUInt().toString(16)}")
                            } else {
                                disasm.add("$addrTag:  $mnem r$rd, r$rn, #0x${imm.toUInt().toString(16)}")
                            }
                        }
                    }

                    // Data-processing shifted register: AND.W / BIC.W / ORR.W / EOR.W / ADD.W / SUB.W
                    (hw1 and 0xFE00) == 0xEA00 && (hw2 and 0x8000) == 0 -> {
                        val op = (hw1 ushr 5) and 0xF
                        val rn = hw1 and 0xF
                        val rd = (hw2 ushr 8) and 0xF
                        val rm = hw2 and 0xF
                        val shiftImm = (((hw2 ushr 12) and 0x7) shl 2) or ((hw2 ushr 6) and 0x3)
                        val shiftType = (hw2 ushr 4) and 0x3
                        val shiftName = arrayOf("lsl", "lsr", "asr", "ror")[shiftType]
                        val mnem = when (op) {
                            0 -> if (rd == 15) "tst.w" else "and.w"
                            1 -> "bic.w"
                            2 -> if (rn == 15) "mov.w" else "orr.w"
                            4 -> if (rd == 15) "teq.w" else "eor.w"
                            8 -> if (rd == 15) "cmn.w" else "add.w"
                            13 -> if (rd == 15) "cmp.w" else "sub.w"
                            else -> "dp_$op.w"
                        }
                        if (rd != 15) {
                            regs[rd] = if (op == 8 && shiftImm == 0 && regs[rm] is RegExpr.Const) {
                                addOffsetToExpr(elf, regs[rn], (regs[rm] as RegExpr.Const).value.toInt(), accessedOffsets, referencedStrings)
                            } else if (op == 2 && rn == 15 && shiftImm == 0) {
                                regs[rm]
                            } else {
                                RegExpr.Unknown
                            }
                        }
                        if (emitFullDisasm) {
                            val shiftSuffix = if (shiftImm > 0) ", $shiftName #$shiftImm" else ""
                            if (rd == 15) {
                                disasm.add("$addrTag:  $mnem r$rn, r$rm$shiftSuffix")
                            } else if (rn == 15 && op == 2) {
                                disasm.add("$addrTag:  $mnem r$rd, r$rm$shiftSuffix")
                            } else {
                                disasm.add("$addrTag:  $mnem r$rd, r$rn, r$rm$shiftSuffix")
                            }
                        }
                    }

                    // LDM.W / STM.W Rn[!], {reglist}
                    (hw1 and 0xFFD0) == 0xE890 || (hw1 and 0xFFD0) == 0xE880 -> {
                        val isLoad = (hw1 and 0x0010) != 0
                        val wback = (hw1 and 0x0020) != 0
                        val rn = hw1 and 0xF
                        if (isLoad) {
                            for (r in 0..14) if ((hw2 and (1 shl r)) != 0) regs[r] = RegExpr.Unknown
                        }
                        if (emitFullDisasm) {
                            disasm.add("$addrTag:  ${if (isLoad) "ldm.w" else "stm.w"} r$rn${if (wback) "!" else ""}, {regmask=0x${hw2.toString(16)}}")
                        }
                    }

                    // PUSH.W {reglist, lr}
                    hw1 == 0xE92D -> {
                        if (emitFullDisasm) disasm.add("$addrTag:  push.w {regmask=0x${hw2.toString(16)}}")
                    }

                    // POP.W {reglist, pc}
                    hw1 == 0xE8BD -> {
                        val popsPc = (hw2 and 0x8000) != 0
                        if (emitFullDisasm) {
                            disasm.add("$addrTag:  pop.w {regmask=0x${hw2.toString(16)}${if (popsPc) ", pc" else ""}}")
                        }
                        if (popsPc) {
                            if (emitFullDisasm) emitReturnPseudo(regs[0], pseudo)
                            if (stopIfSizeUnknown || pos + 4 >= byteLimit) break
                        }
                    }

                    else -> {
                        if (emitFullDisasm) {
                            disasm.add("$addrTag:  .hword 0x${hw1.toString(16)}, 0x${hw2.toString(16)}")
                        }
                    }
                }
                pos += 4
            } else {
                // 16-bit Thumb instruction
                val addrTag = vaddr.toHex32()
                when {
                    // LSLS / LSRS / ASRS Rd, Rm, #imm5 (0x0000..0x17FF; imm5=0 LSLS is MOVS Rd, Rm!)
                    (hw1 and 0xE000) == 0x0000 && (hw1 and 0x1800) != 0x1800 -> {
                        val op = (hw1 ushr 11) and 0x3
                        val imm5 = (hw1 ushr 6) and 0x1F
                        val rm = (hw1 ushr 3) and 0x7
                        val rd = hw1 and 0x7
                        if (op == 0 && imm5 == 0) {
                            regs[rd] = regs[rm]
                            if (emitFullDisasm) disasm.add("$addrTag:  movs r$rd, r$rm")
                        } else {
                            regs[rd] = RegExpr.Unknown
                            if (emitFullDisasm) {
                                val mnem = arrayOf("lsls", "lsrs", "asrs")[op]
                                disasm.add("$addrTag:  $mnem r$rd, r$rm, #$imm5")
                            }
                        }
                    }

                    // ADDS / SUBS Rd, Rn, Rm (0x1800..0x1BFF)
                    (hw1 and 0xFC00) == 0x1800 -> {
                        val isSub = ((hw1 ushr 9) and 1) == 1
                        val rm = (hw1 ushr 6) and 0x7
                        val rn = (hw1 ushr 3) and 0x7
                        val rd = hw1 and 0x7
                        regs[rd] = if (!isSub && regs[rm] is RegExpr.Const) {
                            addOffsetToExpr(elf, regs[rn], (regs[rm] as RegExpr.Const).value.toInt(), accessedOffsets, referencedStrings)
                        } else {
                            RegExpr.Unknown
                        }
                        if (emitFullDisasm) {
                            disasm.add("$addrTag:  ${if (isSub) "subs" else "adds"} r$rd, r$rn, r$rm")
                        }
                    }

                    // SXTH / SXTB / UXTH / UXTB Rd, Rm (0xB200..0xB2FF)
                    (hw1 and 0xFF00) == 0xB200 -> {
                        val kind = (hw1 ushr 6) and 0x3
                        val rm = (hw1 ushr 3) and 0x7
                        val rd = hw1 and 0x7
                        val cur = (regs[rm] as? RegExpr.Const)?.value
                        regs[rd] = if (cur != null) {
                            val v = when (kind) {
                                0 -> cur.toShort().toLong()
                                1 -> cur.toByte().toLong()
                                2 -> cur and 0xFFFFL
                                else -> cur and 0xFFL
                            }
                            RegExpr.Const(v)
                        } else {
                            regs[rm]
                        }
                        if (emitFullDisasm) {
                            val mnem = arrayOf("sxth", "sxtb", "uxth", "uxtb")[kind]
                            disasm.add("$addrTag:  $mnem r$rd, r$rm")
                        }
                    }

                    // IT / NOP hints (0xBF00..0xBFFF)
                    (hw1 and 0xFF00) == 0xBF00 -> {
                        if (emitFullDisasm) {
                            val mask = hw1 and 0xF
                            if (mask == 0) {
                                disasm.add("$addrTag:  nop")
                            } else {
                                val cond = COND_NAMES[(hw1 ushr 4) and 0xF]
                                disasm.add("$addrTag:  it_$mask $cond")
                            }
                        }
                    }

                    // MOVS Rd, #imm8
                    (hw1 and 0xF800) == 0x2000 -> {
                        val rd = (hw1 ushr 8) and 0x7
                        val imm8 = hw1 and 0xFF
                        regs[rd] = RegExpr.Const(imm8.toLong())
                        if (intConstants.size < 128) intConstants.add(imm8)
                        if (emitFullDisasm) disasm.add("$addrTag:  movs r$rd, #0x${imm8.toString(16)} ($imm8)")
                    }

                    // CMP Rn, #imm8
                    (hw1 and 0xF800) == 0x2800 -> {
                        val rn = (hw1 ushr 8) and 0x7
                        val imm8 = hw1 and 0xFF
                        if (intConstants.size < 128) intConstants.add(imm8)
                        if (emitFullDisasm) disasm.add("$addrTag:  cmp r$rn, #0x${imm8.toString(16)}")
                    }

                    // ADDS/SUBS Rd, Rn, #imm3
                    (hw1 and 0xFC00) == 0x1C00 -> {
                        val isSub = ((hw1 ushr 9) and 1) == 1
                        val imm3 = (hw1 ushr 6) and 0x7
                        val rn = (hw1 ushr 3) and 0x7
                        val rd = hw1 and 0x7
                        val delta = if (isSub) -imm3 else imm3
                        regs[rd] = addOffsetToExpr(elf, regs[rn], delta, accessedOffsets, referencedStrings)
                        if (emitFullDisasm) {
                            disasm.add("$addrTag:  ${if (isSub) "subs" else "adds"} r$rd, r$rn, #$imm3")
                        }
                    }

                    // ADDS / SUBS Rd, #imm8
                    (hw1 and 0xF000) == 0x3000 -> {
                        val isSub = ((hw1 ushr 11) and 1) == 1
                        val rd = (hw1 ushr 8) and 0x7
                        val imm8 = hw1 and 0xFF
                        val delta = if (isSub) -imm8 else imm8
                        regs[rd] = addOffsetToExpr(elf, regs[rd], delta, accessedOffsets, referencedStrings)
                        if (emitFullDisasm) {
                            disasm.add("$addrTag:  ${if (isSub) "subs" else "adds"} r$rd, #0x${imm8.toString(16)}")
                        }
                    }

                    // MOV Rd, Rm (0x4600)
                    (hw1 and 0xFF00) == 0x4600 -> {
                        val rd = ((hw1 ushr 4) and 0x8) or (hw1 and 0x7)
                        val rm = (hw1 ushr 3) and 0xF
                        regs[rd] = regs[rm]
                        if (emitFullDisasm) disasm.add("$addrTag:  mov r$rd, r$rm")
                    }

                    // CMP Rn, Rm (0x4280..0x42BF)
                    (hw1 and 0xFFC0) == 0x4280 -> {
                        val rm = (hw1 ushr 3) and 0x7
                        val rn = hw1 and 0x7
                        if (emitFullDisasm) disasm.add("$addrTag:  cmp r$rn, r$rm")
                    }

                    // ADD Rd, Rm (0x4400) -- resolves BOTH `add rX, pc` AND `add rX, rGotBase` (.rodata strings!)
                    (hw1 and 0xFF00) == 0x4400 -> {
                        val rd = ((hw1 ushr 4) and 0x8) or (hw1 and 0x7)
                        val rm = (hw1 ushr 3) and 0xF
                        val lhs = (regs[rd] as? RegExpr.Const)?.value
                        val rhs = if (rm == 15) (vaddr + 4L) else (regs[rm] as? RegExpr.Const)?.value
                        if (lhs != null && rhs != null) {
                            val resolvedAddr = (lhs + rhs) and 0xFFFFFFFFL
                            val str = elf.readCStringAtVaddr(resolvedAddr)
                            if (str != null) {
                                referencedStrings.add(str)
                                regs[rd] = RegExpr.StringRef(str)
                                if (emitFullDisasm) {
                                    val rhsName = if (rm == 15) "pc" else "r$rm"
                                    disasm.add("$addrTag:  add r$rd, $rhsName  ; -> \"${escapePreview(str)}\" @ ${resolvedAddr.toHex32()}")
                                }
                            } else {
                                regs[rd] = RegExpr.Const(resolvedAddr)
                                if (emitFullDisasm) {
                                    val rhsName = if (rm == 15) "pc" else "r$rm"
                                    disasm.add("$addrTag:  add r$rd, $rhsName  ; -> ${resolvedAddr.toHex32()}")
                                }
                            }
                        } else if (emitFullDisasm) {
                            val rhsName = if (rm == 15) "pc" else "r$rm"
                            disasm.add("$addrTag:  add r$rd, $rhsName")
                        }
                    }

                    // LDR Rt, [PC, #imm8*4]
                    (hw1 and 0xF800) == 0x4800 -> {
                        val rt = (hw1 ushr 8) and 0x7
                        val litVaddr = ((vaddr + 4L) and -4L) + ((hw1 and 0xFF) * 4L)
                        val litVal = elf.vaddrToFileOffset(litVaddr)?.let { off ->
                            if (off in 0..(elf.fileSize - 4)) elf.u32(off) else null
                        }
                        if (litVal != null) {
                            regs[rt] = RegExpr.Const(litVal)
                            if (emitFullDisasm) {
                                disasm.add("$addrTag:  ldr r$rt, [pc, #0x${((hw1 and 0xFF) * 4).toString(16)}]  ; =${litVal.toHex32()}")
                            }
                        } else {
                            regs[rt] = RegExpr.Unknown
                            if (emitFullDisasm) disasm.add("$addrTag:  ldr r$rt, [pc, #0x${((hw1 and 0xFF) * 4).toString(16)}]")
                        }
                    }

                    // LDR Rt, [Rn, Rm] (0x5800) -- GOT slot load `ldr rX, [rGot, rOff]`
                    (hw1 and 0xFE00) == 0x5800 -> {
                        val rm = (hw1 ushr 6) and 0x7
                        val rn = (hw1 ushr 3) and 0x7
                        val rt = hw1 and 0x7
                        if (regs[rn] is RegExpr.Const && regs[rm] is RegExpr.Const) {
                            val addr = ((regs[rn] as RegExpr.Const).value + (regs[rm] as RegExpr.Const).value) and 0xFFFFFFFFL
                            val ptr = elf.readPointerAtVaddr(addr)
                            val str = ptr?.let { elf.readCStringAtVaddr(it) }
                            if (str != null) {
                                referencedStrings.add(str)
                                regs[rt] = RegExpr.StringRef(str)
                            } else {
                                regs[rt] = if (ptr != null) RegExpr.Const(ptr) else RegExpr.Unknown
                            }
                        } else {
                            regs[rt] = RegExpr.Unknown
                        }
                        if (emitFullDisasm) disasm.add("$addrTag:  ldr r$rt, [r$rn, r$rm]")
                    }

                    // LDR / STR word [Rn, #imm5*4]
                    (hw1 and 0xF000) == 0x6000 -> {
                        val isLoad = ((hw1 ushr 11) and 1) == 1
                        val imm = ((hw1 ushr 6) and 0x1F) * 4
                        val rn = (hw1 ushr 3) and 0x7
                        val rt = hw1 and 0x7
                        if (isLoad) {
                            regs[rt] = loadFromExpr(elf, regs[rn], imm, 32, false, accessedOffsets)
                            if (emitFullDisasm) disasm.add("$addrTag:  ldr r$rt, [r$rn, #0x${imm.toString(16)}]")
                        } else {
                            noteStoreToExpr(regs[rn], imm, accessedOffsets)
                            if (emitFullDisasm) disasm.add("$addrTag:  str r$rt, [r$rn, #0x${imm.toString(16)}]")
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
                            if (emitFullDisasm) disasm.add("$addrTag:  ldrb r$rt, [r$rn, #0x${imm.toString(16)}]")
                        } else {
                            noteStoreToExpr(regs[rn], imm, accessedOffsets)
                            if (emitFullDisasm) disasm.add("$addrTag:  strb r$rt, [r$rn, #0x${imm.toString(16)}]")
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
                            if (emitFullDisasm) disasm.add("$addrTag:  ldrh r$rt, [r$rn, #0x${imm.toString(16)}]")
                        } else {
                            noteStoreToExpr(regs[rn], imm, accessedOffsets)
                            if (emitFullDisasm) disasm.add("$addrTag:  strh r$rt, [r$rn, #0x${imm.toString(16)}]")
                        }
                    }

                    // STR / LDR Rt, [SP, #imm8*4] (0x9000 / 0x9800)
                    (hw1 and 0xF000) == 0x9000 -> {
                        val isLoad = ((hw1 ushr 11) and 1) == 1
                        val rt = (hw1 ushr 8) and 0x7
                        val imm = (hw1 and 0xFF) * 4
                        if (isLoad) {
                            regs[rt] = RegExpr.Unknown
                            if (emitFullDisasm) disasm.add("$addrTag:  ldr r$rt, [sp, #0x${imm.toString(16)}]")
                        } else {
                            if (emitFullDisasm) disasm.add("$addrTag:  str r$rt, [sp, #0x${imm.toString(16)}]")
                        }
                    }

                    // ADD Rd, SP, #imm8*4 (0xA800)  or  ADR Rd, label (0xA000)
                    (hw1 and 0xF000) == 0xA000 -> {
                        val fromSp = ((hw1 ushr 11) and 1) == 1
                        val rd = (hw1 ushr 8) and 0x7
                        val imm = (hw1 and 0xFF) * 4
                        if (fromSp) {
                            regs[rd] = if (imm == state.stackPacketIdOffset) {
                                RegExpr.StackPacketIdPtr
                            } else {
                                RegExpr.StackTempPtr(imm)
                            }
                            if (emitFullDisasm) disasm.add("$addrTag:  add r$rd, sp, #0x${imm.toString(16)}")
                        } else {
                            val target = ((vaddr + 4L) and -4L) + imm
                            val str = elf.readCStringAtVaddr(target)
                            if (str != null) {
                                referencedStrings.add(str)
                                regs[rd] = RegExpr.StringRef(str)
                            } else {
                                regs[rd] = RegExpr.Const(target)
                            }
                            if (emitFullDisasm) disasm.add("$addrTag:  adr r$rd, ${target.toHex32()}")
                        }
                    }

                    // ADD / SUB SP, #imm7*4 (0xB000..0xB0FF)
                    (hw1 and 0xFF00) == 0xB000 -> {
                        val isSub = (hw1 and 0x0080) != 0
                        val imm = (hw1 and 0x7F) * 4
                        if (emitFullDisasm) {
                            disasm.add("$addrTag:  ${if (isSub) "sub" else "add"} sp, #0x${imm.toString(16)}")
                        }
                    }

                    // CBZ / CBNZ Rn, label (0xB100 / 0xB300 / 0xB900 / 0xBB00)
                    (hw1 and 0xF500) == 0xB100 -> {
                        val isN = (hw1 and 0x0800) != 0
                        val i = (hw1 ushr 9) and 1
                        val imm5 = (hw1 ushr 3) and 0x1F
                        val rn = hw1 and 0x7
                        val target = vaddr + 4L + ((i shl 6) or (imm5 shl 1))
                        if (emitFullDisasm) {
                            disasm.add("$addrTag:  ${if (isN) "cbnz" else "cbz"} r$rn, ${target.toHex32()}")
                        }
                    }

                    // B<cond> label (0xD000..0xDDFF)
                    (hw1 and 0xF000) == 0xD000 && ((hw1 ushr 8) and 0xF) < 14 -> {
                        val cond = COND_NAMES[(hw1 ushr 8) and 0xF]
                        var imm8 = hw1 and 0xFF
                        if ((imm8 and 0x80) != 0) imm8 = imm8 or -0x100
                        val target = (vaddr + 4L + (imm8 shl 1)) and 0xFFFFFFFFL
                        if (emitFullDisasm) disasm.add("$addrTag:  b$cond ${target.toHex32()}")
                    }

                    // Unconditional 16-bit B label (0xE000..0xE7FF)
                    (hw1 and 0xF800) == 0xE000 -> {
                        var imm11 = hw1 and 0x7FF
                        if ((imm11 and 0x400) != 0) imm11 = imm11 or -0x800
                        val target = (vaddr + 4L + (imm11 shl 1)) and 0xFFFFFFFFL
                        if (emitFullDisasm) disasm.add("$addrTag:  b ${target.toHex32()}")
                    }

                    // PUSH {reglist, lr}
                    (hw1 and 0xFE00) == 0xB400 -> {
                        val hasLr = (hw1 and 0x0100) != 0
                        if (emitFullDisasm) {
                            disasm.add("$addrTag:  push {regmask=0x${(hw1 and 0xFF).toString(16)}${if (hasLr) ", lr" else ""}}")
                        }
                    }

                    // POP {reglist, pc}
                    (hw1 and 0xFE00) == 0xBC00 -> {
                        val popsPc = (hw1 and 0x0100) != 0
                        if (emitFullDisasm) {
                            disasm.add("$addrTag:  pop {regmask=0x${(hw1 and 0xFF).toString(16)}${if (popsPc) ", pc" else ""}}")
                        }
                        if (popsPc) {
                            if (emitFullDisasm) emitReturnPseudo(regs[0], pseudo)
                            if (stopIfSizeUnknown || pos + 2 >= byteLimit) break
                        }
                    }

                    // BX Rm / BLX Rm
                    (hw1 and 0xFF00) == 0x4700 -> {
                        val isBlxReg = (hw1 and 0x0080) != 0
                        val rm = (hw1 ushr 3) and 0xF
                        if (!isBlxReg && rm == 14) {
                            if (emitFullDisasm) {
                                disasm.add("$addrTag:  bx lr")
                                emitReturnPseudo(regs[0], pseudo)
                            }
                            if (stopIfSizeUnknown || pos + 2 >= byteLimit) break
                        } else {
                            val mnem = if (isBlxReg) "blx" else "bx"
                            val targetExpr = regs[rm]
                            if (isBlxReg && targetExpr is RegExpr.GetIdFnPtr) {
                                if (emitFullDisasm) {
                                    disasm.add("$addrTag:  blx r$rm  ; virtual this->getId()")
                                    pseudo.add("  uint8_t packetId = this->getId();")
                                }
                                regs[0] = RegExpr.PacketIdVal
                                regs[1] = RegExpr.Unknown
                                regs[2] = RegExpr.Unknown
                                regs[3] = RegExpr.Unknown
                            } else {
                                if (emitFullDisasm) disasm.add("$addrTag:  $mnem r$rm")
                                if (isBlxReg) {
                                    if (emitFullDisasm) pseudo.add("  indirect_call(r$rm);")
                                    regs[0] = RegExpr.Unknown
                                    regs[1] = RegExpr.Unknown
                                    regs[2] = RegExpr.Unknown
                                    regs[3] = RegExpr.Unknown
                                }
                            }
                        }
                    }

                    else -> {
                        if (emitFullDisasm) disasm.add("$addrTag:  .thumb16 0x${hw1.toString(16)}")
                    }
                }
                pos += 2
            }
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
            instructionMode = "Thumb-2",
            calledFunctions = calledFunctions.toList(),
            referencedStrings = referencedStrings.toList(),
            accessedThisOffsets = sortedOffsets,
            intConstants = intConstants.toList(),
            floatConstants = floatConstants.toList(),
            wireOperations = wireOps,
            pseudocode = pseudo,
            disassembly = disasm
        )
    }

    private fun decodeVfpFloatImm8(imm8: Int): Float {
        val sign = (imm8 ushr 7) and 1
        val b6 = (imm8 ushr 6) and 1
        val exp = ((b6 xor 1) shl 7) or (if (b6 == 1) 0x7C else 0x00) or ((imm8 ushr 4) and 0x3)
        val frac = (imm8 and 0xF) shl 19
        return Float.fromBits((sign shl 31) or (exp shl 23) or frac)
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

        val state = CallTrackerState()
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
                (insn and 0x0E000000) == 0x0A000000 -> {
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
                        recordCallEffects(role, vaddr, targetSym, regs, state, wireOps, pseudo, true)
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

                (insn and 0x0FEF0000) == 0x03A00000 -> {
                    val rd = (insn ushr 12) and 0xF
                    val imm = decodeArmImm12(insn and 0xFFF)
                    regs[rd] = RegExpr.Const(imm)
                    disasm.add("$addrTag:  mov r$rd, #0x${imm.toString(16)}")
                }

                (insn and 0x0FEF0FF0) == 0x01A00000 -> {
                    val rd = (insn ushr 12) and 0xF
                    val rm = insn and 0xF
                    regs[rd] = regs[rm]
                    disasm.add("$addrTag:  mov r$rd, r$rm")
                }

                (insn and 0x0FE00000) == 0x02800000 -> {
                    val rn = (insn ushr 16) and 0xF
                    val rd = (insn ushr 12) and 0xF
                    val imm = decodeArmImm12(insn and 0xFFF).toInt()
                    regs[rd] = addOffsetToExpr(elf, regs[rn], imm, accessedOffsets, referencedStrings)
                    disasm.add("$addrTag:  add r$rd, r$rn, #0x${imm.toString(16)}")
                }

                (insn and 0x0F700000) == 0x05100000 -> {
                    val isAdd = (insn and 0x00800000) != 0
                    val isByte = (insn and 0x00400000) != 0
                    val rn = (insn ushr 16) and 0xF
                    val rt = (insn ushr 12) and 0xF
                    val imm = (insn and 0xFFF) * (if (isAdd) 1 else -1)
                    if (rn == 15) {
                        val litAddr = vaddr + 8L + imm
                        val litVal = elf.vaddrToFileOffset(litAddr)?.let { off ->
                            if (off in 0..(elf.fileSize - 4)) elf.u32(off) else null
                        }
                        regs[rt] = if (litVal != null) RegExpr.Const(litVal) else RegExpr.Unknown
                    } else if (imm >= 0) {
                        regs[rt] = loadFromExpr(elf, regs[rn], imm, if (isByte) 8 else 32, false, accessedOffsets)
                    }
                    disasm.add("$addrTag:  ${if (isByte) "ldrb" else "ldr"} r$rt, [r$rn, #0x${imm.toString(16)}]")
                }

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
        val state = CallTrackerState()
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
            if ((insn and 0xFC000000.toInt()) == 0x94000000.toInt()) {
                var imm26 = insn and 0x03FFFFFF
                if ((imm26 and 0x02000000) != 0) imm26 = imm26 or -0x04000000
                val target = vaddr + (imm26.toLong() shl 2)
                val targetSym = elf.resolveSymbolAtVaddrOrGot(target)
                if (targetSym != null) {
                    calledFunctions.add(targetSym.demangledName)
                    disasm.add("${vaddr.toHexAddr(true)}:  bl ${target.toHexAddr(true)}  ; ${targetSym.demangledName}")
                    recordCallEffects(role, vaddr, targetSym, regs, state, wireOps, pseudo, true)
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
        state: CallTrackerState,
        wireOps: MutableList<WireFieldOperation>,
        pseudo: MutableList<String>,
        emitPseudo: Boolean
    ) {
        val sig = targetSym.demangledName
        val methodPart = sig.substringBefore('(')

        // Track RakNet::BitStream::IsNetworkOrderInternal() & ReverseBytes(...)
        if (methodPart.endsWith("BitStream::IsNetworkOrderInternal")) {
            state.pendingNetworkOrderBlock = true
            state.lastReversedFieldOffsetHex = null
            state.skipNextElseBranchReadBitsCount = null
            return
        }

        if (methodPart.endsWith("BitStream::ReverseBytes")) {
            // ReverseBytes(unsigned char* in=r0, unsigned char* out=r1, unsigned int len=r2)
            val srcField = extractThisOffsetHex(regs.getOrElse(0) { RegExpr.Unknown })
            if (srcField != null) {
                state.lastReversedFieldOffsetHex = srcField
            }
            state.pendingNetworkOrderBlock = true
            return
        }

        val r0Expr = regs.getOrElse(0) { RegExpr.Unknown }
        val r1Expr = regs.getOrElse(1) { RegExpr.Unknown }
        val r2Expr = regs.getOrElse(2) { RegExpr.Unknown }

        val isWriteBits = methodPart.endsWith("BitStream::WriteBits")
        val isReadBits = methodPart.endsWith("BitStream::ReadBits")
        val bitCount = if (isWriteBits || isReadBits) {
            (r2Expr as? RegExpr.Const)?.value?.toInt()
        } else {
            null
        }

        // Deduplicate the little-endian `else` branch of inlined `RakNet::BitStream::Read<T>`:
        // First ReadBits had r1 = &this->field_0x...; second ReadBits has r1 = stack temp & same bitCount!
        if (isReadBits && bitCount != null &&
            state.skipNextElseBranchReadBitsCount == bitCount &&
            r1Expr is RegExpr.StackTempPtr
        ) {
            state.skipNextElseBranchReadBitsCount = null
            state.pendingNetworkOrderBlock = false
            return
        }

        val isPacketIdHeader = isWriteBits && r1Expr is RegExpr.StackPacketIdPtr && bitCount == 8
        val directFieldOff = extractThisOffsetHex(r1Expr)
            ?: extractThisOffsetHex(r0Expr)
            ?: extractThisOffsetHex(r2Expr)
        val resolvedFieldOff = directFieldOff ?: if (isWriteBits) state.lastReversedFieldOffsetHex else null

        val wasByteReversed = (isWriteBits || isReadBits) &&
            state.pendingNetworkOrderBlock &&
            (bitCount == null || bitCount >= 16)

        val isFloat = resolvedFieldOff != null && state.floatOffsets.contains(resolvedFieldOff)

        val streamClass = Mcpe01510ProtocolKnowledge.classifyStreamCall(
            demangledTarget = sig,
            mangledTarget = targetSym.mangledName,
            bitCount = bitCount,
            wasByteReversed = wasByteReversed,
            isPacketIdHeader = isPacketIdHeader,
            isFloatField = isFloat
        )

        if (isReadBits && state.pendingNetworkOrderBlock && directFieldOff != null && bitCount != null) {
            state.skipNextElseBranchReadBitsCount = bitCount
        }
        if (isWriteBits) {
            state.pendingNetworkOrderBlock = false
            state.lastReversedFieldOffsetHex = null
        }

        if (streamClass != null && (role == "write" || role == "read")) {
            wireOps.add(
                WireFieldOperation(
                    stepIndex = wireOps.size,
                    direction = streamClass.direction,
                    wireType = streamClass.wireType,
                    helperSymbol = sig,
                    callSiteAddress = callSiteAddr,
                    packetFieldOffsetHex = if (isPacketIdHeader) null else resolvedFieldOff,
                    note = streamClass.note
                )
            )
            if (emitPseudo) {
                val fieldExpr = when {
                    isPacketIdHeader -> "packetId"
                    resolvedFieldOff != null -> "this->$resolvedFieldOff"
                    else -> formatExpr(r1Expr)
                }
                if (streamClass.direction == "write") {
                    pseudo.add("  stream.write<${streamClass.wireType}>($fieldExpr);")
                } else {
                    pseudo.add("  $fieldExpr = stream.read<${streamClass.wireType}>();")
                }
            }
        } else if (emitPseudo &&
            !methodPart.contains("_Rep::_M_destroy") &&
            !methodPart.contains("__stack_chk_fail")
        ) {
            val arg1 = formatExpr(r1Expr)
            val arg2 = formatExpr(r2Expr)
            pseudo.add("  $methodPart($arg1${if (arg2 != "?") ", $arg2" else ""});")
        }
    }

    private fun extractThisOffsetHex(expr: RegExpr): String? = when (expr) {
        is RegExpr.ThisOffset -> if (expr.offset > 0) "field_0x${expr.offset.toString(16)}" else null
        is RegExpr.ThisFieldValue -> if (expr.offset > 0) "field_0x${expr.offset.toString(16)}" else null
        else -> null
    }

    private fun formatExpr(expr: RegExpr): String = when (expr) {
        is RegExpr.ThisPtr -> "this"
        is RegExpr.VtablePtr -> "this->vptr"
        is RegExpr.GetIdFnPtr -> "this->vptr->getId"
        is RegExpr.PacketIdVal -> "packetId"
        is RegExpr.StackPacketIdPtr -> "&packetId"
        is RegExpr.StreamPtr -> "stream"
        is RegExpr.StackTempPtr -> "&sp[0x${expr.spOffset.toString(16)}]"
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
        elf: ElfBinary,
        base: RegExpr,
        delta: Int,
        accessedOffsets: MutableSet<Int>,
        referencedStrings: MutableSet<String>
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
        is RegExpr.Const -> {
            val resolved = (base.value + delta) and 0xFFFFFFFFL
            val str = elf.readCStringAtVaddr(resolved)
            if (str != null) {
                referencedStrings.add(str)
                RegExpr.StringRef(str)
            } else {
                RegExpr.Const(resolved)
            }
        }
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
            if (offset == 0 && widthBits == 32) {
                RegExpr.VtablePtr
            } else {
                if (offset > 0) accessedOffsets.add(offset)
                RegExpr.ThisFieldValue(offset, widthBits, isFloat)
            }
        }
        is RegExpr.VtablePtr -> {
            // In MCPE 0.15.10 Packet vtable, [vptr + 0x8] (slotIndex 2) is getId() const!
            if (offset == 8 && widthBits == 32) RegExpr.GetIdFnPtr else RegExpr.Unknown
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
            offset = offset or -0x01000000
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
