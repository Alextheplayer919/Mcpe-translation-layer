package io.mcpe.extractor.core

/**
 * Symbolic Thumb-2 / ARM32 analyzer for MCPE 0.15.10 game registries and gameplay mechanics:
 * - Paired (numericId, stringName, cppClass, staticSymbol) from Block::initBlocks(),
 *   Item::initItems(), BlockEntity::initBlockEntities(), Biome::initBiomes(), and EntityTypeToString()
 * - Entity metadata key definitions (SynchedEntityData::define<T>(keyId, defaultVal))
 * - Decompiled Block/Chunk, Item/Inventory/Container, and Entity/Movement/Physics methods
 */
object RegistryAndMechanicsAnalyzer {

    private sealed class SymVal {
        object Unknown : SymVal()
        data class Const(val v: Long) : SymVal()
        data class Str(val s: String) : SymVal()
        data class StackAddr(val off: Int) : SymVal()
        data class GlobalSymPtr(val symName: String) : SymVal()
        data class PendingMappingRef(val index: Int) : SymVal()
    }

    fun extractBlockIdMappings(elf: ElfBinary): List<NumericIdMapping> {
        val initSym = elf.symbols.firstOrNull {
            it.className == "Block" && it.memberName == "initBlocks" && it.type == "FUNC"
        } ?: return emptyList()
        return scanInitFunctionForMappings(elf, initSym, isItem = false)
    }

    fun extractItemIdMappings(elf: ElfBinary): List<NumericIdMapping> {
        val initSym = elf.symbols.firstOrNull {
            it.className == "Item" && it.memberName == "initItems" && it.type == "FUNC"
        } ?: return emptyList()
        return scanInitFunctionForMappings(elf, initSym, isItem = true)
    }

    fun extractBlockEntityIdMappings(elf: ElfBinary): List<NumericIdMapping> {
        val initSym = elf.symbols.firstOrNull {
            it.className == "BlockEntity" && it.memberName == "initBlockEntities" && it.type == "FUNC"
        } ?: return emptyList()
        return scanInitFunctionForMappings(elf, initSym, isItem = false, mode = InitScanMode.BLOCK_ENTITY)
    }

    fun extractBiomeIdMappings(elf: ElfBinary): List<NumericIdMapping> {
        val initSym = elf.symbols.firstOrNull {
            it.className == "Biome" && it.memberName == "initBiomes" && it.type == "FUNC"
        } ?: return emptyList()
        return scanInitFunctionForMappings(elf, initSym, isItem = false, mode = InitScanMode.BIOME)
    }

    private enum class InitScanMode {
        BLOCK_OR_ITEM,
        BLOCK_ENTITY,
        BIOME
    }

    private fun scanInitFunctionForMappings(
        elf: ElfBinary,
        symbol: ElfSymbol,
        isItem: Boolean,
        mode: InitScanMode = InitScanMode.BLOCK_OR_ITEM
    ): List<NumericIdMapping> {
        if (!symbol.isThumb || elf.is64Bit) return emptyList()
        val fileOff = symbol.fileOffset ?: return emptyList()
        val byteLimit = if (symbol.size > 0) minOf(symbol.size, 98304L) else 65536L

        val regs = Array<SymVal>(16) { SymVal.Unknown }
        regs[13] = SymVal.StackAddr(0)
        val stackInts = HashMap<Int, Int>()
        val stackStrings = HashMap<Int, String>()
        val mappings = ArrayList<NumericIdMapping>()
        var lastStringSeen: String? = null
        var pendingBiomeId: Int? = null
        var pendingBiomeClass: String? = null

        fun resolveStringArg(expr: SymVal): String? = when (expr) {
            is SymVal.Str -> expr.s
            is SymVal.Const -> elf.readCStringAtVaddr(expr.v and 0xFFFFFFFFL)
            is SymVal.StackAddr -> stackStrings[expr.off]
            else -> null
        }

        fun resolveIntArg(expr: SymVal): Int? = when (expr) {
            is SymVal.Const -> expr.v.toInt()
            is SymVal.StackAddr -> stackInts[expr.off]
            else -> null
        }

        var pos = 0L
        while (pos + 2 <= byteLimit && fileOff + pos + 2 <= elf.fileSize) {
            val vaddr = symbol.virtualAddress + pos
            val hw1 = elf.u16(fileOff + pos)
            val is32 = (hw1 and 0xF800) >= 0xE800

            if (is32) {
                if (pos + 4 > byteLimit || fileOff + pos + 4 > elf.fileSize) break
                val hw2 = elf.u16(fileOff + pos + 2)

                when {
                    // BL / BLX / B.W call
                    (hw1 and 0xF800) == 0xF000 && (hw2 and 0x8000) != 0 -> {
                        val opBits = hw2 and 0xD000
                        if (opBits == 0xD000 || opBits == 0xC000 || opBits == 0x9000) {
                            val isBlx = opBits == 0xC000
                            val target = decodeBranchTarget(vaddr, hw1, hw2, isBlx)
                            val targetSym = elf.resolveSymbolAtVaddrOrGot(target)
                            var nextR0: SymVal = SymVal.Unknown

                            if (targetSym != null) {
                                val mangled = targetSym.mangledName
                                val demangled = targetSym.demangledName
                                val cls = targetSym.className ?: ""
                                val mem = targetSym.memberName ?: ""

                                // 1. std::string constructor from char const*: _ZNSsC1EPKc... / _ZNSsC2EPKc...
                                if (mangled.startsWith("_ZNSsC") && mangled.contains("EPKc")) {
                                    val dstStack = (regs[0] as? SymVal.StackAddr)?.off
                                    val srcStr = resolveStringArg(regs[1]) ?: lastStringSeen
                                    if (dstStack != null && srcStr != null) {
                                        stackStrings[dstStack] = srcStr
                                    }
                                    nextR0 = regs[0]
                                }
                                // 2. C++11 variadic registerBlock<BlockClass, char const[N]&, int, ...>
                                else if (mode == InitScanMode.BLOCK_OR_ITEM &&
                                    !isItem &&
                                    mangled.startsWith("_Z13registerBlockI") &&
                                    !mangled.contains("BlockGraphics")
                                ) {
                                    val nameStr = resolveStringArg(regs[0]) ?: lastStringSeen
                                    val rawId = resolveIntArg(regs[1])
                                    val subCls = demangled.substringAfter("registerBlock<").substringBefore(",")
                                    if (nameStr != null) {
                                        val idx = mappings.size
                                        mappings.add(
                                            NumericIdMapping(
                                                id = rawId,
                                                rawConstructorId = rawId,
                                                name = nameStr,
                                                cppClass = subCls.ifEmpty { "Block" },
                                                staticSymbol = null,
                                                callSiteHex = vaddr.toHex32()
                                            )
                                        )
                                        nextR0 = SymVal.PendingMappingRef(idx)
                                    }
                                }
                                // 3. C++11 variadic registerItem<ItemClass, char const[N]&, int, ...>
                                else if (mode == InitScanMode.BLOCK_OR_ITEM &&
                                    mangled.startsWith("_Z12registerItemI")
                                ) {
                                    val nameStr = resolveStringArg(regs[0]) ?: lastStringSeen
                                    val rawCtorId = resolveIntArg(regs[1])
                                    val effectiveId = rawCtorId?.let { it + 256 }
                                    val subCls = demangled.substringAfter("registerItem<").substringBefore(",")
                                    if (nameStr != null) {
                                        val idx = mappings.size
                                        mappings.add(
                                            NumericIdMapping(
                                                id = effectiveId,
                                                rawConstructorId = rawCtorId,
                                                name = nameStr,
                                                cppClass = subCls.ifEmpty { "Item" },
                                                staticSymbol = null,
                                                callSiteHex = vaddr.toHex32()
                                            )
                                        )
                                        nextR0 = SymVal.PendingMappingRef(idx)
                                    }
                                }
                                // 4. Direct Block / Item constructor: <Class>::<Class>(std::string const&, int/short, ...)
                                else if (mode == InitScanMode.BLOCK_OR_ITEM &&
                                    cls.isNotEmpty() && mem == cls.substringAfterLast("::") &&
                                    demangled.contains("(std::string const&, ")
                                ) {
                                    val nameStr = resolveStringArg(regs[1]) ?: lastStringSeen
                                    val rawCtorId = resolveIntArg(regs[2])
                                    if (nameStr != null) {
                                        val effectiveId = if (isItem && rawCtorId != null) rawCtorId + 256 else rawCtorId
                                        val idx = mappings.size
                                        mappings.add(
                                            NumericIdMapping(
                                                id = effectiveId,
                                                rawConstructorId = rawCtorId,
                                                name = nameStr,
                                                cppClass = cls,
                                                staticSymbol = null,
                                                callSiteHex = vaddr.toHex32()
                                            )
                                        )
                                        nextR0 = SymVal.PendingMappingRef(idx)
                                    }
                                }
                                // 5. BlockEntity::setId(BlockEntityType, std::string const&)
                                else if (mode == InitScanMode.BLOCK_ENTITY &&
                                    cls == "BlockEntity" && mem == "setId"
                                ) {
                                    val typeId = resolveIntArg(regs[0])
                                    val nameStr = resolveStringArg(regs[1]) ?: lastStringSeen
                                    if (nameStr != null) {
                                        mappings.add(
                                            NumericIdMapping(
                                                id = typeId,
                                                rawConstructorId = typeId,
                                                name = nameStr,
                                                cppClass = "BlockEntity",
                                                staticSymbol = null,
                                                callSiteHex = vaddr.toHex32()
                                            )
                                        )
                                    }
                                }
                                // 6. Biome constructors & Biome::setName(std::string const&)
                                else if (mode == InitScanMode.BIOME) {
                                    if (cls.endsWith("Biome") && mem == cls.substringAfterLast("::")) {
                                        val bId = resolveIntArg(regs[1])
                                        if (bId != null && bId in 0..255) {
                                            pendingBiomeId = bId
                                            pendingBiomeClass = cls
                                        }
                                    } else if (cls == "Biome" && mem == "setName") {
                                        val bName = resolveStringArg(regs[1]) ?: lastStringSeen
                                        if (bName != null) {
                                            val idx = mappings.size
                                            mappings.add(
                                                NumericIdMapping(
                                                    id = pendingBiomeId,
                                                    rawConstructorId = pendingBiomeId,
                                                    name = bName,
                                                    cppClass = pendingBiomeClass ?: "Biome",
                                                    staticSymbol = null,
                                                    callSiteHex = vaddr.toHex32()
                                                )
                                            )
                                            pendingBiomeId = null
                                            nextR0 = SymVal.PendingMappingRef(idx)
                                        }
                                    } else if (cls == "Biome") {
                                        // Chained setters like setColor / setSnowCovered return `Biome* this`
                                        nextR0 = regs[0]
                                    }
                                }
                                // Chained Block / Item setters return `this` (`Block*` / `Item*`) in r0!
                                else if (mode == InitScanMode.BLOCK_OR_ITEM && regs[0] is SymVal.PendingMappingRef &&
                                    (cls.endsWith("Block") || cls.endsWith("Item"))
                                ) {
                                    nextR0 = regs[0]
                                }
                            }

                            regs[0] = nextR0
                            regs[1] = SymVal.Unknown
                            regs[2] = SymVal.Unknown
                            regs[3] = SymVal.Unknown
                        }
                    }

                    // MOVW Rd, #imm16
                    (hw1 and 0xFBF0) == 0xF240 && (hw2 and 0x8000) == 0 -> {
                        val rd = (hw2 ushr 8) and 0xF
                        regs[rd] = SymVal.Const(decodeMovImm16(hw1, hw2).toLong())
                    }

                    // MOVT Rd, #imm16
                    (hw1 and 0xFBF0) == 0xF2C0 && (hw2 and 0x8000) == 0 -> {
                        val rd = (hw2 ushr 8) and 0xF
                        val hi = decodeMovImm16(hw1, hw2).toLong()
                        val lo = (regs[rd] as? SymVal.Const)?.v?.and(0xFFFFL) ?: 0L
                        regs[rd] = SymVal.Const(lo or (hi shl 16))
                    }

                    // MOV.W / MVN.W Rd, #modified_imm
                    ((hw1 and 0xFBEF) == 0xF04F || (hw1 and 0xFBEF) == 0xF06F) && (hw2 and 0x8000) == 0 -> {
                        val isMvn = (hw1 and 0x0020) != 0
                        val rd = (hw2 ushr 8) and 0xF
                        val raw = decodeThumbModifiedImm32(hw1, hw2)
                        val finalVal = if (isMvn) raw.inv() else raw
                        regs[rd] = SymVal.Const(finalVal.toLong())
                    }

                    // ADD.W / SUB.W Rd, Rn, #imm12
                    ((hw1 and 0xFBE0) == 0xF100 || (hw1 and 0xFBF0) == 0xF200 ||
                        (hw1 and 0xFBE0) == 0xF1A0 || (hw1 and 0xFBF0) == 0xF2A0) && (hw2 and 0x8000) == 0 -> {
                        val isSub = (hw1 and 0x00A0) == 0x00A0
                        val rn = hw1 and 0xF
                        val rd = (hw2 ushr 8) and 0xF
                        val imm12 = (((hw1 ushr 10) and 1) shl 11) or (((hw2 ushr 12) and 0x7) shl 8) or (hw2 and 0xFF)
                        val delta = if (isSub) -imm12 else imm12
                        regs[rd] = when (val base = if (rn == 15) SymVal.Const((vaddr + 4L) and -4L) else regs[rn]) {
                            is SymVal.StackAddr -> SymVal.StackAddr(base.off + delta)
                            is SymVal.Const -> {
                                val addr = (base.v + delta) and 0xFFFFFFFFL
                                val cStr = elf.readCStringAtVaddr(addr)
                                if (cStr != null) {
                                    lastStringSeen = cStr
                                    SymVal.Str(cStr)
                                } else {
                                    SymVal.Const(addr)
                                }
                            }
                            else -> base
                        }
                    }

                    // LDR.W Rt, [PC, #+-imm12]
                    (hw1 and 0xFF7F) == 0xF85F -> {
                        val rt = (hw2 ushr 12) and 0xF
                        val add = (hw1 and 0x0080) != 0
                        val imm12 = hw2 and 0xFFF
                        val litVaddr = ((vaddr + 4L) and -4L) + (if (add) imm12 else -imm12)
                        val litOff = elf.vaddrToFileOffset(litVaddr)
                        regs[rt] = if (litOff != null && litOff + 4 <= elf.fileSize) {
                            SymVal.Const(elf.u32(litOff))
                        } else {
                            SymVal.Unknown
                        }
                    }

                    // LDR.W Rt, [Rn, #imm12]
                    (hw1 and 0xFFF0) == 0xF8D0 -> {
                        val rn = hw1 and 0xF
                        val rt = (hw2 ushr 12) and 0xF
                        val imm12 = hw2 and 0xFFF
                        val base = regs[rn]
                        regs[rt] = when (base) {
                            is SymVal.Const -> {
                                val slotAddr = (base.v + imm12) and 0xFFFFFFFFL
                                val gotSym = elf.resolveSymbolAtVaddrOrGot(slotAddr)
                                if (gotSym != null) {
                                    SymVal.GlobalSymPtr(gotSym.demangledName)
                                } else {
                                    val ptr = elf.readPointerAtVaddr(slotAddr)
                                    val str = ptr?.let { elf.readCStringAtVaddr(it) }
                                    if (str != null) {
                                        lastStringSeen = str
                                        SymVal.Str(str)
                                    } else if (ptr != null) {
                                        SymVal.Const(ptr)
                                    } else {
                                        SymVal.Unknown
                                    }
                                }
                            }
                            is SymVal.StackAddr -> stackInts[base.off + imm12]?.let { SymVal.Const(it.toLong()) } ?: SymVal.Unknown
                            else -> SymVal.Unknown
                        }
                    }

                    // STR.W Rt, [Rn, #imm12]
                    (hw1 and 0xFFF0) == 0xF8C0 -> {
                        val rn = hw1 and 0xF
                        val rt = (hw2 ushr 12) and 0xF
                        val imm12 = hw2 and 0xFFF
                        val base = regs[rn]
                        if (base is SymVal.StackAddr) {
                            (regs[rt] as? SymVal.Const)?.let { stackInts[base.off + imm12] = it.v.toInt() }
                        } else if (imm12 == 0) {
                            attachStaticSymbolIfApplicable(regs[rt], base, mappings)
                        }
                    }
                }
                pos += 4
            } else {
                // 16-bit Thumb
                when {
                    // MOVS Rd, #imm8
                    (hw1 and 0xF800) == 0x2000 -> {
                        val rd = (hw1 ushr 8) and 0x7
                        regs[rd] = SymVal.Const((hw1 and 0xFF).toLong())
                    }

                    // ADDS / SUBS Rd, #imm8
                    (hw1 and 0xF000) == 0x3000 -> {
                        val isSub = ((hw1 ushr 11) and 1) == 1
                        val rd = (hw1 ushr 8) and 0x7
                        val delta = if (isSub) -(hw1 and 0xFF) else (hw1 and 0xFF)
                        val cur = regs[rd]
                        if (cur is SymVal.Const) regs[rd] = SymVal.Const(cur.v + delta)
                    }

                    // RSBS Rd, Rn, #0 (negate!)
                    (hw1 and 0xFFC0) == 0x4240 -> {
                        val rn = (hw1 ushr 3) and 0x7
                        val rd = hw1 and 0x7
                        val cur = regs[rn]
                        if (cur is SymVal.Const) regs[rd] = SymVal.Const(-cur.v)
                    }

                    // MOV Rd, Rm (0x4600)
                    (hw1 and 0xFF00) == 0x4600 -> {
                        val rd = ((hw1 ushr 4) and 0x8) or (hw1 and 0x7)
                        val rm = (hw1 ushr 3) and 0xF
                        regs[rd] = if (rm == 13) SymVal.StackAddr(0) else regs[rm]
                    }

                    // ADD Rd, Rm (0x4400) -- handles PIC `add rGot, pc` and `add rStr, rGot`
                    (hw1 and 0xFF00) == 0x4400 -> {
                        val rd = ((hw1 ushr 4) and 0x8) or (hw1 and 0x7)
                        val rm = (hw1 ushr 3) and 0xF
                        val lhs = (regs[rd] as? SymVal.Const)?.v
                        if (rm == 15 && lhs != null) {
                            val combined = ((vaddr + 4L) + lhs) and 0xFFFFFFFFL
                            val str = elf.readCStringAtVaddr(combined)
                            regs[rd] = if (str != null) {
                                lastStringSeen = str
                                SymVal.Str(str)
                            } else {
                                SymVal.Const(combined)
                            }
                        } else if (lhs != null) {
                            val rhs = (regs[rm] as? SymVal.Const)?.v
                            if (rhs != null) {
                                val combined = (lhs + rhs) and 0xFFFFFFFFL
                                val str = elf.readCStringAtVaddr(combined)
                                regs[rd] = if (str != null) {
                                    lastStringSeen = str
                                    SymVal.Str(str)
                                } else {
                                    val gotSym = elf.resolveSymbolAtVaddrOrGot(combined)
                                    if (gotSym != null) SymVal.GlobalSymPtr(gotSym.demangledName) else SymVal.Const(combined)
                                }
                            }
                        }
                    }

                    // LDR Rt, [PC, #imm8*4]
                    (hw1 and 0xF800) == 0x4800 -> {
                        val rt = (hw1 ushr 8) and 0x7
                        val litVaddr = ((vaddr + 4L) and -4L) + (hw1 and 0xFF) * 4L
                        val litOff = elf.vaddrToFileOffset(litVaddr)
                        regs[rt] = if (litOff != null && litOff + 4 <= elf.fileSize) {
                            SymVal.Const(elf.u32(litOff))
                        } else {
                            SymVal.Unknown
                        }
                    }

                    // LDR Rd, [Rn, Rm] (0x5800) -- GOT indexed load `ldr rX, [rGot, rOff]`!
                    (hw1 and 0xFE00) == 0x5800 -> {
                        val rm = (hw1 ushr 6) and 0x7
                        val rn = (hw1 ushr 3) and 0x7
                        val rd = hw1 and 0x7
                        val a = (regs[rn] as? SymVal.Const)?.v
                        val b = (regs[rm] as? SymVal.Const)?.v
                        if (a != null && b != null) {
                            val slotAddr = (a + b) and 0xFFFFFFFFL
                            val gotSym = elf.resolveSymbolAtVaddrOrGot(slotAddr)
                            regs[rd] = if (gotSym != null) {
                                SymVal.GlobalSymPtr(gotSym.demangledName)
                            } else {
                                val ptr = elf.readPointerAtVaddr(slotAddr)
                                if (ptr != null) SymVal.Const(ptr) else SymVal.Unknown
                            }
                        } else {
                            regs[rd] = SymVal.Unknown
                        }
                    }

                    // STR / LDR Rd, [Rn, #imm5*4] (0x6000..0x6FFF)
                    (hw1 and 0xF000) == 0x6000 -> {
                        val isLoad = ((hw1 ushr 11) and 1) == 1
                        val imm = ((hw1 ushr 6) and 0x1F) * 4
                        val rn = (hw1 ushr 3) and 0x7
                        val rd = hw1 and 0x7
                        if (isLoad) {
                            val base = regs[rn]
                            regs[rd] = if (base is SymVal.Const) {
                                val slotAddr = (base.v + imm) and 0xFFFFFFFFL
                                val gotSym = elf.resolveSymbolAtVaddrOrGot(slotAddr)
                                if (gotSym != null) SymVal.GlobalSymPtr(gotSym.demangledName) else SymVal.Unknown
                            } else {
                                SymVal.Unknown
                            }
                        } else {
                            val base = regs[rn]
                            if (base is SymVal.StackAddr) {
                                (regs[rd] as? SymVal.Const)?.let { stackInts[base.off + imm] = it.v.toInt() }
                            } else if (imm == 0) {
                                attachStaticSymbolIfApplicable(regs[rd], base, mappings)
                            }
                        }
                    }

                    // STR / LDR Rt, [SP, #imm8*4] (0x9000..0x9FFF)
                    (hw1 and 0xF000) == 0x9000 -> {
                        val isLoad = ((hw1 ushr 11) and 1) == 1
                        val rt = (hw1 ushr 8) and 0x7
                        val imm = (hw1 and 0xFF) * 4
                        if (isLoad) {
                            regs[rt] = stackInts[imm]?.let { SymVal.Const(it.toLong()) } ?: SymVal.Unknown
                        } else {
                            (regs[rt] as? SymVal.Const)?.let { stackInts[imm] = it.v.toInt() }
                        }
                    }

                    // ADD Rd, SP, #imm8*4 (0xA800)
                    (hw1 and 0xF800) == 0xA800 -> {
                        val rd = (hw1 ushr 8) and 0x7
                        val imm = (hw1 and 0xFF) * 4
                        regs[rd] = SymVal.StackAddr(imm)
                    }
                }
                pos += 2
            }
        }

        // Deduplicate preserving registration order, sorting by resolved ID when available
        val seen = HashSet<String>()
        return mappings
            .filter { seen.add("${it.id}:${it.name}") }
            .sortedWith(compareBy<NumericIdMapping> { it.id ?: Int.MAX_VALUE }.thenBy { it.name })
    }

    private fun attachStaticSymbolIfApplicable(
        valExpr: SymVal,
        dstPtrExpr: SymVal,
        mappings: MutableList<NumericIdMapping>
    ) {
        if (valExpr is SymVal.PendingMappingRef && dstPtrExpr is SymVal.GlobalSymPtr) {
            val idx = valExpr.index
            if (idx in mappings.indices && mappings[idx].staticSymbol == null) {
                mappings[idx] = mappings[idx].copy(staticSymbol = dstPtrExpr.symName)
            }
        }
    }

    /**
     * Disassembles EntityTypeToString(EntityType) (including TBB/TBH switch jump tables and CMP branches)
     * to pair exact MCPE 0.15.10 EntityType IDs with their canonical string names.
     */
    fun extractEntityTypeMappings(elf: ElfBinary): List<NumericIdMapping> {
        val sym = elf.symbols.firstOrNull {
            it.demangledName.startsWith("EntityTypeToString(") && it.type == "FUNC"
        } ?: return emptyList()

        val fileOff = sym.fileOffset ?: return emptyList()
        val byteLimit = if (sym.size > 0) minOf(sym.size, 16384L) else 4096L

        val regs = LongArray(16) { Long.MIN_VALUE }
        val jumpTargetCaseId = HashMap<Long, Int>()
        val results = ArrayList<NumericIdMapping>()
        var lastSubBase = 0
        var lastCmpMax = -1
        var activeCaseId: Int? = null

        var pos = 0L
        while (pos + 2 <= byteLimit && fileOff + pos + 2 <= elf.fileSize) {
            val vaddr = sym.virtualAddress + pos
            jumpTargetCaseId[vaddr]?.let { activeCaseId = it }

            val hw1 = elf.u16(fileOff + pos)
            val is32 = (hw1 and 0xF800) >= 0xE800

            if (is32) {
                if (pos + 4 > byteLimit || fileOff + pos + 4 > elf.fileSize) break
                val hw2 = elf.u16(fileOff + pos + 2)

                when {
                    // TBB / TBH [Rn, Rm] jump table!
                    (hw1 and 0xFFF0) == 0xE8D0 && (hw2 and 0xFFF0) == 0xF000 -> {
                        val isTbh = (hw2 and 0x0010) != 0
                        val rn = hw1 and 0xF
                        val tableStartVaddr = if (rn == 15) vaddr + 4L else regs[rn]
                        val tableOff = if (tableStartVaddr != Long.MIN_VALUE) elf.vaddrToFileOffset(tableStartVaddr) else null
                        val count = if (lastCmpMax in 0..256) lastCmpMax + 1 else 0
                        if (tableOff != null && count > 0) {
                            for (i in 0 until count) {
                                val entryDisp = if (isTbh) {
                                    if (tableOff + i * 2 + 2 <= elf.fileSize) elf.u16(tableOff + i * 2) else 0
                                } else {
                                    if (tableOff + i + 1 <= elf.fileSize) elf.u8(tableOff + i) else 0
                                }
                                if (entryDisp > 0) {
                                    val targetAddr = (vaddr + 4L) + entryDisp * 2L
                                    jumpTargetCaseId.putIfAbsent(targetAddr, lastSubBase + i)
                                }
                            }
                            // Skip inline table bytes so we don't decode jump offsets as instructions!
                            val tableBytes = if (isTbh) count * 2L else ((count + 1) and -2).toLong()
                            pos += 4L + tableBytes
                            continue
                        }
                    }

                    // MOVW Rd, #imm16
                    (hw1 and 0xFBF0) == 0xF240 && (hw2 and 0x8000) == 0 -> {
                        val rd = (hw2 ushr 8) and 0xF
                        regs[rd] = decodeMovImm16(hw1, hw2).toLong()
                    }

                    // MOVT Rd, #imm16
                    (hw1 and 0xFBF0) == 0xF2C0 && (hw2 and 0x8000) == 0 -> {
                        val rd = (hw2 ushr 8) and 0xF
                        val hi = decodeMovImm16(hw1, hw2).toLong()
                        val lo = if (regs[rd] != Long.MIN_VALUE) (regs[rd] and 0xFFFFL) else 0L
                        regs[rd] = lo or (hi shl 16)
                    }

                    // SUB.W Rd, Rn, #imm12 or CMP.W Rn, #imm12
                    (hw1 and 0xFBE0) == 0xF1A0 && (hw2 and 0x8000) == 0 -> {
                        val rd = (hw2 ushr 8) and 0xF
                        val imm = decodeThumbModifiedImm32(hw1, hw2)
                        if (rd == 15) {
                            // CMP.W Rn, #imm
                            activeCaseId = imm
                            lastCmpMax = imm
                        } else if (imm in 0..4096) {
                            lastSubBase = imm
                        }
                    }

                    // B<cond>.W target (conditional branch after CMP!)
                    (hw1 and 0xF800) == 0xF000 && (hw2 and 0xD000) == 0x8000 -> {
                        val cond = (hw1 ushr 6) and 0xF
                        if (cond == 0 && activeCaseId != null) { // BEQ.W
                            val target = decodeCondBranchTarget(vaddr, hw1, hw2)
                            jumpTargetCaseId[target] = activeCaseId!!
                        }
                    }

                    // LDR.W Rt, [PC, #+-imm12]
                    (hw1 and 0xFF7F) == 0xF85F -> {
                        val rt = (hw2 ushr 12) and 0xF
                        val add = (hw1 and 0x0080) != 0
                        val imm12 = hw2 and 0xFFF
                        val litVaddr = ((vaddr + 4L) and -4L) + (if (add) imm12 else -imm12)
                        elf.vaddrToFileOffset(litVaddr)?.let { litOff ->
                            if (litOff + 4 <= elf.fileSize) regs[rt] = elf.u32(litOff)
                        }
                    }
                }
                pos += 4
            } else {
                when {
                    // SUBS Rd, Rn, #imm3 or SUBS Rd, #imm8
                    (hw1 and 0xFE00) == 0x1E00 -> {
                        lastSubBase = (hw1 ushr 6) and 0x7
                    }
                    (hw1 and 0xF800) == 0x3800 -> {
                        lastSubBase = hw1 and 0xFF
                    }
                    // CMP Rn, #imm8
                    (hw1 and 0xF800) == 0x2800 -> {
                        val imm8 = hw1 and 0xFF
                        lastCmpMax = imm8
                        activeCaseId = imm8
                    }
                    // BEQ <target> (0xD0XX)
                    (hw1 and 0xFF00) == 0xD000 -> {
                        val imm8 = (hw1 and 0xFF).toByte().toInt()
                        val target = (vaddr + 4L) + imm8 * 2L
                        if (activeCaseId != null) jumpTargetCaseId[target] = activeCaseId!!
                    }
                    // LDR Rt, [PC, #imm8*4]
                    (hw1 and 0xF800) == 0x4800 -> {
                        val rt = (hw1 ushr 8) and 0x7
                        val litVaddr = ((vaddr + 4L) and -4L) + (hw1 and 0xFF) * 4L
                        elf.vaddrToFileOffset(litVaddr)?.let { litOff ->
                            if (litOff + 4 <= elf.fileSize) regs[rt] = elf.u32(litOff)
                        }
                    }
                    // ADD Rd, Rm (0x4400) -> resolves `.rodata` string!
                    (hw1 and 0xFF00) == 0x4400 -> {
                        val rd = ((hw1 ushr 4) and 0x8) or (hw1 and 0x7)
                        val rm = (hw1 ushr 3) and 0xF
                        val lhs = regs[rd]
                        if (lhs != Long.MIN_VALUE) {
                            val rhs = if (rm == 15) (vaddr + 4L) else regs[rm]
                            if (rhs != Long.MIN_VALUE) {
                                val combined = (lhs + rhs) and 0xFFFFFFFFL
                                val cStr = elf.readCStringAtVaddr(combined)
                                if (cStr != null && cStr != "unknown") {
                                    results.add(
                                        NumericIdMapping(
                                            id = activeCaseId ?: KNOWN_01510_ENTITY_IDS[cStr],
                                            rawConstructorId = activeCaseId,
                                            name = cStr,
                                            cppClass = "EntityType",
                                            staticSymbol = null,
                                            callSiteHex = vaddr.toHex32()
                                        )
                                    )
                                } else {
                                    regs[rd] = combined
                                }
                            }
                        }
                    }
                }
                pos += 2
            }
        }

        val seen = HashSet<String>()
        return results
            .filter { seen.add(it.name) }
            .map { if (it.id == null) it.copy(id = KNOWN_01510_ENTITY_IDS[it.name]) else it }
            .sortedWith(compareBy<NumericIdMapping> { it.id ?: Int.MAX_VALUE }.thenBy { it.name })
    }

    /**
     * Scans Entity, Mob, Player, and subclass constructors for calls to
     * `SynchedEntityData::define<T>(unsigned char keyId, T const& initialVal)`
     * so translation layers know the exact 0.15.10 entity metadata key indices & types.
     */
    fun extractEntityMetadataDefinitions(elf: ElfBinary): List<EntityMetadataDefinition> {
        val targetCtors = elf.symbols.filter { sym ->
            val cls = sym.className ?: return@filter false
            val mem = sym.memberName ?: return@filter false
            sym.type == "FUNC" && sym.isThumb && mem == cls.substringAfterLast("::") && (
                cls == "Entity" || cls == "Mob" || cls == "Player" ||
                    cls.endsWith("Mob") || cls.endsWith("Monster") || cls.endsWith("Animal") ||
                    cls == "Villager" || cls == "Creeper" || cls == "Horse" || cls == "Slime" ||
                    cls == "Wolf" || cls == "Enderman" || cls == "Sheep" || cls == "Pig"
                )
        }

        val defs = ArrayList<EntityMetadataDefinition>()
        for (sym in targetCtors) {
            val fileOff = sym.fileOffset ?: continue
            val limit = if (sym.size > 0) minOf(sym.size, 8192L) else 2048L
            val regs = IntArray(8) { Int.MIN_VALUE }
            var pos = 0L
            while (pos + 2 <= limit && fileOff + pos + 2 <= elf.fileSize) {
                val vaddr = sym.virtualAddress + pos
                val hw1 = elf.u16(fileOff + pos)
                val is32 = (hw1 and 0xF800) >= 0xE800
                if (is32) {
                    if (pos + 4 > limit || fileOff + pos + 4 > elf.fileSize) break
                    val hw2 = elf.u16(fileOff + pos + 2)
                    if ((hw1 and 0xF800) == 0xF000 && (hw2 and 0x8000) != 0) {
                        val opBits = hw2 and 0xD000
                        if (opBits == 0xD000 || opBits == 0xC000) {
                            val target = decodeBranchTarget(vaddr, hw1, hw2, opBits == 0xC000)
                            val callee = elf.resolveSymbolAtVaddrOrGot(target)
                            if (callee != null && callee.demangledName.contains("SynchedEntityData::define<")) {
                                val keyId = regs[1]
                                val dtype = callee.demangledName
                                    .substringAfter("define<")
                                    .substringBefore(">(")
                                if (keyId in 0..127) {
                                    defs.add(
                                        EntityMetadataDefinition(
                                            ownerClass = sym.className ?: "Entity",
                                            keyId = keyId,
                                            dataType = dtype,
                                            initialValueHint = null,
                                            callSiteHex = vaddr.toHex32()
                                        )
                                    )
                                }
                            }
                            regs[0] = Int.MIN_VALUE
                            regs[1] = Int.MIN_VALUE
                            regs[2] = Int.MIN_VALUE
                            regs[3] = Int.MIN_VALUE
                        }
                    } else if ((hw1 and 0xFBF0) == 0xF240 && (hw2 and 0x8000) == 0) {
                        val rd = (hw2 ushr 8) and 0xF
                        if (rd in 0..7) regs[rd] = decodeMovImm16(hw1, hw2)
                    }
                    pos += 4
                } else {
                    if ((hw1 and 0xF800) == 0x2000) {
                        val rd = (hw1 ushr 8) and 0x7
                        regs[rd] = hw1 and 0xFF
                    } else if ((hw1 and 0xFF00) == 0x4600) {
                        val rd = ((hw1 ushr 4) and 0x8) or (hw1 and 0x7)
                        val rm = (hw1 ushr 3) and 0xF
                        if (rd in 0..7) regs[rd] = if (rm in 0..7) regs[rm] else Int.MIN_VALUE
                    }
                    pos += 2
                }
            }
        }

        val seen = HashSet<String>()
        return defs
            .filter { seen.add("${it.ownerClass}:${it.keyId}:${it.dataType}") }
            .sortedWith(compareBy<EntityMetadataDefinition> { it.keyId }.thenBy { it.ownerClass })
    }

    /**
     * Decompiles all matching methods for a subsystem (e.g. Block/Chunk, Inventory/Item, Movement/Physics).
     */
    fun decompileSubsystemMethods(
        elf: ElfBinary,
        roleLabel: String,
        predicate: (ElfSymbol) -> Boolean,
        maxMethods: Int = 36,
        maxBytesCap: Long = 6144L
    ): List<DecompiledMethod> {
        val out = ArrayList<DecompiledMethod>()
        val seenAddrs = HashSet<Long>()
        for (sym in elf.symbols) {
            if (out.size >= maxMethods) break
            if (sym.type != "FUNC" || sym.virtualAddress == 0L) continue
            if (!predicate(sym)) continue
            if (!seenAddrs.add(sym.virtualAddress)) continue
            val dec = ThumbArmDecompiler.decompileMethod(elf, sym, roleLabel, maxBytesCap = maxBytesCap)
            if (dec != null) out.add(dec)
        }
        return out
    }

    private val KNOWN_01510_ENTITY_IDS = mapOf(
        "Chicken" to 10,
        "Cow" to 11,
        "Pig" to 12,
        "Sheep" to 13,
        "Wolf" to 14,
        "Villager" to 15,
        "MushroomCow" to 16,
        "Squid" to 17,
        "Rabbit" to 18,
        "Bat" to 19,
        "IronGolem" to 20,
        "SnowGolem" to 21,
        "Ocelot" to 22,
        "Horse" to 23,
        "Donkey" to 24,
        "Mule" to 25,
        "SkeletonHorse" to 26,
        "ZombieHorse" to 27,
        "Zombie" to 32,
        "Creeper" to 33,
        "Skeleton" to 34,
        "Spider" to 35,
        "PigZombie" to 36,
        "Slime" to 37,
        "EnderMan" to 38,
        "Enderman" to 38,
        "Silverfish" to 39,
        "CaveSpider" to 40,
        "Ghast" to 41,
        "LavaSlime" to 42,
        "Blaze" to 43,
        "ZombieVillager" to 44,
        "Witch" to 45,
        "Stray" to 46,
        "Husk" to 47,
        "Player" to 63,
        "ItemEntity" to 64,
        "PrimedTnt" to 65,
        "FallingBlock" to 66,
        "MovingBlock" to 67,
        "ExperiencePotion" to 68,
        "ExperienceOrb" to 69,
        "FishingHook" to 77,
        "Arrow" to 80,
        "Snowball" to 81,
        "ThrownEgg" to 82,
        "Painting" to 83,
        "Minecart" to 84,
        "LargeFireball" to 85,
        "ThrownPotion" to 86,
        "Boat" to 90,
        "LightningBolt" to 93,
        "SmallFireball" to 94,
        "AreaEffectCloud" to 95,
        "MinecartHopper" to 96,
        "MinecartTNT" to 97,
        "MinecartChest" to 98
    )

    private fun decodeMovImm16(hw1: Int, hw2: Int): Int {
        val i = (hw1 ushr 10) and 1
        val imm4 = hw1 and 0xF
        val imm3 = (hw2 ushr 12) and 0x7
        val imm8 = hw2 and 0xFF
        return (imm4 shl 12) or (i shl 11) or (imm3 shl 8) or imm8
    }

    private fun decodeThumbModifiedImm32(hw1: Int, hw2: Int): Int {
        val i = (hw1 ushr 10) and 1
        val imm3 = (hw2 ushr 12) and 0x7
        val imm8 = hw2 and 0xFF
        val mode = (i shl 3) or imm3
        return when (mode) {
            0 -> imm8
            1 -> (imm8 shl 16) or imm8
            2 -> (imm8 shl 24) or (imm8 shl 8)
            3 -> (imm8 shl 24) or (imm8 shl 16) or (imm8 shl 8) or imm8
            else -> {
                val shiftAmt = (i shl 4) or (imm3 shl 1) or ((imm8 ushr 7) and 1)
                val unrotated = 0x80 or (imm8 and 0x7F)
                Integer.rotateRight(unrotated, shiftAmt)
            }
        }
    }

    private fun decodeBranchTarget(pcAddr: Long, hw1: Int, hw2: Int, isBlx: Boolean): Long {
        val s = (hw1 ushr 10) and 1
        val imm10 = hw1 and 0x3FF
        val j1 = (hw2 ushr 13) and 1
        val j2 = (hw2 ushr 11) and 1
        val imm11 = hw2 and 0x7FF
        val i1 = (j1 xor s) xor 1
        val i2 = (j2 xor s) xor 1
        var off = (s shl 24) or (i1 shl 23) or (i2 shl 22) or (imm10 shl 12) or (imm11 shl 1)
        if (s == 1) off = off or (-1 shl 25)
        val base = if (isBlx) ((pcAddr + 4L) and -4L) else (pcAddr + 4L)
        val target = (base + off.toLong()) and 0xFFFFFFFFL
        return if (isBlx) (target and -4L) else target
    }

    private fun decodeCondBranchTarget(pcAddr: Long, hw1: Int, hw2: Int): Long {
        val s = (hw1 ushr 10) and 1
        val imm6 = hw1 and 0x3F
        val j1 = (hw2 ushr 13) and 1
        val j2 = (hw2 ushr 11) and 1
        val imm11 = hw2 and 0x7FF
        var off = (s shl 20) or (j2 shl 19) or (j1 shl 18) or (imm6 shl 12) or (imm11 shl 1)
        if (s == 1) off = off or (-1 shl 21)
        return ((pcAddr + 4L) + off.toLong()) and 0xFFFFFFFFL
    }
}
