package io.mcpe.extractor.core

/**
 * Symbolic Thumb-2 / ARM32 analyzer for MCPE 0.15.10 game registries and gameplay mechanics:
 * - Paired (numericId, stringName, cppClass, staticSymbol) from Block::initBlocks(),
 *   Item::initItems(), BlockEntity::initBlockEntities(), Biome::initBiomes(),
 *   <Entity>::getEntityTypeId() const, and EntityTypeToString(EntityType)
 * - Entity metadata key definitions & typed accessors (SynchedEntityData::define / _resizeToContain / get*)
 * - Decompiled Block/Chunk, Item/Inventory/Container, and Entity/Movement/Physics methods
 */
object RegistryAndMechanicsAnalyzer {

    private sealed class SymVal {
        object Unknown : SymVal()
        data class Const(val v: Long) : SymVal()
        data class Str(val s: String) : SymVal()
        data class StackAddr(val off: Int) : SymVal()
        data class GlobalSymPtr(val symName: String?, val vaddr: Long) : SymVal()
        data class PendingMappingRef(val index: Int) : SymVal()
    }

    fun extractBlockIdMappings(elf: ElfBinary): List<NumericIdMapping> {
        val initSym = elf.symbols.firstOrNull {
            it.className == "Block" && it.memberName == "initBlocks" && it.type == "FUNC"
        } ?: return emptyList()
        return scanInitFunctionForMappings(elf, initSym, isItem = false, mode = InitScanMode.BLOCK_OR_ITEM)
    }

    fun extractItemIdMappings(elf: ElfBinary): List<NumericIdMapping> {
        val initSym = elf.symbols.firstOrNull {
            it.className == "Item" && it.memberName == "initItems" && it.type == "FUNC"
        } ?: return emptyList()
        return scanInitFunctionForMappings(elf, initSym, isItem = true, mode = InitScanMode.BLOCK_OR_ITEM)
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
        // Preserve full SymVal on stack spills (GOT base rGot, .bss anchors, int&& IDs, std::string temps)
        val stackVals = HashMap<Int, SymVal>()
        val stackStrings = HashMap<Int, String>()
        // Remember Biome IDs stored into Biome::<field> so createMutatedCopy can compute baseId + 128 if needed
        val biomeIdByStaticVaddr = HashMap<Long, Int>()
        val mappings = ArrayList<NumericIdMapping>()
        var recentBlockString: String? = null
        var activeBiomeIdx: Int? = null
        var lastVtableSlotOffset: Int = -1

        fun resolveStringArg(expr: SymVal): String? = when (expr) {
            is SymVal.Str -> expr.s
            is SymVal.Const -> elf.readCStringAtVaddr(expr.v and 0xFFFFFFFFL)
            is SymVal.StackAddr -> stackStrings[expr.off] ?: (stackVals[expr.off] as? SymVal.Str)?.s
            else -> null
        }

        fun resolveIntArg(expr: SymVal): Int? = when (expr) {
            is SymVal.Const -> expr.v.toInt()
            is SymVal.StackAddr -> (stackVals[expr.off] as? SymVal.Const)?.v?.toInt()
            else -> null
        }

        fun combineAdd(lhs: SymVal, rhs: SymVal): SymVal {
            if (lhs is SymVal.StackAddr && rhs is SymVal.Const) {
                return SymVal.StackAddr(lhs.off + rhs.v.toInt())
            }
            if (rhs is SymVal.StackAddr && lhs is SymVal.Const) {
                return SymVal.StackAddr(rhs.off + lhs.v.toInt())
            }
            if (lhs is SymVal.GlobalSymPtr && rhs is SymVal.Const) {
                val addr = (lhs.vaddr + rhs.v) and 0xFFFFFFFFL
                val sym = elf.resolveSymbolAtVaddrOrGot(addr)
                return SymVal.GlobalSymPtr(sym?.demangledName, addr)
            }
            if (rhs is SymVal.GlobalSymPtr && lhs is SymVal.Const) {
                val addr = (rhs.vaddr + lhs.v) and 0xFFFFFFFFL
                val sym = elf.resolveSymbolAtVaddrOrGot(addr)
                return SymVal.GlobalSymPtr(sym?.demangledName, addr)
            }
            val a = (lhs as? SymVal.Const)?.v ?: return SymVal.Unknown
            val b = (rhs as? SymVal.Const)?.v ?: return SymVal.Unknown
            val combined = (a + b) and 0xFFFFFFFFL
            val cStr = elf.readCStringAtVaddr(combined)
            if (cStr != null) {
                recentBlockString = cStr
                return SymVal.Str(cStr)
            }
            val sym = elf.resolveSymbolAtVaddrOrGot(combined)
            return if (sym != null && sym.type == "OBJECT") {
                SymVal.GlobalSymPtr(sym.demangledName, sym.virtualAddress)
            } else {
                SymVal.Const(combined)
            }
        }

        fun handleStore(valExpr: SymVal, base: SymVal, byteOffset: Int) {
            when (base) {
                is SymVal.StackAddr -> {
                    stackVals[base.off + byteOffset] = valExpr
                    if (valExpr is SymVal.Str) {
                        stackStrings[base.off + byteOffset] = valExpr.s
                    }
                }
                is SymVal.GlobalSymPtr -> {
                    val targetAddr = (base.vaddr + byteOffset) and 0xFFFFFFFFL
                    val symName = if (byteOffset == 0 && base.symName != null) {
                        base.symName
                    } else {
                        elf.resolveSymbolAtVaddrOrGot(targetAddr)?.demangledName
                    }
                    attachStaticSymbolIfApplicable(valExpr, symName, targetAddr, mappings, biomeIdByStaticVaddr, mode)
                }
                is SymVal.Const -> {
                    val targetAddr = (base.v + byteOffset) and 0xFFFFFFFFL
                    val sym = elf.resolveSymbolAtVaddrOrGot(targetAddr)
                    if (sym != null && sym.type == "OBJECT") {
                        attachStaticSymbolIfApplicable(valExpr, sym.demangledName, targetAddr, mappings, biomeIdByStaticVaddr, mode)
                    }
                }
                else -> {}
            }
        }

        fun handleLoad(base: SymVal, byteOffset: Int, widthBits: Int = 32): SymVal = when (base) {
            is SymVal.StackAddr -> stackVals[base.off + byteOffset] ?: SymVal.Unknown
            is SymVal.PendingMappingRef -> {
                lastVtableSlotOffset = -1
                SymVal.Unknown
            }
            is SymVal.GlobalSymPtr -> {
                val slotAddr = (base.vaddr + byteOffset) and 0xFFFFFFFFL
                val sym = elf.resolveSymbolAtVaddrOrGot(slotAddr)
                if (sym != null && sym.type == "OBJECT") {
                    SymVal.GlobalSymPtr(sym.demangledName, sym.virtualAddress)
                } else {
                    SymVal.Unknown
                }
            }
            is SymVal.Const -> {
                val slotAddr = (base.v + byteOffset) and 0xFFFFFFFFL
                val gotSym = elf.resolveSymbolAtVaddrOrGot(slotAddr)
                if (gotSym != null) {
                    SymVal.GlobalSymPtr(gotSym.demangledName, gotSym.virtualAddress)
                } else if (widthBits == 32) {
                    val ptr = elf.readPointerAtVaddr(slotAddr)
                    val str = ptr?.let { elf.readCStringAtVaddr(it) }
                    if (str != null) {
                        recentBlockString = str
                        SymVal.Str(str)
                    } else if (ptr != null) {
                        val targetSym = elf.resolveSymbolAtVaddrOrGot(ptr)
                        if (targetSym != null && targetSym.type == "OBJECT") {
                            SymVal.GlobalSymPtr(targetSym.demangledName, targetSym.virtualAddress)
                        } else {
                            SymVal.Const(ptr)
                        }
                    } else {
                        SymVal.Unknown
                    }
                } else {
                    SymVal.Unknown
                }
            }
            else -> {
                if (widthBits == 32 && byteOffset in 0..512 && (byteOffset and 3) == 0) {
                    lastVtableSlotOffset = byteOffset
                }
                SymVal.Unknown
            }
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

                                // 1. std::string constructor / assign / operator= from char const*
                                if ((mangled.startsWith("_ZNSsC") || mangled.startsWith("_ZNSs6assign") || mangled.startsWith("_ZNSsaS")) &&
                                    mangled.contains("PKc")
                                ) {
                                    val srcStr = resolveStringArg(regs[1]) ?: recentBlockString
                                    val dstStack = (regs[0] as? SymVal.StackAddr)?.off
                                    if (dstStack != null && srcStr != null) {
                                        stackStrings[dstStack] = srcStr
                                        stackVals[dstStack] = SymVal.Str(srcStr)
                                    }
                                    if (mode == InitScanMode.BIOME && activeBiomeIdx != null && srcStr != null && srcStr.length >= 2) {
                                        val bIdx = activeBiomeIdx!!
                                        if (bIdx in mappings.indices) {
                                            mappings[bIdx] = mappings[bIdx].copy(name = srcStr)
                                        }
                                    }
                                    nextR0 = regs[0]
                                }
                                // 2. C++11 variadic registerBlock<BlockClass, ...>
                                else if (mode == InitScanMode.BLOCK_OR_ITEM &&
                                    !isItem &&
                                    mangled.startsWith("_Z13registerBlockI") &&
                                    !mangled.contains("BlockGraphics")
                                ) {
                                    val subCls = demangled
                                        .substringAfter("registerBlock<")
                                        .substringBefore(",")
                                        .substringBefore(">")
                                        .trim()
                                    val hasStrArg = mangled.contains("PKc") || mangled.contains("Ss")
                                    val directName = if (hasStrArg) (resolveStringArg(regs[0]) ?: recentBlockString) else null
                                    val directId = if (hasStrArg) resolveIntArg(regs[1]) else null
                                    val fallbackZeroArg = if (!hasStrArg) inspectZeroArgBlockOrItemCtor(elf, subCls) else null
                                    val nameStr = directName ?: fallbackZeroArg?.first ?: subCls.ifEmpty { "Block" }
                                    val rawId = directId ?: fallbackZeroArg?.second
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
                                // 3. C++11 variadic registerItem<ItemClass, ...>
                                else if (mode == InitScanMode.BLOCK_OR_ITEM &&
                                    mangled.startsWith("_Z12registerItemI")
                                ) {
                                    val subCls = demangled
                                        .substringAfter("registerItem<")
                                        .substringBefore(",")
                                        .substringBefore(">")
                                        .trim()
                                    val hasStrArg = mangled.contains("PKc") || mangled.contains("Ss")
                                    val directName = if (hasStrArg) (resolveStringArg(regs[0]) ?: recentBlockString) else null
                                    val directRawId = if (hasStrArg) resolveIntArg(regs[1]) else null
                                    val fallbackZeroArg = if (!hasStrArg) inspectZeroArgBlockOrItemCtor(elf, subCls) else null
                                    val nameStr = directName ?: fallbackZeroArg?.first ?: subCls.ifEmpty { "Item" }
                                    val rawCtorId = directRawId ?: fallbackZeroArg?.second
                                    val effectiveId = rawCtorId?.let { it + 256 }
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
                                // 4. Direct Block / Item constructor: <Class>::<Class>(std::string const&, int/short, ...)
                                else if (mode == InitScanMode.BLOCK_OR_ITEM &&
                                    cls.isNotEmpty() && mem == cls.substringAfterLast("::") &&
                                    demangled.contains("(std::string const&, ")
                                ) {
                                    val nameStr = resolveStringArg(regs[1]) ?: recentBlockString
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
                                    val nameStr = resolveStringArg(regs[1]) ?: recentBlockString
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
                                // 6. Biome constructors, createMutatedCopy(int), and Biome setters
                                else if (mode == InitScanMode.BIOME) {
                                    if (cls.endsWith("Biome") && mem == cls.substringAfterLast("::")) {
                                        val bId = resolveIntArg(regs[1])
                                        if (bId != null && bId in 0..255) {
                                            val idx = mappings.size
                                            mappings.add(
                                                NumericIdMapping(
                                                    id = bId,
                                                    rawConstructorId = bId,
                                                    name = cls.removeSuffix("Biome").ifEmpty { "Biome_$bId" },
                                                    cppClass = cls,
                                                    staticSymbol = null,
                                                    callSiteHex = vaddr.toHex32()
                                                )
                                            )
                                            activeBiomeIdx = idx
                                            nextR0 = SymVal.PendingMappingRef(idx)
                                        }
                                    } else if (mem == "createMutatedCopy") {
                                        val explicitId = resolveIntArg(regs[1])
                                        val baseId = (regs[0] as? SymVal.GlobalSymPtr)?.let { biomeIdByStaticVaddr[it.vaddr] }
                                        val bId = explicitId ?: baseId?.let { it + 128 }
                                        val idx = mappings.size
                                        mappings.add(
                                            NumericIdMapping(
                                                id = bId,
                                                rawConstructorId = bId,
                                                name = "mutated_${bId ?: idx}",
                                                cppClass = if (cls.isNotEmpty()) cls else "MutatedBiome",
                                                staticSymbol = null,
                                                callSiteHex = vaddr.toHex32()
                                            )
                                        )
                                        activeBiomeIdx = idx
                                        nextR0 = SymVal.PendingMappingRef(idx)
                                    } else if (cls == "Biome" && mem == "setName") {
                                        val bName = resolveStringArg(regs[1]) ?: recentBlockString
                                        if (bName != null && activeBiomeIdx != null && activeBiomeIdx!! in mappings.indices) {
                                            mappings[activeBiomeIdx!!] = mappings[activeBiomeIdx!!].copy(name = bName)
                                        }
                                        nextR0 = regs[0]
                                    } else if (cls.endsWith("Biome")) {
                                        // Chained Biome setters (setColor, setSnowCovered, setLeafColor, setOddColor) return `this`
                                        nextR0 = regs[0]
                                    }
                                }
                                // Chained Block / Item setters return `this` (`Block*` / `Item*`) in r0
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
                            regs[12] = SymVal.Unknown
                            // Prevent stale string literals (like .setIcon("shovel")) from bleeding into later calls!
                            recentBlockString = null
                            lastVtableSlotOffset = -1
                        }
                    }

                    // STRD / LDRD Rt, Rt2, [Rn, #+-imm8*4]
                    (hw1 and 0xFE40) == 0xE840 && (hw1 and 0x0120) != 0 -> {
                        val isLoad = (hw1 and 0x0010) != 0
                        val addBit = (hw1 and 0x0080) != 0
                        val preIndex = (hw1 and 0x0100) != 0
                        val wback = (hw1 and 0x0020) != 0
                        val rn = hw1 and 0xF
                        val rt = (hw2 ushr 12) and 0xF
                        val rt2 = (hw2 ushr 8) and 0xF
                        val rawImm = (hw2 and 0xFF) * 4 * (if (addBit) 1 else -1)
                        val effOff = if (preIndex) rawImm else 0
                        if (isLoad) {
                            if (rn == 15) {
                                val litBase = ((vaddr + 4L) and -4L) + rawImm
                                val off1 = elf.vaddrToFileOffset(litBase)
                                regs[rt] = if (off1 != null && off1 + 4 <= elf.fileSize) SymVal.Const(elf.u32(off1)) else SymVal.Unknown
                                regs[rt2] = if (off1 != null && off1 + 8 <= elf.fileSize) SymVal.Const(elf.u32(off1 + 4)) else SymVal.Unknown
                            } else {
                                val base = regs[rn]
                                regs[rt] = handleLoad(base, effOff)
                                regs[rt2] = handleLoad(base, effOff + 4)
                                if (wback && rn != rt && rn != rt2) {
                                    regs[rn] = combineAdd(base, SymVal.Const(rawImm.toLong()))
                                }
                            }
                        } else {
                            val base = regs[rn]
                            handleStore(regs[rt], base, effOff)
                            handleStore(regs[rt2], base, effOff + 4)
                            if (wback) {
                                regs[rn] = combineAdd(base, SymVal.Const(rawImm.toLong()))
                            }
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

                    // Shifted-register data-processing: ADD.W / SUB.W / MOV.W Rd, Rn, Rm
                    (hw1 and 0xFE00) == 0xEA00 && (hw2 and 0x8000) == 0 -> {
                        val op = (hw1 ushr 5) and 0xF
                        val rn = hw1 and 0xF
                        val rd = (hw2 ushr 8) and 0xF
                        val rm = hw2 and 0xF
                        val shiftImm = (((hw2 ushr 12) and 0x7) shl 2) or ((hw2 ushr 6) and 0x3)
                        if (rd != 15) {
                            when (op) {
                                2 -> if (rn == 15 && shiftImm == 0) regs[rd] = regs[rm] // MOV.W Rd, Rm
                                8 -> { // ADD.W Rd, Rn, Rm, LSL #shiftImm
                                    val rhs = if (shiftImm == 0) {
                                        regs[rm]
                                    } else {
                                        (regs[rm] as? SymVal.Const)?.let { SymVal.Const(it.v shl shiftImm) } ?: SymVal.Unknown
                                    }
                                    val lhs = if (rn == 15) SymVal.Const((vaddr + 4L) and -4L) else regs[rn]
                                    regs[rd] = combineAdd(lhs, rhs)
                                }
                                13 -> { // SUB.W Rd, Rn, Rm
                                    val rhs = (regs[rm] as? SymVal.Const)?.let { SymVal.Const(-it.v) } ?: SymVal.Unknown
                                    regs[rd] = combineAdd(regs[rn], rhs)
                                }
                            }
                        }
                    }

                    // ADD.W / SUB.W Rd, Rn, #imm12 / #modified_imm
                    ((hw1 and 0xFBE0) == 0xF100 || (hw1 and 0xFBF0) == 0xF200 ||
                        (hw1 and 0xFBE0) == 0xF1A0 || (hw1 and 0xFBF0) == 0xF2A0) && (hw2 and 0x8000) == 0 -> {
                        val isSub = (hw1 and 0x00A0) == 0x00A0
                        val isPlainImm12 = (hw1 and 0x0200) != 0
                        val rn = hw1 and 0xF
                        val rd = (hw2 ushr 8) and 0xF
                        if (rd != 15) {
                            val imm = if (isPlainImm12) {
                                (((hw1 ushr 10) and 1) shl 11) or (((hw2 ushr 12) and 0x7) shl 8) or (hw2 and 0xFF)
                            } else {
                                decodeThumbModifiedImm32(hw1, hw2)
                            }
                            val delta = if (isSub) -imm else imm
                            val base = if (rn == 15) SymVal.Const((vaddr + 4L) and -4L) else regs[rn]
                            regs[rd] = combineAdd(base, SymVal.Const(delta.toLong()))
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

                    // LDR.W / LDRH.W / LDRB.W Rt, [Rn, #imm12]
                    (hw1 and 0xFFF0) == 0xF8D0 || (hw1 and 0xFFF0) == 0xF8B0 || (hw1 and 0xFFF0) == 0xF890 -> {
                        val rn = hw1 and 0xF
                        val rt = (hw2 ushr 12) and 0xF
                        val imm12 = hw2 and 0xFFF
                        val width = when ((hw1 ushr 5) and 0x3) {
                            0 -> 8
                            1 -> 16
                            else -> 32
                        }
                        regs[rt] = handleLoad(regs[rn], imm12, width)
                    }

                    // Register-offset / negative-imm LDR.W Rt, [Rn, Rm, LSL #shift] / [Rn, #-imm8]
                    (hw1 and 0xFFF0) == 0xF850 && rnNotPc(hw1) -> {
                        val rn = hw1 and 0xF
                        val rt = (hw2 ushr 12) and 0xF
                        if ((hw2 and 0x0800) == 0) {
                            val rm = hw2 and 0xF
                            val shift = (hw2 ushr 4) and 0x3
                            val offConst = (regs[rm] as? SymVal.Const)?.let { (it.v.toInt()) shl shift }
                            regs[rt] = if (offConst != null) handleLoad(regs[rn], offConst, 32) else SymVal.Unknown
                        } else {
                            val u = (hw2 ushr 9) and 1
                            val imm8 = (hw2 and 0xFF) * (if (u == 1) 1 else -1)
                            regs[rt] = handleLoad(regs[rn], imm8, 32)
                        }
                    }

                    // STR.W / STRH.W / STRB.W Rt, [Rn, #imm12]
                    (hw1 and 0xFFF0) == 0xF8C0 || (hw1 and 0xFFF0) == 0xF8A0 || (hw1 and 0xFFF0) == 0xF880 -> {
                        val rn = hw1 and 0xF
                        val rt = (hw2 ushr 12) and 0xF
                        val imm12 = hw2 and 0xFFF
                        handleStore(regs[rt], regs[rn], imm12)
                    }
                }
                pos += 4
            } else {
                // 16-bit Thumb
                when {
                    // LSLS / LSRS Rd, Rm, #imm5 (imm5 == 0 LSLS is canonical MOVS Rd, Rm!)
                    (hw1 and 0xF000) == 0x0000 -> {
                        val isLsr = (hw1 and 0x0800) != 0
                        val imm5 = (hw1 ushr 6) and 0x1F
                        val rm = (hw1 ushr 3) and 0x7
                        val rd = hw1 and 0x7
                        if (!isLsr && imm5 == 0) {
                            regs[rd] = regs[rm]
                        } else {
                            val cur = (regs[rm] as? SymVal.Const)?.v
                            regs[rd] = if (cur != null) {
                                SymVal.Const(if (isLsr) (cur ushr imm5) else ((cur shl imm5) and 0xFFFFFFFFL))
                            } else {
                                SymVal.Unknown
                            }
                        }
                    }

                    // ADDS / SUBS Rd, Rn, Rm (0x1800..0x1BFF)
                    (hw1 and 0xFC00) == 0x1800 -> {
                        val isSub = ((hw1 ushr 9) and 1) == 1
                        val rm = (hw1 ushr 6) and 0x7
                        val rn = (hw1 ushr 3) and 0x7
                        val rd = hw1 and 0x7
                        val rhs = if (isSub) {
                            (regs[rm] as? SymVal.Const)?.let { SymVal.Const(-it.v) } ?: SymVal.Unknown
                        } else {
                            regs[rm]
                        }
                        regs[rd] = combineAdd(regs[rn], rhs)
                    }

                    // ADDS / SUBS Rd, Rn, #imm3 (0x1C00..0x1FFF; imm3=0 is also MOVS Rd, Rn!)
                    (hw1 and 0xFC00) == 0x1C00 -> {
                        val isSub = ((hw1 ushr 9) and 1) == 1
                        val imm3 = (hw1 ushr 6) and 0x7
                        val rn = (hw1 ushr 3) and 0x7
                        val rd = hw1 and 0x7
                        regs[rd] = if (imm3 == 0) {
                            regs[rn]
                        } else {
                            combineAdd(regs[rn], SymVal.Const((if (isSub) -imm3 else imm3).toLong()))
                        }
                    }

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
                        regs[rd] = combineAdd(regs[rd], SymVal.Const(delta.toLong()))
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

                    // BLX Rm (0x4780..0x47F8) -- virtual setter calls in initBlocks() / initBiomes()!
                    (hw1 and 0xFF87) == 0x4780 -> {
                        if (mode == InitScanMode.BIOME && lastVtableSlotOffset == 21 * 4) {
                            // Biome::createMutatedCopy(int) is virtual slot 21 (offset 0x54)!
                            val explicitId = resolveIntArg(regs[1])
                            val baseId = (regs[0] as? SymVal.GlobalSymPtr)?.let { biomeIdByStaticVaddr[it.vaddr] }
                                ?: (regs[0] as? SymVal.PendingMappingRef)?.let { mappings.getOrNull(it.index)?.id }
                            val bId = explicitId ?: baseId?.let { it + 128 }
                            val idx = mappings.size
                            mappings.add(
                                NumericIdMapping(
                                    id = bId,
                                    rawConstructorId = bId,
                                    name = "mutated_${bId ?: idx}",
                                    cppClass = "MutatedBiome",
                                    staticSymbol = null,
                                    callSiteHex = vaddr.toHex32()
                                )
                            )
                            activeBiomeIdx = idx
                            regs[0] = SymVal.PendingMappingRef(idx)
                        } else if (regs[0] !is SymVal.PendingMappingRef) {
                            regs[0] = SymVal.Unknown
                        }
                        regs[1] = SymVal.Unknown
                        regs[2] = SymVal.Unknown
                        regs[3] = SymVal.Unknown
                        regs[12] = SymVal.Unknown
                        recentBlockString = null
                        lastVtableSlotOffset = -1
                    }

                    // ADD Rd, Rm (0x4400) -- handles PIC `add rGot, pc` and `add rStr, rGot`
                    (hw1 and 0xFF00) == 0x4400 -> {
                        val rd = ((hw1 ushr 4) and 0x8) or (hw1 and 0x7)
                        val rm = (hw1 ushr 3) and 0xF
                        if (rd != 15) {
                            val rhs = if (rm == 15) SymVal.Const(vaddr + 4L) else regs[rm]
                            regs[rd] = combineAdd(regs[rd], rhs)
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
                        val b = (regs[rm] as? SymVal.Const)?.v?.toInt()
                        regs[rd] = if (b != null) handleLoad(regs[rn], b, 32) else SymVal.Unknown
                    }

                    // STR / LDR Rd, [Rn, #imm5*4] (0x6000..0x6FFF)
                    (hw1 and 0xF000) == 0x6000 -> {
                        val isLoad = ((hw1 ushr 11) and 1) == 1
                        val imm = ((hw1 ushr 6) and 0x1F) * 4
                        val rn = (hw1 ushr 3) and 0x7
                        val rd = hw1 and 0x7
                        if (isLoad) {
                            regs[rd] = handleLoad(regs[rn], imm, 32)
                        } else {
                            handleStore(regs[rd], regs[rn], imm)
                        }
                    }

                    // STRB / LDRB Rd, [Rn, #imm5] (0x7000..0x7FFF)
                    (hw1 and 0xF000) == 0x7000 -> {
                        val isLoad = ((hw1 ushr 11) and 1) == 1
                        val imm = (hw1 ushr 6) and 0x1F
                        val rn = (hw1 ushr 3) and 0x7
                        val rd = hw1 and 0x7
                        if (isLoad) {
                            regs[rd] = handleLoad(regs[rn], imm, 8)
                        } else if (regs[rn] is SymVal.StackAddr) {
                            handleStore(regs[rd], regs[rn], imm)
                        }
                    }

                    // STRH / LDRH Rd, [Rn, #imm5*2] (0x8000..0x8FFF)
                    (hw1 and 0xF000) == 0x8000 -> {
                        val isLoad = ((hw1 ushr 11) and 1) == 1
                        val imm = ((hw1 ushr 6) and 0x1F) * 2
                        val rn = (hw1 ushr 3) and 0x7
                        val rd = hw1 and 0x7
                        if (isLoad) {
                            regs[rd] = handleLoad(regs[rn], imm, 16)
                        } else if (regs[rn] is SymVal.StackAddr) {
                            handleStore(regs[rd], regs[rn], imm)
                        }
                    }

                    // STR / LDR Rt, [SP, #imm8*4] (0x9000..0x9FFF)
                    (hw1 and 0xF000) == 0x9000 -> {
                        val isLoad = ((hw1 ushr 11) and 1) == 1
                        val rt = (hw1 ushr 8) and 0x7
                        val imm = (hw1 and 0xFF) * 4
                        if (isLoad) {
                            regs[rt] = stackVals[imm] ?: SymVal.Unknown
                        } else {
                            stackVals[imm] = regs[rt]
                            (regs[rt] as? SymVal.Str)?.let { stackStrings[imm] = it.s }
                        }
                    }

                    // ADR Rd, label (0xA000) or ADD Rd, SP, #imm8*4 (0xA800)
                    (hw1 and 0xF000) == 0xA000 -> {
                        val fromSp = (hw1 and 0x0800) != 0
                        val rd = (hw1 ushr 8) and 0x7
                        val imm = (hw1 and 0xFF) * 4
                        if (fromSp) {
                            regs[rd] = SymVal.StackAddr(imm)
                        } else {
                            val addr = (((vaddr + 4L) and -4L) + imm) and 0xFFFFFFFFL
                            val str = elf.readCStringAtVaddr(addr)
                            regs[rd] = if (str != null) {
                                recentBlockString = str
                                SymVal.Str(str)
                            } else {
                                SymVal.Const(addr)
                            }
                        }
                    }
                }
                pos += 2
            }
        }

        val seen = HashSet<String>()
        return mappings
            .filter { seen.add("${it.id}:${it.name}:${it.staticSymbol}") }
            .sortedWith(compareBy<NumericIdMapping> { it.id ?: Int.MAX_VALUE }.thenBy { it.name })
    }

    private fun rnNotPc(hw1: Int): Boolean = (hw1 and 0xF) != 15

    /**
     * Handles zero-argument `registerItem<MapItem>()` / `registerItem<EmptyMapItem>()` where the
     * canonical item name and constructor ID are hardcoded inside `<SubCls>::<SubCls>()`.
     */
    private fun inspectZeroArgBlockOrItemCtor(elf: ElfBinary, subCls: String): Pair<String?, Int?>? {
        if (subCls.isEmpty()) return null
        val ctorSym = elf.symbols.firstOrNull {
            it.className == subCls &&
                it.memberName == subCls.substringAfterLast("::") &&
                it.demangledName.endsWith("()") &&
                it.type == "FUNC"
        } ?: return null
        val dec = ThumbArmDecompiler.decompileMethod(elf, ctorSym, "ctor_probe", maxBytesCap = 512L) ?: return null
        val str = dec.referencedStrings.firstOrNull { it.isNotEmpty() }
        val rawId = dec.intConstants.firstOrNull { it in 1..511 }
        return str to rawId
    }

    private fun attachStaticSymbolIfApplicable(
        valExpr: SymVal,
        symName: String?,
        targetVaddr: Long,
        mappings: MutableList<NumericIdMapping>,
        biomeIdByStaticVaddr: MutableMap<Long, Int>,
        mode: InitScanMode
    ) {
        if (valExpr is SymVal.PendingMappingRef && !symName.isNullOrEmpty()) {
            val idx = valExpr.index
            if (idx in mappings.indices) {
                val cur = mappings[idx]
                if (cur.staticSymbol == null) {
                    val updatedName = when {
                        mode == InitScanMode.BIOME && cur.name.startsWith("mutated_") ->
                            symName.substringAfterLast("::")
                        mode == InitScanMode.BLOCK_OR_ITEM && cur.name == cur.cppClass -> {
                            val tail = symName.substringAfterLast("::")
                            if (tail.length > 1 && tail.startsWith("m") && tail[1].isUpperCase()) {
                                tail.substring(1).replaceFirstChar { it.lowercase() }
                            } else {
                                tail
                            }
                        }
                        else -> cur.name
                    }
                    mappings[idx] = cur.copy(name = updatedName, staticSymbol = symName)
                }
                if (mode == InitScanMode.BIOME && cur.id != null) {
                    biomeIdByStaticVaddr[targetVaddr] = cur.id
                }
            }
        }
    }

    /**
     * Combines two ground-truth sources from `libminecraftpe.so`:
     * 1. All `<EntityClass>::getEntityTypeId() const` virtual methods (giving exact 32-bit EntityType
     *    bitmasks `rawConstructorId`, legacy network ID `raw & 0xFF`, and C++ class)
     * 2. `EntityTypeToString(EntityType)` (with TBB & TBH jump-table decoding) for canonical names
     */
    fun extractEntityTypeMappings(elf: ElfBinary): List<NumericIdMapping> {
        val byLegacyId = LinkedHashMap<Int, NumericIdMapping>()

        // Pass 1: Extract exact 32-bit EntityType bitmasks from `<Class>::getEntityTypeId() const`
        for (sym in elf.symbols) {
            if (sym.type != "FUNC" || sym.memberName != "getEntityTypeId") continue
            val cls = sym.className ?: continue
            if (cls == "Entity" || cls == "EntityClassTree") continue
            val returnedConsts = extractReturnedIntConstants(elf, sym)
            for (fullMask in returnedConsts) {
                val legacyId = fullMask and 0xFF
                if (legacyId !in 1..254) continue
                val canonicalName = KNOWN_01510_ENTITY_NAMES_BY_ID[legacyId] ?: cls
                byLegacyId.putIfAbsent(
                    legacyId,
                    NumericIdMapping(
                        id = legacyId,
                        rawConstructorId = fullMask,
                        name = canonicalName,
                        cppClass = cls,
                        staticSymbol = sym.demangledName,
                        callSiteHex = sym.virtualAddress.toHex32()
                    )
                )
            }
        }

        // Pass 2: Disassemble EntityTypeToString(EntityType) (including TBB and TBH jump tables)
        val sym = elf.symbols.firstOrNull {
            it.demangledName.startsWith("EntityTypeToString(") && it.type == "FUNC"
        }
        if (sym != null && sym.fileOffset != null) {
            val fileOff = sym.fileOffset
            val byteLimit = if (sym.size > 0) minOf(sym.size, 16384L) else 4096L
            val regs = LongArray(16) { Long.MIN_VALUE }
            val jumpTargetCaseId = HashMap<Long, Int>()
            var lastSubBase = 0
            var lastCmpImm: Int? = null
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
                        // TBB / TBH [Rn, Rm] jump table (0xFFE0 matches both TBB 0xF00X and TBH 0xF01X!)
                        (hw1 and 0xFFF0) == 0xE8D0 && (hw2 and 0xFFE0) == 0xF000 -> {
                            val isTbh = (hw2 and 0x0010) != 0
                            val rn = hw1 and 0xF
                            val tableStartVaddr = if (rn == 15) vaddr + 4L else regs[rn]
                            val tableOff = if (tableStartVaddr != Long.MIN_VALUE) elf.vaddrToFileOffset(tableStartVaddr) else null
                            val maxIdx = lastCmpImm ?: -1
                            val count = if (maxIdx in 0..256) maxIdx + 1 else 0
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

                        // SUB.W Rd, Rn, #imm or CMP.W Rn, #imm
                        (hw1 and 0xFBE0) == 0xF1A0 && (hw2 and 0x8000) == 0 -> {
                            val rd = (hw2 ushr 8) and 0xF
                            val imm = decodeThumbModifiedImm32(hw1, hw2)
                            if (rd == 15) {
                                lastCmpImm = imm
                            } else if (imm in 0..255) {
                                lastSubBase = imm
                            }
                        }

                        // B<cond>.W target (only record BEQ.W into jumpTargetCaseId, do NOT overwrite activeCaseId directly!)
                        (hw1 and 0xF800) == 0xF000 && (hw2 and 0xD000) == 0x8000 -> {
                            val cond = (hw1 ushr 6) and 0xF
                            if (cond == 0 && lastCmpImm != null && lastCmpImm in 1..254) {
                                val target = decodeCondBranchTarget(vaddr, hw1, hw2)
                                jumpTargetCaseId.putIfAbsent(target, lastCmpImm!!)
                            }
                        }

                        // ADD.W Rd, Rn, Rm
                        (hw1 and 0xFFE0) == 0xEB00 && (hw2 and 0x8000) == 0 -> {
                            val rn = hw1 and 0xF
                            val rd = (hw2 ushr 8) and 0xF
                            val rm = hw2 and 0xF
                            if (rd != 15 && regs[rn] != Long.MIN_VALUE && regs[rm] != Long.MIN_VALUE) {
                                val combined = (regs[rn] + regs[rm]) and 0xFFFFFFFFL
                                val cStr = elf.readCStringAtVaddr(combined)
                                if (cStr != null && cStr != "unknown") {
                                    recordEntityTypeString(byLegacyId, activeCaseId, cStr, vaddr)
                                } else {
                                    regs[rd] = combined
                                }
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
                        (hw1 and 0xFE00) == 0x1E00 -> {
                            val imm3 = (hw1 ushr 6) and 0x7
                            if (imm3 > 0) lastSubBase = imm3
                        }
                        (hw1 and 0xF800) == 0x3800 -> {
                            lastSubBase = hw1 and 0xFF
                        }
                        // CMP Rn, #imm8 (record in lastCmpImm only -- never clobber activeCaseId!)
                        (hw1 and 0xF800) == 0x2800 -> {
                            lastCmpImm = hw1 and 0xFF
                        }
                        // BEQ <target> (0xD0XX)
                        (hw1 and 0xFF00) == 0xD000 -> {
                            val imm8 = (hw1 and 0xFF).toByte().toInt()
                            val target = (vaddr + 4L) + imm8 * 2L
                            val cImm = lastCmpImm
                            if (cImm != null && cImm in 1..254) {
                                jumpTargetCaseId.putIfAbsent(target, cImm)
                            }
                        }
                        // LDR Rt, [PC, #imm8*4]
                        (hw1 and 0xF800) == 0x4800 -> {
                            val rt = (hw1 ushr 8) and 0x7
                            val litVaddr = ((vaddr + 4L) and -4L) + (hw1 and 0xFF) * 4L
                            elf.vaddrToFileOffset(litVaddr)?.let { litOff ->
                                if (litOff + 4 <= elf.fileSize) regs[rt] = elf.u32(litOff)
                            }
                        }
                        // ADDS Rd, Rn, Rm (0x1800)
                        (hw1 and 0xFE00) == 0x1800 -> {
                            val rm = (hw1 ushr 6) and 0x7
                            val rn = (hw1 ushr 3) and 0x7
                            val rd = hw1 and 0x7
                            if (regs[rn] != Long.MIN_VALUE && regs[rm] != Long.MIN_VALUE) {
                                val combined = (regs[rn] + regs[rm]) and 0xFFFFFFFFL
                                val cStr = elf.readCStringAtVaddr(combined)
                                if (cStr != null && cStr != "unknown") {
                                    recordEntityTypeString(byLegacyId, activeCaseId, cStr, vaddr)
                                } else {
                                    regs[rd] = combined
                                }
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
                                        recordEntityTypeString(byLegacyId, activeCaseId, cStr, vaddr)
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
        }

        return byLegacyId.values
            .sortedWith(compareBy<NumericIdMapping> { it.id ?: Int.MAX_VALUE }.thenBy { it.name })
    }

    private fun recordEntityTypeString(
        byLegacyId: MutableMap<Int, NumericIdMapping>,
        activeCaseId: Int?,
        cStr: String,
        vaddr: Long
    ) {
        val knownId = KNOWN_01510_ENTITY_IDS[cStr]
        val resolvedId = when {
            activeCaseId != null && activeCaseId in 10..127 -> activeCaseId
            knownId != null -> knownId
            else -> activeCaseId
        } ?: return

        val existing = byLegacyId[resolvedId]
        if (existing != null) {
            byLegacyId[resolvedId] = existing.copy(name = cStr)
        } else {
            byLegacyId[resolvedId] = NumericIdMapping(
                id = resolvedId,
                rawConstructorId = resolvedId,
                name = cStr,
                cppClass = cStr,
                staticSymbol = null,
                callSiteHex = vaddr.toHex32()
            )
        }
    }

    private fun extractReturnedIntConstants(elf: ElfBinary, sym: ElfSymbol): List<Int> {
        val fileOff = sym.fileOffset ?: return emptyList()
        if (!sym.isThumb || elf.is64Bit) return emptyList()
        val limit = if (sym.size > 0) minOf(sym.size, 256L) else 32L
        val out = LinkedHashSet<Int>()
        val regs = IntArray(8) { Int.MIN_VALUE }
        var pos = 0L
        while (pos + 2 <= limit && fileOff + pos + 2 <= elf.fileSize) {
            val hw1 = elf.u16(fileOff + pos)
            val is32 = (hw1 and 0xF800) >= 0xE800
            if (is32) {
                if (pos + 4 > limit || fileOff + pos + 4 > elf.fileSize) break
                val hw2 = elf.u16(fileOff + pos + 2)
                when {
                    (hw1 and 0xFBF0) == 0xF240 && (hw2 and 0x8000) == 0 -> {
                        val rd = (hw2 ushr 8) and 0xF
                        val v = decodeMovImm16(hw1, hw2)
                        if (rd in 0..7) regs[rd] = v
                        if (rd == 0) out.add(v)
                    }
                    (hw1 and 0xFBF0) == 0xF2C0 && (hw2 and 0x8000) == 0 -> {
                        val rd = (hw2 ushr 8) and 0xF
                        val hi = decodeMovImm16(hw1, hw2)
                        if (rd in 0..7) {
                            val lo = if (regs[rd] != Int.MIN_VALUE) (regs[rd] and 0xFFFF) else 0
                            val full = lo or (hi shl 16)
                            if (rd == 0) out.remove(lo)
                            regs[rd] = full
                            if (rd == 0) out.add(full)
                        }
                    }
                    ((hw1 and 0xFBEF) == 0xF04F || (hw1 and 0xFBEF) == 0xF06F) && (hw2 and 0x8000) == 0 -> {
                        val isMvn = (hw1 and 0x0020) != 0
                        val rd = (hw2 ushr 8) and 0xF
                        val raw = decodeThumbModifiedImm32(hw1, hw2)
                        val v = if (isMvn) raw.inv() else raw
                        if (rd in 0..7) regs[rd] = v
                        if (rd == 0) out.add(v)
                    }
                }
                pos += 4
            } else {
                if ((hw1 and 0xF800) == 0x2000) {
                    val rd = (hw1 ushr 8) and 0x7
                    val v = hw1 and 0xFF
                    regs[rd] = v
                    if (rd == 0) out.add(v)
                }
                pos += 2
            }
        }
        return out.toList()
    }

    /**
     * Scans Entity, Mob, Player, and all entity subclass `_init()`, `_defineEntityData()`, constructors,
     * and methods for:
     * 1. `SynchedEntityData::define<T>(keyId, ...)`
     * 2. Inlined `SynchedEntityData::_resizeToContain(keyId)` + `DataItem2<T>` vtable initialization
     * 3. Typed getters `SynchedEntityData::getInt8/getShort/getInt/getFloat/getString/getItemInstance/getPos/getInt64(keyId)`
     *    recording the calling entity method as semantic context (`initialValueHint`).
     */
    fun extractEntityMetadataDefinitions(elf: ElfBinary): List<EntityMetadataDefinition> {
        val targetFuncs = elf.symbols.filter { sym ->
            if (sym.type != "FUNC" || !sym.isThumb) return@filter false
            val cls = sym.className ?: return@filter false
            if (cls == "SynchedEntityData") return@filter false
            sym.category == "entity" ||
                cls == "LocalPlayer" || cls == "RemotePlayer" || cls == "ServerPlayer" ||
                KNOWN_01510_ENTITY_IDS.containsKey(cls) ||
                cls.endsWith("Mob") || cls.endsWith("Monster") || cls.endsWith("Animal") ||
                cls == "Arrow" || cls == "Fireball" || cls == "FishingHook" ||
                cls == "Boat" || cls == "Minecart" || cls == "PrimedTnt" ||
                cls == "FallingBlock" || cls == "Painting" || cls == "HangingEntity" ||
                cls == "Villager" || cls == "Creeper" || cls == "Horse" || cls == "Slime" ||
                cls == "Wolf" || cls == "EnderMan" || cls == "Sheep" || cls == "Pig" ||
                cls == "Bat" || cls == "Chicken" || cls == "Cow" || cls == "Rabbit" ||
                cls == "Ocelot" || cls == "Squid" || cls == "IronGolem" || cls == "SnowGolem" ||
                cls == "Ghast" || cls == "Blaze" || cls == "Witch" || cls == "Skeleton" ||
                cls == "Zombie" || cls == "Spider"
        }

        // Key: (ownerClass, keyId) -> merged EntityMetadataDefinition
        val merged = LinkedHashMap<String, EntityMetadataDefinition>()

        fun recordMeta(owner: String, keyId: Int, dtype: String, hint: String?, callHex: String) {
            if (keyId !in 0..126) return
            val mapKey = "$owner:$keyId"
            val prev = merged[mapKey]
            if (prev == null) {
                merged[mapKey] = EntityMetadataDefinition(
                    ownerClass = owner,
                    keyId = keyId,
                    dataType = dtype,
                    initialValueHint = hint,
                    callSiteHex = callHex
                )
            } else {
                val bestType = if (prev.dataType == "unknown" && dtype != "unknown") dtype else prev.dataType
                val bestHint = when {
                    prev.initialValueHint == null -> hint
                    hint != null && !prev.initialValueHint.contains(hint) && prev.initialValueHint.length < 120 ->
                        "${prev.initialValueHint}; $hint"
                    else -> prev.initialValueHint
                }
                merged[mapKey] = prev.copy(dataType = bestType, initialValueHint = bestHint)
            }
        }

        for (sym in targetFuncs) {
            val fileOff = sym.fileOffset ?: continue
            val limit = if (sym.size > 0) minOf(sym.size, 8192L) else 2048L
            val ownerCls = sym.className ?: "Entity"
            val callerShort = "${ownerCls}::${sym.memberName ?: "fn"}"

            val regs = LongArray(16) { Long.MIN_VALUE }
            var recentDataItemType: String? = null
            var pendingResizeKeyId: Int? = null
            var pendingResizeCallHex: String? = null

            fun notePossibleDataItemSym(addr: Long) {
                val gotSym = elf.resolveSymbolAtVaddrOrGot(addr)
                    ?: elf.resolveSymbolAtVaddrOrGot((addr - 8L) and 0xFFFFFFFFL)
                    ?: return
                val m = gotSym.mangledName
                val dtype = when {
                    m.startsWith("_ZTV9DataItem2IaE") -> "Byte (0)"
                    m.startsWith("_ZTV9DataItem2IsE") -> "Short (1)"
                    m.startsWith("_ZTV9DataItem2IiE") -> "Int (2)"
                    m.startsWith("_ZTV9DataItem2IfE") -> "Float (3)"
                    m.startsWith("_ZTV9DataItem2ISsE") -> "String (4)"
                    m.startsWith("_ZTV9DataItem2I12ItemInstanceE") -> "ItemInstance (5)"
                    m.startsWith("_ZTV9DataItem2I8BlockPosE") -> "BlockPos (6)"
                    m.startsWith("_ZTV9DataItem2IxE") -> "Int64 (7)"
                    else -> null
                }
                if (dtype != null) {
                    recentDataItemType = dtype
                    if (pendingResizeKeyId != null) {
                        recordMeta(ownerCls, pendingResizeKeyId!!, dtype, "defined in $callerShort", pendingResizeCallHex ?: sym.virtualAddress.toHex32())
                        pendingResizeKeyId = null
                    }
                }
            }

            var pos = 0L
            while (pos + 2 <= limit && fileOff + pos + 2 <= elf.fileSize) {
                val vaddr = sym.virtualAddress + pos
                val hw1 = elf.u16(fileOff + pos)
                val is32 = (hw1 and 0xF800) >= 0xE800
                if (is32) {
                    if (pos + 4 > limit || fileOff + pos + 4 > elf.fileSize) break
                    val hw2 = elf.u16(fileOff + pos + 2)
                    when {
                        (hw1 and 0xF800) == 0xF000 && (hw2 and 0x8000) != 0 -> {
                            val opBits = hw2 and 0xD000
                            if (opBits == 0xD000 || opBits == 0xC000) {
                                val target = decodeBranchTarget(vaddr, hw1, hw2, opBits == 0xC000)
                                val callee = elf.resolveSymbolAtVaddrOrGot(target)
                                if (callee != null) {
                                    val cCls = callee.className
                                    val cMem = callee.memberName ?: ""
                                    val keyArg = if (regs[1] != Long.MIN_VALUE) regs[1].toInt() else Int.MIN_VALUE
                                    if (callee.demangledName.contains("SynchedEntityData::define<")) {
                                        val rawT = callee.demangledName.substringAfter("define<").substringBefore(">(")
                                        val dtype = mapCppTypeToDataItemType(rawT)
                                        recordMeta(ownerCls, keyArg, dtype, "defined in $callerShort", vaddr.toHex32())
                                    } else if (cCls == "SynchedEntityData" && cMem == "_resizeToContain") {
                                        if (keyArg in 0..126) {
                                            if (recentDataItemType != null) {
                                                recordMeta(ownerCls, keyArg, recentDataItemType!!, "defined in $callerShort", vaddr.toHex32())
                                                recentDataItemType = null
                                            } else {
                                                pendingResizeKeyId = keyArg
                                                pendingResizeCallHex = vaddr.toHex32()
                                            }
                                        }
                                    } else if (cCls == "SynchedEntityData") {
                                        val getterType = when (cMem) {
                                            "getInt8" -> "Byte (0)"
                                            "getShort" -> "Short (1)"
                                            "getInt" -> "Int (2)"
                                            "getFloat" -> "Float (3)"
                                            "getString" -> "String (4)"
                                            "getItemInstance" -> "ItemInstance (5)"
                                            "getPos" -> "BlockPos (6)"
                                            "getInt64" -> "Int64 (7)"
                                            else -> null
                                        }
                                        if (getterType != null) {
                                            recordMeta(ownerCls, keyArg, getterType, "read in $callerShort", vaddr.toHex32())
                                        }
                                    }
                                }
                                regs[0] = Long.MIN_VALUE
                                regs[1] = Long.MIN_VALUE
                                regs[2] = Long.MIN_VALUE
                                regs[3] = Long.MIN_VALUE
                            }
                        }
                        (hw1 and 0xFBF0) == 0xF240 && (hw2 and 0x8000) == 0 -> {
                            val rd = (hw2 ushr 8) and 0xF
                            regs[rd] = decodeMovImm16(hw1, hw2).toLong()
                        }
                        ((hw1 and 0xFBEF) == 0xF04F || (hw1 and 0xFBEF) == 0xF06F) && (hw2 and 0x8000) == 0 -> {
                            val isMvn = (hw1 and 0x0020) != 0
                            val rd = (hw2 ushr 8) and 0xF
                            val raw = decodeThumbModifiedImm32(hw1, hw2)
                            regs[rd] = (if (isMvn) raw.inv() else raw).toLong()
                        }
                        (hw1 and 0xFF7F) == 0xF85F -> {
                            val rt = (hw2 ushr 12) and 0xF
                            val add = (hw1 and 0x0080) != 0
                            val imm12 = hw2 and 0xFFF
                            val litVaddr = ((vaddr + 4L) and -4L) + (if (add) imm12 else -imm12)
                            elf.vaddrToFileOffset(litVaddr)?.let { off ->
                                if (off + 4 <= elf.fileSize) regs[rt] = elf.u32(off)
                            }
                        }
                        (hw1 and 0xFFE0) == 0xEB00 && (hw2 and 0x8000) == 0 -> {
                            val rn = hw1 and 0xF
                            val rd = (hw2 ushr 8) and 0xF
                            val rm = hw2 and 0xF
                            if (rd in 0..14 && regs[rn] != Long.MIN_VALUE && regs[rm] != Long.MIN_VALUE) {
                                val combined = (regs[rn] + regs[rm]) and 0xFFFFFFFFL
                                regs[rd] = combined
                                notePossibleDataItemSym(combined)
                            }
                        }
                        (hw1 and 0xFFF0) == 0xF850 && rnNotPc(hw1) -> {
                            val rn = hw1 and 0xF
                            val rt = (hw2 ushr 12) and 0xF
                            if ((hw2 and 0x0800) == 0) {
                                val rm = hw2 and 0xF
                                val shift = (hw2 ushr 4) and 0x3
                                if (regs[rn] != Long.MIN_VALUE && regs[rm] != Long.MIN_VALUE) {
                                    notePossibleDataItemSym((regs[rn] + (regs[rm] shl shift)) and 0xFFFFFFFFL)
                                }
                            }
                            regs[rt] = Long.MIN_VALUE
                        }
                        (hw1 and 0xFFF0) == 0xF8D0 -> {
                            val rn = hw1 and 0xF
                            val rt = (hw2 ushr 12) and 0xF
                            val imm12 = hw2 and 0xFFF
                            if (regs[rn] != Long.MIN_VALUE) {
                                val slotAddr = (regs[rn] + imm12) and 0xFFFFFFFFL
                                notePossibleDataItemSym(slotAddr)
                            }
                            regs[rt] = Long.MIN_VALUE
                        }
                    }
                    pos += 4
                } else {
                    when {
                        (hw1 and 0xF800) == 0x0000 -> {
                            val imm5 = (hw1 ushr 6) and 0x1F
                            val rm = (hw1 ushr 3) and 0x7
                            val rd = hw1 and 0x7
                            if (imm5 == 0) regs[rd] = regs[rm]
                        }
                        (hw1 and 0xF800) == 0x2000 -> {
                            val rd = (hw1 ushr 8) and 0x7
                            regs[rd] = (hw1 and 0xFF).toLong()
                        }
                        (hw1 and 0xFF00) == 0x4600 -> {
                            val rd = ((hw1 ushr 4) and 0x8) or (hw1 and 0x7)
                            val rm = (hw1 ushr 3) and 0xF
                            if (rd in 0..14) regs[rd] = regs[rm]
                        }
                        (hw1 and 0xF800) == 0x4800 -> {
                            val rt = (hw1 ushr 8) and 0x7
                            val litVaddr = ((vaddr + 4L) and -4L) + (hw1 and 0xFF) * 4L
                            elf.vaddrToFileOffset(litVaddr)?.let { off ->
                                if (off + 4 <= elf.fileSize) regs[rt] = elf.u32(off)
                            }
                        }
                        (hw1 and 0xFF00) == 0x4400 -> {
                            val rd = ((hw1 ushr 4) and 0x8) or (hw1 and 0x7)
                            val rm = (hw1 ushr 3) and 0xF
                            if (rd in 0..14 && regs[rd] != Long.MIN_VALUE) {
                                val rhs = if (rm == 15) (vaddr + 4L) else regs[rm]
                                if (rhs != Long.MIN_VALUE) {
                                    val combined = (regs[rd] + rhs) and 0xFFFFFFFFL
                                    regs[rd] = combined
                                    notePossibleDataItemSym(combined)
                                }
                            }
                        }
                        (hw1 and 0xF800) == 0x6800 -> {
                            val imm = ((hw1 ushr 6) and 0x1F) * 4
                            val rn = (hw1 ushr 3) and 0x7
                            val rd = hw1 and 0x7
                            if (regs[rn] != Long.MIN_VALUE) {
                                notePossibleDataItemSym((regs[rn] + imm) and 0xFFFFFFFFL)
                            }
                            regs[rd] = Long.MIN_VALUE
                        }
                        (hw1 and 0xFE00) == 0x5800 -> {
                            val rm = (hw1 ushr 6) and 0x7
                            val rn = (hw1 ushr 3) and 0x7
                            val rd = hw1 and 0x7
                            if (regs[rn] != Long.MIN_VALUE && regs[rm] != Long.MIN_VALUE) {
                                notePossibleDataItemSym((regs[rn] + regs[rm]) and 0xFFFFFFFFL)
                            }
                            regs[rd] = Long.MIN_VALUE
                        }
                    }
                    pos += 2
                }
            }
            if (pendingResizeKeyId != null) {
                recordMeta(ownerCls, pendingResizeKeyId!!, recentDataItemType ?: "unknown", "defined in $callerShort", pendingResizeCallHex ?: sym.virtualAddress.toHex32())
            }
        }

        return merged.values
            .sortedWith(compareBy<EntityMetadataDefinition> { it.keyId }.thenBy { it.ownerClass })
    }

    private fun mapCppTypeToDataItemType(rawT: String): String = when (rawT.trim()) {
        "signed char", "char", "unsigned char" -> "Byte (0)"
        "short", "unsigned short" -> "Short (1)"
        "int", "unsigned int" -> "Int (2)"
        "float" -> "Float (3)"
        "std::string" -> "String (4)"
        "ItemInstance" -> "ItemInstance (5)"
        "BlockPos" -> "BlockPos (6)"
        "long long", "EntityUniqueID" -> "Int64 (7)"
        else -> rawT
    }

    /**
     * Decompiles all matching methods for a subsystem (e.g. Block/Chunk, Inventory/Item, Movement/Physics).
     */
    fun decompileSubsystemMethods(
        elf: ElfBinary,
        roleLabel: String,
        predicate: (ElfSymbol) -> Boolean,
        maxMethods: Int = 96,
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
        "TripodCamera" to 62,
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
        "ThrownEnderpearl" to 87,
        "LeashFenceKnotEntity" to 88,
        "LeashKnot" to 88,
        "Boat" to 90,
        "LightningBolt" to 93,
        "SmallFireball" to 94,
        "AreaEffectCloud" to 95,
        "MinecartHopper" to 96,
        "MinecartTNT" to 97,
        "MinecartChest" to 98
    )

    private val KNOWN_01510_ENTITY_NAMES_BY_ID: Map<Int, String> = buildMap {
        for ((name, id) in KNOWN_01510_ENTITY_IDS) {
            putIfAbsent(id, name)
        }
    }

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
