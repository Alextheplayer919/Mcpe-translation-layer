package io.mcpe.extractor.core

import java.io.Closeable
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel

/**
 * Memory-mapped ELF32 & ELF64 reader with virtual-address translation, symbol table
 * extraction, C++ demangling, R_ARM_* / R_AARCH64_* relocation resolution, PLT stub
 * target decoding, and .rodata C-string extraction.
 */
class ElfBinary(file: File) : Closeable {

    private val raf = RandomAccessFile(file, "r")
    private val channel: FileChannel = raf.channel
    val fileSize: Long = channel.size()
    private val buf: ByteBuffer = channel.map(FileChannel.MapMode.READ_ONLY, 0, fileSize)

    val is64Bit: Boolean
    val isLittleEndian: Boolean
    val headerSummary: ElfHeaderSummary
    val programHeaders: List<ElfProgramHeader>
    val sections: List<ElfSectionInfo>
    val symbols: List<ElfSymbol>

    /** Maps virtual address (cleared of Thumb bit) -> ElfSymbol */
    val symbolByVaddr: Map<Long, ElfSymbol>

    /** Maps mangled name -> ElfSymbol */
    val symbolByName: Map<String, ElfSymbol>

    /** Maps relocated virtual address (e.g. GOT slot or vtable entry) -> target symbol or address */
    val relocationSymbolByVaddr: Map<Long, ElfSymbol>
    val relocationTargetAddrByVaddr: Map<Long, Long>

    /** Maps PLT entry virtual address (cleared of Thumb bit) -> imported/exported ElfSymbol */
    val pltTargetByVaddr: Map<Long, ElfSymbol>

    /** Virtual address of _GLOBAL_OFFSET_TABLE_ (.got / .got.plt) if present */
    val gotBaseVaddr: Long?

    companion object {
        const val EM_ARM = 40
        const val EM_AARCH64 = 183
        const val EM_386 = 3
        const val EM_X86_64 = 62

        private const val PT_LOAD = 1
        private const val PT_DYNAMIC = 2

        private const val SHT_SYMTAB = 2
        private const val SHT_STRTAB = 3
        private const val SHT_RELA = 4
        private const val SHT_DYNAMIC = 6
        private const val SHT_REL = 9
        private const val SHT_DYNSYM = 11

        // ARM32 relocations
        private const val R_ARM_ABS32 = 2
        private const val R_ARM_GLOB_DAT = 21
        private const val R_ARM_JUMP_SLOT = 22
        private const val R_ARM_RELATIVE = 23

        // AArch64 relocations
        private const val R_AARCH64_ABS64 = 257
        private const val R_AARCH64_GLOB_DAT = 1025
        private const val R_AARCH64_JUMP_SLOTS = 1026
        private const val R_AARCH64_RELATIVE = 1027
    }

    init {
        require(fileSize >= 52) { "File is too small to be a valid ELF binary ($fileSize bytes)" }
        require(
            u8(0) == 0x7F && u8(1) == 'E'.code && u8(2) == 'L'.code && u8(3) == 'F'.code
        ) { "Invalid ELF magic header" }

        val eiClass = u8(4)
        is64Bit = when (eiClass) {
            1 -> false
            2 -> true
            else -> throw IllegalArgumentException("Unsupported ELF class: $eiClass")
        }

        val eiData = u8(5)
        isLittleEndian = when (eiData) {
            1 -> true
            2 -> false
            else -> throw IllegalArgumentException("Unsupported ELF endianness: $eiData")
        }
        buf.order(if (isLittleEndian) ByteOrder.LITTLE_ENDIAN else ByteOrder.BIG_ENDIAN)

        val machine = u16(18)
        val entryPoint = if (is64Bit) i64(24) else u32(24)
        val phOff = if (is64Bit) i64(32) else u32(28)
        val shOff = if (is64Bit) i64(40) else u32(32)
        val phEntSize = u16(if (is64Bit) 54 else 42)
        val phNum = u16(if (is64Bit) 56 else 44)
        val shEntSize = u16(if (is64Bit) 58 else 46)
        val shNum = u16(if (is64Bit) 60 else 48)
        val shStrNdx = u16(if (is64Bit) 62 else 50)

        // Parse Program Headers
        val phList = ArrayList<ElfProgramHeader>(phNum)
        if (phOff > 0 && phEntSize > 0) {
            for (i in 0 until phNum) {
                val base = phOff + i.toLong() * phEntSize
                if (base + phEntSize > fileSize) break
                if (!is64Bit) {
                    phList.add(
                        ElfProgramHeader(
                            type = i32(base),
                            fileOffset = u32(base + 4),
                            virtualAddress = u32(base + 8),
                            fileSize = u32(base + 16),
                            memSize = u32(base + 20),
                            flags = i32(base + 24),
                            align = u32(base + 28)
                        )
                    )
                } else {
                    phList.add(
                        ElfProgramHeader(
                            type = i32(base),
                            flags = i32(base + 4),
                            fileOffset = i64(base + 8),
                            virtualAddress = i64(base + 16),
                            fileSize = i64(base + 32),
                            memSize = i64(base + 40),
                            align = i64(base + 48)
                        )
                    )
                }
            }
        }
        programHeaders = phList

        // Parse Section Headers
        val rawSections = ArrayList<RawSection>(shNum)
        if (shOff > 0 && shEntSize > 0) {
            for (i in 0 until shNum) {
                val base = shOff + i.toLong() * shEntSize
                if (base + shEntSize > fileSize) break
                if (!is64Bit) {
                    rawSections.add(
                        RawSection(
                            index = i,
                            nameOff = i32(base),
                            type = i32(base + 4),
                            flags = u32(base + 8),
                            addr = u32(base + 12),
                            offset = u32(base + 16),
                            size = u32(base + 20),
                            link = i32(base + 24),
                            entSize = u32(base + 36)
                        )
                    )
                } else {
                    rawSections.add(
                        RawSection(
                            index = i,
                            nameOff = i32(base),
                            type = i32(base + 4),
                            flags = i64(base + 8),
                            addr = i64(base + 16),
                            offset = i64(base + 24),
                            size = i64(base + 32),
                            link = i32(base + 40),
                            entSize = i64(base + 56)
                        )
                    )
                }
            }
        }

        val shStrSection = rawSections.getOrNull(shStrNdx)
        sections = rawSections.map { rs ->
            val secName = if (shStrSection != null && rs.nameOff >= 0) {
                readNullTerminatedAscii(shStrSection.offset + rs.nameOff, 128)
            } else {
                ""
            }
            ElfSectionInfo(
                index = rs.index,
                name = secName,
                type = rs.type,
                typeName = sectionTypeName(rs.type),
                virtualAddress = rs.addr,
                fileOffset = rs.offset,
                size = rs.size,
                entrySize = rs.entSize,
                flags = rs.flags
            )
        }

        // Parse Dynamic Table (DT_NEEDED & DT_SONAME)
        val (neededLibs, soName) = parseDynamicInfo(rawSections)

        val (machineName, abiName) = when (machine) {
            EM_ARM -> "ARM (32-bit)" to "armeabi-v7a"
            EM_AARCH64 -> "AArch64 (64-bit)" to "arm64-v8a"
            EM_386 -> "Intel 80386" to "x86"
            EM_X86_64 -> "AMD x86-64" to "x86_64"
            else -> "Unknown ($machine)" to "unknown"
        }

        headerSummary = ElfHeaderSummary(
            is64Bit = is64Bit,
            endianness = if (isLittleEndian) "Little Endian" else "Big Endian",
            machine = machine,
            machineName = machineName,
            abiName = abiName,
            entryPoint = entryPoint,
            sectionCount = sections.size,
            programHeaderCount = programHeaders.size,
            neededSharedLibraries = neededLibs,
            soName = soName
        )

        // Parse Symbol Tables (.dynsym and .symtab if present)
        val dynsymList = ArrayList<ElfSymbol>()
        val allSymbols = ArrayList<ElfSymbol>()
        val seenMangledAtAddr = HashSet<String>()

        for (rs in rawSections) {
            if (rs.type != SHT_DYNSYM && rs.type != SHT_SYMTAB) continue
            val strSec = rawSections.getOrNull(rs.link) ?: continue
            val parsed = parseSymbolSection(rs, strSec, machine)
            if (rs.type == SHT_DYNSYM) {
                dynsymList.addAll(parsed)
            }
            for (sym in parsed) {
                if (sym.mangledName.isEmpty()) continue
                val dedupKey = "${sym.mangledName}@${sym.rawValue}"
                if (seenMangledAtAddr.add(dedupKey)) {
                    allSymbols.add(sym)
                }
            }
        }
        symbols = allSymbols

        val byVaddr = HashMap<Long, ElfSymbol>(allSymbols.size)
        val byName = HashMap<String, ElfSymbol>(allSymbols.size)
        for (sym in allSymbols) {
            byName.putIfAbsent(sym.mangledName, sym)
            if (sym.virtualAddress != 0L && sym.sectionIndex != 0) {
                // Prefer function/object symbols over internal labels like $t / $d / $a
                if (!sym.mangledName.startsWith("$")) {
                    byVaddr.putIfAbsent(sym.virtualAddress, sym)
                }
            }
        }
        symbolByVaddr = byVaddr
        symbolByName = byName

        gotBaseVaddr = byName["_GLOBAL_OFFSET_TABLE_"]?.virtualAddress
            ?: sections.firstOrNull { it.name == ".got" }?.virtualAddress
            ?: sections.firstOrNull { it.name == ".got.plt" }?.virtualAddress

        // Parse Relocations (.rel.dyn, .rel.plt, .rela.dyn, .rela.plt)
        val relSymMap = HashMap<Long, ElfSymbol>()
        val relAddrMap = HashMap<Long, Long>()
        parseRelocations(rawSections, dynsymList, relSymMap, relAddrMap)
        relocationSymbolByVaddr = relSymMap
        relocationTargetAddrByVaddr = relAddrMap

        // Decode .plt stubs -> GOT slot -> ElfSymbol so BL <plt_entry> resolves cleanly!
        pltTargetByVaddr = decodePltStubs(machine, relSymMap)
    }

    private data class RawSection(
        val index: Int,
        val nameOff: Int,
        val type: Int,
        val flags: Long,
        val addr: Long,
        val offset: Long,
        val size: Long,
        val link: Int,
        val entSize: Long
    )

    private fun parseDynamicInfo(rawSections: List<RawSection>): Pair<List<String>, String?> {
        val neededOffsets = ArrayList<Long>()
        var soNameOff: Long? = null
        var dynStrAddr: Long? = null

        val dynSection = rawSections.firstOrNull { it.type == SHT_DYNAMIC }
        val linkedStrSec = dynSection?.let { rawSections.getOrNull(it.link) }

        val dynOff: Long
        val dynSize: Long
        if (dynSection != null) {
            dynOff = dynSection.offset
            dynSize = dynSection.size
        } else {
            val phDyn = programHeaders.firstOrNull { it.type == PT_DYNAMIC }
                ?: return emptyList<String>() to null
            dynOff = phDyn.fileOffset
            dynSize = phDyn.fileSize
        }

        val step = if (is64Bit) 16L else 8L
        var p = dynOff
        while (p + step <= dynOff + dynSize && p + step <= fileSize) {
            val tag = if (is64Bit) i64(p) else i32(p).toLong()
            val v = if (is64Bit) i64(p + 8) else u32(p + 4)
            if (tag == 0L) break // DT_NULL
            when (tag) {
                1L -> neededOffsets.add(v) // DT_NEEDED
                5L -> dynStrAddr = v       // DT_STRTAB
                14L -> soNameOff = v       // DT_SONAME
            }
            p += step
        }

        val strFileBase = linkedStrSec?.offset ?: dynStrAddr?.let { vaddrToFileOffset(it) }
        if (strFileBase == null) return emptyList<String>() to null

        val needed = neededOffsets.mapNotNull { off ->
            val s = readNullTerminatedAscii(strFileBase + off, 256)
            s.ifEmpty { null }
        }
        val soName = soNameOff?.let { off ->
            readNullTerminatedAscii(strFileBase + off, 256).ifEmpty { null }
        }
        return needed to soName
    }

    private fun parseSymbolSection(
        symSec: RawSection,
        strSec: RawSection,
        machine: Int
    ): List<ElfSymbol> {
        val entSize = when {
            symSec.entSize > 0 -> symSec.entSize
            is64Bit -> 24L
            else -> 16L
        }
        val count = (symSec.size / entSize).toInt()
        val list = ArrayList<ElfSymbol>(maxOf(0, count))
        for (i in 0 until count) {
            val base = symSec.offset + i.toLong() * entSize
            if (base + entSize > fileSize) break

            val stName: Long
            val stValue: Long
            val stSize: Long
            val stInfo: Int
            val stShndx: Int

            if (!is64Bit) {
                stName = u32(base)
                stValue = u32(base + 4)
                stSize = u32(base + 8)
                stInfo = u8(base + 12)
                stShndx = u16(base + 14)
            } else {
                stName = u32(base)
                stInfo = u8(base + 4)
                stShndx = u16(base + 6)
                stValue = i64(base + 8)
                stSize = i64(base + 16)
            }

            val mangled = if (stName > 0 && strSec.offset + stName < fileSize) {
                readNullTerminatedAscii(strSec.offset + stName, 2048)
            } else {
                ""
            }

            val bindCode = stInfo ushr 4
            val typeCode = stInfo and 0xF
            val isArmFunc = (machine == EM_ARM) && (typeCode == 2 || (stValue and 1L) == 1L)
            val isThumb = isArmFunc && ((stValue and 1L) == 1L)
            val cleanVaddr = if (machine == EM_ARM && typeCode == 2) {
                stValue and -2L
            } else if (machine == EM_ARM && isThumb) {
                stValue and -2L
            } else {
                stValue
            }
            val fileOff = if (cleanVaddr != 0L && stShndx != 0) vaddrToFileOffset(cleanVaddr) else null

            val demangled = if (mangled.isNotEmpty()) {
                ItaniumDemangler.demangle(mangled)
            } else {
                ItaniumDemangler.DemangledInfo("", null, null)
            }

            list.add(
                ElfSymbol(
                    index = i,
                    mangledName = mangled,
                    demangledName = demangled.fullSignature,
                    rawValue = stValue,
                    virtualAddress = cleanVaddr,
                    fileOffset = fileOff,
                    size = stSize,
                    isThumb = isThumb,
                    bind = bindName(bindCode),
                    type = symTypeName(typeCode),
                    sectionIndex = stShndx,
                    className = demangled.className,
                    memberName = demangled.memberName,
                    category = categorizeSymbol(mangled, demangled.className, demangled.memberName)
                )
            )
        }
        return list
    }

    private fun parseRelocations(
        rawSections: List<RawSection>,
        dynsym: List<ElfSymbol>,
        outSymMap: MutableMap<Long, ElfSymbol>,
        outAddrMap: MutableMap<Long, Long>
    ) {
        for (rs in rawSections) {
            if (rs.type != SHT_REL && rs.type != SHT_RELA) continue
            val isRela = rs.type == SHT_RELA
            val entSize = when {
                rs.entSize > 0 -> rs.entSize
                is64Bit -> if (isRela) 24L else 16L
                else -> if (isRela) 12L else 8L
            }
            val count = (rs.size / entSize).toInt()
            for (i in 0 until count) {
                val base = rs.offset + i.toLong() * entSize
                if (base + entSize > fileSize) break

                val rOffset: Long
                val symIdx: Int
                val rType: Int
                val addend: Long

                if (!is64Bit) {
                    rOffset = u32(base)
                    val rInfo = u32(base + 4)
                    symIdx = (rInfo ushr 8).toInt()
                    rType = (rInfo and 0xFFL).toInt()
                    addend = if (isRela) i32(base + 8).toLong() else 0L
                } else {
                    rOffset = i64(base)
                    val rInfo = i64(base + 8)
                    symIdx = (rInfo ushr 32).toInt()
                    rType = (rInfo and 0xFFFFFFFFL).toInt()
                    addend = if (isRela) i64(base + 16) else 0L
                }

                when (rType) {
                    R_ARM_JUMP_SLOT, R_ARM_GLOB_DAT, R_ARM_ABS32,
                    R_AARCH64_JUMP_SLOTS, R_AARCH64_GLOB_DAT, R_AARCH64_ABS64 -> {
                        val sym = dynsym.getOrNull(symIdx)
                        if (sym != null && sym.mangledName.isNotEmpty()) {
                            if (addend == 0L || !isRela) {
                                outSymMap[rOffset] = sym
                            }
                            if (sym.rawValue != 0L) {
                                outAddrMap[rOffset] = sym.rawValue + addend
                            }
                        }
                    }
                    R_ARM_RELATIVE -> {
                        val implicitAddend = vaddrToFileOffset(rOffset)?.let {
                            if (it + 4 <= fileSize) u32(it) else 0L
                        } ?: 0L
                        outAddrMap[rOffset] = implicitAddend
                    }
                    R_AARCH64_RELATIVE -> {
                        outAddrMap[rOffset] = addend
                    }
                }
            }
        }
    }

    /**
     * Decodes ARM32 and AArch64 .plt stubs to resolve `BL <plt_stub>` calls back to their
     * actual C++ or libc symbols (e.g. BinaryStream::writeUnsignedVarInt).
     */
    private fun decodePltStubs(
        machine: Int,
        relSymMap: Map<Long, ElfSymbol>
    ): Map<Long, ElfSymbol> {
        val pltMap = HashMap<Long, ElfSymbol>()
        val pltSections = sections.filter { it.name == ".plt" || it.name == ".plt.got" }
        if (pltSections.isEmpty() || relSymMap.isEmpty()) return pltMap

        for (sec in pltSections) {
            if (sec.fileOffset <= 0 || sec.size < 12 || sec.fileOffset + sec.size > fileSize) continue
            if (machine == EM_ARM) {
                var off = 0L
                while (off + 12 <= sec.size) {
                    val insn0 = u32(sec.fileOffset + off).toInt()
                    val insn1 = u32(sec.fileOffset + off + 4).toInt()
                    val insn2 = u32(sec.fileOffset + off + 8).toInt()

                    // Pattern:
                    //   add ip, pc, #imm_hi   (0xe28fc...)
                    //   add ip, ip, #imm_mid  (0xe28cc...)
                    //   ldr pc, [ip, #imm12]! (0xe5bcf... or 0xe59cf...)
                    if ((insn0 and 0xFFFFF000.toInt()) == 0xE28FC000.toInt() &&
                        (insn1 and 0xFFFFF000.toInt()) == 0xE28CC000.toInt() &&
                        ((insn2 and 0xFFFFF000.toInt()) == 0xE5BCF000.toInt() ||
                            (insn2 and 0xFFFFF000.toInt()) == 0xE59CF000.toInt())
                    ) {
                        val stubVaddr = sec.virtualAddress + off
                        val pcVal = stubVaddr + 8L // ARM PC is addr + 8
                        val add0 = decodeArmRotatedImm(insn0 and 0xFFF)
                        val add1 = decodeArmRotatedImm(insn1 and 0xFFF)
                        val add2 = (insn2 and 0xFFF).toLong()
                        val gotSlotVaddr = (pcVal + add0 + add1 + add2) and 0xFFFFFFFFL
                        val targetSym = relSymMap[gotSlotVaddr]
                        if (targetSym != null) {
                            pltMap[stubVaddr] = targetSym
                            // Gold linker often emits a 4-byte Thumb stub (`bx pc; nop` = 0x46c04778) right before!
                            if (off >= 4) {
                                val prevWord = u32(sec.fileOffset + off - 4).toInt()
                                if (prevWord == 0x46C04778 || (prevWord and 0xFFFF) == 0x4778) {
                                    pltMap[stubVaddr - 4] = targetSym
                                }
                            }
                        }
                        off += 12
                        continue
                    }
                    off += 4
                }
            } else if (machine == EM_AARCH64) {
                var off = 0L
                while (off + 16 <= sec.size) {
                    val insn0 = u32(sec.fileOffset + off).toInt()
                    val insn1 = u32(sec.fileOffset + off + 4).toInt()
                    // AArch64 PLT: adrp x16, page ; ldr x17, [x16, #off]
                    if ((insn0 and 0x9F00001F.toInt()) == 0x90000010.toInt() &&
                        (insn1 and 0xFFC003FF.toInt()) == 0xF9400211.toInt()
                    ) {
                        val stubVaddr = sec.virtualAddress + off
                        val immlo = (insn0 ushr 29) and 0x3
                        val immhi = (insn0 ushr 5) and 0x7FFFF
                        var immPages = ((immhi shl 2) or immlo).toLong()
                        if ((immPages and (1L shl 20)) != 0L) {
                            immPages = immPages or (-1L shl 21)
                        }
                        val pageBase = (stubVaddr and -4096L) + (immPages shl 12)
                        val ldrImm12 = ((insn1 ushr 10) and 0xFFF).toLong() * 8L
                        val gotSlotVaddr = pageBase + ldrImm12
                        val targetSym = relSymMap[gotSlotVaddr]
                        if (targetSym != null) {
                            pltMap[stubVaddr] = targetSym
                        }
                        off += 16
                        continue
                    }
                    off += 4
                }
            }
        }
        return pltMap
    }

    private fun decodeArmRotatedImm(imm12: Int): Long {
        val rot = ((imm12 ushr 8) and 0xF) * 2
        val imm8 = imm12 and 0xFF
        val rotated = if (rot == 0) imm8 else Integer.rotateRight(imm8, rot)
        return rotated.toLong() and 0xFFFFFFFFL
    }

    fun vaddrToFileOffset(vaddr: Long): Long? {
        for (ph in programHeaders) {
            if (ph.type != PT_LOAD) continue
            if (vaddr >= ph.virtualAddress && vaddr < ph.virtualAddress + ph.fileSize) {
                val fileOff = ph.fileOffset + (vaddr - ph.virtualAddress)
                if (fileOff in 0 until fileSize) return fileOff
            }
        }
        for (sec in sections) {
            if (sec.virtualAddress != 0L && sec.type != 8 /* SHT_NOBITS */) {
                if (vaddr >= sec.virtualAddress && vaddr < sec.virtualAddress + sec.size) {
                    val fileOff = sec.fileOffset + (vaddr - sec.virtualAddress)
                    if (fileOff in 0 until fileSize) return fileOff
                }
            }
        }
        return null
    }

    fun readPointerAtVaddr(vaddr: Long): Long? {
        relocationTargetAddrByVaddr[vaddr]?.let { if (it != 0L) return it }
        relocationSymbolByVaddr[vaddr]?.let { if (it.rawValue != 0L) return it.rawValue }
        val off = vaddrToFileOffset(vaddr) ?: return null
        val ptrSize = if (is64Bit) 8L else 4L
        if (off + ptrSize > fileSize) return null
        return if (is64Bit) i64(off) else u32(off)
    }

    fun resolveSymbolAtVaddrOrGot(vaddr: Long): ElfSymbol? {
        val clean = if (!is64Bit) vaddr and -2L else vaddr
        symbolByVaddr[clean]?.let { return it }
        pltTargetByVaddr[clean]?.let { return it }
        relocationSymbolByVaddr[vaddr]?.let { return it }
        if (!is64Bit && headerSummary.machine == EM_ARM) {
            resolveArmOrThumbVeneer(clean)?.let { return it }
        }
        return null
    }

    /**
     * Resolves GNU gold / bfd long-branch PIC veneers (__ThumbV7PILongThunk_* / Thumb-to-ARM stubs)
     * emitted near the end of .text when a B.W tail-call is out of range of .plt.
     */
    private fun resolveArmOrThumbVeneer(cleanVaddr: Long): ElfSymbol? {
        val off = vaddrToFileOffset(cleanVaddr) ?: return null
        if (off < 0 || off + 12 > fileSize) return null

        val hw0 = u16(off)
        val hw1 = u16(off + 2)
        val hw2 = u16(off + 4)
        val hw3 = u16(off + 6)

        // 1. Thumb-2 movw ip / movt ip / add ip, pc / bx ip
        if (off + 12 <= fileSize) {
            val hw4 = u16(off + 8)
            val hw5 = u16(off + 10)
            if ((hw0 and 0xFBF0) == 0xF240 && ((hw1 ushr 8) and 0xF) == 12 &&
                (hw2 and 0xFBF0) == 0xF2C0 && ((hw3 ushr 8) and 0xF) == 12 &&
                hw4 == 0x44FC && hw5 == 0x4760
            ) {
                val lo = decodeVeneerMovImm16(hw0, hw1)
                val hi = decodeVeneerMovImm16(hw2, hw3)
                val rel = lo.toLong() or (hi.toLong() shl 16)
                val addPc = (cleanVaddr + 8L) + 4L
                val target = ((addPc + rel) and 0xFFFFFFFFL) and -2L
                symbolByVaddr[target]?.let { return it }
                pltTargetByVaddr[target]?.let { return it }
            }
        }

        // 2. Thumb-2 ldr.w ip, [pc, #imm] (0xf8df 0xcXXX) ; add ip, pc (0x44fc) ; bx ip (0x4760)
        if (hw0 == 0xF8DF && (hw1 ushr 12) == 12 && hw2 == 0x44FC && hw3 == 0x4760) {
            val litImm = hw1 and 0xFFF
            val litVaddr = ((cleanVaddr + 4L) and -4L) + litImm
            val litOff = vaddrToFileOffset(litVaddr)
            if (litOff != null && litOff + 4 <= fileSize) {
                val rel = u32(litOff)
                for (pcBase in longArrayOf(cleanVaddr + 8L, cleanVaddr + 4L)) {
                    val target = ((pcBase + rel) and 0xFFFFFFFFL) and -2L
                    symbolByVaddr[target]?.let { return it }
                    pltTargetByVaddr[target]?.let { return it }
                }
            }
        }

        // 3. GNU gold 16-byte Thumb-to-ARM PIC veneer:
        //    off+0: bx pc (0x4778) ; nop (0x46c0)
        //    off+4: ldr ip, [pc, #0] (0xe59fc000)
        //    off+8: add pc, ip, pc (0xe08cf00f) OR add pc, pc, ip (0xe08ff00c)
        //    off+12: .word relative_offset
        val hasThumbSwitch = hw0 == 0x4778
        val armOff = if (hasThumbSwitch) off + 4 else off
        val armVaddr = if (hasThumbSwitch) cleanVaddr + 4 else cleanVaddr
        if (armOff + 12 <= fileSize) {
            val w0 = u32(armOff).toInt()
            val w1 = u32(armOff + 4).toInt()
            if (w0 == 0xE59FC000.toInt() &&
                (w1 == 0xE08CF00F.toInt() || w1 == 0xE08FF00C.toInt())
            ) {
                val rel = u32(armOff + 8)
                for (pcBase in longArrayOf(armVaddr + 12L, armVaddr + 8L)) {
                    val target = ((pcBase + rel) and 0xFFFFFFFFL) and -2L
                    symbolByVaddr[target]?.let { return it }
                    pltTargetByVaddr[target]?.let { return it }
                }
            }
        }

        // 4. ARM32 16-byte veneer: ldr ip, [pc, #0/4] ; add ip, pc, ip ; bx ip ; .word offset
        if (armOff + 16 <= fileSize) {
            val w0 = u32(armOff).toInt()
            val w1 = u32(armOff + 4).toInt()
            val w2 = u32(armOff + 8).toInt()
            if ((w0 == 0xE59FC000.toInt() || w0 == 0xE59FC004.toInt()) &&
                (w1 == 0xE08FC00C.toInt() || w1 == 0xE08CC00F.toInt()) &&
                w2 == 0xE12FFF1C.toInt()
            ) {
                val litOff = armOff + 8 + (w0 and 0xFFF)
                if (litOff + 4 <= fileSize) {
                    val rel = u32(litOff)
                    for (pcBase in longArrayOf(armVaddr + 12L, armVaddr + 8L)) {
                        val target = ((pcBase + rel) and 0xFFFFFFFFL) and -2L
                        symbolByVaddr[target]?.let { return it }
                        pltTargetByVaddr[target]?.let { return it }
                    }
                }
            }
        }
        return null
    }

    private fun decodeVeneerMovImm16(hwA: Int, hwB: Int): Int {
        val i = (hwA ushr 10) and 1
        val imm4 = hwA and 0xF
        val imm3 = (hwB ushr 12) and 0x7
        val imm8 = hwB and 0xFF
        return (imm4 shl 12) or (i shl 11) or (imm3 shl 8) or imm8
    }

    fun readCStringAtVaddr(vaddr: Long, maxLen: Int = 192): String? {
        val off = vaddrToFileOffset(vaddr) ?: return null
        if (off < 0 || off >= fileSize) return null
        val sb = StringBuilder()
        var p = off
        while (p < fileSize && sb.length < maxLen) {
            val b = u8(p)
            if (b == 0) break
            // Printable ASCII + common whitespace
            if (b in 0x20..0x7E || b == 0x09 || b == 0x0A) {
                sb.append(b.toChar())
            } else {
                return null
            }
            p++
        }
        if (sb.length < 2) return null
        // Must reach null terminator within reasonable length
        if (p < fileSize && u8(p) != 0 && sb.length < maxLen) return null
        return sb.toString()
    }

    fun u8(offset: Long): Int = buf.get(offset.toInt()).toInt() and 0xFF
    fun u16(offset: Long): Int = buf.getShort(offset.toInt()).toInt() and 0xFFFF
    fun i32(offset: Long): Int = buf.getInt(offset.toInt())
    fun u32(offset: Long): Long = buf.getInt(offset.toInt()).toLong() and 0xFFFFFFFFL
    fun i64(offset: Long): Long = buf.getLong(offset.toInt())

    private fun readNullTerminatedAscii(startOffset: Long, maxLen: Int): String {
        if (startOffset < 0 || startOffset >= fileSize) return ""
        val endLimit = minOf(fileSize, startOffset + maxLen)
        var p = startOffset
        while (p < endLimit && u8(p) != 0) p++
        val len = (p - startOffset).toInt()
        if (len <= 0) return ""
        val raw = ByteArray(len)
        for (i in 0 until len) raw[i] = buf.get((startOffset + i).toInt())
        return String(raw, Charsets.UTF_8)
    }

    private fun categorizeSymbol(mangled: String, className: String?, memberName: String?): String {
        if (mangled.startsWith("_ZTV")) return "vtable"
        if (mangled.startsWith("_ZTI") || mangled.startsWith("_ZTS")) return "rtti"
        val cls = className ?: ""
        val mem = memberName ?: mangled
        return when {
            cls.endsWith("Packet") || cls == "Packet" || cls == "MinecraftPackets" -> "packet"
            cls.contains("RakNet") || cls.contains("Network") || cls == "NetEventCallback" ||
                cls == "ServerNetworkHandler" || cls == "ClientNetworkHandler" ||
                cls.contains("BinaryStream") || cls == "PacketSender" -> "network"
            cls.startsWith("Block") || cls.endsWith("Block") || cls == "Tile" ||
                cls.contains("BlockEntity") || cls.contains("Material") -> "block"
            cls.startsWith("Item") || cls.endsWith("Item") || cls == "ItemInstance" ||
                cls.contains("Recipe") || cls.contains("Container") -> "item"
            cls == "Entity" || cls == "Mob" || cls == "Player" || cls.endsWith("Entity") ||
                cls.endsWith("Mob") || cls.contains("SynchedEntityData") ||
                cls.contains("Attribute") || mem.contains("EntityType") ||
                mem.contains("EntityFactory") -> "entity"
            cls.contains("LevelChunk") || cls.contains("SubChunk") || cls.contains("Biome") ||
                cls.contains("Dimension") -> "world"
            cls.contains("Tag") || cls.contains("Nbt") -> "nbt"
            cls == "SharedConstants" || cls == "Common" || mem.contains("ProtocolVersion") -> "version"
            else -> "other"
        }
    }

    private fun sectionTypeName(type: Int): String = when (type) {
        0 -> "SHT_NULL"
        1 -> "SHT_PROGBITS"
        2 -> "SHT_SYMTAB"
        3 -> "SHT_STRTAB"
        4 -> "SHT_RELA"
        5 -> "SHT_HASH"
        6 -> "SHT_DYNAMIC"
        7 -> "SHT_NOTE"
        8 -> "SHT_NOBITS"
        9 -> "SHT_REL"
        11 -> "SHT_DYNSYM"
        14 -> "SHT_INIT_ARRAY"
        15 -> "SHT_FINI_ARRAY"
        0x70000001 -> "SHT_ARM_EXIDX"
        else -> "0x${Integer.toHexString(type)}"
    }

    private fun bindName(bind: Int): String = when (bind) {
        0 -> "LOCAL"
        1 -> "GLOBAL"
        2 -> "WEAK"
        else -> "BIND_$bind"
    }

    private fun symTypeName(t: Int): String = when (t) {
        0 -> "NOTYPE"
        1 -> "OBJECT"
        2 -> "FUNC"
        3 -> "SECTION"
        4 -> "FILE"
        else -> "TYPE_$t"
    }

    override fun close() {
        channel.close()
        raf.close()
    }
}
