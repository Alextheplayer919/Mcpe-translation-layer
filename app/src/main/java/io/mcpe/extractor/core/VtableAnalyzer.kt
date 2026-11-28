package io.mcpe.extractor.core

/**
 * Reconstructs C++ Itanium ABI virtual method tables (_ZTV*) and RTTI single-inheritance
 * hierarchies (_ZTI* -> __si_class_type_info base class pointer) from libminecraftpe.so.
 *
 * Itanium C++ ABI vtable layout (32-bit ARM & 64-bit AArch64):
 *   [vtable + 0 * ptrSize] = offset-to-top (usually 0 for primary base)
 *   [vtable + 1 * ptrSize] = pointer to RTTI typeinfo (_ZTI<Class>)
 *   [vtable + 2 * ptrSize] = virtual slot #0 (typically ~Class() D1 complete destructor)
 *   [vtable + 3 * ptrSize] = virtual slot #1 (typically ~Class() D0 deleting destructor)
 *   [vtable + 4 * ptrSize] = virtual slot #2 (for MCPE 0.15.10 Packet: getId() const)
 *   [vtable + 5 * ptrSize] = virtual slot #3 (write / getName / read / handle...)
 */
object VtableAnalyzer {

    fun reconstructVtables(
        elf: ElfBinary,
        filterPredicate: (ElfSymbol) -> Boolean = { true }
    ): List<ReconstructedVtable> {
        val ptrSize = if (elf.is64Bit) 8L else 4L
        val results = ArrayList<ReconstructedVtable>()

        val vtableSymbols = elf.symbols.filter {
            it.mangledName.startsWith("_ZTV") && it.virtualAddress != 0L && filterPredicate(it)
        }

        for (vtSym in vtableSymbols) {
            val className = vtSym.className ?: vtSym.demangledName.removePrefix("vtable for ")
            val headerBytes = 2L * ptrSize

            // Read RTTI pointer at [vtable + 1 * ptrSize]
            val rttiSlotAddr = vtSym.virtualAddress + ptrSize
            val rttiSym = elf.relocationSymbolByVaddr[rttiSlotAddr]
            val rttiPtr = elf.readPointerAtVaddr(rttiSlotAddr) ?: 0L
            val resolvedRttiSym = rttiSym ?: if (rttiPtr != 0L) elf.symbolByVaddr[rttiPtr] else null
            val parentClassName = extractParentFromRtti(elf, resolvedRttiSym, rttiPtr, ptrSize)

            // Determine number of virtual function slots
            val maxBytes = when {
                vtSym.size >= headerBytes + ptrSize -> minOf(vtSym.size, 512L * ptrSize)
                else -> 32L * ptrSize
            }
            val maxSlots = ((maxBytes - headerBytes) / ptrSize).toInt().coerceIn(0, 256)

            val slots = ArrayList<VtableSlot>(maxSlots)
            for (slotIdx in 0 until maxSlots) {
                val entryVaddr = vtSym.virtualAddress + headerBytes + slotIdx * ptrSize

                // Stop if we hit another vtable/object symbol when size was unknown (0)
                if (vtSym.size == 0L && slotIdx > 0 && elf.symbolByVaddr.containsKey(entryVaddr)) {
                    break
                }

                val relocSym = elf.relocationSymbolByVaddr[entryVaddr]
                val rawTarget = elf.readPointerAtVaddr(entryVaddr) ?: relocSym?.rawValue ?: 0L

                if (vtSym.size == 0L && rawTarget == 0L && relocSym == null && slotIdx >= 2) {
                    break
                }

                val isThumb = !elf.is64Bit && ((rawTarget and 1L) == 1L)
                val cleanTarget = if (!elf.is64Bit) (rawTarget and -2L) else rawTarget
                val targetSym = relocSym ?: if (cleanTarget != 0L) elf.symbolByVaddr[cleanTarget] else null

                // Handle __cxa_pure_virtual cleanly
                val mangledName = targetSym?.mangledName
                val demangledName = targetSym?.demangledName

                slots.add(
                    VtableSlot(
                        slotIndex = slotIdx,
                        pointerAddress = entryVaddr,
                        targetRawValue = rawTarget,
                        targetVirtualAddress = cleanTarget,
                        targetFileOffset = if (cleanTarget != 0L) elf.vaddrToFileOffset(cleanTarget) else null,
                        isThumb = isThumb,
                        mangledSymbol = mangledName,
                        demangledSymbol = demangledName
                    )
                )
            }

            results.add(
                ReconstructedVtable(
                    className = className,
                    mangledVtableSymbol = vtSym.mangledName,
                    vtableVirtualAddress = vtSym.virtualAddress,
                    vtableFileOffset = vtSym.fileOffset,
                    rttiAddress = rttiPtr,
                    parentClassName = parentClassName,
                    slots = slots
                )
            )
        }

        return results.sortedBy { it.className }
    }

    /**
     * In Itanium C++ ABI:
     * __si_class_type_info layout:
     *   [0 * ptrSize] = vtable pointer (__ZTVN10__cxxabiv120__si_class_type_infoE + 2*ptrSize)
     *   [1 * ptrSize] = pointer to _ZTS<Class> (type name C-string)
     *   [2 * ptrSize] = pointer to base class _ZTI<BaseClass>
     */
    private fun extractParentFromRtti(
        elf: ElfBinary,
        rttiSym: ElfSymbol?,
        rttiVaddr: Long,
        ptrSize: Long
    ): String? {
        val baseRttiAddr = when {
            rttiSym != null && rttiSym.virtualAddress != 0L -> rttiSym.virtualAddress
            rttiVaddr != 0L -> rttiVaddr
            else -> return null
        }

        // Check if typeinfo vtable indicates __si_class_type_info
        val tiVtableReloc = elf.relocationSymbolByVaddr[baseRttiAddr]?.mangledName
        val tiSize = rttiSym?.size ?: 0L
        val looksLikeSingleInheritance =
            (tiVtableReloc != null && tiVtableReloc.contains("si_class_type_info")) ||
                tiSize == 3L * ptrSize

        if (!looksLikeSingleInheritance && tiVtableReloc != null &&
            tiVtableReloc.contains("__class_type_info") && !tiVtableReloc.contains("si_class")
        ) {
            return null // Root class with no parent
        }

        val parentSlotAddr = baseRttiAddr + 2L * ptrSize
        val parentSym = elf.relocationSymbolByVaddr[parentSlotAddr]
            ?: elf.readPointerAtVaddr(parentSlotAddr)?.let { ptr -> elf.symbolByVaddr[ptr] }

        if (parentSym != null && parentSym.mangledName.startsWith("_ZTI")) {
            return parentSym.className ?: parentSym.demangledName.removePrefix("typeinfo for ")
        }
        return null
    }
}
