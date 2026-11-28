package io.mcpe.extractor.core

import java.io.BufferedWriter
import java.io.File
import java.io.FileOutputStream
import java.io.OutputStreamWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * End-to-end orchestrator that takes a local MCPE 0.15.10 APK (or raw libminecraftpe.so),
 * extracts & reverse-engineers everything essential for a 1.21.111 <-> 0.15.10 translation layer,
 * and streams the complete structured JSON to disk with low memory usage.
 */
object TranslationLayerExtractor {

    fun analyzeAndExportJson(
        inputFile: File,
        sourceDisplayName: String,
        workDir: File,
        outputJsonFile: File,
        options: ExtractionOptions = ExtractionOptions(),
        onProgress: (percent: Int, message: String) -> Unit = { _, _ -> }
    ): AnalysisReportSummary {
        onProgress(5, "Unpacking APK & locating libminecraftpe.so...")
        val extracted = ApkExtractor.extractFromFile(
            inputFile = inputFile,
            sourceName = sourceDisplayName,
            workDir = workDir
        ) { msg -> onProgress(10, msg) }

        val apkMeta = extracted.metadata

        ElfBinary(extracted.soFile).use { elf ->
            onProgress(25, "Parsed ${elf.headerSummary.abiName} ELF (${elf.symbols.size} symbols). Reconstructing vtables...")

            val relevantVtables = VtableAnalyzer.reconstructVtables(elf) { sym ->
                val cat = sym.category
                cat != "other" || (sym.className?.endsWith("Packet") == true)
            }
            val allVtableCount = elf.symbols.count { it.mangledName.startsWith("_ZTV") }

            onProgress(40, "Inspecting SharedConstants & MinecraftPackets::createPacket...")
            val protocolSummary = extractProtocolSummary(elf, apkMeta)

            val packets = if (options.decompilePackets) {
                onProgress(55, "Decompiling Packet vtables, IDs & BinaryStream read/write layouts...")
                extractPacketSpecifications(elf, relevantVtables)
            } else {
                emptyList()
            }

            onProgress(72, "Extracting Block, Item, Entity, Chunk, NBT & Network registries...")
            val blockEntries = if (options.extractRegistries) {
                extractRegistryCategory(elf, "block", decompileInitMethod = "initBlocks")
            } else emptyList()

            val itemEntries = if (options.extractRegistries) {
                extractRegistryCategory(elf, "item", decompileInitMethod = "initItems")
            } else emptyList()

            val entityEntries = if (options.extractRegistries) {
                extractRegistryCategory(elf, "entity", decompileInitMethod = "initEntity")
            } else emptyList()

            val worldChunkEntries = if (options.extractRegistries) {
                extractRegistryCategory(elf, "world", decompileInitMethod = "initBiomes")
            } else emptyList()

            val nbtEntries = if (options.extractRegistries) {
                extractRegistryCategory(elf, "nbt", decompileInitMethod = null)
            } else emptyList()

            val networkEntries = if (options.extractRegistries) {
                extractRegistryCategory(elf, "network", decompileInitMethod = null)
            } else emptyList()

            onProgress(85, "Streaming reverse-engineered translation-layer JSON to disk...")
            outputJsonFile.parentFile?.mkdirs()

            BufferedWriter(
                OutputStreamWriter(FileOutputStream(outputJsonFile), Charsets.UTF_8),
                128 * 1024
            ).use { bw ->
                JsonStreamWriter(bw, pretty = options.prettyPrint).use { jw ->
                    writeCompleteJson(
                        jw = jw,
                        elf = elf,
                        apkMeta = apkMeta,
                        protocolSummary = protocolSummary,
                        packets = packets,
                        vtables = relevantVtables,
                        blocks = blockEntries,
                        items = itemEntries,
                        entities = entityEntries,
                        worldChunks = worldChunkEntries,
                        nbt = nbtEntries,
                        network = networkEntries,
                        includeAllSymbols = options.includeAllSymbols
                    )
                }
            }

            // Remove temporary extracted .so copy if input was an APK
            if (extracted.soFile != inputFile && extracted.soFile.exists()) {
                extracted.soFile.delete()
            }

            onProgress(100, "Complete! JSON exported (${outputJsonFile.length() / 1024} KB).")

            val samplePackets = packets.take(12).map { pkt ->
                val idStr = pkt.packetIdHex ?: "unresolved"
                val wCount = pkt.writeLayout.size
                val rCount = pkt.readLayout.size
                "${pkt.className} [id=$idStr, writeOps=$wCount, readOps=$rCount]"
            }

            return AnalysisReportSummary(
                apkVersionName = apkMeta.versionName ?: protocolSummary.targetMcpeVersionGuess,
                abi = elf.headerSummary.abiName,
                soSizeBytes = apkMeta.extractedSoSizeBytes,
                totalSymbols = elf.symbols.size,
                totalVtables = allVtableCount,
                packetsFound = packets.size,
                packetsWithResolvedIds = packets.count { it.packetId != null },
                packetsWithWireLayouts = packets.count { it.writeLayout.isNotEmpty() || it.readLayout.isNotEmpty() },
                blockSymbolsCount = blockEntries.size,
                itemSymbolsCount = itemEntries.size,
                entitySymbolsCount = entityEntries.size,
                networkSymbolsCount = networkEntries.size,
                langEntriesCount = apkMeta.langEntries.size,
                outputJsonSizeBytes = outputJsonFile.length(),
                topSamplePackets = samplePackets
            )
        }
    }

    private fun extractProtocolSummary(
        elf: ElfBinary,
        apkMeta: ApkMetadata
    ): ProtocolConstantsSummary {
        val detected = LinkedHashMap<String, Any?>()
        var netProto: Int? = null
        var rakProto: Int? = null

        for (sym in elf.symbols) {
            if (sym.className == "SharedConstants" ||
                sym.demangledName.contains("SharedConstants::") ||
                sym.demangledName.contains("Common::getGameVersionString")
            ) {
                if (sym.type == "OBJECT" && sym.fileOffset != null && sym.fileOffset + 4 <= elf.fileSize) {
                    val intVal = elf.i32(sym.fileOffset)
                    detected[sym.demangledName] = intVal
                    if (sym.demangledName.contains("NetworkProtocolVersion")) {
                        netProto = intVal
                    } else if (sym.demangledName.contains("RakNetProtocolVersion")) {
                        rakProto = intVal
                    }
                } else if (sym.type == "FUNC") {
                    val dec = ThumbArmDecompiler.decompileMethod(elf, sym, "version", maxBytesCap = 256L)
                    if (dec != null && dec.referencedStrings.isNotEmpty()) {
                        detected[sym.demangledName] = dec.referencedStrings.joinToString(" | ")
                    }
                }
            }
        }

        val createPacketSym = elf.symbols.firstOrNull {
            it.className == "MinecraftPackets" && it.memberName == "createPacket"
        }
        val createPacketDecompiled = createPacketSym?.let {
            ThumbArmDecompiler.decompileMethod(elf, it, "factory", maxBytesCap = 4096L)
        }

        val effectiveProto = netProto ?: Mcpe01510ProtocolKnowledge.MCPE_01510_PROTOCOL_VERSION
        val effectiveRaknet = rakProto ?: Mcpe01510ProtocolKnowledge.MCPE_01510_RAKNET_VERSION
        val versionGuess = apkMeta.versionName ?: if (effectiveProto == 84) "0.15.10" else "Protocol $effectiveProto"

        return ProtocolConstantsSummary(
            targetMcpeVersionGuess = versionGuess,
            networkProtocolVersion = effectiveProto,
            raknetProtocolVersion = effectiveRaknet,
            packetIdBaseOffset = Mcpe01510ProtocolKnowledge.MCPE_01510_RAKNET_WRAPPER_BYTE,
            detectedConstants = detected,
            createPacketDecompiled = createPacketDecompiled
        )
    }

    private fun extractPacketSpecifications(
        elf: ElfBinary,
        vtables: List<ReconstructedVtable>
    ): List<PacketSpecification> {
        val vtableByClass = vtables.associateBy { it.className }

        // Group all symbols belonging to *Packet classes
        val packetClasses = LinkedHashSet<String>()
        for (vt in vtables) {
            if (vt.className.endsWith("Packet") && vt.className != "Packet") {
                packetClasses.add(vt.className)
            }
        }
        for (sym in elf.symbols) {
            val cls = sym.className ?: continue
            if (cls.endsWith("Packet") && cls != "Packet" && !cls.contains("<")) {
                packetClasses.add(cls)
            }
        }

        val methodsByClass = elf.symbols
            .filter { it.className != null && packetClasses.contains(it.className) && it.type == "FUNC" }
            .groupBy { it.className!! }

        val specs = ArrayList<PacketSpecification>(packetClasses.size)

        for (cls in packetClasses) {
            val vt = vtableByClass[cls]
            val directMethods = methodsByClass[cls].orEmpty()

            // Merge direct class methods + any inherited/overridden methods present in the vtable
            val candidateMap = LinkedHashMap<String, ElfSymbol>()
            for (m in directMethods) candidateMap[m.mangledName] = m
            if (vt != null) {
                for (slot in vt.slots) {
                    val mName = slot.mangledSymbol ?: continue
                    val sym = elf.symbolByName[mName] ?: continue
                    if (sym.className != "Packet" || sym.memberName == "disallowBatching") {
                        candidateMap.putIfAbsent(mName, sym)
                    }
                }
            }

            val decompiledMethods = ArrayList<DecompiledMethod>()
            var resolvedPacketId: Int? = null
            var rawReturnId: Int? = null
            var idSource = "unresolved"
            val allFieldOffsets = LinkedHashSet<String>()
            var writeOps: List<WireFieldOperation> = emptyList()
            var readOps: List<WireFieldOperation> = emptyList()

            for (sym in candidateMap.values) {
                val mem = sym.memberName ?: ""
                // Skip destructors (~Packet) to keep JSON focused on protocol mechanics
                if (mem.startsWith("~")) continue

                val role = when {
                    mem == "getId" -> "getId"
                    mem == "getName" -> "getName"
                    mem == "write" -> "write"
                    mem == "read" -> "read"
                    mem == "handle" -> "handle"
                    mem == "disallowBatching" -> "disallowBatching"
                    mem == cls.substringAfterLast("::") -> "constructor"
                    else -> "helper"
                }

                if (role == "getId") {
                    val extractedId = ThumbArmDecompiler.extractPacketIdFromGetId(elf, sym)
                    if (extractedId.normalizedPacketId != null) {
                        resolvedPacketId = extractedId.normalizedPacketId
                        rawReturnId = extractedId.rawReturnValue
                        idSource = extractedId.source
                    }
                }

                val dec = ThumbArmDecompiler.decompileMethod(elf, sym, role, maxBytesCap = 3072L)
                if (dec != null) {
                    decompiledMethods.add(dec)
                    allFieldOffsets.addAll(dec.accessedThisOffsets)
                    if (role == "write" && dec.wireOperations.isNotEmpty()) {
                        writeOps = dec.wireOperations
                    } else if (role == "read" && dec.wireOperations.isNotEmpty()) {
                        readOps = dec.wireOperations
                    }
                }
            }

            // Fallback to canonical MCPE 0.15.10 (Protocol 84) ID table if getId() was inlined/stripped
            val shortCls = cls.substringAfterLast("::")
            val isPureVirtualGetId = vt?.slots?.getOrNull(2)?.mangledSymbol == "__cxa_pure_virtual"
            if (resolvedPacketId == null) {
                if (isPureVirtualGetId) {
                    idSource = "abstract_base_packet"
                } else {
                    val fallback = Mcpe01510ProtocolKnowledge.KNOWN_01510_PACKET_IDS[shortCls]
                    if (fallback != null) {
                        resolvedPacketId = fallback
                        idSource = "known_0_15_10_table"
                    }
                }
            }

            specs.add(
                PacketSpecification(
                    className = cls,
                    packetId = resolvedPacketId,
                    packetIdHex = resolvedPacketId?.let { "0x%02x".format(it) },
                    rawReturnId = rawReturnId,
                    idSource = idSource,
                    parentClass = vt?.parentClassName ?: "Packet",
                    vtableAddressHex = vt?.vtableVirtualAddress?.toHexAddr(elf.is64Bit),
                    structFieldOffsets = allFieldOffsets.toList(),
                    writeLayout = writeOps,
                    readLayout = readOps,
                    methods = decompiledMethods
                )
            )
        }

        return specs.sortedWith(
            compareBy<PacketSpecification> { it.packetId ?: Int.MAX_VALUE }
                .thenBy { it.className }
        )
    }

    private fun extractRegistryCategory(
        elf: ElfBinary,
        category: String,
        decompileInitMethod: String?
    ): List<RegistrySymbolEntry> {
        val matching = elf.symbols.filter { it.category == category && !it.mangledName.startsWith("_ZT") }
        val results = ArrayList<RegistrySymbolEntry>(minOf(matching.size, 1500))

        for (sym in matching) {
            if (results.size >= 1500) break
            var strings: List<String> = emptyList()
            val imms = ArrayList<Int>()

            val shouldInspectBody = sym.type == "FUNC" && (
                (decompileInitMethod != null && sym.memberName?.contains(decompileInitMethod, ignoreCase = true) == true) ||
                    sym.memberName == "init" ||
                    sym.memberName?.startsWith("register") == true ||
                    sym.memberName?.contains("EntityTypeToString") == true
                )

            if (shouldInspectBody) {
                val dec = ThumbArmDecompiler.decompileMethod(elf, sym, "registry_init", maxBytesCap = 65536L)
                if (dec != null) {
                    strings = dec.referencedStrings
                }
            }

            results.add(
                RegistrySymbolEntry(
                    name = sym.memberName ?: sym.demangledName,
                    mangledSymbol = sym.mangledName,
                    demangledSymbol = sym.demangledName,
                    virtualAddressHex = sym.virtualAddress.toHexAddr(elf.is64Bit),
                    fileOffsetHex = sym.fileOffset?.toHexAddr(elf.is64Bit),
                    symbolType = sym.type,
                    sizeBytes = sym.size,
                    referencedStrings = strings,
                    immediateConstants = imms
                )
            )
        }
        return results
    }

    private fun writeCompleteJson(
        jw: JsonStreamWriter,
        elf: ElfBinary,
        apkMeta: ApkMetadata,
        protocolSummary: ProtocolConstantsSummary,
        packets: List<PacketSpecification>,
        vtables: List<ReconstructedVtable>,
        blocks: List<RegistrySymbolEntry>,
        items: List<RegistrySymbolEntry>,
        entities: List<RegistrySymbolEntry>,
        worldChunks: List<RegistrySymbolEntry>,
        nbt: List<RegistrySymbolEntry>,
        network: List<RegistrySymbolEntry>,
        includeAllSymbols: Boolean
    ) {
        val isoFmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }

        jw.beginObject()
        jw.name("schemaVersion").value("1.1.0")
        jw.name("generatedAtUtc").value(isoFmt.format(Date()))
        jw.name("purpose").value("MCPE 0.15.10 (armeabi-v7a) reverse-engineered protocol, vtables, wire schemas & offsets for 1.21.111 <-> 0.15.10 translation layer")

        // 1. APK & Native Library Metadata
        jw.name("apkMetadata").beginObject()
        jw.name("sourceFileName").value(apkMeta.sourceFileName)
        jw.name("sourceSizeBytes").value(apkMeta.sourceSizeBytes)
        jw.name("packageName").value(apkMeta.packageName)
        jw.name("versionName").value(apkMeta.versionName)
        jw.name("versionCode").value(apkMeta.versionCode)
        jw.name("minSdkVersion").value(apkMeta.minSdkVersion)
        jw.name("targetSdkVersion").value(apkMeta.targetSdkVersion)
        jw.name("selectedLibEntryPath").value(apkMeta.selectedLibEntryPath)
        jw.name("extractedSoSizeBytes").value(apkMeta.extractedSoSizeBytes)
        jw.name("extractedSoSha256").value(apkMeta.extractedSoSha256)
        jw.name("availableNativeLibs").beginArray()
        apkMeta.availableNativeLibs.forEach { jw.value(it) }
        jw.endArray()
        jw.name("assetDefinitionFiles").beginArray()
        apkMeta.assetDefinitionFiles.forEach { jw.value(it) }
        jw.endArray()
        jw.name("localizationMappings").beginObject()
        apkMeta.langEntries.forEach { (k, v) -> jw.name(k).value(v) }
        jw.endObject()
        jw.endObject()

        // 2. ELF Binary Header & Sections
        val h = elf.headerSummary
        jw.name("elfBinary").beginObject()
        jw.name("abi").value(h.abiName)
        jw.name("machine").value(h.machineName)
        jw.name("is64Bit").value(h.is64Bit)
        jw.name("endianness").value(h.endianness)
        jw.name("entryPointHex").value(h.entryPoint.toHexAddr(h.is64Bit))
        jw.name("soName").value(h.soName)
        jw.name("totalSymbolCount").value(elf.symbols.size)
        jw.name("neededSharedLibraries").beginArray()
        h.neededSharedLibraries.forEach { jw.value(it) }
        jw.endArray()
        jw.name("sections").beginArray()
        for (sec in elf.sections) {
            if (sec.name.isEmpty() && sec.index == 0) continue
            jw.beginObject()
            jw.name("index").value(sec.index)
            jw.name("name").value(sec.name)
            jw.name("type").value(sec.typeName)
            jw.name("virtualAddressHex").value(sec.virtualAddress.toHexAddr(h.is64Bit))
            jw.name("fileOffsetHex").value(sec.fileOffset.toHexAddr(h.is64Bit))
            jw.name("sizeBytes").value(sec.size)
            jw.endObject()
        }
        jw.endArray()
        jw.endObject()

        // 3. Protocol Constants & Packet Factory
        jw.name("protocolSummary").beginObject()
        jw.name("targetMcpeVersionGuess").value(protocolSummary.targetMcpeVersionGuess)
        jw.name("networkProtocolVersion").value(protocolSummary.networkProtocolVersion)
        jw.name("raknetProtocolVersion").value(protocolSummary.raknetProtocolVersion)
        jw.name("raknetWrapperByteHex").value(
            protocolSummary.packetIdBaseOffset?.let { "0x%02x".format(it) }
        )
        jw.name("translationNotes").beginObject()
        jw.name("framing").value("MCPE 0.15.10 prefixes RakNet game payloads with 0xFE followed by raw Packet::getId() (0x01..0x41) — unlike 0.14.x, 0.15.10 does NOT add 0x8E to packet IDs.")
        jw.name("authentication").value("0.15.10 servers typically run xbox-auth=off (offline/cracked); LoginPacket (0x01) uses protocol Int32BE (84) + LongString (Int32BE len + raw zlib-compressed JSON {\"chain\":[...]} + clientData JWT) without requiring live Microsoft OAuth.")
        jw.name("batching").value("0.15.10 BatchPacket (0x06) wraps Int32BE compressedLen + zlib-compressed sub-packets framed as [Int32BE subLen][1-byte raw packetId (0x01..0x41)][payload]; modern 1.21.111 uses 0xFE + VarInt-framed sub-packets with negotiated compression/encryption.")
        jw.name("chunks").value("0.15.10 FullChunkDataPacket (0x34) uses classic 16x16x128 column arrays (chunkX Int32BE, chunkZ Int32BE, order Byte, LongString payload: blockIds[32768] + blockData[16384] + skyLight[16384] + blockLight[16384] + heightMap[256] + biomeColors[1024] + Int32LE extraDataCount + BlockEntity NBT); 1.21.111 uses paletted 16x16x16 SubChunks.")
        jw.endObject()
        jw.name("detectedSharedConstants").beginObject()
        protocolSummary.detectedConstants.forEach { (k, v) -> jw.name(k).anyValue(v) }
        jw.endObject()
        jw.name("createPacketFactory")
        if (protocolSummary.createPacketDecompiled != null) {
            writeDecompiledMethod(jw, protocolSummary.createPacketDecompiled, h.is64Bit)
        } else {
            jw.nullValue()
        }
        jw.endObject()

        // 4. Decompiled Packet Specifications
        jw.name("packets").beginArray()
        for (pkt in packets) {
            jw.beginObject()
            jw.name("className").value(pkt.className)
            jw.name("packetId").value(pkt.packetId)
            jw.name("packetIdHex").value(pkt.packetIdHex)
            jw.name("rawReturnId").value(pkt.rawReturnId)
            jw.name("idSource").value(pkt.idSource)
            jw.name("parentClass").value(pkt.parentClass)
            jw.name("vtableAddressHex").value(pkt.vtableAddressHex)

            jw.name("structFieldOffsets").beginArray()
            pkt.structFieldOffsets.forEach { jw.value(it) }
            jw.endArray()

            jw.name("writeLayout").beginArray()
            pkt.writeLayout.forEach { writeWireOp(jw, it, h.is64Bit) }
            jw.endArray()

            jw.name("readLayout").beginArray()
            pkt.readLayout.forEach { writeWireOp(jw, it, h.is64Bit) }
            jw.endArray()

            jw.name("methods").beginArray()
            pkt.methods.forEach { writeDecompiledMethod(jw, it, h.is64Bit) }
            jw.endArray()

            jw.endObject()
        }
        jw.endArray()

        // 5. Reconstructed VTables
        jw.name("vtables").beginArray()
        for (vt in vtables) {
            jw.beginObject()
            jw.name("className").value(vt.className)
            jw.name("mangledSymbol").value(vt.mangledVtableSymbol)
            jw.name("vtableAddressHex").value(vt.vtableVirtualAddress.toHexAddr(h.is64Bit))
            jw.name("fileOffsetHex").value(vt.vtableFileOffset?.toHexAddr(h.is64Bit))
            jw.name("parentClass").value(vt.parentClassName)
            jw.name("slots").beginArray()
            for (slot in vt.slots) {
                jw.beginObject()
                jw.name("slotIndex").value(slot.slotIndex)
                jw.name("targetAddressHex").value(slot.targetVirtualAddress.toHexAddr(h.is64Bit))
                jw.name("targetFileOffsetHex").value(slot.targetFileOffset?.toHexAddr(h.is64Bit))
                jw.name("isThumb").value(slot.isThumb)
                jw.name("mangledSymbol").value(slot.mangledSymbol)
                jw.name("demangledSymbol").value(slot.demangledSymbol)
                jw.endObject()
            }
            jw.endArray()
            jw.endObject()
        }
        jw.endArray()

        // 6. Game Registries & Subsystem Offsets
        jw.name("gameRegistriesAndOffsets").beginObject()
        writeRegistryArray(jw, "blocks", blocks)
        writeRegistryArray(jw, "items", items)
        writeRegistryArray(jw, "entitiesAndMetadata", entities)
        writeRegistryArray(jw, "worldBiomesAndChunks", worldChunks)
        writeRegistryArray(jw, "nbtTagsAndIo", nbt)
        writeRegistryArray(jw, "networkAndStreams", network)
        jw.endObject()

        // 7. Complete Symbol & Offset Table (streamed directly to disk)
        if (includeAllSymbols) {
            jw.name("symbols").beginArray()
            for (sym in elf.symbols) {
                if (sym.mangledName.isEmpty() || sym.mangledName.startsWith("$")) continue
                jw.beginObject()
                jw.name("mangled").value(sym.mangledName)
                jw.name("demangled").value(sym.demangledName)
                jw.name("vaddrHex").value(sym.virtualAddress.toHexAddr(h.is64Bit))
                jw.name("fileOffsetHex").value(sym.fileOffset?.toHexAddr(h.is64Bit))
                jw.name("size").value(sym.size)
                jw.name("thumb").value(sym.isThumb)
                jw.name("type").value(sym.type)
                jw.name("category").value(sym.category)
                jw.endObject()
            }
            jw.endArray()
        }

        jw.endObject()
    }

    private fun writeWireOp(jw: JsonStreamWriter, op: WireFieldOperation, is64Bit: Boolean) {
        jw.beginObject()
        jw.name("step").value(op.stepIndex)
        jw.name("direction").value(op.direction)
        jw.name("wireType").value(op.wireType)
        jw.name("helperSymbol").value(op.helperSymbol)
        jw.name("callSiteAddressHex").value(op.callSiteAddress.toHexAddr(is64Bit))
        jw.name("packetFieldOffset").value(op.packetFieldOffsetHex)
        jw.name("note").value(op.note)
        jw.endObject()
    }

    private fun writeDecompiledMethod(jw: JsonStreamWriter, m: DecompiledMethod, is64Bit: Boolean) {
        jw.beginObject()
        jw.name("role").value(m.methodRole)
        jw.name("mangledSymbol").value(m.mangledSymbol)
        jw.name("demangledSymbol").value(m.demangledSymbol)
        jw.name("virtualAddressHex").value(m.virtualAddress.toHexAddr(is64Bit))
        jw.name("fileOffsetHex").value(m.fileOffset?.toHexAddr(is64Bit))
        jw.name("sizeBytes").value(m.sizeBytes)
        jw.name("instructionMode").value(m.instructionMode)

        jw.name("accessedThisOffsets").beginArray()
        m.accessedThisOffsets.forEach { jw.value(it) }
        jw.endArray()

        jw.name("calledFunctions").beginArray()
        m.calledFunctions.forEach { jw.value(it) }
        jw.endArray()

        jw.name("referencedStrings").beginArray()
        m.referencedStrings.forEach { jw.value(it) }
        jw.endArray()

        jw.name("pseudocode").beginArray()
        m.pseudocode.forEach { jw.value(it) }
        jw.endArray()

        jw.name("disassembly").beginArray()
        m.disassembly.forEach { jw.value(it) }
        jw.endArray()
        jw.endObject()
    }

    private fun writeRegistryArray(
        jw: JsonStreamWriter,
        key: String,
        entries: List<RegistrySymbolEntry>
    ) {
        jw.name(key).beginArray()
        for (e in entries) {
            jw.beginObject()
            jw.name("name").value(e.name)
            jw.name("mangledSymbol").value(e.mangledSymbol)
            jw.name("demangledSymbol").value(e.demangledSymbol)
            jw.name("virtualAddressHex").value(e.virtualAddressHex)
            jw.name("fileOffsetHex").value(e.fileOffsetHex)
            jw.name("symbolType").value(e.symbolType)
            jw.name("sizeBytes").value(e.sizeBytes)
            if (e.referencedStrings.isNotEmpty()) {
                jw.name("referencedStrings").beginArray()
                e.referencedStrings.forEach { jw.value(it) }
                jw.endArray()
            }
            jw.endObject()
        }
        jw.endArray()
    }
}
