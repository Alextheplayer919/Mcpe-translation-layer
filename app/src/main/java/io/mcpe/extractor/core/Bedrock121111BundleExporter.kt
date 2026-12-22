package io.mcpe.extractor.core

import io.mcpe.extractor.core.MiniJson.arr
import io.mcpe.extractor.core.MiniJson.bool
import io.mcpe.extractor.core.MiniJson.int
import io.mcpe.extractor.core.MiniJson.obj
import io.mcpe.extractor.core.MiniJson.objArr
import io.mcpe.extractor.core.MiniJson.str
import io.mcpe.extractor.core.MiniJson.strArr
import io.mcpe.extractor.nativebridge.RustGhidraBridge
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.BufferedWriter
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.OutputStreamWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Orchestrates modern Minecraft Bedrock 1.21.111 (Protocol 844, stripped `arm64-v8a` / `armeabi-v7a`)
 * extraction by combining:
 *  - `RustGhidraBridge` (`libmcpe_ghidra_rust.so`: pure-Rust Ghidra 12.2 SLEIGH/P-code decompiler,
 *    stripped Itanium RTTI/vtable recovery, `.eh_frame`, `ADRP+ADD` xrefs, `BinaryStream` fingerprinting,
 *    and `cereal::ReflectionCtx` schema harvesting),
 *  - `DexParser` (`classes*.dex` multi-DEX Dalvik bytecode & JNI bridge analysis),
 *  - `ApkExtractor` (`AndroidManifest.xml`, `en_US.lang`, `assets/resource_packs/vanilla/`, `definitions/`),
 * into an 8-file domain-split `.zip` bundle (`00`..`07`).
 */
object Bedrock121111BundleExporter {

    const val MODERN_SCHEMA_VERSION = "2.1.0"

    fun exportModernBundle(
        extracted: ApkExtractor.ExtractedTarget,
        elf: ElfBinary,
        workDir: File,
        bundleDir: File,
        outputBundleZipFile: File,
        options: ExtractionOptions,
        onProgress: (percent: Int, message: String) -> Unit
    ): AnalysisReportSummary {
        check(RustGhidraBridge.isAvailable) {
            "Minecraft 1.21.111 (stripped ${elf.headerSummary.abiName}) requires native Rust + Ghidra 12.2 engine " +
                "(libmcpe_ghidra_rust.so), which failed to load: ${RustGhidraBridge.loadError}"
        }

        val apkMeta = extracted.metadata
        val dexAnalysis = if (options.includeDexAnalysis && extracted.dexFiles.isNotEmpty()) {
            onProgress(22, "Analyzing ${extracted.dexFiles.size} classes*.dex file(s) & JNI native bridges...")
            DexParser.analyzeDexFiles(extracted.dexFiles, elf) { msg -> onProgress(26, msg) }
        } else {
            DexAnalysisResult(emptyList(), emptyList(), null, emptyList(), emptyList())
        }

        val rawRustJsonFile = File(workDir, "rust_121111_analysis_raw.json")
        onProgress(
            36,
            "Running Rust + Ghidra 12.2 SLEIGH/P-code engine on ${elf.headerSummary.abiName} libminecraftpe.so..."
        )
        RustGhidraBridge.analyze121111ToFile(
            soFile = extracted.soFile,
            apkVersionHint = apkMeta.versionName,
            decompilePackets = options.decompilePackets,
            extractRegistries = options.extractRegistries,
            includeAllSymbols = options.includeAllSymbols,
            outputJsonFile = rawRustJsonFile
        )

        onProgress(72, "Hydrating 8-file Bedrock 1.21.111 translation-layer JSON bundle...")
        val rustRoot = MiniJson.parseObject(rawRustJsonFile.readText(Charsets.UTF_8))
        rawRustJsonFile.delete()

        val report = rustRoot.obj("report") ?: emptyMap()
        val exportPages = rustRoot.obj("exportPages") ?: emptyMap()
        val vtablePageFiles = exportPages.strArr("vtablePages")
        val symbolPageFiles = exportPages.strArr("symbolPages")
        val ghidraLang = rustRoot.str("ghidraLanguageId") ?: "AARCH64:LE:64:v8A:default"
        val engineLabel = rustRoot.str("engine") ?: "mcpe_ghidra_rust + ghidra-decompiler 12.2"

        val splitEntries = ArrayList<SplitJsonFileEntry>(8)

        fun writeSplitFile(
            fileName: String,
            category: String,
            description: String,
            writerBlock: (JsonStreamWriter) -> Unit
        ) {
            val f = File(bundleDir, fileName)
            BufferedWriter(
                OutputStreamWriter(FileOutputStream(f), Charsets.UTF_8),
                128 * 1024
            ).use { bw ->
                JsonStreamWriter(bw, pretty = options.prettyPrint).use { jw ->
                    writerBlock(jw)
                }
            }
            splitEntries.add(SplitJsonFileEntry(fileName, category, description, f.length()))
        }

        // 00: Manifest, ELF64 header, lang & asset definitions
        writeSplitFile(
            "00_manifest_and_apk.json",
            "manifest_and_apk",
            "APK manifest, ELF64 (${elf.headerSummary.abiName}) header, SHA-256, en_US.lang & asset definitions index"
        ) { jw ->
            jw.beginObject()
            jw.name("schemaVersion").value(MODERN_SCHEMA_VERSION)
            jw.name("generatedAtUtc").value(currentIsoUtc())
            jw.name("targetProfile").value("bedrock_1_21_111_modern")
            jw.name("engine").value(engineLabel)
            jw.name("ghidraLanguageId").value(ghidraLang)

            jw.name("apkMetadata").beginObject()
            jw.name("sourceFileName").value(apkMeta.sourceFileName)
            jw.name("sourceSizeBytes").value(apkMeta.sourceSizeBytes)
            jw.name("packageName").value(apkMeta.packageName)
            jw.name("versionName").value(apkMeta.versionName ?: report.str("detected_version_hint"))
            jw.name("versionCode").value(apkMeta.versionCode)
            jw.name("minSdkVersion").value(apkMeta.minSdkVersion)
            jw.name("targetSdkVersion").value(apkMeta.targetSdkVersion)
            jw.name("selectedLibEntryPath").value(apkMeta.selectedLibEntryPath)
            jw.name("extractedSoSizeBytes").value(apkMeta.extractedSoSizeBytes)
            jw.name("extractedSoSha256").value(apkMeta.extractedSoSha256)
            jw.name("availableNativeLibs").beginArray()
            apkMeta.availableNativeLibs.forEach { jw.value(it) }
            jw.endArray()
            jw.name("dexEntryPaths").beginArray()
            apkMeta.dexEntryPaths.forEach { jw.value(it) }
            jw.endArray()
            jw.name("assetDefinitionFiles").beginArray()
            apkMeta.assetDefinitionFiles.forEach { jw.value(it) }
            jw.endArray()
            jw.name("localizationEnUs").beginObject()
            apkMeta.langEntries.forEach { (k, v) -> jw.name(k).value(v) }
            jw.endObject()
            jw.endObject()

            jw.name("binaryAnalysisStats").beginObject()
            jw.name("abi").value(elf.headerSummary.abiName)
            jw.name("is64Bit").value(elf.is64Bit)
            jw.name("isStrippedDynsym").value(report.bool("is_stripped_dynsym"))
            jw.name("dynsymCount").value(report.int("dynsym_count") ?: elf.symbols.size)
            jw.name("ehFrameFunctionsCount").value(report.int("eh_frame_functions_count") ?: 0)
            jw.name("recoveredRttiClassesCount").value(report.int("recovered_rtti_classes_count") ?: 0)
            jw.name("recoveredVtablesCount").value(report.int("recovered_vtables_count") ?: 0)
            jw.name("primaryVtablesCount").value(exportPages.int("primaryVtablesCount") ?: report.int("primary_vtables_count") ?: 0)
            jw.name("secondaryVtablesCount").value(exportPages.int("secondaryVtablesCount") ?: report.int("secondary_vtables_count") ?: 0)
            jw.name("exportedVtablesCount").value(exportPages.int("exportedVtablesCount") ?: 0)
            jw.name("omittedVtablesCount").value(exportPages.int("omittedVtablesCount") ?: 0)
            jw.name("exportedSymbolsCount").value(exportPages.int("exportedSymbolsCount") ?: 0)
            jw.name("omittedSymbolsCount").value(exportPages.int("omittedSymbolsCount") ?: 0)
            jw.name("totalExportableSymbolsCount").value(exportPages.int("totalExportableSymbolsCount") ?: 0)
            jw.name("allVtablesIncluded").value(exportPages.bool("allVtablesIncluded"))
            jw.name("allSymbolsIncluded").value(exportPages.bool("allSymbolsIncluded"))
            jw.name("inferredStreamHelpersCount").value(report.int("inferred_stream_helpers_count") ?: 0)
            jw.name("classFieldCandidatesCount").value(report.objArr("class_field_candidates").size)
            jw.name("entityFocusClassCoverageCount").value(report.objArr("entity_focus_class_coverage").size)
            jw.name("neededSharedLibraries").beginArray()
            elf.headerSummary.neededSharedLibraries.forEach { jw.value(it) }
            jw.endArray()
            jw.endObject()
            jw.endObject()
        }

        // 01: Multi-DEX classes*.dex & JNI bridge
        onProgress(78, "Writing 01_classes_dex.json...")
        writeSplitFile(
            "01_classes_dex.json",
            "classes_dex",
            "Multi-DEX Dalvik classes, Xbox/HttpClient/MainActivity methods & JNI native symbol bindings"
        ) { jw ->
            jw.beginObject()
            jw.name("schemaVersion").value(MODERN_SCHEMA_VERSION)
            jw.name("dexFiles").beginArray()
            for (ds in dexAnalysis.dexSummaries) {
                jw.beginObject()
                jw.name("entryName").value(ds.dexEntryName)
                jw.name("dexVersion").value(ds.dexVersion)
                jw.name("fileSizeBytes").value(ds.fileSizeBytes)
                jw.name("sha1SignatureHex").value(ds.sha1SignatureHex)
                jw.name("classCount").value(ds.classCount)
                jw.name("methodCount").value(ds.methodCount)
                jw.endObject()
            }
            jw.endArray()

            jw.name("jniNativeBindings").beginArray()
            for (b in dexAnalysis.jniBindings) {
                jw.beginObject()
                jw.name("javaClass").value(b.javaClassName)
                jw.name("javaMethod").value(b.javaMethodName)
                jw.name("javaSignature").value(b.javaSignature)
                jw.name("expectedJniSymbol").value(b.expectedJniSymbol)
                jw.name("resolvedSoSymbol").value(b.resolvedSoSymbol)
                jw.name("resolvedVirtualAddressHex").value(b.resolvedVirtualAddressHex)
                jw.endObject()
            }
            jw.endArray()

            jw.name("spotlightClasses").beginArray()
            for (cls in dexAnalysis.spotlightClasses) {
                jw.beginObject()
                jw.name("className").value(cls.className)
                jw.name("superClass").value(cls.superClass)
                jw.name("methodsCount").value(cls.methods.size)
                jw.name("nativeMethods").beginArray()
                cls.methods.filter { it.isNative }.forEach { m ->
                    jw.beginObject()
                    jw.name("name").value(m.name)
                    jw.name("returnType").value(m.returnType)
                    jw.name("parameterTypes").beginArray()
                    m.parameterTypes.forEach { jw.value(it) }
                    jw.endArray()
                    jw.endObject()
                }
                jw.endArray()
                jw.endObject()
            }
            jw.endArray()
            jw.endObject()
        }

        // 02: Protocol 844 & Packets (with Ghidra 12.2 C++ pseudocode!)
        onProgress(82, "Writing 02_protocol_and_packets.json (Protocol 844 + Ghidra decompilation)...")
        val packetsList = report.objArr("packets")
        writeSplitFile(
            "02_protocol_and_packets.json",
            "protocol_and_packets",
            "Bedrock 1.21.111 Protocol 844 packet IDs, RTTI vtable calibration, BinaryStream wire ops & Ghidra 12.2 C++ decompilations"
        ) { jw ->
            jw.beginObject()
            jw.name("schemaVersion").value(MODERN_SCHEMA_VERSION)
            jw.name("networkProtocolVersion").value(report.int("network_protocol_version") ?: 844)
            jw.name("raknetProtocolVersion").value(report.int("raknet_protocol_version") ?: 11)
            jw.name("detectedVersionHint").value(report.str("detected_version_hint") ?: "1.21.111")
            jw.name("packetHeaderEncoding").value("UnsignedVarInt: (packetId & 0x3FF) | ((senderSubClient & 3) << 10) | ((targetSubClient & 3) << 12)")
            jw.name("packetSlotCalibration")
            writeMiniJsonValue(jw, report["packet_slot_calibration"])
            jw.name("detectedVersionStrings")
            writeMiniJsonValue(jw, report["detected_version_strings"])
            jw.name("inferredBinaryStreamHelpers")
            writeMiniJsonValue(jw, report["inner_stream_helpers"])
            jw.name("packets")
            writeMiniJsonValue(jw, packetsList)
            jw.endObject()
        }

        // 03: Blocks, BlockStates, BlockActors & World/SubChunk
        onProgress(86, "Writing 03_blocks_and_world.json...")
        writeSplitFile(
            "03_blocks_and_world.json",
            "blocks_and_world",
            "1.21.111 'minecraft:*' blocks, block states, BlockActors, SubChunk/LevelChunk Ghidra decompilations & vanilla JSONs"
        ) { jw ->
            jw.beginObject()
            jw.name("schemaVersion").value(MODERN_SCHEMA_VERSION)
            jw.name("subChunkWireNotes").value("Modern Bedrock 1.21.111 uses palette-based SubChunk (16x16x16) serialization with runtime block state hashes / FNV-1a network IDs")
            jw.name("blocksRegistry")
            writeMiniJsonValue(jw, report["blocks"])
            jw.name("blockStateProperties")
            writeMiniJsonValue(jw, report["block_states"])
            jw.name("blockActorClasses")
            writeMiniJsonValue(jw, report["block_actors"])
            jw.name("worldAndChunkDecompiled")
            writeMiniJsonValue(jw, report["world_and_chunk_methods"])
            jw.name("bundledBlockAndWorldJsonAssets").beginObject()
            for ((path, raw) in apkMeta.bundledJsonAssets) {
                if (path.contains("block") || path.contains("terrain") || path.contains("biome")) {
                    jw.name(path).rawJsonOrStringValue(raw)
                }
            }
            jw.endObject()
            jw.endObject()
        }

        // 04: Items & ItemStackNet / Inventory
        onProgress(89, "Writing 04_items_and_inventory.json...")
        writeSplitFile(
            "04_items_and_inventory.json",
            "items_and_inventory",
            "1.21.111 'minecraft:*' items, ItemStackRequest/NetworkItemStackDescriptor Ghidra decompilations & item JSONs"
        ) { jw ->
            jw.beginObject()
            jw.name("schemaVersion").value(MODERN_SCHEMA_VERSION)
            jw.name("inventoryModelNote").value("Modern Bedrock 1.21.111 uses server-authoritative ItemStackRequestPacket (147) / ItemStackResponsePacket (148) + NetworkItemStackDescriptor")
            jw.name("itemsRegistry")
            writeMiniJsonValue(jw, report["items"])
            jw.name("inventoryAndItemDecompiled")
            writeMiniJsonValue(jw, report["inventory_methods"])
            jw.name("bundledItemJsonAssets").beginObject()
            for ((path, raw) in apkMeta.bundledJsonAssets) {
                if (path.contains("item")) {
                    jw.name(path).rawJsonOrStringValue(raw)
                }
            }
            jw.endObject()
            jw.endObject()
        }

        // 05: Entities (Actors), Attributes, Biomes & Server-Auth Movement
        onProgress(92, "Writing 05_entities_and_movement.json...")
        writeSplitFile(
            "05_entities_and_movement.json",
            "entities_and_movement",
            "1.21.111 'minecraft:*' entities, SharedAttributes, Biomes, PlayerAuthInputPacket / SynchedActorData Ghidra decompilations & candidate receiver-relative class fields"
        ) { jw ->
            jw.beginObject()
            jw.name("schemaVersion").value(MODERN_SCHEMA_VERSION)
            jw.name("movementModelNote").value("Modern Bedrock 1.21.111 uses client-predicted / server-authoritative PlayerAuthInputPacket (144) instead of legacy client MovePlayerPacket")
            jw.name("entitiesRegistry")
            writeMiniJsonValue(jw, report["entities"])
            jw.name("sharedAttributes")
            writeMiniJsonValue(jw, report["attributes"])
            jw.name("biomesRegistry")
            writeMiniJsonValue(jw, report["biomes"])
            jw.name("entityAndMovementDecompiled")
            writeMiniJsonValue(jw, report["entity_and_movement_methods"])
            jw.name("entityFocusClassCoverage")
            writeMiniJsonValue(jw, report.objArr("entity_focus_class_coverage"))
            jw.name("classFieldCandidates")
            writeMiniJsonValue(jw, report.objArr("class_field_candidates"))
            jw.name("classFieldCandidatesScope")
            writeMiniJsonValue(
                jw,
                "Receiver-relative field offsets observed in decompiled method bodies only. " +
                    "Not a complete class layout, not source-level field names, and not a proven C++ type."
            )
            jw.name("bundledEntityDefinitions").beginObject()
            for ((path, raw) in apkMeta.bundledJsonAssets) {
                if (path.contains("entit")) {
                    jw.name(path).rawJsonOrStringValue(raw)
                }
            }
            jw.endObject()
            jw.endObject()
        }

        // 06: Recovered Itanium RTTI Vtables & Symbols
        onProgress(95, "Writing 06_vtables_and_symbols.json...")
        writeSplitFile(
            "06_vtables_and_symbols.json",
            "vtables_and_symbols",
            "Recovered stripped Itanium C++ RTTI (_ZTS/_ZTI) class hierarchies, primary/secondary .data.rel.ro vtables & ELF symbols"
        ) { jw ->
            jw.beginObject()
            jw.name("schemaVersion").value(MODERN_SCHEMA_VERSION)
            jw.name("totalRecoveredRttiClasses").value(report.int("recovered_rtti_classes_count") ?: 0)
            jw.name("totalRecoveredVtables").value(exportPages.int("totalRecoveredVtables") ?: report.int("recovered_vtables_count") ?: 0)
            jw.name("primaryVtablesCount").value(exportPages.int("primaryVtablesCount") ?: report.int("primary_vtables_count") ?: 0)
            jw.name("secondaryVtablesCount").value(exportPages.int("secondaryVtablesCount") ?: report.int("secondary_vtables_count") ?: 0)
            jw.name("exportedVtablesCount").value(exportPages.int("exportedVtablesCount") ?: 0)
            jw.name("omittedVtablesCount").value(exportPages.int("omittedVtablesCount") ?: 0)
            jw.name("exportedSymbolsCount").value(exportPages.int("exportedSymbolsCount") ?: 0)
            jw.name("omittedSymbolsCount").value(exportPages.int("omittedSymbolsCount") ?: 0)
            jw.name("totalExportableSymbolsCount").value(exportPages.int("totalExportableSymbolsCount") ?: 0)
            jw.name("allVtablesIncluded").value(exportPages.bool("allVtablesIncluded"))
            jw.name("allSymbolsIncluded").value(exportPages.bool("allSymbolsIncluded"))
            jw.name("ehFrameFunctionCount").value(report.int("eh_frame_functions_count") ?: 0)
            jw.name("vtables")
            writePagedMiniJsonArray(jw, workDir, vtablePageFiles)
            jw.name("symbols")
            writePagedMiniJsonArray(jw, workDir, symbolPageFiles)
            jw.endObject()
        }

        // 07: Cereal ReflectionCtx & Ghidra IR Schemas
        onProgress(97, "Writing 07_cereal_and_ghidra_ir.json...")
        val cerealList = report.objArr("cereal_schemas")
        writeSplitFile(
            "07_cereal_and_ghidra_ir.json",
            "cereal_and_ghidra_ir",
            "Bedrock 1.21.111 cereal::ReflectionCtx / *Payload packet schemas, reflected field strings & Ghidra 12.2 engine metadata"
        ) { jw ->
            jw.beginObject()
            jw.name("schemaVersion").value(MODERN_SCHEMA_VERSION)
            jw.name("ghidraEngine").value(engineLabel)
            jw.name("ghidraLanguageId").value(ghidraLang)
            jw.name("cerealSchemasCount").value(cerealList.size)
            jw.name("cerealSchemas")
            writeMiniJsonValue(jw, cerealList)
            jw.endObject()
        }

        // Package 8 JSON files into outputBundleZipFile
        onProgress(99, "Packaging 8-JSON Bedrock 1.21.111 bundle (.zip)...")
        outputBundleZipFile.parentFile?.mkdirs()
        ZipOutputStream(BufferedOutputStream(FileOutputStream(outputBundleZipFile), 128 * 1024)).use { zos ->
            val buf = ByteArray(64 * 1024)
            for (sf in splitEntries) {
                val src = File(bundleDir, sf.fileName)
                zos.putNextEntry(ZipEntry(sf.fileName))
                BufferedInputStream(FileInputStream(src), 64 * 1024).use { bis ->
                    while (true) {
                        val n = bis.read(buf)
                        if (n < 0) break
                        zos.write(buf, 0, n)
                    }
                }
                zos.closeEntry()
            }
        }
        bundleDir.deleteRecursively()

        val blocksCount = report.arr("blocks").size
        val itemsCount = report.arr("items").size
        val entitiesCount = report.arr("entities").size
        val biomesCount = report.arr("biomes").size
        val resolvedIdPackets = packetsList.count { it["packet_id"] != null }
        val wireLayoutPackets = packetsList.count {
            it.arr("write_layout").isNotEmpty() ||
                it.arr("read_layout").isNotEmpty() ||
                (it.str("cereal_payload_class") != null)
        }
        val samplePkts = packetsList.take(8).map { p ->
            val cls = p.str("class_name") ?: "Packet"
            val id = p.int("packet_id")
            val kind = p.str("serialization_kind") ?: "BinaryStream"
            if (id != null) "$cls (ID $id / 0x${"%02x".format(id)}, $kind)" else "$cls ($kind)"
        }

        onProgress(100, "Bedrock 1.21.111 Rust + Ghidra 12.2 RE bundle complete!")

        return AnalysisReportSummary(
            apkVersionName = apkMeta.versionName ?: report.str("detected_version_hint"),
            abi = elf.headerSummary.abiName,
            soSizeBytes = apkMeta.extractedSoSizeBytes,
            totalSymbols = report.int("dynsym_count") ?: elf.symbols.size,
            totalVtables = exportPages.int("totalRecoveredVtables") ?: report.int("recovered_vtables_count") ?: 0,
            packetsFound = packetsList.size,
            packetsWithResolvedIds = resolvedIdPackets,
            packetsWithWireLayouts = wireLayoutPackets,
            blockSymbolsCount = blocksCount,
            itemSymbolsCount = itemsCount,
            entitySymbolsCount = entitiesCount,
            networkSymbolsCount = report.int("inferred_stream_helpers_count") ?: 0,
            langEntriesCount = apkMeta.langEntries.size,
            dexClassesCount = dexAnalysis.spotlightClasses.size + dexAnalysis.otherClasses.size,
            jniBindingsCount = dexAnalysis.jniBindings.size,
            blockIdMappingsCount = blocksCount,
            itemIdMappingsCount = itemsCount,
            entityIdMappingsCount = entitiesCount,
            biomeIdMappingsCount = biomesCount,
            cerealSchemasCount = cerealList.size,
            ehFrameFunctionsCount = report.int("eh_frame_functions_count") ?: 0,
            engineUsed = "Rust + Ghidra 12.2 ($ghidraLang)",
            extractedSoFilePath = extracted.soFile.absolutePath,
            splitFiles = splitEntries,
            outputJsonSizeBytes = outputBundleZipFile.length(),
            topSamplePackets = samplePkts
        )
    }

    @Suppress("UNCHECKED_CAST")
    private fun writeMiniJsonValue(jw: JsonStreamWriter, node: Any?) {
        when (node) {
            null -> jw.anyValue(null)
            is Map<*, *> -> {
                jw.beginObject()
                for ((k, v) in node) {
                    if (k != null) {
                        jw.name(k.toString())
                        writeMiniJsonValue(jw, v)
                    }
                }
                jw.endObject()
            }
            is List<*> -> {
                jw.beginArray()
                for (item in node) {
                    writeMiniJsonValue(jw, item)
                }
                jw.endArray()
            }
            else -> jw.anyValue(node)
        }
    }

    /**
     * Appends all records from the native export's bounded sidecar pages into one final
     * JSON array. Only one page is parsed at a time to keep peak memory bounded on Android.
     */
    private fun writePagedMiniJsonArray(
        jw: JsonStreamWriter,
        workDir: File,
        pageNames: List<String>
    ) {
        jw.beginArray()
        for (pageName in pageNames) {
            require(File(pageName).name == pageName) {
                "Invalid native export page name: $pageName"
            }
            val pageFile = File(workDir, pageName)
            check(pageFile.isFile) {
                "Native export page is missing: ${pageFile.absolutePath}"
            }
            val records = MiniJson.parseArray(pageFile.readText(Charsets.UTF_8))
            for (record in records) {
                writeMiniJsonValue(jw, record)
            }
            check(pageFile.delete()) {
                "Could not remove consumed native export page: ${pageFile.absolutePath}"
            }
        }
        jw.endArray()
    }

    private fun currentIsoUtc(): String {
        val isoFmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        return isoFmt.format(Date())
    }
}
