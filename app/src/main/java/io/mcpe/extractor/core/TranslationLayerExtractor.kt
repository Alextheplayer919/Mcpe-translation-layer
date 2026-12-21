package io.mcpe.extractor.core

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
 * End-to-end orchestrator that unpacks a local MCPE 0.15.10 APK (or raw libminecraftpe.so),
 * reverse-engineers both `libminecraftpe.so` AND `classes.dex`, extracts exact Block/Item/Entity/Biome
 * IDs plus Block, Inventory, and Movement mechanics, and exports either:
 *  - A clean multi-JSON bundle (`00_manifest_and_apk.json` .. `06_vtables_and_symbols.json`) zipped into `.zip`
 *  - Or a single consolidated `.json` file.
 */
object TranslationLayerExtractor {

    private const val SCHEMA_VERSION = "1.2.1"

    private val BLOCK_AND_WORLD_PACKET_NAMES = setOf(
        "FullChunkDataPacket",
        "UpdateBlockPacket",
        "RemoveBlockPacket",
        "BlockEventPacket",
        "BlockEntityDataPacket",
        "LevelEventPacket",
        "ExplodePacket",
        "UseItemPacket",
        "RequestChunkRadiusPacket",
        "ChunkRadiusUpdatedPacket",
        "ChangeDimensionPacket",
        "SetSpawnPositionPacket",
        "SetTimePacket",
        "SetDifficultyPacket"
    )

    private val INVENTORY_AND_ITEM_PACKET_NAMES = setOf(
        "MobEquipmentPacket",
        "MobArmorEquipmentPacket",
        "ContainerOpenPacket",
        "ContainerClosePacket",
        "ContainerSetSlotPacket",
        "ContainerSetDataPacket",
        "ContainerSetContentPacket",
        "CraftingDataPacket",
        "CraftingEventPacket",
        "DropItemPacket",
        "TakeItemEntityPacket",
        "AddItemEntityPacket",
        "ReplaceSelectedItemPacket",
        "AddItemPacket",
        "ItemFrameDropItemPacket"
    )

    private val ENTITY_AND_MOVEMENT_PACKET_NAMES = setOf(
        "MovePlayerPacket",
        "MoveEntityPacket",
        "SetEntityMotionPacket",
        "SetEntityDataPacket",
        "SetEntityLinkPacket",
        "RiderJumpPacket",
        "PlayerActionPacket",
        "PlayerInputPacket",
        "AnimatePacket",
        "InteractPacket",
        "AdventureSettingsPacket",
        "AddPlayerPacket",
        "AddEntityPacket",
        "AddPaintingPacket",
        "AddHangingEntityPacket",
        "RemoveEntityPacket",
        "EntityEventPacket",
        "MobEffectPacket",
        "UpdateAttributesPacket",
        "HurtArmorPacket",
        "SetHealthPacket",
        "RespawnPacket",
        "SetPlayerGameTypePacket",
        "PlayerListPacket",
        "SpawnExperienceOrbPacket"
    )

    /**
     * Multi-JSON bundle export: writes 7 clearly-named domain `.json` files into `bundleDir`
     * and packages them into `outputBundleZipFile` (`mcpe_0.15.10_re_bundle.zip`).
     */
    fun analyzeAndExportBundle(
        inputFile: File,
        sourceDisplayName: String,
        workDir: File,
        bundleDir: File,
        outputBundleZipFile: File,
        options: ExtractionOptions = ExtractionOptions(),
        onProgress: (percent: Int, message: String) -> Unit = { _, _ -> }
    ): AnalysisReportSummary {
        onProgress(4, "Unpacking APK (libminecraftpe.so, classes.dex, assets)...")
        val extracted = ApkExtractor.extractFromFile(
            inputFile = inputFile,
            sourceName = sourceDisplayName,
            workDir = workDir
        ) { msg -> onProgress(8, msg) }

        val apkMeta = extracted.metadata
        bundleDir.deleteRecursively()
        bundleDir.mkdirs()

        try {
            ElfBinary(extracted.soFile).use { elf ->
                val gameCppSymbols = elf.symbols.count {
                    it.mangledName.startsWith("_ZN") &&
                        !it.mangledName.startsWith("_ZNSt") &&
                        !it.mangledName.startsWith("_ZNKSt")
                }
                val isModernBedrockTarget = elf.is64Bit ||
                    (apkMeta.versionName?.startsWith("1.") == true) ||
                    (gameCppSymbols == 0 && !apkMeta.sourceFileName.contains("0.15"))

                if (isModernBedrockTarget) {
                    return Bedrock121111BundleExporter.exportModernBundle(
                        extracted = extracted,
                        elf = elf,
                        workDir = workDir,
                        bundleDir = bundleDir,
                        outputBundleZipFile = outputBundleZipFile,
                        options = options,
                        onProgress = onProgress
                    )
                }

                onProgress(18, "Parsed ${elf.headerSummary.abiName} ELF (${elf.symbols.size} symbols). Reconstructing vtables...")

                val relevantVtables = VtableAnalyzer.reconstructVtables(elf) { sym ->
                    val cat = sym.category
                    cat != "other" || (sym.className?.endsWith("Packet") == true)
                }
                val allVtableCount = elf.symbols.count { it.mangledName.startsWith("_ZTV") }

                val dexAnalysis = if (options.includeDexAnalysis && extracted.dexFiles.isNotEmpty()) {
                    onProgress(28, "Analyzing classes.dex Dalvik bytecode & JNI bridge...")
                    DexParser.analyzeDexFiles(extracted.dexFiles, elf) { msg -> onProgress(30, msg) }
                } else {
                    DexAnalysisResult(emptyList(), emptyList(), null, emptyList(), emptyList())
                }

                onProgress(38, "Inspecting SharedConstants, PacketFactory & inner codec helpers...")
                val protocolSummary = extractProtocolSummary(elf, apkMeta)
                val innerCodecMethods = decompileInnerCodecAndAuthHelpers(elf)

                val packets = if (options.decompilePackets) {
                    onProgress(48, "Decompiling all 65 Packet vtables, IDs & BitStream wire layouts...")
                    extractPacketSpecifications(elf, relevantVtables)
                } else {
                    emptyList()
                }

                onProgress(60, "Extracting Block, BlockEntity, Biome & LevelChunk mechanics...")
                val blockIdMappings = if (options.extractRegistries) RegistryAndMechanicsAnalyzer.extractBlockIdMappings(elf) else emptyList()
                val blockEntityMappings = if (options.extractRegistries) RegistryAndMechanicsAnalyzer.extractBlockEntityIdMappings(elf) else emptyList()
                val biomeIdMappings = if (options.extractRegistries) RegistryAndMechanicsAnalyzer.extractBiomeIdMappings(elf) else emptyList()
                val blockEntries = if (options.extractRegistries) extractRegistryCategory(elf, "block", "initBlocks") else emptyList()
                val worldChunkEntries = if (options.extractRegistries) extractRegistryCategory(elf, "world", "initBiomes") else emptyList()
                val blockAndChunkMethods = if (options.extractRegistries) decompileBlockAndWorldMechanics(elf) else emptyList()

                onProgress(70, "Extracting Item IDs, Creative catalog, Inventory & Container mechanics...")
                val itemIdMappings = if (options.extractRegistries) RegistryAndMechanicsAnalyzer.extractItemIdMappings(elf) else emptyList()
                val itemEntries = if (options.extractRegistries) extractRegistryCategory(elf, "item", "initItems") else emptyList()
                val inventoryMethods = if (options.extractRegistries) decompileInventoryAndContainerMechanics(elf) else emptyList()

                onProgress(78, "Extracting Entity IDs, SynchedEntityData keys, Attributes & Movement physics...")
                val entityIdMappings = if (options.extractRegistries) RegistryAndMechanicsAnalyzer.extractEntityTypeMappings(elf) else emptyList()
                val entityMetaDefs = if (options.extractRegistries) RegistryAndMechanicsAnalyzer.extractEntityMetadataDefinitions(elf) else emptyList()
                val entityEntries = if (options.extractRegistries) extractRegistryCategory(elf, "entity", "initEntity") else emptyList()
                val movementMethods = if (options.extractRegistries) decompileMovementAndEntityMechanics(elf) else emptyList()

                val generatedUtc = currentIsoUtc()
                val is64 = elf.is64Bit

                // Write 01..06 first so 00_manifest_and_apk.json records exact byte sizes for every file!
                onProgress(84, "Writing 01_classes_dex.json & 02_protocol_and_packets.json...")
                val f01 = File(bundleDir, "01_classes_dex.json")
                streamJsonFile(f01, options.prettyPrint) { jw ->
                    write01ClassesDexJson(jw, generatedUtc, dexAnalysis)
                }

                val f02 = File(bundleDir, "02_protocol_and_packets.json")
                streamJsonFile(f02, options.prettyPrint) { jw ->
                    write02ProtocolAndPacketsJson(jw, generatedUtc, is64, protocolSummary, innerCodecMethods, packets)
                }

                onProgress(88, "Writing 03_blocks_and_world.json & 04_items_and_inventory.json...")
                val f03 = File(bundleDir, "03_blocks_and_world.json")
                streamJsonFile(f03, options.prettyPrint) { jw ->
                    write03BlocksAndWorldJson(
                        jw = jw,
                        generatedUtc = generatedUtc,
                        is64 = is64,
                        elf = elf,
                        apkMeta = apkMeta,
                        blockIds = blockIdMappings,
                        blockEntityIds = blockEntityMappings,
                        biomeIds = biomeIdMappings,
                        mechanics = blockAndChunkMethods,
                        packets = packets.filter { BLOCK_AND_WORLD_PACKET_NAMES.contains(it.className.substringAfterLast("::")) },
                        blockSyms = blockEntries,
                        worldSyms = worldChunkEntries
                    )
                }

                val f04 = File(bundleDir, "04_items_and_inventory.json")
                streamJsonFile(f04, options.prettyPrint) { jw ->
                    write04ItemsAndInventoryJson(
                        jw = jw,
                        generatedUtc = generatedUtc,
                        is64 = is64,
                        elf = elf,
                        apkMeta = apkMeta,
                        itemIds = itemIdMappings,
                        mechanics = inventoryMethods,
                        packets = packets.filter { INVENTORY_AND_ITEM_PACKET_NAMES.contains(it.className.substringAfterLast("::")) },
                        itemSyms = itemEntries
                    )
                }

                onProgress(92, "Writing 05_entities_and_movement.json & 06_vtables_and_symbols.json...")
                val f05 = File(bundleDir, "05_entities_and_movement.json")
                streamJsonFile(f05, options.prettyPrint) { jw ->
                    write05EntitiesAndMovementJson(
                        jw = jw,
                        generatedUtc = generatedUtc,
                        is64 = is64,
                        elf = elf,
                        entityIds = entityIdMappings,
                        metaDefs = entityMetaDefs,
                        mechanics = movementMethods,
                        packets = packets.filter { ENTITY_AND_MOVEMENT_PACKET_NAMES.contains(it.className.substringAfterLast("::")) },
                        entitySyms = entityEntries
                    )
                }

                val f06 = File(bundleDir, "06_vtables_and_symbols.json")
                streamJsonFile(f06, options.prettyPrint) { jw ->
                    write06VtablesAndSymbolsJson(jw, generatedUtc, elf, relevantVtables, options.includeAllSymbols)
                }

                val f00 = File(bundleDir, "00_manifest_and_apk.json")
                val preliminaryEntries = listOf(
                    SplitJsonFileEntry("00_manifest_and_apk.json", "manifest_apk_elf", "Bundle index, AndroidManifest metadata, 1,500+ en_US-pocket.lang strings, asset list & ELF32 sections", 0L),
                    SplitJsonFileEntry("01_classes_dex.json", "dalvik_dex_jni", "classes.dex Dalvik classes, static constants, Mojang bytecode analysis & Java<->libminecraftpe.so JNI bridge", f01.length()),
                    SplitJsonFileEntry("02_protocol_and_packets.json", "protocol_packets_auth", "Protocol 84 / RakNet 7 (0xFE wrapper), all 65 packet wire layouts, PacketUtil, NBT & offline JWT Login codecs", f02.length()),
                    SplitJsonFileEntry("03_blocks_and_world.json", "blocks_biomes_chunks", "Numeric Block/BlockEntity/Biome IDs, Block::m* property tables, AABB/collision, LevelChunk network serialization, block packets & vanilla/blocks.json", f03.length()),
                    SplitJsonFileEntry("04_items_and_inventory.json", "items_inventory_containers", "Numeric Item IDs, ItemInstance wire codec, linked hotbar & window/container handlers, crafting/furnace, inventory packets & vanilla/items.json", f04.length()),
                    SplitJsonFileEntry("05_entities_and_movement.json", "entities_metadata_movement", "EntityType IDs, SynchedEntityData keys & wire codec, SharedAttributes, Player/Mob/Entity movement physics & eye-height constants, movement packets", f05.length()),
                    SplitJsonFileEntry("06_vtables_and_symbols.json", "vtables_and_symbols", "Reconstructed C++ _ZTV* virtual method tables and complete 49k demangled ELF symbol & offset directory", f06.length())
                )

                streamJsonFile(f00, options.prettyPrint) { jw ->
                    write00ManifestAndApkJson(jw, generatedUtc, elf, apkMeta, preliminaryEntries)
                }

                val finalEntries = preliminaryEntries.map {
                    if (it.fileName == "00_manifest_and_apk.json") it.copy(sizeBytes = f00.length()) else it
                }

                onProgress(96, "Packaging all 7 JSON files into ${outputBundleZipFile.name}...")
                outputBundleZipFile.parentFile?.mkdirs()
                val orderedFiles = listOf(f00, f01, f02, f03, f04, f05, f06)
                ZipOutputStream(BufferedOutputStream(FileOutputStream(outputBundleZipFile), 128 * 1024)).use { zos ->
                    val copyBuf = ByteArray(64 * 1024)
                    for (f in orderedFiles) {
                        zos.putNextEntry(ZipEntry(f.name))
                        BufferedInputStream(FileInputStream(f), 64 * 1024).use { bis ->
                            while (true) {
                                val r = bis.read(copyBuf)
                                if (r < 0) break
                                zos.write(copyBuf, 0, r)
                            }
                        }
                        zos.closeEntry()
                    }
                }

                val networkCount = elf.symbols.count { it.category == "network" }
                val totalDexClasses = dexAnalysis.spotlightClasses.size + dexAnalysis.otherClasses.size

                onProgress(100, "Complete! 7 JSON files bundled into ${outputBundleZipFile.name} (${outputBundleZipFile.length() / 1024} KB).")

                val samplePackets = packets.take(10).map { pkt ->
                    val idStr = pkt.packetIdHex ?: "abstract"
                    "${pkt.className} [id=$idStr, w=${pkt.writeLayout.size}, r=${pkt.readLayout.size}]"
                }

                if (RustGhidraBridge.isAvailable && extracted.soFile.exists()) {
                    runCatching { RustGhidraBridge.openSession(extracted.soFile) }
                }

                val engineDesc = if (RustGhidraBridge.isAvailable) {
                    "Thumb-2 RE + Ghidra 12.2 Inspector Ready"
                } else {
                    "Thumb-2 Kotlin RE"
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
                    networkSymbolsCount = networkCount,
                    langEntriesCount = apkMeta.langEntries.size,
                    dexClassesCount = totalDexClasses,
                    jniBindingsCount = dexAnalysis.jniBindings.size,
                    blockIdMappingsCount = blockIdMappings.size,
                    itemIdMappingsCount = itemIdMappings.size,
                    entityIdMappingsCount = entityIdMappings.size,
                    biomeIdMappingsCount = biomeIdMappings.size,
                    engineUsed = engineDesc,
                    extractedSoFilePath = extracted.soFile.absolutePath,
                    splitFiles = finalEntries,
                    outputJsonSizeBytes = outputBundleZipFile.length(),
                    topSamplePackets = samplePackets
                )
            }
        } finally {
            // Keep extracted.soFile in workDir so the On-Device Ghidra 12.2 Inspector can decompile on demand;
            // ApkExtractor cleans stale .so files on the next extraction run.
            for ((_, df) in extracted.dexFiles) {
                if (df.exists()) df.delete()
            }
        }
    }

    /**
     * Single-file JSON export entrypoint (preserved for direct callers and unit tests).
     */
    fun analyzeAndExportJson(
        inputFile: File,
        sourceDisplayName: String,
        workDir: File,
        outputJsonFile: File,
        options: ExtractionOptions = ExtractionOptions(),
        onProgress: (percent: Int, message: String) -> Unit = { _, _ -> }
    ): AnalysisReportSummary {
        val extracted = ApkExtractor.extractFromFile(
            inputFile = inputFile,
            sourceName = sourceDisplayName,
            workDir = workDir
        ) { msg -> onProgress(10, msg) }

        val apkMeta = extracted.metadata
        try {
            ElfBinary(extracted.soFile).use { elf ->
                val relevantVtables = VtableAnalyzer.reconstructVtables(elf) { sym ->
                    sym.category != "other" || (sym.className?.endsWith("Packet") == true)
                }
                val allVtableCount = elf.symbols.count { it.mangledName.startsWith("_ZTV") }
                val dexAnalysis = if (options.includeDexAnalysis && extracted.dexFiles.isNotEmpty()) {
                    DexParser.analyzeDexFiles(extracted.dexFiles, elf)
                } else {
                    DexAnalysisResult(emptyList(), emptyList(), null, emptyList(), emptyList())
                }
                val protocolSummary = extractProtocolSummary(elf, apkMeta)
                val packets = if (options.decompilePackets) extractPacketSpecifications(elf, relevantVtables) else emptyList()
                val blockIds = if (options.extractRegistries) RegistryAndMechanicsAnalyzer.extractBlockIdMappings(elf) else emptyList()
                val itemIds = if (options.extractRegistries) RegistryAndMechanicsAnalyzer.extractItemIdMappings(elf) else emptyList()
                val entityIds = if (options.extractRegistries) RegistryAndMechanicsAnalyzer.extractEntityTypeMappings(elf) else emptyList()
                val biomeIds = if (options.extractRegistries) RegistryAndMechanicsAnalyzer.extractBiomeIdMappings(elf) else emptyList()
                val blockEntries = if (options.extractRegistries) extractRegistryCategory(elf, "block", "initBlocks") else emptyList()
                val itemEntries = if (options.extractRegistries) extractRegistryCategory(elf, "item", "initItems") else emptyList()
                val entityEntries = if (options.extractRegistries) extractRegistryCategory(elf, "entity", "initEntity") else emptyList()
                val worldChunkEntries = if (options.extractRegistries) extractRegistryCategory(elf, "world", "initBiomes") else emptyList()
                val nbtEntries = if (options.extractRegistries) extractRegistryCategory(elf, "nbt", null) else emptyList()
                val networkEntries = if (options.extractRegistries) extractRegistryCategory(elf, "network", null) else emptyList()

                outputJsonFile.parentFile?.mkdirs()
                streamJsonFile(outputJsonFile, options.prettyPrint) { jw ->
                    writeLegacySingleJson(
                        jw = jw,
                        elf = elf,
                        apkMeta = apkMeta,
                        dexAnalysis = dexAnalysis,
                        protocolSummary = protocolSummary,
                        packets = packets,
                        vtables = relevantVtables,
                        blockIds = blockIds,
                        itemIds = itemIds,
                        entityIds = entityIds,
                        biomeIds = biomeIds,
                        blocks = blockEntries,
                        items = itemEntries,
                        entities = entityEntries,
                        worldChunks = worldChunkEntries,
                        nbt = nbtEntries,
                        network = networkEntries,
                        includeAllSymbols = options.includeAllSymbols
                    )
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
                    dexClassesCount = dexAnalysis.spotlightClasses.size + dexAnalysis.otherClasses.size,
                    jniBindingsCount = dexAnalysis.jniBindings.size,
                    blockIdMappingsCount = blockIds.size,
                    itemIdMappingsCount = itemIds.size,
                    entityIdMappingsCount = entityIds.size,
                    biomeIdMappingsCount = biomeIds.size,
                    outputJsonSizeBytes = outputJsonFile.length(),
                    topSamplePackets = packets.take(10).map { "${it.className} [${it.packetIdHex}]" }
                )
            }
        } finally {
            if (extracted.soFile != inputFile && extracted.soFile.exists()) {
                extracted.soFile.delete()
            }
            for ((_, df) in extracted.dexFiles) {
                if (df.exists()) df.delete()
            }
        }
    }

    private fun streamJsonFile(file: File, pretty: Boolean, block: (JsonStreamWriter) -> Unit) {
        file.parentFile?.mkdirs()
        BufferedWriter(OutputStreamWriter(FileOutputStream(file), Charsets.UTF_8), 128 * 1024).use { bw ->
            JsonStreamWriter(bw, pretty = pretty).use { jw ->
                block(jw)
            }
        }
    }

    private fun decompileInnerCodecAndAuthHelpers(elf: ElfBinary): List<DecompiledMethod> {
        return RegistryAndMechanicsAnalyzer.decompileSubsystemMethods(
            elf = elf,
            roleLabel = "codec_or_auth",
            maxMethods = 140,
            maxBytesCap = 4096L,
            predicate = { sym ->
                val cls = sym.className ?: ""
                val mem = sym.memberName ?: ""
                cls == "PacketUtil" ||
                    cls == "ConnectionRequest" ||
                    cls == "Certificate" ||
                    cls == "WebToken" ||
                    cls == "NbtIo" ||
                    (cls == "RakNetNetworkPeer" && mem == "sendPacket") ||
                    (cls == "CompoundTag" && (mem == "write" || mem == "load"))
            }
        )
    }

    private fun decompileBlockAndWorldMechanics(elf: ElfBinary): List<DecompiledMethod> {
        return RegistryAndMechanicsAnalyzer.decompileSubsystemMethods(
            elf = elf,
            roleLabel = "block_or_chunk_mechanic",
            maxMethods = 64,
            maxBytesCap = 4096L,
            predicate = { sym ->
                val d = sym.demangledName
                d.startsWith("Block::Block(") ||
                    d.startsWith("Block::isSolid") ||
                    d.startsWith("Block::getAABB(") ||
                    d.startsWith("Block::addAABBs(") ||
                    d.startsWith("Block::getPlacementDataValue(") ||
                    d.startsWith("Block::setSolid(") ||
                    d.startsWith("BlockItem::useOn(") ||
                    d.startsWith("LevelChunk::serialize") ||
                    d.startsWith("LevelChunk::deserialize") ||
                    d.startsWith("LevelChunk::recalcHeightmap") ||
                    d.startsWith("FullChunkDataPacket::") ||
                    d.startsWith("ServerNetworkHandler::handle(RakNet::RakNetGUID const&, UseItemPacket*)") ||
                    d.startsWith("ServerNetworkHandler::handle(RakNet::RakNetGUID const&, RemoveBlockPacket*)")
            }
        )
    }

    private fun decompileInventoryAndContainerMechanics(elf: ElfBinary): List<DecompiledMethod> {
        return RegistryAndMechanicsAnalyzer.decompileSubsystemMethods(
            elf = elf,
            roleLabel = "inventory_or_container_mechanic",
            maxMethods = 96,
            maxBytesCap = 4096L,
            predicate = { sym ->
                val d = sym.demangledName
                d.startsWith("PacketUtil::writeItemInstance") ||
                    d.startsWith("PacketUtil::readItemInstance") ||
                    d.startsWith("Item::Item(") ||
                    d.startsWith("ItemInstance::ItemInstance(") ||
                    d.startsWith("Inventory::setupDefault") ||
                    d.startsWith("Inventory::selectSlot") ||
                    d.startsWith("Inventory::getSelectedSlot") ||
                    d.startsWith("Inventory::moveToSelectionSlot") ||
                    d.startsWith("Inventory::moveToSelectedSlot") ||
                    d.startsWith("Inventory::getLinkedSlot") ||
                    d.startsWith("FillingContainer::linkSlot") ||
                    d.startsWith("FillingContainer::unlinkSlot") ||
                    d.startsWith("FillingContainer::swapSlots") ||
                    d.startsWith("FillingContainer::replaceSlot") ||
                    d.startsWith("FillingContainer::dropSlot") ||
                    d.startsWith("FillingContainer::clearInventory") ||
                    d.startsWith("ServerPlayer::openContainer") ||
                    d.startsWith("ServerPlayer::openHorseInventory") ||
                    d.startsWith("FurnaceBlockEntity::getBurnDuration") ||
                    (d.startsWith("LegacyClientNetworkHandler::handle(") && (
                        d.contains("Container") || d.contains("MobEquipment") || d.contains("MobArmorEquipment")
                        )) ||
                    (d.startsWith("ServerNetworkHandler::handle(") && (
                        d.contains("Container") || d.contains("MobEquipment") || d.contains("MobArmorEquipment") ||
                            d.contains("DropItem") || d.contains("ItemFrameDropItem")
                        ))
            }
        )
    }

    private fun decompileMovementAndEntityMechanics(elf: ElfBinary): List<DecompiledMethod> {
        return RegistryAndMechanicsAnalyzer.decompileSubsystemMethods(
            elf = elf,
            roleLabel = "movement_or_entity_mechanic",
            maxMethods = 64,
            maxBytesCap = 6144L,
            predicate = { sym ->
                val d = sym.demangledName
                d.startsWith("SynchedEntityData::pack") ||
                    d.startsWith("SynchedEntityData::unpack") ||
                    d.startsWith("SynchedEntityData::_writeDataItem") ||
                    d.startsWith("SynchedEntityData::_createDataItem") ||
                    d.startsWith("SynchedEntityData::assignValues") ||
                    d.startsWith("Entity::move(") ||
                    d.startsWith("Mob::travel(") ||
                    d.startsWith("Player::normalTick(") ||
                    d.startsWith("LocalPlayer::normalTick(") ||
                    d.startsWith("RemotePlayer::normalTick(") ||
                    d.startsWith("Player::getRidingHeight(") ||
                    d.startsWith("Entity::setPos(") ||
                    d.startsWith("AdventureSettingsPacket::fillIn(") ||
                    d.startsWith("SharedAttributes::_loadAttribute") ||
                    (d.startsWith("ServerNetworkHandler::handle(") && (
                        d.contains("MovePlayerPacket") || d.contains("PlayerActionPacket") ||
                            d.contains("RiderJumpPacket") || d.contains("PlayerInputPacket") ||
                            d.contains("InteractPacket") || d.contains("AnimatePacket")
                        )) ||
                    (d.startsWith("LegacyClientNetworkHandler::handle(") && (
                        d.contains("MovePlayerPacket") || d.contains("AdventureSettingsPacket") ||
                            d.contains("AnimatePacket")
                        ))
            }
        )
    }

    // =========================================================================
    // Individual Split JSON Writers (00..06)
    // =========================================================================

    private fun write00ManifestAndApkJson(
        jw: JsonStreamWriter,
        generatedUtc: String,
        elf: ElfBinary,
        apkMeta: ApkMetadata,
        bundleFiles: List<SplitJsonFileEntry>
    ) {
        jw.beginObject()
        jw.name("schemaVersion").value(SCHEMA_VERSION)
        jw.name("fileRole").value("00_manifest_and_apk")
        jw.name("generatedAtUtc").value(generatedUtc)
        jw.name("purpose").value("Master index of the split MCPE 0.15.10 reverse-engineering JSON bundle + APK metadata, en_US-pocket.lang localizations & ELF32 header/sections.")

        jw.name("bundleFiles").beginArray()
        for (f in bundleFiles) {
            jw.beginObject()
            jw.name("fileName").value(f.fileName)
            jw.name("category").value(f.category)
            jw.name("description").value(f.description)
            jw.name("sizeBytes").value(f.sizeBytes)
            jw.endObject()
        }
        jw.endArray()

        writeApkMetadataObject(jw, apkMeta)
        writeElfHeaderObject(jw, elf)
        jw.endObject()
    }

    private fun write01ClassesDexJson(
        jw: JsonStreamWriter,
        generatedUtc: String,
        dex: DexAnalysisResult
    ) {
        jw.beginObject()
        jw.name("schemaVersion").value(SCHEMA_VERSION)
        jw.name("fileRole").value("01_classes_dex")
        jw.name("generatedAtUtc").value(generatedUtc)
        jw.name("purpose").value("Reverse-engineered Android classes.dex Dalvik bytecode, static field constants, com.mojang.minecraftpe.* classes & Java-to-libminecraftpe.so JNI native bindings.")

        jw.name("dexFiles").beginArray()
        for (d in dex.dexSummaries) {
            jw.beginObject()
            jw.name("dexEntryName").value(d.dexEntryName)
            jw.name("dexVersion").value(d.dexVersion)
            jw.name("fileSizeBytes").value(d.fileSizeBytes)
            jw.name("sha1SignatureHex").value(d.sha1SignatureHex)
            jw.name("stringCount").value(d.stringCount)
            jw.name("typeCount").value(d.typeCount)
            jw.name("protoCount").value(d.protoCount)
            jw.name("fieldCount").value(d.fieldCount)
            jw.name("methodCount").value(d.methodCount)
            jw.name("classCount").value(d.classCount)
            jw.endObject()
        }
        jw.endArray()

        jw.name("jniOnLoad")
        if (dex.jniOnLoadDecompiled != null) {
            writeDecompiledMethod(jw, dex.jniOnLoadDecompiled, false)
        } else {
            jw.nullValue()
        }

        jw.name("jniNativeBindings").beginArray()
        for (b in dex.jniBindings) {
            jw.beginObject()
            jw.name("javaClass").value(b.javaClassName)
            jw.name("javaMethod").value(b.javaMethodName)
            jw.name("javaSignature").value(b.javaSignature)
            jw.name("expectedJniSymbol").value(b.expectedJniSymbol)
            jw.name("resolvedSoSymbol").value(b.resolvedSoSymbol)
            jw.name("resolvedVirtualAddressHex").value(b.resolvedVirtualAddressHex)
            jw.name("resolvedFileOffsetHex").value(b.resolvedFileOffsetHex)
            jw.endObject()
        }
        jw.endArray()

        jw.name("mojangAndSpotlightClasses").beginArray()
        for (cls in dex.spotlightClasses) writeDexClass(jw, cls, includeCodeDetails = true)
        jw.endArray()

        jw.name("otherDexClasses").beginArray()
        for (cls in dex.otherClasses) writeDexClass(jw, cls, includeCodeDetails = false)
        jw.endArray()

        jw.endObject()
    }

    private fun write02ProtocolAndPacketsJson(
        jw: JsonStreamWriter,
        generatedUtc: String,
        is64: Boolean,
        protocolSummary: ProtocolConstantsSummary,
        innerCodecs: List<DecompiledMethod>,
        packets: List<PacketSpecification>
    ) {
        jw.beginObject()
        jw.name("schemaVersion").value(SCHEMA_VERSION)
        jw.name("fileRole").value("02_protocol_and_packets")
        jw.name("generatedAtUtc").value(generatedUtc)
        jw.name("purpose").value("Complete MCPE 0.15.10 (Protocol 84 / RakNet 7) packet framing, all 65 packet wire read/write schemas, PacketUtil codecs, NBT I/O & offline JWT Login codecs.")

        writeProtocolSummaryObject(jw, protocolSummary, is64)

        jw.name("innerCodecAndAuthHelpers").beginArray()
        innerCodecs.forEach { writeDecompiledMethod(jw, it, is64) }
        jw.endArray()

        writePacketsArray(jw, "packets", packets, is64)
        jw.endObject()
    }

    private fun write03BlocksAndWorldJson(
        jw: JsonStreamWriter,
        generatedUtc: String,
        is64: Boolean,
        elf: ElfBinary,
        apkMeta: ApkMetadata,
        blockIds: List<NumericIdMapping>,
        blockEntityIds: List<NumericIdMapping>,
        biomeIds: List<NumericIdMapping>,
        mechanics: List<DecompiledMethod>,
        packets: List<PacketSpecification>,
        blockSyms: List<RegistrySymbolEntry>,
        worldSyms: List<RegistrySymbolEntry>
    ) {
        jw.beginObject()
        jw.name("schemaVersion").value(SCHEMA_VERSION)
        jw.name("fileRole").value("03_blocks_and_world")
        jw.name("generatedAtUtc").value(generatedUtc)
        jw.name("purpose").value("MCPE 0.15.10 Block numeric IDs, Block::m* property arrays, AABB/collision, BlockEntity IDs, Biome IDs, LevelChunk 16x16x128 serialization, block/chunk packets & vanilla/blocks.json.")

        writeNumericIdMappingsArray(jw, "blockIdRegistry", blockIds)
        writeNumericIdMappingsArray(jw, "blockEntityIdRegistry", blockEntityIds)
        writeNumericIdMappingsArray(jw, "biomeIdRegistry", biomeIds)

        jw.name("blockStaticArraysAndPointers").beginArray()
        elf.symbols.filter {
            it.type == "OBJECT" && (it.demangledName.startsWith("Block::m") || it.demangledName.startsWith("Block::SOUND_"))
        }.forEach { sym ->
            jw.beginObject()
            jw.name("demangled").value(sym.demangledName)
            jw.name("mangled").value(sym.mangledName)
            jw.name("virtualAddressHex").value(sym.virtualAddress.toHexAddr(is64))
            jw.name("fileOffsetHex").value(sym.fileOffset?.toHexAddr(is64))
            jw.name("sizeBytes").value(sym.size)
            jw.endObject()
        }
        jw.endArray()

        jw.name("blockAndChunkMechanicsDecompiled").beginArray()
        mechanics.forEach { writeDecompiledMethod(jw, it, is64) }
        jw.endArray()

        writePacketsArray(jw, "blockAndWorldPackets", packets, is64)

        jw.name("bundledVanillaBlockAssets").beginObject()
        apkMeta.bundledJsonAssets
            .filterKeys { it.contains("block") || it.contains("terrain_texture") }
            .forEach { (path, rawJson) ->
                jw.name(path).rawJsonOrStringValue(rawJson)
            }
        jw.endObject()

        writeRegistryArray(jw, "blockSymbols", blockSyms)
        writeRegistryArray(jw, "worldAndBiomeSymbols", worldSyms)
        jw.endObject()
    }

    private fun write04ItemsAndInventoryJson(
        jw: JsonStreamWriter,
        generatedUtc: String,
        is64: Boolean,
        elf: ElfBinary,
        apkMeta: ApkMetadata,
        itemIds: List<NumericIdMapping>,
        mechanics: List<DecompiledMethod>,
        packets: List<PacketSpecification>,
        itemSyms: List<RegistrySymbolEntry>
    ) {
        jw.beginObject()
        jw.name("schemaVersion").value(SCHEMA_VERSION)
        jw.name("fileRole").value("04_items_and_inventory")
        jw.name("generatedAtUtc").value(generatedUtc)
        jw.name("purpose").value("MCPE 0.15.10 Item numeric IDs, ItemInstance wire codec, linked hotbar & window/container IDs (0x00, 0x78, 0x79, 0x7a), crafting/furnace, inventory packets & vanilla/items.json.")

        jw.name("inventoryTranslationNotes").beginObject()
        jw.name("specialWindowIds").value("0x00 = Player main inventory, 0x78 (120) = Armor container (4 slots), 0x79 (121) = Creative inventory, 0x7A (122) = Hotbar linked-slot mapping, 0xFF = Drop/cursor.")
        jw.name("linkedHotbarModel").value("MCPE 0.15.10 FillingContainer maintains linked slots where hotbar indices 0..8 point to inventory indices 9..44; MobEquipmentPacket carries both slot and selectedSlot + ContainerId.")
        jw.name("itemIdFormula").value("Item::Item(name, rawCtorId) stores mId = rawCtorId + 256 (e.g. iron_shovel rawCtorId=0 -> itemId=256).")
        jw.endObject()

        writeNumericIdMappingsArray(jw, "itemIdRegistry", itemIds)

        jw.name("itemStaticArraysAndTiers").beginArray()
        elf.symbols.filter {
            it.type == "OBJECT" && (it.demangledName.startsWith("Item::") || it.demangledName.startsWith("ArmorItem::"))
        }.forEach { sym ->
            jw.beginObject()
            jw.name("demangled").value(sym.demangledName)
            jw.name("mangled").value(sym.mangledName)
            jw.name("virtualAddressHex").value(sym.virtualAddress.toHexAddr(is64))
            jw.name("fileOffsetHex").value(sym.fileOffset?.toHexAddr(is64))
            jw.name("sizeBytes").value(sym.size)
            jw.endObject()
        }
        jw.endArray()

        jw.name("inventoryAndContainerMechanicsDecompiled").beginArray()
        mechanics.forEach { writeDecompiledMethod(jw, it, is64) }
        jw.endArray()

        writePacketsArray(jw, "inventoryAndCraftingPackets", packets, is64)

        jw.name("bundledVanillaItemAssets").beginObject()
        apkMeta.bundledJsonAssets
            .filterKeys { it.contains("item") }
            .forEach { (path, rawJson) ->
                jw.name(path).rawJsonOrStringValue(rawJson)
            }
        jw.endObject()

        writeRegistryArray(jw, "itemAndContainerSymbols", itemSyms)
        jw.endObject()
    }

    private fun write05EntitiesAndMovementJson(
        jw: JsonStreamWriter,
        generatedUtc: String,
        is64: Boolean,
        elf: ElfBinary,
        entityIds: List<NumericIdMapping>,
        metaDefs: List<EntityMetadataDefinition>,
        mechanics: List<DecompiledMethod>,
        packets: List<PacketSpecification>,
        entitySyms: List<RegistrySymbolEntry>
    ) {
        jw.beginObject()
        jw.name("schemaVersion").value(SCHEMA_VERSION)
        jw.name("fileRole").value("05_entities_and_movement")
        jw.name("generatedAtUtc").value(generatedUtc)
        jw.name("purpose").value("MCPE 0.15.10 EntityType numeric IDs, SynchedEntityData metadata keys & wire codec, SharedAttributes, Player/Mob/Entity movement physics & eye-height offsets, and movement/entity packets.")

        jw.name("movementTranslationNotes").beginObject()
        jw.name("playerEyeHeightOffset").value("MCPE 0.15.10 MovePlayerPacket (0x10) transmits Player eye-level Y (feetY + 1.62f heightOffset), plus pitch, headYaw, yaw, mode (0=Normal, 1=Reset, 2=Teleport, 3=Rotation) & onGround.")
        jw.name("entityDataWireFormat").value("SynchedEntityData writes header byte ((dataItemType << 5) | (keyId & 0x1F)) per item terminated by 0x7F: type 0=Byte, 1=Short(LE), 2=Int(LE), 3=Float(LE), 4=String, 5=ItemInstance, 6=BlockPos(3xIntLE), 7=Int64(LE), 8=Vec3(3xFloatLE).")
        jw.endObject()

        writeNumericIdMappingsArray(jw, "entityTypeRegistry", entityIds)

        jw.name("entityMetadataDefinitions").beginArray()
        for (md in metaDefs) {
            jw.beginObject()
            jw.name("ownerClass").value(md.ownerClass)
            jw.name("keyId").value(md.keyId)
            jw.name("keyIdHex").value("0x%02x".format(md.keyId))
            jw.name("dataType").value(md.dataType)
            jw.name("usageOrDefContext").value(md.initialValueHint)
            jw.name("callSiteHex").value(md.callSiteHex)
            jw.endObject()
        }
        jw.endArray()

        jw.name("sharedAttributeObjects").beginArray()
        elf.symbols.filter {
            it.demangledName.startsWith("SharedAttributes::") && it.type == "OBJECT"
        }.forEach { sym ->
            jw.beginObject()
            jw.name("demangled").value(sym.demangledName)
            jw.name("mangled").value(sym.mangledName)
            jw.name("virtualAddressHex").value(sym.virtualAddress.toHexAddr(is64))
            jw.name("sizeBytes").value(sym.size)
            jw.endObject()
        }
        jw.endArray()

        jw.name("movementAndEntityMechanicsDecompiled").beginArray()
        mechanics.forEach { writeDecompiledMethod(jw, it, is64) }
        jw.endArray()

        writePacketsArray(jw, "entityAndMovementPackets", packets, is64)
        writeRegistryArray(jw, "entitySymbols", entitySyms)
        jw.endObject()
    }

    private fun write06VtablesAndSymbolsJson(
        jw: JsonStreamWriter,
        generatedUtc: String,
        elf: ElfBinary,
        vtables: List<ReconstructedVtable>,
        includeAllSymbols: Boolean
    ) {
        val is64 = elf.is64Bit
        jw.beginObject()
        jw.name("schemaVersion").value(SCHEMA_VERSION)
        jw.name("fileRole").value("06_vtables_and_symbols")
        jw.name("generatedAtUtc").value(generatedUtc)
        jw.name("purpose").value("Reconstructed C++ _ZTV* virtual method tables and complete demangled ELF symbol & file-offset table for libminecraftpe.so.")

        writeVtablesArray(jw, vtables, is64)

        if (includeAllSymbols) {
            writeSymbolsArray(jw, elf, is64)
        }
        jw.endObject()
    }

    // =========================================================================
    // Shared JSON Section Helpers
    // =========================================================================

    private fun writeApkMetadataObject(jw: JsonStreamWriter, apkMeta: ApkMetadata) {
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
        jw.name("dexEntryPaths").beginArray()
        apkMeta.dexEntryPaths.forEach { jw.value(it) }
        jw.endArray()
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
    }

    private fun writeElfHeaderObject(jw: JsonStreamWriter, elf: ElfBinary) {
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
    }

    private fun writeProtocolSummaryObject(
        jw: JsonStreamWriter,
        protocolSummary: ProtocolConstantsSummary,
        is64: Boolean
    ) {
        jw.name("protocolSummary").beginObject()
        jw.name("targetMcpeVersionGuess").value(protocolSummary.targetMcpeVersionGuess)
        jw.name("networkProtocolVersion").value(protocolSummary.networkProtocolVersion)
        jw.name("raknetProtocolVersion").value(protocolSummary.raknetProtocolVersion)
        jw.name("raknetWrapperByteHex").value(
            protocolSummary.packetIdBaseOffset?.let { "0x%02x".format(it) }
        )
        jw.name("translationNotes").beginObject()
        jw.name("framing").value("MCPE 0.15.10 prefixes RakNet game payloads with 0xFE followed by raw Packet::getId() (0x01..0x41) — unlike 0.14.x, 0.15.10 does NOT add 0x8E to packet IDs.")
        jw.name("authentication").value("0.15.10 servers typically run xbox-auth=off (offline/cracked); LoginPacket (0x01) uses protocol Int32BE (84) + LongString (Int32BE len + raw zlib-compressed [Int32LE chainLen][JSON {\"chain\":[...]}][Int32LE skinJwtLen][skinJwt]).")
        jw.name("batching").value("0.15.10 BatchPacket (0x06) wraps Int32BE compressedLen + zlib-compressed sub-packets framed as [Int32BE subLen][1-byte raw packetId (0x01..0x41)][payload]; modern 1.21.111 uses 0xFE + VarInt-framed sub-packets with negotiated compression/encryption.")
        jw.name("chunks").value("0.15.10 FullChunkDataPacket (0x34) uses classic 16x16x128 column arrays (chunkX Int32BE, chunkZ Int32BE, order Byte, LongString payload: blockIds[32768] + blockData[16384] + skyLight[16384] + blockLight[16384] + heightMap[256] + biomeColors[1024] + Int32LE extraDataCount + BlockEntity NBT); 1.21.111 uses paletted 16x16x16 SubChunks.")
        jw.endObject()
        jw.name("detectedSharedConstants").beginObject()
        protocolSummary.detectedConstants.forEach { (k, v) -> jw.name(k).anyValue(v) }
        jw.endObject()
        jw.name("createPacketFactory")
        if (protocolSummary.createPacketDecompiled != null) {
            writeDecompiledMethod(jw, protocolSummary.createPacketDecompiled, is64)
        } else {
            jw.nullValue()
        }
        jw.endObject()
    }

    private fun writePacketsArray(
        jw: JsonStreamWriter,
        key: String,
        packets: List<PacketSpecification>,
        is64: Boolean
    ) {
        jw.name(key).beginArray()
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
            pkt.writeLayout.forEach { writeWireOp(jw, it, is64) }
            jw.endArray()

            jw.name("readLayout").beginArray()
            pkt.readLayout.forEach { writeWireOp(jw, it, is64) }
            jw.endArray()

            jw.name("methods").beginArray()
            pkt.methods.forEach { writeDecompiledMethod(jw, it, is64) }
            jw.endArray()

            jw.endObject()
        }
        jw.endArray()
    }

    private fun writeNumericIdMappingsArray(
        jw: JsonStreamWriter,
        key: String,
        mappings: List<NumericIdMapping>
    ) {
        jw.name(key).beginArray()
        for (m in mappings) {
            jw.beginObject()
            jw.name("id").value(m.id)
            jw.name("idHex").value(m.id?.let { if (it in 0..255) "0x%02x".format(it) else "0x%04x".format(it) })
            if (m.rawConstructorId != null && m.rawConstructorId != m.id) {
                jw.name("rawConstructorId").value(m.rawConstructorId)
                jw.name("rawConstructorIdHex").value("0x%06x".format(m.rawConstructorId))
            }
            jw.name("name").value(m.name)
            jw.name("cppClass").value(m.cppClass)
            jw.name("staticSymbol").value(m.staticSymbol)
            jw.name("callSiteHex").value(m.callSiteHex)
            jw.endObject()
        }
        jw.endArray()
    }

    private fun writeDexClass(jw: JsonStreamWriter, cls: DexClassInfo, includeCodeDetails: Boolean) {
        jw.beginObject()
        jw.name("className").value(cls.className)
        jw.name("packageName").value(cls.packageName)
        jw.name("superClass").value(cls.superClass)
        jw.name("accessFlags").value(cls.accessFlags)
        jw.name("sourceFile").value(cls.sourceFile)
        if (cls.interfaces.isNotEmpty()) {
            jw.name("interfaces").beginArray()
            cls.interfaces.forEach { jw.value(it) }
            jw.endArray()
        }

        jw.name("fields").beginArray()
        for (f in cls.fields) {
            jw.beginObject()
            jw.name("name").value(f.name)
            jw.name("type").value(f.type)
            jw.name("accessFlags").value(f.accessFlags)
            if (f.staticValue != null) {
                jw.name("staticValue").anyValue(f.staticValue)
            }
            jw.endObject()
        }
        jw.endArray()

        jw.name("methods").beginArray()
        for (m in cls.methods) {
            jw.beginObject()
            jw.name("name").value(m.name)
            jw.name("returnType").value(m.returnType)
            jw.name("parameters").beginArray()
            m.parameterTypes.forEach { jw.value(it) }
            jw.endArray()
            jw.name("accessFlags").value(m.accessFlags)
            if (m.isNative) jw.name("isNative").value(true)
            if (m.codeOffsetHex != null) {
                jw.name("codeOffsetHex").value(m.codeOffsetHex)
                jw.name("instructionUnits").value(m.instructionUnits)
            }
            if (includeCodeDetails || m.name == "<clinit>") {
                if (m.referencedStrings.isNotEmpty()) {
                    jw.name("referencedStrings").beginArray()
                    m.referencedStrings.forEach { jw.value(it) }
                    jw.endArray()
                }
                if (m.intConstants.isNotEmpty()) {
                    jw.name("intConstants").beginArray()
                    m.intConstants.forEach { jw.value(it) }
                    jw.endArray()
                }
                if (m.invokedMethods.isNotEmpty()) {
                    jw.name("invokedMethods").beginArray()
                    m.invokedMethods.forEach { jw.value(it) }
                    jw.endArray()
                }
                if (m.accessedFields.isNotEmpty()) {
                    jw.name("accessedFields").beginArray()
                    m.accessedFields.forEach { jw.value(it) }
                    jw.endArray()
                }
            }
            jw.endObject()
        }
        jw.endArray()

        jw.endObject()
    }

    private fun writeVtablesArray(jw: JsonStreamWriter, vtables: List<ReconstructedVtable>, is64: Boolean) {
        jw.name("vtables").beginArray()
        for (vt in vtables) {
            jw.beginObject()
            jw.name("className").value(vt.className)
            jw.name("mangledSymbol").value(vt.mangledVtableSymbol)
            jw.name("vtableAddressHex").value(vt.vtableVirtualAddress.toHexAddr(is64))
            jw.name("fileOffsetHex").value(vt.vtableFileOffset?.toHexAddr(is64))
            jw.name("parentClass").value(vt.parentClassName)
            jw.name("slots").beginArray()
            for (slot in vt.slots) {
                jw.beginObject()
                jw.name("slotIndex").value(slot.slotIndex)
                jw.name("targetAddressHex").value(slot.targetVirtualAddress.toHexAddr(is64))
                jw.name("targetFileOffsetHex").value(slot.targetFileOffset?.toHexAddr(is64))
                jw.name("isThumb").value(slot.isThumb)
                jw.name("mangledSymbol").value(slot.mangledSymbol)
                jw.name("demangledSymbol").value(slot.demangledSymbol)
                jw.endObject()
            }
            jw.endArray()
            jw.endObject()
        }
        jw.endArray()
    }

    private fun writeSymbolsArray(jw: JsonStreamWriter, elf: ElfBinary, is64: Boolean) {
        jw.name("symbols").beginArray()
        for (sym in elf.symbols) {
            if (sym.mangledName.isEmpty() || sym.mangledName.startsWith("$")) continue
            jw.beginObject()
            jw.name("mangled").value(sym.mangledName)
            jw.name("demangled").value(sym.demangledName)
            jw.name("vaddrHex").value(sym.virtualAddress.toHexAddr(is64))
            jw.name("fileOffsetHex").value(sym.fileOffset?.toHexAddr(is64))
            jw.name("size").value(sym.size)
            jw.name("thumb").value(sym.isThumb)
            jw.name("type").value(sym.type)
            jw.name("category").value(sym.category)
            jw.endObject()
        }
        jw.endArray()
    }

    private fun writeLegacySingleJson(
        jw: JsonStreamWriter,
        elf: ElfBinary,
        apkMeta: ApkMetadata,
        dexAnalysis: DexAnalysisResult,
        protocolSummary: ProtocolConstantsSummary,
        packets: List<PacketSpecification>,
        vtables: List<ReconstructedVtable>,
        blockIds: List<NumericIdMapping>,
        itemIds: List<NumericIdMapping>,
        entityIds: List<NumericIdMapping>,
        biomeIds: List<NumericIdMapping>,
        blocks: List<RegistrySymbolEntry>,
        items: List<RegistrySymbolEntry>,
        entities: List<RegistrySymbolEntry>,
        worldChunks: List<RegistrySymbolEntry>,
        nbt: List<RegistrySymbolEntry>,
        network: List<RegistrySymbolEntry>,
        includeAllSymbols: Boolean
    ) {
        val is64 = elf.is64Bit
        jw.beginObject()
        jw.name("schemaVersion").value(SCHEMA_VERSION)
        jw.name("generatedAtUtc").value(currentIsoUtc())
        jw.name("purpose").value("MCPE 0.15.10 (armeabi-v7a + classes.dex) reverse-engineered protocol, vtables, wire schemas, registries & offsets for 1.21.111 <-> 0.15.10 translation layer")

        writeApkMetadataObject(jw, apkMeta)
        writeElfHeaderObject(jw, elf)
        writeProtocolSummaryObject(jw, protocolSummary, is64)

        jw.name("dexSummary").beginObject()
        jw.name("jniBindingsCount").value(dexAnalysis.jniBindings.size)
        jw.name("spotlightClassesCount").value(dexAnalysis.spotlightClasses.size)
        jw.name("otherClassesCount").value(dexAnalysis.otherClasses.size)
        jw.endObject()

        writePacketsArray(jw, "packets", packets, is64)
        writeVtablesArray(jw, vtables, is64)

        jw.name("gameRegistriesAndOffsets").beginObject()
        writeNumericIdMappingsArray(jw, "blockIdRegistry", blockIds)
        writeNumericIdMappingsArray(jw, "itemIdRegistry", itemIds)
        writeNumericIdMappingsArray(jw, "entityTypeRegistry", entityIds)
        writeNumericIdMappingsArray(jw, "biomeIdRegistry", biomeIds)
        writeRegistryArray(jw, "blocks", blocks)
        writeRegistryArray(jw, "items", items)
        writeRegistryArray(jw, "entitiesAndMetadata", entities)
        writeRegistryArray(jw, "worldBiomesAndChunks", worldChunks)
        writeRegistryArray(jw, "nbtTagsAndIo", nbt)
        writeRegistryArray(jw, "networkAndStreams", network)
        jw.endObject()

        if (includeAllSymbols) {
            writeSymbolsArray(jw, elf, is64)
        }
        jw.endObject()
    }

    // =========================================================================
    // Core Protocol & Packet Extraction
    // =========================================================================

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

            val candidateMap = LinkedHashMap<String, ElfSymbol>()
            for (m in directMethods) candidateMap[m.mangledName] = m
            if (vt != null) {
                for (slot in vt.slots) {
                    val mSym = slot.mangledSymbol ?: continue
                    if (mSym.startsWith("_ZN") && !mSym.contains("PacketD")) {
                        val resolved = elf.symbolByVaddr[slot.targetVirtualAddress]
                        if (resolved != null && resolved.className != "Packet") {
                            candidateMap.putIfAbsent(resolved.mangledName, resolved)
                        }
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

        if (m.intConstants.isNotEmpty()) {
            jw.name("intConstants").beginArray()
            m.intConstants.forEach { jw.value(it) }
            jw.endArray()
        }

        if (m.floatConstants.isNotEmpty()) {
            jw.name("floatConstants").beginArray()
            m.floatConstants.forEach { jw.value(it) }
            jw.endArray()
        }

        if (m.wireOperations.isNotEmpty()) {
            jw.name("wireOperations").beginArray()
            m.wireOperations.forEach { writeWireOp(jw, it, is64Bit) }
            jw.endArray()
        }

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

    private fun currentIsoUtc(): String {
        val isoFmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        return isoFmt.format(Date())
    }
}
