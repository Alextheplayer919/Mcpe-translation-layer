package io.mcpe.extractor

import io.mcpe.extractor.core.ExtractionOptions
import io.mcpe.extractor.core.ItaniumDemangler
import io.mcpe.extractor.core.MiniJson
import io.mcpe.extractor.core.TranslationLayerExtractor
import io.mcpe.extractor.nativebridge.RustGhidraBridge
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

class ExtractorEngineTest {

    @Test
    fun testMiniJsonParsesPagedRootArrays() {
        val records = MiniJson.parseArray("""[{"id":1},{"id":2}]""")
        assertEquals(2, records.size)
        assertEquals(1L, (records[0] as Map<*, *>)["id"])
        assertEquals(2L, (records[1] as Map<*, *>)["id"])
    }


    @Test
    fun testItaniumDemanglerMcpeAndVariadicPackSymbols() {
        val loginWrite = ItaniumDemangler.demangle("_ZNK11LoginPacket5writeEPN6RakNet9BitStreamE")
        assertEquals("LoginPacket::write(RakNet::BitStream*) const", loginWrite.fullSignature)
        assertEquals("LoginPacket", loginWrite.className)
        assertEquals("write", loginWrite.memberName)

        val variadicEmplace = ItaniumDemangler.demangle(
            "_ZNSt6vectorI12ItemInstanceSaIS0_EE19_M_emplace_back_auxIJS0_EEEvDpOT_"
        )
        assertTrue(variadicEmplace.fullSignature.contains("_M_emplace_back_aux<ItemInstance>"))
        assertTrue(variadicEmplace.fullSignature.contains("T0&&..."))

        val vtable = ItaniumDemangler.demangle("_ZTV11LoginPacket")
        assertEquals("vtable for LoginPacket", vtable.fullSignature)
        assertEquals("LoginPacket", vtable.className)
    }

    @Test
    fun testMultiJsonBundleWithClassesDexBlocksInventoryAndMovement() {
        val tempDir = Files.createTempDirectory("mcpe_re_bundle_test").toFile()
        try {
            val apkFile = File(tempDir, "mcpe_0.15.10_synthetic.apk")
            val bundleDir = File(tempDir, "bundle_out")
            val bundleZip = File(tempDir, "mcpe_0.15.10_re_bundle.zip")
            val workDir = File(tempDir, "work")

            val soBytes = buildSyntheticArmeabiV7aMcpeSo()
            val dexBytes = buildSyntheticClassesDex()

            ZipOutputStream(FileOutputStream(apkFile)).use { zos ->
                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write(dexBytes)
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("lib/armeabi-v7a/libminecraftpe.so"))
                zos.write(soBytes)
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("assets/loc/en_US-pocket.lang"))
                zos.write(
                    """
                    tile.stone.name=Stone
                    tile.grass.name=Grass Block
                    item.shovelIron.name=Iron Shovel
                    container.chest=Chest
                    """.trimIndent().toByteArray(Charsets.UTF_8)
                )
                zos.closeEntry()

                // Include Mojang-style comment + trailing comma to verify JSON asset sanitizer
                zos.putNextEntry(ZipEntry("assets/resourcepacks/vanilla/blocks.json"))
                zos.write(
                    """
                    {
                      // Vanilla stone block definition
                      "stone": { "sound": "stone", },
                    }
                    """.trimIndent().toByteArray(Charsets.UTF_8)
                )
                zos.closeEntry()
            }

            val summary = TranslationLayerExtractor.analyzeAndExportBundle(
                inputFile = apkFile,
                sourceDisplayName = apkFile.name,
                workDir = workDir,
                bundleDir = bundleDir,
                outputBundleZipFile = bundleZip,
                options = ExtractionOptions(
                    decompilePackets = true,
                    extractRegistries = true,
                    includeDexAnalysis = true,
                    includeAllSymbols = true,
                    prettyPrint = true
                )
            )

            assertEquals("armeabi-v7a", summary.abi)
            assertEquals(4, summary.langEntriesCount)
            assertEquals(3, summary.packetsFound) // LoginPacket + BatchPacket + MovePlayerPacket
            assertEquals(3, summary.packetsWithResolvedIds)
            assertEquals(1, summary.dexClassesCount)
            assertEquals(1, summary.jniBindingsCount)
            assertEquals(1, summary.blockIdMappingsCount)
            assertEquals(1, summary.itemIdMappingsCount)
            assertEquals(1, summary.biomeIdMappingsCount)
            assertEquals(1, summary.entityIdMappingsCount)
            assertEquals(7, summary.splitFiles.size)
            assertTrue(bundleZip.exists() && bundleZip.length() > 500L)

            ZipFile(bundleZip).use { zf ->
                val entryNames = zf.entries().asSequence().map { it.name }.toList()
                assertEquals(
                    listOf(
                        "00_manifest_and_apk.json",
                        "01_classes_dex.json",
                        "02_protocol_and_packets.json",
                        "03_blocks_and_world.json",
                        "04_items_and_inventory.json",
                        "05_entities_and_movement.json",
                        "06_vtables_and_symbols.json"
                    ),
                    entryNames
                )

                val j00 = zf.getInputStream(zf.getEntry("00_manifest_and_apk.json")).bufferedReader().readText()
                assertTrue(j00.contains("\"schemaVersion\": \"1.2.1\""))
                assertTrue(j00.contains("\"tile.stone.name\": \"Stone\""))
                assertTrue(j00.contains("\"container.chest\": \"Chest\""))

                val j01 = zf.getInputStream(zf.getEntry("01_classes_dex.json")).bufferedReader().readText()
                assertTrue(j01.contains("\"className\": \"com.mojang.minecraftpe.MainActivity\""))
                assertTrue(j01.contains("\"javaMethod\": \"nativeRegisterThis\""))
                assertTrue(j01.contains("\"resolvedSoSymbol\": \"Java_com_mojang_minecraftpe_MainActivity_nativeRegisterThis\""))
                assertTrue(j01.contains("\"minecraftpe\""))

                val j02 = zf.getInputStream(zf.getEntry("02_protocol_and_packets.json")).bufferedReader().readText()
                assertTrue(j02.contains("\"raknetWrapperByteHex\": \"0xfe\""))
                assertFalse(j02.contains("\"wireType\": \"Bool\""))
                assertTrue(j02.contains("\"wireType\": \"Int32BE_or_Float32BE\""))
                assertTrue(j02.contains("\"wireType\": \"LongString (Int32BE len + bytes)\""))

                val j03 = zf.getInputStream(zf.getEntry("03_blocks_and_world.json")).bufferedReader().readText()
                val blockRegJson = j03.substringBefore("blockEntityIdRegistry")
                assertTrue(blockRegJson.contains("\"name\": \"stone\""))
                assertTrue(blockRegJson.contains("\"id\": 1"))
                assertTrue(blockRegJson.contains("\"cppClass\": \"StoneBlock\""))
                assertTrue(blockRegJson.contains("\"staticSymbol\": \"Block::mStone\""))
                assertTrue(j03.contains("\"name\": \"Plains\""))
                assertTrue(j03.contains("\"staticSymbol\": \"Biome::plains\""))
                assertTrue(j03.contains("\"sound\": \"stone\""))

                val j04 = zf.getInputStream(zf.getEntry("04_items_and_inventory.json")).bufferedReader().readText()
                assertTrue(j04.contains("\"name\": \"iron_shovel\""))
                assertTrue(j04.contains("\"id\": 256"))
                assertTrue(j04.contains("\"rawConstructorId\": 0"))
                assertTrue(j04.contains("\"cppClass\": \"ShovelItem\""))

                val j05 = zf.getInputStream(zf.getEntry("05_entities_and_movement.json")).bufferedReader().readText()
                assertTrue(j05.contains("\"className\": \"MovePlayerPacket\""))
                assertTrue(j05.contains("\"packetIdHex\": \"0x10\""))
                assertTrue(j05.contains("\"name\": \"Chicken\""))
                assertTrue(j05.contains("\"rawConstructorIdHex\": \"0x00080a\""))
                assertTrue(j05.contains("\"ownerClass\": \"Entity\""))
                assertTrue(j05.contains("\"dataType\": \"Byte (0)\""))
                assertTrue(j05.contains("\"usageOrDefContext\": \"defined in Entity::_init\""))
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    /**
     * Builds a minimal valid Android Dalvik `classes.dex` (`dex\n035\0`) defining:
     * `com.mojang.minecraftpe.MainActivity` extends `java.lang.Object` with:
     *   - `<clinit>()V`: `const-string v0, "minecraftpe"` ; `return-void`
     *   - `public native void nativeRegisterThis()`
     */
    private fun buildSyntheticClassesDex(): ByteArray {
        val buf = ByteBuffer.allocate(0x400).order(ByteOrder.LITTLE_ENDIAN)

        // Strings MUST be sorted lexicographically per DEX spec:
        // 0: "<clinit>"
        // 1: "Lcom/mojang/minecraftpe/MainActivity;"
        // 2: "Ljava/lang/Object;"
        // 3: "V"
        // 4: "minecraftpe"
        // 5: "nativeRegisterThis"
        val dexStrings = listOf(
            "<clinit>",
            "Lcom/mojang/minecraftpe/MainActivity;",
            "Ljava/lang/Object;",
            "V",
            "minecraftpe",
            "nativeRegisterThis"
        )

        val stringIdsOff = 0x70
        val typeIdsOff = 0x90    // 3 types: [0]=MainActivity(1), [1]=Object(2), [2]=V(3)
        val protoIdsOff = 0xA0   // 1 proto: ()V -> shorty=3("V"), returnType=2(V), paramsOff=0
        val methodIdsOff = 0xB0  // 2 methods: [0]=MainActivity.<clinit>()V, [1]=MainActivity.nativeRegisterThis()V
        val classDefsOff = 0xC0  // 1 class_def (32 bytes)
        val codeItemOff = 0x100  // <clinit> code_item
        val classDataOff = 0x130 // class_data_item
        var strDataCursor = 0x180

        for ((idx, s) in dexStrings.withIndex()) {
            buf.putInt(stringIdsOff + idx * 4, strDataCursor)
            val utfBytes = s.toByteArray(Charsets.UTF_8)
            buf.put(strDataCursor++, s.length.toByte()) // ULEB128 utf16_size (< 128)
            for (b in utfBytes) buf.put(strDataCursor++, b)
            buf.put(strDataCursor++, 0)
        }

        // type_ids: [0]=1 (MainActivity), [1]=2 (Object), [2]=3 (V)
        buf.putInt(typeIdsOff + 0, 1)
        buf.putInt(typeIdsOff + 4, 2)
        buf.putInt(typeIdsOff + 8, 3)

        // proto_ids[0]: shorty_idx=3 ("V"), return_type_idx=2 (V), parameters_off=0
        buf.putInt(protoIdsOff + 0, 3)
        buf.putInt(protoIdsOff + 4, 2)
        buf.putInt(protoIdsOff + 8, 0)

        // method_ids[0]: class_idx=0, proto_idx=0, name_idx=0 ("<clinit>")
        buf.putShort(methodIdsOff + 0, 0)
        buf.putShort(methodIdsOff + 2, 0)
        buf.putInt(methodIdsOff + 4, 0)
        // method_ids[1]: class_idx=0, proto_idx=0, name_idx=5 ("nativeRegisterThis")
        buf.putShort(methodIdsOff + 8, 0)
        buf.putShort(methodIdsOff + 10, 0)
        buf.putInt(methodIdsOff + 12, 5)

        // code_item at 0x100 for <clinit>: const-string v0, string@4 ("minecraftpe") ; return-void
        buf.putShort(codeItemOff + 0, 1) // registers_size = 1
        buf.putShort(codeItemOff + 2, 0) // ins_size = 0
        buf.putShort(codeItemOff + 4, 0) // outs_size = 0
        buf.putShort(codeItemOff + 6, 0) // tries_size = 0
        buf.putInt(codeItemOff + 8, 0)   // debug_info_off = 0
        buf.putInt(codeItemOff + 12, 3)  // insns_size = 3 16-bit code units
        buf.putShort(codeItemOff + 16, 0x001A) // const-string v0, ...
        buf.putShort(codeItemOff + 18, 4)      // string@4 ("minecraftpe")
        buf.putShort(codeItemOff + 20, 0x000E) // return-void

        // class_data_item at 0x130:
        // static_fields=0, instance_fields=0, direct_methods=1 (<clinit>), virtual_methods=1 (nativeRegisterThis)
        var p = classDataOff
        buf.put(p++, 0) // static_fields_size = 0
        buf.put(p++, 0) // instance_fields_size = 0
        buf.put(p++, 1) // direct_methods_size = 1
        buf.put(p++, 1) // virtual_methods_size = 1
        // direct_method[0]: method_idx_diff=0, access_flags=0x08 (static), code_off=0x100 (ULEB128: 0x80, 0x02)
        buf.put(p++, 0)
        buf.put(p++, 0x08)
        buf.put(p++, 0x80.toByte())
        buf.put(p++, 0x02)
        // virtual_method[0]: method_idx_diff=1, access_flags=0x0101 (public native -> ULEB128: 0x81, 0x02), code_off=0
        buf.put(p++, 1)
        buf.put(p++, 0x81.toByte())
        buf.put(p++, 0x02)
        buf.put(p++, 0)

        // class_def[0] at 0xC0:
        buf.putInt(classDefsOff + 0, 0)  // class_idx = 0 (MainActivity)
        buf.putInt(classDefsOff + 4, 1)  // ACC_PUBLIC
        buf.putInt(classDefsOff + 8, 1)  // superclass_idx = 1 (Object)
        buf.putInt(classDefsOff + 12, 0) // interfaces_off
        buf.putInt(classDefsOff + 16, -1) // source_file_idx = NO_INDEX
        buf.putInt(classDefsOff + 20, 0) // annotations_off
        buf.putInt(classDefsOff + 24, classDataOff)
        buf.putInt(classDefsOff + 28, 0) // static_values_off

        // DEX Header (0x00..0x6F)
        val magic = byteArrayOf('d'.code.toByte(), 'e'.code.toByte(), 'x'.code.toByte(), '\n'.code.toByte(), '0'.code.toByte(), '3'.code.toByte(), '5'.code.toByte(), 0)
        buf.position(0)
        buf.put(magic)
        buf.putInt(0x20, 0x400) // file_size
        buf.putInt(0x24, 0x70)  // header_size
        buf.putInt(0x28, 0x12345678) // endian_tag
        buf.putInt(0x38, dexStrings.size)
        buf.putInt(0x3C, stringIdsOff)
        buf.putInt(0x40, 3)
        buf.putInt(0x44, typeIdsOff)
        buf.putInt(0x48, 1)
        buf.putInt(0x4C, protoIdsOff)
        buf.putInt(0x50, 0)
        buf.putInt(0x54, 0)
        buf.putInt(0x58, 2)
        buf.putInt(0x5C, methodIdsOff)
        buf.putInt(0x60, 1)
        buf.putInt(0x64, classDefsOff)

        return buf.array()
    }

    private fun buildSyntheticArmeabiV7aMcpeSo(): ByteArray {
        val totalSize = 0x3000
        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)

        val shstrOff = 0x100
        val shStrings = StringTableBuilder()
        val shNull = shStrings.add("")
        val shText = shStrings.add(".text")
        val shRodata = shStrings.add(".rodata")
        val shDataRelRo = shStrings.add(".data.rel.ro")
        val shDynsym = shStrings.add(".dynsym")
        val shDynstr = shStrings.add(".dynstr")
        val shShstrtab = shStrings.add(".shstrtab")
        val shstrBytes = shStrings.toByteArray()
        buf.position(shstrOff)
        buf.put(shstrBytes)

        val dynstrOff = 0x1000
        val dynStrings = StringTableBuilder()
        dynStrings.add("")
        val sProtoVer = dynStrings.add("_ZN15SharedConstants22NetworkProtocolVersionE")
        val sGetId = dynStrings.add("_ZNK11LoginPacket5getIdEv")
        val sRead = dynStrings.add("_ZN11LoginPacket4readEPN6RakNet9BitStreamE")
        val sIsNetOrder = dynStrings.add("_ZN6RakNet9BitStream22IsNetworkOrderInternalEv")
        val sReadBits = dynStrings.add("_ZN6RakNet9BitStream8ReadBitsEPhjb")
        val sReverseBytes = dynStrings.add("_ZN6RakNet9BitStream12ReverseBytesEPhS1_j")
        val sVtable = dynStrings.add("_ZTV11LoginPacket")
        val sBatchGetId = dynStrings.add("_ZNK11BatchPacket5getIdEv")
        val sBatchRead = dynStrings.add("_ZN11BatchPacket4readEPN6RakNet9BitStreamE")
        val sReadLongStr = dynStrings.add("_ZN10PacketUtil14readLongStringEPN6RakNet9BitStreamERSs")
        val sMoveGetId = dynStrings.add("_ZNK16MovePlayerPacket5getIdEv")
        val sInitBlocks = dynStrings.add("_ZN5Block10initBlocksEv")
        val sRegBlock = dynStrings.add("_Z13registerBlockI10StoneBlockJRA6_KciEERT_DpOT0_")
        val sInitItems = dynStrings.add("_ZN4Item9initItemsEv")
        val sRegItem = dynStrings.add("_Z12registerItemI10ShovelItemJRA12_KciEERT_DpOT0_")
        val sJniReg = dynStrings.add("Java_com_mojang_minecraftpe_MainActivity_nativeRegisterThis")
        val sBlockMAir = dynStrings.add("_ZN5Block4mAirE")
        val sBlockMStone = dynStrings.add("_ZN5Block6mStoneE")
        val sInitBiomes = dynStrings.add("_ZN5Biome10initBiomesEv")
        val sPlainsBiomeCtor = dynStrings.add("_ZN11PlainsBiomeC2Ei")
        val sStrAssign = dynStrings.add("_ZNSs6assignEPKcj")
        val sBiomePlains = dynStrings.add("_ZN5Biome6plainsE")
        val sChickenGetType = dynStrings.add("_ZNK7Chicken15getEntityTypeIdEv")
        val sEntityInit = dynStrings.add("_ZN6Entity5_initEv")
        val sResizeToContain = dynStrings.add("_ZN17SynchedEntityData16_resizeToContainEh")
        val sDataItemByteVt = dynStrings.add("_ZTV9DataItem2IaE")
        val dynstrBytes = dynStrings.toByteArray()
        buf.position(dynstrOff)
        buf.put(dynstrBytes)

        // .rodata at 0x900:
        // 0x900: NetworkProtocolVersion = 84
        // 0x910: "stone\0"
        // 0x920: "iron_shovel\0"
        // 0x930: "Plains\0"
        buf.putInt(0x900, 84)
        putAsciiZ(buf, 0x910, "stone")
        putAsciiZ(buf, 0x920, "iron_shovel")
        putAsciiZ(buf, 0x930, "Plains")

        // .text at 0x500:
        // 0x500: LoginPacket::getId() -> movs r0, #1 ; bx lr
        buf.putShort(0x500, 0x2001.toShort())
        buf.putShort(0x502, 0x4770.toShort())

        // 0x504: BatchPacket::getId() -> movs r0, #6 ; bx lr
        buf.putShort(0x504, 0x2006.toShort())
        buf.putShort(0x506, 0x4770.toShort())

        // 0x508: MovePlayerPacket::getId() -> movs r0, #16 ; bx lr
        buf.putShort(0x508, 0x2010.toShort())
        buf.putShort(0x50A, 0x4770.toShort())

        // Helper stubs: 0x510..0x534
        for (off in intArrayOf(0x510, 0x514, 0x518, 0x51C, 0x520, 0x524, 0x528, 0x52C, 0x530, 0x534)) {
            buf.putShort(off, 0x4770.toShort())
        }

        // 0x540: LoginPacket::read(RakNet::BitStream*) — IsNetworkOrderInternal diamond
        buf.putShort(0x540, 0xB570.toShort())
        buf.putShort(0x542, 0x4604.toShort())
        buf.putShort(0x544, 0x460D.toShort())
        buf.putShort(0x546, 0xF104.toShort())
        buf.putShort(0x548, 0x060C.toShort())
        putThumbBl(buf, 0x54A, 0x510)
        buf.putShort(0x54E, 0x4628.toShort())
        buf.putShort(0x550, 0x4631.toShort())
        buf.putShort(0x552, 0x2220.toShort())
        buf.putShort(0x554, 0x2301.toShort())
        putThumbBl(buf, 0x556, 0x514)
        buf.putShort(0x55A, 0xA901.toShort())
        buf.putShort(0x55C, 0x4628.toShort())
        buf.putShort(0x55E, 0x2220.toShort())
        buf.putShort(0x560, 0x2301.toShort())
        putThumbBl(buf, 0x562, 0x514)
        buf.putShort(0x566, 0xBD70.toShort())

        // 0x580: BatchPacket::read(RakNet::BitStream*) -> Gold 16-byte veneer at 0x5A0 -> 0x51C
        buf.putShort(0x580, 0xF100.toShort())
        buf.putShort(0x582, 0x020C.toShort())
        buf.putShort(0x584, 0x4608.toShort())
        buf.putShort(0x586, 0x4611.toShort())
        putThumbBw(buf, 0x588, 0x5A0)

        buf.putShort(0x5A0, 0x4778.toShort())
        buf.putShort(0x5A2, 0x46C0.toShort())
        buf.putInt(0x5A4, 0xE59FC000.toInt())
        buf.putInt(0x5A8, 0xE08CF00F.toInt())
        buf.putInt(0x5AC, 0x51C - 0x5B0)

        // 0x5C0: Block::initBlocks() testing STRD dual stack store + ADD.W + .bss anchor offset (`Block::mStone` @ mAir+4)
        buf.putShort(0x5C0, 0xB530.toShort()) // push {r4, r5, lr}
        buf.putShort(0x5C2, 0xB083.toShort()) // sub sp, #12
        buf.putShort(0x5C4, 0x2200.toShort()) // movs r2, #0
        buf.putShort(0x5C6, 0x2301.toShort()) // movs r3, #1 (blockId = 1)
        buf.putShort(0x5C8, 0xE9CD.toShort()) // strd r2, r3, [sp, #4] -> [sp+4]=0, [sp+8]=1
        buf.putShort(0x5CA, 0x2301.toShort())
        putThumbMovw(buf, 0x5CC, 4, 0x0A30)   // r4 = &Block::mAir (0xA30)
        putThumbMovw(buf, 0x5D0, 5, 0x0910)   // r5 = "stone" (0x910)
        buf.putShort(0x5D4, 0xEB05.toShort()) // add.w r0, r5, r2 -> "stone"
        buf.putShort(0x5D6, 0x0002.toShort())
        buf.putShort(0x5D8, 0xA902.toShort()) // add r1, sp, #8 (&stack[8] = 1)
        putThumbBl(buf, 0x5DA, 0x520)         // bl registerBlock<StoneBlock>
        buf.putShort(0x5DE, 0x6060.toShort()) // str r0, [r4, #4] -> Block::mStone (0xA34)
        buf.putShort(0x5E0, 0xB003.toShort()) // add sp, #12
        buf.putShort(0x5E2, 0xBD30.toShort()) // pop {r4, r5, pc}

        // 0x5E8: Item::initItems() calling registerItem<ShovelItem>("iron_shovel", int&&=0 -> itemId=256)
        buf.putShort(0x5E8, 0xB510.toShort())
        buf.putShort(0x5EA, 0xB082.toShort())
        buf.putShort(0x5EC, 0x2300.toShort()) // rawCtorId = 0 -> itemId = 256
        buf.putShort(0x5EE, 0x9301.toShort())
        putThumbMovw(buf, 0x5F0, 0, 0x0920)
        buf.putShort(0x5F4, 0xA901.toShort())
        putThumbBl(buf, 0x5F6, 0x524)
        buf.putShort(0x5FA, 0xB002.toShort())
        buf.putShort(0x5FC, 0xBD10.toShort())

        // 0x600: Biome::initBiomes() -> PlainsBiome(1) + std::string::assign("Plains") + store Biome::plains
        buf.putShort(0x600, 0xB510.toShort()) // push {r4, lr}
        putThumbMovw(buf, 0x602, 4, 0x0A38)   // r4 = &Biome::plains (0xA38)
        buf.putShort(0x606, 0x2101.toShort()) // movs r1, #1
        putThumbBl(buf, 0x608, 0x52C)         // bl PlainsBiome::PlainsBiome(int)
        putThumbMovw(buf, 0x60C, 1, 0x0930)   // r1 = "Plains"
        putThumbBl(buf, 0x610, 0x530)         // bl std::string::assign(char const*, uint)
        buf.putShort(0x614, 0x6020.toShort()) // str r0, [r4, #0] -> Biome::plains
        buf.putShort(0x616, 0xBD10.toShort()) // pop {r4, pc}

        // 0x620: Chicken::getEntityTypeId() const -> movw r0, #0x080A ; bx lr
        putThumbMovw(buf, 0x620, 0, 0x080A)
        buf.putShort(0x624, 0x4770.toShort())

        // 0x630: Entity::_init() -> loads _ZTV9DataItem2IaE (0xA40) + SynchedEntityData::_resizeToContain(0)
        buf.putShort(0x630, 0xB510.toShort()) // push {r4, lr}
        putThumbMovw(buf, 0x632, 4, 0x0A40)   // r4 = &_ZTV9DataItem2IaE
        buf.putShort(0x636, 0xF8D4.toShort()) // ldr.w r2, [r4, #0]
        buf.putShort(0x638, 0x2000.toShort())
        buf.putShort(0x63A, 0x2100.toShort()) // movs r1, #0 (keyId = 0)
        putThumbBl(buf, 0x63C, 0x534)         // bl SynchedEntityData::_resizeToContain(uchar)
        buf.putShort(0x640, 0xBD10.toShort()) // pop {r4, pc}

        // .data.rel.ro at 0xA00: _ZTV11LoginPacket + Block/Biome/DataItem symbols
        buf.putInt(0xA10, 0x501)
        buf.putInt(0xA18, 0x541)

        val dynsymOff = 0xB00
        val symCount = 27
        writeElf32Sym(buf, dynsymOff + 0 * 16, 0, 0, 0, 0, 0)
        writeElf32Sym(buf, dynsymOff + 1 * 16, sProtoVer, 0x900, 4, 0x11, 2)
        writeElf32Sym(buf, dynsymOff + 2 * 16, sGetId, 0x501, 4, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 3 * 16, sRead, 0x541, 40, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 4 * 16, sIsNetOrder, 0x511, 2, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 5 * 16, sReadBits, 0x515, 2, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 6 * 16, sReverseBytes, 0x519, 2, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 7 * 16, sVtable, 0xA00, 28, 0x11, 3)
        writeElf32Sym(buf, dynsymOff + 8 * 16, sBatchGetId, 0x505, 4, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 9 * 16, sBatchRead, 0x581, 12, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 10 * 16, sReadLongStr, 0x51D, 2, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 11 * 16, sMoveGetId, 0x509, 4, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 12 * 16, sInitBlocks, 0x5C1, 36, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 13 * 16, sRegBlock, 0x521, 2, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 14 * 16, sInitItems, 0x5E9, 22, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 15 * 16, sRegItem, 0x525, 2, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 16 * 16, sJniReg, 0x529, 2, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 17 * 16, sBlockMAir, 0xA30, 4, 0x11, 3)
        writeElf32Sym(buf, dynsymOff + 18 * 16, sBlockMStone, 0xA34, 4, 0x11, 3)
        writeElf32Sym(buf, dynsymOff + 19 * 16, sInitBiomes, 0x601, 24, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 20 * 16, sPlainsBiomeCtor, 0x52D, 2, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 21 * 16, sStrAssign, 0x531, 2, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 22 * 16, sBiomePlains, 0xA38, 4, 0x11, 3)
        writeElf32Sym(buf, dynsymOff + 23 * 16, sChickenGetType, 0x621, 6, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 24 * 16, sEntityInit, 0x631, 18, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 25 * 16, sResizeToContain, 0x535, 2, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 26 * 16, sDataItemByteVt, 0xA40, 24, 0x11, 3)

        val phOff = 0x40
        buf.putInt(phOff + 0, 1)
        buf.putInt(phOff + 4, 0)
        buf.putInt(phOff + 8, 0)
        buf.putInt(phOff + 12, 0)
        buf.putInt(phOff + 16, 0x2000)
        buf.putInt(phOff + 20, 0x2000)
        buf.putInt(phOff + 24, 5)
        buf.putInt(phOff + 28, 0x1000)

        val shOff = 0xE00
        writeElf32Shdr(buf, shOff + 0 * 40, shNull, 0, 0, 0, 0, 0, 0, 0)
        writeElf32Shdr(buf, shOff + 1 * 40, shText, 1, 6, 0x500, 0x500, 0x200, 0, 0)
        writeElf32Shdr(buf, shOff + 2 * 40, shRodata, 1, 2, 0x900, 0x900, 0x80, 0, 0)
        writeElf32Shdr(buf, shOff + 3 * 40, shDataRelRo, 1, 3, 0xA00, 0xA00, 0x80, 0, 0)
        writeElf32Shdr(buf, shOff + 4 * 40, shDynsym, 11, 2, dynsymOff, dynsymOff, symCount * 16, 5, 16)
        writeElf32Shdr(buf, shOff + 5 * 40, shDynstr, 3, 2, dynstrOff, dynstrOff, dynstrBytes.size, 0, 0)
        writeElf32Shdr(buf, shOff + 6 * 40, shShstrtab, 3, 0, 0, shstrOff, shstrBytes.size, 0, 0)

        buf.put(0, 0x7F.toByte())
        buf.put(1, 'E'.code.toByte())
        buf.put(2, 'L'.code.toByte())
        buf.put(3, 'F'.code.toByte())
        buf.put(4, 1)
        buf.put(5, 1)
        buf.put(6, 1)
        buf.putShort(16, 3)
        buf.putShort(18, 40)
        buf.putInt(20, 1)
        buf.putInt(24, 0)
        buf.putInt(28, phOff)
        buf.putInt(32, shOff)
        buf.putInt(36, 0x05000000)
        buf.putShort(40, 52)
        buf.putShort(42, 32)
        buf.putShort(44, 1)
        buf.putShort(46, 40)
        buf.putShort(48, 7)
        buf.putShort(50, 6)

        return buf.array()
    }

    private fun putAsciiZ(buf: ByteBuffer, offset: Int, s: String) {
        val bytes = s.toByteArray(Charsets.US_ASCII)
        for (i in bytes.indices) buf.put(offset + i, bytes[i])
        buf.put(offset + bytes.size, 0)
    }

    private fun putThumbMovw(buf: ByteBuffer, offset: Int, rd: Int, imm16: Int) {
        val imm4 = (imm16 ushr 12) and 0xF
        val i = (imm16 ushr 11) and 1
        val imm3 = (imm16 ushr 8) and 0x7
        val imm8 = imm16 and 0xFF
        val hw1 = 0xF240 or (i shl 10) or imm4
        val hw2 = (imm3 shl 12) or (rd shl 8) or imm8
        buf.putShort(offset, hw1.toShort())
        buf.putShort(offset + 2, hw2.toShort())
    }

    private fun putThumbBl(buf: ByteBuffer, pcInsnAddr: Int, targetAddr: Int) {
        val encoded = encodeThumbBranch(pcInsnAddr, targetAddr, isLink = true)
        buf.putShort(pcInsnAddr, (encoded ushr 16).toShort())
        buf.putShort(pcInsnAddr + 2, (encoded and 0xFFFF).toShort())
    }

    private fun putThumbBw(buf: ByteBuffer, pcInsnAddr: Int, targetAddr: Int) {
        val encoded = encodeThumbBranch(pcInsnAddr, targetAddr, isLink = false)
        buf.putShort(pcInsnAddr, (encoded ushr 16).toShort())
        buf.putShort(pcInsnAddr + 2, (encoded and 0xFFFF).toShort())
    }

    private fun encodeThumbBranch(pcInsnAddr: Int, targetAddr: Int, isLink: Boolean): Int {
        val offset = targetAddr - (pcInsnAddr + 4)
        val s = if (offset < 0) 1 else 0
        val i1 = (offset ushr 23) and 1
        val i2 = (offset ushr 22) and 1
        val j1 = (i1 xor 1) xor s
        val j2 = (i2 xor 1) xor s
        val imm10 = (offset ushr 12) and 0x3FF
        val imm11 = (offset ushr 1) and 0x7FF
        val hw1 = 0xF000 or (s shl 10) or imm10
        val op2 = if (isLink) 0xD000 else 0x9000
        val hw2 = op2 or (j1 shl 13) or (j2 shl 11) or imm11
        return (hw1 shl 16) or hw2
    }

    private fun writeElf32Sym(
        buf: ByteBuffer,
        offset: Int,
        stName: Int,
        stValue: Int,
        stSize: Int,
        stInfo: Int,
        stShndx: Int
    ) {
        buf.putInt(offset + 0, stName)
        buf.putInt(offset + 4, stValue)
        buf.putInt(offset + 8, stSize)
        buf.put(offset + 12, stInfo.toByte())
        buf.put(offset + 13, 0)
        buf.putShort(offset + 14, stShndx.toShort())
    }

    private fun writeElf32Shdr(
        buf: ByteBuffer,
        offset: Int,
        shName: Int,
        shType: Int,
        shFlags: Int,
        shAddr: Int,
        shOffset: Int,
        shSize: Int,
        shLink: Int,
        shEntSize: Int
    ) {
        buf.putInt(offset + 0, shName)
        buf.putInt(offset + 4, shType)
        buf.putInt(offset + 8, shFlags)
        buf.putInt(offset + 12, shAddr)
        buf.putInt(offset + 16, shOffset)
        buf.putInt(offset + 20, shSize)
        buf.putInt(offset + 24, shLink)
        buf.putInt(offset + 28, 0)
        buf.putInt(offset + 32, 4)
        buf.putInt(offset + 36, shEntSize)
    }

    private class StringTableBuilder {
        private val out = ByteArrayOutputStream()

        fun add(s: String): Int {
            val offset = out.size()
            out.write(s.toByteArray(Charsets.UTF_8))
            out.write(0)
            return offset
        }

        fun toByteArray(): ByteArray = out.toByteArray()
    }

    @Test
    fun testStripped121111Arm64ApkWithRustGhidraEngineAndInspector() {
        assertTrue(
            "Expected native libmcpe_ghidra_rust.so loaded for 1.21.111 JNI test (${RustGhidraBridge.loadError})",
            RustGhidraBridge.isAvailable
        )

        val tempDir = Files.createTempDirectory("mcpe_121111_re_test").toFile()
        try {
            val apkFile = File(tempDir, "minecraft_1.21.111_synthetic.apk")
            val bundleDir = File(tempDir, "bundle_121111_out")
            val bundleZip = File(tempDir, "mcpe_1.21.111_re_bundle.zip")
            val workDir = File(tempDir, "work_121111")

            val soBytes = buildSyntheticStrippedArm64Bedrock121111So()
            val dexBytes = buildSyntheticClassesDex()

            ZipOutputStream(FileOutputStream(apkFile)).use { zos ->
                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write(dexBytes)
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("lib/arm64-v8a/libminecraftpe.so"))
                zos.write(soBytes)
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("assets/resource_packs/vanilla/texts/en_US.lang"))
                zos.write(
                    """
                    tile.stone.name=Stone
                    item.netherite_sword.name=Netherite Sword
                    entity.breeze.name=Breeze
                    biome.cherry_grove.name=Cherry Grove
                    """.trimIndent().toByteArray(Charsets.UTF_8)
                )
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("assets/resource_packs/vanilla/blocks.json"))
                zos.write("""{ "stone": { "sound": "stone" } }""".toByteArray(Charsets.UTF_8))
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("assets/resource_packs/vanilla/biomes_client.json"))
                zos.write("""{ "biomes": { "cherry_grove": {} } }""".toByteArray(Charsets.UTF_8))
                zos.closeEntry()
            }

            val summary = TranslationLayerExtractor.analyzeAndExportBundle(
                inputFile = apkFile,
                sourceDisplayName = apkFile.name,
                workDir = workDir,
                bundleDir = bundleDir,
                outputBundleZipFile = bundleZip,
                options = ExtractionOptions(
                    decompilePackets = true,
                    extractRegistries = true,
                    includeDexAnalysis = true,
                    includeAllSymbols = true,
                    prettyPrint = true
                )
            )

            assertEquals("arm64-v8a", summary.abi)
            assertEquals("1.21.111", summary.apkVersionName)
            assertEquals(8, summary.splitFiles.size)
            assertEquals(2, summary.packetsFound)
            assertEquals(2, summary.packetsWithResolvedIds)
            assertTrue(summary.cerealSchemasCount >= 1)
            assertEquals(1, summary.blockIdMappingsCount)
            assertEquals(1, summary.itemIdMappingsCount)
            assertEquals(1, summary.entityIdMappingsCount)
            assertEquals(1, summary.biomeIdMappingsCount)

            ZipFile(bundleZip).use { zf ->
                val names = zf.entries().asSequence().map { it.name }.toList()
                assertEquals(
                    listOf(
                        "00_manifest_and_apk.json",
                        "01_classes_dex.json",
                        "02_protocol_and_packets.json",
                        "03_blocks_and_world.json",
                        "04_items_and_inventory.json",
                        "05_entities_and_movement.json",
                        "06_vtables_and_symbols.json",
                        "07_cereal_and_ghidra_ir.json"
                    ),
                    names
                )

                val j02 = zf.getInputStream(zf.getEntry("02_protocol_and_packets.json")).bufferedReader().readText()
                assertTrue(j02.contains("\"networkProtocolVersion\": 844"))
                assertTrue(j02.contains("\"LoginPacket\""))
                assertTrue(j02.contains("\"StartGamePacket\""))
                assertTrue(j02.contains("UnsignedVarInt"))

                val j07 = zf.getInputStream(zf.getEntry("07_cereal_and_ghidra_ir.json")).bufferedReader().readText()
                assertTrue(j07.contains("\"StartGamePayload\""))
                assertTrue(j07.contains("AARCH64:LE:64:v8A:default"))
            }

            // Verify live On-Device Ghidra 12.2 Inspector over JNI!
            val hits = RustGhidraBridge.search("StartGamePacket", 20)
            assertFalse(hits.isEmpty())

            val vt = RustGhidraBridge.inspectVtable("StartGamePacket")
            assertEquals("StartGamePacket", vt.className)
            assertTrue(vt.ancestryChain.any { it.contains("PayloadPacket") })
            assertTrue(vt.ancestryChain.contains("Packet"))

            val decomp = RustGhidraBridge.decompileTarget("0x1100")
            assertTrue(decomp.pseudocode.isNotEmpty())
            assertTrue(decomp.disassembly.isNotEmpty())
            assertTrue(decomp.pcodeOpCount > 0)
        } finally {
            tempDir.deleteRecursively()
        }
    }

    private fun buildSyntheticStrippedArm64Bedrock121111So(): ByteArray {
        val img = ByteArray(0x5000)
        val buf = ByteBuffer.wrap(img).order(ByteOrder.LITTLE_ENDIAN)

        // ELF64 header
        img[0] = 0x7F
        img[1] = 'E'.code.toByte()
        img[2] = 'L'.code.toByte()
        img[3] = 'F'.code.toByte()
        img[4] = 2 // ELFCLASS64
        img[5] = 1 // ELFDATA2LSB
        img[6] = 1
        buf.putShort(16, 3.toShort()) // ET_DYN
        buf.putShort(18, 183.toShort()) // EM_AARCH64
        buf.putInt(20, 1)
        buf.putLong(24, 0x1000L)
        buf.putLong(32, 0x40L) // phoff
        buf.putLong(40, 0x4000L) // shoff
        buf.putShort(52, 64.toShort())
        buf.putShort(54, 56.toShort())
        buf.putShort(56, 3.toShort()) // 3 PT_LOADs
        buf.putShort(58, 64.toShort())
        buf.putShort(60, 6.toShort()) // 6 section headers
        buf.putShort(62, 5.toShort()) // shstrndx

        fun writePhdr64(idx: Int, flags: Int, off: Long, vaddr: Long, sz: Long) {
            val p = 0x40 + idx * 56
            buf.putInt(p, 1) // PT_LOAD
            buf.putInt(p + 4, flags)
            buf.putLong(p + 8, off)
            buf.putLong(p + 16, vaddr)
            buf.putLong(p + 24, vaddr)
            buf.putLong(p + 32, sz)
            buf.putLong(p + 40, sz)
            buf.putLong(p + 48, 0x1000L)
        }
        writePhdr64(0, 0x5, 0x1000L, 0x1000L, 0x1000L)
        writePhdr64(1, 0x4, 0x2000L, 0x2000L, 0x1000L)
        writePhdr64(2, 0x6, 0x3000L, 0x3000L, 0x1000L)

        var ro = 0x2000
        fun putCStr(s: String): Long {
            val start = ro.toLong()
            val b = s.toByteArray(Charsets.UTF_8)
            System.arraycopy(b, 0, img, ro, b.size)
            img[ro + b.size] = 0
            ro += b.size + 1
            return start
        }

        val ztsCxxClass = putCStr("N10__cxxabiv117__class_type_infoE")
        val ztsPacket = putCStr("6Packet")
        val ztsLogin = putCStr("11LoginPacket")
        val ztsPayloadStruct = putCStr("16StartGamePayload")
        val ztsPayloadPkt = putCStr("N2ll13PayloadPacketI16StartGamePayloadEE")
        val ztsStartGame = putCStr("15StartGamePacket")
        val strLoginName = putCStr("LoginPacket")
        val strStartName = putCStr("StartGamePacket")
        val strVersion = putCStr("1.21.111")
        val strStone = putCStr("minecraft:stone")
        val strSword = putCStr("minecraft:netherite_sword")
        val strBreeze = putCStr("minecraft:breeze")
        val strBiome = putCStr("minecraft:cherry_grove")
        val strAttr = putCStr("minecraft:movement")

        fun encodeAdrp(pc: Long, targetPage: Long, rd: Int): Int {
            val pageDiff = ((targetPage - (pc and -0x1000L)) shr 12).toInt()
            val immlo = (pageDiff and 0x3) shl 29
            val immhi = ((pageDiff ushr 2) and 0x7ffff) shl 5
            return (0x90000000.toInt()) or immlo or immhi or (rd and 0x1f)
        }
        fun encodeAddImm(rd: Int, rn: Int, imm12: Int): Int {
            return (0x91000000.toInt()) or ((imm12 and 0xfff) shl 10) or ((rn and 0x1f) shl 5) or (rd and 0x1f)
        }
        fun encodeBl(pc: Long, target: Long): Int {
            val deltaWords = ((target - pc) / 4L).toInt()
            return (0x94000000.toInt()) or (deltaWords and 0x03ffffff)
        }

        buf.putInt(0x1000, 0xd65f03c0.toInt()) // ret
        buf.putInt(0x1010, 0x52800000) // mov w0, #0
        buf.putInt(0x1014, 0xd65f03c0.toInt())
        buf.putInt(0x1020, 0x320003e0) // LoginPacket::getId -> 1 (ORR W0, WZR, #1)
        buf.putInt(0x1024, 0xd65f03c0.toInt())

        buf.putInt(0x1030, encodeAdrp(0x1030L, strLoginName and -0x1000L, 0))
        buf.putInt(0x1034, encodeAddImm(0, 0, (strLoginName and 0xfffL).toInt()))
        buf.putInt(0x1038, 0x52800161)
        buf.putInt(0x103c, 0xd65f03c0.toInt())

        buf.putInt(0x1040, 0x52800160) // StartGamePacket::getId -> 11
        buf.putInt(0x1044, 0xd65f03c0.toInt())

        buf.putInt(0x1050, encodeAdrp(0x1050L, strStartName and -0x1000L, 0))
        buf.putInt(0x1054, encodeAddImm(0, 0, (strStartName and 0xfffL).toInt()))
        buf.putInt(0x1058, 0x528001e1)
        buf.putInt(0x105c, 0xd65f03c0.toInt())

        // 0x1080: BinaryStream::writeUnsignedVarInt (lsr w2, w1, #7)
        buf.putInt(0x1080, 0x53077c22)
        buf.putInt(0x1084, 0x39000002)
        buf.putInt(0x1088, 0xd65f03c0.toInt())

        // 0x10a0: ReadOnlyBinaryStream::getUnsignedVarInt
        buf.putInt(0x10a0, 0x39400001)
        buf.putInt(0x10a4, 0x53077c22)
        buf.putInt(0x10a8, 0x2a0203e0)
        buf.putInt(0x10ac, 0xd65f03c0.toInt())

        // 0x1100: LoginPacket::write
        buf.putInt(0x1100, 0xa9bf7bfd.toInt())
        buf.putInt(0x1104, 0xaa0103e2.toInt())
        buf.putInt(0x1108, 0xb9401001.toInt())
        buf.putInt(0x110c, 0xaa0203e0.toInt())
        buf.putInt(0x1110, encodeBl(0x1110L, 0x1080L))
        buf.putInt(0x1114, 0xa8c17bfd.toInt())
        buf.putInt(0x1118, 0xd65f03c0.toInt())

        // 0x1140: LoginPacket::_read
        buf.putInt(0x1140, 0xa9bf7bfd.toInt())
        buf.putInt(0x1144, 0xaa0103e0.toInt())
        buf.putInt(0x1148, encodeBl(0x1148L, 0x10a0L))
        buf.putInt(0x114c, 0xa8c17bfd.toInt())
        buf.putInt(0x1150, 0xd65f03c0.toInt())

        // 0x1180: StartGamePacket::writeWithCtx
        buf.putInt(0x1180, 0xa9bf7bfd.toInt())
        buf.putInt(0x1184, 0xb9401801.toInt())
        buf.putInt(0x1188, 0xaa0103e0.toInt())
        buf.putInt(0x118c, encodeBl(0x118cL, 0x1080L))
        buf.putInt(0x1190, 0xa8c17bfd.toInt())
        buf.putInt(0x1194, 0xd65f03c0.toInt())

        // 0x11c0: StartGamePacket::_readWithCtx
        buf.putInt(0x11c0, 0xa9bf7bfd.toInt())
        buf.putInt(0x11c4, 0xaa0103e0.toInt())
        buf.putInt(0x11c8, encodeBl(0x11c8L, 0x10a0L))
        buf.putInt(0x11cc, 0xa8c17bfd.toInt())
        buf.putInt(0x11d0, 0xd65f03c0.toInt())

        var pc = 0x1200L
        buf.putInt(pc.toInt(), 0xa9bf7bfd.toInt())
        pc += 4
        for (sAddr in listOf(strVersion, strStone, strSword, strBreeze, strBiome, strAttr)) {
            buf.putInt(pc.toInt(), encodeAdrp(pc, sAddr and -0x1000L, 0))
            pc += 4
            buf.putInt(pc.toInt(), encodeAddImm(0, 0, (sAddr and 0xfffL).toInt()))
            pc += 4
        }
        buf.putInt(pc.toInt(), 0xa8c17bfd.toInt())
        pc += 4
        buf.putInt(pc.toInt(), 0xd65f03c0.toInt())

        // .eh_frame at 0x2800
        buf.putInt(0x2800, 16)
        buf.putInt(0x2804, 0)
        val cieBytes = byteArrayOf(1, 'z'.code.toByte(), 'R'.code.toByte(), 0, 4, 0x78, 30, 1, 0x1b, 0, 0, 0)
        System.arraycopy(cieBytes, 0, img, 0x2808, cieBytes.size)
        buf.putInt(0x2814, 16)
        buf.putInt(0x2818, 0x2818 - 0x2800)
        buf.putInt(0x281c, (0x1100 - 0x281c))
        buf.putInt(0x2820, 0x1c)

        // .data.rel.ro RTTI + vtables at 0x3000
        val fakeCxxVptr = 0x3000L
        buf.putLong(0x3000, 0x1000L)
        val rttiPacket = 0x3020L
        buf.putLong(0x3020, fakeCxxVptr)
        buf.putLong(0x3028, ztsPacket)
        val rttiLogin = 0x3040L
        buf.putLong(0x3040, fakeCxxVptr)
        buf.putLong(0x3048, ztsLogin)
        buf.putLong(0x3050, rttiPacket)
        buf.putLong(0x3060, fakeCxxVptr)
        buf.putLong(0x3068, ztsPayloadStruct)
        val rttiPayloadPkt = 0x3080L
        buf.putLong(0x3080, fakeCxxVptr)
        buf.putLong(0x3088, ztsPayloadPkt)
        buf.putLong(0x3090, rttiPacket)
        val rttiStartGame = 0x30a0L
        buf.putLong(0x30a0, fakeCxxVptr)
        buf.putLong(0x30a8, ztsStartGame)
        buf.putLong(0x30b0, rttiPayloadPkt)
        buf.putLong(0x30c0, fakeCxxVptr)
        buf.putLong(0x30c8, ztsCxxClass)

        fun writeVt64(base: Int, rtti: Long, slots: LongArray) {
            buf.putLong(base, 0L)
            buf.putLong(base + 8, rtti)
            for (i in slots.indices) {
                buf.putLong(base + 16 + i * 8, slots[i])
            }
        }
        writeVt64(0x3100, rttiPacket, longArrayOf(0x1000, 0x1000, 0x1010, 0x1010, 0x1010, 0x1010, 0x1010, 0x1010))
        writeVt64(0x3180, rttiLogin, longArrayOf(0x1000, 0x1000, 0x1020, 0x1030, 0x1010, 0x1100, 0x1010, 0x1140))
        writeVt64(0x3200, rttiStartGame, longArrayOf(0x1000, 0x1000, 0x1040, 0x1050, 0x1180, 0x1010, 0x11c0, 0x1010))

        // Section headers at 0x4000 + .shstrtab at 0x4300
        val shstr = StringTableBuilder()
        shstr.add("")
        val nmText = shstr.add(".text")
        val nmRo = shstr.add(".rodata")
        val nmEh = shstr.add(".eh_frame")
        val nmDrr = shstr.add(".data.rel.ro")
        val nmShstr = shstr.add(".shstrtab")
        val shstrBytes = shstr.toByteArray()
        System.arraycopy(shstrBytes, 0, img, 0x4300, shstrBytes.size)

        fun writeShdr64(idx: Int, name: Int, type: Int, flags: Long, vaddr: Long, off: Long, sz: Long) {
            val s = 0x4000 + idx * 64
            buf.putInt(s, name)
            buf.putInt(s + 4, type)
            buf.putLong(s + 8, flags)
            buf.putLong(s + 16, vaddr)
            buf.putLong(s + 24, off)
            buf.putLong(s + 32, sz)
        }
        writeShdr64(1, nmText, 1, 0x6L, 0x1000L, 0x1000L, 0x0400L)
        writeShdr64(2, nmRo, 1, 0x2L, 0x2000L, 0x2000L, 0x0400L)
        writeShdr64(3, nmEh, 1, 0x2L, 0x2800L, 0x2800L, 0x0040L)
        writeShdr64(4, nmDrr, 1, 0x3L, 0x3000L, 0x3000L, 0x0400L)
        writeShdr64(5, nmShstr, 3, 0x0L, 0L, 0x4300L, shstrBytes.size.toLong())

        return img
    }
}
