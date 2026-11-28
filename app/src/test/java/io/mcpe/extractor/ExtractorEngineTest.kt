package io.mcpe.extractor

import io.mcpe.extractor.core.ExtractionOptions
import io.mcpe.extractor.core.ItaniumDemangler
import io.mcpe.extractor.core.TranslationLayerExtractor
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
import java.util.zip.ZipOutputStream

class ExtractorEngineTest {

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
    fun testEndToEndMcpe01510BitStreamVeneerAndLocExtraction() {
        val tempDir = Files.createTempDirectory("mcpe_re_test").toFile()
        try {
            val apkFile = File(tempDir, "mcpe_0.15.10_synthetic.apk")
            val jsonOut = File(tempDir, "output.json")
            val workDir = File(tempDir, "work")

            val soBytes = buildSyntheticArmeabiV7aMcpeSo()
            ZipOutputStream(FileOutputStream(apkFile)).use { zos ->
                zos.putNextEntry(ZipEntry("lib/armeabi-v7a/libminecraftpe.so"))
                zos.write(soBytes)
                zos.closeEntry()

                // Verify MCPE 0.15.10's actual localization path: assets/loc/en_US-pocket.lang
                zos.putNextEntry(ZipEntry("assets/loc/en_US-pocket.lang"))
                zos.write(
                    """
                    tile.stone.name=Stone
                    tile.grass.name=Grass Block
                    item.swordDiamond.name=Diamond Sword
                    entity.Creeper.name=Creeper
                    """.trimIndent().toByteArray(Charsets.UTF_8)
                )
                zos.closeEntry()
            }

            val summary = TranslationLayerExtractor.analyzeAndExportJson(
                inputFile = apkFile,
                sourceDisplayName = apkFile.name,
                workDir = workDir,
                outputJsonFile = jsonOut,
                options = ExtractionOptions(
                    decompilePackets = true,
                    extractRegistries = true,
                    includeAllSymbols = true,
                    prettyPrint = true
                )
            )

            assertEquals("armeabi-v7a", summary.abi)
            assertEquals(4, summary.langEntriesCount)
            assertEquals(2, summary.packetsFound) // LoginPacket + BatchPacket
            assertEquals(2, summary.packetsWithResolvedIds)
            assertEquals(2, summary.packetsWithWireLayouts)

            val jsonText = jsonOut.readText(Charsets.UTF_8)
            // 1. Exact 0.15.10 raw packet IDs (0x01 LoginPacket, 0x06 BatchPacket)
            assertTrue(jsonText.contains("\"className\": \"LoginPacket\""))
            assertTrue(jsonText.contains("\"packetId\": 1"))
            assertTrue(jsonText.contains("\"packetIdHex\": \"0x01\""))
            assertTrue(jsonText.contains("\"raknetWrapperByteHex\": \"0xfe\""))

            // 2. WriteBits bit-width + ReverseBytes BE detection (NOT misclassified as Bool!)
            assertFalse(jsonText.contains("\"wireType\": \"Bool\""))
            assertTrue(jsonText.contains("\"wireType\": \"Int32BE_or_Float32BE\""))
            assertTrue(jsonText.contains("\"packetFieldOffset\": \"field_0xc\""))

            // 3. BatchPacket::read tail-call through Gold 16-byte Thumb-to-ARM PIC veneer!
            assertTrue(jsonText.contains("\"wireType\": \"LongString (Int32BE len + bytes)\""))

            // 4. assets/loc/en_US-pocket.lang keys captured
            assertTrue(jsonText.contains("\"tile.stone.name\": \"Stone\""))
        } finally {
            tempDir.deleteRecursively()
        }
    }

    private fun buildSyntheticArmeabiV7aMcpeSo(): ByteArray {
        val totalSize = 0x2000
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

        val dynstrOff = 0x200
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
        val dynstrBytes = dynStrings.toByteArray()
        buf.position(dynstrOff)
        buf.put(dynstrBytes)

        // .text at 0x400:
        // 0x400: LoginPacket::getId() -> movs r0, #1 ; bx lr
        buf.putShort(0x400, 0x2001.toShort())
        buf.putShort(0x402, 0x4770.toShort())

        // 0x408: BatchPacket::getId() -> movs r0, #6 ; bx lr
        buf.putShort(0x408, 0x2006.toShort())
        buf.putShort(0x40A, 0x4770.toShort())

        // Helper stubs:
        // 0x410: IsNetworkOrderInternal, 0x414: ReadBits, 0x418: ReverseBytes, 0x41C: readLongString
        buf.putShort(0x410, 0x4770.toShort())
        buf.putShort(0x414, 0x4770.toShort())
        buf.putShort(0x418, 0x4770.toShort())
        buf.putShort(0x41C, 0x4770.toShort())

        // 0x440: LoginPacket::read(RakNet::BitStream*) — real 0.15.10 IsNetworkOrderInternal diamond!
        //   0x440: push {r4, r5, r6, lr}        -> 0xB570
        //   0x442: mov r4, r0                   -> 0x4604 (this)
        //   0x444: mov r5, r1                   -> 0x460D (stream)
        //   0x446: add.w r6, r4, #0xc           -> 0xF104 0x060C (&this->field_0xc)
        //   0x44A: bl 0x410 (IsNetworkOrder)
        //   0x44E: mov r0, r5                   -> 0x4628
        //   0x450: mov r1, r6                   -> 0x4631
        //   0x452: movs r2, #0x20 (32 bits)     -> 0x2220
        //   0x454: movs r3, #1                  -> 0x2301
        //   0x456: bl 0x414 (ReadBits #1 -> big endian branch)
        //   0x45A: add r1, sp, #4               -> 0xA901 (stack temp buffer in else branch!)
        //   0x45C: mov r0, r5                   -> 0x4628
        //   0x45E: movs r2, #0x20 (32 bits)     -> 0x2220
        //   0x460: movs r3, #1                  -> 0x2301
        //   0x462: bl 0x414 (ReadBits #2 -> duplicate else branch, must be deduplicated!)
        //   0x466: pop {r4, r5, r6, pc}         -> 0xBD70
        buf.putShort(0x440, 0xB570.toShort())
        buf.putShort(0x442, 0x4604.toShort())
        buf.putShort(0x444, 0x460D.toShort())
        buf.putShort(0x446, 0xF104.toShort())
        buf.putShort(0x448, 0x060C.toShort())
        putThumbBl(buf, 0x44A, 0x410)
        buf.putShort(0x44E, 0x4628.toShort())
        buf.putShort(0x450, 0x4631.toShort())
        buf.putShort(0x452, 0x2220.toShort())
        buf.putShort(0x454, 0x2301.toShort())
        putThumbBl(buf, 0x456, 0x414)
        buf.putShort(0x45A, 0xA901.toShort())
        buf.putShort(0x45C, 0x4628.toShort())
        buf.putShort(0x45E, 0x2220.toShort())
        buf.putShort(0x460, 0x2301.toShort())
        putThumbBl(buf, 0x462, 0x414)
        buf.putShort(0x466, 0xBD70.toShort())

        // 0x480: BatchPacket::read(RakNet::BitStream*) tail-calling Gold 16-byte veneer at 0x4A0!
        //   0x480: add.w r2, r0, #0xc           -> 0xF100 0x020C
        //   0x484: mov r0, r1                   -> 0x4608
        //   0x486: mov r1, r2                   -> 0x4611
        //   0x488: b.w 0x4A0                    -> Thumb-2 B.W to veneer
        buf.putShort(0x480, 0xF100.toShort())
        buf.putShort(0x482, 0x020C.toShort())
        buf.putShort(0x484, 0x4608.toShort())
        buf.putShort(0x486, 0x4611.toShort())
        putThumbBw(buf, 0x488, 0x4A0)

        // 0x4A0: GNU gold 16-byte Thumb-to-ARM PIC veneer jumping to 0x41C (PacketUtil::readLongString)
        //   0x4A0: bx pc (0x4778) ; nop (0x46C0) -> switches to ARM at 0x4A4
        //   0x4A4: ldr ip, [pc, #0] (0xE59FC000)
        //   0x4A8: add pc, ip, pc   (0xE08CF00F) -> pc at 0x4A8 is 0x4A4 + 12 = 0x4B0
        //   0x4AC: .word (0x41C - 0x4B0)
        buf.putShort(0x4A0, 0x4778.toShort())
        buf.putShort(0x4A2, 0x46C0.toShort())
        buf.putInt(0x4A4, 0xE59FC000.toInt())
        buf.putInt(0x4A8, 0xE08CF00F.toInt())
        buf.putInt(0x4AC, 0x41C - 0x4B0)

        // .rodata at 0x600: NetworkProtocolVersion = 84
        buf.putInt(0x600, 84)

        // .data.rel.ro at 0x700: _ZTV11LoginPacket
        buf.putInt(0x710, 0x401) // slot 2 -> LoginPacket::getId()
        buf.putInt(0x718, 0x441) // slot 4 -> LoginPacket::read()

        val dynsymOff = 0x800
        writeElf32Sym(buf, dynsymOff + 0 * 16, 0, 0, 0, 0, 0)
        writeElf32Sym(buf, dynsymOff + 1 * 16, sProtoVer, 0x600, 4, 0x11, 2)
        writeElf32Sym(buf, dynsymOff + 2 * 16, sGetId, 0x401, 4, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 3 * 16, sRead, 0x441, 40, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 4 * 16, sIsNetOrder, 0x411, 2, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 5 * 16, sReadBits, 0x415, 2, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 6 * 16, sReverseBytes, 0x419, 2, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 7 * 16, sVtable, 0x700, 28, 0x11, 3)
        writeElf32Sym(buf, dynsymOff + 8 * 16, sBatchGetId, 0x409, 4, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 9 * 16, sBatchRead, 0x481, 12, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 10 * 16, sReadLongStr, 0x41D, 2, 0x12, 1)

        val phOff = 0x40
        buf.putInt(phOff + 0, 1)
        buf.putInt(phOff + 4, 0)
        buf.putInt(phOff + 8, 0)
        buf.putInt(phOff + 12, 0)
        buf.putInt(phOff + 16, 0x1000)
        buf.putInt(phOff + 20, 0x1000)
        buf.putInt(phOff + 24, 5)
        buf.putInt(phOff + 28, 0x1000)

        val shOff = 0xA00
        writeElf32Shdr(buf, shOff + 0 * 40, shNull, 0, 0, 0, 0, 0, 0, 0)
        writeElf32Shdr(buf, shOff + 1 * 40, shText, 1, 6, 0x400, 0x400, 0x100, 0, 0)
        writeElf32Shdr(buf, shOff + 2 * 40, shRodata, 1, 2, 0x600, 0x600, 0x40, 0, 0)
        writeElf32Shdr(buf, shOff + 3 * 40, shDataRelRo, 1, 3, 0x700, 0x700, 0x40, 0, 0)
        writeElf32Shdr(buf, shOff + 4 * 40, shDynsym, 11, 2, dynsymOff, dynsymOff, 11 * 16, 5, 16)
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
        pos: Int,
        stName: Int,
        stValue: Int,
        stSize: Int,
        stInfo: Int,
        stShndx: Int
    ) {
        buf.putInt(pos + 0, stName)
        buf.putInt(pos + 4, stValue)
        buf.putInt(pos + 8, stSize)
        buf.put(pos + 12, stInfo.toByte())
        buf.put(pos + 13, 0)
        buf.putShort(pos + 14, stShndx.toShort())
    }

    private fun writeElf32Shdr(
        buf: ByteBuffer,
        pos: Int,
        shName: Int,
        shType: Int,
        shFlags: Int,
        shAddr: Int,
        shOffset: Int,
        shSize: Int,
        shLink: Int,
        shEntSize: Int
    ) {
        buf.putInt(pos + 0, shName)
        buf.putInt(pos + 4, shType)
        buf.putInt(pos + 8, shFlags)
        buf.putInt(pos + 12, shAddr)
        buf.putInt(pos + 16, shOffset)
        buf.putInt(pos + 20, shSize)
        buf.putInt(pos + 24, shLink)
        buf.putInt(pos + 28, 0)
        buf.putInt(pos + 32, 4)
        buf.putInt(pos + 36, shEntSize)
    }

    private class StringTableBuilder {
        private val out = ByteArrayOutputStream()
        fun add(s: String): Int {
            val off = out.size()
            out.write(s.toByteArray(Charsets.UTF_8))
            out.write(0)
            return off
        }
        fun toByteArray(): ByteArray = out.toByteArray()
    }
}
