package io.mcpe.extractor

import io.mcpe.extractor.core.ExtractionOptions
import io.mcpe.extractor.core.ItaniumDemangler
import io.mcpe.extractor.core.TranslationLayerExtractor
import org.junit.Assert.assertEquals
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
    fun testItaniumDemanglerMcpeSymbols() {
        val loginWrite = ItaniumDemangler.demangle("_ZNK11LoginPacket5writeER12BinaryStream")
        assertEquals("LoginPacket::write(BinaryStream&) const", loginWrite.fullSignature)
        assertEquals("LoginPacket", loginWrite.className)
        assertEquals("write", loginWrite.memberName)

        val loginRead = ItaniumDemangler.demangle("_ZN11LoginPacket4readER12BinaryStream")
        assertEquals("LoginPacket::read(BinaryStream&)", loginRead.fullSignature)

        val vtable = ItaniumDemangler.demangle("_ZTV11LoginPacket")
        assertEquals("vtable for LoginPacket", vtable.fullSignature)
        assertEquals("LoginPacket", vtable.className)

        val createPkt = ItaniumDemangler.demangle("_ZN16MinecraftPackets12createPacketEi")
        assertEquals("MinecraftPackets::createPacket(int)", createPkt.fullSignature)
        assertEquals("MinecraftPackets", createPkt.className)
        assertEquals("createPacket", createPkt.memberName)
    }

    @Test
    fun testEndToEndSyntheticMcpe01510ApkExtraction() {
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

                zos.putNextEntry(ZipEntry("assets/lang/en_US.lang"))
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
            assertTrue("Should discover LoginPacket", summary.packetsFound >= 1)
            assertEquals(1, summary.packetsWithResolvedIds)
            assertEquals(1, summary.packetsWithWireLayouts)

            val jsonText = jsonOut.readText(Charsets.UTF_8)
            assertTrue(jsonText.contains("\"className\": \"LoginPacket\""))
            assertTrue(jsonText.contains("\"packetId\": 143"))
            assertTrue(jsonText.contains("\"packetIdHex\": \"0x8f\""))
            assertTrue(jsonText.contains("\"wireType\": \"Int32BE\""))
            assertTrue(jsonText.contains("\"wireType\": \"UnsignedVarInt\""))
            assertTrue(jsonText.contains("\"packetFieldOffset\": \"field_0x10\""))
            assertTrue(jsonText.contains("\"tile.stone.name\": \"Stone\""))
            assertTrue(jsonText.contains("\"networkProtocolVersion\": 84"))
        } finally {
            tempDir.deleteRecursively()
        }
    }

    /**
     * Constructs a valid 32-bit little-endian ARM (armeabi-v7a) ELF shared library containing:
     *  - SharedConstants::NetworkProtocolVersion = 84
     *  - LoginPacket::getId() const in Thumb-2 (`movs r0, #0x8f; bx lr`)
     *  - LoginPacket::write(BinaryStream&) const in Thumb-2 reading `this->field_0x10` and calling
     *    BinaryStream::writeSignedBigEndianInt & BinaryStream::writeUnsignedVarInt
     *  - _ZTV11LoginPacket vtable pointing to getId & write
     */
    private fun buildSyntheticArmeabiV7aMcpeSo(): ByteArray {
        val totalSize = 0x2000
        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)

        // Build .shstrtab at 0x100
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

        // Build .dynstr at 0x200
        val dynstrOff = 0x200
        val dynStrings = StringTableBuilder()
        dynStrings.add("")
        val sProtoVer = dynStrings.add("_ZN15SharedConstants22NetworkProtocolVersionE")
        val sGetId = dynStrings.add("_ZNK11LoginPacket5getIdEv")
        val sWrite = dynStrings.add("_ZNK11LoginPacket5writeER12BinaryStream")
        val sWriteBeInt = dynStrings.add("_ZN12BinaryStream23writeSignedBigEndianIntEi")
        val sWriteUVarInt = dynStrings.add("_ZN12BinaryStream19writeUnsignedVarIntEj")
        val sVtable = dynStrings.add("_ZTV11LoginPacket")
        val dynstrBytes = dynStrings.toByteArray()
        buf.position(dynstrOff)
        buf.put(dynstrBytes)

        // .text at 0x400:
        //   0x400: LoginPacket::getId() const [Thumb: st_value = 0x401]
        //     0x400: movs r0, #0x8f  -> 0x208F
        //     0x402: bx lr           -> 0x4770
        buf.putShort(0x400, 0x208F.toShort())
        buf.putShort(0x402, 0x4770.toShort())

        //   0x410: BinaryStream::writeSignedBigEndianInt(int) stub [Thumb: 0x411]
        buf.putShort(0x410, 0x4770.toShort())

        //   0x420: BinaryStream::writeUnsignedVarInt(unsigned int) stub [Thumb: 0x421]
        buf.putShort(0x420, 0x4770.toShort())

        //   0x440: LoginPacket::write(BinaryStream&) const [Thumb: st_value = 0x441]
        //     0x440: push {r4, r5, r6, lr}      -> 0xB570
        //     0x442: mov r4, r0                 -> 0x4604  (r4 = this)
        //     0x444: mov r5, r1                 -> 0x460D  (r5 = stream)
        //     0x446: ldr r1, [r4, #0x10]        -> 0x6921  (rt=1, rn=4, imm5=4 -> 4*4=0x10)
        //     0x448: mov r0, r5                 -> 0x4628
        //     0x44A: bl 0x410                   -> offset = 0x410 - (0x44A + 4) = -0x3E
        //     0x44E: ldr r1, [r4, #0x14]        -> 0x6961  (rt=1, rn=4, imm5=5 -> 5*4=0x14)
        //     0x450: mov r0, r5                 -> 0x4628
        //     0x452: bl 0x420                   -> offset = 0x420 - (0x452 + 4) = -0x36
        //     0x456: pop {r4, r5, r6, pc}       -> 0xBD70
        buf.putShort(0x440, 0xB570.toShort())
        buf.putShort(0x442, 0x4604.toShort())
        buf.putShort(0x444, 0x460D.toShort())
        buf.putShort(0x446, 0x6921.toShort())
        buf.putShort(0x448, 0x4628.toShort())
        val bl1 = encodeThumbBl(0x44A, 0x410)
        buf.putShort(0x44A, (bl1 ushr 16).toShort())
        buf.putShort(0x44C, (bl1 and 0xFFFF).toShort())
        buf.putShort(0x44E, 0x6961.toShort())
        buf.putShort(0x450, 0x4628.toShort())
        val bl2 = encodeThumbBl(0x452, 0x420)
        buf.putShort(0x452, (bl2 ushr 16).toShort())
        buf.putShort(0x454, (bl2 and 0xFFFF).toShort())
        buf.putShort(0x456, 0xBD70.toShort())

        // .rodata at 0x600: SharedConstants::NetworkProtocolVersion = 84
        buf.putInt(0x600, 84)

        // .data.rel.ro at 0x700: _ZTV11LoginPacket (offset-to-top, rtti, dtor1, dtor0, getId, write)
        buf.putInt(0x700, 0)
        buf.putInt(0x704, 0)
        buf.putInt(0x708, 0)
        buf.putInt(0x70C, 0)
        buf.putInt(0x710, 0x401) // slot 2 -> LoginPacket::getId() (Thumb)
        buf.putInt(0x714, 0x441) // slot 3 -> LoginPacket::write() (Thumb)

        // .dynsym at 0x800 (each Elf32_Sym is 16 bytes)
        val dynsymOff = 0x800
        writeElf32Sym(buf, dynsymOff + 0 * 16, 0, 0, 0, 0, 0)
        writeElf32Sym(buf, dynsymOff + 1 * 16, sProtoVer, 0x600, 4, 0x11, 2) // GLOBAL OBJECT
        writeElf32Sym(buf, dynsymOff + 2 * 16, sGetId, 0x401, 4, 0x12, 1)    // GLOBAL FUNC Thumb
        writeElf32Sym(buf, dynsymOff + 3 * 16, sWrite, 0x441, 24, 0x12, 1)   // GLOBAL FUNC Thumb
        writeElf32Sym(buf, dynsymOff + 4 * 16, sWriteBeInt, 0x411, 2, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 5 * 16, sWriteUVarInt, 0x421, 2, 0x12, 1)
        writeElf32Sym(buf, dynsymOff + 6 * 16, sVtable, 0x700, 24, 0x11, 3)  // GLOBAL OBJECT

        // Program Header (1 PT_LOAD mapping 0x0..0x1000 -> vaddr 0x0..0x1000) at 0x40
        val phOff = 0x40
        buf.putInt(phOff + 0, 1)       // PT_LOAD
        buf.putInt(phOff + 4, 0)       // p_offset
        buf.putInt(phOff + 8, 0)       // p_vaddr
        buf.putInt(phOff + 12, 0)      // p_paddr
        buf.putInt(phOff + 16, 0x1000) // p_filesz
        buf.putInt(phOff + 20, 0x1000) // p_memsz
        buf.putInt(phOff + 24, 5)      // PF_R | PF_X
        buf.putInt(phOff + 28, 0x1000) // p_align

        // Section Headers at 0xA00 (7 sections * 40 bytes)
        val shOff = 0xA00
        writeElf32Shdr(buf, shOff + 0 * 40, shNull, 0, 0, 0, 0, 0, 0, 0)
        writeElf32Shdr(buf, shOff + 1 * 40, shText, 1, 6, 0x400, 0x400, 0x100, 0, 0)
        writeElf32Shdr(buf, shOff + 2 * 40, shRodata, 1, 2, 0x600, 0x600, 0x40, 0, 0)
        writeElf32Shdr(buf, shOff + 3 * 40, shDataRelRo, 1, 3, 0x700, 0x700, 0x40, 0, 0)
        writeElf32Shdr(buf, shOff + 4 * 40, shDynsym, 11, 2, dynsymOff, dynsymOff, 7 * 16, 5, 16)
        writeElf32Shdr(buf, shOff + 5 * 40, shDynstr, 3, 2, dynstrOff, dynstrOff, dynstrBytes.size, 0, 0)
        writeElf32Shdr(buf, shOff + 6 * 40, shShstrtab, 3, 0, 0, shstrOff, shstrBytes.size, 0, 0)

        // ELF32 Header at 0x00
        buf.put(0, 0x7F.toByte())
        buf.put(1, 'E'.code.toByte())
        buf.put(2, 'L'.code.toByte())
        buf.put(3, 'F'.code.toByte())
        buf.put(4, 1) // ELFCLASS32
        buf.put(5, 1) // ELFDATA2LSB
        buf.put(6, 1) // EV_CURRENT
        buf.putShort(16, 3)  // ET_DYN
        buf.putShort(18, 40) // EM_ARM
        buf.putInt(20, 1)    // EV_CURRENT
        buf.putInt(24, 0)    // e_entry
        buf.putInt(28, phOff)
        buf.putInt(32, shOff)
        buf.putInt(36, 0x05000000) // EF_ARM_EABI_VER5
        buf.putShort(40, 52) // e_ehsize
        buf.putShort(42, 32) // e_phentsize
        buf.putShort(44, 1)  // e_phnum
        buf.putShort(46, 40) // e_shentsize
        buf.putShort(48, 7)  // e_shnum
        buf.putShort(50, 6)  // e_shstrndx

        return buf.array()
    }

    private fun encodeThumbBl(pcInsnAddr: Int, targetAddr: Int): Int {
        val offset = targetAddr - (pcInsnAddr + 4)
        val s = if (offset < 0) 1 else 0
        val i1 = (offset ushr 23) and 1
        val i2 = (offset ushr 22) and 1
        val j1 = (i1 xor 1) xor s
        val j2 = (i2 xor 1) xor s
        val imm10 = (offset ushr 12) and 0x3FF
        val imm11 = (offset ushr 1) and 0x7FF
        val hw1 = 0xF000 or (s shl 10) or imm10
        val hw2 = 0xD000 or (j1 shl 13) or (j2 shl 11) or imm11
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
