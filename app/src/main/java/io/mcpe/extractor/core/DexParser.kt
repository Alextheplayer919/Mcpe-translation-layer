package io.mcpe.extractor.core

import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteOrder
import java.nio.MappedByteBuffer
import java.nio.channels.FileChannel

/**
 * Pure-Kotlin Android Dalvik Executable (.dex) parser & bytecode inspector.
 * Extracts classes, static constant values, method signatures, Dalvik bytecode
 * string/constant/call/field references for Mojang/app classes, and cross-references
 * Java `native` declarations with C++ `Java_*` symbols in `libminecraftpe.so`.
 */
object DexParser {

    private const val NO_INDEX = -1

    fun analyzeDexFiles(
        dexFiles: List<Pair<String, File>>,
        elf: ElfBinary,
        onProgress: (String) -> Unit = {}
    ): DexAnalysisResult {
        val summaries = ArrayList<DexFileSummary>(dexFiles.size)
        val spotlightClasses = ArrayList<DexClassInfo>()
        val otherClasses = ArrayList<DexClassInfo>()
        val nativeCandidates = ArrayList<Triple<String, DexMethodInfo, List<String>>>() // className, method, rawParamDescs

        for ((entryName, file) in dexFiles) {
            if (!file.exists() || file.length() < 0x70L) continue
            onProgress("Parsing Dalvik bytecode in $entryName...")
            RandomAccessFile(file, "r").use { raf ->
                val buf = raf.channel.map(FileChannel.MapMode.READ_ONLY, 0, file.length()).apply {
                    order(ByteOrder.LITTLE_ENDIAN)
                }
                parseSingleDex(
                    entryName = entryName,
                    buf = buf,
                    fileSize = file.length().toInt(),
                    summaries = summaries,
                    spotlightClasses = spotlightClasses,
                    otherClasses = otherClasses,
                    nativeCandidates = nativeCandidates
                )
            }
        }

        // Map Java native methods -> libminecraftpe.so symbols
        val soSymbolsByName = elf.symbols.associateBy { it.mangledName }
        val jniBindings = ArrayList<JniNativeBinding>(nativeCandidates.size)
        for ((javaClass, method, rawParamDescs) in nativeCandidates) {
            val shortJni = buildJniSymbol(javaClass, method.name, null)
            val longJni = buildJniSymbol(javaClass, method.name, rawParamDescs)
            val matchedSym = soSymbolsByName[shortJni]
                ?: soSymbolsByName[longJni]
                ?: elf.symbols.firstOrNull { it.mangledName.startsWith("${shortJni}__") }

            jniBindings.add(
                JniNativeBinding(
                    javaClassName = javaClass,
                    javaMethodName = method.name,
                    javaSignature = "${method.returnType} ${method.name}(${method.parameterTypes.joinToString(", ")})",
                    expectedJniSymbol = shortJni,
                    resolvedSoSymbol = matchedSym?.mangledName,
                    resolvedVirtualAddressHex = matchedSym?.virtualAddress?.toHexAddr(elf.is64Bit),
                    resolvedFileOffsetHex = matchedSym?.fileOffset?.toHexAddr(elf.is64Bit)
                )
            )
        }

        val jniOnLoadSym = elf.symbols.firstOrNull {
            it.mangledName == "JNI_OnLoad" || it.demangledName.startsWith("JNI_OnLoad")
        }
        val jniOnLoadDecompiled = jniOnLoadSym?.let {
            ThumbArmDecompiler.decompileMethod(elf, it, "jni_onload", maxBytesCap = 8192L)
        }

        return DexAnalysisResult(
            dexSummaries = summaries,
            jniBindings = jniBindings,
            jniOnLoadDecompiled = jniOnLoadDecompiled,
            spotlightClasses = spotlightClasses.sortedBy { it.className },
            otherClasses = otherClasses.sortedBy { it.className }
        )
    }

    private fun parseSingleDex(
        entryName: String,
        buf: MappedByteBuffer,
        fileSize: Int,
        summaries: MutableList<DexFileSummary>,
        spotlightClasses: MutableList<DexClassInfo>,
        otherClasses: MutableList<DexClassInfo>,
        nativeCandidates: MutableList<Triple<String, DexMethodInfo, List<String>>>
    ) {
        if (buf.get(0) != 'd'.code.toByte() ||
            buf.get(1) != 'e'.code.toByte() ||
            buf.get(2) != 'x'.code.toByte() ||
            buf.get(3) != '\n'.code.toByte()
        ) {
            return
        }

        val verBytes = ByteArray(3) { i -> buf.get(4 + i) }
        val dexVersion = String(verBytes, Charsets.US_ASCII)
        val sha1Bytes = ByteArray(20) { i -> buf.get(12 + i) }
        val sha1Hex = sha1Bytes.joinToString("") { "%02x".format(it) }

        val stringIdsSize = buf.getInt(0x38)
        val stringIdsOff = buf.getInt(0x3C)
        val typeIdsSize = buf.getInt(0x40)
        val typeIdsOff = buf.getInt(0x44)
        val protoIdsSize = buf.getInt(0x48)
        val protoIdsOff = buf.getInt(0x4C)
        val fieldIdsSize = buf.getInt(0x50)
        val fieldIdsOff = buf.getInt(0x54)
        val methodIdsSize = buf.getInt(0x58)
        val methodIdsOff = buf.getInt(0x5C)
        val classDefsSize = buf.getInt(0x60)
        val classDefsOff = buf.getInt(0x64)

        summaries.add(
            DexFileSummary(
                dexEntryName = entryName,
                dexVersion = dexVersion,
                fileSizeBytes = fileSize.toLong(),
                sha1SignatureHex = sha1Hex,
                stringCount = stringIdsSize,
                typeCount = typeIdsSize,
                protoCount = protoIdsSize,
                fieldCount = fieldIdsSize,
                methodCount = methodIdsSize,
                classCount = classDefsSize
            )
        )

        val strings = Array(stringIdsSize.coerceAtLeast(0)) { idx ->
            val offPos = stringIdsOff + idx * 4
            if (offPos + 4 > fileSize) "" else readDexString(buf, buf.getInt(offPos), fileSize)
        }

        val rawTypeDescs = Array(typeIdsSize.coerceAtLeast(0)) { idx ->
            val pos = typeIdsOff + idx * 4
            val sIdx = if (pos + 4 <= fileSize) buf.getInt(pos) else -1
            if (sIdx in strings.indices) strings[sIdx] else "?"
        }
        val prettyTypes = Array(rawTypeDescs.size) { idx -> descriptorToPrettyType(rawTypeDescs[idx]) }

        data class ProtoSpec(val returnType: String, val paramPretty: List<String>, val paramRaw: List<String>)
        val protos = Array(protoIdsSize.coerceAtLeast(0)) { idx ->
            val pos = protoIdsOff + idx * 12
            if (pos + 12 > fileSize) {
                ProtoSpec("?", emptyList(), emptyList())
            } else {
                val retIdx = buf.getInt(pos + 4)
                val paramsOff = buf.getInt(pos + 8)
                val retPretty = if (retIdx in prettyTypes.indices) prettyTypes[retIdx] else "?"
                val rawList = readTypeIndexList(buf, paramsOff, fileSize).map {
                    if (it in rawTypeDescs.indices) rawTypeDescs[it] else "?"
                }
                val prettyList = rawList.map { descriptorToPrettyType(it) }
                ProtoSpec(retPretty, prettyList, rawList)
            }
        }

        fun formatFieldRef(fIdx: Int): String {
            if (fIdx < 0 || fIdx >= fieldIdsSize) return "field#$fIdx"
            val pos = fieldIdsOff + fIdx * 8
            if (pos + 8 > fileSize) return "field#$fIdx"
            val clsIdx = buf.getShort(pos).toInt() and 0xFFFF
            val typeIdx = buf.getShort(pos + 2).toInt() and 0xFFFF
            val nameIdx = buf.getInt(pos + 4)
            val cls = if (clsIdx in prettyTypes.indices) prettyTypes[clsIdx] else "?"
            val tp = if (typeIdx in prettyTypes.indices) prettyTypes[typeIdx] else "?"
            val nm = if (nameIdx in strings.indices) strings[nameIdx] else "?"
            return "$cls.$nm:$tp"
        }

        fun formatMethodRef(mIdx: Int): String {
            if (mIdx < 0 || mIdx >= methodIdsSize) return "method#$mIdx"
            val pos = methodIdsOff + mIdx * 8
            if (pos + 8 > fileSize) return "method#$mIdx"
            val clsIdx = buf.getShort(pos).toInt() and 0xFFFF
            val protoIdx = buf.getShort(pos + 2).toInt() and 0xFFFF
            val nameIdx = buf.getInt(pos + 4)
            val cls = if (clsIdx in prettyTypes.indices) prettyTypes[clsIdx] else "?"
            val nm = if (nameIdx in strings.indices) strings[nameIdx] else "?"
            val pr = if (protoIdx in protos.indices) protos[protoIdx] else null
            return if (pr != null) "$cls.$nm(${pr.paramPretty.joinToString(", ")}):${pr.returnType}" else "$cls.$nm()"
        }

        for (c in 0 until classDefsSize) {
            val cPos = classDefsOff + c * 32
            if (cPos + 32 > fileSize) break

            val classIdx = buf.getInt(cPos)
            val accessFlags = buf.getInt(cPos + 4)
            val superIdx = buf.getInt(cPos + 8)
            val interfacesOff = buf.getInt(cPos + 12)
            val sourceFileIdx = buf.getInt(cPos + 16)
            val classDataOff = buf.getInt(cPos + 24)
            val staticValuesOff = buf.getInt(cPos + 28)

            val className = if (classIdx in prettyTypes.indices) prettyTypes[classIdx] else "Class$c"
            val pkgName = className.substringBeforeLast('.', "")
            val superName = if (superIdx != NO_INDEX && superIdx in prettyTypes.indices) prettyTypes[superIdx] else null
            val interfaces = readTypeIndexList(buf, interfacesOff, fileSize).mapNotNull {
                if (it in prettyTypes.indices) prettyTypes[it] else null
            }
            val sourceFile = if (sourceFileIdx != NO_INDEX && sourceFileIdx in strings.indices) strings[sourceFileIdx] else null

            val isSpotlight = isMojangOrRelevantClass(className)

            val staticInitValues = if (staticValuesOff > 0 && staticValuesOff < fileSize) {
                decodeEncodedArray(buf, staticValuesOff, fileSize, strings, prettyTypes)
            } else {
                emptyList()
            }

            val fields = ArrayList<DexFieldInfo>()
            val methods = ArrayList<DexMethodInfo>()
            var hasNativeMethod = false

            if (classDataOff > 0 && classDataOff < fileSize) {
                val ptr = intArrayOf(classDataOff)
                val staticFieldsCount = readUleb128(buf, ptr, fileSize)
                val instanceFieldsCount = readUleb128(buf, ptr, fileSize)
                val directMethodsCount = readUleb128(buf, ptr, fileSize)
                val virtualMethodsCount = readUleb128(buf, ptr, fileSize)

                var fieldIdx = 0
                for (i in 0 until staticFieldsCount) {
                    fieldIdx += readUleb128(buf, ptr, fileSize)
                    val fFlags = readUleb128(buf, ptr, fileSize)
                    val (fName, fType) = readFieldNameAndType(buf, fieldIdx, fieldIdsOff, fieldIdsSize, fileSize, strings, prettyTypes)
                    fields.add(
                        DexFieldInfo(
                            name = fName,
                            type = fType,
                            accessFlags = formatAccessFlags(fFlags, isMethod = false),
                            isStatic = true,
                            staticValue = staticInitValues.getOrNull(i)
                        )
                    )
                }

                fieldIdx = 0
                for (i in 0 until instanceFieldsCount) {
                    fieldIdx += readUleb128(buf, ptr, fileSize)
                    val fFlags = readUleb128(buf, ptr, fileSize)
                    val (fName, fType) = readFieldNameAndType(buf, fieldIdx, fieldIdsOff, fieldIdsSize, fileSize, strings, prettyTypes)
                    fields.add(
                        DexFieldInfo(
                            name = fName,
                            type = fType,
                            accessFlags = formatAccessFlags(fFlags, isMethod = false),
                            isStatic = false,
                            staticValue = null
                        )
                    )
                }

                var methodIdx = 0
                val totalMethods = directMethodsCount + virtualMethodsCount
                for (i in 0 until totalMethods) {
                    if (i == directMethodsCount) methodIdx = 0
                    methodIdx += readUleb128(buf, ptr, fileSize)
                    val mFlags = readUleb128(buf, ptr, fileSize)
                    val codeOff = readUleb128(buf, ptr, fileSize)

                    val mPos = methodIdsOff + methodIdx * 8
                    val protoIdx = if (mPos + 8 <= fileSize) buf.getShort(mPos + 2).toInt() and 0xFFFF else -1
                    val nameIdx = if (mPos + 8 <= fileSize) buf.getInt(mPos + 4) else -1
                    val mName = if (nameIdx in strings.indices) strings[nameIdx] else "method_$methodIdx"
                    val proto = if (protoIdx in protos.indices) protos[protoIdx] else null
                    val isNative = (mFlags and 0x0100) != 0
                    if (isNative) hasNativeMethod = true

                    var insnUnits = 0
                    var refStrings: List<String> = emptyList()
                    var intConsts: List<Int> = emptyList()
                    var invoked: List<String> = emptyList()
                    var accessedFlds: List<String> = emptyList()

                    if (codeOff > 0 && codeOff + 16 <= fileSize) {
                        insnUnits = buf.getInt(codeOff + 12)
                        if (isSpotlight || isNative || mName == "<clinit>") {
                            val inspected = inspectDalvikCodeItem(
                                buf = buf,
                                codeOff = codeOff,
                                fileSize = fileSize,
                                strings = strings,
                                formatFieldRef = ::formatFieldRef,
                                formatMethodRef = ::formatMethodRef
                            )
                            refStrings = inspected.strings
                            intConsts = inspected.ints
                            invoked = inspected.methods
                            accessedFlds = inspected.fields
                        }
                    }

                    val mInfo = DexMethodInfo(
                        name = mName,
                        returnType = proto?.returnType ?: "?",
                        parameterTypes = proto?.paramPretty ?: emptyList(),
                        accessFlags = formatAccessFlags(mFlags, isMethod = true),
                        isNative = isNative,
                        codeOffsetHex = if (codeOff > 0) String.format("0x%08x", codeOff) else null,
                        instructionUnits = insnUnits,
                        referencedStrings = refStrings,
                        intConstants = intConsts,
                        invokedMethods = invoked,
                        accessedFields = accessedFlds
                    )
                    methods.add(mInfo)

                    if (isNative) {
                        nativeCandidates.add(Triple(className, mInfo, proto?.paramRaw ?: emptyList()))
                    }
                }
            }

            val clsInfo = DexClassInfo(
                className = className,
                packageName = pkgName,
                superClass = superName,
                interfaces = interfaces,
                accessFlags = formatAccessFlags(accessFlags, isMethod = false),
                sourceFile = sourceFile,
                fields = fields,
                methods = methods
            )

            if (isSpotlight || hasNativeMethod) {
                spotlightClasses.add(clsInfo)
            } else {
                otherClasses.add(clsInfo)
            }
        }
    }

    private class InspectedDalvikCode(
        val strings: List<String>,
        val ints: List<Int>,
        val methods: List<String>,
        val fields: List<String>
    )

    private fun inspectDalvikCodeItem(
        buf: MappedByteBuffer,
        codeOff: Int,
        fileSize: Int,
        strings: Array<String>,
        formatFieldRef: (Int) -> String,
        formatMethodRef: (Int) -> String
    ): InspectedDalvikCode {
        val insnsSize = buf.getInt(codeOff + 12)
        if (insnsSize <= 0 || insnsSize > 65536) {
            return InspectedDalvikCode(emptyList(), emptyList(), emptyList(), emptyList())
        }
        val insnsBase = codeOff + 16
        val maxUnits = minOf(insnsSize, (fileSize - insnsBase) / 2)

        val outStrings = LinkedHashSet<String>()
        val outInts = LinkedHashSet<Int>()
        val outMethods = LinkedHashSet<String>()
        val outFields = LinkedHashSet<String>()

        var pc = 0
        while (pc < maxUnits) {
            val u0 = buf.getShort(insnsBase + pc * 2).toInt() and 0xFFFF
            // Handle switch / array data payload pseudo-instructions
            if (u0 == 0x0100 && pc + 1 < maxUnits) {
                val sz = buf.getShort(insnsBase + (pc + 1) * 2).toInt() and 0xFFFF
                pc += sz * 2 + 4
                continue
            }
            if (u0 == 0x0200 && pc + 1 < maxUnits) {
                val sz = buf.getShort(insnsBase + (pc + 1) * 2).toInt() and 0xFFFF
                pc += sz * 4 + 2
                continue
            }
            if (u0 == 0x0300 && pc + 3 < maxUnits) {
                val elemWidth = buf.getShort(insnsBase + (pc + 1) * 2).toInt() and 0xFFFF
                val lo = buf.getShort(insnsBase + (pc + 2) * 2).toInt() and 0xFFFF
                val hi = buf.getShort(insnsBase + (pc + 3) * 2).toInt() and 0xFFFF
                val sz = (hi shl 16) or lo
                pc += ((sz * elemWidth + 1) / 2) + 4
                continue
            }

            val op = u0 and 0xFF
            when (op) {
                0x12 -> { // const/4 vA, #+B
                    val imm4 = ((u0 ushr 12) shl 28) shr 28
                    if (outInts.size < 64) outInts.add(imm4)
                }
                0x13 -> if (pc + 1 < maxUnits) { // const/16 vAA, #+BBBB
                    val imm16 = buf.getShort(insnsBase + (pc + 1) * 2).toInt()
                    if (outInts.size < 64) outInts.add(imm16)
                }
                0x14 -> if (pc + 2 < maxUnits) { // const vAA, #+BBBBBBBB
                    val lo = buf.getShort(insnsBase + (pc + 1) * 2).toInt() and 0xFFFF
                    val hi = buf.getShort(insnsBase + (pc + 2) * 2).toInt()
                    if (outInts.size < 64) outInts.add((hi shl 16) or lo)
                }
                0x15 -> if (pc + 1 < maxUnits) { // const/high16 vAA, #+BBBB0000
                    val hi = buf.getShort(insnsBase + (pc + 1) * 2).toInt()
                    if (outInts.size < 64) outInts.add(hi shl 16)
                }
                0x1A -> if (pc + 1 < maxUnits) { // const-string vAA, string@BBBB
                    val sIdx = buf.getShort(insnsBase + (pc + 1) * 2).toInt() and 0xFFFF
                    if (sIdx in strings.indices && strings[sIdx].isNotEmpty() && outStrings.size < 128) {
                        outStrings.add(strings[sIdx])
                    }
                }
                0x1B -> if (pc + 2 < maxUnits) { // const-string/jumbo vAA, string@BBBBBBBB
                    val lo = buf.getShort(insnsBase + (pc + 1) * 2).toInt() and 0xFFFF
                    val hi = buf.getShort(insnsBase + (pc + 2) * 2).toInt() and 0xFFFF
                    val sIdx = (hi shl 16) or lo
                    if (sIdx in strings.indices && strings[sIdx].isNotEmpty() && outStrings.size < 128) {
                        outStrings.add(strings[sIdx])
                    }
                }
                in 0x52..0x6D -> if (pc + 1 < maxUnits) { // iget*/iput*/sget*/sput*
                    val fIdx = buf.getShort(insnsBase + (pc + 1) * 2).toInt() and 0xFFFF
                    if (outFields.size < 64) outFields.add(formatFieldRef(fIdx))
                }
                in 0x6E..0x72, in 0x74..0x78 -> if (pc + 1 < maxUnits) { // invoke-*
                    val mIdx = buf.getShort(insnsBase + (pc + 1) * 2).toInt() and 0xFFFF
                    if (outMethods.size < 64) outMethods.add(formatMethodRef(mIdx))
                }
            }

            pc += dalvikInsnUnitWidth(op)
        }

        return InspectedDalvikCode(
            strings = outStrings.toList(),
            ints = outInts.toList(),
            methods = outMethods.toList(),
            fields = outFields.toList()
        )
    }

    private fun dalvikInsnUnitWidth(op: Int): Int = when (op) {
        0x00, 0x01, 0x04, 0x07, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12,
        0x1D, 0x1E, 0x21, 0x27, 0x28 -> 1
        in 0x7B..0xCF -> 1
        0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1A, 0x1C, 0x1F, 0x20, 0x22, 0x23, 0x29 -> 2
        in 0x32..0x3D -> 2
        in 0x44..0x6D -> 2
        in 0xD0..0xE2 -> 2
        0x03, 0x06, 0x09, 0x14, 0x17, 0x1B, 0x24, 0x25, 0x26, 0x2A, 0x2B, 0x2C -> 3
        in 0x2D..0x31 -> 2
        in 0x6E..0x72 -> 3
        in 0x74..0x78 -> 3
        0x18 -> 5 // const-wide
        else -> 1
    }

    private fun isMojangOrRelevantClass(className: String): Boolean {
        return className.startsWith("com.mojang.") ||
            className.startsWith("com.microsoft.") ||
            className.startsWith("com.xbox.") ||
            className.startsWith("org.fmod.")
    }

    private fun decodeEncodedArray(
        buf: MappedByteBuffer,
        offset: Int,
        fileSize: Int,
        strings: Array<String>,
        prettyTypes: Array<String>
    ): List<Any?> {
        val ptr = intArrayOf(offset)
        val count = readUleb128(buf, ptr, fileSize)
        if (count <= 0 || count > 4096) return emptyList()
        val out = ArrayList<Any?>(count)
        for (i in 0 until count) {
            if (ptr[0] >= fileSize) break
            out.add(decodeEncodedValue(buf, ptr, fileSize, strings, prettyTypes))
        }
        return out
    }

    private fun decodeEncodedValue(
        buf: MappedByteBuffer,
        ptr: IntArray,
        fileSize: Int,
        strings: Array<String>,
        prettyTypes: Array<String>
    ): Any? {
        if (ptr[0] >= fileSize) return null
        val header = buf.get(ptr[0]++).toInt() and 0xFF
        val valueType = header and 0x1F
        val valueArg = header ushr 5
        val byteLen = valueArg + 1

        return when (valueType) {
            0x00 -> { // VALUE_BYTE
                if (ptr[0] < fileSize) buf.get(ptr[0]++).toInt() else 0
            }
            0x02, 0x04 -> { // VALUE_SHORT, VALUE_INT (sign-extended)
                readSignedLittleEndian(buf, ptr, byteLen, fileSize).toInt()
            }
            0x03 -> { // VALUE_CHAR (zero-extended)
                readUnsignedLittleEndian(buf, ptr, byteLen, fileSize).toInt()
            }
            0x06 -> { // VALUE_LONG
                readSignedLittleEndian(buf, ptr, byteLen, fileSize)
            }
            0x10 -> { // VALUE_FLOAT (right-zero-extended to 32 bits)
                var raw = 0L
                for (b in 0 until minOf(byteLen, 4)) {
                    if (ptr[0] < fileSize) {
                        raw = raw or ((buf.get(ptr[0]++).toLong() and 0xFFL) shl ((4 - byteLen + b) * 8))
                    }
                }
                Float.fromBits(raw.toInt())
            }
            0x11 -> { // VALUE_DOUBLE (right-zero-extended to 64 bits)
                var raw = 0L
                for (b in 0 until minOf(byteLen, 8)) {
                    if (ptr[0] < fileSize) {
                        raw = raw or ((buf.get(ptr[0]++).toLong() and 0xFFL) shl ((8 - byteLen + b) * 8))
                    }
                }
                Double.fromBits(raw)
            }
            0x17 -> { // VALUE_STRING
                val sIdx = readUnsignedLittleEndian(buf, ptr, byteLen, fileSize).toInt()
                if (sIdx in strings.indices) strings[sIdx] else null
            }
            0x18 -> { // VALUE_TYPE
                val tIdx = readUnsignedLittleEndian(buf, ptr, byteLen, fileSize).toInt()
                if (tIdx in prettyTypes.indices) prettyTypes[tIdx] else null
            }
            0x1E -> null // VALUE_NULL
            0x1F -> valueArg != 0 // VALUE_BOOLEAN
            else -> {
                // Skip complex nested annotation/array static values safely
                ptr[0] = minOf(fileSize, ptr[0] + byteLen)
                null
            }
        }
    }

    private fun readSignedLittleEndian(buf: MappedByteBuffer, ptr: IntArray, len: Int, fileSize: Int): Long {
        var acc = 0L
        val n = minOf(len, 8)
        for (i in 0 until n) {
            if (ptr[0] < fileSize) {
                acc = acc or ((buf.get(ptr[0]++).toLong() and 0xFFL) shl (i * 8))
            }
        }
        val shift = (8 - n) * 8
        return (acc shl shift) shr shift
    }

    private fun readUnsignedLittleEndian(buf: MappedByteBuffer, ptr: IntArray, len: Int, fileSize: Int): Long {
        var acc = 0L
        val n = minOf(len, 8)
        for (i in 0 until n) {
            if (ptr[0] < fileSize) {
                acc = acc or ((buf.get(ptr[0]++).toLong() and 0xFFL) shl (i * 8))
            }
        }
        return acc
    }

    private fun readFieldNameAndType(
        buf: MappedByteBuffer,
        fieldIdx: Int,
        fieldIdsOff: Int,
        fieldIdsSize: Int,
        fileSize: Int,
        strings: Array<String>,
        prettyTypes: Array<String>
    ): Pair<String, String> {
        if (fieldIdx !in 0 until fieldIdsSize) return "field_$fieldIdx" to "?"
        val pos = fieldIdsOff + fieldIdx * 8
        if (pos + 8 > fileSize) return "field_$fieldIdx" to "?"
        val typeIdx = buf.getShort(pos + 2).toInt() and 0xFFFF
        val nameIdx = buf.getInt(pos + 4)
        val nm = if (nameIdx in strings.indices) strings[nameIdx] else "field_$fieldIdx"
        val tp = if (typeIdx in prettyTypes.indices) prettyTypes[typeIdx] else "?"
        return nm to tp
    }

    private fun readTypeIndexList(buf: MappedByteBuffer, off: Int, fileSize: Int): List<Int> {
        if (off <= 0 || off + 4 > fileSize) return emptyList()
        val size = buf.getInt(off)
        if (size <= 0 || size > 1024 || off + 4 + size * 2 > fileSize) return emptyList()
        return List(size) { i -> buf.getShort(off + 4 + i * 2).toInt() and 0xFFFF }
    }

    private fun readDexString(buf: MappedByteBuffer, stringDataOff: Int, fileSize: Int): String {
        if (stringDataOff <= 0 || stringDataOff >= fileSize) return ""
        val ptr = intArrayOf(stringDataOff)
        readUleb128(buf, ptr, fileSize) // utf16_size
        val start = ptr[0]
        var p = start
        val maxEnd = minOf(fileSize, start + 16384)
        while (p < maxEnd && buf.get(p).toInt() != 0) p++
        val len = p - start
        if (len <= 0) return ""
        val bytes = ByteArray(len) { i -> buf.get(start + i) }
        return String(bytes, Charsets.UTF_8)
    }

    private fun readUleb128(buf: MappedByteBuffer, ptr: IntArray, fileSize: Int): Int {
        var result = 0
        var shift = 0
        while (ptr[0] < fileSize && shift < 35) {
            val b = buf.get(ptr[0]++).toInt() and 0xFF
            result = result or ((b and 0x7F) shl shift)
            if ((b and 0x80) == 0) break
            shift += 7
        }
        return result
    }

    fun descriptorToPrettyType(desc: String): String {
        if (desc.isEmpty()) return "?"
        var dims = 0
        var p = 0
        while (p < desc.length && desc[p] == '[') {
            dims++
            p++
        }
        val base = when (desc.substring(p)) {
            "V" -> "void"
            "Z" -> "boolean"
            "B" -> "byte"
            "S" -> "short"
            "C" -> "char"
            "I" -> "int"
            "J" -> "long"
            "F" -> "float"
            "D" -> "double"
            else -> {
                val sub = desc.substring(p)
                if (sub.startsWith("L") && sub.endsWith(";")) {
                    sub.substring(1, sub.length - 1).replace('/', '.')
                } else {
                    sub
                }
            }
        }
        return if (dims == 0) base else base + "[]".repeat(dims)
    }

    private fun buildJniSymbol(javaClass: String, methodName: String, rawParams: List<String>?): String {
        val clsPart = jniEscape(javaClass.replace('.', '/'))
        val mthPart = jniEscape(methodName)
        if (rawParams == null) return "Java_${clsPart}_$mthPart"
        val sigPart = rawParams.joinToString("") { jniEscape(it.replace('/', '_')) }
        return "Java_${clsPart}_${mthPart}__$sigPart"
    }

    private fun jniEscape(s: String): String {
        val sb = StringBuilder(s.length + 8)
        for (c in s) {
            when (c) {
                '/' -> sb.append('_')
                '_' -> sb.append("_1")
                ';' -> sb.append("_2")
                '[' -> sb.append("_3")
                '$' -> sb.append("_00024")
                else -> sb.append(c)
            }
        }
        return sb.toString()
    }

    private fun formatAccessFlags(flags: Int, isMethod: Boolean): String {
        val parts = ArrayList<String>(4)
        if ((flags and 0x0001) != 0) parts.add("public")
        if ((flags and 0x0002) != 0) parts.add("private")
        if ((flags and 0x0004) != 0) parts.add("protected")
        if ((flags and 0x0008) != 0) parts.add("static")
        if ((flags and 0x0010) != 0) parts.add("final")
        if (isMethod && (flags and 0x0020) != 0) parts.add("synchronized")
        if (!isMethod && (flags and 0x0040) != 0) parts.add("volatile")
        if (isMethod && (flags and 0x0100) != 0) parts.add("native")
        if ((flags and 0x0200) != 0) parts.add("interface")
        if ((flags and 0x0400) != 0) parts.add("abstract")
        return parts.joinToString(" ")
    }
}
