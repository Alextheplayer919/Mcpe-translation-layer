package io.mcpe.extractor.core

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Lightweight Android Binary XML (AXML) parser to read packageName, versionName,
 * versionCode, minSdkVersion, and targetSdkVersion directly from AndroidManifest.xml
 * inside the local MCPE 0.15.10 APK.
 */
object AxmlParser {

    data class ManifestInfo(
        val packageName: String?,
        val versionName: String?,
        val versionCode: Int?,
        val minSdkVersion: Int?,
        val targetSdkVersion: Int?
    )

    private const val RES_XML_TYPE = 0x0003
    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_XML_START_ELEMENT_TYPE = 0x0102

    private const val TYPE_STRING = 0x03
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11

    fun parse(bytes: ByteArray): ManifestInfo? {
        if (bytes.size < 16) return null
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val fileType = buf.short.toInt() and 0xFFFF
        if (fileType != RES_XML_TYPE) return null

        val headerSize = buf.short.toInt() and 0xFFFF
        val fileSize = buf.int

        var pos = headerSize
        var strings: List<String> = emptyList()

        var packageName: String? = null
        var versionName: String? = null
        var versionCode: Int? = null
        var minSdk: Int? = null
        var targetSdk: Int? = null

        val limit = minOf(bytes.size, if (fileSize > 0) fileSize else bytes.size)
        while (pos + 8 <= limit) {
            val chunkType = buf.getShort(pos).toInt() and 0xFFFF
            val chunkHeaderSize = buf.getShort(pos + 2).toInt() and 0xFFFF
            val chunkSize = buf.getInt(pos + 4)
            if (chunkSize <= 0 || pos + chunkSize > limit) break

            when (chunkType) {
                RES_STRING_POOL_TYPE -> {
                    strings = parseStringPool(buf, pos, chunkHeaderSize, chunkSize)
                }
                RES_XML_START_ELEMENT_TYPE -> {
                    val nameIdx = buf.getInt(pos + 20)
                    val attrStart = buf.getShort(pos + 24).toInt() and 0xFFFF
                    val attrSize = buf.getShort(pos + 26).toInt() and 0xFFFF
                    val attrCount = buf.getShort(pos + 28).toInt() and 0xFFFF
                    val elemName = strings.getOrNull(nameIdx)

                    var attrPos = pos + 16 + attrStart
                    val step = if (attrSize >= 20) attrSize else 20
                    for (i in 0 until attrCount) {
                        if (attrPos + 20 > pos + chunkSize) break
                        val attrNameIdx = buf.getInt(attrPos + 4)
                        val rawValueIdx = buf.getInt(attrPos + 8)
                        val typedDataType = buf.get(attrPos + 15).toInt() and 0xFF
                        val typedData = buf.getInt(attrPos + 16)

                        val attrName = strings.getOrNull(attrNameIdx) ?: ""
                        val strVal = when {
                            rawValueIdx >= 0 && rawValueIdx < strings.size -> strings[rawValueIdx]
                            typedDataType == TYPE_STRING && typedData in strings.indices -> strings[typedData]
                            else -> null
                        }
                        val intVal = if (typedDataType == TYPE_INT_DEC || typedDataType == TYPE_INT_HEX) {
                            typedData
                        } else {
                            strVal?.toIntOrNull()
                        }

                        if (elemName == "manifest") {
                            when (attrName) {
                                "package" -> if (strVal != null) packageName = strVal
                                "versionName" -> if (strVal != null) versionName = strVal
                                "versionCode" -> if (intVal != null) versionCode = intVal
                            }
                        } else if (elemName == "uses-sdk") {
                            when (attrName) {
                                "minSdkVersion" -> if (intVal != null) minSdk = intVal
                                "targetSdkVersion" -> if (intVal != null) targetSdk = intVal
                            }
                        }
                        attrPos += step
                    }
                }
            }
            pos += chunkSize
        }

        return ManifestInfo(
            packageName = packageName,
            versionName = versionName,
            versionCode = versionCode,
            minSdkVersion = minSdk,
            targetSdkVersion = targetSdk
        )
    }

    private fun parseStringPool(
        buf: ByteBuffer,
        chunkStart: Int,
        headerSize: Int,
        chunkSize: Int
    ): List<String> {
        if (chunkStart + 28 > buf.capacity()) return emptyList()
        val stringCount = buf.getInt(chunkStart + 8)
        val flags = buf.getInt(chunkStart + 16)
        val stringsStart = buf.getInt(chunkStart + 20)
        val isUtf8 = (flags and (1 shl 8)) != 0

        if (stringCount <= 0 || stringCount > 200_000) return emptyList()
        val offsetsBase = chunkStart + headerSize
        val poolBase = chunkStart + stringsStart
        val chunkEnd = chunkStart + chunkSize

        val out = ArrayList<String>(stringCount)
        for (i in 0 until stringCount) {
            val offPos = offsetsBase + i * 4
            if (offPos + 4 > chunkEnd) break
            val strOff = poolBase + buf.getInt(offPos)
            if (strOff < poolBase || strOff >= chunkEnd) {
                out.add("")
                continue
            }
            out.add(
                if (isUtf8) readUtf8(buf, strOff, chunkEnd)
                else readUtf16(buf, strOff, chunkEnd)
            )
        }
        return out
    }

    private fun readUtf8(buf: ByteBuffer, start: Int, end: Int): String {
        var p = start
        if (p >= end) return ""
        val u16Len = buf.get(p).toInt() and 0xFF
        p++
        if ((u16Len and 0x80) != 0 && p < end) p++
        if (p >= end) return ""
        var byteLen = buf.get(p).toInt() and 0xFF
        p++
        if ((byteLen and 0x80) != 0 && p < end) {
            byteLen = ((byteLen and 0x7F) shl 8) or (buf.get(p).toInt() and 0xFF)
            p++
        }
        val safeLen = minOf(byteLen, maxOf(0, end - p))
        val raw = ByteArray(safeLen)
        for (i in 0 until safeLen) raw[i] = buf.get(p + i)
        return String(raw, Charsets.UTF_8)
    }

    private fun readUtf16(buf: ByteBuffer, start: Int, end: Int): String {
        var p = start
        if (p + 2 > end) return ""
        var charLen = buf.getShort(p).toInt() and 0xFFFF
        p += 2
        if ((charLen and 0x8000) != 0 && p + 2 <= end) {
            charLen = ((charLen and 0x7FFF) shl 16) or (buf.getShort(p).toInt() and 0xFFFF)
            p += 2
        }
        val safeChars = minOf(charLen, maxOf(0, (end - p) / 2))
        val chars = CharArray(safeChars)
        for (i in 0 until safeChars) {
            chars[i] = (buf.getShort(p + i * 2).toInt() and 0xFFFF).toChar()
        }
        return String(chars)
    }
}
