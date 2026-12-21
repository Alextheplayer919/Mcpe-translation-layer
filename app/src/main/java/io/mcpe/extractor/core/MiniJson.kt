package io.mcpe.extractor.core

/**
 * Lightweight, zero-dependency RFC 8259 JSON parser that runs identically on Android ART
 * and host JVM unit tests (avoiding Android's stubbed `org.json.JSONObject` in `android.jar`).
 */
object MiniJson {

    fun parseObject(json: String): Map<String, Any?> {
        val v = Parser(json).parseRoot()
        @Suppress("UNCHECKED_CAST")
        return (v as? Map<String, Any?>) ?: emptyMap()
    }

    fun parseArray(json: String): List<Any?> {
        val v = Parser(json).parseRoot()
        @Suppress("UNCHECKED_CAST")
        return (v as? List<Any?>)
            ?: throw IllegalArgumentException("Expected a JSON array at the root")
    }

    @Suppress("UNCHECKED_CAST")
    fun Map<String, Any?>.obj(key: String): Map<String, Any?>? = this[key] as? Map<String, Any?>

    @Suppress("UNCHECKED_CAST")
    fun Map<String, Any?>.arr(key: String): List<Any?> = (this[key] as? List<Any?>) ?: emptyList()

    @Suppress("UNCHECKED_CAST")
    fun Map<String, Any?>.objArr(key: String): List<Map<String, Any?>> =
        ((this[key] as? List<Any?>) ?: emptyList()).mapNotNull { it as? Map<String, Any?> }

    fun Map<String, Any?>.strArr(key: String): List<String> =
        arr(key).mapNotNull { it?.toString() }

    fun Map<String, Any?>.str(key: String): String? = this[key] as? String

    fun Map<String, Any?>.bool(key: String, default: Boolean = false): Boolean =
        (this[key] as? Boolean) ?: default

    fun Map<String, Any?>.int(key: String): Int? = (this[key] as? Number)?.toInt()

    fun Map<String, Any?>.long(key: String): Long? = (this[key] as? Number)?.toLong()

    private class Parser(private val src: String) {
        private var pos = 0
        private val len = src.length

        fun parseRoot(): Any? {
            skipWs()
            if (pos >= len) return null
            return parseValue()
        }

        private fun parseValue(): Any? {
            skipWs()
            if (pos >= len) throw IllegalArgumentException("Unexpected end of JSON")
            return when (src[pos]) {
                '{' -> parseObj()
                '[' -> parseArr()
                '"' -> parseStr()
                't' -> {
                    expect("true")
                    true
                }
                'f' -> {
                    expect("false")
                    false
                }
                'n' -> {
                    expect("null")
                    null
                }
                else -> parseNum()
            }
        }

        private fun parseObj(): Map<String, Any?> {
            pos++ // '{'
            skipWs()
            val map = LinkedHashMap<String, Any?>()
            if (pos < len && src[pos] == '}') {
                pos++
                return map
            }
            while (pos < len) {
                skipWs()
                val key = parseStr()
                skipWs()
                if (pos >= len || src[pos] != ':') {
                    throw IllegalArgumentException("Expected ':' at pos $pos")
                }
                pos++
                val value = parseValue()
                map[key] = value
                skipWs()
                if (pos < len && src[pos] == ',') {
                    pos++
                    continue
                }
                if (pos < len && src[pos] == '}') {
                    pos++
                    break
                }
                throw IllegalArgumentException("Expected ',' or '}' at pos $pos")
            }
            return map
        }

        private fun parseArr(): List<Any?> {
            pos++ // '['
            skipWs()
            val list = ArrayList<Any?>()
            if (pos < len && src[pos] == ']') {
                pos++
                return list
            }
            while (pos < len) {
                list.add(parseValue())
                skipWs()
                if (pos < len && src[pos] == ',') {
                    pos++
                    continue
                }
                if (pos < len && src[pos] == ']') {
                    pos++
                    break
                }
                throw IllegalArgumentException("Expected ',' or ']' at pos $pos")
            }
            return list
        }

        private fun parseStr(): String {
            if (pos >= len || src[pos] != '"') {
                throw IllegalArgumentException("Expected '\"' at pos $pos")
            }
            pos++
            val sb = StringBuilder()
            while (pos < len) {
                val c = src[pos++]
                if (c == '"') return sb.toString()
                if (c == '\\') {
                    if (pos >= len) break
                    when (val esc = src[pos++]) {
                        '"', '\\', '/' -> sb.append(esc)
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (pos + 4 <= len) {
                                val hex = src.substring(pos, pos + 4)
                                sb.append(hex.toInt(16).toChar())
                                pos += 4
                            }
                        }
                        else -> sb.append(esc)
                    }
                } else {
                    sb.append(c)
                }
            }
            return sb.toString()
        }

        private fun parseNum(): Number {
            val start = pos
            var isFloat = false
            if (pos < len && (src[pos] == '-' || src[pos] == '+')) pos++
            while (pos < len) {
                val c = src[pos]
                if (c in '0'..'9') {
                    pos++
                } else if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
                    isFloat = true
                    pos++
                } else {
                    break
                }
            }
            val token = src.substring(start, pos)
            return if (isFloat) {
                token.toDoubleOrNull() ?: 0.0
            } else {
                token.toLongOrNull() ?: token.toDoubleOrNull() ?: 0L
            }
        }

        private fun expect(lit: String) {
            if (!src.startsWith(lit, pos)) {
                throw IllegalArgumentException("Expected '$lit' at pos $pos")
            }
            pos += lit.length
        }

        private fun skipWs() {
            while (pos < len) {
                when (src[pos]) {
                    ' ', '\t', '\r', '\n' -> pos++
                    else -> return
                }
            }
        }
    }
}
