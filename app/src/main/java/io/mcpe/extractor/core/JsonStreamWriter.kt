package io.mcpe.extractor.core

import java.io.Closeable
import java.io.Flushable
import java.io.Writer

/**
 * Zero-dependency streaming JSON writer so multi-megabyte reverse-engineering dumps
 * write directly to disk with tiny constant RAM footprint on Android devices AND
 * work cleanly in pure-JVM unit tests.
 */
class JsonStreamWriter(
    private val out: Writer,
    private val pretty: Boolean = true
) : Closeable, Flushable {

    private val stack = IntArray(64)
    private val countStack = IntArray(64)
    private var depth = 0
    private var expectingValueForName = false

    private companion object {
        const val CTX_OBJECT = 1
        const val CTX_ARRAY = 2
    }

    fun beginObject(): JsonStreamWriter {
        beforeValue()
        out.write("{")
        push(CTX_OBJECT)
        return this
    }

    fun endObject(): JsonStreamWriter {
        val count = countStack[depth - 1]
        pop()
        if (pretty && count > 0) {
            writeNewlineAndIndent()
        }
        out.write("}")
        return this
    }

    fun beginArray(): JsonStreamWriter {
        beforeValue()
        out.write("[")
        push(CTX_ARRAY)
        return this
    }

    fun endArray(): JsonStreamWriter {
        val count = countStack[depth - 1]
        pop()
        if (pretty && count > 0) {
            writeNewlineAndIndent()
        }
        out.write("]")
        return this
    }

    fun name(key: String): JsonStreamWriter {
        check(depth > 0 && stack[depth - 1] == CTX_OBJECT && !expectingValueForName) {
            "Cannot write property name '$key' outside object key position"
        }
        val idx = countStack[depth - 1]
        if (idx > 0) {
            out.write(",")
        }
        if (pretty) {
            writeNewlineAndIndent()
        }
        writeEscapedString(key)
        out.write(if (pretty) ": " else ":")
        countStack[depth - 1] = idx + 1
        expectingValueForName = true
        return this
    }

    fun value(v: String?): JsonStreamWriter {
        if (v == null) return nullValue()
        beforeValue()
        writeEscapedString(v)
        return this
    }

    fun value(v: Long?): JsonStreamWriter {
        if (v == null) return nullValue()
        beforeValue()
        out.write(v.toString())
        return this
    }

    fun value(v: Int?): JsonStreamWriter {
        if (v == null) return nullValue()
        beforeValue()
        out.write(v.toString())
        return this
    }

    fun value(v: Boolean?): JsonStreamWriter {
        if (v == null) return nullValue()
        beforeValue()
        out.write(if (v) "true" else "false")
        return this
    }

    fun anyValue(v: Any?): JsonStreamWriter {
        return when (v) {
            null -> nullValue()
            is String -> value(v)
            is Int -> value(v)
            is Long -> value(v)
            is Boolean -> value(v)
            is Number -> {
                beforeValue()
                out.write(v.toString())
                this
            }
            else -> value(v.toString())
        }
    }

    fun nullValue(): JsonStreamWriter {
        beforeValue()
        out.write("null")
        return this
    }

    private fun beforeValue() {
        if (depth == 0) return
        val ctx = stack[depth - 1]
        if (ctx == CTX_OBJECT) {
            check(expectingValueForName) { "Expected name() before value in JSON object" }
            expectingValueForName = false
        } else if (ctx == CTX_ARRAY) {
            val idx = countStack[depth - 1]
            if (idx > 0) {
                out.write(",")
            }
            if (pretty) {
                writeNewlineAndIndent()
            }
            countStack[depth - 1] = idx + 1
        }
    }

    private fun push(ctx: Int) {
        stack[depth] = ctx
        countStack[depth] = 0
        depth++
    }

    private fun pop() {
        check(depth > 0 && !expectingValueForName) { "Unbalanced JSON structure" }
        depth--
    }

    private fun writeNewlineAndIndent() {
        out.write("\n")
        for (i in 0 until depth) {
            out.write("  ")
        }
    }

    private fun writeEscapedString(s: String) {
        out.write("\"")
        for (i in s.indices) {
            when (val ch = s[i]) {
                '\"' -> out.write("\\\"")
                '\\' -> out.write("\\\\")
                '\b' -> out.write("\\b")
                '\u000C' -> out.write("\\f")
                '\n' -> out.write("\\n")
                '\r' -> out.write("\\r")
                '\t' -> out.write("\\t")
                else -> {
                    if (ch.code < 0x20) {
                        out.write(String.format("\\u%04x", ch.code))
                    } else {
                        out.write(ch.code)
                    }
                }
            }
        }
        out.write("\"")
    }

    override fun flush() {
        out.flush()
    }

    override fun close() {
        out.close()
    }
}

fun Long.toHex32(): String = String.format("0x%08x", this and 0xFFFFFFFFL)
fun Long.toHexAddr(is64Bit: Boolean = false): String =
    if (is64Bit) String.format("0x%016x", this) else String.format("0x%08x", this and 0xFFFFFFFFL)
