package io.mcpe.extractor.core

/**
 * Pure-Kotlin Itanium C++ ABI (_Z...) symbol demangler tailored for GCC / Clang NDK binaries
 * such as MCPE 0.15.10's armeabi-v7a libminecraftpe.so.
 *
 * Handles:
 *  - Special tables: _ZTV (vtable), _ZTI (typeinfo), _ZTS (typeinfo name), _ZTT (VTT), _ZGV (guard)
 *  - Thunks: _ZThn... / _ZTv... (non-virtual & virtual covariant/multiple-inheritance thunks)
 *  - Nested names: N [CV-qualifiers] <prefix> <name> E
 *  - Constructors / Destructors: C1/C2/C3, D0/D1/D2
 *  - Common C++ operators (nw, dl, eq, ne, lt, gt, cl, ix, ls, rs, as, pl, mi...)
 *  - Templates: I <args...> E
 *  - Builtin types & standard library substitutions (St, Sa, Sb, Ss, Si, So, Sd)
 *  - Numbered back-reference substitutions: S_, S0_, S1_, ... (base-36 Itanium table)
 *  - Pointers (P), L-value refs (R), R-value refs (O), const (K), volatile (V), arrays (A), function types (F...E)
 */
object ItaniumDemangler {

    data class DemangledInfo(
        val fullSignature: String,
        val className: String?,
        val memberName: String?
    )

    private val OPERATORS = mapOf(
        "nw" to "operator new",
        "na" to "operator new[]",
        "dl" to "operator delete",
        "da" to "operator delete[]",
        "ps" to "operator+",
        "ng" to "operator-",
        "ad" to "operator&",
        "de" to "operator*",
        "co" to "operator~",
        "pl" to "operator+",
        "mi" to "operator-",
        "ml" to "operator*",
        "dv" to "operator/",
        "rm" to "operator%",
        "an" to "operator&",
        "or" to "operator|",
        "eo" to "operator^",
        "aS" to "operator=",
        "pL" to "operator+=",
        "mI" to "operator-=",
        "mL" to "operator*=",
        "dV" to "operator/=",
        "lS" to "operator<<=",
        "rS" to "operator>>=",
        "eq" to "operator==",
        "ne" to "operator!=",
        "lt" to "operator<",
        "gt" to "operator>",
        "le" to "operator<=",
        "ge" to "operator>=",
        "nt" to "operator!",
        "aa" to "operator&&",
        "oo" to "operator||",
        "pp" to "operator++",
        "mm" to "operator--",
        "cl" to "operator()",
        "ix" to "operator[]",
        "pt" to "operator->",
        "ls" to "operator<<",
        "rs" to "operator>>"
    )

    private val BUILTIN_TYPES = mapOf(
        'v' to "void",
        'w' to "wchar_t",
        'b' to "bool",
        'c' to "char",
        'a' to "signed char",
        'h' to "unsigned char",
        's' to "short",
        't' to "unsigned short",
        'i' to "int",
        'j' to "unsigned int",
        'l' to "long",
        'm' to "unsigned long",
        'x' to "long long",
        'y' to "unsigned long long",
        'n' to "__int128",
        'o' to "unsigned __int128",
        'f' to "float",
        'd' to "double",
        'e' to "long double",
        'g' to "__float128",
        'z' to "..."
    )

    fun demangle(mangled: String): DemangledInfo {
        val clean = mangled.substringBefore('@')
        if (!clean.startsWith("_Z")) {
            return DemangledInfo(clean, null, clean)
        }
        return try {
            Parser(clean).parseTopLevel()
        } catch (_: Exception) {
            DemangledInfo(clean, null, clean)
        }
    }

    private class Parser(private val s: String) {
        private var pos = 2 // skip "_Z"
        private val subs = ArrayList<String>(16)

        fun parseTopLevel(): DemangledInfo {
            if (pos >= s.length) return DemangledInfo(s, null, s)

            // Special data symbols: _ZTV, _ZTI, _ZTS, _ZTT, _ZGV
            if (s.startsWith("_ZTV")) {
                pos = 4
                val t = parseType()
                return DemangledInfo("vtable for $t", t, "vtable")
            }
            if (s.startsWith("_ZTI")) {
                pos = 4
                val t = parseType()
                return DemangledInfo("typeinfo for $t", t, "typeinfo")
            }
            if (s.startsWith("_ZTS")) {
                pos = 4
                val t = parseType()
                return DemangledInfo("typeinfo name for $t", t, "typeinfo_name")
            }
            if (s.startsWith("_ZTT")) {
                pos = 4
                val t = parseType()
                return DemangledInfo("VTT for $t", t, "vtt")
            }
            if (s.startsWith("_ZGV")) {
                pos = 4
                val n = parseEncoding(includeParams = false)
                return DemangledInfo("guard variable for ${n.fullSignature}", n.className, n.memberName)
            }

            // Non-virtual / virtual thunks: _ZThn8_N... or _ZTv0_n12_N...
            if (peek() == 'T' && (peek(1) == 'h' || peek(1) == 'v')) {
                pos++ // skip 'T'
                val isVirtual = peek() == 'v'
                pos++ // skip 'h' or 'v'
                skipCallOffset()
                if (isVirtual) skipCallOffset()
                val inner = parseEncoding(includeParams = true)
                val prefix = if (isVirtual) "virtual thunk to " else "non-virtual thunk to "
                return DemangledInfo(prefix + inner.fullSignature, inner.className, inner.memberName)
            }

            return parseEncoding(includeParams = true)
        }

        private fun skipCallOffset() {
            while (pos < s.length && s[pos] != '_') pos++
            if (pos < s.length && s[pos] == '_') pos++
        }

        private fun parseEncoding(includeParams: Boolean): DemangledInfo {
            val (nameParts, cvQuals, hasTemplateReturnType) = parseName()
            val className = if (nameParts.size >= 2) {
                nameParts.subList(0, nameParts.size - 1).joinToString("::")
            } else {
                null
            }
            val memberName = nameParts.lastOrNull() ?: s
            val fullName = nameParts.joinToString("::")

            if (!includeParams || pos >= s.length) {
                return DemangledInfo(fullName, className, memberName)
            }

            // Template functions encode return type as first type after name
            var returnType: String? = null
            if (hasTemplateReturnType && pos < s.length) {
                returnType = parseType()
            }

            val params = ArrayList<String>(6)
            while (pos < s.length && peek() != 'E') {
                val p = parseType()
                if (p == "void" && params.isEmpty() && pos >= s.length) {
                    break
                }
                params.add(p)
            }

            val sigBuilder = StringBuilder()
            if (returnType != null) {
                sigBuilder.append(returnType).append(' ')
            }
            sigBuilder.append(fullName)
            sigBuilder.append('(').append(params.joinToString(", ")).append(')')
            if (cvQuals.isNotEmpty()) {
                sigBuilder.append(' ').append(cvQuals)
            }
            return DemangledInfo(sigBuilder.toString(), className, memberName)
        }

        private data class ParsedName(
            val parts: List<String>,
            val trailingQuals: String,
            val endsWithTemplate: Boolean
        )

        private fun parseName(): ParsedName {
            if (peek() == 'N') {
                pos++ // consume 'N'
                val quals = parseCvQualifiers()
                val parts = ArrayList<String>(4)
                var lastWasTemplate = false

                while (pos < s.length && peek() != 'E') {
                    if (peek() == 'I') {
                        val tArgs = parseTemplateArgs()
                        if (parts.isNotEmpty()) {
                            val combined = "${parts.last()}<$tArgs>"
                            parts[parts.lastIndex] = combined
                            addSub(parts.joinToString("::"))
                        }
                        lastWasTemplate = true
                        continue
                    }
                    lastWasTemplate = false

                    val c = peek()
                    if (c == 'S') {
                        val subVal = parseSubstitution()
                        parts.add(subVal)
                        continue
                    }
                    if (c == 'C' && peek(1) in '1'..'3') {
                        pos += 2
                        val cls = parts.lastOrNull()?.substringBefore('<') ?: "ctor"
                        parts.add(cls)
                        continue
                    }
                    if (c == 'D' && peek(1) in '0'..'2') {
                        pos += 2
                        val cls = parts.lastOrNull()?.substringBefore('<') ?: "dtor"
                        parts.add("~$cls")
                        continue
                    }
                    val part = parseUnqualifiedName()
                    parts.add(part)
                    if (peek() != 'E') {
                        addSub(parts.joinToString("::"))
                    }
                }
                if (peek() == 'E') pos++ // consume 'E'
                return ParsedName(parts, quals, lastWasTemplate)
            }

            // Unscoped (or St::-scoped) name
            val parts = ArrayList<String>(2)
            if (peek() == 'S' && peek(1) == 't') {
                pos += 2
                parts.add("std")
            }
            val base = parseUnqualifiedName()
            parts.add(base)
            var endsWithTemplate = false
            if (peek() == 'I') {
                val tArgs = parseTemplateArgs()
                parts[parts.lastIndex] = "${parts.last()}<$tArgs>"
                endsWithTemplate = true
            }
            return ParsedName(parts, "", endsWithTemplate)
        }

        private fun parseUnqualifiedName(): String {
            if (pos >= s.length) return ""
            if (peek().isDigit()) {
                return parseSourceName()
            }
            if (pos + 2 <= s.length) {
                val op2 = s.substring(pos, pos + 2)
                val mapped = OPERATORS[op2]
                if (mapped != null) {
                    pos += 2
                    return mapped
                }
            }
            if (peek() == 'c' && peek(1) == 'v') {
                pos += 2
                val targetType = parseType()
                return "operator $targetType"
            }
            if (peek() == 'L') {
                pos++
                if (peek().isDigit()) return parseSourceName()
            }
            // Fallback: consume 1 char to avoid infinite loop
            val ch = s[pos++]
            return ch.toString()
        }

        private fun parseSourceName(): String {
            var len = 0
            while (pos < s.length && s[pos].isDigit()) {
                len = len * 10 + (s[pos] - '0')
                pos++
            }
            if (len <= 0 || pos + len > s.length) {
                val rest = s.substring(pos)
                pos = s.length
                return rest
            }
            val out = s.substring(pos, pos + len)
            pos += len
            return out
        }

        private fun parseTemplateArgs(): String {
            if (peek() == 'I' || peek() == 'J') pos++
            val args = ArrayList<String>(4)
            while (pos < s.length && peek() != 'E') {
                if (peek() == 'J') {
                    // C++11 template argument pack J <args...> E
                    val pack = parseTemplateArgs()
                    if (pack.isNotEmpty()) args.add(pack)
                } else if (peek() == 'L') {
                    // Literal template argument: L <type> <value> E
                    pos++
                    val litType = parseType()
                    val startVal = pos
                    while (pos < s.length && peek() != 'E') pos++
                    var rawVal = s.substring(startVal, pos)
                    if (rawVal.startsWith("n")) rawVal = "-" + rawVal.substring(1)
                    if (peek() == 'E') pos++
                    args.add("($litType)$rawVal")
                } else if (peek() == 'X') {
                    pos++
                    var depth = 1
                    val startExpr = pos
                    while (pos < s.length && depth > 0) {
                        if (s[pos] == 'X' || s[pos] == 'I' || s[pos] == 'J') depth++
                        else if (s[pos] == 'E') depth--
                        pos++
                    }
                    args.add(s.substring(startExpr, maxOf(startExpr, pos - 1)))
                } else {
                    args.add(parseType())
                }
            }
            if (peek() == 'E') pos++
            return args.joinToString(", ")
        }

        private fun parseType(): String {
            if (pos >= s.length) return "?"
            val c = peek()

            // Qualifiers & indirections: remember full qualified/pointer types are added to substitution table!
            if (c == 'K' || c == 'V' || c == 'r') {
                val q = parseCvQualifiers()
                val inner = parseType()
                val res = if (inner.endsWith("*") || inner.endsWith("&")) "$inner $q" else "$inner $q"
                addSub(res)
                return res
            }
            if (c == 'P') {
                pos++
                val res = "${parseType()}*"
                addSub(res)
                return res
            }
            if (c == 'R') {
                pos++
                val res = "${parseType()}&"
                addSub(res)
                return res
            }
            if (c == 'O') {
                pos++
                val res = "${parseType()}&&"
                addSub(res)
                return res
            }
            if (c == 'A') {
                pos++
                val startDim = pos
                while (pos < s.length && peek() != '_') pos++
                val dim = s.substring(startDim, pos)
                if (peek() == '_') pos++
                val elem = parseType()
                val res = "$elem[$dim]"
                addSub(res)
                return res
            }
            if (c == 'F') {
                pos++
                val ret = parseType()
                val fnArgs = ArrayList<String>()
                while (pos < s.length && peek() != 'E') {
                    val a = parseType()
                    if (!(a == "void" && fnArgs.isEmpty() && peek() == 'E')) {
                        fnArgs.add(a)
                    }
                }
                if (peek() == 'E') pos++
                val res = "$ret (${fnArgs.joinToString(", ")})"
                addSub(res)
                return res
            }

            // Builtin primitive types (NOT added to substitution table per Itanium ABI)
            val builtin = BUILTIN_TYPES[c]
            if (builtin != null) {
                pos++
                return builtin
            }

            // Substitution S...
            if (c == 'S') {
                val sub = parseSubstitution()
                if (peek() == 'I') {
                    val tArgs = parseTemplateArgs()
                    val templated = "$sub<$tArgs>"
                    addSub(templated)
                    return templated
                }
                return sub
            }

            // Vendor extended qualifier 'U' <source-name> <type>
            if (c == 'U') {
                pos++
                val ext = parseSourceName()
                val inner = parseType()
                val res = "$ext $inner"
                addSub(res)
                return res
            }

            // Enum / Class / Struct name (Nested 'N...E' or simple '<len><name>')
            if (c == 'N' || c.isDigit()) {
                val parsed = parseName()
                val res = parsed.parts.joinToString("::")
                addSub(res)
                return res
            }

            // Pointer-to-member M <class type> <member type>
            if (c == 'M') {
                pos++
                val cls = parseType()
                val mem = parseType()
                val res = "$mem $cls::*"
                addSub(res)
                return res
            }

            if (c == 'D' && peek(1) == 'p') {
                // C++11 parameter pack expansion: Dp <type> -> <type>...
                pos += 2
                return "${parseType()}..."
            }

            if (c == 'D' && (peek(1) == 't' || peek(1) == 'T')) {
                // decltype(...) expression: Dt/DT <expr> E
                pos += 2
                var depth = 1
                while (pos < s.length && depth > 0) {
                    if (s[pos] == 'I' || s[pos] == 'J') depth++
                    else if (s[pos] == 'E') depth--
                    pos++
                }
                return "decltype(...)"
            }

            if (c == 'T') {
                // Template parameter reference: T_, T0_, T1_, ...
                pos++
                val startIdx = pos
                while (pos < s.length && s[pos] != '_') pos++
                val idxStr = s.substring(startIdx, pos)
                if (peek() == '_') pos++
                val paramNum = if (idxStr.isEmpty()) 0 else (idxStr.toIntOrNull() ?: 0) + 1
                var tRef = "T$paramNum"
                if (peek() == 'I') {
                    tRef = "$tRef<${parseTemplateArgs()}>"
                }
                addSub(tRef)
                return tRef
            }

            if (c == 'D' && (peek(1) == 'n' || peek(1) == 'i' || peek(1) == 's')) {
                val code = peek(1)
                pos += 2
                return when (code) {
                    'n' -> "std::nullptr_t"
                    'i' -> "char32_t"
                    else -> "char16_t"
                }
            }

            pos++
            return c.toString()
        }

        private fun parseSubstitution(): String {
            pos++ // consume 'S'
            if (pos >= s.length) return "S?"
            return when (val c = peek()) {
                't' -> {
                    pos++
                    if (peek().isDigit() || peek() == 'N') {
                        val subName = parseUnqualifiedName()
                        val full = "std::$subName"
                        addSub(full)
                        full
                    } else {
                        "std"
                    }
                }
                'a' -> {
                    pos++
                    "std::allocator"
                }
                'b' -> {
                    pos++
                    "std::basic_string"
                }
                's' -> {
                    pos++
                    "std::string"
                }
                'i' -> {
                    pos++
                    "std::istream"
                }
                'o' -> {
                    pos++
                    "std::ostream"
                }
                'd' -> {
                    pos++
                    "std::iostream"
                }
                '_' -> {
                    pos++
                    subs.getOrElse(0) { "S_" }
                }
                else -> {
                    // Base-36 seq-id before '_' -> index = seqId + 1
                    var seq = 0
                    var hasDigits = false
                    while (pos < s.length && peek() != '_') {
                        val ch = s[pos]
                        val d = when (ch) {
                            in '0'..'9' -> ch - '0'
                            in 'A'..'Z' -> ch - 'A' + 10
                            else -> break
                        }
                        seq = seq * 36 + d
                        hasDigits = true
                        pos++
                    }
                    if (peek() == '_') pos++
                    val idx = if (hasDigits) seq + 1 else 0
                    subs.getOrElse(idx) { "S${idx}_" }
                }
            }
        }

        private fun parseCvQualifiers(): String {
            val q = ArrayList<String>(2)
            while (pos < s.length) {
                when (peek()) {
                    'r' -> {
                        q.add("restrict")
                        pos++
                    }
                    'V' -> {
                        q.add("volatile")
                        pos++
                    }
                    'K' -> {
                        q.add("const")
                        pos++
                    }
                    else -> break
                }
            }
            return q.joinToString(" ")
        }

        private fun addSub(candidate: String) {
            if (candidate.isNotEmpty() && subs.lastOrNull() != candidate) {
                subs.add(candidate)
            }
        }

        private fun peek(offset: Int = 0): Char {
            val idx = pos + offset
            return if (idx in s.indices) s[idx] else '\u0000'
        }
    }
}
