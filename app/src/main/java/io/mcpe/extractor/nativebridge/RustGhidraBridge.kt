package io.mcpe.extractor.nativebridge

import io.mcpe.extractor.core.MiniJson
import io.mcpe.extractor.core.MiniJson.bool
import io.mcpe.extractor.core.MiniJson.int
import io.mcpe.extractor.core.MiniJson.obj
import io.mcpe.extractor.core.MiniJson.objArr
import io.mcpe.extractor.core.MiniJson.str
import io.mcpe.extractor.core.MiniJson.strArr
import java.io.File

/**
 * JNI bridge to `libmcpe_ghidra_rust.so` (pure-Rust Ghidra 12.2 SLEIGH/P-code decompiler
 * + stripped ARM64 Bedrock 1.21.111 RTTI, `.eh_frame`, `ADRP+ADD` xref & Cereal schema engine).
 */
object RustGhidraBridge {

    data class SearchItem(
        val kind: String,
        val title: String,
        val subtitle: String,
        val targetSpec: String,
        val addressHex: String
    )

    data class VtableSlotView(
        val slotIndex: Int,
        val slotVaddrHex: String,
        val targetVaddrHex: String,
        val isThumb: Boolean,
        val isPureVirtual: Boolean,
        val resolvedName: String,
        val decompileTarget: String
    )

    data class VtableInspection(
        val className: String,
        val rawZts: String,
        val vtableAddressPointHex: String,
        val rttiVaddrHex: String,
        val baseClasses: List<String>,
        val ancestryChain: List<String>,
        val constructorCandidatesHex: List<String>,
        val slots: List<VtableSlotView>
    )

    data class GhidraInteractiveResult(
        val ghidraLanguageId: String,
        val functionName: String,
        val mangledSymbol: String,
        val virtualAddressHex: String,
        val sizeBytes: Long,
        val instructionMode: String,
        val pcodeOpCount: Int,
        val pseudocode: List<String>,
        val disassembly: List<String>,
        val pcodePreview: List<String>,
        val calledFunctions: List<String>,
        val referencedStrings: List<String>,
        val accessedThisOffsets: List<String>
    )

    val isAvailable: Boolean
    val loadError: String?

    init {
        var ok = false
        var err: String? = null
        try {
            System.loadLibrary("mcpe_ghidra_rust")
            ok = true
        } catch (t: Throwable) {
            err = "${t.javaClass.simpleName}: ${t.message}"
        }
        isAvailable = ok
        loadError = err
    }

    @JvmStatic
    private external fun nativePing(): String

    @JvmStatic
    private external fun nativeOpenSession(soPath: String): String

    @JvmStatic
    private external fun nativeSessionStatus(): String

    @JvmStatic
    private external fun nativeSearchSession(query: String, limit: Int): String

    @JvmStatic
    private external fun nativeInspectVtable(className: String): String

    @JvmStatic
    private external fun nativeDecompileTarget(targetSpec: String): String

    @JvmStatic
    private external fun nativeAnalyze121111ToFile(
        soPath: String,
        apkVersionHint: String,
        decompilePackets: Boolean,
        extractRegistries: Boolean,
        includeAllVtables: Boolean,
        outputJsonPath: String
    ): String

    fun engineSummary(): String {
        if (!isAvailable) {
            return "Native Rust/Ghidra unavailable (${loadError ?: "not loaded"})"
        }
        val map = MiniJson.parseObject(nativePing())
        return "${map.str("ghidraCore") ?: "Ghidra 12.2 Rust"} v${map.str("version") ?: "2.0.0"}"
    }

    fun openSession(soFile: File): Map<String, Any?> {
        check(isAvailable) { "Native libmcpe_ghidra_rust.so is not loaded: $loadError" }
        val resp = MiniJson.parseObject(nativeOpenSession(soFile.absolutePath))
        if (!resp.bool("ok")) {
            throw IllegalStateException(resp.str("error") ?: "Failed to open Ghidra session")
        }
        return resp
    }

    fun sessionStatus(): Map<String, Any?> {
        if (!isAvailable) return mapOf("ok" to false, "loaded" to false)
        return MiniJson.parseObject(nativeSessionStatus())
    }

    fun search(query: String, limit: Int = 80): List<SearchItem> {
        check(isAvailable) { "Native libmcpe_ghidra_rust.so is not loaded: $loadError" }
        val resp = MiniJson.parseObject(nativeSearchSession(query, limit))
        if (!resp.bool("ok")) {
            throw IllegalStateException(resp.str("error") ?: "Search failed")
        }
        return resp.objArr("hits").map { h ->
            SearchItem(
                kind = h.str("kind") ?: "symbol",
                title = h.str("title") ?: "",
                subtitle = h.str("subtitle") ?: "",
                targetSpec = h.str("target_spec") ?: "",
                addressHex = h.str("address_hex") ?: ""
            )
        }
    }

    fun inspectVtable(className: String): VtableInspection {
        check(isAvailable) { "Native libmcpe_ghidra_rust.so is not loaded: $loadError" }
        val resp = MiniJson.parseObject(nativeInspectVtable(className))
        if (!resp.bool("ok")) {
            throw IllegalStateException(resp.str("error") ?: "Vtable inspection failed")
        }
        val slots = resp.objArr("slots").map { s ->
            VtableSlotView(
                slotIndex = s.int("slotIndex") ?: 0,
                slotVaddrHex = s.str("slotVaddrHex") ?: "",
                targetVaddrHex = s.str("targetVaddrHex") ?: "",
                isThumb = s.bool("isThumb"),
                isPureVirtual = s.bool("isPureVirtual"),
                resolvedName = s.str("resolvedName") ?: "",
                decompileTarget = s.str("decompileTarget") ?: ""
            )
        }
        return VtableInspection(
            className = resp.str("className") ?: className,
            rawZts = resp.str("rawZts") ?: "",
            vtableAddressPointHex = resp.str("vtableAddressPointHex") ?: "",
            rttiVaddrHex = resp.str("rttiVaddrHex") ?: "",
            baseClasses = resp.strArr("baseClasses"),
            ancestryChain = resp.strArr("ancestryChain"),
            constructorCandidatesHex = resp.strArr("constructorCandidatesHex"),
            slots = slots
        )
    }

    fun decompileTarget(targetSpec: String): GhidraInteractiveResult {
        check(isAvailable) { "Native libmcpe_ghidra_rust.so is not loaded: $loadError" }
        val resp = MiniJson.parseObject(nativeDecompileTarget(targetSpec))
        if (!resp.bool("ok")) {
            throw IllegalStateException(resp.str("error") ?: "Ghidra decompilation failed")
        }
        val fn = resp.obj("function")
            ?: throw IllegalStateException("Expected function payload from nativeDecompileTarget")
        return GhidraInteractiveResult(
            ghidraLanguageId = resp.str("ghidraLanguageId") ?: "AARCH64:LE:64:v8A:default",
            functionName = fn.str("demangled_symbol") ?: targetSpec,
            mangledSymbol = fn.str("mangled_symbol") ?: "",
            virtualAddressHex = fn.str("virtual_address_hex") ?: "",
            sizeBytes = (fn["size_bytes"] as? Number)?.toLong() ?: 0L,
            instructionMode = fn.str("instruction_mode") ?: "",
            pcodeOpCount = fn.int("pcode_op_count") ?: 0,
            pseudocode = fn.strArr("pseudocode"),
            disassembly = fn.strArr("disassembly"),
            pcodePreview = fn.strArr("pcode_preview"),
            calledFunctions = fn.strArr("called_functions"),
            referencedStrings = fn.strArr("referenced_strings"),
            accessedThisOffsets = fn.strArr("accessed_this_offsets")
        )
    }

    fun analyze121111ToFile(
        soFile: File,
        apkVersionHint: String?,
        decompilePackets: Boolean,
        extractRegistries: Boolean,
        includeAllVtables: Boolean,
        outputJsonFile: File
    ): Map<String, Any?> {
        check(isAvailable) { "Native libmcpe_ghidra_rust.so is not loaded: $loadError" }
        val resp = MiniJson.parseObject(
            nativeAnalyze121111ToFile(
                soFile.absolutePath,
                apkVersionHint ?: "",
                decompilePackets,
                extractRegistries,
                includeAllVtables,
                outputJsonFile.absolutePath
            )
        )
        if (!resp.bool("ok")) {
            throw IllegalStateException(resp.str("error") ?: "Rust 1.21.111 analysis failed")
        }
        return resp
    }
}
