package io.mcpe.extractor

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.Gravity
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.lifecycle.lifecycleScope
import com.google.android.material.button.MaterialButton
import io.mcpe.extractor.core.AnalysisReportSummary
import io.mcpe.extractor.core.ApkExtractor
import io.mcpe.extractor.core.ExtractionOptions
import io.mcpe.extractor.core.MiniJson.bool
import io.mcpe.extractor.core.MiniJson.int
import io.mcpe.extractor.core.MiniJson.str
import io.mcpe.extractor.core.TranslationLayerExtractor
import io.mcpe.extractor.nativebridge.RustGhidraBridge
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

class MainActivity : AppCompatActivity() {

    private lateinit var txtEngineBadge: TextView
    private lateinit var btnTabExtractor: MaterialButton
    private lateinit var btnTabInspector: MaterialButton
    private lateinit var paneExtractor: LinearLayout
    private lateinit var paneInspector: LinearLayout

    // Extractor controls
    private lateinit var chkDecompilePackets: CheckBox
    private lateinit var chkExtractRegistries: CheckBox
    private lateinit var chkIncludeDex: CheckBox
    private lateinit var chkIncludeAllSymbols: CheckBox
    private lateinit var chkPrettyJson: CheckBox
    private lateinit var btnSelectApk: MaterialButton
    private lateinit var btnSaveJson: MaterialButton
    private lateinit var btnShareJson: MaterialButton
    private lateinit var btnJumpToInspector: MaterialButton
    private lateinit var layoutProgress: LinearLayout
    private lateinit var layoutExportActions: LinearLayout
    private lateinit var txtStatus: TextView
    private lateinit var progressBar: ProgressBar
    private lateinit var txtOutputLog: TextView

    // Inspector controls
    private lateinit var txtSessionInfo: TextView
    private lateinit var btnLoadForInspector: MaterialButton
    private lateinit var edtInspectorQuery: EditText
    private lateinit var btnInspectorSearch: MaterialButton
    private lateinit var btnInspectorDecompileDirect: MaterialButton
    private lateinit var layoutInspectorHits: LinearLayout
    private lateinit var btnViewPseudocode: MaterialButton
    private lateinit var btnViewDisasm: MaterialButton
    private lateinit var btnViewPcode: MaterialButton
    private lateinit var btnCopyCode: MaterialButton
    private lateinit var txtGhidraOutput: TextView

    private var latestExportedBundleZip: File? = null
    private var latestSuggestedZipName: String = "mcpe_re_bundle.zip"
    private var latestGhidraResult: RustGhidraBridge.GhidraInteractiveResult? = null
    private var activeCodeTab: Int = 0 // 0 = C++, 1 = SLEIGH ASM, 2 = P-Code/Xrefs

    private val openApkForBatchLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            processSelectedUriForBundle(uri)
        }
    }

    private val openApkForInspectorLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            loadUriDirectlyIntoInspector(uri)
        }
    }

    private val saveBundleLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/zip")
    ) { destUri: Uri? ->
        val srcFile = latestExportedBundleZip
        if (destUri != null && srcFile != null && srcFile.exists()) {
            saveFileToUri(srcFile, destUri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        txtEngineBadge = findViewById(R.id.txtEngineBadge)
        btnTabExtractor = findViewById(R.id.btnTabExtractor)
        btnTabInspector = findViewById(R.id.btnTabInspector)
        paneExtractor = findViewById(R.id.paneExtractor)
        paneInspector = findViewById(R.id.paneInspector)

        chkDecompilePackets = findViewById(R.id.chkDecompilePackets)
        chkExtractRegistries = findViewById(R.id.chkExtractRegistries)
        chkIncludeDex = findViewById(R.id.chkIncludeDex)
        chkIncludeAllSymbols = findViewById(R.id.chkIncludeAllSymbols)
        chkPrettyJson = findViewById(R.id.chkPrettyJson)
        btnSelectApk = findViewById(R.id.btnSelectApk)
        btnSaveJson = findViewById(R.id.btnSaveJson)
        btnShareJson = findViewById(R.id.btnShareJson)
        btnJumpToInspector = findViewById(R.id.btnJumpToInspector)
        layoutProgress = findViewById(R.id.layoutProgress)
        layoutExportActions = findViewById(R.id.layoutExportActions)
        txtStatus = findViewById(R.id.txtStatus)
        progressBar = findViewById(R.id.progressBar)
        txtOutputLog = findViewById(R.id.txtOutputLog)

        txtSessionInfo = findViewById(R.id.txtSessionInfo)
        btnLoadForInspector = findViewById(R.id.btnLoadForInspector)
        edtInspectorQuery = findViewById(R.id.edtInspectorQuery)
        btnInspectorSearch = findViewById(R.id.btnInspectorSearch)
        btnInspectorDecompileDirect = findViewById(R.id.btnInspectorDecompileDirect)
        layoutInspectorHits = findViewById(R.id.layoutInspectorHits)
        btnViewPseudocode = findViewById(R.id.btnViewPseudocode)
        btnViewDisasm = findViewById(R.id.btnViewDisasm)
        btnViewPcode = findViewById(R.id.btnViewPcode)
        btnCopyCode = findViewById(R.id.btnCopyCode)
        txtGhidraOutput = findViewById(R.id.txtGhidraOutput)

        txtEngineBadge.text = "Engine: ${RustGhidraBridge.engineSummary()}"

        btnTabExtractor.setOnClickListener { switchPane(showInspector = false) }
        btnTabInspector.setOnClickListener { switchPane(showInspector = true) }
        btnJumpToInspector.setOnClickListener {
            switchPane(showInspector = true)
            runInspectorSearch(edtInspectorQuery.text?.toString().orEmpty())
        }

        btnSelectApk.setOnClickListener {
            openApkForBatchLauncher.launch(arrayOf("*/*"))
        }

        btnSaveJson.setOnClickListener {
            saveBundleLauncher.launch(latestSuggestedZipName)
        }

        btnShareJson.setOnClickListener {
            val file = latestExportedBundleZip
            if (file == null || !file.exists()) {
                Toast.makeText(this, "No exported bundle available yet.", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val authority = "$packageName.fileprovider"
            val shareUri = FileProvider.getUriForFile(this, authority, file)
            val sendIntent = Intent(Intent.ACTION_SEND).apply {
                type = "application/zip"
                putExtra(Intent.EXTRA_STREAM, shareUri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(sendIntent, "Share Minecraft RE Bundle (.zip)"))
        }

        btnLoadForInspector.setOnClickListener {
            openApkForInspectorLauncher.launch(arrayOf("*/*"))
        }

        btnInspectorSearch.setOnClickListener {
            runInspectorSearch(edtInspectorQuery.text?.toString().orEmpty())
        }

        btnInspectorDecompileDirect.setOnClickListener {
            val q = edtInspectorQuery.text?.toString()?.trim().orEmpty()
            if (q.isEmpty()) {
                Toast.makeText(this, "Enter a function name, vtable:Class, or 0xVMA first.", Toast.LENGTH_SHORT).show()
            } else {
                decompileAndRender(q)
            }
        }

        edtInspectorQuery.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_SEARCH || actionId == EditorInfo.IME_ACTION_DONE) {
                runInspectorSearch(edtInspectorQuery.text?.toString().orEmpty())
                true
            } else {
                false
            }
        }

        btnViewPseudocode.setOnClickListener {
            activeCodeTab = 0
            renderActiveCodeTab()
        }
        btnViewDisasm.setOnClickListener {
            activeCodeTab = 1
            renderActiveCodeTab()
        }
        btnViewPcode.setOnClickListener {
            activeCodeTab = 2
            renderActiveCodeTab()
        }
        btnCopyCode.setOnClickListener {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("ghidra_code", txtGhidraOutput.text))
            Toast.makeText(this, "Copied Ghidra output to clipboard!", Toast.LENGTH_SHORT).show()
        }
    }

    private fun switchPane(showInspector: Boolean) {
        paneExtractor.visibility = if (showInspector) View.GONE else View.VISIBLE
        paneInspector.visibility = if (showInspector) View.VISIBLE else View.GONE
        if (showInspector) {
            refreshSessionBanner()
        }
    }

    private fun refreshSessionBanner() {
        val st = RustGhidraBridge.sessionStatus()
        if (!st.bool("loaded")) {
            txtSessionInfo.text = if (RustGhidraBridge.isAvailable) {
                "Ghidra 12.2 Ready • No libminecraftpe.so loaded yet. Tap button below or run Bundle Extractor first."
            } else {
                "Native Rust/Ghidra engine unavailable: ${RustGhidraBridge.loadError}"
            }
            return
        }
        val abi = st.str("abi") ?: "?"
        val lang = st.str("ghidraLanguageId") ?: "?"
        val rtti = st.int("rttiClassesCount") ?: 0
        val vts = st.int("vtablesCount") ?: 0
        val eh = st.int("ehFrameFunctionsCount") ?: 0
        val syms = st.int("dynsymCount") ?: 0
        txtSessionInfo.text = "Loaded: $abi ($lang)\nRTTI Classes: $rtti • Vtables: $vts • .eh_frame Fns: $eh • .dynsym: $syms"
    }

    private fun processSelectedUriForBundle(uri: Uri) {
        val options = ExtractionOptions(
            decompilePackets = chkDecompilePackets.isChecked,
            extractRegistries = chkExtractRegistries.isChecked,
            includeDexAnalysis = chkIncludeDex.isChecked,
            includeAllSymbols = chkIncludeAllSymbols.isChecked,
            prettyPrint = chkPrettyJson.isChecked
        )

        btnSelectApk.isEnabled = false
        layoutProgress.visibility = View.VISIBLE
        layoutExportActions.visibility = View.GONE
        progressBar.progress = 2
        txtStatus.text = "Copying selected APK / .so into workspace..."
        txtOutputLog.text = "Starting multi-JSON reverse-engineering..."

        lifecycleScope.launch {
            val workDir = File(cacheDir, "re_work").apply { mkdirs() }
            val exportsDir = File(cacheDir, "exports").apply { mkdirs() }
            val bundleDir = File(exportsDir, "mcpe_re_bundle_staging")
            val tempInput = File(workDir, "selected_input.bin")

            try {
                val displayName = withContext(Dispatchers.IO) {
                    val name = queryDisplayName(uri) ?: "minecraft.apk"
                    copyUriToFile(uri, tempInput)
                    name
                }

                val provisionalZip = File(exportsDir, "mcpe_latest_re_bundle.zip")
                val summary = withContext(Dispatchers.Default) {
                    TranslationLayerExtractor.analyzeAndExportBundle(
                        inputFile = tempInput,
                        sourceDisplayName = displayName,
                        workDir = workDir,
                        bundleDir = bundleDir,
                        outputBundleZipFile = provisionalZip,
                        options = options
                    ) { pct, msg ->
                        runOnUiThread {
                            progressBar.progress = pct
                            txtStatus.text = msg
                        }
                    }
                }

                val safeVer = (summary.apkVersionName ?: "bedrock")
                    .replace(Regex("""[^0-9A-Za-z._-]"""), "_")
                latestSuggestedZipName = "mcpe_${safeVer}_re_bundle.zip"
                val namedZip = File(exportsDir, latestSuggestedZipName)
                if (provisionalZip != namedZip) {
                    if (namedZip.exists()) namedZip.delete()
                    provisionalZip.renameTo(namedZip)
                }

                latestExportedBundleZip = if (namedZip.exists()) namedZip else provisionalZip
                layoutExportActions.visibility = View.VISIBLE
                txtOutputLog.text = formatSummaryReport(displayName, summary, latestExportedBundleZip!!)
                refreshSessionBanner()
                Toast.makeText(
                    this@MainActivity,
                    "Extraction complete (${summary.splitFiles.size} JSONs)! Save .zip or explore in Ghidra Inspector.",
                    Toast.LENGTH_LONG
                ).show()
            } catch (e: Exception) {
                txtStatus.text = "Error: ${e.message}"
                txtOutputLog.text = buildString {
                    appendLine("Extraction Failed:")
                    appendLine(e.javaClass.simpleName + ": " + (e.message ?: "Unknown error"))
                    appendLine()
                    appendLine(e.stackTraceToString().take(2500))
                }
            } finally {
                withContext(Dispatchers.IO) {
                    if (tempInput.exists()) tempInput.delete()
                }
                btnSelectApk.isEnabled = true
            }
        }
    }

    private fun loadUriDirectlyIntoInspector(uri: Uri) {
        if (!RustGhidraBridge.isAvailable) {
            Toast.makeText(this, "Native Rust/Ghidra library not loaded.", Toast.LENGTH_LONG).show()
            return
        }
        btnLoadForInspector.isEnabled = false
        txtSessionInfo.text = "Unpacking & indexing RTTI / .eh_frame / xrefs in Rust..."

        lifecycleScope.launch {
            val workDir = File(cacheDir, "re_work").apply { mkdirs() }
            val tempInput = File(workDir, "inspector_input.bin")
            try {
                withContext(Dispatchers.Default) {
                    val displayName = queryDisplayName(uri) ?: "minecraft.apk"
                    copyUriToFile(uri, tempInput)
                    val extracted = ApkExtractor.extractFromFile(
                        inputFile = tempInput,
                        sourceName = displayName,
                        workDir = workDir
                    )
                    // Clean temporary DEX files; Ghidra Inspector only needs libminecraftpe.so
                    for ((_, df) in extracted.dexFiles) {
                        if (df.exists()) df.delete()
                    }
                    // If input was raw ELF, copy to persistent path before deleting tempInput
                    val persistentSo = if (extracted.soFile == tempInput) {
                        File(workDir, "direct_libminecraftpe.so").also { dst ->
                            tempInput.copyTo(dst, overwrite = true)
                        }
                    } else {
                        extracted.soFile
                    }
                    RustGhidraBridge.openSession(persistentSo)
                }
                refreshSessionBanner()
                runInspectorSearch("Packet")
                Toast.makeText(this@MainActivity, "Loaded into Ghidra 12.2 session!", Toast.LENGTH_SHORT).show()
            } catch (e: Exception) {
                txtSessionInfo.text = "Failed to load binary: ${e.message}"
            } finally {
                withContext(Dispatchers.IO) {
                    if (tempInput.exists()) tempInput.delete()
                }
                btnLoadForInspector.isEnabled = true
            }
        }
    }

    private fun runInspectorSearch(query: String) {
        if (!RustGhidraBridge.isAvailable) return
        lifecycleScope.launch {
            try {
                val hits = withContext(Dispatchers.Default) {
                    RustGhidraBridge.search(query, limit = 35)
                }
                renderSearchHits(hits)
            } catch (e: Exception) {
                layoutInspectorHits.removeAllViews()
                addInfoLabel("Search error: ${e.message}")
            }
        }
    }

    private fun renderSearchHits(hits: List<RustGhidraBridge.SearchItem>) {
        layoutInspectorHits.removeAllViews()
        if (hits.isEmpty()) {
            addInfoLabel("No matching RTTI classes, symbols, or strings found.")
            return
        }
        addInfoLabel("Tap a class to inspect its RTTI vtable, or tap a function/string to decompile (${hits.size} shown):")
        for (hit in hits) {
            val rowBtn = MaterialButton(
                this,
                null,
                com.google.android.material.R.attr.materialButtonOutlinedStyle
            ).apply {
                isAllCaps = false
                gravity = Gravity.START or Gravity.CENTER_VERTICAL
                textSize = 11.5f
                val badge = when (hit.kind) {
                    "class_vtable" -> "[VTABLE]"
                    "rodata_string" -> "[STR XREF]"
                    "function" -> "[METHOD]"
                    "address" -> "[ADDR]"
                    else -> "[SYM]"
                }
                text = "$badge ${hit.title}\n${hit.subtitle}"
                setTextColor(ContextCompat.getColor(context, R.color.text_primary))
                setOnClickListener {
                    if (hit.kind == "class_vtable") {
                        inspectClassVtableAndRender(hit.title)
                    } else {
                        decompileAndRender(hit.targetSpec)
                    }
                }
            }
            val lp = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = 8 }
            layoutInspectorHits.addView(rowBtn, lp)
        }
    }

    private fun inspectClassVtableAndRender(className: String) {
        lifecycleScope.launch {
            try {
                val vt = withContext(Dispatchers.Default) {
                    RustGhidraBridge.inspectVtable(className)
                }
                layoutInspectorHits.removeAllViews()
                val chain = vt.ancestryChain.joinToString(" -> ")
                addInfoLabel("RTTI Class: ${vt.className}\nHierarchy: $chain\nVtable: ${vt.vtableAddressPointHex} • RTTI: ${vt.rttiVaddrHex}\nTap any virtual slot below to decompile with Ghidra 12.2:")

                for (slot in vt.slots.take(36)) {
                    val slotBtn = MaterialButton(
                        this@MainActivity,
                        null,
                        com.google.android.material.R.attr.materialButtonOutlinedStyle
                    ).apply {
                        isAllCaps = false
                        gravity = Gravity.START or Gravity.CENTER_VERTICAL
                        textSize = 11f
                        text = "[slot ${slot.slotIndex}] ${slot.resolvedName} @ ${slot.targetVaddrHex}"
                        isEnabled = !slot.isPureVirtual && slot.decompileTarget.isNotEmpty()
                        setTextColor(
                            ContextCompat.getColor(
                                context,
                                if (slot.isPureVirtual) R.color.text_secondary else R.color.accent_green
                            )
                        )
                        setOnClickListener {
                            decompileAndRender(slot.decompileTarget)
                        }
                    }
                    val lp = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { topMargin = 6 }
                    layoutInspectorHits.addView(slotBtn, lp)
                }
            } catch (e: Exception) {
                txtGhidraOutput.text = "/* Vtable inspection failed: ${e.message} */"
            }
        }
    }

    private fun decompileAndRender(targetSpec: String) {
        txtGhidraOutput.text = "/* Running Ghidra 12.2 SLEIGH + P-Code decompiler on '$targetSpec'... */"
        lifecycleScope.launch {
            try {
                val res = withContext(Dispatchers.Default) {
                    RustGhidraBridge.decompileTarget(targetSpec)
                }
                latestGhidraResult = res
                renderActiveCodeTab()
            } catch (e: Exception) {
                txtGhidraOutput.text = "/* Ghidra decompile error for '$targetSpec':\n * ${e.message}\n */"
            }
        }
    }

    private fun renderActiveCodeTab() {
        val res = latestGhidraResult ?: return
        val header = buildString {
            appendLine("// Function : ${res.functionName}")
            appendLine("// Symbol   : ${res.mangledSymbol} @ ${res.virtualAddressHex} (${res.sizeBytes} B)")
            appendLine("// SLEIGH   : ${res.ghidraLanguageId} (${res.pcodeOpCount} P-code ops)")
            appendLine("// -----------------------------------------------------------------")
        }
        txtGhidraOutput.text = when (activeCodeTab) {
            0 -> header + res.pseudocode.joinToString("\n")
            1 -> header + res.disassembly.joinToString("\n")
            else -> buildString {
                append(header)
                if (res.accessedThisOffsets.isNotEmpty()) {
                    appendLine("// Accessed this->offsets: ${res.accessedThisOffsets.joinToString(", ")}")
                }
                if (res.calledFunctions.isNotEmpty()) {
                    appendLine("// Called functions (${res.calledFunctions.size}):")
                    res.calledFunctions.forEach { appendLine("//   -> $it") }
                }
                if (res.referencedStrings.isNotEmpty()) {
                    appendLine("// Referenced .rodata strings:")
                    res.referencedStrings.forEach { appendLine("//   \"$it\"") }
                }
                appendLine()
                appendLine("// Ghidra P-Code IR Preview:")
                res.pcodePreview.forEach { appendLine(it) }
            }
        }
    }

    private fun addInfoLabel(msg: String) {
        val tv = TextView(this).apply {
            text = msg
            textSize = 11.5f
            setTextColor(ContextCompat.getColor(context, R.color.accent_blue))
        }
        layoutInspectorHits.addView(tv)
    }

    private fun copyUriToFile(uri: Uri, target: File) {
        contentResolver.openInputStream(uri)?.use { input ->
            FileOutputStream(target).use { out ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val r = input.read(buf)
                    if (r < 0) break
                    out.write(buf, 0, r)
                }
            }
        } ?: throw IllegalStateException("Unable to open selected file stream.")
    }

    private fun saveFileToUri(srcFile: File, destUri: Uri) {
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    FileInputStream(srcFile).use { fis ->
                        contentResolver.openOutputStream(destUri)?.use { fos ->
                            val buf = ByteArray(64 * 1024)
                            while (true) {
                                val n = fis.read(buf)
                                if (n < 0) break
                                fos.write(buf, 0, n)
                            }
                        } ?: throw IllegalStateException("Could not open destination URI for writing.")
                    }
                }
                Toast.makeText(this@MainActivity, "JSON bundle (.zip) saved!", Toast.LENGTH_LONG).show()
            } catch (e: Exception) {
                Toast.makeText(
                    this@MainActivity,
                    "Failed to save bundle: ${e.message}",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    private fun formatSummaryReport(
        sourceName: String,
        s: AnalysisReportSummary,
        zipFile: File
    ): String = buildString {
        appendLine("=== Minecraft Multi-JSON RE Bundle Complete ===")
        appendLine("Source File        : $sourceName")
        appendLine("Detected Version   : ${s.apkVersionName ?: "Unknown"}")
        appendLine("Target ABI         : ${s.abi}")
        appendLine("Analysis Engine    : ${s.engineUsed}")
        appendLine("libminecraftpe.so  : ${formatBytes(s.soSizeBytes)}")
        appendLine("Bundle (.zip) Size : ${formatBytes(s.outputJsonSizeBytes)}")
        appendLine()
        appendLine("--- Split Domain JSON Files (inside .zip) ---")
        for (sf in s.splitFiles) {
            appendLine(" • ${sf.fileName} (${formatBytes(sf.sizeBytes)})")
        }
        appendLine()
        appendLine("--- Extracted Translation-Layer Data ---")
        appendLine("DEX Java Classes   : ${s.dexClassesCount} (${s.jniBindingsCount} JNI native bridges)")
        appendLine("RTTI / C++ Symbols : ${s.totalSymbols} (${s.totalVtables} vtables)")
        if (s.ehFrameFunctionsCount > 0) {
            appendLine(".eh_frame Functions: ${s.ehFrameFunctionsCount}")
        }
        appendLine("Packet Specs       : ${s.packetsFound} (${s.packetsWithResolvedIds} IDs, ${s.packetsWithWireLayouts} wire/Cereal layouts)")
        if (s.cerealSchemasCount > 0) {
            appendLine("Cereal Schemas     : ${s.cerealSchemasCount} reflected types")
        }
        appendLine("Blocks Discovered  : ${s.blockIdMappingsCount} (${s.blockSymbolsCount} entries)")
        appendLine("Items Discovered   : ${s.itemIdMappingsCount} (${s.itemSymbolsCount} entries)")
        appendLine("Entities Discovered: ${s.entityIdMappingsCount} (${s.entitySymbolsCount} entries)")
        appendLine("Biomes Discovered  : ${s.biomeIdMappingsCount}")
        appendLine("Lang Localization  : ${s.langEntriesCount} keys")
        if (s.topSamplePackets.isNotEmpty()) {
            appendLine()
            appendLine("--- Sample Decompiled Packets ---")
            s.topSamplePackets.forEach { appendLine(" • $it") }
        }
        appendLine()
        appendLine("Cached Bundle: ${zipFile.absolutePath}")
        appendLine("Tap 'Save Bundle (.zip)' or 'Explore in Ghidra Inspector' above.")
    }

    private fun formatBytes(bytes: Long): String = when {
        bytes >= 1024L * 1024L -> String.format("%.2f MB", bytes / (1024.0 * 1024.0))
        bytes >= 1024L -> String.format("%.1f KB", bytes / 1024.0)
        else -> "$bytes B"
    }

    private fun queryDisplayName(uri: Uri): String? {
        return try {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (idx >= 0) cursor.getString(idx) else null
                    } else null
                }
        } catch (_: Exception) {
            null
        }
    }
}
