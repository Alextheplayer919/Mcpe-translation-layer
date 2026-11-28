package io.mcpe.extractor

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.View
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.FileProvider
import androidx.lifecycle.lifecycleScope
import com.google.android.material.button.MaterialButton
import io.mcpe.extractor.core.AnalysisReportSummary
import io.mcpe.extractor.core.ExtractionOptions
import io.mcpe.extractor.core.TranslationLayerExtractor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

class MainActivity : AppCompatActivity() {

    private lateinit var chkDecompilePackets: CheckBox
    private lateinit var chkExtractRegistries: CheckBox
    private lateinit var chkIncludeAllSymbols: CheckBox
    private lateinit var chkPrettyJson: CheckBox
    private lateinit var btnSelectApk: MaterialButton
    private lateinit var btnSaveJson: MaterialButton
    private lateinit var btnShareJson: MaterialButton
    private lateinit var layoutProgress: LinearLayout
    private lateinit var layoutExportActions: LinearLayout
    private lateinit var txtStatus: TextView
    private lateinit var progressBar: ProgressBar
    private lateinit var txtOutputLog: TextView

    private var latestExportedJson: File? = null

    private val openApkLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            processSelectedUri(uri)
        }
    }

    private val saveJsonLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { destUri: Uri? ->
        val srcFile = latestExportedJson
        if (destUri != null && srcFile != null && srcFile.exists()) {
            saveJsonToUri(srcFile, destUri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        chkDecompilePackets = findViewById(R.id.chkDecompilePackets)
        chkExtractRegistries = findViewById(R.id.chkExtractRegistries)
        chkIncludeAllSymbols = findViewById(R.id.chkIncludeAllSymbols)
        chkPrettyJson = findViewById(R.id.chkPrettyJson)
        btnSelectApk = findViewById(R.id.btnSelectApk)
        btnSaveJson = findViewById(R.id.btnSaveJson)
        btnShareJson = findViewById(R.id.btnShareJson)
        layoutProgress = findViewById(R.id.layoutProgress)
        layoutExportActions = findViewById(R.id.layoutExportActions)
        txtStatus = findViewById(R.id.txtStatus)
        progressBar = findViewById(R.id.progressBar)
        txtOutputLog = findViewById(R.id.txtOutputLog)

        btnSelectApk.setOnClickListener {
            openApkLauncher.launch(arrayOf("*/*"))
        }

        btnSaveJson.setOnClickListener {
            val defaultName = "mcpe_0.15.10_libminecraftpe_re.json"
            saveJsonLauncher.launch(defaultName)
        }

        btnShareJson.setOnClickListener {
            val file = latestExportedJson
            if (file == null || !file.exists()) {
                Toast.makeText(this, "No exported JSON available yet.", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val authority = "$packageName.fileprovider"
            val shareUri = FileProvider.getUriForFile(this, authority, file)
            val sendIntent = Intent(Intent.ACTION_SEND).apply {
                type = "application/json"
                putExtra(Intent.EXTRA_STREAM, shareUri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(sendIntent, "Share Reverse-Engineered JSON"))
        }
    }

    private fun processSelectedUri(uri: Uri) {
        val options = ExtractionOptions(
            decompilePackets = chkDecompilePackets.isChecked,
            extractRegistries = chkExtractRegistries.isChecked,
            includeAllSymbols = chkIncludeAllSymbols.isChecked,
            prettyPrint = chkPrettyJson.isChecked
        )

        btnSelectApk.isEnabled = false
        layoutProgress.visibility = View.VISIBLE
        layoutExportActions.visibility = View.GONE
        progressBar.progress = 2
        txtStatus.text = "Copying selected file into workspace..."
        txtOutputLog.text = "Starting extraction..."

        lifecycleScope.launch {
            val workDir = File(cacheDir, "re_work")
            val exportsDir = File(cacheDir, "exports").apply { mkdirs() }
            val tempInput = File(workDir.apply { mkdirs() }, "selected_input.bin")
            val outputJson = File(exportsDir, "mcpe_0.15.10_libminecraftpe_re.json")

            try {
                val displayName = withContext(Dispatchers.IO) {
                    val name = queryDisplayName(uri) ?: "mcpe_0.15.10.apk"
                    contentResolver.openInputStream(uri)?.use { input ->
                        FileOutputStream(tempInput).use { out ->
                            val buf = ByteArray(64 * 1024)
                            while (true) {
                                val r = input.read(buf)
                                if (r < 0) break
                                out.write(buf, 0, r)
                            }
                        }
                    } ?: throw IllegalStateException("Unable to open selected file stream.")
                    name
                }

                val summary = withContext(Dispatchers.Default) {
                    TranslationLayerExtractor.analyzeAndExportJson(
                        inputFile = tempInput,
                        sourceDisplayName = displayName,
                        workDir = workDir,
                        outputJsonFile = outputJson,
                        options = options
                    ) { pct, msg ->
                        runOnUiThread {
                            progressBar.progress = pct
                            txtStatus.text = msg
                        }
                    }
                }

                latestExportedJson = outputJson
                layoutExportActions.visibility = View.VISIBLE
                txtOutputLog.text = formatSummaryReport(displayName, summary, outputJson)
                Toast.makeText(
                    this@MainActivity,
                    "Extraction finished! Tap 'Save JSON to Device' to save.",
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

    private fun saveJsonToUri(srcFile: File, destUri: Uri) {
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
                Toast.makeText(this@MainActivity, "JSON saved successfully!", Toast.LENGTH_LONG).show()
            } catch (e: Exception) {
                Toast.makeText(
                    this@MainActivity,
                    "Failed to save JSON: ${e.message}",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    private fun formatSummaryReport(
        sourceName: String,
        s: AnalysisReportSummary,
        jsonFile: File
    ): String = buildString {
        appendLine("=== MCPE 0.15.10 Reverse-Engineering Complete ===")
        appendLine("Source File        : $sourceName")
        appendLine("Detected Version   : ${s.apkVersionName ?: "Unknown"}")
        appendLine("Target ABI         : ${s.abi}")
        appendLine("libminecraftpe.so  : ${formatBytes(s.soSizeBytes)}")
        appendLine("Exported JSON Size : ${formatBytes(s.outputJsonSizeBytes)}")
        appendLine()
        appendLine("--- Extracted Translation-Layer Data ---")
        appendLine("Total C++ Symbols  : ${s.totalSymbols}")
        appendLine("Reconstructed VTs  : ${s.totalVtables}")
        appendLine("Packet Classes     : ${s.packetsFound} (${s.packetsWithResolvedIds} IDs resolved, ${s.packetsWithWireLayouts} wire schemas)")
        appendLine("Block Symbols      : ${s.blockSymbolsCount}")
        appendLine("Item Symbols       : ${s.itemSymbolsCount}")
        appendLine("Entity Symbols     : ${s.entitySymbolsCount}")
        appendLine("Network/Stream Syms: ${s.networkSymbolsCount}")
        appendLine("Lang Localization  : ${s.langEntriesCount} keys")
        if (s.topSamplePackets.isNotEmpty()) {
            appendLine()
            appendLine("--- Sample Decompiled Packets ---")
            s.topSamplePackets.forEach { appendLine(" • $it") }
        }
        appendLine()
        appendLine("Cached JSON Path: ${jsonFile.absolutePath}")
        appendLine("Tap 'Save JSON to Device' above to write it anywhere on your phone.")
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
