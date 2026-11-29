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
    private lateinit var chkIncludeDex: CheckBox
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

    private var latestExportedBundleZip: File? = null

    private val openApkLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            processSelectedUri(uri)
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

        chkDecompilePackets = findViewById(R.id.chkDecompilePackets)
        chkExtractRegistries = findViewById(R.id.chkExtractRegistries)
        chkIncludeDex = findViewById(R.id.chkIncludeDex)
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
            saveBundleLauncher.launch("mcpe_0.15.10_re_bundle.zip")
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
            startActivity(Intent.createChooser(sendIntent, "Share MCPE 0.15.10 Multi-JSON Bundle"))
        }
    }

    private fun processSelectedUri(uri: Uri) {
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
        txtStatus.text = "Copying selected APK into workspace..."
        txtOutputLog.text = "Starting multi-JSON reverse-engineering..."

        lifecycleScope.launch {
            val workDir = File(cacheDir, "re_work").apply { mkdirs() }
            val exportsDir = File(cacheDir, "exports").apply { mkdirs() }
            val bundleDir = File(exportsDir, "mcpe_0.15.10_re_bundle")
            val outputZip = File(exportsDir, "mcpe_0.15.10_re_bundle.zip")
            val tempInput = File(workDir, "selected_input.bin")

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
                    TranslationLayerExtractor.analyzeAndExportBundle(
                        inputFile = tempInput,
                        sourceDisplayName = displayName,
                        workDir = workDir,
                        bundleDir = bundleDir,
                        outputBundleZipFile = outputZip,
                        options = options
                    ) { pct, msg ->
                        runOnUiThread {
                            progressBar.progress = pct
                            txtStatus.text = msg
                        }
                    }
                }

                latestExportedBundleZip = outputZip
                layoutExportActions.visibility = View.VISIBLE
                txtOutputLog.text = formatSummaryReport(displayName, summary, outputZip)
                Toast.makeText(
                    this@MainActivity,
                    "Extraction finished! Tap 'Save JSON Bundle (.zip)' to save all 7 JSONs.",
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
        appendLine("=== MCPE 0.15.10 Multi-JSON RE Bundle Complete ===")
        appendLine("Source File        : $sourceName")
        appendLine("Detected Version   : ${s.apkVersionName ?: "Unknown"}")
        appendLine("Target ABI         : ${s.abi}")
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
        appendLine("Total C++ Symbols  : ${s.totalSymbols} (${s.totalVtables} vtables)")
        appendLine("Packet Specs       : ${s.packetsFound} (${s.packetsWithResolvedIds} IDs, ${s.packetsWithWireLayouts} wire layouts)")
        appendLine("Block ID Mappings  : ${s.blockIdMappingsCount} (${s.blockSymbolsCount} block symbols)")
        appendLine("Item ID Mappings   : ${s.itemIdMappingsCount} (${s.itemSymbolsCount} item symbols)")
        appendLine("Entity ID Mappings : ${s.entityIdMappingsCount} (${s.entitySymbolsCount} entity symbols)")
        appendLine("Biome ID Mappings  : ${s.biomeIdMappingsCount}")
        appendLine("Lang Localization  : ${s.langEntriesCount} keys")
        if (s.topSamplePackets.isNotEmpty()) {
            appendLine()
            appendLine("--- Sample Decompiled Packets ---")
            s.topSamplePackets.forEach { appendLine(" • $it") }
        }
        appendLine()
        appendLine("Cached Bundle: ${zipFile.absolutePath}")
        appendLine("Tap 'Save JSON Bundle (.zip)' above to write it to your phone.")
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
