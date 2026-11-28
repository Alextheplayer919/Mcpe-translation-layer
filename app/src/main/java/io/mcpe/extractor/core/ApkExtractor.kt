package io.mcpe.extractor.core

import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.ZipInputStream

/**
 * Unpacks a local MCPE 0.15.10 APK (or accepts a raw libminecraftpe.so directly),
 * extracts lib/armeabi-v7a/libminecraftpe.so to a temporary working file for random-access
 * ELF reverse-engineering, and collects APK manifest + localization/definition metadata.
 */
object ApkExtractor {

    data class ExtractedTarget(
        val soFile: File,
        val metadata: ApkMetadata
    )

    private val PREFERRED_LIB_PATHS = listOf(
        "lib/armeabi-v7a/libminecraftpe.so",
        "lib/armeabi/libminecraftpe.so",
        "lib/arm64-v8a/libminecraftpe.so",
        "lib/x86/libminecraftpe.so"
    )

    fun extractFromFile(
        inputFile: File,
        sourceName: String = inputFile.name,
        workDir: File,
        onProgress: (String) -> Unit = {}
    ): ExtractedTarget {
        workDir.mkdirs()

        // Detect magic bytes: ELF (0x7F 'E' 'L' 'F') vs ZIP/APK ('P' 'K' 0x03 0x04)
        val header = ByteArray(4)
        FileInputStream(inputFile).use { fis ->
            fis.read(header)
        }

        val isElf = header[0] == 0x7F.toByte() &&
            header[1] == 'E'.code.toByte() &&
            header[2] == 'L'.code.toByte() &&
            header[3] == 'F'.code.toByte()

        if (isElf) {
            onProgress("Detected direct ELF shared library ($sourceName)...")
            val sha256 = sha256OfFile(inputFile)
            val meta = ApkMetadata(
                sourceFileName = sourceName,
                sourceSizeBytes = inputFile.length(),
                packageName = null,
                versionName = null,
                versionCode = null,
                minSdkVersion = null,
                targetSdkVersion = null,
                selectedLibEntryPath = sourceName,
                availableNativeLibs = listOf(sourceName),
                extractedSoSizeBytes = inputFile.length(),
                extractedSoSha256 = sha256,
                langEntries = emptyMap(),
                assetDefinitionFiles = emptyList()
            )
            return ExtractedTarget(soFile = inputFile, metadata = meta)
        }

        val isZip = header[0] == 'P'.code.toByte() && header[1] == 'K'.code.toByte()
        require(isZip) {
            "Selected file '$sourceName' is neither an Android .apk (ZIP) nor an ELF .so binary."
        }

        onProgress("Scanning APK archive entries...")
        var manifestBytes: ByteArray? = null
        var langText: String? = null
        val availableLibs = mutableListOf<String>()
        val assetDefinitionFiles = mutableListOf<String>()
        val extractedCandidates = mutableMapOf<String, File>()

        ZipInputStream(BufferedInputStream(FileInputStream(inputFile), 64 * 1024)).use { zis ->
            var entry = zis.nextEntry
            while (entry != null) {
                val name = entry.name
                when {
                    name == "AndroidManifest.xml" -> {
                        manifestBytes = zis.readBytes()
                    }
                    name.startsWith("lib/") && name.endsWith(".so") -> {
                        availableLibs.add(name)
                        if (name.endsWith("/libminecraftpe.so") || name == "libminecraftpe.so") {
                            onProgress("Extracting $name...")
                            val safeTag = name.replace('/', '_')
                            val outSo = File(workDir, safeTag)
                            copyStreamToFile(zis, outSo)
                            extractedCandidates[name] = outSo
                        }
                    }
                    name.lowercase().endsWith(".lang") &&
                        name.lowercase().substringAfterLast('/').startsWith("en_us") -> {
                        if (langText == null || name.lowercase().contains("en_us-pocket.lang") || name.lowercase().endsWith("/en_us.lang")) {
                            langText = String(zis.readBytes(), Charsets.UTF_8)
                        }
                    }
                    name.startsWith("assets/") && (
                        name.endsWith(".json") ||
                            name.contains("definitions/") ||
                            name.contains("materials/")
                        ) -> {
                        if (assetDefinitionFiles.size < 500) {
                            assetDefinitionFiles.add(name)
                        }
                    }
                }
                zis.closeEntry()
                entry = zis.nextEntry
            }
        }

        require(extractedCandidates.isNotEmpty()) {
            val found = if (availableLibs.isEmpty()) "none" else availableLibs.joinToString(", ")
            "Could not find libminecraftpe.so inside '$sourceName'. Native libraries found: $found"
        }

        val chosenEntry = PREFERRED_LIB_PATHS.firstOrNull { extractedCandidates.containsKey(it) }
            ?: extractedCandidates.keys.first()
        val chosenFile = extractedCandidates.getValue(chosenEntry)

        // Clean up any non-chosen architecture .so files to save storage
        for ((k, f) in extractedCandidates) {
            if (k != chosenEntry && f.exists()) f.delete()
        }

        val manifestInfo = manifestBytes?.let { AxmlParser.parse(it) }
        val parsedLang = langText?.let { parseMcpeLang(it) } ?: emptyMap()
        val sha256 = sha256OfFile(chosenFile)

        val metadata = ApkMetadata(
            sourceFileName = sourceName,
            sourceSizeBytes = inputFile.length(),
            packageName = manifestInfo?.packageName,
            versionName = manifestInfo?.versionName,
            versionCode = manifestInfo?.versionCode,
            minSdkVersion = manifestInfo?.minSdkVersion,
            targetSdkVersion = manifestInfo?.targetSdkVersion,
            selectedLibEntryPath = chosenEntry,
            availableNativeLibs = availableLibs.sorted(),
            extractedSoSizeBytes = chosenFile.length(),
            extractedSoSha256 = sha256,
            langEntries = parsedLang,
            assetDefinitionFiles = assetDefinitionFiles.sorted()
        )

        return ExtractedTarget(soFile = chosenFile, metadata = metadata)
    }

    /**
     * Parses MCPE 0.15.10 en_US.lang lines relevant to translation layers:
     * tile.*, item.*, entity.*, enchantment.*, potion.*, attribute.*, death.*
     */
    fun parseMcpeLang(text: String): Map<String, String> {
        val result = LinkedHashMap<String, String>()
        val relevantPrefixes = listOf(
            "tile.",
            "item.",
            "entity.",
            "enchantment.",
            "potion.",
            "effect.",
            "attribute.",
            "biome."
        )
        text.lineSequence().forEach { rawLine ->
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) return@forEach
            val eq = line.indexOf('=')
            if (eq <= 0) return@forEach
            val key = line.substring(0, eq).trim()
            if (relevantPrefixes.any { key.startsWith(it) }) {
                val value = line.substring(eq + 1).substringBefore('#').trim()
                result[key] = value
            }
        }
        return result
    }

    private fun copyStreamToFile(input: InputStream, target: File) {
        FileOutputStream(target).use { fos ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                fos.write(buf, 0, n)
            }
        }
    }

    private fun sha256OfFile(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { fis ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = fis.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }
}
