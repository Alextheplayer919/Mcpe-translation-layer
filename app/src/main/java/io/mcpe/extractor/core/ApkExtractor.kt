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
 * extracts lib/armeabi-v7a/libminecraftpe.so AND classes*.dex to temporary working files,
 * and collects APK manifest, localization, and vanilla block/item JSON asset definitions.
 */
object ApkExtractor {

    data class ExtractedTarget(
        val soFile: File,
        val dexFiles: List<Pair<String, File>>,
        val metadata: ApkMetadata
    )

    private val PREFERRED_LIB_PATHS = listOf(
        "lib/armeabi-v7a/libminecraftpe.so",
        "lib/armeabi/libminecraftpe.so",
        "lib/arm64-v8a/libminecraftpe.so",
        "lib/x86/libminecraftpe.so"
    )

    private val BUNDLED_JSON_EXACT_PATHS = setOf(
        "assets/resourcepacks/vanilla/blocks.json",
        "assets/resourcepacks/vanilla/items.json",
        "assets/resourcepacks/vanilla/images/terrain_texture.json",
        "assets/resourcepacks/vanilla/images/item_texture.json",
        "assets/blocks.json",
        "assets/items.json",
        "assets/images/terrain_texture.json",
        "assets/images/item_texture.json"
    )

    fun extractFromFile(
        inputFile: File,
        sourceName: String = inputFile.name,
        workDir: File,
        onProgress: (String) -> Unit = {}
    ): ExtractedTarget {
        workDir.mkdirs()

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
                dexEntryPaths = emptyList(),
                langEntries = emptyMap(),
                assetDefinitionFiles = emptyList(),
                bundledJsonAssets = emptyMap()
            )
            return ExtractedTarget(soFile = inputFile, dexFiles = emptyList(), metadata = meta)
        }

        val isZip = header[0] == 'P'.code.toByte() && header[1] == 'K'.code.toByte()
        require(isZip) {
            "Selected file '$sourceName' is neither an Android .apk (ZIP) nor an ELF .so binary."
        }

        onProgress("Scanning APK archive entries (libminecraftpe.so, classes.dex, assets)...")
        var manifestBytes: ByteArray? = null
        var langText: String? = null
        val availableLibs = mutableListOf<String>()
        val assetDefinitionFiles = mutableListOf<String>()
        val bundledJsonAssets = LinkedHashMap<String, String>()
        val extractedCandidates = mutableMapOf<String, File>()
        val extractedDexFiles = mutableListOf<Pair<String, File>>()

        ZipInputStream(BufferedInputStream(FileInputStream(inputFile), 64 * 1024)).use { zis ->
            var entry = zis.nextEntry
            while (entry != null) {
                val name = entry.name
                val lower = name.lowercase()
                when {
                    name == "AndroidManifest.xml" -> {
                        manifestBytes = zis.readBytes()
                    }
                    !name.contains('/') && lower.startsWith("classes") && lower.endsWith(".dex") -> {
                        onProgress("Extracting $name...")
                        val outDex = File(workDir, name)
                        copyStreamToFile(zis, outDex)
                        extractedDexFiles.add(name to outDex)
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
                    lower.endsWith(".lang") && lower.substringAfterLast('/').startsWith("en_us") -> {
                        if (langText == null || lower.contains("en_us-pocket.lang") || lower.endsWith("/en_us.lang")) {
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
                        if (BUNDLED_JSON_EXACT_PATHS.contains(name) ||
                            (name.startsWith("assets/definitions/") && name.endsWith(".json") && bundledJsonAssets.size < 64)
                        ) {
                            val bytes = zis.readBytes()
                            if (bytes.size <= 2 * 1024 * 1024) {
                                bundledJsonAssets[name] = String(bytes, Charsets.UTF_8)
                            }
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

        for ((k, f) in extractedCandidates) {
            if (k != chosenEntry && f.exists()) f.delete()
        }

        extractedDexFiles.sortBy { it.first }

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
            dexEntryPaths = extractedDexFiles.map { it.first },
            langEntries = parsedLang,
            assetDefinitionFiles = assetDefinitionFiles.sorted(),
            bundledJsonAssets = bundledJsonAssets
        )

        return ExtractedTarget(
            soFile = chosenFile,
            dexFiles = extractedDexFiles,
            metadata = metadata
        )
    }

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
            "biome.",
            "container.",
            "inventory.",
            "gameMode.",
            "action."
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
