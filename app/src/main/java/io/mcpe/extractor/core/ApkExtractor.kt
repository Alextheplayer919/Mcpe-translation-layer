package io.mcpe.extractor.core

import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * Unpacks a local MCPE 0.15.10 OR Bedrock 1.21.111 APK (or accepts a raw `libminecraftpe.so` directly)
 * using random-access `ZipFile` central-directory lookup so even 700+ MB modern 1.21.111 APKs unpack in seconds
 * without scanning tens of thousands of texture/audio entries.
 */
object ApkExtractor {

    data class ExtractedTarget(
        val soFile: File,
        val dexFiles: List<Pair<String, File>>,
        val metadata: ApkMetadata
    )

    private val LEGACY_PREFERRED_LIB_PATHS = listOf(
        "lib/armeabi-v7a/libminecraftpe.so",
        "lib/armeabi/libminecraftpe.so",
        "lib/arm64-v8a/libminecraftpe.so",
        "lib/x86/libminecraftpe.so",
        "lib/x86_64/libminecraftpe.so"
    )

    private val MODERN_PREFERRED_LIB_PATHS = listOf(
        "lib/arm64-v8a/libminecraftpe.so",
        "lib/armeabi-v7a/libminecraftpe.so",
        "lib/x86_64/libminecraftpe.so",
        "lib/x86/libminecraftpe.so",
        "lib/armeabi/libminecraftpe.so"
    )

    private val BUNDLED_JSON_EXACT_PATHS = setOf(
        // 0.15.10 asset paths
        "assets/resourcepacks/vanilla/blocks.json",
        "assets/resourcepacks/vanilla/items.json",
        "assets/resourcepacks/vanilla/images/terrain_texture.json",
        "assets/resourcepacks/vanilla/images/item_texture.json",
        "assets/blocks.json",
        "assets/items.json",
        "assets/images/terrain_texture.json",
        "assets/images/item_texture.json",
        // 1.21.111 modern vanilla resource_packs paths
        "assets/resource_packs/vanilla/blocks.json",
        "assets/resource_packs/vanilla/biomes_client.json",
        "assets/resource_packs/vanilla/textures/terrain_texture.json",
        "assets/resource_packs/vanilla/textures/item_texture.json",
        "assets/resource_packs/vanilla/sounds.json"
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
                versionName = guessVersionFromName(sourceName),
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

        onProgress("Reading APK central directory ($sourceName)...")
        ZipFile(inputFile).use { zf ->
            val manifestEntry = zf.getEntry("AndroidManifest.xml")
            val manifestInfo = manifestEntry?.let { entry ->
                zf.getInputStream(entry).use { AxmlParser.parse(it.readBytes()) }
            }

            val versionName = manifestInfo?.versionName ?: guessVersionFromName(sourceName)
            val isLegacyZeroX = versionName?.startsWith("0.") == true

            val availableLibs = ArrayList<String>()
            val candidateLibEntries = LinkedHashMap<String, ZipEntry>()
            val dexEntries = ArrayList<ZipEntry>()
            var bestLangEntry: ZipEntry? = null
            var bestLangPriority = -1
            val assetDefinitionFiles = ArrayList<String>()
            val exactJsonEntries = ArrayList<ZipEntry>()
            val sampleDefinitionEntries = ArrayList<ZipEntry>()

            val entries = zf.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                if (entry.isDirectory) continue
                val name = entry.name
                val lower = name.lowercase()

                when {
                    !name.contains('/') && lower.startsWith("classes") && lower.endsWith(".dex") -> {
                        dexEntries.add(entry)
                    }
                    name.startsWith("lib/") && name.endsWith(".so") -> {
                        availableLibs.add(name)
                        if (name.endsWith("/libminecraftpe.so") || name == "libminecraftpe.so") {
                            candidateLibEntries[name] = entry
                        }
                    }
                    lower.endsWith(".lang") && lower.substringAfterLast('/').startsWith("en_us") -> {
                        val prio = when {
                            lower.contains("resource_packs/vanilla/texts/en_us.lang") -> 4
                            lower.contains("en_us-pocket.lang") -> 3
                            lower.endsWith("/en_us.lang") -> 2
                            else -> 1
                        }
                        if (prio > bestLangPriority) {
                            bestLangPriority = prio
                            bestLangEntry = entry
                        }
                    }
                    name.startsWith("assets/") && (
                        name.endsWith(".json") ||
                            name.contains("definitions/") ||
                            name.contains("behavior_packs/vanilla/") ||
                            name.contains("resource_packs/vanilla/")
                        ) -> {
                        if (assetDefinitionFiles.size < 1200 && name.endsWith(".json")) {
                            assetDefinitionFiles.add(name)
                        }
                        if (BUNDLED_JSON_EXACT_PATHS.contains(name)) {
                            exactJsonEntries.add(entry)
                        } else if (sampleDefinitionEntries.size < 48 &&
                            name.endsWith(".json") &&
                            (name.startsWith("assets/definitions/") ||
                                name.contains("vanilla/entities/") ||
                                name.contains("vanilla/items/") ||
                                name.contains("vanilla/biomes/"))
                        ) {
                            sampleDefinitionEntries.add(entry)
                        }
                    }
                }
            }

            require(candidateLibEntries.isNotEmpty()) {
                val found = if (availableLibs.isEmpty()) "none" else availableLibs.joinToString(", ")
                "Could not find libminecraftpe.so inside '$sourceName'. Native libraries found: $found"
            }

            val preferredOrder = if (isLegacyZeroX) LEGACY_PREFERRED_LIB_PATHS else MODERN_PREFERRED_LIB_PATHS
            val chosenLibPath = preferredOrder.firstOrNull { candidateLibEntries.containsKey(it) }
                ?: candidateLibEntries.keys.first()
            val chosenLibEntry = candidateLibEntries.getValue(chosenLibPath)

            // Clean any previous extracted libminecraftpe.so files in workDir before extracting the new one
            workDir.listFiles()?.forEach { f ->
                if (f.isFile && (f.name.endsWith("libminecraftpe.so") || f.name.endsWith(".dex"))) {
                    f.delete()
                }
            }

            onProgress("Extracting $chosenLibPath...")
            val safeSoName = chosenLibPath.replace('/', '_')
            val chosenSoFile = File(workDir, safeSoName)
            zf.getInputStream(chosenLibEntry).use { input ->
                copyStreamToFile(input, chosenSoFile)
            }

            dexEntries.sortBy { it.name }
            val extractedDexFiles = ArrayList<Pair<String, File>>(dexEntries.size)
            for (dexEntry in dexEntries) {
                onProgress("Extracting ${dexEntry.name}...")
                val outDex = File(workDir, dexEntry.name)
                zf.getInputStream(dexEntry).use { input ->
                    copyStreamToFile(input, outDex)
                }
                extractedDexFiles.add(dexEntry.name to outDex)
            }

            val parsedLang = bestLangEntry?.let { le ->
                zf.getInputStream(le).use { input ->
                    parseMcpeLang(String(input.readBytes(), Charsets.UTF_8))
                }
            } ?: emptyMap()

            val bundledJsonAssets = LinkedHashMap<String, String>()
            for (je in exactJsonEntries + sampleDefinitionEntries) {
                if (je.size > 4L * 1024L * 1024L) continue
                zf.getInputStream(je).use { input ->
                    val bytes = input.readBytes()
                    if (bytes.size <= 4 * 1024 * 1024) {
                        bundledJsonAssets[je.name] = String(bytes, Charsets.UTF_8)
                    }
                }
            }

            val sha256 = sha256OfFile(chosenSoFile)
            val metadata = ApkMetadata(
                sourceFileName = sourceName,
                sourceSizeBytes = inputFile.length(),
                packageName = manifestInfo?.packageName,
                versionName = versionName,
                versionCode = manifestInfo?.versionCode,
                minSdkVersion = manifestInfo?.minSdkVersion,
                targetSdkVersion = manifestInfo?.targetSdkVersion,
                selectedLibEntryPath = chosenLibPath,
                availableNativeLibs = availableLibs.sorted(),
                extractedSoSizeBytes = chosenSoFile.length(),
                extractedSoSha256 = sha256,
                dexEntryPaths = extractedDexFiles.map { it.first },
                langEntries = parsedLang,
                assetDefinitionFiles = assetDefinitionFiles.sorted(),
                bundledJsonAssets = bundledJsonAssets
            )

            return ExtractedTarget(
                soFile = chosenSoFile,
                dexFiles = extractedDexFiles,
                metadata = metadata
            )
        }
    }

    private fun guessVersionFromName(name: String): String? {
        val regex = Regex("""(\d+\.\d+\.\d+(?:\.\d+)?)""")
        return regex.find(name)?.groupValues?.getOrNull(1)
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
            if (relevantPrefixes.any { key.startsWith(it) } && result.size < 12000) {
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
