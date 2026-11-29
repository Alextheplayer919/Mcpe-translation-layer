package io.mcpe.extractor.core

data class ExtractionOptions(
    val decompilePackets: Boolean = true,
    val extractRegistries: Boolean = true,
    val includeDexAnalysis: Boolean = true,
    val includeAllSymbols: Boolean = true,
    val prettyPrint: Boolean = true
)

data class ApkMetadata(
    val sourceFileName: String,
    val sourceSizeBytes: Long,
    val packageName: String?,
    val versionName: String?,
    val versionCode: Int?,
    val minSdkVersion: Int?,
    val targetSdkVersion: Int?,
    val selectedLibEntryPath: String,
    val availableNativeLibs: List<String>,
    val extractedSoSizeBytes: Long,
    val extractedSoSha256: String,
    val dexEntryPaths: List<String> = emptyList(),
    val langEntries: Map<String, String>,
    val assetDefinitionFiles: List<String>,
    val bundledJsonAssets: Map<String, String> = emptyMap()
)

data class ElfSectionInfo(
    val index: Int,
    val name: String,
    val type: Int,
    val typeName: String,
    val virtualAddress: Long,
    val fileOffset: Long,
    val size: Long,
    val entrySize: Long,
    val flags: Long
)

data class ElfProgramHeader(
    val type: Int,
    val fileOffset: Long,
    val virtualAddress: Long,
    val fileSize: Long,
    val memSize: Long,
    val flags: Int,
    val align: Long
)

data class ElfSymbol(
    val index: Int,
    val mangledName: String,
    val demangledName: String,
    val rawValue: Long,
    val virtualAddress: Long,
    val fileOffset: Long?,
    val size: Long,
    val isThumb: Boolean,
    val bind: String,
    val type: String,
    val sectionIndex: Int,
    val className: String?,
    val memberName: String?,
    val category: String
)

data class ElfHeaderSummary(
    val is64Bit: Boolean,
    val endianness: String,
    val machine: Int,
    val machineName: String,
    val abiName: String,
    val entryPoint: Long,
    val sectionCount: Int,
    val programHeaderCount: Int,
    val neededSharedLibraries: List<String>,
    val soName: String?
)

data class VtableSlot(
    val slotIndex: Int,
    val pointerAddress: Long,
    val targetRawValue: Long,
    val targetVirtualAddress: Long,
    val targetFileOffset: Long?,
    val isThumb: Boolean,
    val mangledSymbol: String?,
    val demangledSymbol: String?
)

data class ReconstructedVtable(
    val className: String,
    val mangledVtableSymbol: String,
    val vtableVirtualAddress: Long,
    val vtableFileOffset: Long?,
    val rttiAddress: Long,
    val parentClassName: String?,
    val slots: List<VtableSlot>
)

data class WireFieldOperation(
    val stepIndex: Int,
    val direction: String, // "write" or "read"
    val wireType: String,
    val helperSymbol: String,
    val callSiteAddress: Long,
    val packetFieldOffsetHex: String?,
    val note: String?
)

data class DecompiledMethod(
    val methodRole: String,
    val mangledSymbol: String,
    val demangledSymbol: String,
    val virtualAddress: Long,
    val fileOffset: Long?,
    val sizeBytes: Long,
    val instructionMode: String,
    val calledFunctions: List<String>,
    val referencedStrings: List<String>,
    val accessedThisOffsets: List<String>,
    val intConstants: List<Int> = emptyList(),
    val floatConstants: List<Float> = emptyList(),
    val wireOperations: List<WireFieldOperation>,
    val pseudocode: List<String>,
    val disassembly: List<String>
)

data class PacketSpecification(
    val className: String,
    val packetId: Int?,
    val packetIdHex: String?,
    val rawReturnId: Int?,
    val idSource: String,
    val parentClass: String?,
    val vtableAddressHex: String?,
    val structFieldOffsets: List<String>,
    val writeLayout: List<WireFieldOperation>,
    val readLayout: List<WireFieldOperation>,
    val methods: List<DecompiledMethod>
)

data class RegistrySymbolEntry(
    val name: String,
    val mangledSymbol: String,
    val demangledSymbol: String,
    val virtualAddressHex: String,
    val fileOffsetHex: String?,
    val symbolType: String,
    val sizeBytes: Long,
    val referencedStrings: List<String>,
    val immediateConstants: List<Int>
)

data class NumericIdMapping(
    val id: Int?,
    val rawConstructorId: Int? = null,
    val name: String,
    val cppClass: String? = null,
    val staticSymbol: String? = null,
    val callSiteHex: String? = null
)

data class EntityMetadataDefinition(
    val ownerClass: String,
    val keyId: Int,
    val dataType: String,
    val initialValueHint: String?,
    val callSiteHex: String
)

data class DexFieldInfo(
    val name: String,
    val type: String,
    val accessFlags: String,
    val isStatic: Boolean,
    val staticValue: Any? = null
)

data class DexMethodInfo(
    val name: String,
    val returnType: String,
    val parameterTypes: List<String>,
    val accessFlags: String,
    val isNative: Boolean,
    val codeOffsetHex: String?,
    val instructionUnits: Int,
    val referencedStrings: List<String> = emptyList(),
    val intConstants: List<Int> = emptyList(),
    val invokedMethods: List<String> = emptyList(),
    val accessedFields: List<String> = emptyList()
)

data class DexClassInfo(
    val className: String,
    val packageName: String,
    val superClass: String?,
    val interfaces: List<String>,
    val accessFlags: String,
    val sourceFile: String?,
    val fields: List<DexFieldInfo>,
    val methods: List<DexMethodInfo>
)

data class JniNativeBinding(
    val javaClassName: String,
    val javaMethodName: String,
    val javaSignature: String,
    val expectedJniSymbol: String,
    val resolvedSoSymbol: String?,
    val resolvedVirtualAddressHex: String?,
    val resolvedFileOffsetHex: String?
)

data class DexFileSummary(
    val dexEntryName: String,
    val dexVersion: String,
    val fileSizeBytes: Long,
    val sha1SignatureHex: String,
    val stringCount: Int,
    val typeCount: Int,
    val protoCount: Int,
    val fieldCount: Int,
    val methodCount: Int,
    val classCount: Int
)

data class DexAnalysisResult(
    val dexSummaries: List<DexFileSummary>,
    val jniBindings: List<JniNativeBinding>,
    val jniOnLoadDecompiled: DecompiledMethod?,
    val spotlightClasses: List<DexClassInfo>,
    val otherClasses: List<DexClassInfo>
)

data class ProtocolConstantsSummary(
    val targetMcpeVersionGuess: String,
    val networkProtocolVersion: Int?,
    val raknetProtocolVersion: Int?,
    val packetIdBaseOffset: Int?,
    val detectedConstants: Map<String, Any?>,
    val createPacketDecompiled: DecompiledMethod?
)

data class SplitJsonFileEntry(
    val fileName: String,
    val category: String,
    val description: String,
    val sizeBytes: Long
)

data class AnalysisReportSummary(
    val apkVersionName: String?,
    val abi: String,
    val soSizeBytes: Long,
    val totalSymbols: Int,
    val totalVtables: Int,
    val packetsFound: Int,
    val packetsWithResolvedIds: Int,
    val packetsWithWireLayouts: Int,
    val blockSymbolsCount: Int,
    val itemSymbolsCount: Int,
    val entitySymbolsCount: Int,
    val networkSymbolsCount: Int,
    val langEntriesCount: Int,
    val dexClassesCount: Int = 0,
    val jniBindingsCount: Int = 0,
    val blockIdMappingsCount: Int = 0,
    val itemIdMappingsCount: Int = 0,
    val entityIdMappingsCount: Int = 0,
    val biomeIdMappingsCount: Int = 0,
    val cerealSchemasCount: Int = 0,
    val ehFrameFunctionsCount: Int = 0,
    val engineUsed: String = "Thumb-2 Kotlin RE",
    val extractedSoFilePath: String? = null,
    val splitFiles: List<SplitJsonFileEntry> = emptyList(),
    val outputJsonSizeBytes: Long,
    val topSamplePackets: List<String>
)
