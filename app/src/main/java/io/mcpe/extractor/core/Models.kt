package io.mcpe.extractor.core

data class ExtractionOptions(
    val decompilePackets: Boolean = true,
    val extractRegistries: Boolean = true,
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
    val langEntries: Map<String, String>,
    val assetDefinitionFiles: List<String>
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
    val wireType: String,  // e.g. "UnsignedVarInt", "VarInt", "Byte", "Bool", "Short", "Int32", "Int64", "Float", "String", "Vec3", "BlockPos", "UUID", "ItemInstance", "SynchedEntityData", "CompoundTag", "CustomCall"
    val helperSymbol: String,
    val callSiteAddress: Long,
    val packetFieldOffsetHex: String?,
    val note: String?
)

data class DecompiledMethod(
    val methodRole: String, // "getId", "getName", "write", "read", "handle", "disallowBatching", "factory"
    val mangledSymbol: String,
    val demangledSymbol: String,
    val virtualAddress: Long,
    val fileOffset: Long?,
    val sizeBytes: Long,
    val instructionMode: String, // "Thumb-2" or "ARM32"
    val calledFunctions: List<String>,
    val referencedStrings: List<String>,
    val accessedThisOffsets: List<String>,
    val wireOperations: List<WireFieldOperation>,
    val pseudocode: List<String>,
    val disassembly: List<String>
)

data class PacketSpecification(
    val className: String,
    val packetId: Int?,
    val packetIdHex: String?,
    val rawReturnId: Int?,
    val idSource: String, // "getId_disassembly", "createPacket_switch", "known_0_15_10_table", "unresolved"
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

data class ProtocolConstantsSummary(
    val targetMcpeVersionGuess: String,
    val networkProtocolVersion: Int?,
    val raknetProtocolVersion: Int?,
    val packetIdBaseOffset: Int?,
    val detectedConstants: Map<String, Any?>,
    val createPacketDecompiled: DecompiledMethod?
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
    val outputJsonSizeBytes: Long,
    val topSamplePackets: List<String>
)
