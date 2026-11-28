package io.mcpe.extractor.core

/**
 * Reference knowledge for MCPE 0.15.10 (Protocol 84, RakNet v7, Packet base 0x8e)
 * and wire serialization helpers used to annotate decompiled BinaryStream / BitStream calls
 * for building a 1.21.111 <-> 0.15.10 translation layer.
 */
object Mcpe01510ProtocolKnowledge {

    const val MCPE_01510_PROTOCOL_VERSION = 84
    const val MCPE_01510_RAKNET_VERSION = 7
    const val MCPE_01510_PACKET_ID_BASE = 0x8E // ID_USER_PACKET_ENUM = 142 (LoginPacket = 0x8F)

    /**
     * Canonical MCPE 0.15.10 (Protocol 84) wire packet IDs (0x8F..0xFE) used strictly as a
     * fallback/cross-verification annotation when getId() uses indirect base addition.
     * Note: Binary disassembly ALWAYS takes priority and records rawReturnId + idSource.
     */
    val KNOWN_01510_PACKET_IDS: Map<String, Int> = mapOf(
        "LoginPacket" to 0x8F,
        "PlayStatusPacket" to 0x90,
        "ServerToClientHandshakePacket" to 0x91,
        "ClientToServerHandshakePacket" to 0x92,
        "DisconnectPacket" to 0x93,
        "BatchPacket" to 0x94,
        "TextPacket" to 0x95,
        "SetTimePacket" to 0x96,
        "StartGamePacket" to 0x97,
        "AddPlayerPacket" to 0x98,
        "AddEntityPacket" to 0x99,
        "RemoveEntityPacket" to 0x9A,
        "AddItemEntityPacket" to 0x9B,
        "TakeItemEntityPacket" to 0x9C,
        "MoveEntityPacket" to 0x9D,
        "MovePlayerPacket" to 0x9E,
        "RiderJumpPacket" to 0x9F,
        "RemoveBlockPacket" to 0xA0,
        "UpdateBlockPacket" to 0xA1,
        "AddPaintingPacket" to 0xA2,
        "ExplodePacket" to 0xA3,
        "LevelEventPacket" to 0xA4,
        "BlockEventPacket" to 0xA5,
        "EntityEventPacket" to 0xA6,
        "MobEffectPacket" to 0xA7,
        "UpdateAttributesPacket" to 0xA8,
        "MobEquipmentPacket" to 0xA9,
        "MobArmorEquipmentPacket" to 0xAA,
        "InteractPacket" to 0xAB,
        "UseItemPacket" to 0xAC,
        "PlayerActionPacket" to 0xAD,
        "HurtArmorPacket" to 0xAE,
        "SetEntityDataPacket" to 0xAF,
        "SetEntityMotionPacket" to 0xB0,
        "SetEntityLinkPacket" to 0xB1,
        "SetHealthPacket" to 0xB2,
        "SetSpawnPositionPacket" to 0xB3,
        "AnimatePacket" to 0xB4,
        "RespawnPacket" to 0xB5,
        "DropItemPacket" to 0xB6,
        "InventoryActionPacket" to 0xB7,
        "ContainerOpenPacket" to 0xB8,
        "ContainerClosePacket" to 0xB9,
        "ContainerSetSlotPacket" to 0xBA,
        "ContainerSetDataPacket" to 0xBB,
        "ContainerSetContentPacket" to 0xBC,
        "CraftingDataPacket" to 0xBD,
        "CraftingEventPacket" to 0xBE,
        "AdventureSettingsPacket" to 0xBF,
        "BlockEntityDataPacket" to 0xC0,
        "PlayerInputPacket" to 0xC1,
        "FullChunkDataPacket" to 0xC2,
        "SetCommandsEnabledPacket" to 0xC3,
        "SetDifficultyPacket" to 0xC4,
        "ChangeDimensionPacket" to 0xC5,
        "SetPlayerGameTypePacket" to 0xC6,
        "PlayerListPacket" to 0xC7,
        "TelemetryEventPacket" to 0xC8,
        "SpawnExperienceOrbPacket" to 0xC9,
        "ClientboundMapItemDataPacket" to 0xCA,
        "MapInfoRequestPacket" to 0xCB,
        "RequestChunkRadiusPacket" to 0xCC,
        "ChunkRadiusUpdatedPacket" to 0xCD,
        "ItemFrameDropItemPacket" to 0xCE,
        "ReplaceSelectedItemPacket" to 0xCF,
        "AddItemPacket" to 0xD0
    )

    data class StreamHelperClassification(
        val direction: String, // "write" or "read"
        val wireType: String,
        val note: String? = null
    )

    /**
     * Classifies a demangled C++ call inside Packet::write / Packet::read into a concrete
     * wire primitive or composite type for translation layer code generation.
     */
    fun classifyStreamCall(demangledTarget: String, mangledTarget: String): StreamHelperClassification? {
        val sig = demangledTarget
        val isWrite = sig.contains("::write", ignoreCase = true) ||
            sig.contains("PacketUtil::write") ||
            mangledTarget.contains("5write")
        val isRead = sig.contains("::read", ignoreCase = true) ||
            sig.contains("::get", ignoreCase = false) ||
            sig.contains("PacketUtil::read") ||
            mangledTarget.contains("4read")

        if (!isWrite && !isRead) return null

        val dir = if (isWrite) "write" else "read"
        val lower = sig.lowercase()

        val wireType = when {
            lower.contains("unsignedvarint64") -> "UnsignedVarInt64"
            lower.contains("unsignedvarint") -> "UnsignedVarInt"
            lower.contains("varint64") -> "ZigZagVarInt64"
            lower.contains("varint") -> "ZigZagVarInt"
            lower.contains("bool") -> "Bool"
            lower.contains("byte") -> "Byte"
            lower.contains("unsignedshort") || lower.contains("ushort") -> "UInt16LE_or_BE"
            lower.contains("signedshort") || lower.contains("short") -> "Int16"
            lower.contains("unsignedint64") || lower.contains("uint64") -> "UInt64"
            lower.contains("int64") || lower.contains("long long") -> "Int64"
            lower.contains("unsignedint") || lower.contains("uint32") -> "UInt32"
            lower.contains("signedbigendianint") -> "Int32BE"
            lower.contains("signedint") || lower.endsWith("int(int)") || lower.contains("getint") -> "Int32"
            lower.contains("float") -> "Float32"
            lower.contains("double") -> "Float64"
            lower.contains("string") -> "McpeString"
            lower.contains("uuid") -> "UUID (16 bytes)"
            lower.contains("vec3") -> "Vec3 (3x Float32)"
            lower.contains("vec2") -> "Vec2 (2x Float32)"
            lower.contains("blockpos") || lower.contains("networkblockposition") -> "BlockPos"
            lower.contains("iteminstance") -> "ItemInstance"
            lower.contains("synchedentitydata") || lower.contains("entitydata") -> "SynchedEntityData"
            lower.contains("entitylink") -> "EntityLink"
            lower.contains("compoundtag") || lower.contains("nbt") -> "NBT CompoundTag"
            lower.contains("serializedskin") || lower.contains("skin") -> "SkinData"
            lower.contains("entityuniqueid") -> "EntityUniqueID (Int64 / VarInt64)"
            lower.contains("entityruntimeid") -> "EntityRuntimeID (UInt64 / UnsignedVarInt64)"
            lower.contains("bitstream") && lower.contains("writebits") -> "RakNet::BitStream::WriteBits"
            lower.contains("bitstream") && lower.contains("readbits") -> "RakNet::BitStream::ReadBits"
            lower.contains("bitstream") -> "RakNet::BitStream<T>"
            else -> return null
        }

        val note = when (wireType) {
            "McpeString" -> "0.15.10 uses ShortBE/VarInt length depending on RakNet::BitStream vs BinaryStream; 1.21.111 uses UnsignedVarInt length"
            "EntityUniqueID (Int64 / VarInt64)", "EntityRuntimeID (UInt64 / UnsignedVarInt64)" ->
                "0.15.10 uses 64-bit entity IDs; 1.21.111 uses ZigZagVarInt64 UniqueID & UnsignedVarInt64 RuntimeID"
            "ItemInstance" -> "0.15.10 uses numeric item ID + aux data + optional NBT; 1.21.111 uses runtime network ID + component/NBT shielding"
            else -> null
        }

        return StreamHelperClassification(direction = dir, wireType = wireType, note = note)
    }
}
