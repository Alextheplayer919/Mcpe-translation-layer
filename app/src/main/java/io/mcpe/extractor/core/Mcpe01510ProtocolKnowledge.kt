package io.mcpe.extractor.core

/**
 * Reference knowledge for MCPE 0.15.10 (Protocol 84, RakNet v7, 0xFE game packet wrapper,
 * raw packet IDs 0x01..0x41) and wire serialization helpers used to annotate decompiled
 * RakNet::BitStream / PacketUtil / BinaryStream calls for building a 1.21.111 <-> 0.15.10
 * translation layer.
 */
object Mcpe01510ProtocolKnowledge {

    const val MCPE_01510_PROTOCOL_VERSION = 84
    const val MCPE_01510_RAKNET_VERSION = 7
    const val MCPE_01510_RAKNET_WRAPPER_BYTE = 0xFE // Prepended by RakNetNetworkPeer::sendPacket

    /**
     * Verified MCPE 0.15.10 (Protocol 84) packet IDs (0x01..0x41 inside 0xFE wrapper / BatchPacket).
     * Binary disassembly of Packet::getId() always takes priority.
     */
    val KNOWN_01510_PACKET_IDS: Map<String, Int> = mapOf(
        "LoginPacket" to 0x01,
        "PlayStatusPacket" to 0x02,
        "ServerToClientHandshakePacket" to 0x03,
        "ClientToServerHandshakePacket" to 0x04,
        "DisconnectPacket" to 0x05,
        "BatchPacket" to 0x06,
        "TextPacket" to 0x07,
        "SetTimePacket" to 0x08,
        "StartGamePacket" to 0x09,
        "AddPlayerPacket" to 0x0A,
        "AddEntityPacket" to 0x0B,
        "RemoveEntityPacket" to 0x0C,
        "AddItemEntityPacket" to 0x0D,
        "TakeItemEntityPacket" to 0x0E,
        "MoveEntityPacket" to 0x0F,
        "MovePlayerPacket" to 0x10,
        "RiderJumpPacket" to 0x11,
        "RemoveBlockPacket" to 0x12,
        "UpdateBlockPacket" to 0x13,
        "AddPaintingPacket" to 0x14,
        "ExplodePacket" to 0x15,
        "LevelEventPacket" to 0x16,
        "BlockEventPacket" to 0x17,
        "EntityEventPacket" to 0x18,
        "MobEffectPacket" to 0x19,
        "UpdateAttributesPacket" to 0x1A,
        "MobEquipmentPacket" to 0x1B,
        "MobArmorEquipmentPacket" to 0x1C,
        // Note: 0x1D (29) is unused in 0.15.10
        "InteractPacket" to 0x1E,
        "UseItemPacket" to 0x1F,
        "PlayerActionPacket" to 0x20,
        "HurtArmorPacket" to 0x21,
        "SetEntityDataPacket" to 0x22,
        "SetEntityMotionPacket" to 0x23,
        "SetEntityLinkPacket" to 0x24,
        "SetHealthPacket" to 0x25,
        "SetSpawnPositionPacket" to 0x26,
        "AnimatePacket" to 0x27,
        "RespawnPacket" to 0x28,
        "DropItemPacket" to 0x29,
        "ContainerOpenPacket" to 0x2A,
        "ContainerClosePacket" to 0x2B,
        "ContainerSetSlotPacket" to 0x2C,
        "ContainerSetDataPacket" to 0x2D,
        "ContainerSetContentPacket" to 0x2E,
        "CraftingDataPacket" to 0x2F,
        "CraftingEventPacket" to 0x30,
        "AdventureSettingsPacket" to 0x31,
        "BlockEntityDataPacket" to 0x32,
        "PlayerInputPacket" to 0x33,
        "FullChunkDataPacket" to 0x34,
        "SetDifficultyPacket" to 0x35,
        "ChangeDimensionPacket" to 0x36,
        "SetPlayerGameTypePacket" to 0x37,
        "PlayerListPacket" to 0x38,
        "TelemetryEventPacket" to 0x39,
        "SpawnExperienceOrbPacket" to 0x3A,
        "ClientboundMapItemDataPacket" to 0x3B,
        "MapInfoRequestPacket" to 0x3C,
        "RequestChunkRadiusPacket" to 0x3D,
        "ChunkRadiusUpdatedPacket" to 0x3E,
        "ItemFrameDropItemPacket" to 0x3F,
        "ReplaceSelectedItemPacket" to 0x40,
        "AddItemPacket" to 0x41
    )

    data class StreamHelperClassification(
        val direction: String, // "write" or "read"
        val wireType: String,
        val note: String? = null
    )

    /**
     * Classifies a demangled C++ call inside Packet::write / Packet::read into a concrete
     * wire primitive or composite type, incorporating exact bit-width (`bitCount` in r2 for
     * RakNet::BitStream::WriteBits/ReadBits), endianness (`wasByteReversed` via ReverseBytes),
     * and whether the write is the 1-byte Packet ID header.
     */
    fun classifyStreamCall(
        demangledTarget: String,
        mangledTarget: String,
        bitCount: Int? = null,
        wasByteReversed: Boolean = false,
        isPacketIdHeader: Boolean = false,
        isFloatField: Boolean = false
    ): StreamHelperClassification? {
        val methodPart = demangledTarget.substringBefore('(')
        val methodLower = methodPart.lowercase()

        // 1. RakNet::BitStream::WriteBits / ReadBits (MUST be checked before param types like `bool`!)
        if (methodLower.contains("bitstream::writebits") || methodLower.contains("bitstream::readbits")) {
            val dir = if (methodLower.contains("writebits")) "write" else "read"
            if (isPacketIdHeader && dir == "write") {
                return StreamHelperClassification(
                    direction = "write",
                    wireType = "PacketIdHeader (UInt8)",
                    note = "Writes 1-byte this->getId() packet header (0x01..0x41)"
                )
            }
            val endianSuffix = if (wasByteReversed) "BE" else ""
            val wireType = when (bitCount) {
                1 -> "Bool (1-bit)"
                8 -> "UInt8"
                16 -> if (wasByteReversed) "Int16BE" else "Int16"
                24 -> if (wasByteReversed) "UInt24BE" else "UInt24LE"
                32 -> when {
                    isFloatField && wasByteReversed -> "Float32BE"
                    isFloatField -> "Float32"
                    wasByteReversed -> "Int32BE_or_Float32BE"
                    else -> "Int32_or_Float32"
                }
                64 -> if (wasByteReversed) "Int64BE" else "Int64"
                null -> "BitStreamBits$endianSuffix"
                else -> "Bits($bitCount)$endianSuffix"
            }
            return StreamHelperClassification(direction = dir, wireType = wireType, note = null)
        }

        // 2. RakNet::BitStream::Write0 / Write1 / ReadBit (1-bit booleans in RakNet)
        if (methodLower.endsWith("bitstream::write0") || methodLower.endsWith("bitstream::write1")) {
            return StreamHelperClassification("write", "Bool (1-bit)", "Constant 1-bit flag")
        }
        if (methodLower.endsWith("bitstream::readbit")) {
            return StreamHelperClassification("read", "Bool (1-bit)", null)
        }

        // 3. RakNet::BitStream::Write(char const*, unsigned int) / Read(char*, unsigned int)
        if (methodLower.endsWith("bitstream::write")) {
            return StreamHelperClassification("write", "RawBytes", "Writes raw byte buffer")
        }
        if (methodLower.endsWith("bitstream::read")) {
            return StreamHelperClassification("read", "RawBytes", "Reads raw byte buffer")
        }

        // 4. SynchedEntityData & EntityLink helpers
        if (methodLower.contains("synchedentitydata::pack")) {
            return StreamHelperClassification("write", "SynchedEntityData", "0.15.10 DataItem list terminated by 0x7F")
        }
        if (methodLower.contains("synchedentitydata::unpack")) {
            return StreamHelperClassification("read", "SynchedEntityData", "0.15.10 DataItem list terminated by 0x7F")
        }
        if (methodLower.contains("writelink")) {
            return StreamHelperClassification("write", "EntityLink", "2x Int64BE entity IDs + UInt8 type")
        }
        if (methodLower.contains("readlink")) {
            return StreamHelperClassification("read", "EntityLink", "2x Int64BE entity IDs + UInt8 type")
        }

        // 5. PacketUtil & BinaryStream helpers (match against method name BEFORE '(' only!)
        val isWrite = methodLower.contains("::write") || mangledTarget.contains("5write")
        val isRead = methodLower.contains("::read") || methodLower.contains("::get") || mangledTarget.contains("4read")
        if (!isWrite && !isRead) return null

        val dir = if (isWrite) "write" else "read"
        val wireType = when {
            methodLower.contains("longstring") -> "LongString (Int32BE len + bytes)"
            methodLower.contains("string") -> "McpeString (Int16BE len + UTF-8)"
            methodLower.contains("bytevector") -> "ByteVector"
            methodLower.contains("uuid") -> "UUID (16 bytes)"
            methodLower.contains("iteminstance") -> "ItemInstance"
            methodLower.contains("unsignedvarint64") -> "UnsignedVarInt64"
            methodLower.contains("unsignedvarint") -> "UnsignedVarInt"
            methodLower.contains("varint64") -> "ZigZagVarInt64"
            methodLower.contains("varint") -> "ZigZagVarInt"
            methodLower.contains("bool") -> "Bool"
            methodLower.contains("byte") -> "UInt8"
            methodLower.contains("unsignedshort") || methodLower.contains("ushort") -> "UInt16"
            methodLower.contains("short") -> "Int16"
            methodLower.contains("unsignedint64") || methodLower.contains("uint64") -> "UInt64"
            methodLower.contains("int64") -> "Int64"
            methodLower.contains("signedbigendianint") -> "Int32BE"
            methodLower.contains("unsignedint") || methodLower.contains("uint32") -> "UInt32"
            methodLower.contains("signedint") || methodLower.endsWith("writeint") || methodLower.endsWith("getint") -> "Int32"
            methodLower.contains("float") -> "Float32"
            methodLower.contains("double") -> "Float64"
            methodLower.contains("vec3") -> "Vec3 (3x Float32)"
            methodLower.contains("vec2") -> "Vec2 (2x Float32)"
            methodLower.contains("blockpos") -> "BlockPos"
            methodLower.contains("compoundtag") || methodLower.contains("nbt") -> "NBT CompoundTag"
            else -> return null
        }

        val note = when (wireType) {
            "LongString (Int32BE len + bytes)" -> "4-byte Big-Endian length prefix + raw/zlib bytes"
            "McpeString (Int16BE len + UTF-8)" -> "2-byte Big-Endian length prefix + UTF-8; 1.21.111 uses UnsignedVarInt length"
            "ItemInstance" -> "0.15.10: Int16BE id (<=0 means empty) + Int16BE ((count & 0xFF) | (aux << 8)) + Int16LE nbtLen + NBT"
            else -> null
        }

        return StreamHelperClassification(direction = dir, wireType = wireType, note = note)
    }
}
