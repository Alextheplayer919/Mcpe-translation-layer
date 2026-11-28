# MCPE 0.15.10 APK & `libminecraftpe.so` Reverse-Engineering Extractor

An Android application (`.apk`) that unpacks a local **Minecraft Pocket Edition 0.15.10 APK** (or raw `libminecraftpe.so`), parses its `armeabi-v7a` 32-bit ARM/Thumb-2 ELF binary, reverse-engineers everything essential to power a **1.21.111 ↔ 0.15.10 protocol translation layer**, and exports it into a structured `.json` file.

---

## Features

1. **Local APK & Asset Unpacker (`ApkExtractor` + `AxmlParser`)**
   - Reads any local `0.15.10` `.apk` (or `.so`) directly on Android via the Storage Access Framework.
   - Parses compiled Binary `AndroidManifest.xml` (`packageName`, `versionName`, `versionCode`, SDK levels).
   - Extracts `lib/armeabi-v7a/libminecraftpe.so` (with SHA-256 verification) and `assets/lang/en_US.lang` (`tile.*`, `item.*`, `entity.*`, `enchantment.*`, `potion.*`, `biome.*` localization keys).

2. **ELF32 / ELF64 Memory-Mapped Parser (`ElfBinary`)**
   - Uses `FileChannel` read-only memory mapping so multi-megabyte `.so` binaries run smoothly on mobile devices without `OutOfMemoryError`.
   - Parses Program Headers (`PT_LOAD` virtual-address-to-file-offset translation), Section Headers, `.dynsym` / `.symtab`, `.dynamic` (`DT_NEEDED`), `R_ARM_*` relocations (`.rel.dyn`, `.rel.plt`), and decodes ARM `.plt` jump stubs back to their C++ symbols.

3. **Pure-Kotlin Itanium C++ ABI Demangler (`ItaniumDemangler`)**
   - Demangles `_Z...` GCC/Clang NDK symbols including nested namespaces/classes, `const` methods, templates, standard library substitutions, numbered back-references (`S_`, `S0_`, ...), constructors/destructors, RTTI (`_ZTI*`, `_ZTS*`), and vtables (`_ZTV*`).

4. **VTable & RTTI Inheritance Reconstructor (`VtableAnalyzer`)**
   - Reconstructs virtual method tables (`_ZTV*`) and single-inheritance parent classes (`__si_class_type_info`) across all `Packet` classes, `NetEventCallback`, `BinaryStream`, `Block`, `Item`, `Entity`, and NBT `Tag` types.

5. **Thumb-2 & ARM32 Disassembler + Wire Layout Decompiler (`ThumbArmDecompiler`)**
   - Evaluates `Packet::getId() const` to extract exact numeric wire Packet IDs (`0x8f`..`0xd0` / Protocol 84).
   - Symbolically tracks `this` (`r0`) and `BinaryStream&` (`r1`) across `Packet::write(BinaryStream&)` and `Packet::read(BinaryStream&)`, recovering:
     - Ordered wire serialization/deserialization calls (`UnsignedVarInt`, `ZigZagVarInt`, `Byte`, `Bool`, `Int16`, `Int32BE`, `Int64`, `Float32`, `McpeString`, `Vec3`, `BlockPos`, `UUID`, `ItemInstance`, `SynchedEntityData`, etc.)
     - Accessed `Packet` struct member offsets (`this->field_0x...`)
     - PC-relative `.rodata` string literals (`ldr rX, [pc, #imm]` + `add rX, pc`)
     - Readable C++-style pseudocode + annotated Thumb-2/ARM32 disassembly

6. **Streaming JSON Exporter (`JsonStreamWriter`)**
   - Streams the entire reverse-engineered specification to disk and lets you **Save JSON to Device** or **Share JSON** directly from Android.

---

## Getting the Installable `.apk`

Every push runs the [`.github/workflows/build-apk.yml`](.github/workflows/build-apk.yml) GitHub Actions workflow, which:
1. Runs the JVM unit test suite (`gradle testDebugUnitTest`) against a synthetic `armeabi-v7a` MCPE 0.15.10 APK.
2. Compiles installable APKs and uploads them as workflow artifacts:
   - `mcpe-0.15.10-re-extractor-debug-apk` (`app-debug.apk`)
   - `mcpe-0.15.10-re-extractor-release-apk` (`app-release.apk`)

To build locally with Gradle 8.7 + JDK 17 + Android SDK 34:
```bash
gradle testDebugUnitTest assembleDebug
```

---

## Exported JSON Structure

```json
{
  "schemaVersion": "1.0.0",
  "apkMetadata": {
    "packageName": "com.mojang.minecraftpe",
    "versionName": "0.15.10.0",
    "selectedLibEntryPath": "lib/armeabi-v7a/libminecraftpe.so",
    "localizationMappings": { "tile.stone.name": "Stone" }
  },
  "elfBinary": {
    "abi": "armeabi-v7a",
    "sections": [ ... ]
  },
  "protocolSummary": {
    "networkProtocolVersion": 84,
    "raknetProtocolVersion": 7,
    "packetIdBaseOffsetHex": "0x8e",
    "createPacketFactory": { ... }
  },
  "packets": [
    {
      "className": "LoginPacket",
      "packetId": 143,
      "packetIdHex": "0x8f",
      "structFieldOffsets": ["0x10", "0x14"],
      "writeLayout": [ ... ],
      "readLayout": [ ... ],
      "methods": [ ... ]
    }
  ],
  "vtables": [ ... ],
  "gameRegistriesAndOffsets": {
    "blocks": [ ... ],
    "items": [ ... ],
    "entitiesAndMetadata": [ ... ],
    "worldBiomesAndChunks": [ ... ],
    "nbtTagsAndIo": [ ... ],
    "networkAndStreams": [ ... ]
  },
  "symbols": [ ... ]
}
```
