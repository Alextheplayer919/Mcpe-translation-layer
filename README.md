# MCPE `0.15.10` & Bedrock `1.21.111` — Ghidra 12.2 + Rust RE Studio (`.apk`)

An on-device Android application (`io.mcpe.extractor`, **v2.0.0**) that unpacks **both** legacy **Minecraft Pocket Edition `0.15.10`** (`armeabi-v7a`, Protocol `84`) **and** modern stripped **Minecraft Bedrock `1.21.111`** (`arm64-v8a` / `armeabi-v7a`, Protocol `844`), embeds a **100% pure-Rust Ghidra 12.2 SLEIGH + P-Code + C++ Decompiler (`libmcpe_ghidra_rust.so`)**, deciphers everything required to build a **`0.15.10` ↔ `1.21.111` translation layer**, and includes an interactive **On-Device Ghidra 12.2 Inspector UI**.

---

## Architecture & Stripped `1.21.111` Deciphering Passes

Starting in Bedrock `1.21.10+`, Mojang stripped `.dynsym` game symbols from `libminecraftpe.so`. To decipher `1.21.111` (`~180 MB` `arm64-v8a`) on an Android phone without exhausting RAM, `rust/mcpe_ghidra_rust` combines zero-copy `memmap2` + parallel `rayon` passes with **windowed symbol-hydrated Ghidra 12.2 decompilation**:

1. **Pure-Rust Ghidra 12.2 Engine (`ghidra-decompiler` / Reverse++)**
   - Compiles directly for `arm64-v8a`, `armeabi-v7a`, and `x86_64` via Android NDK 27 (`16 KB` page-aligned for Android 15+) with embedded SLEIGH `.sla` specs (`AARCH64:LE:64:v8A:default` & `ARM:LE:32:v8:default`) and zero Java/Swing or external C++ runtime dependencies.
   - Hydrates bounded code windows (`< 1 MB` RAM per function) with recovered RTTI class/method symbols, `.plt` imports, and `.rodata` string comments before lifting to Ghidra P-code and C++ pseudocode.

2. **Stripped Itanium C++ ABI RTTI & Vtable Reconstruction (`rtti_vtables.rs`)**
   - Scans `.rodata` and `.data.rel.ro` (supporting standard `.rela.dyn`, Android `APS2` SLEB128 packed relocations, and `SHT_RELR` implicit addends) to recover `_ZTS*` type names, `_ZTI*` (`__class_type_info`, `__si_class_type_info`, `__vmi_class_type_info`) inheritance graphs, and all virtual method tables even when `.dynsym` contains zero game symbols.

3. **`.eh_frame` DWARF Unwind Function Table (`elf_mapper.rs`)**
   - Parses `.eh_frame` / `.eh_frame_hdr` CIE & FDE records to recover exact `[start_vaddr, end_vaddr)` bounds for stripped AArch64 functions.

4. **Protocol `844` Dynamic Packet Calibration & `BinaryStream` Fingerprinting (`bedrock_121111.rs`)**
   - Dynamically votes across all `Packet` subclasses to locate `getId() const`, `getName() const`, `write(...)`, and `_read(...)` virtual slots.
   - Evaluates AArch64 `MOVZ`/`MOVN`/`MOVK` & ARMv8 logical bitmask immediates (`ORR W0, WZR, #imm`) + `ADRP + ADD` string views to recover `MinecraftPacketIds` (`1..328`).
   - Cross-packet call-frequency analysis + instruction-shape inspection (`LSR #7` VarInt loops, zig-zag `ASR #31/#63`, IEEE-754 `FMOV`/FP loads) automatically fingerprints stripped `BinaryStream::write*` and `ReadOnlyBinaryStream::get*` wire helpers before Ghidra decompiles packet codecs.

5. **`cereal::ReflectionCtx` & `PayloadPacket<TPayload>` Schema Harvesting**
   - Detects modern Cereal-serialized packets (`StartGamePacket`, `TextPacket`, `SubChunkPacket`, `CameraInstructionPacket`, `UnlockedRecipesPacket`, etc.), links `PayloadPacket<T>` adapters to their `*Payload` structs, and harvests reflected `.rodata` field names & Ghidra-decompiled codecs.

6. **Parallel ARM64 `ADRP + ADD` Xrefs & `"minecraft:*"` Registries (`arm64_analyzer.rs`)**
   - Scans `.text` in parallel across CPU cores to link `"minecraft:*"` identifiers in `.rodata` to their initializer functions, classifying Blocks, BlockState properties, Items, Entities (`Actor`s), `SharedAttributes`, and Biomes alongside modern `assets/resource_packs/vanilla/*` JSONs.

7. **On-Device Ghidra 12.2 Interactive Inspector (`MainActivity.kt`)**
   - Switch to the **Ghidra Inspector** tab on your phone to search any recovered RTTI class, browse its inheritance chain & virtual slots, and view live **Ghidra 12.2 C++ Pseudocode**, **SLEIGH Assembly**, and **P-Code IR / Xrefs** for both `1.21.111` (`AArch64`) and `0.15.10` (`Thumb-2`).

---

## Exported Multi-JSON Bundles

- **MCPE `0.15.10` (`mcpe_0.15.10_re_bundle.zip`)**: 7 domain-split JSON files (`00_manifest_and_apk.json` .. `06_vtables_and_symbols.json`).
- **Bedrock `1.21.111` (`mcpe_1.21.111_re_bundle.zip`)**: 8 domain-split JSON files:
  - `00_manifest_and_apk.json` — Manifest, `arm64-v8a` ELF64 & `.eh_frame`/RTTI stats, `en_US.lang`, asset definitions index
  - `01_classes_dex.json` — Multi-DEX (`classes*.dex`) Java classes & JNI native symbol bindings
  - `02_protocol_and_packets.json` — Protocol `844` packet IDs, dynamic vtable calibration, fingerprinted `BinaryStream` helpers & Ghidra 12.2 decompiled packet codecs
  - `03_blocks_and_world.json` — `"minecraft:*"` blocks, block states, `BlockActor` classes, `SubChunk`/`LevelChunk` Ghidra decompilations & vanilla JSONs
  - `04_items_and_inventory.json` — `"minecraft:*"` items, `ItemStackRequest` / `InventoryTransaction` Ghidra decompilations & item JSONs
  - `05_entities_and_movement.json` — `"minecraft:*"` entities, `SharedAttributes`, Biomes, `PlayerAuthInputPacket` / `SynchedActorData` Ghidra decompilations & candidate receiver-relative class field offsets
  - `06_vtables_and_symbols.json` — All recovered stripped Itanium RTTI class hierarchies, `.data.rel.ro` vtables & `.dynsym` symbols
  - `07_cereal_and_ghidra_ir.json` — `cereal::ReflectionCtx` / `*Payload` reflected packet schemas & Ghidra 12.2 SLEIGH/P-code metadata

---

## Cross-Version Name Proposals

`rust/mcpe_ghidra_rust/src/name_proposals.rs` transfers demangled `0.15.10` vtable names onto `1.21.111.1` slots as evidence-backed proposals. The host tool is built with:

```bash
cargo build --release --features name-proposals --bin name_proposals
```

On the `1.21.111.1` bundle it produced **43,983 proposals across 1,392 classes**, raising readable vtable coverage from **9.77%** to **19.13%**. The full report, a sample, and a summary are in `test-results/names_proposed*.json*`. See `docs/PROJECT_HANDOFF.md` for the method, confidence rules, and caveats.

---

## Getting the Installable `.apk`

Every push that changes non-`docs/` files runs [`.github/workflows/build-apk.yml`](.github/workflows/build-apk.yml), which:
1. Runs `cargo test` on `rust/mcpe_ghidra_rust` (stripped ARM64 `1.21.111` RTTI, `.eh_frame`, Protocol `844`, Cereal & Ghidra 12.2 decompilation).
2. Cross-compiles `libmcpe_ghidra_rust.so` for Android (`arm64-v8a`, `armeabi-v7a`, `x86_64`) + Linux host JNI.
3. Runs `gradle testDebugUnitTest` (verifying both `0.15.10` and `1.21.111` + live Ghidra JNI Inspector end-to-end).
4. Uploads installable APKs:
   - `mcpe-0.15.10-and-1.21.111-ghidra-re-debug-apk` (`app-debug.apk`)
   - `mcpe-0.15.10-and-1.21.111-ghidra-re-release-apk` (`app-release.apk`)
