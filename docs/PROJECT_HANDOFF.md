# Project handoff: Bedrock native analysis

Last updated: 2026-12-22

## Purpose

This repository is intended to make direct Minecraft Bedrock native-code modification easier by helping researchers identify useful functions, class relationships, data layouts, and build-specific offsets.

The project is **not** intended to be a mod loader. Do not steer development toward loading or managing mods unless the owner changes the goal.

## Working rules for future sessions

- Read this file before continuing work.
- Inspect the current branch and latest repository state; do not assume this note is still current.
- Keep `main` untouched. Current work branch: `audit/fix-analysis-confidence`.
- Do not commit speculative findings as confirmed symbols.
- Do not invent Bedrock offsets or claim a candidate name is verified without evidence.
- Prefer small, reviewable changes with tests. Explain what changed and what remains unverified.
- Do not expose private chain-of-thought. This file records durable findings, decisions, rationale summaries, and next actions—not hidden internal reasoning.
- Ask before merging or making broad architectural changes.

## User's stated goal

The main target is a tool that can help identify functions such as `Player::getHealth()`, recover their class association and signature where possible, and report the correct offset for a particular Bedrock build.

The output must distinguish:
- function RVA from file offset and runtime address;
- function address from class-member/field offset;
- symbols read from real symbol tables from inferred semantic names;
- confirmed facts from probable or heuristic candidates.

Every result should be tied to a specific binary/build identity (prefer build ID plus SHA-256).

## Repository state at audit start

Repository: https://github.com/Alextheplayer919/Mcpe-translation-layer

Audited branch: `main`
Main commit observed: `26b5a07db03d4023faa2d5eaea5251181d3b05a0`
Current working branch created for improvements: `audit/fix-analysis-confidence`

The merged extraction work targets Bedrock 0.15.10 and 1.21.111 and includes:
- Android/Kotlin APK and ELF extraction;
- Rust ELF, RTTI, vtable and ARM64 analysis;
- Ghidra-derived decompilation through the pinned Reverse++ dependency;
- JSON export and an Android inspector.

## Audit findings to validate while implementing

These are source-review findings, not runtime-validated defects. Recheck the latest code before acting.

### High priority

1. **Semantic naming is incomplete.** Most functions remain generic names or vtable-slot labels. Packet/stream heuristics exist, but there is no robust general method-to-class and method-purpose recovery system.
2. **Subsystem classification is overconfident.** In `bedrock_121111.rs`, choosing an early concrete virtual method as a subsystem representative is not sufficient evidence that it implements the named mechanic.
3. **ARM64 xref analysis is heuristic.** Linear scanning, limited register tracking and broad nearest-function association can create incorrect references. Replace or augment with instruction-decoded basic blocks, CFG and data-flow analysis.
4. **Function boundaries need confidence.** Call targets and fallback size estimates must not be presented as exact boundaries without corroborating evidence.
5. **Secondary vtables need preservation.** `rtti_vtables.rs` recognises secondary address points but the main class map prioritises/stores primary tables. Preserve complete secondary table data too.
6. **Version/architecture routing needs strict validation.** Do not silently run 1.21.111-specific constants or AArch64 assumptions against arbitrary 64-bit/1.x builds.
7. **Unknown classifications should stay unknown.** Avoid fallback rules that label unrecognised identifiers as blocks or classify functions from size alone.

### Additional issues noted

- ELF relocation support should be checked for complete Android APS2 and RELR handling; the source review did not find a complete RELR decoder.
- DWARF64 `.eh_frame` parsing and encoded-pointer support appear limited; validate before claiming exact function ranges.
- Inspector session cache identity should include a build ID/hash, not just path and size.
- Ambiguous substring symbol searches should return multiple candidates or prefer exact matches.
- Packet ID/slot fallback values should be explicitly marked as inferred.
- Multiple packet classes may share implementation addresses; preserve aliases instead of overwriting one semantic name with another.
- A typo-like biome suffix check (`"_ wastes"`) was noticed and should be verified before fixing.

## Proposed development sequence

### Phase 1 — Trustworthiness

- Add provenance and confidence to recovered facts.
- Label inferred packet IDs, method names and function boundaries as candidates.
- Remove misleading default classifications.
- Preserve all vtable variants, including secondary tables.
- Add regression tests for multiple inheritance and ambiguous/unknown cases.

### Phase 2 — Correct binary analysis

- Validate architecture and exact build before applying version profiles.
- Add RELR and robust DWARF64/encoded-pointer support, with fixtures.
- Improve function boundary recovery and avoid assigning references to a nearby function based on a broad distance threshold.
- Build control-flow-aware ARM64 analysis using the existing SLEIGH/P-code path where practical.

### Phase 3 — Semantic function catalogue

Create a version-aware symbol database containing at least:
- binary identity and architecture;
- class association and inheritance context;
- candidate/verified function name;
- RVA, file offset and (only when appropriate) runtime address;
- return type and argument evidence;
- member/field offsets separately;
- evidence records and confidence;
- aliases/shared implementation relationships;
- provenance (ELF symbol, RTTI, signature, automated inference, human annotation).

Class association should combine constructor writes, vtable references, object-pointer analysis, callers/callees, member accesses, strings/constants and cross-version matching. No single weak clue should establish a semantic name.

### Phase 4 — Validation

- Test on actual supported Bedrock libraries, not only synthetic ELF fixtures.
- Maintain a small ground-truth set of manually verified symbols and offsets per build.
- Measure precision/false-positive rates for names, boundaries, xrefs and class associations.
- Test memory/time performance on target Android hardware.
- Clearly document unsupported builds and incomplete analysis.

## Immediate next actions

1. Re-fetch the current branch and confirm its head before writing.
2. Implement the smallest high-confidence Phase 1 changes first.
3. Add tests alongside each change.
4. Build/test the Rust crate and Android app where the available environment permits.
5. Review the diff, report limitations, and open a draft PR only after a coherent tested set of changes exists.

## Important limitation

A repository source review cannot establish that a heuristic works on a real Bedrock binary. Any finding not validated against a real supported library must remain marked as unverified.


## Implementation progress (2026-12-21)

Working branch: `audit/fix-analysis-confidence`

Changes made after the initial audit:
- Registry identifiers with no strong domain evidence are now skipped instead of being silently assigned to the block registry.
- Registry vote-based classification now requires at least two votes and a unique winning category; tied results remain unknown.
- The item-name fallback now returns an optional category and recognises a few more specific item terms.
- Fixed the biome suffix typo from `"_ wastes"` to `"_wastes"`.
- Stream-helper fingerprinting no longer labels an otherwise unrecognised function as a byte serializer or generic value based only on estimated function size; it returns `Unknown`.
- Added regression tests for unknown registry identifiers and specific item-name fallback.
- Added `RttiVtableDatabase::all_vtables` and now preserve secondary vtables as well as primary vtables. The existing primary-vtable map remains available for compatibility.

Validation status:
- Source changes have been written to the working branch.
- The GitHub Actions workflow includes Rust unit tests, host build, Android cross-compilation, Kotlin tests and APK assembly.
- A workflow run was observed for commit `fa50f5f9fce1075967ab3906af8dc89f7c61479b`, but it was still in progress when last checked. That run predates the later secondary-vtable and regression-test commits, so it does **not** validate the current branch head.
- The current branch head at this note's update must be checked before claiming the branch passes CI.
- No real Bedrock library has yet been used to validate the new behaviour.

Next:
1. Get CI to run against the current branch head and fix any compile/test failures.
2. Add a synthetic multiple-inheritance fixture that asserts secondary vtables survive recovery.
3. Review all consumers of `RttiVtableDatabase` and expose secondary tables in the inspector/export format where useful.
4. Add a structured evidence/confidence model to exported semantic findings.


## Explanation of the first changes (user-facing record)

The first changes are deliberately conservative: the analyser should prefer an unknown result over a plausible but unsupported label.

### 1. Registry classification
Before: an identifier with no recognised evidence could fall through to the block category. Vote-based classification could also accept a tied winner.

Now:
- Unknown identifiers are skipped rather than defaulted to blocks.
- Vote-based classification requires at least two votes and a unique winning category.
- The item-name fallback is optional and only recognises a small set of relatively specific item-name signals.
- Regression tests cover unknown identifiers and known item-name examples.

Why: false classifications contaminate the recovered registry catalogue and make later semantic analysis less trustworthy.

### 2. Stream helper identification
Before: a small estimated function size could cause a helper to be labelled `Byte`, while a larger one could be labelled `StreamValue`.

Now: when instruction/data-flow evidence does not establish the helper type, the fallback is `Unknown`.

Why: code size is not evidence of serialization semantics. The analyser must not turn a size heuristic into a semantic function name.

### 3. Vtable preservation
Before: RTTI scanning could encounter secondary vtable address points, but the main per-class collection retained only primary vtables (`offset_to_top == 0`).

Now:
- `RttiVtableDatabase` has an `all_vtables: Vec<RecoveredVtable>` collection.
- Recovered secondary vtables are retained, including their address points, offset-to-top values, inheritance context and slots.
- The existing `primary_vtables_by_class` collection remains for compatibility and simple primary-table lookups.
- The fallback path for symbol-backed vtables also adds its recovered table to `all_vtables`.

Why: multiple inheritance can introduce secondary base-subobject vtables, distinct overrides and this-adjusting thunks. Dropping those tables loses information needed for accurate class and method analysis.

Important follow-up: inspect all consumers and JSON/UI export paths to decide where secondary tables should be exposed. A stored vtable is not automatically a correctly named method.

### 4. Biome suffix typo
Before: the suffix check contained an unintended space (`"_ wastes"`).

Now: it checks `"_wastes"`.

Why: the original string could never match the intended identifier suffix.

## Remaining major engineering problems

The initial changes do not yet solve general semantic function identification. The important remaining areas are:

- Recover class-to-function associations for ordinary non-virtual methods, not just RTTI/vtable methods.
- Improve ARM64 cross-reference analysis with decoded basic blocks, control-flow and data-flow rather than broad linear heuristics.
- Establish function boundaries with evidence and confidence; do not treat fallback estimates as exact.
- Complete and test RELR relocation handling and the supported DWARF/EH-frame encodings.
- Strictly identify the binary version/build and architecture before applying version-specific packet IDs or analysis profiles.
- Preserve shared implementation aliases where multiple classes resolve to the same function address.
- Expose evidence, provenance and confidence in the exported symbol catalogue and inspector.

## Intended semantic-analysis result

The long-term product should be a searchable, build-specific catalogue of native functions and class/field information. A result should distinguish the function's RVA, file offset and (where meaningful) runtime address; keep field offsets separate from function addresses; and show the evidence and confidence behind every inferred name.

Illustrative schema only (not recovered Bedrock data):

```json
{
  "name": "Player::getHealth",
  "class": "Player",
  "address": "0x12345678",
  "rva": "0x12345678",
  "return_type": "float",
  "confidence": "unverified",
  "evidence": [
    "class association",
    "field access pattern",
    "call references"
  ]
}
```

The example is not a claim that this function or address has been recovered. The tool should eventually let a researcher search for a method, inspect its decompilation and callers, and locate its build-specific address without manually searching thousands of anonymous functions.


## Proposed standard JSON record for recovered symbols

The following is the proposed standard record format for recovered native symbols. It is a schema direction, not a claim that the example symbol or address has been recovered from Bedrock.

```json
{
  "name": "Player::getHealth",
  "kind": "method",
  "class": "Player",
  "binary": "libminecraftpe.so",
  "build": "1.21.111",
  "architecture": "arm64-v8a",
  "address": "0x12345678",
  "rva": "0x12345678",
  "file_offset": "0x12345678",
  "return_type": "float",
  "parameters": [],
  "confidence": "medium",
  "status": "inferred",
  "evidence": [
    {
      "type": "class_association",
      "description": "Associated with the Player class through RTTI."
    },
    {
      "type": "field_access",
      "description": "Accesses a field consistent with health data."
    },
    {
      "type": "call_references",
      "description": "Referenced by other Player-related functions."
    }
  ]
}
```

### Field semantics

- `name`: recovered or inferred display name. Preserve the raw/original symbol separately when available.
- `kind`: entity type, such as `method`, `function`, `field`, `class`, `vtable` or `thunk`.
- `class`: owning/associated class when established; otherwise null or omitted.
- `binary`, `build`, `architecture`: identify the exact analysed binary profile. Do not apply a result to another build merely because the version string looks similar.
- `address`: address in the analysis image/address space. Document the convention used by the exporter.
- `rva`: relative virtual address, calculated relative to the image base.
- `file_offset`: byte offset in the ELF file. Keep this distinct from the RVA and analysis address.
- `return_type` and `parameters`: use explicit unknown/unresolved values rather than inventing C++ types.
- `confidence`: strength of the inference, not a measure of how useful the result is. Suggested values: `high`, `medium`, `low`, `unknown`.
- `status`: epistemic state, such as `confirmed`, `inferred`, `candidate` or `unresolved`. A high-confidence inference is still not the same as a confirmed symbol.
- `evidence`: structured, inspectable reasons supporting the result. Evidence entries should identify their source and relevant addresses/offsets when possible.

### Important implementation rules

1. Never use the example name or address as real recovered data; it is illustrative only.
2. Keep raw facts (ELF symbols, RTTI names, relocation targets, exact offsets) separate from inferred labels.
3. Do not assign `high` confidence from one weak heuristic. Record conflicting evidence and unresolved ambiguity.
4. Represent missing values as null or omit optional fields; do not fabricate types, class ownership or addresses.
5. Use the same envelope for functions, methods, fields, classes and vtables, with kind-specific detail fields where needed.
6. Keep records build-specific and make the address convention explicit in the exported format.

This schema is a proposed output contract. It still needs to be implemented in the Rust analysis model, JSON exporter, Android inspector and regression tests.



## Second test cycle — Bedrock 1.21.111.1 report and export fixes (2026-12-21)

### Test input and evidence

The user supplied `mcpe_1.21.111.1_re_bundle.zip`, generated from an ARM64 Bedrock APK. The manifest in that bundle identifies:

- APK version: `1.21.111.1`
- Analysis profile: `bedrock_1_21_111_modern`
- ABI: `arm64-v8a`
- Native library: `libminecraftpe.so`
- Native library size: 280,201,408 bytes
- Native library SHA-256: `65b9a43178a8b2cde19b6e000613b1453f8f2ea964b094faaf6e206ef041fed1`
- Reported dynamic-symbol count: 88,687
- Reported `.eh_frame` function count: 650,764
- RTTI classes: 51,651
- Recovered vtables reported by the old exporter: 47,469

The old `06_vtables_and_symbols.json` contained 6,000 vtables and 15,000 symbol entries. This was an exporter-side cap, not evidence that the recovery engine found only those records. The 6,000 exported tables contained 79,986 virtual slots; 76,257 were still generically labelled `vslot_N` (about 95.3%). The report did not establish a recovered `Player::getHealth()` symbol.

The user bundle therefore demonstrated that the extraction pipeline generated substantial structural data, but also exposed data loss in the final export. The bundle predates the changes in this section and must not be presented as output from the new exporter.

### Changes made after reviewing that test

#### 1. Complete, paged vtable export

Files:
- `rust/mcpe_ghidra_rust/src/inspector.rs`
- `rust/mcpe_ghidra_rust/src/bedrock_121111.rs`
- `app/src/main/java/io/mcpe/extractor/core/Bedrock121111BundleExporter.kt`

The prior native exporter read only `primary_vtables_by_class`, applied a 6,000/1,500 table cap, and truncated every table to 96 slots. The full-export option now reads `RttiVtableDatabase::all_vtables`, so secondary base-subobject vtables preserved by the first change are included too. It no longer truncates slots within each exported vtable.

Each vtable record now also identifies:
- the vtable header address separately from the address point;
- `offset_to_top`;
- whether the table is secondary;
- the base classes and ancestry already recovered;
- every recovered slot, with the current resolved-name value.

Vtable records are written to bounded sidecar pages of 256 tables, avoiding construction of one huge native JSON array. The Android exporter parses one page at a time and streams the records into `06_vtables_and_symbols.json`.

#### 2. Complete ELF symbol export, with accurate naming

The previous exported field was called `dynsymSymbols`, but its source was `MappedElf::all_symbols`, which can contain records from both `.dynsym` and `.symtab`. The output field is now named `symbols` to avoid claiming all entries came only from `.dynsym`.

With the full-export option enabled, all eligible entries from `all_symbols` are written in pages of 2,048 records. Limited mode retains the 15,000-entry cap. The flag is now named `includeAllSymbols` / `include_all_symbols` through the Kotlin and JNI bridge to describe what it actually controls.

The modern bundle schema version was raised from `2.0.0` to `2.1.0` for the changed export structure.

#### 3. Explicit coverage and omission counts

The raw native result and final bundle now distinguish:
- total recovered, primary and secondary vtable counts;
- exported and omitted vtable counts;
- exported and total eligible symbol counts;
- omitted symbol count;
- whether full vtable and symbol export was requested.

The native analysis summary and interactive session status also report total vtables separately from primary-vtable count. This prevents a primary-only count from being mistaken for the full recovered vtable catalogue.

#### 4. Bounded JSON page parsing on Android

`MiniJson.parseArray` was added for page files whose root value is a JSON array. A Kotlin helper validates the page filename, reads one page at a time, streams each record into the final JSON array, then removes the consumed page. This avoids parsing every exported symbol and vtable into one large in-memory object graph at once.

Rust and Kotlin regression tests were added for writing a JSON page and parsing a root JSON array.

#### 5. Documentation-only commits no longer trigger the APK workflow

In `.github/workflows/build-apk.yml`, `paths-ignore: - "docs/**"` was added to both `push` and `pull_request`.

Expected behavior:
- A commit changing only files under the repository-root `docs/` directory does not trigger this workflow.
- A commit changing source/workflow files as well as documentation still triggers it.
- `workflow_dispatch` remains available for manual runs.

This follows GitHub's documented `paths-ignore` behavior: the workflow is skipped only when all changed paths match an ignored pattern. See [GitHub Actions workflow syntax — path filters](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#onpushpull_requestpull_request_targetpaths-paths-ignore).

### Validation and known limitations

- The source changes and the new Rust/Kotlin tests have been committed to `audit/fix-analysis-confidence`.
- CI initially caught two invalid field references in the new summary (`MappedElf.symbols`); the actual field is `MappedElf.dynsyms`. Those references were corrected in commit `81bb4a0d1904edece5335424a10015adeb5d0e83`.
- The newest workflow run observed for corrected code commit `81bb4a0d1904edece5335424a10015adeb5d0e83` is run [#40](https://github.com/Alextheplayer919/Mcpe-translation-layer/actions/runs/50884281608), currently `in_progress` at the time of this update. Do not mark the build or tests as passing until a completed successful run is inspected.
- The execution environment used for this review could not clone the repository locally, so the new code was not independently compiled locally.
- The uploaded test bundle is from the old exporter. A fresh extraction with the new build and `includeAllSymbols` enabled is still required to verify full counts, page stitching, and the final ZIP on the target Android device.
- This work fixes export truncation and visibility of secondary vtables. It does **not** solve general semantic method naming. The old report's 95.3% generic virtual-slot labels remain evidence that class/function purpose recovery is the next major task. No claim is made that `Player::getHealth()` has been identified.

### Relevant commits from this test cycle

- `2739cc4` — paged native vtable/symbol exports
- `0008d6b` — primary/secondary vtable counts in analysis report
- `7f0775d` — root JSON array parsing
- `0669e2d` — Kotlin paged-array integration
- `1cfcab5` — ignore docs-only changes for APK workflow
- `a99ddb3` — Rust JSON page serialization test
- `ee26aa5` — Kotlin JSON array parsing test
- `353b351` — remove stale exporter fallback
- `811a0e8` — clarify all-symbol export and prepare page directory
- `052859d` — rename exported data from `dynsymSymbols` to `symbols`, bump bundle schema
- `bc51bc2` — report omitted records
- `33efe2c` — include omitted counts in bundle
- `81bb4a0` — correct the native `.dynsym` summary field references


GitHub caveat: path-filtered workflows are skipped when all changed paths match `docs/**`, but GitHub notes that checks associated with a skipped workflow can remain pending. If branch protection later requires this exact workflow on a pull request, use a small always-running lightweight check workflow (or adjust required checks) rather than assuming a skipped build is a successful check. See the [GitHub path-filter documentation](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#onpushpull_requestpull_request_targetpaths-paths-ignore).



## Semantic function candidate recovery — first implementation (2026-12-21)

### Problem addressed

The 1.21.111.1 test bundle showed that most recovered virtual slots still had generic `vslot_N` labels. The previous owner map also kept only the first class/slot association for each implementation address. That can mislabel shared base-class implementations as though they belonged uniquely to whichever class happened to be scanned first.

### Changes made

Files:
- `rust/mcpe_ghidra_rust/src/rtti_vtables.rs`
- `rust/mcpe_ghidra_rust/src/ghidra_engine.rs`
- `rust/mcpe_ghidra_rust/src/inspector.rs`

1. **Preserve all method-owner associations.** Added `method_owner_candidates`, mapping an implementation address to every distinct (class, vtable-slot) association found in primary class vtables. The legacy `method_owner_hints` map is now populated only for addresses with exactly one association.
2. **Stop inventing a unique owner for shared implementations.** `resolve_callee_display_name` now returns a neutral `shared_vtable_impl_<address>` label when one implementation is referenced by multiple class/slot associations, rather than silently selecting the first class.
3. **Export structured virtual-function candidate records in each vtable slot.** Slot entries now include:
   - `name`: the ELF demangled name when present, otherwise a clearly provisional `Class::vslot_N` label;
   - `class`, `address_hex`, and `file_offset_hex`;
   - `return_type: null` until the decompiler/type analysis proves it;
   - `confidence` and `status` to distinguish symbol-backed names from unverified slot candidates;
   - `evidence` such as RTTI class association and vtable slot membership;
   - `other_vtable_associations` to expose shared implementations.

Example shape for a stripped slot (illustrative structure, not a claim that this exact method exists):

```json
{
  "name": "Player::vslot_7",
  "class": "Player",
  "address_hex": "0x12345678",
  "file_offset_hex": "0x12345678",
  "return_type": null,
  "confidence": "unverified",
  "status": "candidate",
  "evidence": [
    "RTTI class association",
    "vtable slot membership"
  ],
  "other_vtable_associations": 0
}
```

4. **Regression tests.** Added tests proving that a shared implementation retains both class associations and that pure-virtual/null targets are excluded from concrete function candidates.

### What this does and does not solve

This is a safer and more useful semantic-candidate foundation, not a complete recovery of source-level method names. It prevents false unique class ownership and makes the evidence visible to downstream tooling. It does not yet infer names such as `Player::getHealth()` from stripped machine code, and it deliberately does not guess return types.

The next actual semantic-recovery stage must analyze function bodies and relationships: identify read-only versus write field accesses, infer return/argument types from data flow and P-code, associate field offsets with domain concepts using corroborating call sites/strings/writers/readers, then rank name candidates. Candidate names must remain provisional until independent evidence agrees. The current ARM64 scanner is heuristic, so its `this_offsets` alone are not sufficient to label a field as health, position, or another game concept.

### Validation state

- Regression tests were committed in `6ab916ba34545ae21a717d76a821d5c9152c4da4`.
- Candidate export and multi-owner handling are committed on `audit/fix-analysis-confidence`.
- The semantic-change CI runs were still in progress when this section was written. Do not mark this feature as build-verified until the newest run completes successfully.
- The previous export-only commit's CI run #40 completed successfully; that does not validate these newer semantic changes.

## Semantic analysis research and first P-code improvement (2026-12-21)

### Cross-project research

The approach is based on techniques used in established reverse-engineering tools:

- **Ghidra built-in C++ class recovery:** Ghidra's `RecoveredClassHelper` tracks vtable references together with P-code LOAD/STORE evidence to associate constructors, destructors and member operations with class structures. It also retains multiple class associations for a function when appropriate. This supports combining RTTI/vtable evidence with receiver-relative memory accesses instead of assigning semantic names from a vtable slot alone. See the [Ghidra source](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Decompiler/ghidra_scripts/classrecovery/RecoveredClassHelper.java).
- **Binary Ninja MLIL:** MLIL lifts registers into variables, associates types with variables/call sites, propagates constants and exposes data-flow APIs. This is a useful design reference for a future path-sensitive analysis layer, not a dependency recommendation for the Android build. See [Binary Ninja MLIL documentation](https://docs.binary.ninja/dev/bnil-mlil.html).
- **DDisasm:** DDisasm combines multiple analyses and heuristics to infer code locations, symbols and function boundaries, then records the result in GTIRB. The general lesson is to combine independent evidence instead of trusting a single pattern. Its published evaluation is primarily about x86-64 binary rewriting, so it is not evidence that it will directly solve Bedrock ARM64 semantic naming. See [USENIX Security 2020 paper](https://www.usenix.org/conference/usenixsecurity20/presentation/flores-montoya) and [GrammaTech overview](https://www.grammatech.com/open-source-software/ddisasm/).
- **RetDec:** RetDec documents RTTI/vtable-based C++ hierarchy reconstruction and high-level type/function reconstruction across multiple architectures, including AArch64. This supports keeping class hierarchy recovery, function identification and type inference as separate but connected layers. See [RetDec](https://github.com/avast/retdec).

### What the current pinned dependency already provides

The repository pins Reverse++ at `d4feea56f7c7d6202d51b481f1bf7b5b35881363`. At that revision, its public `Program::pcode_range(address, byte_length)` returns instruction-by-instruction P-code with operation codes, input/output varnodes and memory-space information. The project previously used `Program::pcode` for only up to 64 instructions as a debug preview. This left most of longer functions unanalyzed by the P-code layer even though the decompiler was already present.

### First implementation — receiver-relative memory evidence

Commit: `4c9bf284c91bcffadc1a43c9d7045078a96446a1`

In `ghidra_engine.rs`:

- P-code analysis now attempts the complete bounded estimated function range using `Program::pcode_range`, with the old short preview retained as a fallback.
- For AArch64 entries that have a member-function/class hint, the initial `x0` register is treated as a *receiver hypothesis*. Simple pointer arithmetic and copies propagate receiver-relative provenance.
- P-code RAM LOAD and STORE operations record field-offset candidates separately, including read/write counts, access widths and sample instruction sites.
- A loaded receiver field that reaches a P-code RETURN through simple copies/casts can be reported as a direct-field-return *shape candidate*.
- Branches and calls invalidate volatile register provenance. Callee-saved receiver aliases are retained conservatively.
- Three synthetic P-code tests cover a field-read/return pattern, a field write, and alias invalidation after a conditional branch.
- The output explicitly reports whether the full estimated range was analyzed or whether the short-preview fallback was used.

### Limitations — do not overstate this

This is **not** a full CFG/SSA or path-sensitive memory analysis. It linearly processes translated instructions and cannot reliably merge branch paths. The current receiver assumption applies only to AArch64 member-context candidates; non-member functions and ARM32 do not receive this new receiver-relative pass. A field offset is not a field name or a proven C++ type. A method-shape label is not a recovered source-level name. Optimized code, pointer aliasing, virtual dispatch, thunks, multiple inheritance adjustments and inlined methods need stronger analysis.

No claim is made that this change identifies `Player::getHealth()`. It creates more useful evidence for a later ranking/classification phase.

### Next technical stages

1. Use real CFG/SSA or Ghidra P-code data-flow results to merge facts across basic blocks instead of linearly carrying register state.
2. Recover constructor/destructor functions by tracing vtable-address stores and class-specific initialization patterns; correlate them with RTTI base-subobject offsets.
3. Build a build-specific field catalogue from repeated receiver-relative loads/stores across methods and class constructors. Keep offsets, widths, access sites and confidence separate from inferred field labels.
4. Rank method candidates using multiple independent features: returned-field patterns, writes, call graph neighbourhood, referenced strings/constants, vtable role, and cross-version function similarity. Do not assign a semantic name from any one feature.
5. Add manually verified ground-truth functions and fields from the exact 1.21.111.1 library; measure precision and false positives before claiming an improvement factor.
6. Evaluate external tools as offline validation aids only. Do not make DDisasm, Binary Ninja or RetDec runtime dependencies for the Android app without a separate portability, licensing and memory assessment.



## RTTI-aware receiver access classification — second P-code pass (2026-12-21)

### Motivation from the 1.21.111.1 bundle review

The latest user-provided 2.1.0 bundle was reviewed in the conversation. The packet-method sample reported 269 single-field-read candidates out of 355 analysed methods, and all 269 reported receiver offset `0`; that pattern is a warning that primary-vtable-pointer reads are being counted as ordinary object fields. The bundle itself is not currently attached to this conversation's file context, so those figures are carried forward from the prior review rather than independently re-parsed in this implementation turn.

### Code change

Commit: `8945c0625135dbeb86e8519ffed6632433a8e8c6`

File: `rust/mcpe_ghidra_rust/src/ghidra_engine.rs`

- Added `access_kind` and `layout_evidence` to each receiver-relative access record. Raw access counts, widths and instruction sites remain available.
- Derives plausible vptr offsets from the recovered RTTI/vtable records for the function's candidate owner class(es).
- A primary-vtable-supported offset-zero access is labelled `vptr_candidate`, not a field.
- Secondary-vtable offsets are labelled `possible_secondary_vptr_candidate`, because the function's incoming `this` may already have been adjusted to a base subobject.
- Shared implementations only use offsets supported by every candidate owner class. The code does not select one owner's layout arbitrarily.
- Offset zero without matching RTTI/vtable layout is kept as `ambiguous_vptr_or_field`; it is not promoted to a field.
- Method-shape inference now uses only records with `access_kind = field_candidate`. Vptr and ambiguous accesses remain visible in JSON but cannot create fake getter/setter candidates.
- Added synthetic regression tests for primary vptr exclusion, unknown offset-zero ambiguity, secondary-vptr handling, and conservative shared-owner layout intersection. Existing field-read/write and branch-barrier tests remain.

### Interpretation and remaining limitations

This change addresses the specific failure mode exposed by the bundle, but it does not prove that every remaining non-zero access is a source-level member field. It also does not identify a field as health, position, velocity, inventory, or any other semantic concept. Secondary-vptr classification is deliberately provisional. The P-code pass still decodes a bounded estimated function range linearly, assumes AArch64 `x0` is the receiver when class/member context exists, and does not perform path-sensitive CFG/SSA analysis.

The next stage is to aggregate the surviving field candidates across independently associated methods and constructors, while retaining per-method provenance and coverage counts. Any class-level field catalogue must state which methods were actually analysed; packet-only methods must not be presented as a complete `Player` or `Actor` layout. A genuine Player/Mob/Actor analysis and a fresh 1.21.111.1 bundle are still required before measuring precision or claiming improvement.


## Class-aware field aggregation and focused entity analysis (2026-12-21)

### Implementation commits

- `c6608c15d2edc659b8be0727001b7f2d2f86a21e` — expose all RTTI class associations on decompiled function records.
- `39c7de6b5a33c3a38ef77e9bcfbd7297b2dd42f2` — add a bounded Player/Mob/Actor analysis pass and class-level field candidate aggregation.
- `40cb482772d6e7701db713bf1b59dd6f0ea48d46` — add aggregation regression coverage and deduplication check.

### Player/Mob/Actor focused pass

In `bedrock_121111.rs`, the modern analysis now additionally selects up to 48 unique concrete virtual method implementations per exact `Actor`, `Mob`, and `Player` class, with a combined cap of 144 successful decompilations. The first two destructor slots are skipped. Existing entity subsystem methods are reused when they have already been analysed. The report includes per-class candidate counts, analysed method counts, the cap, and whether the sample was truncated.

This is an intentional on-device budget, not full vtable coverage. Functions are associated with every RTTI class/slot candidate returned by the owner database, rather than inventing one unique owner for shared implementations.

### Cross-function field candidate aggregation

- `GhidraDecompiledFunction` now exports `class_associations`, preserving all recovered class-owner candidates for the body.
- A new `class_field_candidates` report section combines only `field_candidate` records across report decompilations.
- Aggregation is keyed by class and byte offset, deduplicates the same function address/offset if it appears in multiple report sections, and combines read/write counts and widths.
- Each aggregate reports the number of distinct methods that observed the offset, the total number of method bodies analysed for that class in this report, and sample method names.
- Status remains `candidate`; confidence can only rise to `medium` after observations from at least three distinct function bodies. No source-level field names or C++ types are fabricated.
- Vptr and ambiguous offset-zero records are not included in this class field catalogue.

### Scope and validation caveats

The new focus pass covers the exact short class names `Actor`, `Mob`, and `Player` when their primary RTTI vtables are recovered. It selects candidates in vtable slot order and may be truncated by its explicit per-class/combined caps. The aggregate's `analysis_scope` is `decompiled_methods_only_not_complete_class_layout`; its denominator is the number of function bodies represented in the current report, not every function in the binary.

This is the first class-aware candidate catalogue, not a finished semantic database. It cannot yet identify `Player::getHealth()` or prove that a particular offset is health. The next work is to improve the function sample (constructors, non-virtual methods, call references and additional vtable slots), build better CFG/SSA provenance, then validate candidates against a fresh bundle generated by the updated APK and compare precision/recall. The prior 2.1.0 bundle metrics should not be treated as results from these new code changes.


### Follow-up test fix and CI rerun

- Commit `5429acfde641e1a5c39d05d30f46c0f2ce474e38` fixes the aggregation test module imports identified by CI run #50. The failed run was a Rust test-module name-resolution issue: the helper needed to import `GhidraDecompiledFunction` and `aggregate_class_field_candidates` from their parent modules.
- CI run #51 for the corrected code commit is [here](https://github.com/Alextheplayer919/Mcpe-translation-layer/actions/runs/50896345609).
- Rechecked 2026-12-22: run #51 completed successfully, including Android ABI cross-compilation, Kotlin tests and APK assembly/upload. The code at `5429acfde641e1a5c39d05d30f46c0f2ce474e38` is build-verified.
- The current branch head `865bae701d5c8886db554865eeb37c85f5f2cefd` is a docs-only commit. The workflow ignores `docs/**`, so no run exists for that head; the compiled code is unchanged from the verified `5429acf` commit.

## Documentation audit (2026-12-22)

This pass checked the handoff/README claims against the current branch and the GitHub API. It did not run the Rust or Android builds locally and did not use a real Bedrock library.

### Verified

- README build identity matches code: app `versionName = "2.0.0"`, `versionCode = 5`, ABIs `arm64-v8a`/`armeabi-v7a`/`x86_64`; 0.15.10 protocol `84` and 1.21.111 protocol `844` match `Mcpe01510ProtocolKnowledge.kt` and `Bedrock121111BundleExporter.kt`.
- Bundle file lists match the exporters: seven `00..06` files for 0.15.10 and eight `00..07` files for 1.21.111.
- Secondary vtables are retained in `RttiVtableDatabase::all_vtables`, counted separately, and exported by `inspector.rs` with an `is_secondary` field.
- Registry classification no longer defaults unknown identifiers to blocks, vote classification requires at least two votes and a unique winner, and the biome suffix is `_wastes`.
- Stream-helper fingerprinting returns `Unknown` when instruction evidence is absent.
- `class_associations` and per-method `field_accesses` reach `02_protocol_and_packets.json` because whole packet objects are written.

### Gaps found

- `class_field_candidates` and `entity_focus_class_coverage` were serialized in the Rust report but not referenced by `Bedrock121111BundleExporter.kt`. Fixed in the follow-up below.
- `method_owner_candidates` is built from `primary_vtables_by_class` only (`rtti_vtables.rs`, step 5). Secondary vtables are preserved and exported, but their slots do not contribute class-owner candidates, so a function reachable only through a secondary base subobject will not gain that owner association.
- There was no synthetic multiple-inheritance fixture asserting secondary vtables survive `RttiVtableDatabase::recover`. Added in the follow-up below.
- `rust/mcpe_ghidra_rust/Cargo.lock` is gitignored. The crate is an application/cdylib with a git dependency, so floating transitive versions make builds non-reproducible. Committing the lockfile is recommended.
- The inspector session cache still reuses by `so_path` plus file size only (`inspector.rs`, `open_or_reuse_session`). A same-size rebuild would be reused without re-analysis. This remains the previously noted open issue.
- README says every push runs `build-apk.yml`, but the workflow ignores `docs/**` pushes. Minor wording issue.

### Still unvalidated

No finding in this audit was checked against a real supported Bedrock library. Precision/recall of names, boundaries, xrefs, class associations and field candidates remain unmeasured.

## Export and secondary-vtable follow-up (2026-12-22)

### Changes

- `05_entities_and_movement.json` now writes `entityFocusClassCoverage`, `classFieldCandidates` and `classFieldCandidatesScope`. The first two come directly from the Rust report, so the exported ZIP no longer drops the class-level candidate catalogue.
- `00_manifest_and_apk.json` now records `classFieldCandidatesCount` and `entityFocusClassCoverageCount` in `binaryAnalysisStats`.
- The synthetic stripped AArch64 fixture now includes a secondary `StartGamePacket` vtable with `offset_to_top = -8`.
- New Rust test `test_secondary_vtable_survives_recovery` asserts that both the primary and secondary tables survive recovery and that `primary_vtables_by_class` still resolves to the offset-zero table.
- README's 1.21.111 `05` description now mentions the candidate receiver-relative class fields.

### Validation state

- Rust unit tests were run locally on 2026-12-22 with `cargo test --lib`: 16 passed, 0 failed, including `test_secondary_vtable_survives_recovery`.
- The Android/Kotlin build was not run locally (no JDK/Gradle/Android SDK in this environment). CI run `51015145523` on `22c82d1` completed successfully, which compiles the exporter.
- The export wiring has no dedicated Kotlin test because `Bedrock121111BundleExporter` requires the JNI native library and a full modern APK/ELF input. The existing Kotlin test covers only the 0.15.10 path; the post-fix `(3)` bundle provides the end-to-end check.
- The `(2)` 1.21.111.1 bundle was used for the pre-fix shape/volume check. The post-fix `(3)` bundle confirms the new arrays end-to-end.

### Still open

- `method_owner_candidates` still derives only from primary tables.
- `rust/mcpe_ghidra_rust/Cargo.lock` is still gitignored.
- Inspector session reuse is still keyed by path and file size.
- No real supported Bedrock library has been used to validate any of this work.

## Review of the provided 0.15.10 7z (2026-12-22)

The workspace contains `mcpe_0.15.10_libminecraftpe_re.7z` (one JSON file). It is a **0.15.10** analysis, not a 1.21.111 archive:

- `protocolSummary.targetMcpeVersionGuess` is `0.15.10.0`, network protocol `84`, RakNet `7`.
- `elfBinary.abi` is `armeabi-v7a`, 32-bit ARM.
- The payload has 65 packets, 2,143 vtables and 49,036 symbols.

### Likely 0.15.10 vtable-group over-read

The legacy `VtableAnalyzer` walks each `_ZTV*` symbol as a single flat vtable. In the Itanium ABI a `_ZTV<Class>` symbol can cover a group containing the primary table and one or more secondary base-subobject tables. Evidence in the JSON is consistent with that group being read as slots:

- 27 slots across the catalogue resolve to `typeinfo for ...` addresses, for example `boost::exception_detail::clone_impl<...>` at slot indices `0`, `7` and `14`. Those indices look like secondary-table headers, not virtual functions.
- `Player`, `Horse`, `LocalPlayer`, `RemotePlayer` and `ServerPlayer` all hit the 256-slot cap.

The current 1.21.111 Rust scanner already walks table groups and keeps secondary tables. The legacy Kotlin analyzer does not. A fix should:

1. Walk each `_ZTV` symbol as a group rather than one table.
2. Detect a table header by a plausible `offset_to_top` plus a resolved `_ZTI` pointer at `+ptrSize`.
3. Emit each table with `offsetToTop` and `isSecondary`.
4. Add a synthetic multi-inheritance fixture to the Kotlin test.

This was not implemented in this pass because the 0.15.10 `.so` is not present and no 1.21.111 analysis archive was available to validate the change. The finding is from the exported JSON only.

## Real 1.21.111.1 bundle check (2026-12-22)

`test-results/mcpe_1.21.111.1_re_bundle (2).7z` contains the eight-file 1.21.111.1 bundle. The manifest identifies `arm64-v8a`, APK version `1.21.111.1` (version code `952111101`), and `libminecraftpe.so` SHA-256 `65b9a43178a8b2cde19b6e000613b1453f8f2ea964b094faaf6e206ef041fed1`.

### Confirmed by the bundle

- `00_manifest_and_apk.json` reports 48,724 recovered vtables: 47,469 primary and 1,226 secondary. All 48,724 were exported. This confirms secondary tables are real and numerous in the target build, not a synthetic edge case.
- `05_entities_and_movement.json` contains 160 entity/movement method bodies with `field_accesses` and `class_associations`, but no `classFieldCandidates` or `entityFocusClassCoverage`. This is the export gap the follow-up fixes.
- Packet method accesses are all `vptr_candidate` (269 of 269, offset zero) and none are `field_candidate`. The vptr filter is doing its job; packet methods alone do not produce semantic field candidates.
- Re-aggregating the bundle's `field_candidate` records with the same keying logic as the Rust report yields 3,599 `(class, offset)` candidate rows across 374 classes. 904 rows are observed in at least three distinct method bodies (the `medium` confidence threshold). `Player` has 33 offsets across 95 analysed methods; `Actor` has 24 across 75.

### Pre-fix vs post-fix

The `(2)` bundle was produced before the exporter change. Its 3,599 figure above is a re-aggregation of per-method records because the class-level array was absent.

The `(3)` bundle was produced by CI run `51015145523` from commit `22c82d1` and contains the new sections directly:

- `00` reports `classFieldCandidatesCount: 3599` and `entityFocusClassCoverageCount: 3`.
- `05` has `entityFocusClassCoverage`, `classFieldCandidates` and `classFieldCandidatesScope`.
- The array has 3,599 rows across 374 classes: 2,695 `low` and 904 `medium`.
- Coverage: `Actor` 75/137 analysed, `Mob` 85/177, `Player` 95/234. All three are `truncated_by_cap: true` with a cap of 48.
- `05` grew from 2,388,390 to 5,042,937 bytes. `06` and the APK SHA-256 are unchanged.

This closes the export-gap finding: the post-fix counts match the pre-fix re-aggregation exactly.

### Corrected symbol-state note (2026-12-22)

The `(3)` bundle reports `isStrippedDynsym = false` with 88,687 dynsym entries. That flag was computed by counting `_ZN*` names, which includes third-party C++ (v8, WebRTC, Cohtml, libc++) and therefore overstates game symbols. A symbol-origin pass over the same bundle classifies 66,210 symbols as third-party, 21,606 as unknown, and **0 as game/Minecraft**. The build is stripped of game symbols; the old flag was wrong. `bedrock_121111.rs` now classifies symbols with `classify_symbol_origin` and will report `isStrippedDynsym = true` on the next bundle.

## Cross-version name proposals (2026-12-22)

### Purpose

The bundle still contains 469,792 vtable slots, of which 424,982 (90.5%) have only synthetic names such as `Player::vslot_2`. The 0.15.10 bundle has demangled names for the same classes. This pass transfers those names into the 1.21.111.1 bundle as **proposals** with explicit evidence and confidence, so the C++ view becomes readable without claiming certainty.

### Implementation

- `rust/mcpe_ghidra_rust/src/name_proposals.rs` (library module, always compiled):
  - `ReferenceNameMap` loads the 0.15.10 `vtables` array and indexes names by `(class, slot)`.
  - Same-class/same-slot transfer is skipped when the modern slot is symbol-backed, pure virtual, or has a zero target.
  - A `slot_count_delta` guard (default 16) rejects classes whose vtable length moved too far.
  - Exact base and alias slots are still transferred when the total delta is large. The current alias map is `Entity` ↔ `Actor`, `Block` ↔ `BlockType`.
  - Slots 0 and 1 only take a name when the reference owner is the class itself (destructors are per-class).
  - Inherited proposals propagate the nearest ancestor name when the class has no same-slot reference.
  - Every proposal carries `evidence`, `confidence`, `name_source`, `reference_symbol`, `slot_count_delta`, `ancestry_chain`, and `other_vtable_associations`.
- `src/bin/name_proposals.rs` is a host-side tool (not shipped in the APK; behind the `name-proposals` feature) that reads the two JSON bundles and writes the full report plus a compact summary.
- `bedrock_121111.rs` now uses `classify_symbol_origin` for `is_stripped_dynsym`.

### Results on `test-results/mcpe_1.21.111.1_re_bundle (3).7z`

| Metric | Value |
|---|---|
| Modern vtable slots | 469,792 |
| Symbol-backed slots | 45,877 (9.77%) |
| Proposals | 43,983 across 1,392 classes |
| Coverage after proposals | 19.13% |
| By source | 26,231 cross-version, 17,752 inherited |
| By confidence | 424 high, 9,188 medium, 34,371 low |
| Symbol origins | 66,210 third-party, 21,606 unknown, 0 game |
| Slot targets with any symbol | 29,975 (6.38%) |
| Slot targets with a game symbol | 0 (0.00%) |

Top classes by proposal count: `ServerPlayer` 248, `RemotePlayer` 247, `LocalPlayer` 246, `SimulatedPlayer` 246, `Player` 236, `LavaSlime` 180, `CaveSpider` 178, `Witch` 177, `Blaze` 176, `HumanoidMonster` 176.

### Representative names

- `Player` slot 2 → `Entity::_postInit()`, slot 3 → `Entity::reset()`, slot 5 → `Player::remove()`, slot 6 → `Entity::setPos(Vec3 const&)`, slot 7 → `Entity::getPos() const`.
- `Mob` slots 0/1 → `Mob::~Mob()`, slot 2 → `Entity::_postInit()`, slot 3 → `Entity::reset()`.
- `CarrotBlock` slot 1 → `CarrotBlock::~CarrotBlock()`, slot 2 → `CropBlock::tick(BlockSource&, BlockPos const&, Random&)`.
- `MovePlayerPacket` slot 4 → `MovePlayerPacket::read(RakNet::BitStream*)`, slot 5 → `MovePlayerPacket::handle(RakNet::RakNetGUID const&, NetEventCallback*) const`.

These are proposals, not applied renames. The bundle still stores `current_name`; a later pass can apply the proposals or expose them in the Inspector.

### Caveats

- Slot order can drift when the vtable grows. High confidence is only for exact slot counts or the stable prefix; low confidence is the default for large-delta classes.
- `Actor` and `Packet` have no 0.15.10 vtable in the reference, so their base classes do not get same-slot names. Their derived classes do.
- The pass does not recover return types, parameter types beyond the demangled 0.15.10 signature, field names, or cereal codecs.
- The 0.15.10 names reflect the old ABI; signatures can be stale even when the slot is right.

### Artifacts

- `test-results/names_proposed_summary.json` — counts, top classes, and samples.
- `test-results/names_proposed_sample.json` — first 300 proposals plus all rows for `Player`, `Mob`, `Animal`, `CarrotBlock`, `MovePlayerPacket`, `LoginPacket`, `Level`.
- `test-results/names_proposed.json.gz` — full 43,983-row report (1.7 MB compressed).
- The uncompressed `test-results/names_proposed.json` is generated locally and not tracked.

Reproduce:

```bash
cargo build --release --features name-proposals --bin name_proposals
target/release/name_proposals \
  --reference /path/to/mcpe_0.15.10_libminecraftpe_re.json \
  --modern /path/to/06_vtables_and_symbols.json \
  --out names_proposed.json \
  --summary-out names_proposed_summary.json
```

### Next readability work

1. Apply the proposals to `RecoveredVtableSlot.current_name` or expose a `proposed_name` field in the Inspector.
2. Recover return/parameter types from the 0.15.10 signatures and mark stale signatures.
3. Decompile secondary-only vtable targets; 5,476 addresses currently have no body.
4. Harvest cereal field names and decompile the codecs (600 schemas, 0 codecs in the `(3)` bundle).
5. Deduplicate inherited `class_field_candidates` or flag `own` vs `inherited` so `classFieldCandidatesCount` does not overstate class-specific evidence.
