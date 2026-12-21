# Project handoff: Bedrock native analysis

Last updated: 2026-12-21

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
