# PHASE 1 EVIDENCE REPORT
## Assassin's Creed Origins — x86-64 (AnvilNext 2.0) → ARM64 `arm64-v8a` C++20 AOT Port

| Field | Value |
|---|---|
| Report date | 2026-12-10 |
| Target | `E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe` |
| Target SHA-256 | `6ecbeba0de33daae0f51bd78c695f85988d30326e7e7bcfc0e965871cf0c4b65` |
| Image base | `0x140000000` |
| Size of image | `0x5761000` (91,623,424 bytes) |
| File size | 79,880,192 bytes |
| Entry point RVA | `0x3244DFC` |
| Machine / subsystem | AMD64 / `WINDOWS_GUI` |
| Phase 1 status | **COMPLETE — artifacts verified** |
| Phase 2 status | **NOT STARTED** (gate holds) |

---

## 0. Verdict

Phase 1 static decomposition is complete and internally consistent. All required artifacts exist under `F:\AC-ORIGIN\phase1\`, and the final integrity pass reports:

- **273,567 / 273,567** unwind-valid functions distributed across seven batches
- **0** duplicate functions, **0** missing functions, **0** extra functions
- **11,283,796** instructions, **45,843,608** instruction bytes, **585,391** direct calls
- **857** switch tables, **839** RTTI classes, **1,658** classified imports
- **134 / 134** stub-required import rows exported by the six no-op stub DLLs (**122 / 122** unique symbols)
- **0** batch-integrity errors **0** stub-export gaps

The binary is stripped of source-level information but retains a complete MSVC x64 exception/RTTI image. This is sufficient for deterministic Phase 2 lifting.

---

## 1. Target and Method

### 1.1 Target image facts

| Property | Value |
|---|---|
| Sections | 9 (`.text`, `.rdata`, `.data`, `.pdata`, `.tls`, `.shared`, `.gfids`, `_RDATA`, `.rsrc`) |
| `.text` | RVA `0x1000`, virtual size `0x3491000` |
| `.rdata` | RVA `0x3492000`, virtual size `0x75BC00` |
| `.data` | RVA `0x3BEE000`, virtual size `0x16BCC5C` |
| `.pdata` | RVA `0x52AB000`, virtual size `0x321A00` |
| `.pdata` records | **273,579** × 12 bytes (3,282,948 bytes of records) |
| Exports | 272 |
| Static imports | 552 rows (main executable) + 1,088 rows (co-located DLLs) = **1,640** |
| Delay imports | 10 rows (main executable) + 8 rows (`dbghelp64.dll`) = **18** |
| CFG guard table (`.gfids`) | 0 entries |

The image appears to be a repacked/relaid-out build: a subset of EH tables contains stale absolute addresses from an older `0x0A000000` image base (Section 3.3). The PE headers, `.pdata`, RTTI, and import tables are otherwise internally coherent and were cross-checked against Ghidra.

### 1.2 Method

The pipeline is deterministic and reproducible:

1. **PE / IAT** — `pefile` + LIEF cross-check; four-bucket import classification; C++20 stub generation and export coverage.
2. **Unwind / EH** — direct decoding of `.pdata` `RUNTIME_FUNCTION`, `UNWIND_INFO`, `UNWIND_CODE`, chained unwind, `FuncInfo`, try/catch tables, and handler RVAs into a deduplicated schema-v2 JSON.
3. **RTTI** — MSVC x64 image-relative-RVA variant decoding of `TypeDescriptor`, `CompleteObjectLocator`, `ClassHierarchyDescriptor`, `BaseClassDescriptor`, vtables, and method slots.
4. **CFG / ISA / switches** — Capstone linear sweep over every unwind-valid function; direct-call graph; SCC condensation; SSE/AVX/AVX-512/FMA/AES/x87/atomic tagging; image-base-relative and absolute switch-table recovery; embedded-table exclusion.
5. **Batches** — evidence-scored domain assignment plus SCC-topological `lift_order`, with cross-batch edges recorded.
6. **Validation** — Ghidra 12.2 headless cross-check (no auto-analysis), REA 7.1.0 MCP registration and provider health, and independent Python verifiers.

No game file was modified. All reads were from `E:\Assassins-Creed-Origin-SteamRIP.com`; all writes are under `F:\AC-ORIGIN`.

---

## 2. PE Inventory and IAT Classification

### 2.1 Modules analyzed

Eleven PE images were analyzed (the main executable and ten co-located DLLs). Sizes are bytes; import counts are function rows, including delay imports.

| Module | Role | Size | Imports (static + delay) | `.pdata` records |
|---|---|---:|---:|---:|
| `ACOrigins.exe` | main executable | 79,880,192 | 552 + 10 | 273,579 |
| `GFSDK_Aftermath_Lib.x64.dll` | vendor extension | 116,224 | 75 + 0 | 429 |
| `Tobii.GameIntegration.dll` | vendor extension | 1,853,680 | 173 + 0 | 5,436 |
| `amd_ags_x64.dll` | AMD GPU services | 111,616 | 76 + 0 | 384 |
| `bink2w64.dll` | Bink video | 380,416 | 108 + 0 | 735 |
| `d3dcompiler_47.dll` | shader compiler | 4,488,896 | 198 + 0 | 11,644 |
| `dbdata.dll` | debug database | 533,848 | 92 + 0 | 1,471 |
| `dbghelp64.dll` | debug helper | 1,369,952 | 184 + 8 | 3,477 |
| `gpudatabase_win64.dll` | GPU database | 83,968 | 0 + 0 | 0 |
| `oo2core_4_win64.dll` | Oodle compression | 883,712 | 66 + 0 | 1,349 |
| `uplay_r1_loader64.dll` | Uplay loader | 627,712 | 116 + 0 | 2,299 |
| **Total** | **11 images** | **90,330,216** | **1,640 + 18** | **300,803** |

`steam_api64.dll` is a delay-load dependency of the main executable and is **not co-located** in the game directory. It is covered by a generated stub (Section 2.3). `7za.exe` was excluded from the module inventory as a tool, not a game module.

### 2.2 Four-bucket IAT classification

Every one of the **1,658** import rows is assigned to exactly one bucket:

| Bucket | Import rows | Unique symbols | Modules | Routing decision |
|---|---:|---:|---|---|
| `WIN32_CORE_OS` | 1,480 | 656 | KERNEL32, USER32, GDI32, ADVAPI32, ole32, OLEAUT32, msvcrt, SHELL32, SHLWAPI, PSAPI, SETUPAPI, HID, VERSION, WTSAPI32, XINPUT9_1_0, DINPUT8, CRYPT32, RPCRT4, pdh, oo2core | Phase 3 NDK/Win32 compatibility shim |
| `GRAPHICS_AND_AUDIO` | 44 | 41 | d3d11, d3d9, dxgi, D3DCOMPILER_47, OPENGL32, WINMM, bink2w64, WindowsCodecs | Phase 4 ARM64 DXVK/Vulkan 1.3 + audio backend |
| `ONLINE_AND_PLATFORM` | 114 | 102 | IPHLPAPI, WS2_32, steam_api64, uplay_r1_loader64 | Offline/no-network no-op stubs (Phase 1) |
| `VENDOR_EXTENSIONS` | 20 | 20 | GFSDK_Aftermath_Lib.x64, Tobii.GameIntegration | No-op stubs (Phase 1) |
| **Total** | **1,658** | — | — | — |

Unknown/unresolvable module names deterministically fall back to `WIN32_CORE_OS` with low confidence; every module in this image resolved to a known bucket. `IPHLPAPI` and `WS2_32` are deliberately classified `ONLINE_AND_PLATFORM` and stubbed because the target port is offline.

### 2.3 Stub generation, ABI, and verification

Scope is all **134** stub-required rows across six DLLs (**122** unique symbols):

| Stub DLL | Rows | Exports | DLL SHA-256 (first 16) |
|---|---:|---:|---|
| `GFSDK_Aftermath_Lib.x64.dll` | 6 | 6 | `cd614915e6185694…` |
| `Tobii.GameIntegration.dll` | 14 | 14 | `809faa2707432ec3…` |
| `IPHLPAPI.dll` | 4 | 4 | `e788b33aa23fdd88…` |
| `WS2_32.dll` | 55 | 43 | `d79f58eb030e19b3…` |
| `steam_api64.dll` | 10 | 10 | `7e7cb0ddbf2189f1…` |
| `uplay_r1_loader64.dll` | 45 | 45 | `f7b6681001cc13f8…` |

The row/export difference for `WS2_32.dll` is expected: 55 import rows collapse to 43 unique export names. Twelve names are imported by both `ACOrigins.exe` and `Tobii.GameIntegration.dll`; five are unique to Tobii (`WSAEventSelect`, `WSACreateEvent`, `WSAEnumNetworkEvents`, `WSAResetEvent`, `WSAWaitForMultipleEvents`). Stubs are generated from **all** analyzed modules, not only the executable, which is why the Tobii-only symbols are present.

**ABI.** Each stub is an opaque, no-op C export:

```cpp
extern "C" uintptr_t NAME(uintptr_t = 0, ...) noexcept;
```

All arguments are ignored and the default return is `0`. This is sufficient to satisfy the loader and call sites for Phase 1 bootstrapping; Phase 3/4 replace the online, vendor, graphics, and audio layers with real implementations. The Tobii C++ constructor is exported through a `.def` alias:

```text
??0InfiniteScreenSettings@GameIntegration@Tobii@@QEAA@XZ
```

**Build verification.** CMake + Ninja with MinGW GCC 16.2 builds six static libraries and six DLLs cleanly. Independent PE export parsing confirms **134/134** rows and **122/122** unique symbols, with **0 missing and 0 extra** exports. The build currently targets x86-64 only; ARM64 `arm64-v8a` re-verification is a Phase 2 entry task.

---

## 3. Unwind and Exception Handling

### 3.1 `.pdata` decode

`unwind_tables.json` (127,522,929 bytes, schema v2) contains **273,579** `RUNTIME_FUNCTION`-derived entries and deduplicated tables:

| Metric | Count |
|---|---:|
| `.pdata` records | 273,579 |
| Unwind-valid functions | 273,567 |
| Zero-length records | 10 |
| Corrupt ranges | 2 |
| Chained unwind records | 105,710 |
| Unique `UNWIND_INFO` records | 127,395 |
| Unique `FuncInfo` records | 551 |
| Overlapping ranges | 322 (219 nested, 103 partial) |
| `.pdata` order anomalies | 104 |
| Duplicate ranges | 0 |

The two corrupt ranges are `begin=0x7D0005BA end=0xC0000001` and `begin=0x56B00592 end=0xC0000001`. They are preserved as invalid records and excluded from lifting. The 10 zero-length records are also excluded.

Overlap is normal MSVC split-function/chained-unwind layout, not duplication: 284 overlapping rows are `CHAININFO` fragments (203 with zero local codes) and 38 are non-chained cold fragments nested inside a chained parent. Chain depth reaches 8:

| Chain depth | Records |
|---:|---:|
| 0 | 167,867 |
| 1 | 76,204 |
| 2 | 23,171 |
| 3 | 5,047 |
| 4 | 1,030 |
| 5 | 225 |
| 6 | 29 |
| 7 | 2 |
| 8 | 2 |

Unwind operation census (decoded `UNWIND_CODE`):

| Operation | Count |
|---|---:|
| `UWOP_SAVE_NONVOL` | 285,244 |
| `UWOP_PUSH_NONVOL` | 212,185 |
| `UWOP_ALLOC_SMALL` | 152,626 |
| `UWOP_SAVE_XMM128` | 45,585 |
| `UWOP_ALLOC_LARGE` | 13,585 |
| `UWOP_SET_FPREG` | 157 |

Confidence is high for 273,516 functions, medium for 1, and low for 60. The low-confidence set is explicitly flagged per function and includes the poisoned/corrupt records.

### 3.2 Handler census

| Handler | Records |
|---|---:|
| `__CxxFrameHandler3` (`0x3249560`) | 832 |
| `__GSHandlerCheck` (`0x3244E10`) | 822 |
| `__C_specific_handler` (`0x3248908`) | 88 |
| `__GSHandlerCheck_EH` (`0x3244E8C`) | 67 |
| Unknown handler `0xAC47510` | 2 |
| **Total EH/UHANDLER records** | **1,811** |

Five unique `UNWIND_INFO` records have intact opcodes/operands but corrupted `PrologSize`/`CodeOffset` bytes: `0x3A270C8`, `0x3B63CF8`, `0x3B6BE1C`, `0x3B816DC`, `0x3B9E90C`. They are marked poisoned rather than silently normalized.

### 3.3 C++ exception structures

- **348** try blocks and **348** catches
- **347** catch-all handlers
- **1** typed catch: `.?AVValueTypeMismatch@NameValuePairs@CryptoPP@@` (CryptoPP)
- **2,776** IP-to-state entries; **108** have out-of-image RVAs
- **11** distinct out-of-image catch handlers

Out-of-image handler RVAs cluster in `0x0AC80000`–`0x0AF50000`. Adding `0x0A000000` lands inside the current `.text`, which is consistent with stale absolute addresses left by an external repack/relayout from an older `0x0A000000` image base. They are preserved verbatim and flagged; Phase 2 must resolve or quarantine them before generating EH metadata.

The single typed catch is independently cross-validated by RTTI and Ghidra (Section 7): the `ValueTypeMismatch` type descriptor, its COL, and its vtable all agree.

---

## 4. MSVC RTTI Reconstruction

`rtti_classes.json` (1,881,975 bytes) uses the MSVC x64 image-relative-RVA variant: 32-bit RVAs in `CompleteObjectLocator`, `ClassHierarchyDescriptor`, and `BaseClassDescriptor`; `TypeDescriptor` name at `+16`; vtable COL pointers and method slots as full 64-bit VAs.

| Metric | Count |
|---|---:|
| `CompleteObjectLocator` references / vtables | 889 |
| Unique classes / type descriptors / decorated names | 839 / 839 / 839 |
| Base-class entries | 2,873 |
| Classes with base classes | 839 |
| Classes with attributes | 18 |
| Virtual method slots | 7,019 |
| Method slots mapped to `.pdata` | 3,082 |
| Distinct virtual method RVAs | 2,866 |
| Multiple-inheritance vtables | 106 |
| Classes with multiple vtables | 43 |
| Vtables with duplicate COL targets | 0 |

Method mapping is intentionally conservative: **3,937** slots are not in `.pdata` because MSVC emits tiny leaf thunks, adjustors, and vtable stubs without unwind records (e.g., `xor eax,eax; ret`, `mov edx,[rcx+N]; add rcx,N; jmp …`). They remain valid `.text` targets and are listed for raw lifting. Common shared stub RVAs include `0x2D78550`, `0x2364A10`, and `0x3248424`.

Domain observations from decorated names:

- **664 / 839** class names contain `hk` (Havok): `hknpWorld`, `hknpWorldSnapshot`, `hkReflect`, `hkSerialize`, `hkSignal1/2/3`, `hknpCharacterRigidBody`, `hknpVehiclePerWheelSimulation`, and related MI hierarchies. This is strong evidence for `batch_04_physics_animation`.
- **42 / 839** contain `CryptoPP`: exception hierarchy and crypto glue, consistent with `batch_02_crt_runtime`.
- **0** names contain `Scaleform`/`GFx`. The render frontend batch is therefore driven by `d3d11`/`dxgi`/`d3dcompiler` imports and RIP-relative strings, not RTTI.

The only typed C++ catch in the image is `CryptoPP::NameValuePairs::ValueTypeMismatch`. Its RTTI record has 4 base-class descriptors (`ValueTypeMismatch`, `InvalidArgument`, `Exception`, and the root), vtable RVA `0x37DE2E8`, COL RVA `0x3934E18`, and TD RVA `0x478CDA0`. Ghidra independently resolves the same vtable/COL/TD triple.

---

## 5. CFG, ISA Tags, and Switch Tables

### 5.1 Scan totals

The full scan covered all 273,567 unwind-valid functions in 619 seconds:

| Metric | Count |
|---|---:|
| Functions | 273,567 |
| Instructions | 11,283,796 |
| Instruction bytes | 45,843,608 |
| Direct calls | 585,391 |
| Switch tables | 857 |
| Functions containing switches | 747 |
| Functions with embedded jump tables | 471 |
| Bytes skipped as embedded tables | 34,496 |
| Functions with invalid bytes | 347 |
| Invalid bytes total | 3,298 |

Invalid bytes are retained as per-function evidence (`invalid_bytes` count) and do not stop the sweep.

### 5.2 ISA tags

| Tag | Functions | Instructions |
|---|---:|---:|
| SSE/SIMD | 50,543 | 1,314,886 |
| Atomics | 15,005 | 45,303 |
| x87 | 49 | 192 |
| AVX | 20 | 1,043 |
| FMA | 16 | 171 |
| AES | 3 | — |
| AVX-512 | 0 | 0 |

Tags are evidence for lifting priority and ARM64 lowering strategy, not a claim that every SSE instruction maps one-to-one to NEON. The 20 AVX and 16 FMA functions are flagged for special handling; x87 and atomics are separately flagged because they have no direct ARM64 equivalent.

### 5.3 Switch recovery

The image uses **image-base-relative jump tables**:

```asm
lea  reg, [rip - next_rva]        ; reg = image base
mov  r32, [reg + idx*4 + table_rva]
add  r64, reg
jmp  reg
```

Table dwords are target RVAs (not table-relative). Recovery found:

- **841** `relative_image_i32` tables inside `.text`
- **16** `absolute_qword` tables in `.data` whose entries are full `.text` VAs
- **857** total tables in **747** functions

Representative embedded tables:

| Function RVA | Table RVA | Entries | Note |
|---|---:|---:|---|
| `0x7EF850` | `0x7F4F38` | 768 | first entry `0x7EFECF`; Ghidra-confirmed |
| `0x1707D50` | `0x170AE0C`–`0x170B6AC` | 19 tables | deep switch cluster |
| `0x2F0B657` | `0x2F100C` | 13 | separate embedded table |

Embedded tables live inside `.pdata` function ranges. A second scan pass excludes them using 471 skip ranges (34,496 bytes), with the skip boundary capped so no instruction crosses into a table. Sixteen tables fall outside `.text`; all are `absolute_qword` tables in `.data` and their sampled entries were validated as `.text` VAs. The batch verifier distinguishes these from relative tables, so the final error count is 0.

### 5.4 Call graph and SCCs

- Nodes: 273,567 functions
- Direct-call edges: 409,850
- SCCs: 273,428
- Largest SCC: 26 functions
- Cross-batch call edges: 39,822 (6.8% of 585,391 calls)

The graph is almost entirely acyclic at function granularity; mutual recursion is confined to small SCCs. This makes SCC-topological lifting practical.

---

## 6. Lifting Batches

### 6.1 Batch contents

Batches are domain partitions with per-function SCC-topological ordering (`lift_order` ascending, keyed by `(scc_rank, begin_rva)`).

| Batch | Domain | Functions | JSON bytes | SIMD fns | AVX fns | x87 fns | Atomic fns | Switches |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `batch_01_math_simd` | math/SIMD kernels | 17,964 | 11,587,548 | 17,964 | 15 | 2 | 456 | 125 |
| `batch_02_crt_runtime` | CRT/runtime/memory/crypto | 14 | 12,575 | 2 | 0 | 0 | 1 | 0 |
| `batch_03_engine_core` | engine core fallback | 253,492 | 157,908,364 | 32,142 | 5 | 46 | 14,371 | 714 |
| `batch_04_physics_animation` | Havok physics/collision/animation | 831 | 677,064 | 267 | 0 | 0 | 19 | 8 |
| `batch_05_audio` | audio/video/Bink | 75 | 62,278 | 14 | 0 | 0 | 5 | 1 |
| `batch_06_platform_online_io` | Win32/FS/threads/online | 685 | 614,550 | 104 | 0 | 1 | 145 | 9 |
| `batch_07_d3d11_render_frontend` | D3D11/DXGI/Scaleform/UI | 506 | 383,919 | 50 | 0 | 0 | 8 | 0 |
| **Total** | — | **273,567** | **171,246,298** | **50,543** | **20** | **49** | **15,005** | **857** |

`batch_03_engine_core` holds **92.67%** of functions because the image is stripped and most functions have no strong domain token. This is an explicit fallback, not a claim that those functions are all engine-core code.

### 6.2 Classification method and evidence

Each function is scored from:

- resolved IAT imports used by the function
- RTTI vtable references
- RIP-relative string references
- ISA tag density (SSE/AVX/x87/atomics)

The winning score and matched evidence are stored in `classification_score` and `classification_evidence`; unmatched functions fall back to `batch_03_engine_core`. The manifest records cross-batch edge counts for all 31 non-zero batch pairs. The largest are:

| Edge | Calls |
|---|---:|
| `b1 → b3` | 17,369 |
| `b3 → b1` | 13,621 |
| `b3 → b6` | 2,544 |
| `b6 → b3` | 1,983 |
| `b4 → b3` | 1,710 |
| `b7 → b3` | 1,274 |

### 6.3 Ordering caveat (important for Phase 2)

Batch numbers are a **suggested work order**, not a strict whole-program topological sequence. Each batch is internally SCC-topologically sorted, but cross-batch edges are mutual (`b1↔b3`, `b3↔b6`). Phase 2 must therefore compile the batches as one translation set, or emit `extern` declarations for unresolved cross-batch callees. Do not split SCCs or assume that all callees in a lower-numbered batch are already lifted.

### 6.4 Batch verification

`verify_batches.py` checked every record and the manifest:

```text
errors: 0
totals: {'functions': 273567, 'insns': 11283796, 'insn_bytes': 45843608,
         'calls': 585391, 'switches': 857, 'simd': 1314886,
         'avx': 1043, 'x87': 192, 'atomics': 45303}
normal set: 273567  batch set: 273567  missing: 0  extra: 0
manifest stats: 11283796 585391 857
0x7ef850 -> batch_03_engine_core
0x1707d50 -> batch_03_engine_core
0x2f0b657 -> batch_01_math_simd
```

Every function has `batch`, `lift_order`, `scc_id`, `scc_size`, `scc_rank`, `caller_count`, `callee_count`, and the full per-function lift payload (`calls`, `imports`, `switch_tables`, `strings`, `rtti_refs`, `tags`, `invalid_bytes`). The 16 `absolute_qword` tables are validated as in-image tables with `.text` entry targets.

---

## 7. Ghidra Cross-Check

A Ghidra 12.2 headless project was created with `-noanalysis` to avoid a multi-hour auto-analysis pass. The cross-check script is `F:\AC-ORIGIN\work\ghidra_scripts\PePhase1Check.java`; the full log is `F:\AC-ORIGIN\work\ghidra_import.log`.

| Check | Result |
|---|---|
| Image base | `0x140000000` |
| Language | `x86:LE:64:default` |
| Memory blocks | 10 |
| `.pdata` row 0 | `begin=0x1000 end=0x21D0 unwind=0x3BAE74C` |
| Vtable | `rva=0x37DE2E8` |
| COL | `rva=0x3934E18 self=0x3934E18 signature=0x1 td_rva=0x478CDA0` |
| COL self/pointer/TD checks | `col_ptr_ok=true self_ok=true td_ok=true` |
| TD name | `.?AVValueTypeMismatch@NameValuePairs@CryptoPP@@` |
| Switch table | `0x7F4F38`, first entry `0x7EFECF` |
| Switch decode | `MOV EDX,[R14+RCX*4+0x7F4F38]` / `ADD RDX,R14` / `JMP RDX` |
| External symbols | 562 |

The RTTI check is the strongest cross-validation in Phase 1: the vtable/COL/TD triple resolved by the Python scanner is independently resolved by Ghidra, and the type is the same `ValueTypeMismatch` class that owns the image's only typed catch. The switch check independently confirms the image-base-relative table convention and the first entry of the 768-entry table.

Ghidra imported the PE without auto-analysis, so this is a structural/header cross-check, not a decompiler-level semantic validation. Per-function decompilation checks remain optional during Phase 2.

---

## 8. REA Integration and Environment

| Item | Value |
|---|---|
| REA version | 7.1.0 (`rea-agents`) |
| MCP protocol | 2025-11-25 |
| Catalog | 285 tools / 6 prompts |
| `rea mcp doctor` | healthy |
| Ghidra provider | configured / available, version 12.2 |
| Ghidra path | `F:\AC-ORIGIN\tools\ghidra\ghidra_12.2_PUBLIC` |
| JDK | Temurin 25.0.5.1+2 at `F:\AC-ORIGIN\tools\jdk25\jdk-25.0.5.1+2` |
| OpenCode registration | `C:\Users\sahil\.config\opencode\opencode.json`, state `aligned` |
| REA skill | `C:\Users\sahil\.agents\skills\reverse-engineer-anything`, version 63, 285 tools |
| MCP tools in session | **live** (catalog refreshed without a reload) |
| `STATE_CHECKPOINT.json` | `F:\AC-ORIGIN\STATE_CHECKPOINT.json` |

`rea setup --yes --client opencode` was applied with `GHIDRA_INSTALL_DIR` and `JAVA_HOME` set explicitly so the registration captured JDK 25 rather than the host's unrelated JRE 11. The setup doctor reports `healthy: true` with `environment_healthy: false`; the latter reflects optional IDA/JADX/Kuna providers not being configured, not a Ghidra problem. The Ghidra provider is fully healthy. No session restart was required to load the MCP tools; a future session will load them from `opencode.json` automatically.

---

## 9. Reproducibility

Scripts are under `F:\AC-ORIGIN\phase1\scripts\` and use project-local constants (target path, output paths). Run with the analysis venv:

```powershell
$py = "F:\AC-ORIGIN\tools\.venv\Scripts\python.exe"

# PE / IAT / stub generation
& $py F:\AC-ORIGIN\phase1\scripts\pe_scan.py

# .pdata / unwind / EH
& $py F:\AC-ORIGIN\phase1\scripts\unwind_scan.py

# MSVC RTTI
& $py F:\AC-ORIGIN\phase1\scripts\rtti_scan.py

# CFG / ISA / switches / batches
& $py F:\AC-ORIGIN\phase1\scripts\cfg_scan.py
```

Validation:

```powershell
& $py F:\AC-ORIGIN\work\verify_batches.py
& $py F:\AC-ORIGIN\work\verify_stub_exports.py
& $py F:\AC-ORIGIN\work\make_inventory.py
```

The full CFG scan is the expensive step (~619 s). `cfg_scan.py --sample N` and `--limit N` exist for fast validation runs; the final artifacts were produced by the full run. The Ghidra cross-check log and script are retained under `F:\AC-ORIGIN\work\`.

---

## 10. Known Limitations and Risks

1. **Stripped image / heuristic batches.** 253,492 of 273,567 functions (92.67%) fall back to `batch_03_engine_core`. Batch labels are prioritization evidence, not ground truth.
2. **Indirect and virtual calls are not CFG edges.** The 409,850-edge call graph covers direct calls only. Cross-batch counts undercount virtual dispatch and function-pointer traffic.
3. **Mutual cross-batch edges.** Batch files are internally topological but not globally ordered. Phase 2 must link with externs; do not split SCCs.
4. **Invalid and poisoned unwind records.** 12 of 273,579 records are excluded (10 zero-length, 2 corrupt). Five `UNWIND_INFO` records are poisoned and flagged; their functions need manual reconstruction before reliable unwinding.
5. **Stale out-of-image EH RVAs.** 108 IP-map entries and 11 catch handlers point outside the image (cluster `0x0AC80000`–`0x0AF50000`, consistent with an old `0x0A000000` base). Preserved verbatim; Phase 2 must resolve or quarantine them.
6. **Unmapped virtual methods.** 3,937 of 7,019 slots are not in `.pdata` (leaf thunks/adjustors). They are valid `.text` targets and must be lifted from raw bytes.
7. **No ARM64 build yet.** Stubs were compiled and linked only on x86-64 MinGW GCC 16.2. The `arm64-v8a` ABI, NDK toolchain, and NEON lowering are Phase 2 prerequisites.
8. **Graphics/audio not stubbed.** `GRAPHICS_AND_AUDIO` imports (44 rows) are classified and routed to Phase 4 but intentionally have no Phase 1 stub.
9. **No runtime validation.** No execution, emulation, or behavioral equivalence testing was performed. All conclusions are static.
10. **Ghidra cross-check is structural.** The PE was imported with `-noanalysis`; the check validates headers, `.pdata` row 0, RTTI, and one switch table, not decompiled semantics.

---

## 11. Phase 2 Gate

Phase 1 deliverables are present, hashed, and verified. Phase 2 code lifting may begin **after review sign-off**, with these entry conditions:

1. Freeze the current `phase1\output\` tree (the hashes in Appendix A are the freeze baseline).
2. Start with `batch_01_math_simd.json` (math/SIMD kernels), then `batch_02_crt_runtime.json`, then the `batch_03_engine_core.json` bulk.
3. Emit `extern` declarations for cross-batch and unresolved import callees; preserve `lift_order` within each SCC.
4. Provision Android NDK r27+ and re-verify the C++20 stub ABI on `arm64-v8a` before lifting the first function.
5. Treat poisoned unwind records, out-of-image EH handlers, and unmapped virtual slots as a manual-review queue, not silent gaps.

**Gate decision: PASS with documented limitations.** No Phase 2 lifting has been performed.

---

## Appendix A — Main Artifact Hashes (SHA-256)

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| `output\pe_manifest.json` | 337,954 | `aecd953ec70f9d6e6be07f416275123a99b39a9875c4336c67c7307fca14135a` |
| `output\iat_classification.json` | 957,448 | `0ad8427d4772fe1bd08dd23c012df8e2595ff1255332b0e858aab927192d4f5d` |
| `output\unwind_tables.json` | 127,522,929 | `08185236a590e8911367af77f39fa280fdd4d9439d5d0f86987fbdfc0bff3378` |
| `output\rtti_classes.json` | 1,881,975 | `bc239108d7e603e9424fff537faea2c6df5ef53d8199440501c2fb8f50011d4b` |
| `output\batches\batch_manifest.json` | 6,088 | `2960c8ca0abdea24703519e065d817c4a80910d99485aaa70f858b81eb11e40f` |
| `output\batches\batch_01_math_simd.json` | 11,587,548 | `bbc115754e2a31e338ca4f47a44e1c6aac07a1f85124136594b7de31b755aefd` |
| `output\batches\batch_02_crt_runtime.json` | 12,575 | `6424475d90de3197cd36930715190c2858e68b3d797b010eb5a45568f07c95b5` |
| `output\batches\batch_03_engine_core.json` | 157,908,364 | `361b26bcb4ed50fcf38744936d60031926b0ed73a4e93a2beb352324b8af2317` |
| `output\batches\batch_04_physics_animation.json` | 677,064 | `b39c1f9a3c49b1778ae61b067dd4bb026447256d190aa5cc7a9d1312b7be370d` |
| `output\batches\batch_05_audio.json` | 62,278 | `b0dc58d42b46c11632e0c067f34e62aa5e1407b2bcba50584c355a6492f67dee` |
| `output\batches\batch_06_platform_online_io.json` | 614,550 | `8acd30f9d1000aae72988312de9f98bafa6ca2c4398a4d07397640fa8c4352c6` |
| `output\batches\batch_07_d3d11_render_frontend.json` | 383,919 | `692c796cb036284d2234243b495da02c9d2470d8ddea5ef12438ddd3e97080af` |

A complete inventory of 38 files (outputs, stubs, scripts) with sizes and hashes is at `F:\AC-ORIGIN\phase1\artifact_inventory.json`; those files total 302,136,179 bytes (~288 MiB), and the main JSON artifacts alone are 301,952,692 bytes.

Stub DLL hashes (build outputs, not Phase 1 frozen artifacts):

| DLL | SHA-256 |
|---|---|
| `GFSDK_Aftermath_Lib.x64.dll` | `cd614915e61856945bdb3fcba21785f9fd586005045c23ce65cede0091ab6b41` |
| `Tobii.GameIntegration.dll` | `809faa2707432ec3b1e642cf6f93ee2f781fadf696cec2c6488dcaf1036cf4fe` |
| `IPHLPAPI.dll` | `e788b33aa23fdd88e906902067ac150ca55a4e52066fea77b67a7769ba408898` |
| `WS2_32.dll` | `d79f58eb030e19b389ce9427501672deda0dd70a524639ac0b5d5771c91b20de` |
| `steam_api64.dll` | `7e7cb0ddbf2189f1532270b1ad987d50918365f51e6a6667d566b0c2428ce55d` |
| `uplay_r1_loader64.dll` | `f7b6681001cc13f88a17782a9f1f29645b970e0ca31e5530243f8a6cca200663` |

## Appendix B — File Map

| Path | Purpose |
|---|---|
| `phase1\scripts\pe_scan.py` | PE inventory, IAT classification, C++20 stub generation |
| `phase1\scripts\unwind_scan.py` | `.pdata` / `UNWIND_INFO` / `UNWIND_CODE` / chained unwind / EH decoder |
| `phase1\scripts\rtti_scan.py` | MSVC x64 RTTI, COL, class hierarchy, vtable and method reconstruction |
| `phase1\scripts\cfg_scan.py` | CFG, ISA tags, switch recovery, SCC ordering, batch writer |
| `phase1\scripts\common.py` | Shared PE/RVA/segment helpers |
| `phase1\output\` | Frozen Phase 1 JSON artifacts |
| `phase1\output\batches\` | Seven lifting batches plus manifest |
| `phase1\stubs\` | C++20 no-op stubs, `.def` files, CMakeLists, README |
| `work\stub_build\dist\` | Compiled/linked stub DLLs |
| `work\verify_batches.py` | Batch integrity verifier |
| `work\verify_stub_exports.py` | Stub export coverage verifier |
| `work\make_inventory.py` | Artifact inventory/hash generator |
| `work\ghidra_scripts\PePhase1Check.java` | Ghidra structural cross-check |
| `work\ghidra_import.log` | Ghidra headless output |
| `STATE_CHECKPOINT.json` | Resumable state, verification results, Phase 2 gate |
