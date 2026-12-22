# Static x86-64 → ARM64 Recompilation Field Notes: MSVC, UCRT, D3D11/Vulkan & AnvilNext 2.0

What happens when you try to statically AOT-recompile a stripped, 273,567-function AAA Windows x86-64 game engine into `arm64-v8a` C++20 for Android?

You run straight into every undocumented corner of **MSVC x64 code generation**, the **Windows UCRT & PE loader contract**, **Direct3D 11 / COM ABI assumptions**, **Clang/AArch64 optimizer behavior**, **Android seccomp & GPU driver fragmentation**, and **real-world AAA engine architecture**.

This document is a **public technical reference of what we discovered** across Phases 1–4 of the port (through bring-up checkpoint `split210`). It is written for reverse engineers, static-recompiler authors, compatibility-layer developers, and anyone curious about how modern Windows C++ binaries and AnvilNext 2.0 / Scimitar actually work under the hood.

> **Clean-Room & Copyright Notice:** This repository contains **no game binaries, no proprietary assets, no ripped shaders/media, no cracked loaders, and no generated lifted C++ shards**. All structural layouts, statistics, and ABI findings below are original engineering notes obtained from static analysis and runtime diagnostics.

---

## Table of Contents

1. [Project Architecture & Pipeline](#1-project-architecture--pipeline)
2. [Current Progress & Active Blockers](#2-current-progress--active-blockers)
3. [MSVC x64 Binary Layout, Unwind & ABI Secrets](#3-msvc-x64-binary-layout-unwind--abi-secrets)
   - [3.1 Split Functions & Chained Unwind (`.pdata` / `UNWIND_INFO`)](#31-split-functions--chained-unwind-pdata--unwind_info)
   - [3.2 Frameless `NO_PDATA` Functions & Leaf Thunks](#32-frameless-no_pdata-functions--leaf-thunks)
   - [3.3 Image-Base-Relative Switch Jump Tables](#33-image-base-relative-switch-jump-tables)
   - [3.4 MSVC x64 RTTI Binary Layout](#34-msvc-x64-rtti-binary-layout)
   - [3.5 C++ Exception Handling Metadata & Repack Anomalies](#35-c-exception-handling-metadata--repack-anomalies)
   - [3.6 MS x64 Calling Convention & Shadow Space](#36-ms-x64-calling-convention--shadow-space)
   - [3.7 Static TLS & PE Self-Inspection](#37-static-tls--pe-self-inspection)
   - [3.8 MSVC STL Layouts Observed in the Wild](#38-msvc-stl-layouts-observed-in-the-wild)
4. [Undocumented & Subtle UCRT / Win32 Runtime Quirks](#4-undocumented--subtle-ucrt--win32-runtime-quirks)
5. [Direct3D 11, DXGI, COM & Vulkan 1.3 Translation Lessons](#5-direct3d-11-dxgi-com--vulkan-13-translation-lessons)
   - [5.1 Why Host C++ Vtables Crash Lifted Guest Code](#51-why-host-c-vtables-crash-lifted-guest-code)
   - [5.2 MSVC x64 COM Vtable Slot Layouts](#52-msvc-x64-com-vtable-slot-layouts)
   - [5.3 `D3D11CreateDevice` 10-Argument Stack ABI](#53-d3d11createdevice-10-argument-ms-x64-stack-abi)
   - [5.4 Vulkan 1.3 vs. Real Mobile GPU Drivers](#54-vulkan-13-vs-real-mobile-gpu-drivers)
   - [5.5 Device-Keyed Pipeline Caches & `SPAK` Shader Index](#55-device-keyed-pipeline-caches--spak-shader-index)
   - [5.6 Mobile Tile-GPU & Texture-Compression Tiering](#56-mobile-tile-gpu--texture-compression-tiering)
6. [AnvilNext 2.0 / Scimitar Engine Internals](#6-anvilnext-20--scimitar-engine-internals)
   - [6.1 Static Binary, Call-Graph & ISA Census](#61-static-binary-call-graph--isa-census)
   - [6.2 Middleware Fingerprint](#62-middleware-fingerprint)
   - [6.3 The Two-Level 64 KB Page-Table Allocator](#63-the-two-level-64-kb-page-table-allocator)
   - [6.4 Core Containers & Concurrency Primitives](#64-core-containers--concurrency-primitives)
   - [6.5 Engine Initialization, RTTI Schema & Global Singleton Registry](#65-engine-initialization-rtti-schema--global-singleton-registry)
   - [6.6 CPU Topology, TSC Calibration, `MXCSR` & Crypto Stack](#66-cpu-topology-tsc-calibration-mxcsr--crypto-stack)
   - [6.7 Streaming, Compression & Media Architecture](#67-streaming-compression--media-architecture)
7. [Static AOT Lifter, Clang & AArch64 Engineering Lessons](#7-static-aot-lifter-clang--aarch64-engineering-lessons)
8. [Bring-Up Diagnostic Playbook](#8-bring-up-diagnostic-playbook)
9. [Repository Map](#9-repository-map)

---

## 1. Project Architecture & Pipeline

Rather than interpreting or JIT-translating x86-64 instructions at runtime, this project lifts every unwind-valid PE function ahead-of-time into C++20 and cross-compiles it with Android NDK r27c (Clang 18.0.3) targeting `arm64-v8a` / `android-29`.

```mermaid
flowchart LR
    PE["x86-64 PE Image<br/>(273,579 .pdata records)"] --> P1["Phase 1: Static Analysis<br/>IAT, Unwind/EH, RTTI,<br/>CFG/ISA, Switch Recovery,<br/>SCC Topological Batching"]
    P1 --> P2["Phase 2 / 2.5: AOT Lifter<br/>11.25M insns → 143 C++20 shards<br/>sse2neon + SSE4.2 helpers<br/>5-export lock + 16 KB align"]
    P2 --> P3["Phase 3: Android Backends<br/>io_uring (+ pread64 fallback)<br/>Oodle bridge, XAudio2→AAudio,<br/>Bink→MediaCodec, ASTC/SPAK"]
    P3 --> P4["Phase 4: Vulkan 1.3 & Bring-Up<br/>Host-trampoline COM vtables,<br/>D3D11/DXGI bridge, thin APK,<br/>383 overrides + 43 shims"]
```

| Stage | Status | Concrete Engineering Outcome |
|---|---|---|
| **Phase 1** ([report](phase1/PHASE1_EVIDENCE_REPORT.md)) | Complete | 273,567 / 273,567 unwind-valid functions decomposed into 7 SCC-ordered batches; 857 switch tables recovered; 839 RTTI classes decoded; 1,658 import rows classified across 11 PE images; structural Ghidra 12.2 cross-check verified. |
| **Phase 2 / 2.5** ([report](phase2/PHASE2_EVIDENCE_REPORT.md)) | Complete | 11,245,513 instructions lowered across 450 mnemonics into 143 shards; SSE4.2 `pcmpistri`/`movshdup` lowered; 364 quarantine RVAs trapped loudly; stripped `.so` shrunk from **3.9 GB → 388.7 MB** with exactly **5 exported symbols** and **0 undefined user symbols**. |
| **Phase 3** ([report](phase3/PHASE3_EVIDENCE_REPORT.md)) | Complete | `io_uring` async reader (+ `pread64` fallback), clean-room Oodle decompression bridge, XAudio2 → AAudio COM bridge, Bink → MediaCodec H.265 bridge, tier-scoped ASTC/SPAK asset transcoder and modding overlay. |
| **Phase 4 (`split210`)** ([report](phase4/PHASE4_EVIDENCE_REPORT.md)) | Live bring-up | Thin non-Gradle APK initializes Vulkan swapchain plumbing on real hardware (Snapdragon 8+ Gen 1 / Adreno 730, Android 15), runs past PE mapping, static TLS, security cookies, UCRT startup, worker thread spawning, RTTI/type-schema registration, JudyL/`sparsehash`/pool subsystems, the `0x528BEC0` global singleton lazy-init registry, and `0x2E10410` type-registry finalization (currently paused inside `sub_02DAD570+2292`). **No rendered game frame has been captured yet** — D3D11 `Draw*`/`Dispatch` calls remain deferred no-ops. |

---

## 2. Current Progress & Active Blockers

### What Already Works (Verified on Real ARM64 Hardware)

- **Static decomposition & lifting (Phases 1–2.5):** All 273,567 unwind-valid functions decomposed, lifted to C++20 across 143 shards, compiled with NDK r27c (`armv8-a+crypto`, 16 KB page alignment), and locked to exactly 5 exported symbols (`388.7 MB` stripped; `0` undefined user symbols).
- **Android host & native backends (Phase 3):** Thin non-Gradle APK passes the hardware gate, initializes JNI via `RegisterNatives`, creates a Vulkan surface/swapchain, detects Android `seccomp` blocking `io_uring` and drops cleanly to `pread64`, and links the Oodle, XAudio2 → AAudio, and Bink → MediaCodec bridges.
- **Live engine boot milestones reached (Phase 4, `split1`–`split210`):** With **383** `kRvaOverrides` and **43** `kRvaShims`, lifted guest execution now clears:
  - PE image mapping, section protections, DOS/NT header validation, and static TLS (`gs:[0x58]`)
  - Security cookie / pointer-guard setup and UCRT startup (including delay-loaded `kernel32` API lookups)
  - Worker thread creation and synchronization primitives
  - Custom two-level 64 KB page-table allocator, freelist pools, ring buffers, and RB-tree / recursive-spinlock paths
  - Engine RTTI / type-schema registration, JudyL radix trees, and Google `sparsehash` / `dense_hash_map` tables
  - CPU topology / `GetLogicalProcessorInformation` / TSC calibration, `NO_PDATA` `rdtsc` leaf thunks (`0F 31`), the `0x528BEC0` global singleton lazy-init registry (all split wrappers scanned across the binary — 15 total — and `0x2D7xxxx`–`0x2F8xxxx` singletons patched), and `0x2E10410` / `0x2D781E0` type-registry finalization

### What We Are Currently Stuck On

1. **Immediate boot crash (`split210`):** Execution currently hits `SIGSEGV` (`SEGV_MAPERR`, fault `0x007374616d726f56` / `x0=0x2e7374616d726f56`, ASCII `"Vormats."`) inside `leaf_mem_rd` ← `leaf_dispatch(0x02D783E0)` (atomic refcount release) called from **`sub_02DAD570+2292`**, immediately after clearing `0x02E447C0`, `0x02E1B390` (`rdtsc`), `0x02E11EF0`, `0x02E109F0`, `0x02DCE7D0`, `0x02DCC890`, and `0x02E108F0` (`vt+0x40`) with zero remaining `rsp` leaks on the `0x528BEC0` list.
   - **Call chain at stop point:** `leaf_mem_rd` ← `0x02D783E0` ← `sub_02DAD570+2292` ← `ac_singleton_lazy_init` ← `sub_02D829D0` ← `override_02D82A90` ← `sub_02D829D0` ← `sub_02D826F0` ← `sub_00F17690` ← `sub_00F669A0` ← `sub_0159C1E0` ← `sub_02BF16F0` ← `sub_02BF1ED0` ← `sub_02BF3DF0` ← `sub_03244C90`.
   - **Next diagnostic lead:** Inspect `sub_02DAD570+2292` and the `.pdata` chains of the trace callees (`0x02DE5414`, `0x02DE5A00`, `0x02D7E8C0`, `0x02D7F4F0`, `0x02D7F500`, `0x02D84F40`, `0x02E44BE0`); keep `0x2F58990` (a 5-chunk `.pdata`-split invoked by `0xF18B80` shortly after `0xF17690` returns) on the radar.
2. **Systemic bring-up bottleneck (the `.pdata` split tail):** Because the Phase 2 lifter emitted each `.pdata` `RUNTIME_FUNCTION` record separately, entering any new engine subsystem keeps surfacing more unlabeled cross-chunk fall-throughs (105,710 chained records exist across the binary!). Each missing fall-through leaks stack frames or corrupts nonvolatile registers, occasionally compounded by Clang `-fhalf-no-semantic-interposition` inlining small broken stubs into same-TU callers. Overcoming this cleanly at scale means either continuing targeted overrides through engine init or re-lifting with full `UNW_FLAG_CHAININFO` fragment merging.
3. **No rendered game frame yet (graphics backend deferred):**
   - `Draw`, `DrawIndexed`, `DrawInstanced`, `DrawIndexedInstanced`, and `Dispatch` are still recorded no-ops; `VkPipeline` and descriptor-set translation are not yet implemented.
   - The current backend requests **Vulkan 1.3** (`dynamicRendering`, `synchronization2`), while the Android 15 test tablet's Adreno 730 driver reports **Vulkan `1.1.128`**. Reaching real rendering on that hardware requires either a Vulkan 1.1 renderpass fallback or a Vulkan 1.3-capable driver/device.
4. **Remaining secondary gaps:**
   - **Reactive `NO_PDATA` / mid-function dispatch:** `43,881` raw `ac_dispatch` literals target RVAs absent from the lifted function table and are handled reactively as boot reaches them.
   - **Oodle decompression:** Still a clean-room simplified approximation rather than a bit-exact Kraken/Mermaid/Selkie/Leviathan decoder.
   - **Audio / Video / Surface lifecycle:** XAudio2 voice state and Bink → MediaCodec presentation are simplified; `surfaceDestroyed` rebinds the window pointer without rebuilding the Vulkan swapchain yet.
   - **Pre-window init remaining:** Boot has not yet reached `CreateWindowEx`, `D3D11CreateDevice`, `.forge` archive loading, or `Present()`.

---

## 3. MSVC x64 Binary Layout, Unwind & ABI Secrets

### 3.1 Split Functions & Chained Unwind (`.pdata` / `UNWIND_INFO`)

If you take one lesson away from this entire project, make it this one: **a single `.pdata` `RUNTIME_FUNCTION` entry does NOT represent a whole C++ function under MSVC x64.**

MSVC uses Profile-Guided / Hot-Cold Splitting and shrink-wrapping extensively. A hot prologue, a cold branch, a shared epilogue, or a mid-function register-save block is emitted as its own `RUNTIME_FUNCTION` record whose `UNWIND_INFO` sets `UNW_FLAG_CHAININFO` (`0x4`) pointing back to a parent `RUNTIME_FUNCTION`.

Measured across the main executable's **273,579** `.pdata` records (12 bytes each = 3.28 MB):

| Metric | Count | Why It Matters |
|---|---:|---|
| `.pdata` records | 273,579 | 273,567 unwind-valid |
| Chained unwind records (`UNW_FLAG_CHAININFO`) | **105,710** (~38.6%) | More than 1 in 3 entries is a fragment, not a standalone function |
| Overlapping ranges | **322** | 219 nested + 103 partial (284 are `CHAININFO` fragments; 203 have zero local unwind codes) |
| Zero-length / corrupt ranges | 10 / 2 | Two corrupt entries end at `0xC0000001`; must be quarantined |
| Poisoned `UNWIND_INFO` records | 5 | Valid opcodes, corrupted `PrologSize`/`CodeOffset` bytes |
| `.pdata` sort-order anomalies | 104 | Breaks naive binary-search assumptions unless sanitized |

**Observed chain-depth distribution:**

| Chain depth | Records |
|---:|---:|
| 0 (primary / standalone) | 167,867 |
| 1 | 76,204 |
| 2 | 23,171 |
| 3 | 5,047 |
| 4 | 1,030 |
| 5 | 225 |
| 6 | 29 |
| 7 | 2 |
| 8 | 2 |

**Unwind opcode census (`UNWIND_CODE`):**

| Opcode | Count |
|---|---:|
| `UWOP_SAVE_NONVOL` | 285,244 |
| `UWOP_PUSH_NONVOL` | 212,185 |
| `UWOP_ALLOC_SMALL` | 152,626 |
| `UWOP_SAVE_XMM128` | 45,585 |
| `UWOP_ALLOC_LARGE` | 13,585 |
| `UWOP_SET_FPREG` | 157 |

**Subtle details most decoders miss:**
1. **`RUNTIME_FUNCTION_INDIRECT` (bit 0 of `UnwindData`):** Always mask `UnwindData & ~0x1` before resolving the `UNWIND_INFO` RVA, and guard recursive `UNW_FLAG_CHAININFO` traversal with a visited-RVA set to avoid cycles.
2. **Unlabeled fall-through across chunk boundaries:** When a lifter treats each `RUNTIME_FUNCTION` as a separate C++ function, the end of chunk *N* has no `jmp` instruction — the original CPU simply falls straight into chunk *N+1*. A naive lifter emits `return;` right after `push r15; sub rsp, 0x40;`. The caller resumes with `rsp` leaked downward (`0x28`, `0x30`, `0x40`, `0x50`, `0x110`, `0x7D8`, `0x1050`+ bytes depending on the function!) and later pops completely unrelated stack values into nonvolatile registers (`rbx`, `rdi`, `rsi`, `rbp`, `r12`–`r15`).
3. **Why this produces bizarre crashes far away from the bug:** In one bring-up fault (`split196`), a callee returned with `c.rsp` shifted by `-0x50` bytes; several frames later, a `pop rdi` loaded the integer `0x30` as an object pointer and faulted writing `[0x30 + 0x4F8]`. The crashing function was completely innocent.

---

### 3.2 Frameless `NO_PDATA` Functions & Leaf Thunks

Under the Windows x64 ABI, leaf functions that do not modify `rsp` (or allocate stack / call other functions) do not require a `.pdata` record.

- Out of **7,019** recovered RTTI virtual method slots, **3,937 (~56%)** have **no `.pdata` entry at all**.
- Typical patterns include:
  - Constant returns (`xor eax, eax; ret`, `mov eax, 1; ret`)
  - Address loaders (`lea rax, [rip + disp]; ret`)
  - Multiple-inheritance `this`-pointer adjustors (`add rcx, -N; jmp target`)
  - Indirect forwarding thunks (`mov rcx, [rcx+N]; mov rax, [rcx]; jmp [rax+M]`)
  - Hotpatch-prefixed stubs (`66 90` NOP padding)
  - Direct tail-jumps (`E9 rel32`, `FF 25 [rip+d]` IAT jumps, `FF E0` `jmp rax` register jumps)
  - Timing stubs (`0F 31` `rdtsc; shl rdx, 0x20; or rax, rdx; ret`)
- **Dispatch contract gotcha:** When a runtime thunk interpreter handles a target missing from the lifted function table, it must use a **no-push `dispatch_direct()`** path on tail jumps so the guest stack continues to contain **exactly one** return address (pushed by the original caller). Pushing a synthetic return address on a tail jump breaks every callee that indexes stack arguments at `[rsp + 0x28]`.

---

### 3.3 Image-Base-Relative Switch Jump Tables

Unlike 32-bit x86 (which embeds absolute VA tables) or ELF PIC (which commonly uses table-relative `int32` deltas), MSVC x64 emits **image-base-relative 32-bit RVA tables**:

```asm
lea  reg, [rip - next_rva]           ; reg = __ImageBase (0x140000000)
mov  r32, [reg + idx*4 + table_rva]  ; dword entry is an RVA from __ImageBase
add  r64, reg                        ; target VA = __ImageBase + entry
jmp  reg
```

Key findings:
- **841** `relative_image_i32` jump tables sit **directly inside `.text` function bodies** (consuming **34,496 bytes** across **471** functions — one function alone held **19** switch tables; another had a **768-entry** table).
- **16** additional switch tables live in `.data` as **`absolute_qword`** tables holding full 64-bit `.text` VAs.
- **Why this breaks naive linear sweep:** Disassembling straight through an embedded jump table turns table RVAs into bogus opcodes or phantom traps. Recovery requires a **two-pass scan**: detect the switch pattern, compute table bounds, record capped skip ranges (so no instruction straddles a table start), and re-sweep.
- In Phase 2, **468** switch tables (**14,363** cases) were reconstructed into native C++ `switch` statements.

---

### 3.4 MSVC x64 RTTI Binary Layout

On x64, MSVC uses the **image-relative RVA variant** of RTTI (`signature == 1`) so descriptors stay relocatable in 32 bits even inside a 64-bit address space:

```text
vtable[-1] ──► CompleteObjectLocator (COL)  [full 64-bit VA pointer in vtable]
                  +0x00  uint32_t signature      (1 on x64)
                  +0x04  uint32_t offset         (vtable offset in object)
                  +0x08  uint32_t cdOffset
                  +0x0C  uint32_t pTypeDescriptor      (32-bit RVA!)
                  +0x10  uint32_t pClassDescriptor     (32-bit RVA!)
                  +0x14  uint32_t pSelf                (32-bit RVA == COL RVA)

TypeDescriptor (at image_base + pTypeDescriptor):
                  +0x00  uint64_t pVFTable
                  +0x08  uint64_t spare
                  +0x10  char     name[]               (decorated MSVC symbol)

vtable[0..N] ──► Full 64-bit VAs to virtual method entries (many NO_PDATA!)
```

- Cross-checking `pSelf == col_rva` is a rock-solid false-positive filter.
- Yielded **889** vtables/COLs, **839** unique classes, **2,873** base-class descriptors, **106** multiple-inheritance vtables, and **43** classes with multiple vtables — **0** duplicate COL targets.

---

### 3.5 C++ Exception Handling Metadata & Repack Anomalies

MSVC registers exception/cookie handlers per `UNWIND_INFO` (`UNW_FLAG_EHANDLER` / `UNW_FLAG_UHANDLER`):

| Handler | Records | Purpose |
|---|---:|---|
| `__CxxFrameHandler3` | 832 | C++ `try`/`catch` and stack unwinding |
| `__GSHandlerCheck` | 822 | `/GS` stack-buffer security cookie check |
| `__C_specific_handler` | 88 | Structured Exception Handling (`__try`/`__except`) |
| `__GSHandlerCheck_EH` | 67 | Combined `/GS` + C++ EH |
| Unknown handler | 2 | Flagged and preserved |

Surprising observations from decoding all **551** unique `FuncInfo` records:
- AAA game engines built with MSVC almost never use typed C++ catches: **347 / 348** catch blocks are catch-all (`...`), and **only 1** typed catch exists in the entire 80 MB binary (`CryptoPP::NameValuePairs::ValueTypeMismatch`).
- **Out-of-image EH artifact:** **108** of **2,776** IP-to-state entries and **11** distinct catch handlers point outside the PE image (clustered in `0x0AC80000`–`0x0AF50000`). Adding `0x0A000000` lands squarely inside `.text` — a telltale sign of stale addresses left over from an external repack/relayout relative to an earlier base address.

---

### 3.6 MS x64 Calling Convention & Shadow Space

Every static override or host shim crossing the MS x64 boundary must respect three invariants religiously:

```text
Caller stack on entry to callee:
  [rsp + 0x00]          return address (8 B)   ──► rsp % 16 == 8 on entry
  [rsp + 0x08 .. 0x27]  32-byte home/shadow space (owned by CALLEE!)
  [rsp + 0x28 ..]       stack arguments 5, 6, 7, ...
```

- **Shadow space is actively used as spill storage:** Real MSVC callees routinely store `rbx`, `rbp`, `rsi`, `rdi`, or incoming `rcx..r9` directly into `[rsp + 0x08..0x20]` before pushing anything. Any hand-written C++ override must place its own guest-stack locals at `[rsp + 0x20+]` *after* subtracting its frame size.
- **Stack alignment:** `rsp % 16 == 8` on function entry, so `rsp % 16 == 0` after the prologue's odd number of pushes + `sub rsp, imm`.
- **Nonvolatile registers:** `rbx`, `rbp`, `rdi`, `rsi`, `r12`–`r15`, and `xmm6`–`xmm15` must survive every call. Violating even one turns into delayed corruption 3–5 frames up the stack.

---

### 3.7 Static TLS & PE Self-Inspection

- **Static TLS (`IMAGE_TLS_DIRECTORY`, `DataDir[9]`):** Lifted MSVC code compiles `__declspec(thread)` accesses down to the exact Windows loader sequence:
  ```asm
  mov  rax, gs:[0x58]           ; ThreadLocalStoragePointer array in TEB
  mov  ecx, [__tls_index]       ; module slot assigned by loader
  mov  rax, [rax + rcx*8]       ; module TLS block base
  ; access [rax + tls_offset]
  ```
  On a non-Windows host you must replicate the loader: read `StartAddressOfRawData`, `EndAddressOfRawData`, `AddressOfIndex`, and `SizeOfZeroFill` from `DataDir[9]`, allocate a zero-padded TLS block, copy the raw template bytes, set `__tls_index = 0`, and install a pointer array at `TEB + 0x58`.
- **Self-reading `__ImageBase`:** MSVC CRT startup dereferences offset `0x0` (the DOS `MZ` header and `e_lfanew` → `PE\0\0` signature) to validate its own image headers. Leaving page `0x0` mapped `PROT_NONE` immediately faults CRT boot; it must be copied and mapped `PROT_READ`.

---

### 3.8 MSVC STL Layouts Observed in the Wild

1. **`std::wstring` Small-String Optimization (SSO):**
   | Offset | Size | Field | Meaning |
   |---:|---:|---|---|
   | `+0x00` | 16 B | `_Bx` | Inline buffer of 8 `wchar_t` (7 chars + NUL) **or** heap pointer when `_Myres >= 8` |
   | `+0x10` | 8 B | `_Mysize` | Current length in `wchar_t` |
   | `+0x18` | 8 B | `_Myres` | Capacity (`7` when inline/SSO) |

   **Real failure mode we hit:** A dropped `.pdata`-split fall-through inside `std::wstring::append` skipped buffer growth, leaving `_Myres == 7`. The caller then passed the inline buffer to `MultiByteToWideChar` with a 17-character filename (`"localization.lang"`). Writing past the 16-byte inline buffer overwrote `_Myres` with UTF-16LE `".lan"` (≥ 8), tricking the destructor/reader into dereferencing UTF-16LE `"loca"` (`0x00610063006f006c`) as a heap pointer!
2. **`std::_Sort_unchecked` / `_Guess_median_unchecked` / `std::stable_sort`:** MSVC breaks introsort into multiple chained `.pdata` fragments (pivot median-of-9 helper, insertion sort threshold `<= 40`, partition helper). Missing one fall-through silently skips sorting on arrays larger than 40 elements.

---

## 4. Undocumented & Subtle UCRT / Win32 Runtime Quirks

Every item below caused an actual runtime failure or subtle miscompilation during device bring-up:

| Quirk | What Happens If You Miss It | Fix / Contract |
|---|---|---|
| **UCRT delay-loads `kernel32` APIs by name** | Startup calls `GetProcAddress` for `InitializeCriticalSectionEx` / `AndSpinCount` / `InitializeCriticalSection` via a custom helper. Returning `NULL` or a raw host C++ function pointer crashes CRT init; returning `0` triggers `__scrt_fastfail`. | Return a **dispatchable guest/trampoline pointer** from `GetProcAddress` and return non-zero `BOOL` success in `rax` ([host_misc.cpp](phase2/src/shim/host_misc.cpp), [host_core.cpp](phase2/src/shim/host_core.cpp)). |
| **CRT `calloc` lowers to `HeapAlloc(h, 8, sz)`** | Ignoring `HEAP_ZERO_MEMORY` (`0x8`) returns stale recycled malloc bytes instead of zeroed memory, corrupting pointer tables and refcounts everywhere. | Always `memset(..., 0, sz)` when `dwFlags & 0x8` (and honor `LMEM_ZEROINIT` / `GMEM_ZEROINIT` `0x40`). |
| **Undocumented CRT `memset` register outputs** | Optimized x64 `memset` callers assume volatile registers hold exact post-fill state — not just `rax = dst`. | Set `rax = dst`, `rdx = (uint8_t)val`, `r11 = dst`, advance `rcx` past complete 16-byte blocks, put byte remainder in `r8`, and clear `r9 = 0` (`size > 0x10` path). |
| **UCRT locale sentinels** | `_LocaleUpdate`, `__acrt_copy_locale_data`, and `__acrt_locale_free_time` inspect/free internal locale pointers that may be NULL on the PTD path or point to static `.rdata` sentinels. One frameless helper ends with an atomic `xchg` reset. | Guard NULL `locinfo` and `.rdata` sentinels; support atomic `xchg` in leaf interpreters; fall back to C-locale byte classification where needed. |
| **64 KB `VirtualAlloc` granularity** | Returning 4 KB-aligned `mmap` pointers silently breaks any Windows program or custom allocator that shifts pointers right by 16 (`ptr >> 16`). | Over-allocate by `0x10000`, round up, and `munmap` leading/trailing slack ([host_core.cpp](phase2/src/shim/host_core.cpp)). |
| **Security cookie & pointer encoding** | `__security_cookie` rotation and pointer-guard encode/decode helpers are frequently `NO_PDATA` leaves invoked during CRT startup. | Decode and shim exact cookie stores/rotations and pointer-guard helpers. |
| **`SetThreadName` exception** | MSVC raises an SEH notification exception solely for attached debuggers (`0x406D1388`). Treating it as a fatal C++ throw kills thread startup. | Swallow cleanly as a no-op when no debugger is attached. |
| **Unchecked delay-load SDK context dereference** | Delay-loaded platform SDK callers can dereference `[rax + 0x68]` → vtable slot `[0]`/`[2]` on a `ContextInit` return value *before* checking whether `Init()` returned success. Returning `NULL` immediately faults against page 0 (DOS header). | Return a fake host-allocated context/interface object backed by no-op guest-dispatchable trampolines ([steam_fake_iface.patch.md](phase4/patches/steam_fake_iface.patch.md)). |
| **Win32 crypto/TLS/topology** | `CryptAcquireContextA/W` must write a non-zero dummy `HCRYPTPROV` when `phProv != NULL` and return `1`. `GetSystemInfo` + `GetLogicalProcessorInformation` feed worker-thread and spin-count sizing (`dwNumberOfProcessors` at struct offset `32`, clamped to `32` by the engine). | Populate valid structs and clamp CPU count to host online cores; keep `TlsAlloc`/`FlsAlloc` thread-safe and preserve `Win32` logical suspend flags on thread creation. |
| **Win64 `va_list` & `vsnprintf`** | Win64 passes `va_list` as a flat `char*` over spilled register/stack 8-byte slots — completely incompatible with AAPCS64's struct-based `va_list`. | Walk guest memory in 8-byte slots directly when overriding guest vararg routines. |

---

## 5. Direct3D 11, DXGI, COM & Vulkan 1.3 Translation Lessons

### 5.1 Why Host C++ Vtables Crash Lifted Guest Code

In a static AOT port, lifted guest code calls COM methods indirectly through `ac_dispatch(c, vtable[slot])`. You **cannot** populate a guest-visible COM vtable with ARM64 C++ function pointers: `ac_dispatch` expects a guest RVA or a recognized synthetic token, not a native host PC.

Our solution uses a **synthetic host-trampoline registry** (`kHostTrampBase = 0x200000000`, 1,024 slots in [phase2/src/runtime/runtime.cpp](phase2/src/runtime/runtime.cpp)):

```mermaid
sequenceDiagram
    participant G as Lifted Guest Code
    participant D as ac_dispatch()
    participant R as Host Tramp Registry<br/>(0x200000000..+1024)
    participant H as Vulkan / XAudio2 C++ Handler

    G->>G: Load vtbl = *(obj), fn = vtbl[slot]
    G->>G: push64(c, guest_ret_rva)
    G->>D: ac_dispatch(c, fn)
    D->>R: Matches kHostTrampBase range?
    R->>H: Invoke handler(CPUContext& c)
    H->>H: Read rcx..r9 & stack args via MS x64 ABI<br/>Write HRESULT to c.rax
    D->>D: Pop guest_ret_rva (matches ac_import_dispatch)
    D-->>G: Resume caller
```

- Guest COM objects live directly on the host heap (host addresses pass through `xlate()` untouched).
- Guest vtables are raw `uint64_t[]` arrays populated by `ac_host_tramp_alloc(&handler)`.
- `QueryInterface` (slot `0`) returns the object for `IUnknown` and its primary IID, and `E_NOINTERFACE` (`0x80004002`) for everything else.

### 5.2 MSVC x64 COM Vtable Slot Layouts

Implemented in [phase4/src/gfx/vk_backend.hpp](phase4/src/gfx/vk_backend.hpp):

| Interface | Total Slots | Notable Indices (0-based) |
|---|---:|---|
| `ID3D11DeviceChild` | 7 | `IUnknown` (`0..2`), `GetDevice` (`3`), private data (`4..6`) |
| `ID3D11Device` | 40 | `CreateBuffer` (`3`), `CreateTexture2D` (`5`), `CreateSRV`/`UAV`/`RTV`/`DSV` (`7..10`), shaders (`12..18`), states (`20..23`), `CheckFormatSupport` (`29`), `CheckFeatureSupport` (`33`), `GetDeviceRemovedReason` (`37`) |
| `ID3D11DeviceContext` | 134 | `VSSetConstantBuffers` (`7`), `PSSetShaderResources` (`8`), `PSSetShader` (`9`), `VSSetShader` (`11`), `DrawIndexed` (`12`), `Draw` (`13`), `Map`/`Unmap` (`14..15`), `DrawIndexedInstanced` (`20`), `OMSetRenderTargets` (`33`), `Dispatch` (`41`), `RSSetViewports` (`44`), `CopySubresourceRegion` (`46`), `UpdateSubresource` (`48`), clears (`50..53`) |
| `IDXGISwapChain(+1)` | 36 | `GetDevice` (`6`), `Present` (`7`), `GetBuffer` (`8`), `ResizeBuffers` (`12`), `GetDesc1` (`17`), `Present1` (`21`) |
| `IDXGIFactory1` | 14 | `EnumAdapters` (`7`), `CreateSwapChain` (`10`), `EnumAdapters1` (`12`), `IsCurrent` (`13`) |

### 5.3 `D3D11CreateDevice` 10-Argument MS x64 Stack ABI

If your generic import trampoline only marshals the first 8 arguments into `a[0..7]`, `D3D11CreateDevice` silently drops its three output pointers! On MS x64, read arguments 7–9 directly from the guest stack (after return address + 32-byte shadow space):

```text
rcx       = pAdapter            (arg 0)
rdx       = DriverType          (arg 1)
r8        = Software            (arg 2)
r9        = Flags               (arg 3)
[rsp+0x28]= pFeatureLevels      (arg 4)
[rsp+0x30]= FeatureLevels       (arg 5)
[rsp+0x38]= SDKVersion          (arg 6)
[rsp+0x40]= ppDevice            (arg 7)  ← write guest device object
[rsp+0x48]= pFeatureLevel       (arg 8)  ← write 0xB000 (D3D_FEATURE_LEVEL_11_0)
[rsp+0x50]= ppImmediateContext  (arg 9)  ← write guest context object
```

### 5.4 Vulkan 1.3 vs. Real Mobile GPU Drivers

**Lesson:** Android OS version does **not** guarantee Vulkan 1.3 driver support. In our live test environment (Snapdragon 8+ Gen 1 / Adreno 730 on Android 15), the GPU driver reports **Vulkan `1.1.128`**. Because the backend requests Vulkan `1.3` features (`dynamicRendering`, `synchronization2`), drivers lacking 1.3 must fail gracefully and disable the GPU path cleanly rather than aborting — or else provide a Vulkan 1.1 renderpass fallback.

### 5.5 Device-Keyed Pipeline Caches & `SPAK` Shader Index

- **Pipeline cache isolation:** Caching `VkPipelineCache` under `<asset_root>/shader_cache/<pipelineCacheUUID>.bin` guarantees a cache produced on one GPU/driver revision is never blindly loaded on another.
- **Shader lookup (`SPAK`):** Rather than shipping a runtime DXBC→SPIR-V compiler inside the APK, the backend hashes incoming DXBC blobs with **FNV-1a 64-bit** and looks them up in a flat `shaders.pack` index (32-byte header: magic `'SPAK'`, version, count, `index_off`, `data_off`; 28-byte entries mapping `dxbc_hash` → SPIR-V offset/length/stage), falling back to a minimal valid SPIR-V module during early boot if a hash is uncached.

### 5.6 Mobile Tile-GPU & Texture-Compression Tiering

Desktop BCn textures and unbounded render targets exceed mobile RAM/bandwidth budgets quickly. The backend mirrors a 3-tier console-locked profile table ([vk_backend.hpp](phase4/src/gfx/vk_backend.hpp), [hardware_gate.cpp](phase2/src/android_host/hardware_gate.cpp)):

| Profile | Target Tier | Render Res / Target FPS | RAM Ceiling | Shadows / AO | ASTC / Tile-GPU Strategy |
|---|---|---|---:|---|---|
| **Profile A** | Adreno (12 GB floor) | 1600×900 @ 40 FPS | 7.2 GB | 4 cascades, AO on | ASTC `4×4`, full mips |
| **Profile B** | Mali (8 GB floor) | 1280×720 @ 30 FPS | 4.6 GB | 4 cascades, AO off | ASTC `6×6`, `LOAD/STORE = DONT_CARE` |
| **Profile C** | Mali (6 GB floor) | 1280×720 @ 30 FPS | 3.2 GB | 2 cascades, AO off | ASTC `6×6`, mip 0/1 stripped, `DONT_CARE` |

**Deferred work (honest note):** The Vulkan backend creates real instances, swapchains, frames-in-flight sync primitives, shader modules, host-visible coherent buffers, and ASTC uploads with dynamic-rendering clears — **but** `Draw`, `DrawIndexed`, `DrawInstanced`, `DrawIndexedInstanced`, and `Dispatch` are currently recorded no-ops pending full `VkPipeline` / descriptor-set translation.

---

## 6. AnvilNext 2.0 / Scimitar Engine Internals

### 6.1 Static Binary, Call-Graph & ISA Census

From the full Phase 1 sweep over all **273,567** unwind-valid functions (**619 s** runtime):

| Metric | Value | Note |
|---|---:|---|
| Instructions | 11,283,796 | 45,843,608 instruction bytes |
| Direct calls | 585,391 | 409,850 unique direct-call edges |
| SCCs | 273,428 | Largest SCC is only **26** functions — nearly acyclic! |
| Cross-batch direct calls | 39,822 (6.8%) | Mutual edges (`b1 ↔ b3`, `b3 ↔ b6`) require joint linking |
| Invalid-byte functions | 347 | 3,298 bytes total; isolated as loud quarantine traps |
| Raw `ac_dispatch` literals absent from func table | 43,881 | Mostly mid-function split chunks / frameless leaves |

**ISA distribution:**

| ISA Feature | Functions | Instructions | Porting Implication |
|---|---:|---:|---|
| SSE / SIMD | **50,543** (~18.5%) | **1,314,886** | Lowered to NEON via `sse2neon.h` |
| Atomics | **15,005** (~5.5%) | **45,303** | Lowered to `__atomic_*` (`seq_cst`) |
| x87 | 49 | 192 | Lowered to IEEE binary128 (`long double` on AArch64) |
| AVX | 20 | 1,043 | Split into 128-bit XMM/YMM-hi pairs |
| FMA | 16 | 171 | Special-case lowering |
| AES-NI | 3 | — | Mapped to ARMv8 crypto extensions (`armv8-a+crypto`) |
| AVX-512 | **0** | **0** | Not used |

### 6.2 Middleware Fingerprint

Analysis of **11** PE images (**1,640** static + **18** delay imports = **1,658** import rows) and **839** RTTI classes revealed:

- **Havok Physics / Animation:** **664 / 839** (~79%) of all RTTI-visible classes contain `hk` (`hknpWorld`, `hknpWorldSnapshot`, `hkReflect`, `hkSerialize`, `hkSignal1/2/3`, `hknpCharacterRigidBody`, `hknpVehiclePerWheelSimulation`).
- **CryptoPP:** **42 / 839** RTTI classes (exception hierarchy + crypto glue); owns the single typed C++ catch in the binary.
- **No RTTI for UI frontend:** **0** classes matched `Scaleform`/`GFx`; the render frontend had to be identified from `d3d11`/`dxgi`/`d3dcompiler` imports and RIP-relative strings.
- **Satellite libraries:** Oodle compression (`oo2core_4_win64.dll`), Bink video (`bink2w64.dll`), `d3dcompiler_47.dll`, AMD AGS (`amd_ags_x64.dll`), NVIDIA Aftermath, Tobii eye tracking, Wwise audio (`.pck`), and `dbghelp64.dll`.

### 6.3 The Two-Level 64 KB Page-Table Allocator

AnvilNext avoids storing slab metadata headers next to small allocations by mapping **any pointer** back to its owning heap/pool via a two-level radix table indexed by 64 KB page number (`ptr >> 16`):

```text
64-bit guest pointer
  ┌──────────────────┬──────────────────┬──────────────────┐
  │   bits 47..32    │   bits 31..16    │   bits 15..0     │
  │     l1_idx       │     l2_idx       │   page offset    │
  └────────┬─────────┴────────┬─────────┴──────────────────┘
           ▼                  │
   mgr + 0x370 (L1 table)     │
           │                  ▼
           └────► l2_tbl[l2_idx] (uint8_t)
                       │
                       ├─ 0xFF ──► default slot = *(uint8_t*)(mgr + 0x774)
                       └─ else ──► slot = byte & 0x7F
                                        │
                                        ▼
                            *(uint64_t*)(mgr + 0x378 + slot * 8)
                              ──► owning slab / pool allocator
```

**Why this matters:** Any allocation handed back to the engine from `VirtualAlloc` **must** be 64 KB-aligned. If an OS shim returns ordinary 4 KB-aligned `mmap` pointers, adjacent pages collide inside the same `l2_idx` slot, lookup returns the wrong pool (or `0` / default), and frees crash inside the allocator's intrusive linked lists.

### 6.4 Core Containers & Concurrency Primitives

Bring-up directly exposed the exact data structures running inside AnvilNext boot:

- **JudyL radix trees** (`JudyLGet`, `JudyLIns`, `JudyLNext`, `JudyLCount`, `JudyLFreeJP`, `BranchB` builders, and `Leaf3` 3-byte key sorting): used for sparse integer-keyed engine tables. Notably sensitive to out-of-order key insertion inside `Leaf3` nodes, which breaks `JudyLNext` iteration silently.
- **Google `sparsehash` / `dense_hash_map` / `sparsetable`:** Used extensively across type registries and resource tables, including 16-byte-key dense maps, `swap`, iterators, `erase`, and `reserve`. `reserve()` reads a floating-point `max_load_factor` field — when an un-translated `_mm_load_ss` returned `0.0f`, `reserve()` doubled table capacity in an infinite loop!
- **48-bit tagged-pointer lock-free freelists** & **ABA-tagged pool initializers:** A family of **13** identical 3-chunk pool-init templates initializes fixed-stride slab freelists.
- **Scimitar recursive spinlocks:** Track owning thread + recursion depth atomically; dropping the non-owner `.pdata` split leaks the lock frame and deadlocks or corrupts callers.
- **RW-lock observer notification lists** and **ring-buffer queues** (resize, locked enqueue, pop, batch release, pending-destroy flush).
- **Intrusive red-black trees:** Frameless `NO_PDATA` insert-fixup loops exceed generic leaf-interpreter step budgets unless overridden natively.

### 6.5 Engine Initialization, RTTI Schema & Global Singleton Registry

During boot, AnvilNext performs several distinct self-assembly passes:
1. **Engine RTTI / type-schema finalization:** Builds a type descriptor graph, executes an Euler-tour DFS, propagates base-class flags downward, hashes enum values, computes schema hashes, and runs MSVC `std::sort` passes over descriptors.
2. **Global intrusive singleton lazy-init registry:** Engine subsystems link static descriptor nodes into an intrusive singly linked list (`0x528BEC0` list head). Initialization iterates the list, checks `*slot == 0`, reads the **thread-local allocator** from `[TlsGetValue(tls_slot) + 0x58]` (falling back to a global allocator struct when TLS is null), constructs the singleton, and installs it with an atomic refcounted release (`lock cmpxchg` decrementing the packed upper 16-bit refcount by `0x10000`). Multiple singletons share the exact same 3-chunk `.pdata`-split lazy-init template; a binary-wide byte-signature scan for the 23-byte `push rbx; sub rsp, 0x20; mov rbx, rcx; call split_target; mov rax, rbx; add rsp, 0x20; pop rbx; ret` wrapper finds **15** split targets total across the entire executable.
3. **List filter/reordering callbacks:** Before finalizing, the registry runs a recursive two-pass filter callback that separates deferred nodes (`callback(node) == 1`) into a temporary vector, grows it via a shared 3-chunk vector-grow helper, and re-appends nodes as their dependencies clear.

### 6.6 CPU Topology, TSC Calibration, `MXCSR` & Crypto Stack

- **CPU detection:** Queries CPUID vendor/family/model (special-casing Intel/AMD/VIA/other thresholds), decodes leaf-2 cache descriptors (falling back cleanly to `-1` when no descriptors exist), and queries `GetSystemInfo` + `GetLogicalProcessorInformation` via `LoadLibraryA("kernel32.dll")` + `GetProcAddress` to compute physical/logical core counts (clamped to `32`!).
- **TSC calibration:** Uses a 5-chunk `.pdata`-split initializer backed by `QueryPerformanceFrequency`.
- **Floating-point mode:** Subsystem initialization explicitly toggles **`MXCSR` bit 15** (Flush-To-Zero / FTZ) via `stmxcsr` / `bts` / `ldmxcsr`.
- **Hashing & crypto:** Slicing-by-4 CRC32, MD5 (`Update`/`Final`), 1-block and 4-block AES-NI encryption helpers, PCLMUL/GCM, and `bswap32` word copies.

### 6.7 Streaming, Compression & Media Architecture

- **`.forge` archives** abstracted onto async overlapped-style reads (`io_uring` on Linux, automatic `pread64` fallback on Android).
- **Oodle block compression** (`oo2core_4_win64.dll`: Kraken / Mermaid / Selkie / Leviathan API surface).
- **Bink video** (`bink2w64.dll` — 19 entry points mapped onto Android `AMediaExtractor`/`AMediaCodec` H.265).
- **Wwise soundbanks** (`.pck`) and **XAudio2 COM** (`CLSID_XAudio2`/`_7`/`_8` bridged to `AAudio`).

---

## 7. Static AOT Lifter, Clang & AArch64 Engineering Lessons

1. **Dual-mode `xlate()` (bare RVA vs. full VA):** Our lifter emitted bare RVAs (`l64(0x34923F8)`) for static image accesses while `xlate()` initially translated only full VAs (`>= 0x140000000`). Translating both (`a < kSizeOfImage` → `g_image + a`; in-image full VAs → `g_image + (a - kImageBase)`; host pointers pass through) fixed every static reference across 274K functions without regenerating 143 shards.
2. **Image-layout blob vs. file-offset copying:** When embedding a PE image expanded to `SizeOfImage` (91.6 MB), copying sections from file offsets (`raw_ptr`) instead of `blob + rva` shifted `.text`/`.rdata` by `0xA00` bytes and `.pdata` by ~11 MB. The giveaway? Parsing `IMAGE_TLS_DIRECTORY` returned ASCII CRT note text (`"++ CRT: Note you"`) instead of pointers!
3. **Null-load UB in lifted SSE stores causes Clang to delete entire functions:** A lifter bug passed the *source* XMM register to `mem_ea()` for `mov* [mem], xmm`, emitting `sps(dst, _mm_loadu_ps((const float*)0))`. Because dereferencing `NULL` is undefined behavior in C++, **Clang `-O1`/`-O2` legally deleted preceding null/flag guards and the entire rest of the function**. Fixed mechanically with a `.pdata`-bounded ModR/M re-decoder ([fix_sse_store_sources.py](phase2/scripts/fix_sse_store_sources.py)).
4. **Force-included SSE `xlate()` wrapping without touching generated shards:** Ten intrinsics (`_mm_load_{ss,sd,ps,pd,si128}`, `_mm_loadu_{ps,pd,si128}`, `_mm_store_{ss,sd}`) were emitted without `xlate()`. Wrapping them via `-include` [sse_xlate_wrap.hpp](phase2/include/sse_xlate_wrap.hpp) — **including `ac_runtime.hpp` first** so `sse2neon.h` and runtime helpers compile before macro redirection — repaired every shard cleanly without macro-clobbering or double-`xlate` inside runtime helpers (and [emitter.py](phase2/scripts/lifter/emitter.py) was patched for future lifts).
5. **Clang `-fhalf-no-semantic-interposition` defeats link-time overrides:** Using `-Wl,--allow-multiple-definition` lets `runtime.cpp.o` replace broken `sub_XXXXXXXX` symbols — **except** in `-fpic` mode Clang still inlines and IPSCCP-folds small `STV_DEFAULT` definitions into callers in the *same* translation unit. Overriding a broken callee silently does nothing unless `llvm-objdump` confirms same-TU callers emit `bl`; if inlined, the callers must be overridden too.
6. **Operand byte-width mismatches silently corrupt `rsp`:** Using 8-byte C++ arithmetic helpers where lifted x64 specifies 4-byte semantics caused zero-extension/flag drift and `0xd0`-byte `rsp` corruption. Every arithmetic helper must match exact x86 operand width.
7. **SSE4.2 `pcmpistri` & `movshdup`:** Lowered in [ac_sse42_helpers.cpp](phase2/src/runtime/ac_sse42_helpers.cpp) (full `imm8` equal-any/ranges/each/ordered/polarity/index semantics with `thread_local` EFLAGS; `movshdup` via `vtrn2q_f32`/`vdup_n_f32`).
8. **Missing Itanium ABI `_ZTH...` TLS init wrappers:** Defining TUs occasionally omit `_ZTH` wrappers for zero-initialized `thread_local` globals (`ac_current_ctx`, `g_pcmpistri_flags`), requiring explicit no-op stubs under `-Wl,--no-undefined`.
9. **128-bit atomics on AArch64:** Emulated `lock cmpxchg16b` triggers `-Watomic-alignment` when guest addresses are only 8-byte aligned (16-byte alignment expected on AArch64).
10. **Android `seccomp` blocks `io_uring`:** Android app seccomp profiles can kill or reject `io_uring_setup` / `io_uring_enter` with `SIGSYS` or `ENOSYS`. Both init-time and runtime `errno` fallback to `pread64` are mandatory ([forge_io_uring.cpp](phase3/src/io/forge_io_uring.cpp)).
11. **Binary size, page size & export locking:** `-ffunction-sections -fdata-sections -Wl,--gc-sections`, a 5-symbol version script (`exports.map`), and `llvm-strip --strip-unneeded` cut `libacorigins.so` from **3.9 GB → 388.7 MB** while keeping **16 KB ELF page alignment** (`-Wl,-z,max-page-size=16384`) for modern Android devices.
12. **12 GB RAM build tuning:** Compiling generated shards with `-O1 -g0`, linking with `-Wl,--threads=1`, and preserving `CMakeFiles/acorigins.rsp` (`ninja -d keeprsp`) turns single-TU runtime fixes + symbolized relinks into fast incremental cycles instead of multi-hour full rebuilds.

---

## 8. Bring-Up Diagnostic Playbook

Techniques that consistently turned opaque crashes into 1-cycle root-cause fixes across 210 bring-up checkpoints:

1. **Exact `.pdata` chain walk first:** Before patching any crashing function, mask `UnwindData & ~0x1` and walk `UNW_FLAG_CHAININFO` recursively (with cycle guard) across its entire call subtree to override all broken fragments together.
2. **Always check Clang inlining with `llvm-objdump`:** Before assuming a small override takes effect, verify same-TU callers emit `bl` rather than inlining the broken stub.
3. **Lightweight `SEGV` trace ring buffer + register dump:** Recording the last 24 dispatched/thunked RVAs alongside the fault map, registers, and faulting ARM64 instruction sequence immediately distinguishes guest data faults from host pointer leaks.
4. **Scoped `AbiWatch` frame-balance guards:** Checking `c.rsp == entry_rsp + 8` and nonvolatile registers (`rbx`, `rdi`, etc.) on return catches silent `.pdata`-split frame leaks right at the offending callee instead of five frames later.
5. **No blind stubs:** Every override is reconstructed directly from bounded PE disassembly (`begin_rva..end_rva`), with exact MS x64 shadow space and nonvolatile preservation.

---

## 9. Repository Map

| Path | Contents |
|---|---|
| [phase1/](phase1/) | Static PE/IAT/unwind/RTTI/CFG analyzers, evidence report, and offline/vendor C++20 stubs |
| [phase2/scripts/](phase2/scripts/) | x86-64 → C++20 lifter (`emitter.py`, `lift_to_cpp20.py`), SSE repair patchers, symbol & import-shim generators |
| [phase2/include/](phase2/include/) | Runtime/host ABI headers and force-included `sse_xlate_wrap.hpp` |
| [phase2/src/runtime/](phase2/src/runtime/) | PE image loader, static TLS setup, thunk/leaf interpreter, host-trampoline registry, 383 `kRvaOverrides` + 43 `kRvaShims` (`runtime.cpp`), SSE4.2 helpers |
| [phase2/src/shim/](phase2/src/shim/) | Win32, UCRT, memory (64 KB `VirtualAlloc`), thread/sync, crypto, and COM compatibility layer |
| [phase3/](phase3/) | `io_uring` (+ `pread64` fallback), clean-room Oodle bridge, XAudio2 → AAudio, Bink → MediaCodec, ASTC/SPAK asset transcoder |
| [phase4/](phase4/) | Static D3D11 → Vulkan 1.3 backend, asset modding map, thin bootstrap APK tooling, and device bring-up notes |
