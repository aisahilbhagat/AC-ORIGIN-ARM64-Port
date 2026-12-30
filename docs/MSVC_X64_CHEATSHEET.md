# MSVC x64 CRT, SEH, `.pdata`, TLS & Win32 ABI Cheat Sheet

Consolidated quick-reference for static **x86-64 PE (MSVC)** → **ARM64** recompiler and compatibility-layer developers, distilled from `phase1`, `phase2`, [runtime.cpp](../phase2/src/runtime/runtime.cpp), [host_core.cpp](../phase2/src/shim/host_core.cpp), and [host_win32.cpp](../phase2/src/shim/host_win32.cpp) through **`postlift305`** *(knowledge-only updates for `postlift265`–`305`; private fixes and memory-trimming details omitted)*.

> **WIP Accuracy Note:** The game is not running/playable yet — these discoveries reflect active bring-up through `postlift305` and may contain bugs or incomplete details that will be corrected as deeper code paths execute.

← Back to [README.md](../README.md) · Related: [Recompiler Notes](RECOMPILER_NOTES.md) · [DX11/DXGI Matrix](DX11_DXGI_MATRIX.md) · [AnvilNext 2.0 & Vulkan 1.1](ANVIL_AND_VULKAN.md) · [Bring-Up History](BRINGUP_HISTORY.md)

---

## 1. Windows x64 Calling Convention & Stack Frame Rules

- **Integer/pointer args:** `rcx`, `rdx`, `r8`, `r9`; arg `n ≥ 4` (0-indexed) at **`[rsp_entry + 0x28 + (n - 4) * 8]`** (after `call` pushed the 8-byte return address!).
- **Float/double args:** `xmm0`..`xmm3` (positional with `rcx`..`r9` — e.g., arg 1 float is in `xmm1`, skipping `rdx`). Return: `rax` (int/ptr) or `xmm0` (float/double).
- **Shadow space (home space):** Caller always reserves **`0x20` bytes** above `rsp` before `call`. Callees routinely spill `rcx/rdx/r8/r9` into `[rsp_entry + 0x08..0x20]`.
- **16-byte stack alignment:** `rsp % 16 == 0` immediately *before* `call`, so `rsp % 16 == 8` *at callee entry*.
- **Nonvolatile (callee-saved) regs:** `rbx`, `rbp`, `rdi`, `rsi`, `r12`–`r15`, **`xmm6`–`xmm15`**.
- **COM gotcha:** `this` occupies `rcx` (slot 0), shifting explicit method args right by 1 (`CheckMultisampleQualityLevels` writes `*pNumQualityLevels` via `r9`; `GetPrivateData`/`CheckFormatSupport`/`GetParent` write via `r8`).
- **Large-arg Win64 example (`OodleLZ_Decompress`, 14 args):** `rcx..r9` = args 0–3; `[rsp+0x28..0x70]` = args 4–13 (`decBufBase` at `+0x40`, `decBufSize` at `+0x48`, `threadPhase` at `+0x70`).

---

## 2. PE Image Layout, Sections & Mapping Traps

| Trap / Field | Exact Detail | Where Handled |
|---|---|---|
| **Image-layout blob vs raw file** | `pe_image_blob.bin` is stored at virtual `RVA` offsets (`SizeOfImage = 0x5761000`), **not** raw PE file offsets (`raw_ptr`). Copying from `raw_ptr` shifts `.text`/`.rdata` by `0xA00` and `.pdata` by `~11 MB`. | [runtime.cpp:307–374](../phase2/src/runtime/runtime.cpp#L307-L374) |
| **Readable PE headers (`__ImageBase`)** | Guest CRT reads `MZ`/`PE` signature and `DataDirectory` directly at `kImageBase = 0x140000000`. Must be mapped `PROT_READ`. | [runtime.cpp:340–355](../phase2/src/runtime/runtime.cpp#L340-L355) |
| **Sections (`kPeSections`)** | `.text` `0x1000` (`RX`), `.rdata` `0x3492000` (`R`, holds IAT!), `.data` `0x3BEE000` (`RW`), `.pdata` `0x52AB000` (`R`), `.tls` `0x55CD000` (`RW`), `.shared` `0x55CE000` (`RW`), `.gfids` `0x560F000`, `_RDATA` `0x5610000`, `.rsrc` `0x561A000`. | [runtime.cpp:307–317](../phase2/src/runtime/runtime.cpp#L307-L317) |
| **IAT patching order** | Patch `.rdata` IAT slots (`>= 0x03492000`) *before* `protect_pe_sections()` locks `.rdata` read-only. Skip sidecar DLL RVAs `< 0x03492000` so `.text` isn't clobbered. | [runtime.cpp:525–541](../phase2/src/runtime/runtime.cpp#L525-L541) |
| **ARM64 UXN TLB quirk** | Do a full-image `mprotect(PROT_READ | PROT_EXEC)` flush before setting per-section permissions, else stale `UXN` bits from `PROT_NONE` trigger `SEGV_MAPERR` on readable pages. | [runtime.cpp:404–424](../phase2/src/runtime/runtime.cpp#L404-L424) |
| **Dual-mode `xlate()`** | Accepts both bare RVAs (`< 0x5761000`) and full VAs (`0x140000000+`), passing host pointers untouched; `< 0x10000` traps `ac_bad_memory()`. | [ac_runtime.hpp:87–101](../phase2/include/ac_runtime.hpp#L87-L101) |
| **`"t be run"` fingerprint** | Reading `xlate(0) + 0x60` (`0x6e75722065622074`) or `"MZ\x90\x00\x03\x00\x00\x00"` (`0x300905a4d + off`) immediately proves a `NULL` pointer dereference in guest code. | `postlift28`, `postlift101` |

---

## 3. `.pdata`, `UNW_FLAG_CHAININFO` & `NO_PDATA`

MSVC x64 splits hot/cold paths, shrink-wrapped blocks, and shared epilogues into separate `RUNTIME_FUNCTION` records (12 bytes each: `BeginAddress`, `EndAddress`, `UnwindData`):

- **Indirect record flag:** Mask **`UnwindData & ~0x1`** (`RUNTIME_FUNCTION_INDIRECT`) before reading `UNWIND_INFO`.
- **Chained unwind:** When `UNWIND_INFO.Flags & 0x4` (`UNW_FLAG_CHAININFO`), a trailing `RUNTIME_FUNCTION` follows `UnwindCode[ceil(CountOfCodes/2)*2]`. Walk recursively with a **visited-RVA guard** to prevent cycles.
- **AC Origins census:** `273,579` `.pdata` records; `105,710` chained/split entries; `49,457` chained parents across `139 / 142` shards (before `postlift30` rebuild merging); `68` strictly proven pure-epilogue overrides swept in `postlift103` (`quarantine.json`).
- **Frameless `NO_PDATA` leaves:** Functions without `.pdata` entries (helpers, SIMD leaves, lock-free freelist pops, shared switch tails) are interpreted directly from `pe_image_blob.bin` via `leaf_dispatch` / `leaf_step`, with `leaf_is_func_entry()` (`postlift150`, `8d36687`) auto-dispatching forward conditional tail-jumps `< 64 KiB` into compiled functions.
- **Overlap hazard:** Switch cases / shared epilogues sometimes sit inside another function's `.pdata` range or jump directly to mid-function labels (e.g., `0x027DB2AE` for switch cases 3..8 of `sub_027DB090`).

---

## 4. TEB, PEB & Static `.tls` Layout

Every emulated Win32 thread requires its own TEB + cloned `.tls` block (sharing process PEB); sharing one `.tls` caused the `sub_0060F560+492` Judy allocator race (`postlift76`, `6a5a591`).

| Offset | Struct / Field | Runtime Value |
|---:|---|---|
| `gs:[0x30]` | `TEB.NtTib.Self` | `teb` |
| `gs:[0x40]` | `TEB.ClientId.UniqueProcess` | `getpid()` |
| `gs:[0x48]` | `TEB.ClientId.UniqueThread` | `gettid()` |
| `gs:[0x58]` | `TEB.ThreadLocalStoragePointer` | `uint64_t arr[64]`; `arr[0] = tls_block` |
| `gs:[0x60]` | `TEB.ProcessEnvironmentBlock` | Shared `peb` |
| `peb + 0x10` | `ImageBaseAddress` | `0x140000000` |
| `peb + 0x18` | `PEB_LDR_DATA` | Empty self-linked list heads (`+0x10`, `+0x20`, `+0x30`) |
| `peb + 0x118` / `+0x11C` | `OSMajorVersion` / `OSMinorVersion` | `10` / `0` |
| `peb + 0x120` | `BeingDebugged` / check slot | `1` (set in `ac_init_image`) |
| `tls + 0x10` / `+0x14` / `+0x18` | Cached TID / `TlsCallback[0]` sentinel / Judy allocator | Worker sets `*(tls + 0x14) = 0x7FFFFFFF` |
| `tls + 0x84` / `+0x144` | Thread state / `_Init_thread_epoch` | Per-thread cloned from `g_image + g_tls_start_rva` |

**Static TLS discovery:** Read `IMAGE_OPTIONAL_HEADER64.DataDirectory[9]` (`opt + 112 + 9*8`) for `start_va`, `end_va`, `index_va`, and `zero_fill` (`+32`); set `*index_va = 0` (`__tls_index`).

---

## 5. CRT Initialization (`.CRT$XCU` / `_initterm`), SEH & C++ EH

- **`_initterm(first, last)` (`sh__initterm`, [host_core.cpp:1171](../phase2/src/shim/host_core.cpp#L1171)):** Calls every non-null `fn` in `[first, last)` pushing a `0` return address. Use `InittermAbiGuard` (`runtime.cpp:24550`) when hunting bad `.CRT$XCU` constructors — e.g., slot `0x349cda8` → `0x00156880` → `sub_015894E0(0x04BACAB0)` sets `0x04BAE14F = 1` (`postlift181`).
- **MSVC `int 0x29` (`__fastfail`):** `rcx` holds `FAST_FAIL_*` code (e.g., `7` = `FAST_FAIL_FATAL_APP_EXIT` when `__scrt_initialize_crt` fails); `[rsp]` holds caller return RVA. `unsupported_insn()` dumps guest stack + last 12 Win32 imports (`g_import_trace`).
- **SetThreadName exception:** `RaiseException(0x406D1388)` is a debugger-only notification — **must** return `0` without throwing ([host_core.cpp:1298](../phase2/src/shim/host_core.cpp#L1298)).
- **C++ exceptions:** `ac_throw(obj, type)` throws host `AcCxxThrow{obj, type}`. `ac_eh_dispatch` binary-searches `kEhTable` (`eh_table.inc`); `in_image == 1` dispatches to the guest handler RVA.
- **`InitializeCriticalSection` must return `1`:** Returning `0` fails `__scrt_initialize_crt` and triggers `int 0x29` code `7`!
- **`SRWLOCK_INIT` = zero:** `find_srw()` must lazily allocate a mutex even when `InitializeSRWLock` was never called ([host_core.cpp:635](../phase2/src/shim/host_core.cpp#L635)).
- **Note on `CsShard`/`SrwShard`, `ac_dispatch()` & `pread64` (`postlift185`–`187`):** Replacing global-mutex `std::vector` scans with **64-sharded `CsShard`/`SrwShard`** ([host_core.cpp:32–37](../phase2/src/shim/host_core.cpp#L32-L37)) + 16-slot `thread_local` caches + cached `gettid()`, upgrading `sh_ReadFile` to lock-free `::pread64`, and adding a **2048-slot open-addressed override hash** (`g_ov_keys`/`g_ov_fns`), **4096-entry `thread_local` `t_fn_cache`**, `alignas(64)` `DispSlot[512]`, `t_import_trace`, and `AC_ENABLE_DISPATCH_ABI_GUARDS=0` cut `StartProc → UbisoftLogo` **`360.90s → 91.08s` (`3.96×`)**!
- **Win32 `RAWINPUT` & Focus Traps (`postlift240`–`242`, `249`):** `DispatchMessageA` dropped `WM_KEYDOWN/UP`, `GetForegroundWindow`/`GetActiveWindow` returned mismatched HWNDs (`0x9005 → 0x9006`), and `wndproc` `0x02BF0E40` was a 28 B quarantined stub. A 64-entry 48 B `RAWINPUT` ring calling lifted **`sub_0082BFC0`** directly (plus `RIM_TYPEMOUSE` and `XINPUT_STATE` 16 B layout + one-poll latch) fixed keyboard, mouse, touch, and gamepad input.
- **3-arg `BinkSetVolume` & `dup(fd)` Traps (`postlift197`–`198`):** `BinkSetVolume(bnk, trackid, vol)` takes `32768 = 1.0` (arg 2, not arg 1!). Sharing a `dup(fd)` across two `AMediaExtractor`s races on file offset — always `open()` an independent fd.
- **Android 15 APK Packaging (`postlift188`, `c0e19d2`):** `ZIP_STORED` (`method=0`) + `0xD935` TLV **`16 KB` `data_off=16384`** + `android:extractNativeLibs="false"` eliminates duplicate `902 MB` extraction.
- **Win32 Locale, Topology, `CondVar` & `GetProcAddress` Contracts (`postlift278`–`289`):**
  - `GetUserPreferredUILanguages` argument order matters during UI startup alongside `GetStringTypeW`, `GetLocaleInfoA/W/Ex`, `CompareStringEx`, `LCMapStringEx`, `LCIDToLocaleName`/`LocaleNameToLCID`, `GetUserDefaultLocaleName`, and `IsValidLocaleName`.
  - `GetCurrentPackageId` returns **`APPMODEL_ERROR_NO_PACKAGE` (`15700`)** for unpackaged Win32 executables; `GetLogicalProcessorInformation` expects `8 × 32 B = 256 B` on 8-core ARM64 SoCs.
  - Delay-loaded `kernel32` sync APIs (`InitializeConditionVariable`, `SleepConditionVariableCS`, `SleepConditionVariableSRW`, `WakeConditionVariable`, `WakeAllConditionVariable`, `Fls*`, `SRWLock*`, `CreateEventExW`, `CreateSemaphoreExW`, `GetNativeSystemInfo`, `RegOpenKeyExW`, `CreateDXGIFactory` — `35` APIs total) are resolved dynamically via `GetProcAddress` during UI bring-up.
  - `UPLAY_INSTALLER_Init`, `UPLAY_INSTALLER_UpdateInstallOrder`, `UPLAY_FRIENDS_Init`, and `UPLAY_PARTY_Init` are checked for **nonzero** return values.
  - **`XINPUT_STATE.dwPacketNumber` monotonicity:** Must strictly increment on every latched/changed input poll — decrementing breaks guest button-edge detection.
- **Android API 29+ Platform Research Traps (`postlift300`–`305`, knowledge only):**
  - **`DT_RELR` on API 29:** `-Wl,--pack-dyn-relocs=android+relr` **without** `-Wl,--use-android-relr-tags` emits standard `DT_RELR`, which API 29 bionic ignores (`SIGSEGV` inside `.init_array`).
  - **`dumpsys meminfo` `SwapPss` accounting:** On Android 10+, individual row `Pss Total` **excludes** `SwapPss`, while the bottom **`TOTAL PSS` includes `SwapPss`**. Check `VmRSS + VmSwap` to tell zRAM reclaim apart from real leaks.
  - **Android Scudo zero-pages:** Under Android 11+ Scudo, `calloc()` preserves kernel zero-pages on large secondary `mmap` allocations until touched, whereas `malloc()` + `memset(0)` dirties physical RAM immediately.
  - **Process exit diagnosis:** `adb shell dumpsys activity exit-info <pkg>` distinguishes user task removal (`reason=10, subreason=22`) from `lmkd` OOM kills.
- **Missing optional DLLs:** `LoadLibrary*` returns `0` with `ERROR_MOD_NOT_FOUND` (`126`) for `opencl.dll`; `0x50000000` sentinel otherwise.
- **`GetEnvironmentStrings` / `GetCommandLine`:** Return static NUL/double-NUL strings (`"ACOrigins.exe"`, `"PATH=C:\\\0TEMP=C:\\Temp\0\0"`).
- **UCRT formatting:** `sh__vsnwprintf`/`sh__snwprintf_s`/`sh_swprintf_s` in `host_core.cpp` return empty strings — guest code calling its own statically linked UTF-16 `vsnwprintf` (`0x005DA460`, 5-chunk `.pdata` split) needed `override_005DA460` (`postlift183`).

---

## 6. Systemic Lifter / Clang / ARM64 Gotchas Summary

| Bug | Status | Scope / Impact |
|---|---|---|
| `crc32v(w * 8)` bits-vs-bytes (`emitter.py:1057`) | **Fixed** (`postlift30`) | `305` `crc32` sites corrupted hashes |
| `bsrv()` 16/32-bit `bits-1-clzll` (`ac_runtime.hpp:385`) | **Fixed** (`postlift30`) | Wrapped negative indices |
| Null-load UB in SSE stores (`_mm_loadu_ps(0)`) | **Fixed** (`fix_sse_store_sources.py`) | Clang `-O1`/`-O2` deleted entire null checks |
| `emitter.py:475-489` `call [rsp+N]` / `call reg` push-before-eval | **Workaround** (**`220`** HSM dispatchers) | **`689`** `ff 54 24` sites in `.text` |
| Bare-RVA `lea [rip+disp]` vs `0x140000000` static `.data` | **Workaround** (HSM + UI `ItemsControl` + `25` `.data` slots) | Breaks pointer equality vs static tables (`0x047B05A0` vs `0x1447B05A0`) |
| `emitter.py:841` `movq [mem], xmm` (`u32[0]` vs `u64[0]`) | **Workaround** (`014F5330` + UI `0154FB10`/`01574070`/`013638B0`) | `~408` true memory-dest sites |
| Scalar `mulss` 16-byte `ldr q3` over-read (`sub_00B3EC80`) | **Workaround** (`override_00B3EC80`) | Page-boundary `SIGSEGV` |
| `cmpxchg16b` alignment warning (`runtime.cpp:25882`) | Open audit | `-Watomic-alignment` (8 B vs 16 B on AArch64) |
| Clang `-fhalf-no-semantic-interposition` | Diagnostic rule | Same-TU small callees inline even with `--allow-multiple-definition`; check `bl` via `llvm-objdump` |
| `MXCSR` bit 15 (FTZ) | Guest sets on init | Tracked in `c.mxcsr` (`0x1f80` default) |
| `ac_dispatch()` hot-path cost (`360.90s → 91.08s`) | **Fixed** (`postlift185`–`189`) | 2048-slot hash, `t_fn_cache`, `DispSlot[512]`, `CsShard`/`SrwShard`, `pread64`, 8 hot overrides (`2.33M` disp/s early) |
