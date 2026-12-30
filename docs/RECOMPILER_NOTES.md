# Static x86-64 → ARM64 Recompiler & Runtime Field Notes

Deep developer reference for the static AOT recompilation pipeline, MSVC x64 binary/ABI discoveries, UCRT/Win32 quirks, Clang/AArch64 traps, and runtime engineering lessons uncovered across Phases 1–4 and live Android bring-up through **`postlift305`** *(knowledge-only updates for `postlift265`–`305`; private workarounds and memory-trimming details omitted)*.

> **Clean-Room & Copyright Notice:** Contains only original engineering notes, ABI contracts, RVAs, struct offsets, and diagnostic findings. No proprietary game binaries, assets, shader packs, or full disassembly dumps are included.
>
> **WIP Accuracy Note:** The game is not running/playable yet — these discoveries reflect active bring-up through `postlift305` and may contain bugs or incomplete details that will be corrected as deeper code paths execute.

← Back to [README.md](../README.md) · Related: [MSVC x64 Cheat Sheet](MSVC_X64_CHEATSHEET.md) · [DX11/DXGI Matrix](DX11_DXGI_MATRIX.md) · [Containers & Subsystems](ANVIL_CONTAINERS_AND_SUBSYSTEMS.md) · [Bink 2 & MediaCodec](BINK2_MEDIACODEC.md) · [AnvilNext 2.0 & Vulkan 1.1](ANVIL_AND_VULKAN.md) · [Bring-Up History](BRINGUP_HISTORY.md) · [Post-Rebuild Research](../POST_REBUILD_RESEARCH.md)

---

## Table of Contents

1. [MSVC x64 Binary Layout, Unwind & ABI Secrets](#1-msvc-x64-binary-layout-unwind--abi-secrets)
2. [Undocumented & Subtle UCRT / Win32 Runtime Quirks](#2-undocumented--subtle-ucrt--win32-runtime-quirks)
3. [Systemic Lifter, Header & Clang/AArch64 Bugs](#3-systemic-lifter-header--clangaarch64-bugs)
4. [`NO_PDATA` Leaf Interpreter, `leaf_is_func_entry()` & `leaf_step` ISA](#4-no_pdata-leaf-interpreter-leaf_is_func_entry--leaf_step-isa)
5. [Notable Runtime Overrides & Post-Rebuild Fixes (`postlift1`–`169`)](#5-notable-runtime-overrides--post-rebuild-fixes-postlift1169)
6. [Bring-Up Diagnostic Playbook](#6-bring-up-diagnostic-playbook)
7. [Selected Bring-Up Milestone Timeline](#7-selected-bring-up-milestone-timeline)

---

## 1. MSVC x64 Binary Layout, Unwind & ABI Secrets

### 1.1 Split Functions & Chained Unwind (`.pdata` / `UNWIND_INFO`)

The single most important lesson for anyone writing an MSVC x64 static recompiler: **a `.pdata` `RUNTIME_FUNCTION` entry does NOT represent a whole C++ function.**

MSVC aggressively uses Profile-Guided / Hot-Cold Splitting and shrink-wrapping. A hot prologue, cold branch, shared epilogue, or mid-function register-save block is emitted as its own `RUNTIME_FUNCTION` record whose `UNWIND_INFO` sets `UNW_FLAG_CHAININFO` (`0x4`) pointing back to a parent `RUNTIME_FUNCTION`.

Measured across the main executable's **273,579** `.pdata` records (12 bytes each = 3.28 MB):

| Metric | Count | Why It Matters |
|---|---:|---|
| `.pdata` records | 273,579 | 273,567 unwind-valid |
| Chained unwind records (`UNW_FLAG_CHAININFO`) | **105,710** (~38.6%) | More than 1 in 3 entries is a fragment, not a standalone function |
| Overlapping ranges | **322** | 219 nested + 103 partial (284 are `CHAININFO` fragments; 203 have zero local unwind codes) |
| Zero-length / corrupt ranges | 10 / 2 | Two corrupt entries end at `0xC0000001`; must be quarantined |
| Poisoned `UNWIND_INFO` records | 5 | Valid opcodes, corrupted `PrologSize`/`CodeOffset` bytes |
| `.pdata` sort-order anomalies | 104 | Breaks naive binary-search assumptions unless sanitized |

**Chain-depth distribution:**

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

**Subtle decoder traps:**
1. **`RUNTIME_FUNCTION_INDIRECT` (bit 0 of `UnwindData`):** Always mask `UnwindData & ~0x1` before resolving the `UNWIND_INFO` RVA, and guard recursive `UNW_FLAG_CHAININFO` traversal with a visited-RVA set to avoid cycles.
2. **Unlabeled fall-through across chunk boundaries:** Treating each `RUNTIME_FUNCTION` as an independent C++ function turns unlabeled fall-throughs into `return;` right after `push r15; sub rsp, 0x40;`. Callers resume with `rsp` leaked downward (`0x28`, `0x30`, `0x40`, `0x50`, `0x110`, `0x7D8`, `0x1050`+ bytes) and later pop garbage into nonvolatile registers (`rbx`, `rdi`, `rsi`, `rbp`, `r12`–`r15`).
3. **Quarantined pure epilogues:** In `postlift103` (`17f3ff3`), sweeping `phase2/data/quarantine.json` (**364** records total) proved **68** additional `UNW_FLAG_CHAININFO == 4` pure epilogues byte-for-byte against the PE image (`31` already overridden → `78/110` pure epilogues patched; `265` conservatively skipped: `non_pure_mov=130`, `real_logic=63`, `other_op=39`, `lea_r11_frame=13`, `xmm_restore=8`, `disasm_empty=5`, `cond_branch=5`, `ctrl_call=2`).

### 1.2 Frameless `NO_PDATA` Functions & Leaf Thunks

Under the Win64 ABI, leaf functions that do not alter `rsp` or call other functions require no `.pdata` record:
- **3,937 / 7,019 (~56%)** recovered RTTI virtual method slots have **no `.pdata` entry at all**.
- Patterns include constant returns (`xor eax, eax; ret`), `lea rax, [rip+disp]; ret`, multiple-inheritance `this` adjustors (`add rcx, -N; jmp target`), indirect forwarding thunks, `66 90` hotpatch NOPs, tail-jumps (`E9`, `FF 25`, `FF E0`), and `0F 31` `rdtsc` timing stubs.
- **Tail-jump stack invariant:** Dispatching a tail-jump target missing from the lifted table must use **no-push `dispatch_direct()`**, keeping exactly one return address on the guest stack so callees indexing `[rsp + 0x28]` read the right argument.

### 1.3 Image-Base-Relative Switch Jump Tables

MSVC x64 emits image-base-relative 32-bit RVA tables directly inside `.text`:

```asm
lea  reg, [rip - next_rva]           ; reg = __ImageBase (0x140000000)
mov  r32, [reg + idx*4 + table_rva]  ; dword entry is an RVA from __ImageBase
add  r64, reg                        ; target VA = __ImageBase + entry
jmp  reg
```

- **841** `relative_image_i32` tables sit inside `.text` bodies (**34,496 bytes** across **471** functions; up to **19** tables in one function, up to **768** entries in one table).
- **16** additional `absolute_qword` tables live in `.data`.
- Naive linear sweep turns embedded table bytes into bogus instructions; recovery requires a two-pass detector recording capped skip ranges. Phase 2 reconstructed **468** switch tables (**14,363** cases) into native C++ `switch` statements.
- Several remaining switch-case fragments escaped scoping (`sub_008103B0`, `0x00882830`, `0x008570D0`, `0x00AC5FB0`, `0x0065A550`, `0x00A1A2D8`, `0x00DB0664`, `sub_00A13E10`, `sub_01594F50`, `sub_00857AC0`, `sub_00B4DF40`) and were faithfully overridden in `runtime.cpp`.

### 1.4 MSVC x64 RTTI Binary Layout

x64 MSVC RTTI uses `signature == 1` with 32-bit image-relative RVAs:

```text
vtable[-1] ──► CompleteObjectLocator (COL)  [64-bit VA pointer in vtable]
                  +0x00  uint32_t signature      (1 on x64)
                  +0x04  uint32_t offset         (vtable offset in object)
                  +0x08  uint32_t cdOffset
                  +0x0C  uint32_t pTypeDescriptor      (32-bit RVA)
                  +0x10  uint32_t pClassDescriptor     (32-bit RVA)
                  +0x14  uint32_t pSelf                (32-bit RVA == COL RVA)

TypeDescriptor (image_base + pTypeDescriptor):
                  +0x00  uint64_t pVFTable
                  +0x08  uint64_t spare
                  +0x10  char     name[]               (decorated MSVC symbol)

vtable[0..N] ──► 64-bit VAs to virtual methods (many NO_PDATA)
```

Cross-checking `pSelf == col_rva` yielded **889** vtables/COLs, **839** unique classes, **2,873** base-class descriptors, **106** multiple-inheritance vtables, and **43** multi-vtable classes (**0** duplicate COL targets).

### 1.5 C++ Exception Handling Metadata & Repack Anomalies

| Handler | Records | Purpose |
|---|---:|---|
| `__CxxFrameHandler3` | 832 | C++ `try`/`catch` and stack unwinding |
| `__GSHandlerCheck` | 822 | `/GS` stack-buffer security cookie check |
| `__C_specific_handler` | 88 | SEH (`__try`/`__except`) |
| `__GSHandlerCheck_EH` | 67 | Combined `/GS` + C++ EH |
| Unknown handler | 2 | Flagged and preserved |

Across all **551** unique `FuncInfo` records, **347 / 348** catch blocks are catch-all (`...`); only **1** typed catch exists (`CryptoPP::NameValuePairs::ValueTypeMismatch`). **108 / 2,776** IP-to-state entries and **11** catch handlers point outside the PE image (`0x0AC80000`–`0x0AF50000`, landing in `.text` after `+0x0A000000`).

### 1.6 MS x64 Calling Convention, Shadow Space & Static TLS

```text
Caller stack on entry to callee:
  [rsp + 0x00]          return address (8 B)   ──► rsp % 16 == 8 on entry
  [rsp + 0x08 .. 0x27]  32-byte home/shadow space (owned by CALLEE)
  [rsp + 0x28 ..]       stack arguments 5, 6, 7, ...
```

- Real MSVC callees actively spill `rbx`, `rbp`, `rsi`, `rdi`, or `rcx..r9` into `[rsp + 0x08..0x20]`; hand-written overrides must place locals at `[rsp + 0x20+]` after subtracting frame size, and preserve `rbx`, `rbp`, `rdi`, `rsi`, `r12`–`r15`, `xmm6`–`xmm15`.
- **Static TLS (`DataDir[9]`):** `__declspec(thread)` reads `gs:[0x58]` → `[__tls_index * 8]` → TLS block base. **Critical multi-threading bug caught in `postlift76` (`6a5a591`):** `ac_make_context()` originally shared a single `g_teb` and static `.tls` block across all 43 worker threads, causing recurring `sub_0060F560+492` races (`tls+0x18` Judy allocator, `tls+0x10` cached TID, `tls+0x84`, `tls+0x144`). Giving each worker thread its own TEB + cloned `.tls` block (`block+0x14 = 0x7FFFFFFF`, matching `TlsCallback[0]` `0xE400`) eliminated the race permanently.
- **Self-reading `__ImageBase`:** CRT startup inspects offset `0x0` (`MZ` / `PE\0\0`). Page `0x0` must stay mapped `PROT_READ` — which also means any guest `NULL` vtable dereference reliably shows up as `0x0000000300905A4D + slot_offset` (`"MZ\x90\x00\x03\x00\x00\x00"`), an unmistakable bring-up fingerprint!

### 1.7 MSVC STL Layouts Observed in the Wild

- **`std::wstring` SSO:** `+0x00` 16 B inline `_Bx` (8 `wchar_t` or heap pointer when `_Myres >= 8`), `+0x10` `_Mysize`, `+0x18` `_Myres` (`7` when inline). A dropped `.pdata` split in `std::wstring::append` skipped growth before `MultiByteToWideChar("localization.lang")`, overwriting `_Myres` with UTF-16LE `".lan"` (`>= 8`) and making the reader dereference `"loca"` (`0x00610063006f006c`).
- **`std::_Sort_unchecked` / `std::stable_sort`:** Split across chained `.pdata` chunks (median-of-9 pivot, insertion threshold `<= 40`, partition helper).

---

## 2. Undocumented & Subtle UCRT / Win32 Runtime Quirks

| Quirk | Failure Mode If Missed | Contract / Fix |
|---|---|---|
| **UCRT delay-loads `kernel32` sync APIs** | Returning `NULL` or a raw host function pointer from `GetProcAddress` for `InitializeCriticalSection*` crashes CRT init / triggers `__scrt_fastfail`. | Return a dispatchable guest/trampoline pointer and non-zero `BOOL` in `rax` ([host_misc.cpp](../phase2/src/shim/host_misc.cpp), [host_core.cpp](../phase2/src/shim/host_core.cpp)). |
| **CRT `calloc` → `HeapAlloc(h, 8, sz)`** | Ignoring `HEAP_ZERO_MEMORY` (`0x8`) returns stale bytes, corrupting pointer tables and refcounts. | Zero-fill on `HEAP_ZERO_MEMORY` (`0x8`) and `LMEM_ZEROINIT`/`GMEM_ZEROINIT` (`0x40`). |
| **Undocumented CRT `memset` outputs** | Callers rely on exact post-fill volatile regs (`rax=dst`, `rdx=(uint8_t)val`, `r11=dst`, `rcx` past 16 B blocks, `r8` remainder, `r9=0`). | Preserve all documented and observed register outputs. |
| **UCRT locale sentinels** | NULL `locinfo` or static `.rdata` sentinels crash `_LocaleUpdate` / `__acrt_copy_locale_data`. | Guard NULL/`.rdata` sentinels and support atomic `xchg` in `leaf_step`. |
| **64 KB `VirtualAlloc` granularity** | 4 KB `mmap` alignment breaks `ptr >> 16` allocator page tables. | Over-allocate by `0x10000`, round up, and `munmap` slack ([host_core.cpp](../phase2/src/shim/host_core.cpp)). |
| **`VirtualFree(MEM_DECOMMIT)` & `VirtualQuery` (`postlift102`)** | Calling `munmap` on `MEM_DECOMMIT` (`0x4000`) punches holes mid-slab; bogus `VirtualQuery` causes `818,005` 4 KB scan warnings. | Use `MADV_DONTNEED` for `MEM_DECOMMIT`, `munmap` only exact `g_vm` bases on `MEM_RELEASE` (`0x8000`), and report real `g_vm` region info in `VirtualQuery` (`78aa157`). |
| **Win32 `SRWLOCK` zero-init (`postlift64`)** | Static `SRWLOCK_INIT == 0` locks accessed without explicit init allow unsynchronized JudyL/container races. | Lazy-initialize zero-init `SRWLOCK`s in `find_srw` ([host_core.cpp](../phase2/src/shim/host_core.cpp), `b79505d`). |
| **`CreateEvent` / `Semaphore` args (`postlift39`)** | Off-by-one `sh_CreateEventA/W` args and missing semaphore decrement stalled worker waits. | Match exact `(lpEventAttributes, bManualReset, bInitialState, lpName)` and decrement/return `prev` atomically (`de22a31`). |
| **`PeekMessageA` spin (`postlift44`)** | Returning `0` with no sleep pinned a thread at `98.9%` CPU (`73M` insns/2s). | Yield with 1 ms sleep; cut CPU to `0%` (`56535be`). |
| **`SetFilePointer` & `OVERLAPPED` I/O (`postlift30`, `44`)** | Missing `lpDistanceToMoveHigh` dereference or `InternalHigh` / `hEvent` signaling breaks `.forge` streaming. | Honor 64-bit `OVERLAPPED` offset, `hEvent` signaling, and `U32(a,2)` transfer counts in [host_win32.cpp](../phase2/src/shim/host_win32.cpp). |
| **`FindFirstFileEx` / `GetFileAttributes` (`postlift35`, `36`, `109`)** | `FindFirstFileEx` put `lpFindFileData` at `a[1]` instead of `a[2]`; `C:/sounddata/PC` wasn't resolved in `find_first`. | Fix `a[2]`, sort case-insensitive glob matches, and wire `resolve_asset_path` across `GetFileAttributes*` and `find_first`. |
| **`GetSystemDirectory*` arg order (`postlift17`)** | Swapped `(lpBuffer, uSize)` crashes `sub_00008650`. | `lpBuffer = a[0]`, `uSize = a[1]` (`704de3f`). |
| **Optional DLLs (`OpenCL.dll`, `postlift18`)** | Returning fake handle lets callers resolve bogus pointers and call `0`. | Return `NULL` + `ERROR_MOD_NOT_FOUND` (`494b765`). |
| **`GetProductInfo` (`postlift88`)** | Missing `kernel32!GetProductInfo` trapped worker `sub_0201EEC0+7824`. | Trampoline returning `PRODUCT_PROFESSIONAL` (`0x30`, `c97c791`). |
| **`0`-arg SDK getters (`postlift4`)** | `UPLAY_USER_Get*Utf8` writing to `a[0]` and returning `NULL` fires `strncpy_s` → `CrashHandler::TriggerCrash`. | Return `const char*` directly in `rax` (`2edb1c4`). |
| **`DirectInput8Create` (`postlift101`)** | Missing `dinput8` leaves `[[0x047AA780]+0x78]+8 == 0`, faulting `sub_008358D8`. | Minimal empty `[STUB:headless-dinput8]` `IDirectInput8W` (`3ac5824`). |
| **`Win64` `va_list` & `SetThreadName`** | AAPCS64 `va_list` is incompatible with Win64 flat 8-byte slots; `0x406D1388` kills threads if treated as throw. | Walk guest 8-byte slots directly; swallow `0x406D1388`. |
| **Unchecked SDK context deref** | Delay-load callers dereference `[rax + 0x68]` before checking `Init()`. | Return fake host-backed object with dispatchable trampolines ([steam_fake_iface.patch.md](../phase4/patches/steam_fake_iface.patch.md)). |

---

## 3. Systemic Lifter, Header & Clang/AArch64 Bugs

### Fixed in Repo (`postlift30` full 142-shard rebuild)
1. **`crc32v(w * 8)` bits-vs-bytes bug (`postlift27` → fixed `postlift30`):** [emitter.py](../phase2/scripts/lifter/emitter.py#L1057) previously passed `w * 8` (bit width) while [ac_runtime.hpp](../phase2/include/ac_runtime.hpp#L396) looped `int bytes = w;` (byte count) — corrupting all **305** lifted `crc32` instructions across `.text` while `NO_PDATA` functions (`0x00818260`) used correct `leaf_crc32`. Fixed in `emitter.py:1057` to pass `w`.
2. **`bsrv()` 16/32-bit `bsr` bug (`postlift25` → fixed `postlift30`):** [ac_runtime.hpp](../phase2/include/ac_runtime.hpp#L385) previously computed `bits - 1 - __builtin_clzll(v)` instead of `63 - __builtin_clzll(v)`, returning wrapped negative indices on 16-bit and 32-bit `bsr`. Now fixed to `63 - __builtin_clzll(v)`.

### Active / Parked for Next Full 142-Shard Rebuild (Do NOT edit shards mid-bring-up)
1. **`movq [mem], xmm` upper-32-bit truncation ([emitter.py:841](../phase2/scripts/lifter/emitter.py#L841), caught `postlift134`, re-confirmed `postlift293`):**
   ```python
   out.append("s%d(%s, c.xmm[%d].u32[0]);" % (32 if base == "movd" else 64, ea, i))
   ```
   Stores `u32[0]` instead of `u64[0]` on 64-bit `movq [mem], xmm`, truncating pointers/iterators across **~408** memory-dest sites in `.text` (re-confirmed in UI data-binding paths `sub_0154FB10`, `sub_01574070`, and `sub_013638B0`!).
2. **Scalar SSE memory-operand over-read (`sub_00B3EC80`, caught `postlift155`/`156`):**
   `00b3ee48: f3 0f 59 04 02 mulss xmm0, dword ptr [rdx + rax]` (4-byte scalar load) lowers to a 16-byte `ldr q3, [x11]` + `fmul v3.4s, v2.4s, v3.4s`, faulting at exact page boundaries (`far=0x7999e40000`, `x11=0x7999e3fff4`). Bypassed by `override_00B3EC80` ([runtime.cpp:20297](../phase2/src/runtime/runtime.cpp#L20297), `230582b`); audit all scalar `addss`/`subss`/`mulss`/`divss`/`minss`/`maxss`/`sqrtss` emitters before the next full rebuild.
3. **`cmpxchg16b` alignment warning ([runtime.cpp:24832](../phase2/src/runtime/runtime.cpp#L24832)):**
   `__atomic_compare_exchange((U128*)p, ...)` triggers `-Watomic-alignment` (8-byte expected vs 16-byte required on AArch64); verify caller alignment / libatomic fallback post-stability (see [POST_REBUILD_RESEARCH.md](../POST_REBUILD_RESEARCH.md#22-cmpxchg16b--16-byte-alignment-known-warning)).
4. **`call [rsp+N]` / `call reg` push-before-eval ([emitter.py:475-489](../phase2/scripts/lifter/emitter.py#L475-L489), caught `postlift183`):**
   Both `X86_OP_MEM` (line `477`) and `X86_OP_REG` (line `487`) emit `self.stack_push(out, ...)` *before* evaluating the callee expression (`ac_dispatch(c, l64(c.rsp + 0x70))`), reading `[orig_rsp+0x68]` (`this_obj`) instead of `[orig_rsp+0x70]` (`fn_ptr`). PE `.text` contains **`689`** `ff 54 24` (`call [rsp+disp8]`) sites; currently worked around for all **58** verified HSM dispatchers via `hsm_ev0_override` (both `kRvaOverrides` and link-time `sub_` wrappers).
5. **Bare-RVA `lea reg, [rip+disp]` vs static `.data` `0x140000000` (caught `postlift182`, re-confirmed `postlift290`–`293`):**
   Lifted `lea [rip+disp]` emits bare RVAs (`0x04220410`, `0x047B05A0`) while static `.data` holds `0x140000000`-based VAs (`0x144220410`, `0x1447B05A0`), breaking pointer equality inside both HSM init (`0x00869BC0`) and UI `ItemsControl` / `CollectionWrapper` (`sub_01542B40`, `25` static `.data` slots affected).

### Other Lifter, Clang & Android Host Lessons
- **Dual-mode `xlate()`:** Translates both bare RVAs (`< kSizeOfImage`) and full VAs (`0x140000000+`), letting host heap pointers pass through untouched.
- **Image-layout blob vs. raw file offsets:** Copying PE sections from `raw_ptr` instead of `blob + rva` shifted `.text`/`.rdata` by `0xA00` and `.pdata` by ~11 MB (giveaway: `IMAGE_TLS_DIRECTORY` parsed as ASCII CRT text).
- **Null-load UB in SSE stores:** Emitting `_mm_loadu_ps((const float*)0)` lets Clang `-O1`/`-O2` legally delete preceding null guards and entire functions. Fixed mechanically via [fix_sse_store_sources.py](../phase2/scripts/fix_sse_store_sources.py).
- **Force-included SSE `xlate()` wrap:** Ten intrinsics wrapped via `-include` [sse_xlate_wrap.hpp](../phase2/include/sse_xlate_wrap.hpp) *after* `ac_runtime.hpp` so runtime helpers avoid double-translation.
- **Clang `-fhalf-no-semantic-interposition`:** With `-Wl,--allow-multiple-definition`, Clang still inlines small `STV_DEFAULT` same-TU callees in `-fpic` mode. Always check callers emit `bl` via `llvm-objdump` before expecting a callee override to fire.
- **Operand width mismatches:** 8-byte helpers on 4-byte x64 ops caused `0xd0`-byte `rsp` drift.
- **SSE4.2 & Itanium TLS:** `pcmpistri` / `movshdup` lowered in [ac_sse42_helpers.cpp](../phase2/src/runtime/ac_sse42_helpers.cpp); missing `_ZTH` wrappers for `thread_local` globals stubbed under `-Wl,--no-undefined`.
- **Android `seccomp` blocks `io_uring`:** Init-time and runtime fallback to `pread64` is mandatory ([forge_io_uring.cpp](../phase3/src/io/forge_io_uring.cpp)).
- **Size, 16 KB page alignment & export lock:** `-ffunction-sections -fdata-sections -Wl,--gc-sections`, 5-export `exports.map`, and `llvm-strip --strip-unneeded` shrunk Phase 2.5's `.so` from **3.9 GB → 388.7 MB** with `-Wl,-z,max-page-size=16384`. Incremental dev builds (`libacorigins.so` ≈ **902 MB** with symbols) compile single `.o`s with `-O1 -g0` (`ninja -j 2`) and link with `--threads=1` (`link_sym_t1.cmd`) on 12 GB RAM.
- **`logcat -c` timing:** Run `logcat -G 8M` and `logcat -c` *before* `am start`, otherwise `surfaceCreated` Vulkan init logs are wiped.

---

## 4. `NO_PDATA` Leaf Interpreter, `leaf_is_func_entry()` & `leaf_step` ISA

The two-pass `NO_PDATA` interpreter (`leaf_dispatch` / `leaf_step` in [runtime.cpp](../phase2/src/runtime/runtime.cpp#L23954)) executes frameless leaf functions directly from `pe_image_blob.bin` (Pass 1 validates CFG reachability, Pass 2 executes with a 4M-step budget for bulk zero-fill initializers like `0xA664F0`).

### `leaf_is_func_entry()` Auto-Dispatch (`postlift150`, `8d36687`)
Prior to `postlift150`, a frameless `NO_PDATA` stub doing a forward conditional tail-jump `< 64 KiB` into a real compiled function (e.g., `0x015456C0 → 0x0154CF30`) forced Pass 1 to try interpreting the callee's prologue and fail. Adding `leaf_is_func_entry(uint32_t rva)` (binary-searching `g_ac_function_table` plus `kRvaOverrides`, [runtime.cpp:23954](../phase2/src/runtime/runtime.cpp#L23954)) lets Pass 2 tail-call `dispatch_direct()` straight into any compiled/overridden entry — producing a **+74s single-commit uptime jump (`289s → 362s`)**.

### Notable `leaf_step` Extensions Added During Bring-Up
- **SSE1 / scalar float:** `addps/subps/mulps/divps/minps/maxps`, `andnps/orps`, `cmpps`, `movmskps`, `ucomiss/comiss`, `sqrtps/ss/sd`, `rsqrtss/ps`, `rcpss/ps`, `unpcklps/hps`, `movlps/hlps/hps/lhps` loads/stores (`postlift7`, `10`, `65`, `144`).
- **SSE2 integer / double / conversions:** `pextrw`, `pinsrw`, `pmovmskb`, `movd`, `cvtdq2ps`, `cvtsi2ss/sd`, `cvttss2si/sd2si`, `cvtss2sd/sd2ss/pd2ps/ps2pd` (`0F 5A`), `cvtdq2pd/cvtpd2dq/cvttpd2dq` (`op2==0xE6`), `punpck*`, `pshufd`, `psll*/psrl*/psra*`, **`66 0F 73` shift-imm (`psrlq /2`, `psrldq /3`, `psllq /6`, `pslldq /7`, `postlift191`)**, `pand/pandn/por/pxor`, `pcmpgt/pcmpeq b/w/d`, `padd/psub b/w/d/q`, `packsswb/packuswb/packssdw`, `paddusb/usw`, `psubusb/usw`, `pminub/maxub/pminsw/maxsw`, generalized `cmpss/sd/ppd/pps` (`0xC2`) (`postlift8`, `9`, `24`, `66`, `70`, `71`, `106`, `127`, `145`, `158`, `191`).
- **Bit / integer / system:** `rol/ror`, `bsf` (`0F BC`), fixed 32-bit `bsr` (`0F BD`), `cbw/cwde/cdqe` (`0x98`), `prefetchw` (`0F 0D`), `0F AE` (`ldmxcsr`/`stmxcsr`/fences using `c.mxcsr`), `lock add/or/and/sub/xor [mem], imm`, and 11-byte segment-hinted MSVC NOPs (`66 66 2E 0F 1F ...`, prefix cap raised to 10) (`postlift11`, `14`, `25`, `26`, `62`, `64`, `105`, `154`).
- **Known caveat (`postlift55`):** `leaf_step` returns full VA (`kImageBase + rva`) on `lea [rip+d]`, whereas lifted shards sometimes store bare RVAs — watch dual-sentinel checks like `0x047B05A0` vs `0x1447B05A0` (handled in `override_009C3BE0`, `override_009B8250`, `override_01595129`).
- **Recursion cap (`postlift69`):** `thunk_dispatch` depth raised `8 → 64` (`5dd72d8`) for 114-frame recursive chains (`sub_008829B0`).

---

## 5. Notable Runtime Overrides & Post-Rebuild Fixes (`postlift1`–`264`)

Current table counts in [runtime.cpp](../phase2/src/runtime/runtime.cpp): **`871` `kRvaOverrides`** (lines `22757..23630`, O(1) 2048-slot open-addressed hash `g_ov_keys`/`g_ov_fns`) and **`42` `kRvaShims`** (lines `1048..1091`), plus **`kHostTrampBase = 0x200000000`**.

| Override / Fix | Location | Commit | Root Cause & Effect |
|---|---|---|---|
| `override_0084C2D0` / `C340` | [runtime.cpp:20167](../phase2/src/runtime/runtime.cpp#L20167) | `b402e28` | `norm_pe_va()` normalizes bare-RVA `lea [rip+disp]` pointers to `0x140000000+`, unlocking HSM transitions (`act_cnt=2, tcnt=3→5`, registers `0x01331460`). |
| `hsm_ev*` overrides (×`220`) | [runtime.cpp:20211](../phase2/src/runtime/runtime.cpp#L20211) | `0dadb19`..`488f9fd` | Templated fixes for `emitter.py:475-489` `call [rsp+0x70]` off-by-8 across **`220`** HSM dispatchers (`ev0`, `ev1`, `evn`, `ev1_u8`, `ev2_u8`, `ev3`; `kRvaOverrides` + link-time `sub_` wrappers). |
| `override_032A85B0` | [runtime.cpp:13028](../phase2/src/runtime/runtime.cpp#L13028) | `ee06cbc` | Exact native `NO_PDATA` Havok packed-keyframe unpack (loads bias `0x038E1400`, scale `0x046F9D30`). |
| `override_02382AC0` | [runtime.cpp:12756](../phase2/src/runtime/runtime.cpp#L12756) | `5eb0605` | 40-case switch factory decoded from PE → unlocked **`4/4 BinkClose`** (incl. `pc_WarningSaving.mp4`). |
| `override_016855C5` | [runtime.cpp:13011](../phase2/src/runtime/runtime.cpp#L13011) | `628450d` | Tail-chunk refcount-release epilogue. |
| `override_0085B1F0` | [runtime.cpp:12851](../phase2/src/runtime/runtime.cpp#L12851) | `4e690fa` | 13-case switch (cases `0x12..0x1E`) → entered 3D render loop (`idxInst=22,126`, `88` pipelines). |
| `override_00967ED0` | [runtime.cpp:21430](../phase2/src/runtime/runtime.cpp#L21430) | `311227c` | Quarantined 6-face cubemap camera loop tail of `sub_0093F090` (cleared post-`ENTER` transition). |
| `0x0082BFC0` direct call | [host_win32.cpp:696](../phase2/src/shim/host_win32.cpp#L696) | `311227c` | `DispatchMessageA` feeds 48 B `RAWINPUT` directly to lifted `sub_0082BFC0`, bypassing 28 B quarantined stub `0x02BF0E40`. |
| `override_027DB2AE` | [runtime.cpp:19826](../phase2/src/runtime/runtime.cpp#L19826) | `0dadb19` | Shared tail for switch cases 3..8 of `sub_027DB090` (jumped via `dispatch_direct`). |
| `override_00875280` | [runtime.cpp:8833](../phase2/src/runtime/runtime.cpp#L8833) | `468c570` | Fixed `kind == 2u` (`AND` region) child layout offset (`cur_off = child_sz` per PE `0x00875364`), clearing `SIGSEGV 0x10000004c` (`+70s`). |
| `is_empty_mip_sentinel()` | [runtime.cpp:18354](../phase2/src/runtime/runtime.cpp#L18354) | `01e2b42` | Handles both bare RVA `0x047B05A0` and full VA `0x1447B05A0` across all 6 `override_01594F50` cases. |
| `override_007FF420` | [runtime.cpp:14218](../phase2/src/runtime/runtime.cpp#L14218) (L`14310`) | `b4ab8de` | Fixed typo `0x034EEF20` (`" J6B "`) → `0x034EEEC0` (`"Data%s.forge"`). Unblocked `DataPC_SharedGroup_00/01/02.forge` mounting. |
| `override_008136C0` | [runtime.cpp:17982](../phase2/src/runtime/runtime.cpp#L17982) | `8d1ec3b` | Package lookup (`arg7` vector fix stopped overwriting `mgr`'s vtable with vector buffer). |
| `override_00B75F30` | [runtime.cpp:18080](../phase2/src/runtime/runtime.cpp#L18080) | `3eee9a4` | Fixed 1-bit `BindFlags` right-shift (`RTV 0x20`, `DSV 0x40`, `UAV 0x80` — see [ANVIL_AND_VULKAN.md](ANVIL_AND_VULKAN.md#2-the-113-split-bindflags-bug-override_00b75f30)). |
| `override_007EF850` | [runtime.cpp:18220](../phase2/src/runtime/runtime.cpp#L18220) | `a350ca0` | Clean-room bounds-checked `LZO1X-1` decompressor replacing `LZOPRO_LZO1X_W03_15`. |
| `override_01C41850` | [runtime.cpp:19331](../phase2/src/runtime/runtime.cpp#L19331) | `17445c6` | Observer loop calling `l64(c.rsp + 0x70)` (previously jumped to heap `rcx=0x79bf36fe90` at `postlift163`). |
| `override_01595129` | [runtime.cpp:19382](../phase2/src/runtime/runtime.cpp#L19382) | `7e10bed` | Quarantined switch case 2 of `sub_01594F50` (dual-sentinel `0x047B05A0` + high-32 `lock xadd +0x100000000`). |
| `override_0076FFDC` | [runtime.cpp:20255](../phase2/src/runtime/runtime.cpp#L20255) | `731bde0` | Quarantined JudyL chained chunk using pop table `kImageBase + 0x034E69F9` + shared epilogue `0x0076F98F`. |
| `override_00B3EC80` | [runtime.cpp:20297](../phase2/src/runtime/runtime.cpp#L20297) | `230582b` | 3D float→u8 normalizer/mip generator using 4-byte scalar reads to avoid `ldr q3` page-boundary `SIGSEGV`. |
| `override_00B4DF40` | [runtime.cpp:20466](../phase2/src/runtime/runtime.cpp#L20466) | `257ae3a` | Full switch + all 7 cases (`0x00B4DF63..0x00B4E07D`). Cleared crash barrier past **`670s+` / `Present(2400)`**. |
| `override_02F9FC40` / `FD10` | [runtime.cpp:20524](../phase2/src/runtime/runtime.cpp#L20524) | `92dc8ad` | `NO_PDATA` lock-free 64-slot tagged freelist pop/push (`stride 0x750`, `__atomic_compare_exchange_n`). |
| `override_014F5330` | [runtime.cpp:20850](../phase2/src/runtime/runtime.cpp#L20850) | `06eca9c` | Workaround for `emitter.py:841` `movq` u32 truncation (`sub_01501E90+5548`). |
| `0x02CEAC80` / `AEA0` | [runtime.cpp](../phase2/src/runtime/runtime.cpp) | `c78b49f` | Raw PE `ff c0 inc eax` truncating `>4 GiB` Wwise bank cursor → full 64-bit increment (only 2 hits in `.text`). |

---

## 6. Bring-Up Diagnostic Playbook

1. **Exact `.pdata` chain walk first:** Mask `UnwindData & ~0x1`, walk `UNW_FLAG_CHAININFO` recursively with a visited-RVA guard, and override the entire broken subtree together.
2. **Check Clang inlining with `llvm-objdump`:** Confirm same-TU callers emit `bl` before expecting a callee override to take effect.
3. **`SEGV` trace ring buffer + ARM64 fault decode:** Dump the last 24 dispatched RVAs, fault address, registers, and faulting ARM64 opcode; `"MZ\x90\x00\x03\x00\x00\x00"` + `off` (`0x300905a4d + off`) immediately flags a `NULL` guest vtable read.
4. **Scoped `AbiWatch` frame-balance guards:** Assert `c.rsp == entry_rsp + 8` and nonvolatile survival right at the offending callee.
5. **No blind skips or fake `S_OK`:** Reconstruct every override strictly from bounded PE disassembly (`begin_rva..end_rva`), and tag every graphics/audio/video behavior `[REAL]` vs `[STUB]`.

---

## 7. Selected Bring-Up Milestone Timeline

*(Full per-split log published publicly in [BRINGUP_HISTORY.md](BRINGUP_HISTORY.md).)*

| Split | Commit | Milestone |
|---|---|---|
| `postlift15` | `0895e9f` | Cleared all of `sub_0159C1E0` (Havok, Wwise, JSON, OpenSSL, libcurl); entered DXGI init |
| `postlift23` | `cb4bf8a` | Minimal refcounted `ID3DBlob` from `D3DCompile`; cleared input-layout synthesis |
| `postlift29` | `d325649` | Captured early `ACOrigins-VK` startup (`Adreno 730, API 1.1.128`) & first `DataPC.forge` parse |
| `postlift30` | `69c5df9` | Full 142-shard rebuild (`03:36:19`) fixing `crc32v(w*8)`, 16/32-bit `bsrv()`, and `SetFilePointer` |
| `postlift36` | `92d5ec3` | Wired `GetFileAttributes*` asset resolution → mounted `.forge` archives, alive `>25s` |
| `postlift51` | `d49474a` | Fixed `override_0061E4E0` `c.r8=capacity` & `C://` double slash → real `.forge` streaming (`rf-badh` `2.2M → 0`) |
| `postlift53` | `29487b1` | Vendored real Oodle (`ooz` + `Lzb16`), fixed 14-arg ABI → `oodle-ok #0` (`"Default Diffuse Texture"`) |
| `postlift56` | `a350ca0` | Clean-room `LZO1X-1` `override_007EF850` (`lzo-ok`) |
| `postlift76` | `6a5a591` | Per-thread TEB + cloned `.tls` block eliminated `sub_0060F560+492` race |
| `postlift77` | `09bbf53` | Cleared reflection stack (`ACOrigins-VK` `1,815 → 6,752` shaders) |
| `postlift100` | `b4e1b81` | First **`Present(frame=0) [REAL swapchain]`** |
| `postlift102` | `78aa157` | Fixed `VirtualFree`/`VirtualQuery` → first `ClearRenderTargetView` + first `Draw(vtx=4, start=0)` |
| `postlift103` | `17f3ff3` | Swept 68 proven pure epilogues; deduplicated shader-fallback logs (`7,100 → 372` lines) |
| `postlift118`–`119` | `a9b0afb` / `f3af7da` | Ported Vulkan backend to **1.1 core + classic `VkRenderPass`**; hw-BCn (`2,297`), pooled deferred cmdlists |
| `postlift121`–`125` | `0eca199`..`32aedbf` | Live WASAPI → `AAudio` (`48 kHz/2ch/F32`) + `Init.bnk` loaded (`pck_mounted=20/29`, `flag_4278FF0=1`) |
| `postlift131`–`136` | `f5f6712`..`4c449ba` | Real `VkGraphicsPipeline`/`VkDescriptorSet`, live `ISGN`, **`pack_ok=6,744/6,744` (`fallback=0`)** |
| `postlift138` | `33811a1` | Fixed CS `DescriptorSet 2` → real `Dispatch` (`disp=2(real=2)`, `pfail=0`) |
| `postlift143` | `b4ab8de` | Fixed `override_007FF420` `' J6B '` typo → mounted `SharedGroup_00/01/02.forge` |
| `postlift150` | `8d36687` | `leaf_is_func_entry()` jumped uptime `289s → 362s` (`+74s`) |
| `postlift161` | `257ae3a` | `override_00B4DF40` → zero crashes past **`670s+`**, `Present(2400)` |
| `postlift166`–`167` | `17445c6` / `4be3a07` | Android 15 `setDataSourceFd` + real `GuestBink` / NV12 YUV upload (`Epilepsy` + `UbisoftLogo` decoded) |
| `postlift168` | `3eee9a4` | Fixed 113-split `override_00B75F30` `BindFlags` shift (`null=0`, `off=3840`) |
| **`postlift169`** | **`d045ddd`** | **Offscreen RTV/DSV `VkRenderPass` cache → first live rendered golden-bronze Ubisoft logo & disclaimer frames!** |
| `postlift170`–`173` | `68c8fe2`..`7343f89` | `VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR`, resize `VkSurfaceKHR` recreate, `guest_w`/`guest_h` → upright centered 16:9 framing (`99.0%` crop) |
| `postlift177`–`179` | `01e2b42`..`17b00a8` | `is_empty_mip_sentinel()` in `override_01594F50`; pinned `0x02BF1E00` spinning on `0x04BAE14F=1 && f1da=0` |
| `postlift180`–`181` | `938ad89` / `d82df7f` | Confirmed `0x04BAE14F=1` is intentional `.CRT$XCU` ctor (`0x349cda8 → 0x00156880`) and HSM table was empty (`tcnt=0`) |
| `postlift182` | `b402e28` | `norm_pe_va()` in `override_0084C2D0`/`C340` unlocked HSM transitions (`act_cnt=2, tcnt=3→5`, registered `0x01331460`) |
| `postlift183` | `0dadb19` | `override_005DA460` + 58 `hsm_ev0_override` (`kRvaOverrides` + `sub_` wrappers) + `override_027DB2AE`; `0x01331460` polled 4× |
| **`postlift184`** | **`468c570`** | Fixed `override_00875280` `kind==2` overlap (`429s`, `Present(900)`, `bcnHw=2320`); new stop `0x032A85B0` |
| **`postlift185`–`189`** | `7822797`..**`7d9bedf`** | **Startup `360.90s → 91.08s` (`3.96×`!)**, `Tap 86.60s`, `CsShard`/`SrwShard`, `pread64`, 8 hot overrides, `ZIP_STORED` `16 KB` APK |
| `postlift190`–`194` | `ee06cbc`..`488f9fd` | Cleared `0x032A85B0`, `66 0F 73` shift-imm, expanded `hsm_ev*` overrides `58 → 220` |
| **`postlift195`** | **`5eb0605`** | `override_02382AC0` (40-case switch) → **`4/4 BinkClose`**, incl. `pc_WarningSaving.mp4` (`fn=180/180`) |
| **`postlift197`–`198`** | `e02e92a` / **`ef70a8a`** | **Live MP4 AAC → `AAudio`** (`clip_ring`, 3-arg `BinkSetVolume`, fresh `open()` fd; `peak=0.7075`, `nz=556,976`) |
| `postlift199` | `63d8a45` | `XINPUT_STATE` 16 B, `GetKeyboardState`, `PeekMessageA`, `MainActivity`/`NativeBridge` JNI (`7/7` keys) |
| **`postlift205`–`210`** | `9079c24`..**`0f8196d`** | `Draw*Indirect`/`DispatchIndirect` → pinned **`0x2FA00000` (799M idx)** KGSL TDR → fixed `StructuredBuffer` view (`2,001 → 66 ms`, `0` `-4`!) |
| **`postlift211`–`212`** | **`c55b561`** / `6529934` | **First *AC Origins* 3D Title Logo** + `ANativeWindow` lifetime + reverse-Z `D32_SFLOAT_S8_UINT` (`vk=130`) |
| **`postlift215`–`219`** | **`228837f`** | `Texture3D`/Cube/Array, `B10G11R11`/stencil/`indBlend`, `csBoth=31,905` `GENERAL` fix → **`0` halftone / `0` `5×2` cutouts** |
| **`postlift230`–`239`** | **`b93ce68`** | `64 MiB` `dyn_buf` ring, `ClearUAVUint` fix, `OMSetRTAndUAVs` `KEEP`, `SRV-STENCIL`, beveled gold 3D Title Logo (`postlift237`) |
| **`postlift240`–`244`** | **`311227c`** | `siWwo`/`siRwo`, `4 MiB` `cpu_mirror` page-diff, `RAWINPUT → sub_0082BFC0`, `override_00967ED0` (post-`ENTER` transition!) |
| **`postlift246`–`248`** | `5b55951`..`b156155` | `A8_UNORM` swizzle, real `GenerateMips`, **`6,778` `SPAK` (`0` fallbacks)**, pooled `SnapBuf` (`VmSwap 243 → 19 MiB`) |
| **`postlift251`–`253`** | `d740c9d`..`1475a91` | `geom`/`tess`, XInput latch + DPAD, touch → `1920×1080` cursor + `RIM_TYPEMOUSE` → **live `Play` highlight** |
| **`postlift256`–`264`** | **`3dcf5cd`** | `dualSrcBlend`, `sub_views`/`gen_rt_mask` (`OPS99(RT)` gone), `bcn-zero` (`#22`/`#23`), `vb_strides[0..7]`, `cpu_mirror` coherence → **`3/3` crisp Main Menu (`postlift259`)**, clean `366s` verify (`PROBE_LEAKS=0`) |
| `postlift265`–`274` | *(private)* | Pinned `t81`/`cs_f4b4` indirect-draw flash (`D3D11_BUFFER_SRV`/`UAV` `FirstElement`/`NumElements` + `D3D11_FEATURE_THREADING` + `DRAW_INDIRECT` barriers) → **flash-free Main Menu** |
| `postlift275`–`289` | *(private)* | Local `UPLAY_SAVE_*` (`AC4BF[8]`/`[58]`), `Documents/`/`dlc_`, `35` `GetProcAddress` APIs (`CondVar`, locale, `GetCurrentPackageId=15700`, 8-core LPI), monotonic `XINPUT_STATE.dwPacketNumber` |
| `postlift290`–`293` | *(private)* | Found `sub_01542B40` bare-RVA `WeakPtr::Null` mismatch (`25` `.data` slots) + UI `movq` hits (`0154FB10`/`01574070`/`013638B0`) → **all 4 dynamic UI pages live** |
| `postlift294`–`300` | *(private)* | Post-New Game targets (`0x02387400` 49-case switch, `sub_00857AC0`, `0x00ADB200` `0xFFFF` scan), `6,785` `SPAK` (`0` fallbacks); open `194 KB` post-NG black screen |
| `postlift301`–`305` | *(private)* | Android 15 `dumpsys meminfo`/`SwapPss`/zRAM/`DT_RELR`/TBDR research + `exit-info` check + named-thread profiling (`ac_3252f84` `96.2%` post-UI spin); 4/4 UI pages verified @`frame=6000` |
