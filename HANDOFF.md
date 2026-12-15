# HANDOFF - AnvilNext 2.0 / AC Origins ARM64 Port (Phase 4)

Date: 2026-12-13. All state below is from the current working tree on disk. Nothing is committed.

## 1. Project Overview & Target

- Source binary: `E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe`
  (x86-64 PE, ImageBase `0x140000000`, PE entry RVA `0x3244DFC`). This is the cracked CODEX copy:
  uPlay is emulated, there is no real Steam path. No Steam integration is needed.
- Method: static recompilation ("lifting") of x86-64 to C++ functions with signature
  `void sub_XXXXXXXX(ac::CPUContext&)`. Guest state lives in `ac::CPUContext`; guest control flow
  between lifted functions goes through `ac::ac_dispatch` (accepts bare RVAs and full VAs via
  `xlate()`). Win32 imports go through IAT stubs (`kImportStubBase`) and host shims.
- Output: `arm64-v8a` shared library `libacorigins.so`, loaded by a thin bootstrap APK
  (`com.acorigins.port`) that calls `JNI_OnLoad` / `ac_host_main`.
- Current milestone: engine boot/initialization. Rendering is not complete: Vulkan `Draw*` /
  `Dispatch` are still recorded no-ops (deferred work, not a launch blocker).
- Device: Lenovo TB320FC (ZUI 17.0.373_260912_ROW, build `AQ3A.240812.002`, Android 15),
  SoC SM8475 (Snapdragon 8+ Gen 1), Adreno 730, arm64-v8a. ADB serial `HA21MMD4`.
- Export gate (must stay exactly 5 symbols):
  `JNI_OnLoad`, `ac_host_main`, `ac_input_inject_gamepad`,
  `ac_input_inject_mouse_delta`, `ac_register_touch_callback`.
  JNI bindings only via `RegisterNatives`; no exported `Java_*` symbols.

## 2. Build, Deploy & Test Commands

Incremental native build (expected 1-2 TUs, a few seconds):

```powershell
Set-Location F:\AC-ORIGIN\phase2\build
F:\AC-ORIGIN\tools\.venv\Scripts\ninja.exe -j 2
```

- Do not delete `F:\AC-ORIGIN\phase2\build`; a full rebuild is very expensive.
- Do not run `cmake` reconfigure unless a CMake file actually changed.
- `link_sym.cmd` depends on `-Wl,--allow-multiple-definition`; the normal build also has it.

Unstripped/symbolized relink (needed for addr2line; takes ~1 minute, ~576 MB output):

```powershell
cmd /c F:\AC-ORIGIN\phase4\link_sym.cmd
```

Produces `F:\AC-ORIGIN\phase2\build\libacorigins_sym.so` and
`F:\AC-ORIGIN\phase4\acorigins_symbols.map`.

Full device cycle (export gate -> APK -> install -> launch -> logcat):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File F:\AC-ORIGIN\phase4\tools\test_cycle.ps1 -Tag <tag> -WaitSeconds 30
```

- Flags: `-Tag <label>`, `-WaitSeconds <n>`, `-SkipBuild` (reinstall existing APK).
- Internally: `verify_exports.ps1` (export gate, must PASS), then
  `build_apk.ps1 -UseBackupDex`, then `adb install -r -g`, then taps the Launch button via
  UI dump, then clears/collects logcat.
- Outputs:
  `F:\AC-ORIGIN\phase4\logs\device_<tag>.log`,
  `F:\AC-ORIGIN\phase4\logs\device_<tag>.crash.log`,
  `F:\AC-ORIGIN\phase4\logs\device_<tag>.ui.xml`.
- ADB binary: `F:\AC-ORIGIN\tools\android-sdk\platform-tools\adb.exe`.
  Run `adb start-server` if the device shows offline.

Symbolize tombstone PCs (module-relative addresses printed by debuggerd):

```powershell
F:\AC-ORIGIN\tools\android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-addr2line.exe `
  -f -C -e F:\AC-ORIGIN\phase2\build\libacorigins_sym.so <pc1> <pc2> ...
```

PE disassembly helpers (Python venv has pefile/capstone):

```powershell
F:\AC-ORIGIN\tools\.venv\Scripts\python.exe F:\AC-ORIGIN\phase4\disasm_range.py <startRVA> <endRVA>
F:\AC-ORIGIN\tools\.venv\Scripts\python.exe F:\AC-ORIGIN\phase4\disasm_any.py <RVA>
```

`disasm_range.py` does not stop at `ret`, so it is the right tool for split/fall-through code.

## 3. Key Files & Guardrails

| Path | Role |
|---|---|
| `F:\AC-ORIGIN\phase2\src\runtime\runtime.cpp` | Main fix surface: `ac_dispatch` (~L1164), `kRvaShims` (L859), `kRvaOverrides` (L1002), `ov64_*`/`override_0064BCB0` (L920-999), link-time wrapper at L1420, `ac_init_image` (L457), SEGV handler, dispatch trace ring |
| `F:\AC-ORIGIN\phase2\CMakeLists.txt` | Source order (core before generated, L77-80), link options incl. `-Wl,--allow-multiple-definition` (L96) |
| `F:\AC-ORIGIN\phase2\src\shim\host_core.cpp` | Heap/CRT shims (HeapAlloc/LocalAlloc/GlobalAlloc zeroing) |
| `F:\AC-ORIGIN\phase2\src\shim\host_misc.cpp`, `host_win32.cpp`, `host_internal.hpp` | Win32/CRT host behavior |
| `F:\AC-ORIGIN\phase2\src\generated_shims\import_shims.cpp` | IAT shims; edit only for an actually unshimmed import |
| `F:\AC-ORIGIN\phase2\src\generated\**\*.cpp` | Lifted output. Do not open/read in full |
| `F:\AC-ORIGIN\phase4\tools\test_cycle.ps1` | One-command device cycle |
| `F:\AC-ORIGIN\phase4\link_sym.cmd` | Reproducible unstripped relink + map |
| `F:\AC-ORIGIN\phase4\acorigins_symbols.map` | Link map for the current symbol build |
| `F:\AC-ORIGIN\phase2\src\runtime\function_table.inc` | Lifted-function membership lookup |

Guardrails:

- **Never read generated sources in full.** They are huge: `batch_03_engine_core\part_003.cpp`
  is 106,736 lines; `batch_01_math_simd\part_008.cpp` is 351,032 lines. Use `Select-String` /
  `rg` with exact symbols or RVAs, or fix at the dispatch/link layer.
- The split function relevant to this port is in
  `phase2\src\generated\batch_03_engine_core\part_003.cpp` (bodies around L59797-59867,
  direct call site at L41231 inside `sub_0063C7C0`). Do not edit that file.
- Do not edit `phase2\src\generated\global_symbols.hpp`, `phase2\src\generated\*`,
  `phase2\src\vtable_thunks*`.
- Do not modify `phase2\include\ac_runtime.hpp` (agreed exception only if unavoidable).
- Do not edit `build.ninja` or read `imports.json` in full; query them with scripts.
- No blind stubs: never return a hardcoded `0`/`1` unless disassembly proves the real function
  has no memory/TLS/table side effects.
- Runtime code patching is forbidden (see section 5).
- The comment at `runtime.cpp:917-919` still mentions `install_entry_patches`; that mechanism
  was removed. The current 0x64BCB0 redirect is link-time only. Ignore/update the stale comment.
- Keep the 5-symbol export gate; `test_cycle.ps1` enforces it before building the APK.

## 4. Confirmed Fixes & Current Progress

Verified on device unless stated otherwise:

1. **HeapAlloc zeroing** (`host_core.cpp`): `HEAP_ZERO_MEMORY` is `0x8`; `LocalAlloc` and
   `GlobalAlloc` also honor zero-init. This cured the stale-garbage object crash.
2. **Generic CRT thunk prologue emulator** (runtime.cpp): fixed `0x3245490` and `0x3243750`.
3. **Exact shims added**: `0x3256D5C` (indexed accessor, stride `0x58`, base `0x477B840`)
   and `0x32528D8` (free wrapper). Current shim list ends at `runtime.cpp:900`.
4. **Root cause of the 0x64BCB0 crash**: `.pdata` splits one function into
   `0x64BCB0` / `0x64BCE6` / `0x64BD65`; chunk 1 falls through into chunk 2, chunk 2's success
   path falls into `0x64BD65`, and the real epilogue is `0x64BD6F` (not present in `.pdata`).
   The lifter truncated both fall-throughs. Exact host bodies `ov64_BD6F`, `ov64_BD65`,
   `ov64_BCE6`, `override_0064BCB0` now reproduce the machine code, including:
   - entry stores `rbp`/`rsi` at `[rsp+0x18]`/`[rsp+0x20]`, `push rdi`, `sub rsp,0xB0`,
     zero `[rsp+0xC0]`, `rbp=rdx`, `rsi=rcx`;
   - early exit if `rcx==0 || [rcx]!=0` (returns `rax=2`);
   - success: `ecx=0x30`, `operator new(0x30)` (`sub_03244464`), vtable `0x37E24E0`,
     fields copied from `[rax]`/`[rax+0x10]` to `+0x10`/`+0x20`, out-slot store via `rsi`;
   - `0x64BD65` runs `sub_0063EEC0`, then the epilogue `0x64BD6F`
     (`lea r11,[rsp+0xB0]; eax=2; restore rbp/rsi; rsp=r11; pop rdi; ret`).
   Registered in `kRvaOverrides` as `0x64BCB0`, `0x64BCE6`, `0x64BD65`, `0x64BD6F`.
5. **Link-time override for 0x64BCB0**: `runtime.cpp` defines the real mangled symbol
   `_Z12sub_0064BCB0RN2ac10CPUContextE` (L1420) as a 4-byte tail branch into
   `ac::override_0064BCB0`. `runtime.cpp.o` is linked before generated objects and
   `-Wl,--allow-multiple-definition` keeps the first definition, so the generated body is GC'd.
   Verified in `libacorigins_sym.so`:
   - call site `0x7e3e1c4`: `bl 0x6d301c0 <_Z12sub_0064BCB0...>`
   - wrapper `0x6d301c0`: `b 0x6d323c4 <ac::override_0064BCB0>`
   - `acorigins_symbols.map`: `sub_0064BCB0` is 4 bytes in `runtime.cpp.o`; the generated
     `part_003.cpp.o` version is gone.
   Device log shows `chunkfix-64bcb0`, and the previous `unknown-target 0xffff00000004` crash
   is gone.
6. **Current failure root cause (new, fully traced, NOT fixed yet)**: the SIGABRT handler slot
   is never initialized because `shim_03281A64` writes the wrong addresses.
   - PE `0x3281A64` is `mov [0x52A7C78],rcx; mov [0x52A7C80],rcx; mov [0x52A7C88],rcx;
     mov [0x52A7C90],rcx; ret` (verified by disassembly).
   - `runtime.cpp:826-833` currently stores to `0x52A7C78`, `0x52A7C70`, `0x52A7C68`,
     `0x52A7C60` - three of four addresses are wrong.
   - Security cookie at RVA `0x477B810` is `0x0000E596F2176460`; `cookie & 63 = 32`.
   - The decode used by `raise()` and `__acrt_get_sigabrt_handler` is
     `ror64(slot ^ cookie, cookie & 63)`.
   - With `[0x52A7C88] == 0` (uninitialized), decode yields
     `ror64(cookie, 32) = 0xF21764600000E596` - exactly the observed bad target.
   - `abort()` (`0x326F110`) calls `__acrt_get_sigabrt_handler` (`0x3281A34` -> `0x328190C`),
     sees that non-zero fake handler, calls `raise(SIGABRT)` (`0x3281A84`), which decodes the
     slot again and calls `0xF21764600000E596` via the CFG dispatch stub at `0x3474000`
     (`jmp rax`). That is the current crash.
   - Correct behavior after fixing the addresses: slot = cookie -> decode = 0 -> `abort()`
     skips `raise`, takes the fast-fail / `_exit(3)` path at `0x326F146`/`0x326F15A`.
   - The initializer `0x3281A64` is called (via shims) from `0x327566C`, which computes
     encoded-null = `ror64(0, 64-k) ^ cookie = cookie` and passes it to
     `0x32557F0`, `0x3272DC8`, `0x3281A64`, `0x327582C`, `0x325CCFC`.

## 5. Ruled-Out Theories & Hard Constraints

- **Runtime AArch64 trampoline/hot-patching is dead.** Android W^X/execmod denies re-granting
  `PROT_EXEC` on a modified file mapping. The attempt failed at stage 2
  (`patch-64bcb0 a=2 b=6c8189c788`), left the page RW, and produced
  `SEGV_ACCERR pc=0x6c8189c04c`. Do not retry; use link-time or dispatch overrides.
- **munmap / stale TLB / UXN are ruled out.** `segv-map` shows the image stays `r-xp`.
- **Naive `.pdata` fall-through scanning is useless** (~94k false candidates). Only patch
  sites confirmed by disassembly and call-flow.
- **No blind stubs.** Do not return `0`/`1` for unimplemented functions without proving no
  required memory/TLS/table side effects.
- **No JNI exports beyond the 5-symbol gate**; no `Java_*` symbol exports.
- **No Steam integration**; the source is the uPlay-emulating CODEX build.
- The generated code is not to be hand-edited; fixes belong in `runtime.cpp`,
  `generated_shims\import_shims.cpp` (unshimmed IAT only), or `CMakeLists.txt` (link policy).
- The SIGSEGV handler chains to libc debuggerd; `__builtin_trap()` (SIGTRAP) is used by
  `unknown_target`/`unsupported_insn`, so crashes are diagnosed from tombstones, not debugger
  attach.

## 6. Current Workspace State

- Git: branch `main`, last commit `b626de6` ("Phase 3: io_uring streaming, ..."). All Phase 4
  work is uncommitted. `phase2/src/runtime/` and `phase4/` are untracked.

Modified (tracked) files:

```
STATE_CHECKPOINT.json
phase2/CMakeLists.txt
phase2/PHASE2_EVIDENCE_REPORT.md
phase2/include/ac_runtime.hpp
phase2/src/android_host/host_android.cpp
phase2/src/shim/host_core.cpp
phase2/src/shim/host_internal.hpp
phase2/src/shim/host_misc.cpp
phase2/src/shim/host_win32.cpp
phase3/src/audio/xaudio2_aaudio.cpp
phase3/src/io/forge_io_uring.cpp
phase3/src/video/bink_mediacodec.cpp
```

Untracked:

```
nim_proxy.py
phase2/data/
phase2/scripts/check_extern.py
phase2/scripts/dump_sections.py
phase2/scripts/patch_sse42_traps.py
phase2/scripts/test_regex.py, test_regex2.py, test_regex3.py, test_regex4.py
phase2/scripts/verify_patch.py, verify_patch2.py
phase2/src/generated_sample/
phase2/src/generated_shims/
phase2/src/runtime/
phase2_fix_bundle.zip
phase2_fix_bundle/
phase3/include/
phase4/
work/cfg_validate/
work/cfg_validate20k/
work/ghidra_proj/
```

Build/runtime artifacts:

```
phase2/build/libacorigins.so               550,895,368 bytes  (built 14:33:55)
phase2/build/libacorigins_sym.so           576,475,184 bytes  (relinked 14:35:00)
phase4/android_app/build/acorigins-bootstrap-arm64.apk  550,998,494 bytes (14:36:02)
```

- The current tree compiles: last `ninja -j 2` exited 0 (only the known misaligned-atomic
  warning in `runtime.cpp:1407`), and `link_sym.cmd` exited 0 after adding the duplicate-symbol
  flag. No source edits were made after those builds.
- Latest device run: tag `chunkfix2`, APK pid 15208, thread tid 15423.
  - `F:\AC-ORIGIN\phase4\logs\device_chunkfix2.log`
  - `F:\AC-ORIGIN\phase4\logs\device_chunkfix2.crash.log`
  - `F:\AC-ORIGIN\phase4\logs\device_chunkfix2.ui.xml`
- Latest crash: signal 5 (`SIGTRAP`), code 1 (`TRAP_BRKPT`), fault address and absolute
  `pc = 0x6c7f5815e0`, `lr = 0x6c7f5815d8`, in `libacorigins.so`
  (`#00` module offset `0x6d305e0`, `ac::unknown_target`).
  Abort message: `unknown-target a=f21764600000e596 b=3474000`.
  Guest state at the trap: `rip=0x3474000`, `rsp=0x6c71d04ad0`, `[rsp]=0x3281cdb`
  (return into `raise()`); dispatch ring shows `0x3474000` then the bad target.
  Module-relative backtrace chain:
  `unknown_target -> ac_dispatch -> sub_03281A84 (raise) -> sub_0326F110 (abort) ->
   sub_0327E818 -> sub_03267788 -> sub_03272AB4 -> sub_03272A74 -> sub_03272D7C ->
   sub_032431E8 -> sub_0063E0C0 -> ov64_BCE6 -> sub_0063C7C0 -> sub_03242A14 ->
   sub_03242850 -> sub_005CD3CC -> sub_032758FC -> sub_03244C90 -> ac_run`.
- Golden rollback build: `C:\AC-ORIGIN-BACKUP\phase3_backends\libacorigins.so`.

## 7. Immediate Next Step

### 7a. 0x64BCB0 link-time override - already complete (verify only, do not redo)

The override is implemented and verified; the device log proves `override_0064BCB0` ran
(`chunkfix-64bcb0`) and the old crash is gone. If a future rebuild makes you doubt it, re-verify
with:

```powershell
Select-String -Path F:\AC-ORIGIN\phase4\acorigins_symbols.map -Pattern 'sub_0064BCB0|sub_0063C7C0'
F:\AC-ORIGIN\tools\android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-objdump.exe `
  -d --start-address=0x7e3e1b0 --stop-address=0x7e3e1d0 F:\AC-ORIGIN\phase2\build\libacorigins_sym.so
```

Expect the call at `0x7e3e1c4` to branch to the 4-byte wrapper (`0x6d301c0` in the current
build), which tail-branches to `ac::override_0064BCB0`. Addresses can shift after a rebuild;
re-derive them from the map.

### 7b. Actual next action - fix the SIGABRT signal-slot initializer

In `F:\AC-ORIGIN\phase2\src\runtime\runtime.cpp` (function `shim_03281A64`, currently L826-833),
replace the three wrong stores so the shim matches PE `0x3281A64` exactly:

```cpp
static void shim_03281A64(CPUContext& c) {
    // PE 0x3281A64: mov [0x52A7C78],rcx; mov [0x52A7C80],rcx;
    //               mov [0x52A7C88],rcx; mov [0x52A7C90],rcx; ret
    s64(0x52A7C78, c.rcx);
    s64(0x52A7C80, c.rcx);
    s64(0x52A7C88, c.rcx);
    s64(0x52A7C90, c.rcx);
    c.rsp += 8;
}
```

Also fix the stale comment above it. Keep the other shim logic untouched.

Then:

1. Rebuild: `Set-Location F:\AC-ORIGIN\phase2\build` then
   `F:\AC-ORIGIN\tools\.venv\Scripts\ninja.exe -j 2` (expect one TU: `runtime.cpp`).
2. Relink symbols: `cmd /c F:\AC-ORIGIN\phase4\link_sym.cmd`.
3. Run one device cycle:
   `powershell -NoProfile -ExecutionPolicy Bypass -File F:\AC-ORIGIN\phase4\tools\test_cycle.ps1 -Tag sigslot1 -WaitSeconds 30`
4. Inspect `F:\AC-ORIGIN\phase4\logs\device_sigslot1.log` and `.crash.log`.

Expected result: `__acrt_get_sigabrt_handler` decodes the slot to 0, `abort()` skips
`raise(SIGABRT)`, and the process takes the fast-fail / `_exit(3)` path instead of calling
`0xF21764600000E596`. No SIGTRAP at `unknown_target` for this path.

If the crash is gone but the process exits with code 3 (clean `_exit`), the next task is to find
why the game called `abort()` at all: trace the constructor chain
`sub_0063E0C0 -> sub_032431E8 -> ... -> sub_0326F110` (CRT abort) and check the preceding
failure/assert path. If the same unknown-target returns, capture the new `unknown-target`
value and decode the slot with `ror64(slot ^ cookie, cookie & 63)` to see whether the corrected
shim actually ran (add a one-shot `log_info("sigslot-init", ...)` if needed).
