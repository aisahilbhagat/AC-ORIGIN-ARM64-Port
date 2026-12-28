# Complete Post-Rebuild Bring-Up History (`postlift4` – `postlift184`)

Full public engineering chronicle published from the previously local-only `phase4/logs/postlift_batch_summary.md` (`563` lines), covering every incremental fix, diagnostic, ABI trap, rendering breakthrough, audio milestone, and video bring-up commit from **`postlift4`** (`2edb1c4`) through **`postlift184`** (`468c570`).

> **Clean-Room & Scope Note:** Contains only engineering summaries, RVAs, struct offsets, runtime metrics, and commit SHAs — zero game binaries, zero asset files, zero shader dumps, and zero full disassembly listings. Device serial identifiers have been replaced with `TB320FC` (Lenovo Legion Y700, SM8475 / Adreno 730, Android 15, stock Vulkan `1.1.128`).
>
> **WIP Accuracy Note:** The game is not running/playable yet — these discoveries reflect active bring-up through `postlift184` and may contain bugs or incomplete details that will be corrected as deeper code paths execute.

← Back to [README.md](../README.md) · Related: [Recompiler Notes](RECOMPILER_NOTES.md) · [AnvilNext 2.0 & Vulkan 1.1](ANVIL_AND_VULKAN.md) · [DX11/DXGI Matrix](DX11_DXGI_MATRIX.md) · [MSVC x64 Cheat Sheet](MSVC_X64_CHEATSHEET.md) · [Containers & Subsystems](ANVIL_CONTAINERS_AND_SUBSYSTEMS.md) · [Bink 2 & MediaCodec](BINK2_MEDIACODEC.md)

---

﻿### postlift4 â€” FIXED
- **Fix:** Fixed wrong ABI on `sh_UPLAY_USER_GetNameUtf8`, `GetTicketUtf8`, `GetAccountIdUtf8`, and `GetEmailUtf8` in `phase2/src/shim/host_win32.cpp` (0-arg functions returning `const char*` in `rax`, previously wrote host ptr to junk `a[0]` and returned `NULL`, triggering `strncpy_s` invalid-parameter â†’ `CrashHandler::TriggerCrash` `mov dword [2], 2`).
- **Result:** uptime `12s` | `.so` SHA `C8789595` | cleared `sub_00607C40+4344` (`sub_02BF16F0+2520`) -> new stop `unknown-target a=2f60e30 b=6277d0` (`leaf-fail-p1 a=2f60e30 b=2f60e69`, `sub_02BF16F0+3196` â†’ `sub_0159C1E0+8776` â†’ `sub_02F6A310+876`)
- **Git:** `2edb1c4` -> `PUSHED`

### postlift5 â€” FIXED
- **Fix:** Added `override_02F60E30` (+ `kRvaOverrides` entry) in `phase2/src/runtime/runtime.cpp` for the frameless `NO_PDATA` Havok flag updater (`leaf_step` stopped at `0x2F60E69 comiss`).
- **Result:** uptime `12s` | `.so` SHA `72CA8EC7` | cleared `0x02F60E30` (`sub_02F6A310` / `sub_02F6A1D0` / `sub_00EF9CC0` / `sub_00F17820`) -> new stop `unknown-target a=2d7b8f0 b=6277d0` (`leaf-fail-p1 a=2d7b8f0 b=2d7b921`, `sub_00F669A0+796` â†’ `sub_00F18B80+1228` â†’ `sub_02F58990+6444`)
- **Git:** `2c657c7` -> `PUSHED` (also includes prior uncommitted `split213`â€“`postlift3` edits in `runtime.cpp`)

### postlift6 â€” FIXED
- **Fix:** Added `override_02D7B8F0` (+ `kRvaOverrides` entry) in `phase2/src/runtime/runtime.cpp` for frameless `NO_PDATA` Havok `hkTransform::setMul` (`leaf_step` stopped at `0x2D7B921 mulps`), using local input copies to handle aliasing and `(const void*)`/`(void*)` `xlate()` casts.
- **Result:** uptime `12s` | `.so` SHA `048F8E8A` | cleared `0x02D7B8F0` & entered `0x032941B0` -> `0x03294080` -> new stop `unknown-target a=2d7a980 b=3294080` (`leaf-fail-p1 a=2d7a980 b=2d7a999`, `subps` in `hkRotation::isApproximatelyEqual`)
- **Git:** `4ca51cb` -> `PUSHED`

### postlift7 â€” FIXED
- **Fix:** Added SSE1 packed-float opcodes (`andnps`/`orps`, `addps`/`mulps`/`subps`/`minps`/`divps`/`maxps`, `cmpps`, `movmskps`, `ucomiss`/`comiss`) to `leaf_step` in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `12s` | `.so` SHA `7C8865F7` | cleared `0x02D7A980` and all of `sub_00F669A0` (`sub_0159C1E0+8776` â†’ `+9064`) -> new stop `unknown-target a=2c9a500 b=2c5a320` (`leaf-fail-p1 a=2c9a500 b=2c9a540`, `sub_014EC940` â†’ `sub_014EC9C0` â†’ `sub_02C5D340+1592`)
- **Git:** `b3e7236` -> `PUSHED`

### postlift8 â€” FIXED
- **Fix:** Added `66 0F C5` (`pextrw r32/r64, xmm, imm8`) to `leaf_step` in `phase2/src/runtime/runtime.cpp` for frameless leaf `0x02C9A500`.
- **Result:** uptime `12s` | `.so` SHA `859CE359` | cleared `0x02C9A500` (`sub_02C5D340+1592` â†’ `+2588` â†’ `sub_02C5D510+240`, into Wwise `0x02C5A720` with `rcx=48000`) -> new stop `unknown-target a=2c78b90 b=2c5a720` (`leaf-fail-p1 a=2c78b90 b=2c78baa`, `cvtsi2ss`)
- **Git:** `31248fe` -> `PUSHED`

### postlift9 â€” FIXED
- **Fix:** Added `F3/F2 0F 2A/2C` (`cvtsi2ss`/`cvtsi2sd`/`cvttss2si`/`cvttsd2si`) to `leaf_step` in `phase2/src/runtime/runtime.cpp` for Wwise sample-rate setter `0x02C78B90` (and sibling `0x02C78B30`).
- **Result:** uptime `12s` | `.so` SHA `79249681` | cleared `0x02C5D340` / `0x02C5D510` / `0x02C5A720` (`sub_014EC9C0+5220` â†’ `+6088`) -> new stop `unknown-target a=2ca0580 b=2c2e340` (`leaf-fail-p1 a=2ca0580 b=2ca05b1`, `sqrtss` in vec3 normalize)
- **Git:** `7322409` -> `PUSHED`

### postlift10 â€” FIXED
- **Fix:** Added `sqrtps`/`sqrtss`/`sqrtsd`, `rsqrtss`, `rcpss`, `min/max`, SSE2 scalar `add/mul/sub/div/min/maxsd`, and `ucomisd`/`comisd` to `leaf_step` in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `13s` | `.so` SHA `1A4E2923` | cleared `0x02CA0580` and all of `sub_02C61EB0` / `sub_014FA410` / `sub_014EC9C0` / `sub_014EC940` (`sub_0159C1E0+9064` â†’ `+12076`) -> new stop `unknown-target a=1413de250 b=627bf0` (`leaf-fail-p1 a=13de250 b=13de275`, 11-byte MSVC NOP `66 66 2E 0F 1F 84 00 00 00 00 00`)
- **Git:** `01e5e92` -> `PUSHED`

### postlift11 â€” FIXED
- **Fix:** Allowed x86-64 segment-hint NOP prefixes (`0x2E`/`0x3E`/`0x26`/`0x36`) and raised the prefix scan cap from 6 to 10 in `leaf_step` (`phase2/src/runtime/runtime.cpp`).
- **Result:** uptime `13s` | `.so` SHA `BA91D018` | cleared `0x013DE250`, `sub_00859660`, `sub_014027E0` (`sub_0159C1E0+12076` â†’ `+12852`, 33 frames deep) -> new stop `invalid_bytes a=31ddaba b=31ddaba` (quarantined `.pdata` chunk starting with `c3 ret` + embedded jump table)
- **Git:** `cf64e3a` -> `PUSHED`

### postlift12 â€” FIXED
- **Fix:** Added `override_031DDABA` (`kRvaOverrides` + global wrapper) in `phase2/src/runtime/runtime.cpp` for quarantined chained epilogue chunk starting at `c3` (`ret`) + embedded switch table.
- **Result:** uptime `11s` | `.so` SHA `656BB7CB` | cleared `0x031DDABA`, `sub_031DD760`, `sub_03187510` -> new stop `unknown-target a=317f2cf b=6277d0` (`leaf-fail-p1 a=317f2cf b=317f386`, JSON string-escape loop mid-chunk inside `[0x0317F2C0..0x0317F451)`)
- **Git:** `be68559` -> `PUSHED`

### postlift13 â€” FIXED
- **Fix:** Added `override_0317F2CF` (+ `kRvaOverrides` entry) in `phase2/src/runtime/runtime.cpp` for the mid-chunk JSON string-escape loop inside `[0x0317F2C0..0x0317F451)` (embedded switch tables `0x317F3D8`/`0x317F3FC`).
- **Result:** uptime `12s` | `.so` SHA `39D56EF0` | cleared `0x0317F2CF` and `sub_03145B50` (30 â†’ 34 frames deep into OpenSSL `0x033975C0` / `0x033BBA70` / `0x033BBE50`) -> new stop `unknown-target a=33ce1e0 b=33bbe50` (`leaf-fail-p1 a=33ce1e0 b=33ce229`, `rol edx, cl` in `lh_strhash`)
- **Git:** `5210f20` -> `PUSHED`

### postlift14 â€” FIXED
- **Fix:** Added `rol`/`ror` (`sub == 0`/`1` on `0xC0`/`0xC1`/`0xD0`â€“`0xD3`) to `leaf_step` in `phase2/src/runtime/runtime.cpp` for OpenSSL `lh_strhash` (`0x033CE1E0`).
- **Result:** uptime `12s` | `.so` SHA `6D48989E` | huge jump: `hb-disp` `0x173a10` â†’ `0x1b003a` (+247k dispatches, 43 frames deep into `libcurl` `0x0338C960` â†’ `0x03381AE0` â†’ `0x033824F0`) -> new stop `invalid_bytes a=3381da0 b=338c960` (quarantined `dprintf_Pass1` inside `libcurl`)
- **Git:** `ba17d66` -> `PUSHED`

### postlift15 â€” FIXED
- **Fix:** Added `override_033824F0` (`kRvaOverrides` + global wrapper) in `phase2/src/runtime/runtime.cpp` for `libcurl`'s `dprintf_formatf` (avoiding quarantined `dprintf_Pass1` `0x03381DA0`), delegating to `override_005D8D80` and fast-pathing `addtobuffer` (`0x3381940`).
- **Result:** uptime `12s` | `.so` SHA `5BBED230` | cleared ALL of `sub_0159C1E0` (Havok, Wwise, JSON, OpenSSL, libcurl), advanced `sub_02BF16F0+3196` â†’ `+3280` into DXGI init (`sub_00B9BD30` â†’ `sub_00B6B400` â†’ `sub_00B71C70`) -> new stop `SEGV 0x300905a9d` (`*(uint64_t*)0x140000000 + 0x50`) in `sub_00B71C70+9344`
- **Git:** `0895e9f` -> `PUSHED`

### postlift16 â€” FIXED
- **Fix:** Implemented `IDXGIFactory1::EnumAdapters`/`EnumAdapters1` and `IDXGIAdapter1` vtable (`GetDesc`/`GetDesc1`/`EnumOutputs`/`CheckInterfaceSupport`/`GetParent`, reporting Qualcomm Adreno 730) with `xlate()` in `phase4/src/gfx/vk_backend.hpp` and `phase4/src/gfx/vk_backend.cpp`.
- **Result:** uptime `12s` | `.so` SHA `B6470DFC` | cleared `sub_00B71C70`, `hb-disp` `0x1a9be3` â†’ `0x1b0d0a`, advanced `sub_00B6B400+1836` â†’ `+2724` -> new stop `SEGV 0x140000014` in `sh_GetSystemDirectoryW+256` (`sub_00008650+1680`)
- **Git:** `893cb1e` -> `PUSHED`

### postlift17 â€” FIXED
- **Fix:** Fixed reversed `(lpBuffer, uSize)` arguments in `sh_GetSystemDirectoryA`, `sh_GetSystemDirectoryW`, and `sh_GetWindowsDirectoryA` in `phase2/src/shim/host_core.cpp`.
- **Result:** uptime `12s` | `.so` SHA `498193E1` | cleared `sh_GetSystemDirectoryW`, `sub_00B64DC0`, `sub_00B6B400+2724` â†’ `+3888` (`hb-disp` `0x1b0d0a` â†’ `0x1b0e61`) -> new stop `unknown-target a=0 b=62c700` in `sub_00B717E0+2360` (`LoadLibrary` + `GetProcAddress` returning NULL)
- **Git:** `704de3f` -> `PUSHED`

### postlift18 â€” FIXED
- **Fix:** Added `is_absent_optional_dll()` in `phase2/src/shim/host_core.cpp` so `sh_LoadLibraryA/W/ExA/ExW` return `NULL` (with `ERROR_MOD_NOT_FOUND`) for `OpenCL.dll`.
- **Result:** uptime `12s` | `.so` SHA `87505650` | cleared ALL of `sub_00B717E0`, `sub_00B6B400`, and `sub_00B76530` (`sub_00A4A6A0+472` â†’ `+2264`) -> new stop `SEGV 0x300905a4d` (`*(uint64_t*)0x140000000`) in `sub_00B6A810+2004` (`E_NOINTERFACE` after `QueryInterface`)
- **Git:** `494b765` -> `PUSHED`

### postlift19 â€” FIXED
- **Fix:** Extended `ID3D11Device` vtable from 40 to 43 slots (`0..42`) in `phase4/src/gfx/vk_backend.hpp` and `phase4/src/gfx/vk_backend.cpp`, fixing `GetFeatureLevel`(37), `GetCreationFlags`(38), `GetDeviceRemovedReason`(39), `GetImmediateContext`(40), `SetExceptionMode`(41), `GetExceptionMode`(42), plus `CreateDeferredContext`(27) and `xlate()` in `tramp_get_device`.
- **Result:** uptime `12s` | `.so` SHA `02D61908` | cleared `sub_00B6A810+2004` â†’ `+3520` â†’ `sub_00B602F0+1332` -> new stop `SEGV 0x1` in `tramp_check_msaa` (wrote `*c.r8` = `SampleCount` instead of `*c.r9` = `pNumQualityLevels`)
- **Git:** `96b192a` -> `PUSHED`

### postlift20 â€” FIXED
- **Fix:** Fixed wrong Win64 parameter registers and added `xlate()` across all D3D11/DXGI COM trampolines in `phase4/src/gfx/vk_backend.cpp` (`GetPrivateData`â†’`r8`, `CheckFormatSupport`â†’`r8`, `CheckMultisampleQualityLevels`â†’`r9`, `CreateInputLayout`â†’`host_arg(5)`, `IsCurrent`â†’0-arg returning 1, `GetParent`â†’`r8`, plus `c.rax = S_OK` on `SetFullscreenState`/`ResizeBuffers`).
- **Result:** uptime `13s` | `.so` SHA `B8E627FC` | cleared ALL of `sub_00B602F0`, `sub_00B6A810`, and `sub_00A4A6A0` (`sub_00AD6740+1160` â†’ `+1584` â†’ `sub_00AD3BF0` â†’ `sub_00B6ADC0` â†’ `sub_00B76390` â†’ `sub_00B762A0+616`) -> new stop `unknown-target a=b400007e947f7c10 b=b76390`
- **Git:** `88e7299` -> `PUSHED`

### postlift21 â€” FIXED
- **Fix:** Extended `vk_child_vtbl` from 7 to 11 slots (`0..10`) in `phase4/src/gfx/vk_backend.hpp` and `phase4/src/gfx/vk_backend.cpp`, implementing `ID3D11Resource::GetType`(7) and `Texture2D`/`Buffer::GetDesc`(10) and saving exact `D3D11_TEXTURE2D_DESC`/`D3D11_BUFFER_DESC` bytes on creation (incl. swapchain & headless textures).
- **Result:** uptime `12s` | `.so` SHA `7B4C0983` | cleared `sub_00AD3BF0+4512` â†’ `sub_00AD3BF0+11384` (`hb-disp` `0x16e305` â†’ `0x1b101c`!) -> new stop `SEGV 0x300905a85` (`*(uint64_t*)0x140000000 + 0x38`) in `sub_00B762A0+604` (likely `CreateTexture3D` or `CreateTexture1D` still on `tramp_ok`)
- **Git:** `20c7a1f` -> `PUSHED`

### postlift22 â€” FIXED
- **Fix:** Added `kObjTexture1D`/`kObjTexture3D` and wired `CreateTexture1D`/`3D`, `CreateUAV`, `CreateGS`/`GSSO`/`HS`/`DS`, `CreateClassLinkage`, `CreateQuery`/`Predicate`/`Counter` in `phase4/src/gfx/vk_backend.hpp` and `phase4/src/gfx/vk_backend.cpp`, with exact `GetType()`/`GetDesc()` handling for 1D/2D/3D textures and buffers.
- **Result:** uptime `12s` | `.so` SHA `7087843B` | cleared `sub_00B762A0`, `sub_00B76390`, `sub_00B6ADC0`, and all of `sub_00AD3BF0` (`sub_00AD6740+1584` â†’ `+1660` â†’ `sub_00AD3060+13540` â†’ `sub_00A66FE0+9668`) -> new stop `SEGV 0x300905a6d` (`*(uint64_t*)0x140000000 + 0x20`)
- **Git:** `a41cefc` -> `PUSHED`

### postlift23 â€” FIXED
- **Fix:** Replaced `sh_D3DCompile` (`E_FAIL`) in `phase2/src/shim/host_win32.cpp` with a minimal refcounted `ID3DBlob`-returning implementation so input-layout synthesis gets a valid bytecode blob.
- **Result:** uptime `12s` | `.so` SHA `AF4508F3` | cleared ALL of `sub_00A66FE0` and `sub_00AD3060` (`sub_00AD6740+1660` â†’ `+1736` â†’ `sub_00AD3610+6620`) -> new stop `unknown-target a=a8f630 b=627bf0` (`leaf-fail-p1 a=a8f630 b=a8f64b`, `66 0F 6E movd` + `0F 5B cvtdq2ps`)
- **Git:** `cb4bf8a` -> `PUSHED`

### postlift24 â€” FIXED
- **Fix:** Added compact SSE2 integer-move/convert/unpack/shuffle/shift cluster (`66 0F 6E/7E`, `F3 0F 7E`, `0F 5B`, `66 0F 60/61/62/68/69/6A`, `66 0F 70`, `66 0F 72`, `66 0F D2/E2/F2`) to `leaf_step` in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `12s` | `.so` SHA `28D02BB3` | cleared `0xA8F630`, ALL of `sub_00AD3610`, and ALL of `sub_00AD6740` (`sub_00B9BD30+6652` â†’ `+8864` â†’ `sub_00A25550+18800`) -> new stop `SEGV_ACCERR 0x7bff013000` inside `sub_03268100`
- **Git:** `3861a67` -> `PUSHED`

### postlift25 â€” FIXED
- **Fix:** Added `override_03268100` (`atof`) and `override_03268218` (`parse_floating_point<c_string_character_source<char>, double>`) via `std::strtod` (+ `kRvaOverrides` and global wrappers) and fixed 32-bit `bsr` in `leaf_step` (`63 - __builtin_clzll(vm)`) in `phase2/src/runtime/runtime.cpp` to bypass broken 32-bit `bsrv()` in `ac_runtime.hpp:385`.
- **Result:** uptime `13s` | `.so` SHA `C53359C0` | cleared `sub_03268100` / `sub_0326385C` and ALL of `sub_00A25550` (`sub_00B9BD30+8864` â†’ `+9108` â†’ `sub_00A2B130+17832`) -> new stop `unknown-target a=3285a48 b=3285a8c`
- **Git:** `1c03dc1` -> `PUSHED`

### postlift26 â€” FIXED
- **Fix:** Added `0F AE` (`ldmxcsr`/`stmxcsr`/`lfence`/`mfence`/`sfence`) using `c.mxcsr` to `leaf_step` in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `13s` | `.so` SHA `03E22F16` | cleared `0x3285A48` and ALL of `sub_00A2B130` (`sub_00B9BD30+9108` â†’ `+9472` â†’ `sub_00B38A30+2576`) -> new stop `SEGV 0x300905a4d` (`*(uint64_t*)0x140000000`) in `sub_00B3F070+2556`
- **Git:** `17a2783` -> `PUSHED`

### postlift27 â€” FIXED
- **Fix:** Overrode 4 `.CRT$XCU` static constructors (`0x0006EBA0`, `0x0006EC70`, `0x0006EE00`, `0x0006F950`) on `0x49AF780` in `phase2/src/runtime/runtime.cpp`, calling `0x00B34FE0`/`0x00B35060` (`NO_PDATA` `0x00818260` â†’ correct `leaf_crc32`) to bypass systemic `emitter.py:1057` bug (`crc32v(..., w*8)` passes bits instead of bytes; `ac_runtime.hpp:396` expects bytes â€” 305 `crc32` insns affected across `.text`).
- **Result:** uptime `13s` | `.so` SHA `3A4495F5` | cleared `sub_00B3F070`/`sub_00B3F530`/`sub_00B38A30`, loaded **thousands** of shaders via `ACOrigins-VK` (builtin fallback) -> new stop `SEGV 0xffffffffffffff` on worker thread (`sh_CreateThread::$_0` â†’ `override_005D5B00` â†’ `override_0089FB70` â†’ `sub_0088AD90` â†’ `sub_00813880` â†’ `sub_00813B80` â†’ `sub_008136C0`)
- **Git:** `6e5b47f` -> `PUSHED`

### postlift28 â€” DIAGNOSED
- **Fix:** Added error-path diagnostics (`jget-err0`, `jget-errt`, `jget-badjp`, `jget-fail-{ctx,arg,bp}`) in `judyl_get_impl` / `override_00770B10` (`phase2/src/runtime/runtime.cpp`) without masking the fault.
- **Result:** uptime `13s` | `.so` SHA `B9A787EE` | pinned `SEGV 0xffffffffffffff` in `sub_008136C0+2912` (`[rbp+0x10]->[rax+0x40] == 0` -> `xlate(0)+0x60` reads `"t be run"` = `0x6e75722065622074` from the PE DOS stub as JudyL root with `key=8`, `rsi=0x7f6de35860`, `rbp=0x7f69a3ffa0`)
- **Git:** `2e2d955` -> `PUSHED`


### postlift29 â€” DIAGNOSED
- **Fix:** Added `CreateFile miss` asset logger in `phase2/src/shim/host_win32.cpp`, removed temp `jget-*` diagnostics from `phase2/src/runtime/runtime.cpp`, and moved `logcat -G 8M` / `logcat -c` before `am start` in `phase4/tools/test_cycle.ps1`.
- **Result:** uptime `13s` | `.so` SHA `B0E80E50` | captured `ACOrigins-VK` startup (`Adreno (TM) 730 (API 1.1.128)`) and confirmed missing `DataPC.forge` caused `sub_008136C0+2912`; staging 3 boot files (`DataPC.forge`, `ShaderDataDX11.bin`, `localization.lang`) cleared `sub_008136C0` and moved stop to `sub_008118D0+752` (`SEGV 0xfffffff0`).
- **Git:** `d325649` -> `PUSHED`

### postlift30 â€” FIXED (Full 142-Shard Rebuild)
- **Fix:** Fixed `crc32v(..., w*8)` -> `w` (`phase2/scripts/lifter/emitter.py:1057`), 16/32-bit `bsrv()` (`phase2/include/ac_runtime.hpp:385`), `sh_SetFilePointer` `lpDistanceToMoveHigh` dereference + `sh_ReadFile`/`sh_WriteFile` `U32(a,2)` + `sh_SetFilePointerEx` checks, and `resolve_asset_path` bare loose root files via `mods/` helper (`phase2/src/shim/host_win32.cpp`); full 142-shard rebuild (`03:36:19`, `-j 2`, `--threads=1`).
- **Result:** uptime `11s` | `.so` SHA `61E3C5A4` (`901,809,672` B, `verify_exports` PASS) | cleared `localization.lang` miss AND `sub_008118D0+752` (`0xFFFFFFF0`), parsed `DataPC.forge` index into `sub_008103B0` -> new stop `invalid_bytes a=89e3c9 b=89e3c9` (quarantined shared epilogue of `0x0089E2B0`).
- **Git:** `69c5df9` -> `PUSHED`

### postlift31 â€” FIXED
- **Fix:** Added `override_0089E3C9` (+ `kRvaOverrides` entry + global wrapper) in `phase2/src/runtime/runtime.cpp` for quarantined shared epilogue of `0x0089E2B0` (`mov rbx,[rsp+0x38]; add rsp,0x20; pop rsi; ret`). Build+verify `01:18` (`ninja 00:51`, `link_sym_t1 00:18`).
- **Result:** uptime `10s` | `.so` SHA `77E144C1` (`901,807,904` B, `verify_exports` PASS) | cleared `0x0089E3C9` (`utrace` hit 10x cleanly), `hb-disp` `0x94a83` (`639810`), 6 `ACOrigins-VK` init lines, 0 `CreateFile miss` (`ShaderDataDX11.bin` not reached yet) -> new stop `unknown-target a=810804 b=6277d0` (`leaf-fail-p1 a=810804 b=81080f`, mid-function switch label inside `sub_008103B0` calling `0x7FD870` and jumping to `0x81073B`).
- **Git:** `a4ac941` -> `PUSHED`

### postlift32 â€” FIXED
- **Fix:** Overrode `sub_008103B0` (`override_008103B0` + `kRvaOverrides` + global wrapper) in `phase2/src/runtime/runtime.cpp` to recover dropped `.pdata` chunk `0x008107EF..0x008109B4` (15 missing switch cases incl. `0x00810804` + `0x3E7` + 34-entry jump table `0x0081092C`). Build+verify `01:44` (`ninja 00:53`, `link_sym_t1 00:36`).
- **Result:** uptime `13s` | `.so` SHA `1CCECC92` (`901,803,144` B, `verify_exports` PASS) | cleared `sub_008103B0`/`sub_0080EF40`/`sub_0080F4D0` (`sub_0087D3F0+732` -> `+5028`), `hb-disp` jumped `0x94a83` -> `0x1c0744`, `1,738` `ACOrigins-VK` lines (`1,732` shader fallbacks + `6` init), only `1` harmless `CreateFile miss` (`benchmark_session_results.bin`), `40` `abi-bad` (same 20 benign epilogue pairs) -> new stop `SIGSEGV 0xae720000146e0c` at `sub_00808270+2072` <- `sub_00813B80+1724` <- `sub_00813880+5936` <- `sub_008168E0+1328` <- `sub_0087D3F0+5028`.
- **Git:** `fd9846f` -> `PUSHED`

### postlift33 â€” DIAGNOSED
- **Fix:** Overrode `sub_008136C0` (`.pdata`-split 4 chunks) with bad-`+0x328` diagnostic in `phase2/src/runtime/runtime.cpp` (`BUILD=00:48`, `LINK=00:38`, `.so` SHA `F60608FE`, `901,802,952` B, `verify_exports` PASS).
- **Result:** uptime `13s` | `hb-disp` `0x191756` | `VK` `1,738` (`1,732` fallbacks) | `CreateFile miss` `1` (`benchmark_session_results.bin`) | `abi-bad` `40`. `8136-bad` did NOT fire, and `PE[0x328..0x338] == 0x04ae720000146e00` / `0` â€” proving `sub_008136C0` returned `found=false` (`out_pkg=0`) and `sub_00813B80` passed `rcx=0` into `sub_00808270`!
- **Git:** (pushed on `main`)

### postlift34 â€” DIAGNOSED (STOP CONDITION: >100 MB Archive)
- **Fix:** Updated `override_008136C0` diagnostic to log `!found` lookups (`key`, `cnt`, mounted packages) in `phase2/src/runtime/runtime.cpp` (`BUILD=00:48`, `LINK=00:38`, `.so` SHA `F93F6132`, `901,802,568` B, `verify_exports` PASS).
- **Result:** uptime `13s` | `hb-disp` `0x1751b7` | `VK` `1,738` (`1,732` fallbacks) | `CreateFile miss` `1` (`benchmark_session_results.bin`) | `abi-bad` `40`. Logged `8136-miss a=8 b=1` and `8136-pkg[0] name='DataPC.forge' type=1 info=7f669cfb30 root=7f69a5ffa3 t328=7f6d62a890 n330=713`.
- **PC forge scan (read-only):** Key `0x8` is absent from `DataPC.forge` (`715`), `DataPC_dx11.forge` (`101`), `DataPC_TitleScreen*.forge` (`506`/`25`/`3`), and `DataPC_SharedGroup_00.forge` (`1,463`), and **present in `DataPC_assets.forge` (`4,489` entries: `0x8, 0x9, 0xa, 0x10, ...`)**.
- **Git:** (pushed on `main`)

### postlift35 â€” FIXED (Prep)
- **Fix:** Staged 5 approved archives (`DataPC_assets.forge` `712,900,608` B + `DataPC_dx11.forge` + `DataPC_TitleScreen*.forge`, exact byte matches). Fixed `find_first` in `phase2/src/shim/host_win32.cpp` (`<asset_root>/forge/` dir, case-insensitive `*`/`?` globbing, sorted names, asset log) and `sh_FindFirstFileEx{A,W}` `lpFindFileData` arg `a[1]` -> `a[2]`. (`BUILD=00:11`, `LINK=00:37`, `.so` SHA `CF127949`, `901,816,248` B, `verify_exports` PASS).
- **Result:** uptime `12s` | `hb-disp` `0x1ae6e9` | `VK` `1,738` | `FindFirstFile` not called yet (`cnt=1`, still `8136-miss a=8 b=1`); checking `GetFileAttributes*` and `0x0080F4D0` package registration next.
- **Git:** (pushed on `main`)

### postlift36 â€” MAJOR MILESTONE (Alive >25s!)
- **Fix:** Wired `resolve_asset_path` + asset miss logging into `sh_GetFileAttributes{A,W,ExW}` in `phase2/src/shim/host_win32.cpp` (`BUILD=00:11`, `LINK=00:27`, `.so` SHA `2199CE01`, `901,816,480` B, `verify_exports` PASS).
- **Result:** Cleared `8136-miss a=8 b=1` and `SEGV 0xae720000146e0c` completely â€” `DataPC.forge`, `DataPC_assets.forge`, `DataPC_dx11.forge` mounted cleanly (`GetFileAttributes miss` shows sibling `_v2`/`_patch_01` probes + `bloomberg.ini`/`noaftermath`). **Zero crashes through 25s** (`pid=13767` alive!), `hb-disp` exploded `0x1ae6e9` -> **`0xf5843f`** (16M+), `VK` `1,738` (`1,732` fallbacks), `CreateFile miss` `1` (`benchmark_session_results.bin`), `abi-bad` `40`.
- **Git:** `92d5ec3` -> `PUSHED`

### postlift37 â€” DIAGNOSED (Main Thread Reached sub_00851CD0)
- **Fix:** Added first-call / every-60-frame logging to `tramp_draw*`, `tramp_dispatch`, `tramp_clear_rtv`, and `tramp_present` in `phase4/src/gfx/vk_backend.cpp` (`BUILD=00:07`, `LINK=00:28`, `.so` SHA `03F448D3`, `901,821,104` B, `verify_exports` PASS).
- **Result:** Confirmed `0` `Present`/`Draw*` calls in `postlift36` spin. Main thread progressed into `sub_00B9BD30+9560` -> `sub_00A21580` -> `sub_0093E100` -> `sub_0093E200` -> `sub_00851C80` -> `sub_00851CD0+3928` (`0x851dca`), hitting `unknown-target a=0 b=627bf0` (`utrace`: `... -> 630320 -> 627bf0 -> 5d7e80 -> 5d45b0 -> 0`). Uptime `12s`, `hb-disp` `0x1bffb2`, `VK` `1,738`.
- **Git:** `36637f9` -> `PUSHED`

### postlift38 â€” DIAGNOSED (`8136-init` proven; `0x88E750` hang reproduced)
- **Fix:** Added targeted `unknown_target` forensics (`0x47A94B0`, `c.rcx`/`c.rax`/`c.rdx`) and replaced dead `8136-miss` spam with 1-time `8136-init` + `8136-badvt` check in `phase2/src/runtime/runtime.cpp` (`.so` SHA `54E53AD9`, `901,822,208` B, `verify_exports` PASS).
- **Result:** alive >25s (`pid=16920`, `17082` 87.6% + `17143` 97.1% `R<`) | `hb-disp` `0xfb6d9c` | `hb-ctx` `0x88e750`/`0x2c909baa00000197` | `8136-init a=7f6b51acc0 b=34eeee0` proves `[0x47A94B0]==0x7f6b51acc0` had valid `.rdata` vtable `0x34eeee0` at lookup.
- **Git:** `594130b` -> `PUSHED`

### postlift39 â€” FIXED (Win32 sync primitives)
- **Fix:** Fixed `sh_CreateEventA/W` off-by-one args (`(a[2],a[3])` -> `(a[1],a[2])`), `HK_SEMAPHORE` decrement in `sh_WaitForSingleObject`/`sh_WaitForMultipleObjects`, and `lReleaseCount`/`prev` count in `sh_ReleaseSemaphore` in `phase2/src/shim/host_core.cpp` (`.so` SHA `0D45240D`, `901,821,432` B, `verify_exports` PASS).
- **Result:** alive >25s (`pid=18089`) | `hb-disp` `0xfd5368` | `hb-ctx` `0x88e750`/`0x2bf4589900000197` | `8136-init a=7f6b51acc0 b=34eeee0`; still waiting in `sub_0088E750` (diagnosing exact pending item in `postlift40`).
- **Git:** `de22a31` -> `PUSHED`

### postlift40 â€” DIAGNOSED (`hb-fs` flipped to `0x7f6d7e1fc0` during `0x88E750`)
- **Fix:** Added 2-second `hb-q`/`hb-ev`/`hb-act`/`hb-slot`/`hb-fs` heartbeat diagnostics in `phase2/src/runtime/runtime.cpp` (`.so` SHA `9EC57495`, `901,824,640` B, `verify_exports` PASS).
- **Result:** Proved `8136-init a=7f6b51acc0 b=34eeee0` flipped to `hb-fs a=7f6b51acc0 b=7f6d7e1fc0` while `0x88E750` waited on `hb-act0 a=8` (`hb-ev a=10650 b=c`).

### postlift41 â€” ROOT CAUSE CAUGHT (`override_008136C0` bug!)
- **Fix:** Added 1-shot `mgr-corrupt` watch trap in `guest_trace` (`phase2/src/runtime/runtime.cpp`, `.so` SHA `34ABDDCF`, `901,823,992` B, `verify_exports` PASS).
- **Result:** Trapped immediately inside `override_008136C0` (`mctrace`: `8136c0 -> 5d45b0 -> 80f4d0 -> 770b10 x3 -> 8049f0 -> 7fe2f0 -> 897a90 -> 840310 -> 5d7e80`)! Our `postlift33` `override_008136C0` passed `c.rcx = mgr` instead of `arg7` (`orig_rsp+0x38`) to `sub_008049F0` and `sub_007FE2F0` (`Vector<uint32_t>::push_back`), overwriting `mgr`'s vtable (`[0x7f6b51acc0]`) with the vector buffer `0x7f6d7e1fc0`, and incremented `mgr+0x2c` instead of `node+0x2c`.

### postlift42 â€” FIXED (`override_008136C0` `arg7` + `node+0x2c`)
- **Fix:** Fixed `override_008136C0` in `phase2/src/runtime/runtime.cpp` to pass `arg7` (`orig_rsp+0x38`) to `sub_008049F0`/`sub_007FE2F0` and increment `node+0x2c`; stripped all temporary `mgr-corrupt`, `hb-q`/`hb-fs`, `ut-*`, and `8136-init` diagnostics (`.so` SHA `4E3A1680`, `901,818,608` B, `verify_exports` PASS).
- **Result:** alive >25s (`pid=21381`) | `hb-disp` `0xf99e79` | `hb-ctx` `0x88e750`/`0x2cfc623300000197` (also saw import `0x10b`); `mgr` corruption fixed, investigating why `0x88E750` worker still hasn't drained (`postlift43`).
- **Git:** `8d1ec3b` -> `PUSHED`

### postlift43 â€” DIAGNOSED (`22470` = `0x7FFA60` I/O loop, `22529` = `PeekMessageA` 99% spin)
- **Fix:** Added 1-shot `thr-snap` + `hb-fs`/`hb-q`/`hb-ev`/`hb-act0`/`hb-slot` in `phase2/src/runtime/runtime.cpp` (`.so` SHA `E4C4AFB0`, `901,820,160` B, `verify_exports` PASS).
- **Result:** Confirmed `hb-fs a=7f6b3aacc0 b=34eeee0` (healthy!). Identified two `R<` spinners: `22529` (98.9%, `0x2bef410` busy-loop on `sh_PeekMessageA` returning 0 with no sleep) and `22470` (89.1%, `0x7FFA60` async I/O completion / `0x635e20` / `0x636db0` / `0x189a490`). Also `hb-act0 a=8` stayed stuck with `hb-ev a=10650 b=c`.

### postlift44 â€” FIXED (`PeekMessageA` 99% spin eliminated; `OVERLAPPED` `ReadFile`)
- **Fix:** Added 1ms sleep in `sh_PeekMessageA`, fixed `sh_ReadFile` `OVERLAPPED` offset/`hEvent` signaling + 0-byte log, and fixed `sh_GetOverlappedResult` (`InternalHigh`) in `phase2/src/shim/host_win32.cpp`; added capped `WFSO bad handle` log in `phase2/src/shim/host_core.cpp` (`.so` SHA `2D3EDACA`, `901,823,344` B, `verify_exports` PASS).
- **Result:** `22529` spin completely eliminated (0% CPU; `ipos` dropped 38x from `73M/2s` -> `1.9M/2s`)! Only **1** `R<` thread left (`23608` at 89.3%: `8a06e0 5d45b0 635e20 5d7e80 636db0 189a490 7ffa60`, imports `QueryPerformanceCounter`/`EnterCS`/`LeaveCS`/`WFSO`), zero `ReadFile 0/eof` or `WFSO bad handle`.
- **Git:** `56535be` -> `PUSHED`

### postlift45â€“47 â€” ROOT CAUSE PINNED (`sh_ReadFile` failing `ERROR_INVALID_HANDLE` 106k/s!)
- `postlift45`: `hb-io` proved `g_8136_cnt=1` (`key=8`, `found=1`), `g_615370_cnt=0`, `g_7ffa60_cnt` = `0x91e44` (t=8s) -> `0x160ff8` (t=16s, ~106k/s) on `rcx=0x7f6b23fa30` (`status=0`).
- `postlift46`: `rf-stat` never hit `200` (meaning `sh_ReadFile` returned early at `if (!o || !o->fp)` before the counter!).
- `postlift47`: `7ffa60-ret a=7ffdec` proved `sub_007FFD30` hit its `ReadFile` **fail path** (`0x7ffde9`), returning `0` -> `0x7ffa60` -> `0x816d50` retry loop forever (`postlift48` logs `rf-badh` + `CreateFile OK`).

### postlift48â€“49 â€” ROOT CAUSE FOUND (`override_0061E4E0` missing `c.r8 = capacity`!)
- `postlift48`: `rf-badh` fired **2.2M times** with `h=ffffffffffffffff` (`INVALID_HANDLE_VALUE`), `want=4096`, `ov=7f6b570050`, while `CreateFile OK` opened `DataPC.forge`/`DataPC_assets.forge`/`DataPC_dx11.forge`.
- `postlift49`: Unconditional `CreateFile` miss log caught `CreateFile miss wide=1 raw='C:/'` immediately after each `.forge` open! Traced to `0x8125bd` -> `override_0061E4E0` (`runtime.cpp:3794-3797`), which forgot **`c.r8 = capacity;`** before calling `0x0060BD80` (`strncat`), truncating `"game:DataPC*.forge"` -> `"C:\\"` and leaving `[pkg+0x278] = INVALID_HANDLE_VALUE`!

### postlift50 â€” FIXED (`override_0061E4E0` `c.r8 = capacity`; double-slash `C://` uncovered!)
- **Fix:** Added `c.r8 = capacity;` in `override_0061E4E0` (`phase2/src/runtime/runtime.cpp`) and mapped `C:/<file>` in `resolve_asset_path` (`phase2/src/shim/host_win32.cpp`) (`.so` SHA `42DC0F64`, `901,827,432` B, `verify_exports` PASS).
- **Result:** `raw='C:/'` immediately turned into **`raw='C://DataPC.forge'`, `'C://DataPC_assets.forge'`, `'C://DataPC_dx11.forge'`**! Only missed due to the leading double slash (`tail = "/DataPC*.forge"`). Fixing in `postlift51`!

### postlift51 â€” MAJOR MILESTONE (`0x88E750` CLEARED; real `.forge` streaming!)
- **Fix:** Stripped leading `/` after `C:/` in `resolve_asset_path` (`phase2/src/shim/host_win32.cpp`) (`.so` SHA `5683A4F9`, `901,828,352` B, `verify_exports` PASS).
- **Result:** `CreateFile OK` opened ALL 6 handles (`DataPC.forge` + `C://DataPC.forge`, `DataPC_assets.forge` + `C://DataPC_assets.forge`, `DataPC_dx11.forge` + `C://DataPC_dx11.forge`), `7ffa60-ret` flipped `0x7ffdec` -> **`0x7ffdae`** (sync read OK!), `rf-badh` dropped **2.2M -> 0**, and the worker shattered `0x88E750` into `.forge` decompression (`sub_00896DC0 -> sub_00860620 -> sub_00859CD0 -> sub_008A0F70+2036`, `SEGV 0x7f6de90004`, `x25=0x8a0fc4`, `SEGV ctx rip=0x8a0ef0`).
- **Git:** `d49474a` -> `PUSHED`

### postlift52 â€” ROOT CAUSE PINNED (Placeholder Oodle Mermaid Decoder + Temp Log Cleanup)
- **Fix:** Cleaned up noisy `postlift40`â€“`51` temporary logs (`thr-snap`, `hb-io*`, `hb-q`/`ev`/`act0`/`slot`/`fs`, `615370-hit`, `7ffa60-*`, `wfso-636`, `sete-635`, `CreateFile OK`, `rf-badh`, `rf-stat`, unconditional first-16 `CreateFile miss`, `WFSO bad handle`) in `runtime.cpp`, `host_win32.cpp`, and `host_core.cpp`, and added concise `a0f70-*`/`a0ef0-*` probes in `ac_dispatch`. (`BUILD=00:49`, `LINK=00:34`, `.so` SHA `4A679603`, `901,824,752` B, BuildId `0c3e1ad6d778f8a7c3574cac51aa591fa719577e`, `verify_exports` PASS).
- **Result:** uptime `12s` | `hb-disp` `0x1c15db` | `VK` `1,738` (`6` init + `1,732` fallbacks, `Adreno (TM) 730 (API 1.1.128)`, `2560x1079` swapchain) | `a0f70` proved `sub_00859CD0` passed `skip=0xf3a2` (`62,370` B) on a 1-chunk `0x117`-byte (`comp=0x7e`) `alg=8` (**`MERMAID_OPT3`** -> `0x89c5d0` -> `oo2core_4_win64.dll!OodleLZ_Decompress`) stream! `phase3/src/io/oodle_bridge.cpp` is a placeholder LZ77 decoder (plus wrong 13-arg ABI in `host_win32.cpp:1256-1275`), causing garbage/corrupt output -> `sub_008A0F70` loops past `idx>=nchunks` (`0x8a0fec` sets `f68=f58=0x40000`) -> `SEGV 0x7f6de90004`.
- **Git:** `b351899` -> `PUSHED`

### postlift53 â€” MAJOR MILESTONE (Real Oodle Decoder Verified; `sub_008A0F70` Cleared!)
- **Fix:** Vendored `zao/ooz` (`ff5aeb9e45e362e8d6bb1199aa82406285dd2a18`, GPL-3.0-or-later) + `Lzb16_DecodeQuantum` (`decoder_type == 2`, ported from `oozextract` `lzb16.rs`, `f78768845bde41a7c528815e57660d5c5ceec369`, MIT) under `phase3/src/io/ooz/` (with `stdafx.h` mapping 31 `simde_mm_*` ops to `sse2neon.h` + `THIRD_PARTY_NOTICE.md`), wired single-TU into `phase3/src/io/oodle_bridge.cpp` (64B `SAFE_SPACE` padding + `decBufBase` sliding window), and fixed `sh_OodleLZ_Decompress` 14-arg Win64 ABI in `phase2/src/shim/host_win32.cpp` (args 9â€“14 read from `c.rsp + 0x48..0x70`, null-guarded `xlate()`). (`BUILD=00:13`, `LINK=00:47`, `.so` SHA `D44CB7EA`, `901,883,016` B, BuildId `e6e285699159987120e15ac526a40e9df7690f6f`, `verify_exports` PASS).
- **Result:** uptime `13s` | `hb-disp` `0x18ed9e` | `VK` `1,738` (`6` init + `1,732` fallbacks, `0` `Draw*`/`Present`) | `oodle-ok #0 comp=0x7e raw=0x117 pref=0x0 -> 279 (0x117) hdr=8c02 out=17e9b7a2f3000000` (`0` fails!) â€” exact `"Default Diffuse Texture"`, `a0f70` skip dropped `0xf3a2` -> `0x17`, cleared ALL of `sub_00859CD0`/`sub_008A0F70`/`sub_00860620+17056`! New stop: `SEGV 0x6b64680090` in `sub_00B6E1A0+5940` (`sub_00B6DD10` <- `sub_00B6AEE0` <- `sub_00B8E4B0` <- `sub_00B421A0` <- `sub_00A19660` <- `sub_009CBBB0` <- `sub_009BC9F0` <- `sub_00860620+18940`, texture pipeline!). Note: `0x%d` typo printed `0x279` (decimal 279 = `0x117`).
- **Git:** `29487b1` -> `PUSHED`

### postlift54 â€” DIAGNOSED (`sub_00B75F30` `total_mips=1 < top_mip_skip=2` -> `0xFFFFFFFF`!)
- **Fix:** Removed cleared `a0f70-*`/`a0ef0-*` probes and added faithful `override_00B75F30` (+ capped `b75f30-*` diagnostic) in `phase2/src/runtime/runtime.cpp`. (`BUILD=00:54`, `LINK=00:50`, `.so` SHA `A68CC240`, `901,878,704` B, BuildId `8f5b32b4a524ed46f00f69166f717d3da6a6eb65`, `verify_exports` PASS).
- **Result:** uptime `12s` | `hb-disp` `0x1bdfbb` | `VK` `6` init + fallbacks | `oodle-ok #0` (`0` fails) | `b75f30` call `#0x16` proved `raw_w8=0x200801` (`total_mips=1`, `top_mip_skip=2`, `bits20..31=2`), `raw_wc=0x2000000` (`[rsi+0xcc]=1`), `ebp=0x4008`, `fmt=0x5b`, producing `out_mips=0xFFFFFFFF` -> `sub_00B6E1A0` `alloca(0xFFFFFFFF << 4)` -> `SEGV 0x6b63880090`. Traced `edi=2` to `sub_00B8E4B0+0x185` (`[rsi+0xcc]=1` from `sub_009C3BE0`/`sub_009B8250` seeing `[rsi+0x78] != 0x47B05A0` on 1-mip `Default Diffuse Texture`).
- **Git:** `457e87e` -> `PUSHED`

### postlift55 â€” FIXED (`sub_00B6E1A0+5940` Cleared; `sub_009B8250` `leaf_step` RVA Mismatch Found!)
- **Fix:** Added faithful `override_009C3BE0` (matching bare RVA `0x047B05A0`) in `phase2/src/runtime/runtime.cpp` (`BUILD=00:53`, `LINK=00:22`, `.so` SHA `B0A5DF2E`, `901,880,040` B, BuildId `9626d4f86631216d21e6cf3c8f9ddef1dcbfad9f`, `verify_exports` PASS).
- **Result:** Run 1 hit a transient startup race (`sub_0060F560+492`, `SEGV 0x300905a5d`). Rerun (`device_postlift55_rerun.log`): **cleared `sub_00B6E1A0+5940`! `oodle-ok #0..#7` (`8c 02`, `0` fails)** decoded 13+ textures! Also caught **why** `[rsi+0xcc]` flipped `0x7f -> 1` between `n=0` and `n=1`: `sub_009B8250` is `NO_PDATA`, and `leaf_step` (`runtime.cpp:18754`) returns `kImageBase + rva` (`0x1447B05A0`) on `lea [rip+d]` while lifted code stores bare RVA (`0x047B05A0`). New stop: `SEGV 0x0` in `sub_007EF850+113936` (`LZOPRO_LZO1X_W03_15`, `ldr x27, [x13]` where `[sp+8]==0`) <- `sub_008959F0` <- `sub_00895A60` <- `sub_00895E70` <- `sub_00808270` <- `sub_00813B80`.
- **Git:** `5c6e563` -> `PUSHED`

### postlift56 â€” FIXED (`sub_009B8250` + Clean-Room `LZO1X-1` `sub_007EF850` Both Exact!)
- **Fix:** Added dual-sentinel `override_009B8250` (and quieted `override_009C3BE0` with dual-sentinel) plus clean-room bounds-checked `LZO1X-1` `override_007EF850` in `phase2/src/runtime/runtime.cpp` (`BUILD=00:47`, `LINK=00:25`, `.so` SHA `0DB1693E`, `901,630,000` B, BuildId `b16dd70048ea247599be020dd6dc5d1576477ab4`, `verify_exports` PASS).
- **Result:** uptime `13s` | `lzo-ok` #0 (`0x64c -> 0x10db/0x10db`) & #1 (`0x4a7d -> 0xbc66/0xbc66`), `oodle-ok #0..#7` (`0` fails), cleared `sub_007EF850`, `sub_00813B80+1724` -> `+10724`! New stop: `invalid_bytes a=763329 b=763329` (quarantined chunk at `0x763329`).
- **Git:** `a350ca0` -> `PUSHED`

### postlift57 â€” FIXED
- **Fix:** Added `override_00763329` (+ `kRvaOverrides` entry + global wrapper) in `phase2/src/runtime/runtime.cpp` for chained Judy1Test fragment PE `0x00763329..0x007633C9` (parent `0x00762D00`).
- **Result:** run 1 hit transient `sub_0060F560+492` startup race; rerun (`device_postlift57_rerun.log`) cleared `0x00763329`, decoded `oodle-ok #0..#7` (0 fails) + `lzo-ok` x2, `hb-disp` `0x1bd920`, `ACOrigins-VK` `1,738` lines, `.so` SHA `71CF5F9E` / `901,629,904` B (BuildId `096c153c`) -> new stop `unknown-target a=88288c b=627bf0` (`leaf-fail-p1 a=88288c b=8828af`, `sub_008825D0+3752` -> `sub_0095B370+1180` -> `sub_00860620+18940`)
- **Git:** `ac5ecd6` -> `PUSHED`

### postlift58 â€” FIXED
- **Fix:** Added `exec_00882830_case` + overrides for all 5 switch targets of `0x00882830` (`0x0088288C`, `0x008828BD`, `0x008828EE`, `0x00882932`, `0x00882976`) plus `ja` epilogue `0x00882982` in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `12s` | `.so` SHA `A0E4B25A` / `901,635,016` B (BuildId `b59d1893`) | cleared `sub_008825D0` / `sub_0095B370` / `sub_01442EA0`, advanced `sub_00860620+18940` -> `+24752` -> `sub_0085B8B0+3504` | STATS oodle=8/0 lzo=2/0 vk=1738 abi=40 hb=I/ACOrigins( 6298): hb-disp a=1bd404 b=627f20 miss=1 -> new stop `unknown-target a=b9bb20 b=3252c14` (`leaf-fail-p1 a=b9bb20 b=b9c8da`)
- **Git:** `5993c8d` -> `PUSHED`

### postlift59 â€” FIXED
- **Fix:** Added `override_00B9BB20` (+ `kRvaOverrides` entry + global wrapper) in `phase2/src/runtime/runtime.cpp` for `NO_PDATA` tail-jump thunk PE `0x00B9BB20..0x00B9BB30` -> `0x00B9C8D0`.
- **Result:** uptime `12s` | `.so` SHA `F8B60EC2` / `901,634,464` B (BuildId `011476ed`) | cleared `0x00B9BB20`; main thread advanced `sub_00B9BD30+9472` -> `+9560` (`sub_00A21580` -> `sub_0092E530` -> `sub_0091C640` -> `sub_00907F80` -> `sub_00852B10` -> `sub_00852C40+13740`) | STATS oodle=8/0 lzo=2/0 vk=1738 abi=40 hb=I/ACOrigins( 7880): hb-disp a=1c0b12 b=9d2010 miss=1 -> new stop `unknown-target a=8571e7 b=627bf0` (`leaf-fail-p1 a=8571e7 b=8571fe`)
- **Git:** `5886fd4` -> `PUSHED`

### postlift60 â€” FIXED
- **Fix:** Added `exec_008570D0_case` + 16 overrides for all table 1/2 targets (plus `0x00857230`) of `TypeDesc::Construct` PE `0x008570D0..0x008573F8` in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `12s` | `.so` SHA `00E5C484` / `901,640,296` B (BuildId `477eb677`) | cleared `0x008570D0`, advanced `sub_0092E530+20640` -> `+22812` -> `sub_0092F810+3548` -> `sub_00A19660+3164` | STATS oodle=8/0 lzo=2/0 vk=1738 abi=40 hb=I/ACOrigins( 8821): hb-disp a=1c0b69 b=9d1f60 miss=1 -> new stop `unknown-target a=ac60b2 b=ac5fb0` (`leaf-fail-p1 a=ac60b2 b=ac60d7`)
- **Git:** `66f2d1b` -> `PUSHED`

### postlift61 â€” FIXED
- **Fix:** Added `exec_00AC5FB0_alloc` + 12 overrides for factory switch `0x00AC60B2..0x00AC645D` (table `0x00AC6470`) in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `12s` | `.so` SHA `66981CD8` / `901,646,240` B (BuildId `7eb655dc`) | cleared `0x00AC5FB0`, 38 frames deep inside `sub_00A19660+3164` | STATS oodle=8/0 lzo=2/0 vk=1738 abi=40 hb=I/ACOrigins( 9832): hb-disp a=1be2f1 b=9d2010 miss=1 -> new stop `unknown-target a=b01a40 b=abb620`
- **Git:** `b936d9a` -> `PUSHED`

### postlift62 â€” FIXED
- **Fix:** Added `0F BC` (`bsf`) alongside `0F BD` (`bsr`) in `leaf_step` (`phase2/src/runtime/runtime.cpp`).
- **Result:** runs 1 & 2 hit the transient `sub_0060F560+492` startup race; run 3 (`device_postlift62_rerun2.log`) cleared `0x00B01A40` and ALL of `sub_0092E530`! Advanced `sub_00A21580+5984` -> `+6368` (`sub_00AD57B0` -> `sub_00B10160` -> `sub_00A665F0` -> `sub_00A80F20` -> `sub_00B6ADC0` -> `sub_00B6DD10` -> `sub_00B6E1A0+7656` -> `tramp_create_texture2d+1956`!), `VK 1,799` (+61 lines), `oodle 8/0`, `lzo 2/0`, `.so` SHA `7F375516` / `901,644,440` B -> new stop `SEGV 0x7c93fe0000` in `__memcpy_aarch64_simd` inside `tramp_create_texture2d+1956`
- **Git:** `7ad938e` -> `PUSHED`

### postlift63 â€” FIXED
- **Fix:** Added DXGI format/Bpp table, `dxgi_is_bcn`, `xlate(pSysMem)`, `SysMemPitch` row-by-row copy, `vkBindBufferMemory`-before-`vkMapMemory`, and capped `[REAL]`/`[STUB]` `CreateTexture2D` logging in `phase4/src/gfx/vk_backend.cpp`.
- **Result:** uptime `13s` | `.so` SHA `56D45D22` / `901,648,392` B (BuildId `053b90af`) | **cleared `tramp_create_texture2d`** (verify `VK` lines in `device_postlift63.log`) -> new stop `SEGV 0xffffffffffffff` in `sub_00813B80+1420` (worker thread)
- **Git:** `6bc897d` -> `PUSHED`

### postlift64 â€” FIXED
- **Fix:** Lazy-initialized zero-init Win32 `SRWLOCK`s in `find_srw` (`phase2/src/shim/host_core.cpp`); moved `s64(map_ptr, ...)` before `0x00820020` free in `override_00771360`; added `0F 0D` (`prefetchw`) to `leaf_step` and atomic `override_01036DD0` (`phase2/src/runtime/runtime.cpp`).
- **Result:** uptime `25s` | `.so` SHA `FF52C264` / `901,647,208` B (BuildId `e7774c1d`) | cleared `0x01036DD0` and `0x0103AF20`/`0x00FDCF00`, no `PJERR` or `0x60F560` race; STATS oodle=9/0 lzo=3/0 vk=1815 hb=I/ACOrigins(16399): hb-disp a=b46df6 b=6397b0 miss=22 -> new stop `unknown-target a=2ee1110 b=2f5ec30`
- **Git:** `b79505d` -> `PUSHED`

### postlift65 â€” FIXED
- **Fix:** Added `0F 14/15` (`unpcklps/hps`), `66 0F 14/15` (`unpcklpd/hpd`), `0F 12/16` (`movlps/hlps/hps/lhps`), and `0F 13/17` (`movlps/hps` store) to `leaf_step` (`phase2/src/runtime/runtime.cpp`).
- **Result:** uptime `24s` | `.so` SHA `D9D8128F` / `901,649,408` B (BuildId `a248f6f5`) | cleared `0x02EE1110` (4Ã—) + `sub_02EDE5C0`/`sub_02F5EC30` | STATS oodle=9/0 lzo=3/0 vk=1815 hb=I/ACOrigins(17382): hb-disp a=b392f6 b=6397b0 miss=22 -> new stop `unknown-target a=328a510 b=627bf0`
- **Git:** `4903a1a` -> `PUSHED`

### postlift66 â€” FIXED
- **Fix:** Added `66 0F DB/DF/EB/EF` (`pand/pandn/por/pxor`), `66 0F 64..66/74..76` (`pcmpgt/pcmpeq b/w/d`), and `66 0F FC..FE/D4/F8..FB` (`padd/psub b/w/d/q`) to `leaf_step` (`phase2/src/runtime/runtime.cpp`).
- **Result:** run 1 hit `sub_0060F560+492` race (traced `0x00780690 -> 0x0060BCE0 -> 0x00603030 -> 0x0060F560`); rerun (`device_postlift66_rerun.log`) cleared `0x0328A510`, `hb-disp 0xb462cd`, `oodle=9+/0` (`8c 02` + `8c 0a` `#99`), `lzo=3/0`, `VK 1,815`, `.so` SHA `5A284BBF` / `901,650,200` B -> new stop `unknown-target a=637670 b=616030` (`override_0062C110+2208` <- `sub_00820020` <- `override_00771360`)
- **Git:** `4c32a8e` -> `PUSHED`

### postlift67 â€” FIXED
- **Fix:** Added faithful `NO_PDATA` `override_00637670` (`dlmalloc` `insert_small_chunk` with corruption trap) in `phase2/src/runtime/runtime.cpp` to bypass `thunk-depth 8`.
- **Result:** run 1 hit `sub_0060F560+492` race; rerun (`device_postlift67_rerun.log`) cleared `0x00637670`, jumped `hb-disp` `0xb462cd` -> `0xc61b6f`, `oodle=100+/0` (`8c 02` + `8c 0a` `#99`), `lzo=3/0`, `VK 1,815`, `.so` SHA `2907DC28` / `901,650,432` B -> new stop `unknown-target a=140639810 b=616030` (`thunk-depth a=639810 b=8` in `override_0062C110+896`)
- **Git:** `99163c9` -> `PUSHED`

### postlift68 â€” FIXED
- **Fix:** Added faithful `NO_PDATA` overrides `0x00639810` (`unlink_large_chunk`), `0x006397B0` (`unlink_chunk`), and `0x00637510` (`insert_large_chunk`) in `phase2/src/runtime/runtime.cpp`.
- **Result:** `.so` SHA `7B71834C` / `901,655,488` B (BuildId `c002f3e4`) | cleared all `dlmalloc` `thunk-depth 8` stops; 114-frame deep call chain! | STATS oodle=9/0 lzo=3/0 vk=1815 hb=I/ACOrigins(21937): hb-disp a=af9336 b=7824e0 cf_miss=1
- **Git:** `6eb318d` -> `PUSHED`

### postlift69 â€” FIXED
- **Fix:** Raised `thunk_dispatch` recursion cap from `8` to `64` (`phase2/src/runtime/runtime.cpp:20814`).
- **Result:** uptime `31s` | `.so` SHA `7785A00F` / `901,655,488` B (BuildId `e022a8fa`) | cleared the 114-frame `sub_008829B0` recursive `thunk-depth` cap! | STATS oodle=9/0 lzo=3/0 vk=1815 hb=I/ACOrigins(23019): hb-disp a=140288f b=814d40 cf_miss=1 -> new stop `unknown-target a=32c07e0 b=616030`
- **Git:** `5dd72d8` -> `PUSHED`

### postlift70 â€” FIXED
- **Fix:** Generalized `op2 == 0xC2` in `leaf_step` (`phase2/src/runtime/runtime.cpp`) to support `cmpss` (4B), `cmpsd` (8B), `cmppd`, and `cmpps`.
- **Result:** run 1 hit `sub_0060F560+492` on main thread (`sub_02BF16F0+3772 -> override_0159CE70 -> sub_008592B0 -> override_00771360 -> sub_0060BCE0`); rerun (`device_postlift70_rerun.log`) cleared `0x032C07E0`, `hb-disp 0x14296d6`, `oodle=100+/0` (`8c 02` + `8c 0a` `#99`), `lzo=3/0`, `VK 1,815`, `.so` SHA `1F26F342` / `901,658,816` B -> new stop `unknown-target a=2d87af0 b=f27a10` (`leaf-fail-p1 a=2d87af0 b=2d87b07`)
- **Git:** `82ab095` -> `PUSHED`

### postlift71 â€” FIXED
- **Fix:** Added `66 0F C4` (`pinsrw`) and `66 0F D7` (`pmovmskb`) to `leaf_step` (`phase2/src/runtime/runtime.cpp`).
- **Result:** uptime `31s` | `.so` SHA `C388BA63` / `901,656,904` B (BuildId `6920d4d6`) | cleared `0x02D87AF0` + `sub_032B68E0`, hit `0x2d8b4f0`/`0x2d84f00`/`0x2dcc9f0`, `oodle=100+/0` (`8c 02` + `8c 0a` `#99`), `lzo=3/0`, `VK 1,815` (`16` `CreateTexture2D`, `1` `Dispatch`), `hb-disp 0x13d05b1`, `CreateFile miss 1` (`benchmark_session_results.bin`) -> new stop `unknown-target a=142f50890 b=f27a10` (`leaf-fail-p1 a=2f50890 b=2f50895`, `sub_02DCC700+2608` <- ... <- `sub_00F10DA0+1532`)
- **Git:** `8d4eb02` -> `PUSHED`

### postlift72 â€” FIXED
- **Fix:** Added `hk_finish_array_helper` + overrides for shrink-wrapped `NO_PDATA` Havok finish loops `0x02F50890` (`0x70`/`0x02F493A0`), `0x02D715F0` (`0x28`/`0x02D685A0`), and `0x02F31F00` (`0x80`/`0x02F32320`) in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `93s` (`device_postlift72_late.log`) | `.so` SHA `8117B293` / `901,657,376` B (BuildId `f2d5d5bc`) | cleared `0x02F50890` + `sub_00F10DA0` + `sub_00860620+18940 -> +24752`, `oodle=1000+/0` (`#999` `8c 02` + `#99` `8c 0a`), `lzo=3/0`, `VK 1,815`, `hb-disp 0x19a2fa4`, `CreateFile miss 1` (`benchmark_session_results.bin`) -> new stop `unknown-target a=65a9c0 b=666740` (`leaf-fail-p1 a=65a9c0 b=65aa1a`, `sub_00663170+1496` <- `sub_00669800+26036` <- ... <- `sub_0085B8B0+3504`)
- **Git:** `84d1aae` -> `PUSHED`

### postlift73 â€” FIXED
- **Fix:** Added `exec_0065A550_case` + 7 overrides (`0x0065A9A8`, `0x0065A9C0`, `0x0065A9DB`, `0x0065A6E7`, `0x0065A803`, `0x0065A826`, `0x0065A9F8`) for chained switch-table `0x0065A550` (table `0x0065AA28`, byte map `0x0065AA44`, shared epilogue `0x0065A9F8..0x0065AA25`) in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `91s` (`device_postlift73_late.log`) | `.so` SHA `43093586` / `901,667,112` B (BuildId `8f5d181b`) | cleared `0x0065A9C0` + `sub_00663170` + `sub_00669800`, `oodle=1000+/0` (`#999` `8c 02` + `#99` `8c 0a`), `lzo=3/0`, `VK 1,815` (`16` `CreateTexture2D`, `1` `Dispatch`), `hb-disp 0x1b6fbc8`, `CreateFile miss 1` (`benchmark_session_results.bin`) -> new stop `invalid_bytes a=65aa18 b=65aa18` (`sub_0065AA18+24`, quarantined tail epilogue of `0x0065A550`: `mov al, 1; add rsp, 0xe0; pop r12; pop rdi; pop rbp; ret` + embedded switch table `0x0065AA28`)
- **Git:** `c9e7bb4` -> `PUSHED`

### postlift74 â€” FIXED
- **Fix:** Factored `tail_0065AA18(c)` and added `override_0065AA18` + sibling `override_0065AA10` (+ `sub_0065AA10`/`sub_0065AA18` wrappers) in `phase2/src/runtime/runtime.cpp`, avoiding clobbering `r14`/`rbx`/`r15`/`rsi` on the early-return path.
- **Result:** uptime `90s` (`device_postlift74_late.log`) | `.so` SHA `9E7ED944` / `901,668,040` B (BuildId `2abc91ea`) | cleared `0x0065AA18`, advanced `sub_0066B3D0+5432 -> +5836 -> sub_0066D640+6288`, `oodle=1000+/0` (`#999` `8c 02` + `#99` `8c 0a`), `lzo=3/0`, `VK 1,815`, `hb-disp 0x1b3fb46`, `CreateFile miss 1` (`benchmark_session_results.bin`) -> new stop `invalid_bytes a=66ccf0 b=66a300` (`sub_0066CCF0+24`)
- **Git:** `2c95a01` -> `PUSHED`

### postlift75 â€” FIXED
- **Fix:** Added `override_0066CCF0` (+ `kRvaOverrides` + `sub_0066CCF0` wrapper) in `phase2/src/runtime/runtime.cpp` for quarantined reflection property-setter dispatcher PE `0x0066CCF0..0x0066D004` (embedded jump table `0x0066CF84`, byte map `0x0066CFC0`, all 68 tag cases).
- **Result:** uptime `90s` (`device_postlift75_late.log`) | `.so` SHA `3A2E5024` / `901,670,704` B (BuildId `8c1da9cf`) | cleared `0x0066CCF0`, `sub_0066D640`, and `sub_0066B3D0+5836` -> `sub_00669130+10988 -> sub_0066D450+1508`, `oodle=1000+/0` (`#999` `8c 02` + `#99` `8c 0a`), `lzo=3/0`, `VK 1,815`, `hb-disp 0x1b8ab27`, `CreateFile miss 1` (`benchmark_session_results.bin`) -> new stop `invalid_bytes a=663af0 b=2364a10` (`sub_00663AF0+24`)
- **Git:** `e434eda` -> `PUSHED`

### postlift76 â€” FIXED (Variant::Convert + Per-Thread TEB/TLS Root Fix!)
- **Fix:** Added `override_00663AF0` (`Variant::Convert`, PE `0x00663AF0..0x00664298`) AND fixed root cause of recurring `sub_0060F560+492` (`SEGV 0x300905a5d`, `r9 == 0`): `ac_make_context()` shared a single `g_teb` and static `.tls` block across all 43 threads (racing `0x00814D40` `tls+0x18` Judy allocator, `tls+0x10` cached `GetCurrentThreadId`, `tls+0x84`, `tls+0x144`); gave each worker its own TEB + cloned `.tls` block (`block+0x14 = 0x7FFFFFFF` matching `TlsCallback[0]` `0xE400`) in `phase2/src/runtime/runtime.cpp`.
- **Result:** run 1 hit `sub_0060F560+492` (triggered audit); `postlift76_tls` (`device_postlift76_late.log`): uptime `90s` | `.so` SHA `C0A4B01A` / `901,680,848` B (BuildId `c58ffe42`) | cleared `0x0060F560+492` AND `0x00663AF0`! `oodle=1000+/0` (`#999` `8c 02` + `#99` `8c 0a`), `lzo=3/0`, `VK 1,815`, `hb-disp 0x1b66178`, `CreateFile miss 1` (`benchmark_session_results.bin`) -> new stop `invalid_bytes a=663739 b=663739` (`sub_00663739+24`, called by `override_00663AF0+8508`)
- **Git:** `6a5a591` -> `PUSHED`

### postlift77 â€” FIXED (MAJOR MILESTONE: Reflection Cleared, 6,752 VK Lines!)
- **Fix:** Added `override_00663739` (tail epilogue of `0x00663280`) and sibling `override_00660A0B` (+ `kRvaOverrides` + link-time wrappers) in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `93s` (`device_postlift77_late.log`) | `.so` SHA `5A5D6897` / `901,680,128` B (BuildId `dc165c1c`) | **cleared the ENTIRE reflection deserialization stack (`sub_00E997D0` / `sub_006AFC50` / `sub_0066*`)! `ACOrigins-VK` exploded `1,815 -> 6,752` (`6,729` shader fallbacks + `23` non-shader)!** `oodle=1000+/0`, `lzo=3/0`, `hb-disp 0x1b00819`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> new stop `unknown-target a=111edd0 b=12087a0` (`leaf-fail-p1 a=111edd0 b=1125e50`, `sub_01205A50+320` <- `sub_0136CA20+4076` <- `sub_0085B8B0+3504`)
- **Git:** `09bbf53` -> `PUSHED`

### postlift78 â€” FIXED (230s -> 0x006FBA3D)
- **Fix:** Added `override_0111EDD0` (+ `kRvaOverrides`) in `phase2/src/runtime/runtime.cpp` for 10-insn `NO_PDATA` conditional tail-jump thunk PE `0x0111EDD0..0x0111EDF5` (`0x01125E50` / `0x01126B50` / `ret`).
- **Result:** ran steadily to **uptime `230s`** (`device_postlift78_livecheck.log`, `pid=7965`, `RES 3.1G`) -> new stop `invalid_bytes a=6fba3d b=6fba3d` (`sub_006FBA3D+24` <- `sub_0070E6B0+13212` <- `sub_006FB8E0+584` <- ... <- `sub_00E99CE0+3468` <- `sub_0085B8B0+3032`) | `.so` SHA `2EF38EF8` / `901,681,176` B (BuildId `00b0ed8c`) | `ACOrigins-VK 6,752` (`6,729` shader fallbacks + `23` non-shader), `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races.
- **Git:** `f3f03bf` -> `PUSHED`

### postlift79 â€” FIXED (302s, 150.4M dispatches!)
- **Fix:** Added `override_006FBA3D` + sibling `override_006FFB96` (+ `kRvaOverrides` + link-time wrappers) and extended `hb-disp` to `10s` cadence up to `330s` in `phase2/src/runtime/runtime.cpp`.
- **Result:** **uptime `302s`** (`device_postlift79_late.log`) | `.so` SHA `A95BFFA3` / `901,684,304` B (BuildId `400eb18d`) | cleared `0x006FBA3D`, `sub_00E99CE0`, `sub_0073F500`, `sub_006AF*`, `sub_0066*`! `hb-disp 0x8f70294` (150.4M dispatches, ~620k/s steady!), `ACOrigins-VK 6,752`, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> new stop `invalid_bytes a=d56e6c b=d56e6c` (`sub_00D56E6C+24` <- `sub_00D5CA40+1700` <- `sub_00E6F3C0+1944` <- `sub_00E6B440+6476` <- `sub_0136CA20+4076`).
- **Git:** `53eeaa8` -> `PUSHED`

### postlift80 â€” FIXED (154.8M dispatches, `sub_00E6B440` Cleared!)
- **Fix:** Added `override_00D55E9A`, `override_00D567BE`, and `override_00D56E6C` (+ `kRvaOverrides` + link-time wrappers) â€” the only 3 quarantined epilogues in `0xD40000..0xD70000` â€” in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `231s` (`device_postlift80_late.log`) | `.so` SHA `4530010C` / `901,684,904` B (BuildId `c19b3ce7`) | cleared `0x00D56E6C`, `sub_00D5CA40`, `sub_00E6F3C0`, `sub_00E6B440`! **`hb-disp 0x93a1624` (154.8M dispatches)**, `ACOrigins-VK 6,752`, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> new stop `invalid_bytes a=e45e83 b=e45e83` (`sub_00E45E83+24` <- `sub_00E27390+2268` <- `sub_00E19110+2844` <- `sub_00E39720+3836` <- `sub_00E6B1C0+3708`).
- **Git:** `1df621a` -> `PUSHED`

### postlift81 â€” FIXED (156.3M dispatches, `sub_0136CA20` Cleared!)
- **Fix:** Added `override_00E1B0C5`, `override_00E32EF7`, and `override_00E45E83` (+ `kRvaOverrides` + link-time wrappers) in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `237s` (`device_postlift81_late.log`) | `.so` SHA `CBB82596` / `901,686,672` B | cleared `0x00E45E83`, `sub_00E27390`, `sub_00E19110`, `sub_00E39720`, `sub_00E6B1C0`, and `sub_0136CA20`! **`hb-disp 0x950b097` (156.3M dispatches)**, `ACOrigins-VK 6,752`, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> new stop `unknown-target a=1425002f0 b=1c3d920` (`leaf-fail-p1 a=25002f0 b=2500305`, `sub_0085B8B0+3504` -> `dispatch_direct`).
- **Git:** `05a1301` -> `PUSHED`

### postlift82 â€” FIXED
- **Fix:** Added `guard_edx_zero_tail` + overrides for the 3 identical 9-byte `NO_PDATA` shrink-wrapped guards (`0x025002F0`, `0x009C43C0`, `0x01025720`: `test edx, edx; je rel32; ret`) in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `239s` (`device_postlift82_late.log`) | `.so` SHA `99ABDFE3` / `901,687,440` B (BuildId `a18be836`) | cleared `0x025002F0` in `sub_0085B8B0+3504` (`hb-disp 0x943c2f7`), `VK 6,752`, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> new stop `unknown-target a=20bf000 b=dfd2c0` (`leaf-fail-p1 a=20bf000 b=20c2f60`, `sub_0085B8B0+3504`).
- **Git:** `c2085a0` -> `PUSHED`

### postlift83 â€” FIXED (`sub_00860620+24752 -> +25164`, VK `+3`!)
- **Fix:** Added `guard_edx_mask_tail` + overrides for the 4 identical 13-byte `NO_PDATA` listener guards (`0x020BF000`, `0x00DB88E0`, `0x00DD0F90`, `0x013BF6B0`: `test edx, 0xFFFFFFFD; je rel32; ret`) in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `238s` (`device_postlift83_late.log`) | `.so` SHA `D95DFC4E` / `901,688,440` B (BuildId `895c61a7`) | cleared `0x020BF000` and finished `sub_0085B8B0+3504` (`sub_00860620+24752 -> +25164 -> sub_0092F940+1532 -> sub_00A19660+3164`)! **`hb-disp 0x95a8c41` (156.9M)**, **`ACOrigins-VK 6,755` (+3 shader fallbacks)**, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> new stop `invalid_bytes a=ac6082 b=ac6082` (`sub_00AC6082+24`).
- **Git:** `115b8dc` -> `PUSHED`

### postlift84 â€” FIXED (`sub_00860620`/`sub_0092F940`/`sub_00A19660`/`sub_02BF16F0+3196` Cleared! `VK +12`!)
- **Fix:** Added `override_00AC6082` (+ `kRvaOverrides` + link-time wrapper) in `phase2/src/runtime/runtime.cpp` for chained switch continuation PE `0x00AC6082..0x00AC60B1` (parent `0x00AC5FB0`, reusing `override_00AC60B2..override_00AC645D`).
- **Result:** uptime `248s` (`device_postlift84_late.log`) | `.so` SHA `AC2EFE33` / `901,688,248` B (BuildId `b27cba52`) | cleared `sub_00860620`, `sub_0092F940`, `sub_00A19660`, `sub_02BF16F0+3196 -> +3772` (`sub_02BF1ED0+5488 -> +6216`)! **`hb-disp 0x9a62690` (161.9M)**, **`ACOrigins-VK 6,767` (+12 shader fallbacks, `23` non-shader)**, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> new stop `invalid_bytes a=2ca62ef b=2ca62ef` (`sub_02CA62EF+24` <- `sub_02CA7BE0+308` <- `sub_02C63280+2220` <- `sub_014FA680+2008` <- `sub_014EFAA0+1468` <- `override_0159CE70+1008`).
- **Git:** `0d0d112` -> `PUSHED`

### postlift85 â€” FIXED (Cleared `0x02CA62EF` / `override_0159CE70`, reached `sub_020E2790` / `sounddata/PC` probe!)
- **Fix:** Added `override_02CA62EF` and sibling `override_02C705C0` (+ `kRvaOverrides` + link-time wrappers) in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `247s` (`device_postlift85_late.log`) | `.so` SHA `0C8105AE` / `901,689,952` B (BuildId `00006ed9`) | cleared `0x02CA62EF`, `sub_02CA7BE0`, `sub_02C63280`, `sub_014FA680`, `sub_014EFAA0`, `override_0159CE70`! Note: `GetFileAttributes miss` on `C:/sounddata/PC` (also seen at line 6996 of `postlift84`, 0 `CreateFile miss` on `sounddata`). `hb-disp 0x9a65c96` (161.9M), `VK 6,767`, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> new stop `invalid_bytes a=5d1052 b=5d1052` (`sub_005D1052+24` <- `sub_01087300+1332` <- `sub_010D1540+10120` <- ... <- `sub_020E2790+460`).
- **Git:** `fd12d47` -> `PUSHED`

### postlift86 â€” FIXED (STOP: `sounddata/PC` / `Init.bnk` Required â€” Cleared `override_0159CE70+1008 -> +2328`!)
- **Fix:** Added `override_005D1052` (+ `kRvaOverrides` + link-time wrapper) in `phase2/src/runtime/runtime.cpp` for quarantined epilogue PE `0x005D1052..0x005D106D`.
- **Result:** uptime `249s` (`device_postlift86_late.log`) | `.so` SHA `7D73A9C9` / `901,691,040` B (BuildId `cb9a733a`) | cleared `0x005D1052`, `sub_01087300`, `sub_010D1540`, `sub_016E8320`, `sub_027EB980`, `sub_0159BAF0`, `sub_020E2790`, and `override_0159CE70+1008 -> +2328`! **`hb-disp 0x9a5018a` (161.8M)**, `VK 6,767` (`23` non-shader), `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> **STOP (Condition 3 â€” `sounddata`):** `GetFileAttributes miss C:/sounddata/PC` caused `0x014EFA90 -> 0x014F0800(L"Init.bnk")` to fail, calling `SoundSystem::Term()` (`0x014FA680 -> 0x02C63280`) which cleared `[0x05283240]=0` and `[0x04279980]=0` while leaving `[0x04278FF0]=1` (static init `1`), causing `override_0159CE70+2328 -> 0x014F1FC0 -> 0x014ECDD0 -> 0x02C62700 -> 0x02C64150 -> 0x02CA6800(NULL)` `SIGSEGV` at `0x1400000ac` (`NULL+0xAC`).
- **Git:** `e738216` -> `PUSHED`

### postlift87 â€” FIXED (Headless Audio Guard Cleared `sub_02CA6800(NULL)`!)
- **Fix:** Added `"sounddata/"`/`"Sounddata/"` to `prefixes[]` in `phase2/src/shim/host_win32.cpp` + `override_014EFAA0` (+ `kRvaOverrides` + link-time wrapper) in `phase2/src/runtime/runtime.cpp` to clear `[0x04278FF0]=0` strictly on the `Init.bnk`-missing teardown path (`[STUB:headless-audio]`).
- **Result:** uptime `249s` (`device_postlift87_late.log`) | `.so` SHA `52FDBB00` / `901,689,968` B (BuildId `5c4eba72`) | `[STUB:headless-audio] Init.bnk missing -> [0x04278FF0]=0` fired & `sounddata/PC` resolved cleanly! Cleared `sub_02CA6800(NULL)`! `hb-disp 0x9aa3d0e` (162.1M), `VK 6,767` (`23` non-shader), `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> two simultaneous stops at `t=249s`: main `invalid_bytes a=db0655` (`0x00DB0655`) + worker `unknown-target a=0 b=616030` (`sub_0201EEC0+7824` missing `kernel32!GetProductInfo`).
- **Git:** `078892c` -> `PUSHED`

### postlift88 â€” FIXED (New Record `hb-disp 0xa03a7cd` / 168.0M!)
- **Fix:** Added `override_00DB0655` (+ `kRvaOverrides` + link-time wrapper) in `phase2/src/runtime/runtime.cpp` + `get_product_info_tramp` (`kernel32!GetProductInfo` returning `PRODUCT_PROFESSIONAL = 0x30`) in `phase2/src/shim/host_misc.cpp`.
- **Result:** uptime `249s` (`device_postlift88_late.log`) | `.so` SHA `5B054DC9` / `901,690,520` B (BuildId `d1cc29ce`) | cleared both `0x00DB0655` AND `GetProductInfo` (`sub_0201EEC0`!)! **`hb-disp 0xa03a7cd` (168.0M!)**, `VK 6,767` (`23` non-shader), `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> two simultaneous `unknown-target` hits at `t=249s`: worker `0x0201F6F2` (`sub_02040210+5128`, pure epilogue) + main `0x00DB0625` (mid-function tail into `0x00DB0655`).
- **Git:** `c97c791` -> `PUSHED`

### postlift89 â€” FIXED (Cleared `0x0201F6F2` + `0x00DB0625`, `override_0159CE70+2328 -> +2412`!)
- **Fix:** Added `override_00DB0625` and `override_0201F6F2` (+ `kRvaOverrides` + link-time wrappers) in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `248s` (`device_postlift89_late.log`) | `.so` SHA `550AC2CD` / `901,693,312` B (BuildId `fc58f465`) | cleared `0x0201F6F2` AND `0x00DB0625` (case 10 of table `0x00DB0664`), advancing `override_0159CE70+2328 -> +2412`! `hb-disp 0x9b70bf6` (163.0M), `VK 6,767` (`23` non-shader), `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> new stop `unknown-target a=db0542 b=dadd40` (case 6 of the same table `0x00DB0664`).
- **Git:** `ac1471b` -> `PUSHED`

### postlift90 â€” FIXED (STOP: `videos/` Requested + `guest swapchain desc: 1920x1080`!)
- **Fix:** Added `override_00DB0542`, `override_00DB0570`, and `override_00DB05A9` (+ `kRvaOverrides` + link-time wrappers) in `phase2/src/runtime/runtime.cpp` to complete jump table `0x00DB0664`.
- **Result:** uptime `248s` (`device_postlift90_late.log`) | `.so` SHA `CEB473ED` / `901,697,624` B (BuildId `7378bba4`) | **CLEARED `override_0159CE70` and `sub_02BF1ED0+6216 -> +7208` (`sub_02BF08A0` -> `sub_00A198A0` -> `sub_00B6A730`), hitting `guest swapchain desc: 1920x1080` AND `GetFileAttributes miss` on 4 intro `.bk2` videos (`videos/en/Epilepsy.bk2`, `videos/UbisoftLogo.bk2`, `videos/en/warning_disclaimer.bk2`, `videos/en/pc_WarningSaving.bk2`, 5.77 MB total)!** `hb-disp 0x9bcb210` (163.4M), `VK 6,768` (`24` non-shader), `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> **STOP (Condition 2 â€” `videos` requested):** crash `SIGSEGV 0x300905aad` in `sub_00B6EB20+5780` (`x25=0x00b6eb41`).
- **Git:** `f6d9c1d` -> `PUSHED`

### postlift91 â€” FIXED (`IDXGIDevice1::SetMaximumFrameLatency(2) [REAL]`, 0 `.bk2` misses!)
- **Fix:** Added `kObjDXGIDevice` + `IID_IDXGIDevice`/`IID_IDXGIDevice1` QI + `dxgi_dev_vtbl[14]` (`SetMaximumFrameLatency` `[REAL]`) and fixed `tramp_getdesc` `0x60 -> 0x48` overflow in `phase4/src/gfx/vk_backend.{hpp,cpp}`.
- **Result:** uptime `250s` (`device_postlift91_late.log`) | `.so` SHA `FC33A052` / `901,698,888` B (BuildId `c257a0ca`) | **0 video misses** (4 staged `.bk2` files resolved cleanly), `IDXGIDevice1::SetMaximumFrameLatency(2) [REAL]` fired, cleared `0x300905aad` (`l64(0)+0x60` = `"MZ\x90\x00\x03\x00\x00\x00"+0x60`) into `sub_00B7A010 -> sub_00B6AAE0`! **`hb-disp 0xa0fac5c` (168.8M!)**, **`VK 6,769`** (`25` non-shader), `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> new stop `SIGSEGV 0x300905a55` (`l64(0)+0x08`) in `sub_00B6AAE0+2300` (`x24=0x00b6ab09`).
- **Git:** `8923180` -> `PUSHED`

### postlift92 â€” FIXED (Cleared ENTIRE Swapchain & Backbuffer Init Stack!)
- **Fix:** Added missing `kScGetPrivateData = 5` to `SwapChainSlot` (fixing off-by-one shift across `Present`, `GetBuffer`, `GetDesc`, `Resize*`, `Present1`) and corrected `IID_ID3D11Texture2D_` (`35,D3,4F,9C`) in `phase4/src/gfx/vk_backend.hpp`.
- **Result:** uptime `250s` (`device_postlift92_late.log`) | `.so` SHA `1606A0F6` / `901,698,888` B (BuildId `905194a0`) | **CLEARED `sub_00A198A0`, `sub_00B6A730`, `sub_00B77850`, `sub_00B6A680`, `sub_00B6EB20`, `sub_00B7A010`, `sub_00B6AAE0`!** `sub_02BF08A0+1020 -> +2404` (`sub_00931A80 -> sub_00933110 -> sub_0093BC40`)! `hb-disp 0xa05e7c1` (168.2M), `VK 6,769` (`25` non-shader), `0` video misses, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> new stop `unknown-target a=91a620 b=6277d0` (`NO_PDATA` bitwise-NOT leaf).
- **Git:** `5cbd416` -> `PUSHED`

### postlift93 â€” FIXED (Cleared `sub_0093BC40`/`sub_00933110`/`sub_00931A80`/`sub_02BF08A0`!)
- **Fix:** Added `override_0091A620` (+ `kRvaOverrides`) in `phase2/src/runtime/runtime.cpp` (`NO_PDATA` bitwise-NOT leaf PE `0x0091A620..0x0091A69E`).
- **Result:** uptime `251s` (`device_postlift93_late.log`) | `.so` SHA `264790B5` / `901,700,160` B (BuildId `8bfae828`) | cleared `0x0091A620`, `sub_0093BC40`, `sub_00933110`, `sub_00931A80`, `sub_02BF08A0` -> moved onto `override_005D5B00 -> sub_005D19D0 -> override_0089FB70 -> ... -> sub_0085AA20+916`! `hb-disp 0x9f837f5` (167.3M), `VK 6,769` (`25` non-shader), `0` video misses, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> new stop `unknown-target a=85aa90 b=85aa20` (`NO_PDATA` atomic handle-unregister leaf).
- **Git:** `3fcf1f9` -> `PUSHED`

### postlift94 â€” FIXED (Cleared `0x0085AA90` / `sub_0085AA20`!)
- **Fix:** Added `override_0085AA90` (+ `kRvaOverrides`) in `phase2/src/runtime/runtime.cpp` (`NO_PDATA` atomic handle-unregister leaf PE `0x0085AA90..0x0085AB22`).
- **Result:** uptime `252s` (`device_postlift94_late.log`) | `.so` SHA `9910C739` / `901,700,576` B (BuildId `5f134057`) | cleared `0x0085AA90`/`sub_0085AA20` -> `sub_00860190+3884 -> sub_00964F70+1636 -> sub_00A1A0F0+2588`! `hb-disp 0x9f4e07c` (167.0M), `VK 6,769` (`25` non-shader), `0` video misses, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> new stop `unknown-target a=a1a294 b=85aa20` (mid-chunk case of table `0x00A1A2D8`).
- **Git:** `d96daec` -> `PUSHED`

### postlift95 â€” FIXED (Triple Concurrent Frontier Hit: `0x0173DA89` + `0x0085B4F9` + `0x00B799F0`!)
- **Fix:** Added `exec_00A1A272_case` + 5 mid-chunk overrides (`0x00A1A283`/`A294`/`A2A5`/`A2B6`/`A2C7`) (+ `kRvaOverrides` + link-time wrappers) in `phase2/src/runtime/runtime.cpp` for jump table `0x00A1A2D8`.
- **Result:** uptime `252s` (`device_postlift95_late.log`) | `.so` SHA `DBCEC1F2` / `901,701,680` B (BuildId `a7a91d47`) | cleared `0x00A1A294`/`sub_00A1A0F0`/`sub_00964F70`! `hb-disp 0x9f08224` (166.8M), `VK 6,769` (`25` non-shader), `0` video misses, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> 3 simultaneous hits at `t=252s`: `invalid_bytes a=173da89`, `invalid_bytes a=85b4f9`, `unknown-target a=b799f0` (`sub_015969B0+320`).
- **Git:** `f58edac` -> `PUSHED`

### postlift96 â€” FIXED (Triple-Kill Cleared `0x0173DA89` + `0x0085B4F9` + `0x00B799F0`!)
- **Fix:** Added `override_0173DA89`, `override_0085B4F9` (pure epilogues), and `override_00B799F0` (`NO_PDATA` guard `[0x049C85E0] -> 0x00B79A10`) in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `252s` (`device_postlift96_late.log`) | `.so` SHA `904DB241` / `901,703,864` B (BuildId `da287e57`) | cleared all 3 (`sub_015969B0+320 -> +412 -> sub_00A1D3B0 -> sub_00A1D120 -> sub_00A338A0`)! `hb-disp 0xa0368b7` (168.0M), `VK 6,769` (`25` non-shader), `0` video misses, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> 2 simultaneous pure-epilogue hits: `invalid_bytes a=20a4bf4` + `unknown-target a=a1c8f6` (`sub_00A338A0+364`).
- **Git:** `5d1e3ed` -> `PUSHED`

### postlift97 â€” FIXED (Uptime `254s`, Cleared `0x020A4BF4` + `0x00A1C8F6`!)
- **Fix:** Added `override_020A4BF4` and `override_00A1C8F6` (+ `kRvaOverrides` + link-time wrappers) in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `254s` (`device_postlift97_late.log`) | `.so` SHA `AF197A44` / `901,706,408` B (BuildId `d5c205e8`) | cleared both pure epilogues (`sub_00A1C500+10752 -> sub_00A113D0+7540 -> sub_00A149E0+1144 -> sub_00A13E10+1708`)! `hb-disp 0x9d63519` (165.0M), `VK 6,769` (`25` non-shader), `0` video misses, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> new stop `invalid_bytes a=a13fa7 b=a13fa7` (quarantined epilogue).
- **Git:** `9e56ba2` -> `PUSHED`

### postlift98 â€” FIXED (Cleared Quarantined Epilogue `0x00A13FA7`!)
- **Fix:** Added `override_00A13FA7` (+ `kRvaOverrides` + link-time wrapper) in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `254s` (`device_postlift98_late.log`) | `.so` SHA `94888D85` / `901,706,080` B (BuildId `7a71bd14`) | cleared `0x00A13FA7` (`sub_00A13E10+1708` case 2 -> case 3 jump table `0x00A14994`)! `hb-disp 0x9d6349e` (165.0M), `VK 6,769` (`25` non-shader), `0` video misses, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> new stop `unknown-target a=a13fcf b=616030`.
- **Git:** `065a1c0` -> `PUSHED`

### postlift99 â€” FIXED (Cleared ALL 23 Cases of `sub_00A13E10`, Reached `ExecuteCommandList`!)
- **Fix:** Added full `override_00A13E10` (cases `0..22` + sub-switches `t3`/`t10`/`t16` + inline leaf callees `0x00B9B090`, `0x00BA1450`, `0x009C8760`, `0x009C8770`) in `phase2/src/runtime/runtime.cpp`.
- **Result:** uptime `256s` (`device_postlift99_late.log`) | `.so` SHA `9DCE5402` / `901,707,760` B (BuildId `d0fde7f8`) | cleared `sub_00A13E10` completely! `hb-disp 0x9ce0bb9` (164.5M), `VK 6,769` (`25` non-shader), `0` video misses, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` races -> new stop `SIGSEGV 0x300905a5d` (`l64(0)+0x10`) in `sub_00A40BC0+1288` (`ExecuteCommandList` / `FinishCommandList` returned NULL `*ppCommandList`), plus concurrent `0x300905b35` (`l64(0)+0xE8`) at `0x008358D8`.
- **Git:** `47e8b53` -> `PUSHED`

### postlift100 â€” MILESTONE STOP (First `Present(frame=0) [REAL swapchain]`!!)
- **Fix:** Added `kCtxExecuteCommandList = 58`, `kCtxFinishCommandList = 114`, `kObjCommandList`, `IID_ID3D11CommandList_`, `tramp_finish_command_list` (`[STUB:empty-cmdlist]`), and `tramp_execute_command_list` (`[STUB:no-op]`) in `phase4/src/gfx/vk_backend.{hpp,cpp}`.
- **Result:** uptime `255s` (`device_postlift100_late.log`) | `.so` SHA `49ECEE48` / `901,709,944` B (BuildId `b348bd64`) | **FIRST `Present(frame=0) [REAL swapchain]`!** `hb-disp 0x9d6ee5c` (165.1M), `VK 6,771` (`28` non-shader, `6,743` fallbacks), `0` video misses, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `0` `0x60F560` crashes (only `hb-disp` passed through `0x60F560`) -> stopped cleanly per Stop Condition #1. Next stop: `SIGSEGV 0x300905b35` (`l64(0)+0xE8`) in `sub_00835860+1624` (`0x008358D8`, `[[rbx+0x78]+8]==0`), plus concurrent `libc` `memcpy` `SEGV addr=7c9a010000` (`ctx rip=0xB415D0`, `len=0xdbf6e30`).
- **Git:** `b4e1b81` -> `PUSHED`

### postlift101 â€” FIXED (Cleared BOTH `0x008358D8` & 220 MB `memcpy` SEGV!)
- **Fix:** Added minimal `[STUB:headless-dinput8]` `IDirectInput8W` (0 devices) in `phase2/src/shim/host_win32.cpp` so `sub_00824E50` allocates `[[0x047AA780]+0x78]+8`, and fixed `tramp_update_subresource` in `phase4/src/gfx/vk_backend.cpp` to honor `pDstBox` (`c.r9`) and `uint32_t` `SrcRowPitch`/`SrcDepthPitch`.
- **Result:** uptime `255s` (`device_postlift101_late.log`) | `.so` SHA `B3DADC6A` / `901,711,944` B (BuildId `0751cb42`) | BOTH faults 100% cleared (logged `[STUB:headless-dinput8] DirectInput8Create -> empty IDirectInput8W` + `first UpdateSubresource pDstBox=[0..2000) of buf 230686720 B [REAL]`, single SEGV only)! `hb-disp 0x9d34346` (164.8M), `VK 6,772` (`28` non-shader, `6,744` fallbacks, `Present(frame=0) [REAL swapchain]`, `0` `Draw*`), `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1`, `GetFileAttributes miss 25`, `0` video misses -> new stop `SIGSEGV 0x300905a75` (`l64(0)+0x28`) in `sub_00616030+576` <- `override_0080E120+1904` <- `sub_019D4810+2352` <- `sub_00A84480+23892` <- `sub_00B3C590+928`.
- **Git:** `3ac5824` -> `PUSHED`

### postlift102 â€” MILESTONE STOP (First `ClearRenderTargetView` + First `Draw(vtx=4, start=0)`!!)
- **Fix:** Fixed `sh_VirtualFree` (`MEM_DECOMMIT=0x4000` uses `MADV_DONTNEED` instead of `munmap`; `MEM_RELEASE=0x8000` only unmaps exact `g_vm` bases; rate-limited unknown-base warning) and `sh_VirtualQuery` (real `g_vm` `BaseAddress`/`AllocationBase`/`RegionSize`/`State`, `MEM_FREE` if absent) in `phase2/src/shim/host_core.cpp`. Eliminated mid-slab unmapped holes (`0x7bf8cb4530`), `818,005` 4 KB `VirtualFree` scan warnings, AND `sub_00616030+576` (`62d560-zero`).
- **Result:** uptime `249s` (`device_postlift102b.log`) | `.so` SHA `E5A76189` / `901,713,048` B (BuildId `d349bbb3`) | **FIRST `ClearRenderTargetView [STUB]` + FIRST `Draw(vtx=4, start=0) [STUB]`!** `hb-disp 0xa0073f4` (167.8M), `VK 6,775` (`31` non-shader, `6,744` fallbacks, `+3` vs `6,772`), `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1` (`benchmark_session_results.bin`), `GetFileAttributes miss 25`, `0` `0x60F560` crashes, `0` `VirtualFree` warnings; note `BinkOpen` fired (`videos/videos/en/Epilepsy.mp4` doubled path -> blank frames, same as `postlift101`) -> stopped cleanly per Stop Condition #1. Next stop: `unknown-target a=1595746 b=1594f50` (mid-chunk target inside `.pdata` `[0x1595129, 0x1595f90)`, `sub_01596140+6228` <- `sub_015B6E60+4696` <- `sub_01594AA0+1432`).
- **Git:** `78aa157` -> `PUSHED`

### postlift103 â€” FIXED (Bulk Pure-Epilogue Sweep + Shader-Fallback Log Deduplication!)
- **Fix:** Swept `phase2/data/quarantine.json` (`364` records: `31` already overridden, **68** strictly proven `UNW_FLAG_CHAININFO==4` pure epilogues verified byte-for-byte vs read-only `E:\ACOrigins.exe` added to `phase2/src/runtime/runtime.cpp` `+206` lines -> `78/110`, `265` skipped conservatively: `non_pure_mov=130`, `real_logic=63`, `other_op=39`, `lea_r11_frame=13`, `xmm_restore=8`, `disasm_empty=5`, `cond_branch=5`, `ctrl_call=2`) AND deduplicated shader-fallback logging in `phase4/src/gfx/vk_backend.cpp` (first 5 samples + summaries every 1,000, on `Present`, and at shutdown).
- **Result:** uptime `254s` (`device_postlift103.log`) | `.so` SHA `9CC892C5` / `901,747,360` B (BuildId `9e248ce4`) | **Log lines `7,100 -> 372` (`-94.8%`), `ACOrigins-VK` `6,775 -> 44` (`12` fallback lines reporting `6744 unique shaders using builtin fallback` + `32` non-shader)!** Zero regressions (`Present(frame=0) [REAL swapchain]`, `ClearRenderTargetView [STUB]`, `Draw(vtx=4, start=0) [STUB]`, `UpdateSubresource pDstBox=[0..2000) [REAL]`, `oodle=1000+/0`, `lzo=3/0`, `CreateFile miss 1`, `0` `VirtualFree` warnings, `0` `0x60F560` crashes) -> cleanly reproduced `unknown-target a=1595746 b=1594f50`.
- **Git:** `17f3ff3` -> `PUSHED`
| postlift104 | `unknown-target a=1595746 b=1594f50` | `override_0159516A` + `override_01595746` (`sub_01594F50` cases 3 & 8, `+130` L) | FIX | `unknown-target a=2d29f80 b=2d2f1f0` | 255s / `0x9bb7052` | 43 (12 fb / 6,744 uniq) | `9358414` |
| postlift105 | `unknown-target a=2d29f80 b=2d2f1f0` | `leaf_step` `op==0x98` `cbw`/`cwde`/`cdqe` (`+6/-2` L) | FIX | `unknown-target a=a55bc0 b=a57930` | 257s / `0x9b3fcd7` | 43 (12 fb / 6,744 uniq) | `e49693f` |
| postlift106 | `unknown-target a=a55bc0 b=a57930` | `leaf_step` `0F 5A` (`cvtss2sd`/`cvtsd2ss`/`cvtpd2ps`/`cvtps2pd`, `+38` L) | FIX | `SIGSEGV 0x140000002` (`0x00A48F20`, `E_FAIL`) | 254s / see log | I/ACOrigins(30732): hb-disp a=9bd53a5 b=8687f0 | VK= 43 fb= 12 | `2b0b360` |
| postlift107 | `SIGSEGV 0x140000002` (`0x00A48F20`, `E_FAIL`) | `tramp_map` CPU staging for `1D`/`2D`/`3D` textures (`vk_backend.cpp` `+98/-5` L) | **MILESTONE** | `SIGSEGV 0xae720000146e0c` (`0x00808270`) + `unknown-target a=20e7540` | 270s / `0xa9c58d3` | 47 (12 fb / 6,744 uniq) | `b3965c2` |
| postlift108 | `videos/videos/en/Epilepsy.mp4` doubled path + no Bink 2 decoder | Fix `normalize_bink_rel_path` + dynamic MIME/open/EOS logs (`bink_mediacodec.cpp` `+96/-34` L; FFmpeg lacks KB2i/KB2j) | FIX | `videos/en/Epilepsy.mp4` clean + same 270s stops | 268s / see log | I/ACOrigins( 8612): hb-disp a=a4921d1 b=15b9c00 | VK= 47 fb= 12 | `469e6c9` |
| postlift109 | `GetFileAttributes miss C:/sounddata/PC` | Stage `sounddata/PC` (`30` files, `3.42 GB`, `43 GB` free) + fix `find_first` drive-path resolve (`host_win32.cpp` `+8/-3` L) | FIX | `FindFirstFile` finds `30` `.pck`, `Init.bnk` still missing + same 270s stops | 270s / `0xa98a92d` | 47 (12 fb / 6,744 uniq) | `df2a112` |
| postlift110 | `Init.bnk` missing w/ `30` `.pck` staged | Diag logs (`runtime.cpp` + `host_win32.cpp`, uncommitted): found `init17e=1 pck_cnt=29 lang=1`, `0` `.pck` opens, `CLSID_MMDeviceEnumerator` + `CLSID_DirectSound8` | DIAG | Same 270s stops (USB briefly dropped at end; log recovered) | 270s / see log | 47 (12 fb / 6,744 uniq) | (uncommitted diag) |
| postlift111 | `0` `.pck` opens w/ `pck_cnt=29` | Diag dump of `mgr+0x118`: `sounds_sfx.pck` IS `type=0 lang=0` & `sounds_eng_playgo.pck` IS `type=1 lang=1` (all `id=0xffffffff`) | DIAG | Same 270s stops | 269s / see log | 47 (12 fb / 6,744 uniq) | (uncommitted diag) |
| postlift112 | `LoadFilePackage` failed before `CreateFileW` | Probe `io`/`smgr`/`AKRESULT` (temp diag): `base='sounddata/PC/' bnk='' pkg_ak=2 (AK_Fail) bnk_ak=66 (0x42 AK_FileNotFound) bid=0x50c63a23`; reverted temp diag | DIAG | Same 270s stops (cap reached) | 268s / `0xa4c2505` | 47 (12 fb / 6,744 uniq) | (reverted to `df2a112`) |

| postlift113 | [A] `LoadFilePackage` `ak_open=2` w/ `30` `.pck` staged | Temp probe `override_014EFAA0` (`runtime.cpp`): `io+0x10` (8B off) showed `ak_path=1 fs=0 ak_open=2` | DIAG | Same 272s stops | 272s / `0xa8e1162` | 47 (12 fb / 6,744 uniq) | (temp diag) |
| postlift114 | [A] Verify `io+0x18` & `0x61BFD0` | Temp probe w/ `io+0x18`: `base20='sounddata/PC/' path='sounddata/PC/sounds_sfx.pck' fs_full=0 fs_lit=0 ak_open=2` | DIAG | Same 270s stops | 270s / see log | 47 (12 fb / 6,744 uniq) | (temp diag) |
| postlift115 | [A] Inspect `0x479FB58` (`fs_mgr`) | Temp probe: `0x479FB58` had `devs=`; disasm proved `0x61BFD0` uses `0x479FBC8` (`g_fs_vfs`) | DIAG | Same 270s stops | 270s / `0xa9dc917` | 47 (12 fb / 6,744 uniq) | (temp diag) |
| postlift116 | [A] Inspect `0x479FBC8` (`g_fs_vfs`) | Temp probe matched `0x47a4438` prefix `0x47a4473` (forgot `arg6=0` -> SEGV `0x5f00730064006e` on `out_prefix`) | DIAG | Probe SEGV at 250s | 250s / see log | 47 (12 fb / 6,744 uniq) | (temp diag) |
| postlift117 | [A] **AUDIO PARKED (5-split cap)** | Fixed `arg6=0` probe: `vfs=47a3c80 exp_cls=1434d5b30 base3a0='C:' aliases=(game/dvd/host->C:\\) devs[1]=(\\,C:\)`; `"sounddata/PC/sounds_sfx.pck"->0`, **`"C:/sounddata/PC/sounds_sfx.pck"->0x47a48e0` (MATCH)**. Reverted temp probe cleanly to `df2a112`. | PARKED | Same 269s stops; root cause pinned | 269s / `0xa43b8d1` | 47 (12 fb / 6,744 uniq) | (reverted to `df2a112`) |
| postlift118 | [B] `vk_backend.cpp` used Vulkan 1.3 + dynamicRendering | Ported to **Vulkan 1.1 core + classic `VkRenderPass` + 6 `VkFramebuffer`s** + feature/BC6H_UF16 probing (`texBC=1`, `BC6H_UF16=0x1f401`) + vendor/device/driver/UUID pipeline cache key (`vk_backend.cpp` `+126/-65` L) | **REAL** | Same 269s stops; `Present(frame=0/60/120/180)` OK | 269s / `0xa9cf7c2` | 12 fb / 6,744 uniq; `VkRenderPass` | `a9b0afb` |
| postlift119 | [B] BCn skip, stub ClearRTV/cmdlists, DXBC audit | **hw-BCn/BC6H_UF16 upload** (`bcnHw=2297 bcnSkip=2`), dummy 1x1 img/view/samp + 256B buf, RTV/DSV/SRV tracking, real `ClearRenderTargetView` (`clears=900 sc=180`), pooled deferred cmdlists (`cmdFin=2200 cmdExec=2200 ops=24480`), `DXBC` audit (`8394/8394`, `106.5 MB`, `VS=3966 PS=3562 CS=805 GS=31 HS=15 DS=15`) (`vk_backend.cpp` `+589/-39` L) | **REAL / GATE** | **Phase B Translator/Tooling Gate** (no `vkd3d-shader`/`dxvk`/`spirv-cross` on PC); same 270s stops | 270s / `0xa41f967` | 12 fb / 6,744 uniq; 2,297 hw-BCn; 24,480 cmd ops | `f3af7da` |
| postlift120 | Wwise `sounddata/PC/` missing `C:/` VFS root | Prepended `L"C:/"` to `io+0x20` (`m_szBasePath`) in `override_014EFAA0` + `pck_mounted`/`init_bnk_ok`/`flag_4278FF0` logs (`runtime.cpp` `+47/-2` L) | FIX | Cleared `AK_Fail (2)`, opened `sounds_sfx.pck` -> `unknown-target a=1414e82f0 b=2c2e340` (`GetBlockSize`, `NO_PDATA`) | 251s / see log | `base20 -> C:/sounddata/PC/` | `9aa04d0` |
| postlift121 | `GetBlockSize` (`0x14E82F0`) `NO_PDATA` + no WASAPI sink | `override_014E82F0` + `override_014E8C40` (`runtime.cpp` `+50` L); `m_mix_buffer` fix + **WASAPI->AAudio COM shim** (`xaudio2_aaudio.cpp` `+648/-1` L); `sh_CoCreateInstance` wire + `ppv` fix (`host_win32.cpp` `+18/-8` L) | **REAL** | **`AAudio` opened REAL 48kHz/2ch/F32/SHARED/cap=4096/burst=192**, `SetEventHandle(0x10cc0)` -> `unknown-target a=0 b=2ce0d00` (`CAkSinkWasapi::Start` missing vptr deref) | 10s / `0x13d424` | `AAudio` opened; pre-`Start()` | `0eca199` |
| postlift122 | `unknown-target a=0 b=2ce0d00` (`CAkSinkWasapi::Start` omits COM vptr deref in raw PE) | `override_02CE0D00` (+ `kRvaOverrides`/wrapper, `runtime.cpp` `+26` L): deref `vtbl+0x50` with `rcx=client`, return `1` | **REAL** | **`AAudio` streamed 121,800 cb / 11,606,016 wr / 11,603,136 pl / ur=21 (startup only) / pad=2,880** (`peak=0.0000`); `audio-p120` ran -> `unknown-target a=2c92840 b=2c2e340` (`leaf-fail-p1 b=2c92b75`, `NO_PDATA` tail-jmp) | 252s / `0x9af3ae0` | `AAudio` live (silent; bank load interrupted) | `1abb171` |
| postlift123 | `unknown-target a=2c92840 b=2c2e340` (`NO_PDATA` tail-jump) | `override_02C92840` (+ `kRvaOverrides`/wrapper, `runtime.cpp` `+15` L): dec `[g+0x40]`, tail-dispatch `sub_02C92B70` if 0 | FIX | Cleared `0x02C92840`, entered `Init.bnk` FX parse (`sub_02C81E20` -> `sub_02CD31D0`) -> `unknown-target a=142c2f6e0 b=2c2e340` (`leaf-fail-p1` on `sub rsp, 0x20`) | 249s / `0x9792978` | `AAudio` `cb=120,200` `wr=11.43M` (silent) | `4a395a3` |
| postlift124 | `unknown-target a=142c2f6e0 b=2c2e340` (FX `SetParamsBlock` `sub rsp, 0x20`) | `override_02C2F6E0` (Compressor) + `override_02C46FB0` (ParametricEQ) (`runtime.cpp` `+46` L) | FIX | Cleared `0x02C2F6E0` -> `quarantine_trap` `poisoned_unwind_info a=2c48dd0 b=2c48dd0` (`sub_02C48DD0` FX `SetParamsBlock` calling `0x325b0c0` `powf`) | 252s / `0x9b2e72d` | `AAudio` `cb=121,600` `wr=11,574,272` `pl=11,574,272` `ur=97` (silent; `Init.bnk` FX parse) | `7c6beec` |
| postlift125 | `poisoned_unwind_info a=2c48dd0 b=2c48dd0` (`CAkPeakLimiterFXParams::SetParamsBlock`) | Swept all 8 Wwise `quarantine.json` records; added `override_02C48DD0` (`pow(10.0f, db * 0.05f)` + exact copy, `runtime.cpp` `+26` L; `0x02C705C0`/`0x02CA62EF` already in `postlift103`) | **MILESTONE** | **`Init.bnk loaded! pck_mounted=20/29 flag_4278FF0=1`**! Next: `unknown-target a=1414d96d0 b=2d01b90` (`CAkDefaultIOHookBlocking::Close`, `NO_PDATA`) | 249s / `0x977bb51` | **`Init.bnk` loaded (`flag=1`)**; `AAudio` `cb=120,400` `wr=11.47M` (silent) | `32aedbf` |
| postlift126 | `unknown-target a=1414d96d0 b=2d01b90` (`CAkDefaultIOHookBlocking::Close`) | `override_014D96D0` (`vtbl 0x35EB720`, closes via `0x610CD0` + swap-remove, `runtime.cpp` `+66` L) | FIX | Cleared `Close` -> `Init.bnk` stayed loaded, Bank Manager moved past `Init.bnk` to `unknown-target a=2c39940 b=2c92ed0` (`leaf-fail-p1 b=2c39989`) | 251s / `0x9b92a87` | **`Init.bnk` loaded (`flag=1`)**; `AAudio` `cb=121,400` `wr=11.56M` `ur=27` (silent) | `997ef34` |
| postlift127 | `unknown-target a=2c39940 b=2c92ed0` (`leaf-fail-p1 b=2c39989`, `F3 0F E6`) | Added SSE2 `op2 == 0xE6` (`cvtdq2pd`/`cvtpd2dq`/`cvttpd2dq`) to `leaf_step` (`runtime.cpp` `+33` L) | FIX | Cleared `0x02C39940`, moved deeper into post-`Init.bnk` bank parse -> `SIGSEGV 0x1b5a84b1` (`sub_02CEF570+572` <- `sub_02CEF9B0+1716` <- `sub_02CCDD20+3664` <- `sub_02C825B0`) | 250s / `0x9caab93` | **`Init.bnk` loaded (`flag=1`)**; `AAudio` `cb=120,800` `wr=11,494,400` `pl=11,494,400` `ur=136` (silent) | `dceb2db` |
| postlift128 | [A] `SIGSEGV 0x1b5a84b1` (raw PE `ff c0 inc eax` truncating `>4 GiB` bank cursor!) | Overrode `0x02CEAC80` & `0x02CEAEA0` (the only 2 hits in entire 54 MB `.text`) with full 64-bit increment (`runtime.cpp` `+25` L) | **MILESTONE A** | **Cleared `0x1b5a84b1` -> `267s`, `Present(frame=0) [REAL]`, `bcnHw=2297`, `cmdFin=35`!** Dual stops: `0x02CD8CE0` (`NO_PDATA` tail-jmp) + `0x00760170` (`invalid_bytes`, Judy) | 267s / `0x9f9ec5d` | **`Init.bnk` loaded (`20/29`, `flag=1`)**; `AAudio cb=129,000 wr=12.26M` (silent); `Present(0)` | `c78b49f` |
| postlift129 | [A/B] `0x02CD8CE0` + `0x00760170` + live DXBC capture | Overrode `0x02CD8CE0` + `0x00760170` (`runtime.cpp` `+58` L); temp live `dxbc_dump` in `vk_backend.cpp` | **MILESTONE B1** | **Cleared `270s` -> `275s`! Captured ALL `6,744 / 6,744` (`101M`) live unique DXBC shaders!** New: `sub_01501E90+5548` (`0xbfff07b0`) + `0x02C85F80` (`b=2c861a5`) | 275s / `0xa058f76` | `Init.bnk` (`20/29`, `flag=1`); `AAudio cb=133,200 ur=27` (silent); `Present(0)`, `bcnHw=2297` | `21f0bd1` |
| postlift130 | [B] Integrate `shaders.pack`, clean `dxbc_dump` | Reverted temp `dxbc_dump`; O(1) `SPAK` loader, SPIR-V 1.3 reflector, atomic `VkPipelineCache` flush, CS/VS/PS setters, `InputLayout` `ISGN`, RTV/DSV/UAV usage, draw diag (`vk_backend.cpp` `+717/-170` L) + `build_shaders_pack.py` | **MILESTONE B2** | **`pack_ok=6712 pack_fail=0 fallback=32`** on Adreno 730 VK 1.1.128; `Draw #7/#8` hit `2560x1079` swapchain w/ real shaders; caught `t86`/`t87` & `BaseVertex` | 272s / `0xa32a22d` | `Init.bnk` (`20/29`); `AAudio cb=131,800` (silent); `Present(0)`, `bcnHw=2297` | `ff5117a` |
| postlift131 | [B] Real `VkGraphicsPipeline` + `VkDescriptorSet` | `shaderDrawParameters`, `128`-slot SRV / `64`-slot UAV, per-frame desc pools, sampler/blend/RS/DS state, Y-flipped viewport (`vk_backend.cpp` `+699/-24` L) | **REAL DRAWS** | **`REAL DRAW #1..#8`, `pfail=0`, `pipeline cache flushed: 14,582 B`**; caught swapped `Block`/`BufferBlock` & `ISGN reg=+16` | 269s / `0x9eef9b4` | `Init.bnk` (`20/29`); `AAudio cb=130,200` (silent); `Present(1)`, `draws=9 real=5` | `f5f6712` |
| postlift132 | [B] `ssbo3/5/7=D` + `attrs=0` | Fixed SPIR-V `Block=2` / `BufferBlock=3` + `ISGN reg=+16` + IL diag (`vk_backend.cpp` `+16/-3` L) | FIX | **`b3=R(512)`, `b5=R(32)`, `b7=R(512)`, `s2=R`, `s9=R`, `t86=R(4x4)`!** Warm cache `14,582 -> 19,013 B`; caught `loc=-1` (dummy `D3DCompile` bytecode) | 268s / `0x9f41999` | `Init.bnk` (`20/29`); `AAudio cb=129,600` (silent); `Present(1)`, `pfail=0` | `ac1a7df` |
| postlift133 | [B] `CreateInputLayout` `loc=-1` (`attrs=0`) | Extracted `ISGN` directly from live VS DXBC on shader creation + `CreateRTV`/`OMSetRT null0`/`vb0`/`cb3` diag (`vk_backend.cpp` `+86/-12` L) | FIX | **`attrs=3` exact match on `Draw #8`!** (`vb0`: `(1920,0,0)` / `(0,1080,0)`, `col=0x00000000` black letterbox quads; `vs_cb3=1,0,0,0`) | 269s / `0xa44b3b9` | `Init.bnk` (`20/29`); `AAudio cb=130,800` (silent); `Present(1)`, `pfail=0` | `e13c40c` |
| postlift134 | [C] `sub_01501E90+5548` (`0xc2ca07b0`) + `0x02C85F80` | **Root cause:** `emitter.py:841` stores `u32[0]` into `s64(...)` for `movq [mem], xmm` (`408` sites in `.text`!). Added `override_014F5330` + `override_02C85F80` (`runtime.cpp` `+50` L) | **MILESTONE** | **Cleared both `269s` stops! `180+` real frames, `900` real draws, `pfail=0`, `VmRSS 3.65 GiB`, `46` threads** -> pre-existing `288s` stops (`0xae720000146e0c` + `0x020E7540`) | 288s / `0xa97e1af` | `Init.bnk` (`20/29`); `AAudio cb=139,800` (silent); `Present(180)`, `draws=1620 real=900` | `06eca9c` |
| postlift135 | [C] `0x020E7540` `NO_PDATA` + `0xae720000146e0c` | Added `override_020E7540` + capped `8136-miss` key diag (`runtime.cpp` `+20` L) | FIX / DIAG | Cleared `0x020E7540` (-> `0x0209DAC0`); caught **`8136-miss a=884561bb3d b=8`** -> verified read-only in **`DataPC_SharedGroup_01.forge` (`3.6 GB`)** | 284s / `0xabc3967` | `Init.bnk` (`20/29`); `AAudio cb=138,000` (silent); `Present(180)`, `real=900` | `8e1e4ee` |
| postlift136 | [C/B] `0x0209DAC0` + 32 remaining CS | Added `OpCompositeExtract %scalar 0 -> OpCopyObject` in `build_shaders_pack.py` (**`6,744/6,744` valid!**), pushed `shaders.pack` (`216,295,136` B), added `override_0209DAC0` (`runtime.cpp` `+12` L) | **MILESTONE B100%** | **`pack_ok=6744 pack_fail=0 fallback=0` (100.00% live shaders!)**; 0 `unknown-target` / `leaf-fail` / `invalid_bytes`! Only `8136-miss a=884561bb3d` left | 286s / `0xaa72838` | `Init.bnk` (`20/29`); `AAudio cb=139,200` (silent); `Present(180)`, `real=900` | `27a5ffa` / `4c449ba` |
| postlift137 | [D] `Unmap` `4096x4096` R8 + CS hook + dup pipes | Real `tramp_unmap` texture staging upload, content-hashed gfx pipe keys, `VkComputePipeline` + `vkCmdDispatch`, draw breakdown (`vk_backend.cpp` `+163/-8` L) | **REAL** | **`Unmap upload #1: 4096x4096 dxgi=65 16777216 B [REAL]`**, dup pipes **`9 -> 2`**, `draws=1620(real=900,null=720,off=0)`; caught CS `pfail=2` (`-13`, set 0 vs set 2) | 287s / see log | `Init.bnk` (`20/29`); `AAudio cb=139,200` (silent); `cache 21,219 B` | `a807def` |
| postlift138 | [D] CS `DescriptorSet 2` + `CheckFormatSupport` | Fixed `setLayoutCount=3` / `firstSet=2` for CS + real Vulkan 1.1 `CheckFormatSupport` (`vk_backend.cpp` `+42/-4` L) | **REAL** | **`disp=2(real=2)`, `b5=R(32) ssbo600=R(3,031,040)`, `pfail=0`, `pack_ok=6744/6744`, `0 VK_ERROR`**, cache `21,219 -> 22,059 B`; single stop: `DataPC_SharedGroup_01.forge` | 287s / see log | `Init.bnk` (`20/29`); `AAudio cb=139,000` (silent); `Present(180)`, `real=900` | `33811a1` |
| postlift139 | [C] `8136-miss a=884561bb3d` (`DataPC_SharedGroup_01.forge`) | Pushed `DataPC_SharedGroup_01.forge` (`3,786,539,008` B, read-only from `E:`) -> `52G` free; tested `-SkipBuild` | ASSET | **Cleared `8136-miss` & `0xae720000146e0c` 100%!** New stop: `invalid_bytes a=76ffdc b=76ffdc` (`tid 27469`, JudyL chained chunk) | 274s / `0xa140b7f` | `Init.bnk` (`20/29`); `AAudio cb=132,800 ur=35` (silent); `Present(10)`, `draws=90(real=50,null=40)`, `disp=2(real=2)` | `33811a1` |
| postlift140 | `invalid_bytes a=76ffdc b=76ffdc` (`tid 27469`, JudyL) | Added `override_0076FFDC` (`kImageBase + 0x034E69F9` pop table + epilogue `0x76F98F`, `runtime.cpp` `+32` L) | FIX | **Cleared `0x76ffdc` -> `285s`, `Present(180)`, `draws=1620(real=900,null=720)`, `disp=2(real=2)`!** Found `8136-miss a=884561bb3d b=8` still hit because `SharedGroup_%02i` stops at missing `_00`! | 285s / `0xab0c0bb` | `Init.bnk` (`20/29`); `AAudio cb=138,400 ur=30` (silent); `pack_ok=6744/6744` | `731bde0` |
| postlift141 | `8136-miss a=884561bb3d b=8` (missing `SharedGroup_00`) | Pushed `DataPC_SharedGroup_00.forge` (`542,769,152` B, read-only from `E:`), tested `-SkipBuild` | ASSET | Still `8136-miss a=884561bb3d b=8` (`gfa_miss=32`, identical!) -> `0x0159CD10` did not mount `_00`/`_01` yet or `fs->vtable[0x90/0xA8]` returned 0 | 285s / `0xab0402e` | `Init.bnk` (`20/29`); `AAudio cb=138,600 ur=25` (silent); `Present(180)`, `draws=1620(real=900,null=720)` | `731bde0` |
| postlift142 | Diag `override_0159CD10` (`b=8` unchanged) | Temp `sg10-*`/`8136-sg-idx`/`8136-pkg` diag (`runtime.cpp`) | DIAG | **SMOKING GUN!** `sg10-chk idx=0 str='PC_SharedGroup_00' exists=0` -> traced `vt[0x90]` -> `override_007FF420` line 14310 passed **typo `0x034EEF20` (`\x10J6B\x01` = `' J6B '`)** instead of **`0x034EEEC0` (`"Data%s.forge"`)!** | 286s / see log | `Init.bnk` (`20/29`); `AAudio cb=139,000 ur=35`; `Present(180)` | reverted |
| postlift143 | `override_007FF420` `' J6B '` typo blocking `SharedGroup_00/01` mount | Fixed `0x034EEF20 -> 0x034EEEC0` (`"Data%s.forge"`) + reverted `postlift142` diag (`runtime.cpp` `+1/-23` L) | **MILESTONE** | **CLEARED `J6B`, `8136-miss`, & `0xae720000146e0c` 100%!** Mounted `SharedGroup_00/01`, probed `SharedGroup_02`! New deep stop: `unknown-target a=140f2d3a0 b=6277d0` (`leaf-fail-p1 b=f2d3ed`, `sub_0135F1C0`) | 285s / `0xab10432` | `Init.bnk` (`20/29`); `AAudio cb=138,600 ur=26` (silent); `Present(120)`, `draws=1080(real=600)`, `pack_ok=6744/6744` | `b4ab8de` |
| postlift144 | `unknown-target a=140f2d3a0` (`rcpps`) + `DataPC_SharedGroup_02.forge` | Pushed `DataPC_SharedGroup_02.forge` (`105,512,960` B, `51G` free); added packed `rsqrtps`/`rcpps` to `leaf_step` (`runtime.cpp` `+4/-2` L) | FIX | **Cleared `0xF2D3A0` & mounted ALL `SharedGroup_00/01/02` (probed `_03`)!** New stop: `unknown-target a=2f9d3b0 b=627f20` (`leaf-fail-p1 b=2f9d465`, `sub_02F38950`) | 285s / `0xab76690` | `Init.bnk` (`20/29`); `AAudio cb=138,400 ur=25` (silent); `Present(180)`, `draws=1620(real=900)`, `pack_ok=6744/6744` | `a3e3899` |
| postlift145 | `unknown-target a=2f9d3b0` (`packssdw`/`packuswb`) | Added SSE2 `packsswb`/`packuswb`/`packssdw` to `leaf_step` (`runtime.cpp` `+31` L) | FIX | **Cleared `0x02F9D3B0`!** New stop: `unknown-target a=1420e63a0 b=2364a10` (`leaf-fail-p1 b=20e6465`, `sub_015B62A0`) | 287s / `0xaa59941` | `Init.bnk` (`20/29`); `AAudio cb=139,800 ur=26` (silent); `Present(180)`, `draws=1620(real=900)` | `4d064ac` |
| postlift146 | `unknown-target a=1420e63a0` (`NO_PDATA` tail-jmp) | Added `override_020E63A0` (`runtime.cpp` `+16` L) | FIX | **Cleared `0x020E63A0`!** New stop: `unknown-target a=159591d b=1594f50` (return/continuation inside `override_01594F50`!) | 285s / see log | `Init.bnk` (`20/29`); `AAudio cb=138,800 ur=31` (silent); `Present(180)`, `draws=1620(real=900)` | `e6cc0ae` |
| postlift147 | `unknown-target a=159591d` (`sub_01594F50` case 9) | Added `override_0159591D` (`runtime.cpp` `+61` L) | FIX | **Cleared `case 9` -> recursive `sub_01594F50` hit `case 0` (`0x01594FB7`, 5 insns)!** | 286s / see log | `Init.bnk` (`20/29`); `AAudio cb=140,000 ur=32` (silent); `Present(180)`, `draws=1620(real=900)` | `2f5042b` |
| postlift148 | `unknown-target a=1594fb7` (`sub_01594F50` cases 0/1/10) | Added `override_01594FB7`, `override_01594FE0`, `override_01595E30` (`runtime.cpp` `+157` L) | FIX | **Cleared `sub_01594F50` cases 0/1/10!** New stop: `unknown-target a=a49f00 b=15a0c60` (`leaf-fail-p1 b=a4fbc5`, `sub_01594090` <- `sub_00A3F9B0`) | 286s / see log | `Init.bnk` (`20/29`); `AAudio cb=139,600 ur=30` (silent); `Present(180)`, `draws=1620(real=900)` | `27803e0` |
| postlift149 | `unknown-target a=a49f00` (`NO_PDATA` tail-jmp) | Added `override_00A49F00` (`runtime.cpp` `+11` L) | FIX | **Cleared `0x00A49F00`!** Deeper via `sub_01373A90` -> `sub_0216ABC0` -> `sub_01549310` -> `unknown-target a=1415456c0` (`leaf-fail-p1 b=154cf35`) | 288s / see log | `Init.bnk` (`20/29`); `AAudio cb=140,600 ur=24` (silent); `Present(180)`, `draws=1620(real=900)` | `78e774d` |
| postlift150 | `unknown-target a=1415456c0` (`NO_PDATA` tail-jmp) | Added `leaf_is_func_entry()` in `leaf_dispatch` (`runtime.cpp` `+23/-2` L) — permanently fixes ALL forward conditional tail-jmps `<64 KiB`! | **MILESTONE** | **Cleared `289s -> 362s` (+74s, ALL-TIME RECORD!)** New stop: `invalid_bytes a=8580c2 b=8580c2` (`sub_0085EB80` <- `sub_013ADDB0`) | **362s** / `0x9f29854` | `Init.bnk` (`20/29`); `AAudio cb=176,800 wr=16.84M ur=35` (silent); `Present(180)`, `draws=1620(real=900)`, `VmRSS 3.55G` | `8d36687` |
| postlift151 | `invalid_bytes a=8580c2` (type-sized copy) | Added `override_008580C2` (`runtime.cpp` `+24` L) | FIX | **Cleared `0x008580C2` -> `366s`!** Hit sibling chunk `unknown-target a=857b35 b=627bf0` (`leaf-fail-p1 b=857b49`, parent `0x00857AC0`) | ~366s / see log | `Init.bnk` (`20/29`); `AAudio cb=178,600 wr=17.02M ur=23` (silent); `Present(180)`, `draws=1620(real=900)` | `c2ae03c` |
| postlift152 | `unknown-target a=857b35` (`sub_00857AC0` switch) | Added `override_00857B35/5D/CF/C12` (`runtime.cpp` `+103` L) | FIX | **Cleared `sub_00857AC0`!** Hit `sub_01594F50` `case 5` (`0x01595A1E`) | ~358s / see log | `Init.bnk` (`20/29`); `AAudio cb=174,800 ur=36` (silent); `Present(180)`, `draws=1620(real=900)` | `db0f09e` |
| postlift153 | `unknown-target a=1595a1e` (`sub_01594F50` case 5) | Added `override_01595A1E` (`runtime.cpp` `+146` L) | FIX | **Cleared `case 5`!** Hit `unknown-target a=1373770 b=1572bf0` (`sub_01373780` <- `sub_01359E50`) + concurrent `SEGV far=799af00000` (`off=11a0fee0`) | see log | `Init.bnk` (`20/29`); `Present(180)`, `draws=1620(real=900)` | `74236e3` |
| postlift154 | `unknown-target a=1373770` (`lock or`) | Added `lock add/or/and/sub/xor [mem], imm` to `leaf_step` (`runtime.cpp` `+34` L) | FIX | **Cleared `0x01373770`!** Hit `sub_00857AC0` `case 0x15` (`0x00857CEE`, `sub_01537E90` <- `sub_01535320`) + recurring non-fatal/concurrent `SEGV` in `sub_00B3EC80` (`far=...0000`, `x11=...fff4`) | see log | `Init.bnk` (`20/29`); `Present(180)`, `draws=1620(real=900)` | `c64b2aa` |
| postlift155 | `unknown-target a=857cee` (`sub_00857AC0` cases 0x14/15/1A/1B) | Added `override_00857C85/EE/E46/E6D` (`runtime.cpp` `+120` L) | FIX | **Cleared `sub_00857AC0`!** Exposed recurring `SIGSEGV sub_00B3EC80+5720` (`far=...0000`, `x11=...fff4`, `x14=0xffff4`) + concurrent `invalid_bytes a=1e97cad` | see log | `Init.bnk` (`20/29`); `Present(180)`, `draws=1620(real=900)` | `01c82ae` |
| postlift156 | `SIGSEGV sub_00B3EC80+5720` (`mulss` 16B load) + `invalid_bytes a=1e97cad` | Added `override_00B3EC80` (4B scalar reads) + `override_01E97CAD` (`runtime.cpp` `+116` L) | FIX | **Cleared `sub_00B3EC80` & `0x01E97CAD`!** `363s`, `VmRSS 3.60G/45T`, `screencap_0` pure black (`0.0%`). New stop: `unknown-target a=2f9fc40 b=2fa3bc0` (`leaf-fail-p1 b=2f9fc4c`, `sub_02FA3BC0` <- `sub_02F3A8A0` <- `sub_00F0B490`) | 363s / `0x9f13e24` | `Init.bnk` (`20/29`); `AAudio cb=177,000 wr=16.86M ur=39` (silent); `Present(180)`, `draws=1620(real=900)`, `pack_ok=6744/6744` | `230582b` |
| postlift157 | `unknown-target a=2f9fc40 b=2fa3bc0` (`NO_PDATA` freelist pop) | Added `override_02F9FC40` + sister `override_02F9FD10` (`__atomic_compare_exchange_n`, `runtime.cpp` `+52` L) | FIX | **Cleared `0x02F9FC40` (`sub_02FA3BC0`/`sub_02F3A8A0`/`sub_00F0B490`)!** `363s`, BuildId `1009e572`. New stop: `unknown-target a=3290db0 b=2fef2c0` (`leaf-fail-p1 b=3290db8`, `paddusw`/`psrlw`/`pminsw`/`pmaxsw`/`movsd` in `sub_02FB8780` <- `sub_02FB73F0` <- `sub_02FEF2C0`) | 363s / `0x9ede185` | `Init.bnk` (`20/29`); `AAudio cb=177,400 wr=16.90M ur=29` (silent); `Present(180)`, `draws=1620(real=900)`, `pack_ok=6744/6744` | `92dc8ad` |
| postlift158 | `unknown-target a=3290db0 b=2fef2c0` (`paddusw`/`psrlw`/`pminsw`/`pmaxsw`) | Added SSE2 `paddusb/usw`/`psubusb/usw`/`pminub/maxub`/`pminsw/maxsw` + `psrlw/psraw/psllw` (`66 0F 71`) to `leaf_step` (`runtime.cpp` `+56` L) | FIX | **Cleared `0x03290DB0` (`sub_02FB8780`/`sub_02FEF2C0`/`sub_00F0B9A0`)!** `365s`, `VmRSS 3.64G/45T`, `screencap_0` pure black (`0.0%`). New stop: `unknown-target a=a465d0 b=8fa480` (`leaf-fail-p1 b=a46675`, `lock or [rsp], r10d` in `sub_013831E0` <- `sub_00A19430` <- ... <- `sub_015969B0`) | 365s / `0x9e511d4` | `Init.bnk` (`20/29`); `AAudio cb=178,600 wr=17.01M ur=41` (silent); `Present(180)`, `draws=1620(real=900)`, `pack_ok=6744/6744` | `f2f27bd` |
| postlift159 | `unknown-target a=a465d0 b=8fa480` (spinlocked `0xB0` allocator) | Added atomic `override_00A465D0` (`runtime.cpp` `+40` L) | FIX | **Cleared `0x00A465D0` (`sub_013831E0`/`sub_00A19430`...)!** `367s` (peak!), `VmRSS 3.64G/46T`, `screencap_0` pure black (`0.0%`). New stop: `invalid_bytes a=25e8326 b=25e8326` (`sub_025E7770` <- `sub_025E70C0` <- `sub_01C38740` <- `sub_013C5F50` <- `sub_00A1A630`) | 367s / `0x9e33190` | `Init.bnk` (`20/29`); `AAudio cb=179,600 wr=17.11M ur=38` (silent); `Present(180)`, `draws=1620(real=900)`, `pack_ok=6744/6744` | `ae9e7a4` |
| postlift160 | `invalid_bytes a=25e8326` (quarantined epilogue of `sub_025E8210`) | Added `override_025E8326` (6-insn epilogue, `runtime.cpp` `+12` L) | FIX | **Cleared `0x025E8326` -> `sub_00B5BEC0`/`sub_00B38EC0`/`sub_00B01950` (55 frames deep)!** `368s` (peak!), `VmRSS 3.66G/46T`, `screencap_0` pure black (`0.0%`). New stop: `unknown-target a=140b4dfc1 b=6fdf50` (`dispatch_direct`, `sub_00B4DF40` switch case) | 368s / `0x9e2c60b` | `Init.bnk` (`20/29`); `AAudio cb=180,000 wr=17.15M ur=32` (silent); `Present(180)`, `draws=1620(real=900)`, `pack_ok=6744/6744` | `1b8c578` |
| postlift161 | `unknown-target a=140b4dfc1 b=6fdf50` (`sub_00B4DF40` switch) | Added `exec_00B4DF40_case` + overrides for `0x00B4DF40` and all 7 cases (`0x00B4DF63..0x00B4E07D`, `runtime.cpp` `+96` L) | **MILESTONE** | **ZERO CRASHES past `670s+`!! `Present(2400) [REAL]`, `disp=2188(real=2188)`, `bcnHw=2312`, `VmRSS 3.25G/45T` (down from 3.66G!)**, `screencap_0/2/5/10/15` pure black (`0.0%`), `draws=21600(real=12000,null=9600,off=0)` (`9/frame`, `idx=0`) | **>670s (alive!)** / `0x9df913e` | `Init.bnk` (`20/29`); `AAudio cb=340,000 wr=32.39M ur=21` (silent); `Present(2400)`, `pack_ok=6744/6744` | `257ae3a` |
| postlift162 | Push `DataPC_WhiteRoom*.forge` + `DataPC_TitleScreen_gi.forge` (5 files, `388 MB`, `51G` free) | Mounted `WhiteRoom` (`-SkipBuild`, `gfa_miss 47->38`), no rebuild | ASSET | **Mounted `DataPC_WhiteRoom.forge`!** Reached `341s` new `WhiteRoom` path -> `invalid_bytes a=1595129 b=1595129` (`sub_01596140` <- `sub_015B6E60` <- `sub_01590E40`, inside `sub_01594F50`!) | 341s / `0x9e30bd2` | `Init.bnk` (`20/29`); `AAudio cb=168,000 ur=29` (silent); `disp=2(real=2)` | `257ae3a` |
| postlift163 | `invalid_bytes a=1595129` (`sub_01594F50` case 2) | Added `override_01595129` (dual-sentinel `0x047B05A0`, high-32 `lock xadd +0x100000000`, `runtime.cpp` `+24` L) | FIX | **Cleared `0x01595129`!** `345s`, `Present(3)`, `bcnHw=2302`. New stop: `unknown-target a=79bf36fe90 b=627bf0` (`sub_01C41850` <- `sub_01C80CB0` <- `sub_01B81CF0` <- `sub_0113B9B0` <- `sub_01373A90` <- `override_01594FB7`, `rcx=0x79bf36fe90`!) | 345s / `0x9e45c7a` | `Init.bnk` (`20/29`); `AAudio cb=168,400 wr=16.04M ur=33` (silent); `Present(3)`, `draws=27(real=15)`, `pack_ok=6744/6744` | `7e10bed` |
| postlift164 | `unknown-target a=79bf36fe90` (`sub_01C41850`) + `bink_mediacodec.cpp` prep | Added `override_01C41850` (`runtime.cpp` `+53` L) + `7c0f07a` (`*.mp4`/`*.avi` gitignore + `bink_mediacodec.cpp` `playing=true`/quick-EOF) | **MILESTONE** | **Zero crashes `590s+`, `Present(4500)`, `draws=40500(real=22500,null=18000,off=0)`, `bcnHw=2315`, `disp=2`, `VmRSS 3.47G/44T`, `0` `c1850-bad`**; screencaps black (`0.0%`) | >590s / alive | `Init.bnk` (`20/29`); `AAudio` silent (`nz=0`); `pack_ok=6744/6744` | `7c0f07a` (`17445c6`) |
| postlift165 | Push 4 converted boot `.mp4` clips (`Epilepsy`, `UbisoftLogo`, `warning_disclaimer`, `pc_WarningSaving`) via `radvideo64.exe BinkConv` + FFmpeg | Staged 4 `.mp4`s on `TB320FC` (`-SkipBuild`) | ASSET | **Zero crashes, `Present(3660)`, `draws=32940(real=18300,null=14640,off=0)`**; caught Android 15 `AMediaExtractor_setDataSource(path)` `EACCES` on `/Android/data/...` | alive / see log | `AAudio cb=274,800 ur=21 nz=0`; screencaps black (`0.0%`) | `7c0f07a` |
| postlift166 | Android 15 `AMediaExtractor` `EACCES` + clean `override_01C41850` + VK diag | Switched to `open()`+`AMediaExtractor_setDataSourceFd` + kept track `AMediaFormat*` (`csd-0`/`csd-1`) in `bink_mediacodec.cpp`; stripped `c1850-bad`; temp VK diag | **MILESTONE** | **`Epilepsy.mp4` opened & decoded ALL 91 frames @ `1920x1080` in `AMediaCodec`!** `Present(780)`, `draws=7020(real=3900,null=3120,off=0)`, `srv86/srv87` = `1920x1080 dxgi=28 lay=0 bind=0x18`, `ps_cb7=(1,1,1,1\|0,0,0,0)`; screencap black (`0.0%`). Disasm proved `HBINK` is dereferenced directly + `BinkGetFrameBuffersInfo` / `BinkWait` polarity bugs | >380s (alive!) / `0x9de4287` | `AAudio cb=193,000 wr=18.38M ur=23 nz=0`; `pack_ok=6744/6744` | `17445c6` |
| postlift167 | `HBINK` returned `1` + empty `BinkGetFrameBuffersInfo` + inverted `BinkWait` + no YUV upload | Real `GuestBink` (`0x400` B), `BinkGetFrameBuffersInfo`/`RegisterFrameBuffers` (`0xB8` B), fixed `BinkWait` polarity, backpressured NV12/I420 -> Y/cR/cB upload (`bink_mediacodec.cpp` `+407/-109` L) + HD `CreateTexture2D`/`CreateDSV` diag | **MILESTONE** | **`Epilepsy.mp4` (91f) AND `UbisoftLogo.mp4` (181f) BOTH decoded (`cf=0x15` NV12) & uploaded `unmapUp=2704` (`3/frame` R8 `1920x1080`/`960x540`!)** `Present(900)`, `draws=8100(real=4500,null=3600,off=0)`, `VmRSS 3.76G/49T`. **CAUGHT HISTORIC BUG:** `override_00B75F30` (`postlift54`) shifted `BindFlags` right by 1 (`RTV 0x20->0x10`, `DSV 0x40->0x20`, `UAV 0x80->0x40`) for 113 splits! | >355s (alive!) | `AAudio ur=21 nz=0`; screencaps `0..4` black (`0.0%`) | `4be3a07` |
| postlift168 | `override_00B75F30` 1-bit `BindFlags` shift (`RTV 0x20->0x10`, `DSV 0x40->0x20`, `UAV 0x80->0x40`) | Fixed `override_00B75F30` (`<< 4/3/2` matching PE `0x00B76077..0x00B760AA`, `runtime.cpp` `+3/-2` L) + `dxgi=19/20/21` `D32_SFLOAT_S8_UINT` & `CreateDSV` info (`vk_backend.cpp`) | **MILESTONE** | **`null=0`!! `clears=off` `0->3840`, `draws=off` `0->3840`!** Real `CreateRTV` (`0xa8`/`0x28`), real `CreateDSV` (`0x48` `fmt=39/40`), `OMSetRT #2..#5` = real `1920x1080` (`fmt=28/28/41/26`), `srv86` `lay=5`, `Present(960)`, `unmapUp=2884`, `pfail=0`, `0 VK_ERROR`! | >360s (alive!) | `AAudio ur=21 nz=0`; `Epilepsy.mp4` (91f) + `UbisoftLogo.mp4` (181f); screencaps black (awaiting offscreen `VkRenderPass`) | `3eee9a4` |
| postlift169 | Offscreen RTV/DSV `VkRenderPass` + `VkFramebuffer` cache (STOP CONDITION HIT!) | Added classic Vulkan 1.1 offscreen RP/FB cache, `sc_load_rp`, in-stream `vkCmdClearColorImage`, MRT/DSV pipe keys, layout transitions, and self-sample guard (`vk_backend.cpp` `+476/-102` L) | **VISUAL MILESTONE** | **FIRST LIVE RENDERED FRAMES ON `TB320FC`!** Visually verified via `read_file`: **`pl169_0.png`** = full-color golden-bronze **Ubisoft hieroglyphic logo** (`2.71 MB`, `9,136` colors, `74.1%` nonblk, `mean=[70.6,59.0,38.4]`), **`pl169_1.png`** = crisp **`warning_disclaimer.mp4`** (`223 KB`, `277` colors, `74.1%` nonblk)! `Present(1020)`, `draws=9180(real=5100,null=0,off=4080,offReal=4080)`, `pfail=0`, `unmapUp=3064`, `0 VK_ERROR`, `VmRSS 3.55G/49T`! Note: rotated 90° CCW (`preTransform`) | >363s (alive!) | `AAudio cb=199,600 wr=19.01M ur=21 nz=0`; `Epilepsy.mp4` + `UbisoftLogo.mp4` + `warning_disclaimer.mp4` played! | `d045ddd` |
| postlift170 | 90° CCW rotation + top 25% black strip (curTrans=0x2) | preTransform=IDENTITY, swapchain-caps/present rc logging, 16:9 centered swapchain viewport (vk_backend.cpp +57/-9 L) | **MILESTONE (UPRIGHT!)** | **Upright UbisoftLogo (352s, 2.25 MB, 6,148 uniq) & warning_disclaimer (358s/365s)!** Right edge clipped at x=1919 + ANativeWindow resized 2560x1079->2560x1472 (SUBOPTIMAL stretch); 380s..578s black w/ unmapUp=3/frame | >580s (alive!) / Present(4080) | draws=36720(real=20400,null=0,off=16320) idx=0 inst=0 AAudio cb=290800 ur=21 nz=0 | 68c8fe2 |
| postlift171 | swapchain stayed 2560x1079 (SUBOPTIMAL) + unknown BinkClose/input | recreate_swapchain_locked + guest_sc + BinkClose + XInput/GetAsyncKeyState logs (vk_backend/bink/host_win32) | FIX/DIAG | Full upright **UBISOFT** gold logo (356s, center=1297!), **3/4 Bink closed** (pc_WarningSaving never closed!), **XInputGetState idx=0..3 polled**; cached curExt=2560x1079 (needs VkSurfaceKHR recreate) + x=1920 hard clip | >430s (alive!) / Present(1500) | draws=13500(real=7500,null=0,off=6000) idx=0 inst=0 AAudio cb=215400 ur=26 nz=0 | a63e750 |
| postlift172 | Adreno 730 cached old curExt=2560x1079 on unchanged VkSurfaceKHR | Recreate VkSurfaceKHR unconditionally in recreate_swapchain_locked() + DRAW2 vb0 diag + BinkPause/EOF/clip-name logs (vk_backend/bink) | FIX/DIAG | **new_sc=2560x1472**, **fit_vp=(0,16 2560x1440)** (exact 16:9!); exposed 640x1079 black box at x=1920..2560 because GetDesc/GetBuffer reported 2560x1079 instead of guest 1920x1080 | >430s (alive!) / Present(1560) | nonblk=80.5% idx=0 inst=0 AAudio nz=0 | 7343f89 |
| postlift173 | 640x1079 black rectangle over x=1920..2560 | Store guest_w/guest_h from CreateSwapChain (1920x1080) & return from GetBuffer/GetDesc/recreate_swapchain_locked; log BinkOpen flags + BinkGoto (vk_backend/bink) | **MILESTONE (FRAMING FIXED!)** | **100% full-width upright centered 16:9** (`cap_postlift173_350s.png` UbisoftLogo, `356s`/`362s` warning_disclaimer; zero black box, zero clipping, `98.9%` crop nonblk); `pc_WarningSaving` opened (`flags=0x1104400`), hit EOS 181f, never paused/closed | >480s (alive!) / Present(2400) | draws=21600(real=12000,null=0,off=9600) idx=0 inst=0 pfail=0 AAudio cb=240800 ur=21 nz=0 | 7343f89 |
| postlift174 | pc_WarningSaving infinite loop / black screen past 368s + DRAW2 vb0 cleanup | Stripped DRAW2 vb0 diag (`vk_backend.cpp` `-21` L); logged 5 `0x009F2140` readiness gates in `BinkNextFrame@EOF` (`bink_mediacodec.cpp` `+75/-7` L) | **DIAG (ROOT CAUSE PINNED)** | **Clean upright 16:9 verified (`350s`/`356s`/`363s`/`365s`)**; **exact blocker pinned:** `g47b0540=(0,0,0,0)` idle, `ui=(e0=4,f0=0)` idle, `vobj(d7=24,d8=b1,d9=4b,c4=-1,c8=-1,c0=1->1201,rdy=0)`, **`dst=0 != cur=0x7a045b4708`** (`0x01599BA0` vs `0x008AE300` at `0x009F2193..0x009F21C3`) | >490s (alive!) / Present(2580) | draws=23220(real=12900,null=0,off=10320) idx=0 inst=0 pfail=0 AAudio cb=245800 ur=21 nz=0 | a466784 |
| postlift175 | Trace `dst=0` (`wm.c0=0`) writers & `wm` queue path | Expanded `ws-gate`/`ws-gate-wm` (`bink_mediacodec.cpp`); added capped `wm-c0/1/5/8/9` logs (`runtime.cpp`) | DIAG | `wm-c8` ran (`r31=0,g81277c=0,id=4e036f5d0b`), `wm-c9` ran (`r31=0,cb=0`), `wm-c0` ran (`w=79ee540960`), **`wm-c5` NEVER ran**; `ws-gate-wm` showed `wm.b8=0x47b05a0` (bare RVA sentinel), `c0=0` | 415s (alive) / Present(1260) | draws=11340(real=6300,null=0,off=5040) idx=0 inst=0 pfail=0 AAudio cb=208000 ur=21 nz=0 | 5495973 |
| postlift176 | Pin why `cb=0x02BF1EA0` dropped & check `0x0086C440` | Added `wm-f6b0`/`wm-8240`/`wm-2bf1ea0`/`g86c440` probes + `r32`/`cb` in `wm-c8` (`runtime.cpp` `+188/-2` L) | DIAG | **`wm-f6b0: ret=13720d1 dl=1 cb=0 a6=0`** (`0x013720CC` intentionally passed `cb=0,a6=0` -> `r32=1,r31=0`); **`g86c440 ret=0 (cnt=8)`**; **`sub_02BF1C30` (`cb=0x02BF1EA0`) never ran** | 390s (alive) / Present(840) | draws=7560(real=4200,null=0,off=3360) idx=0 inst=0 pfail=0 AAudio cb=195400 ur=21 nz=0 | f644a4e |
| postlift177 | Bare-RVA sentinel bug in `wm` overrides + trace `0x02BF1E00`/`0x01372010` | Replaced `!= kImageBase+0x047B05A0` with `!is_empty_mip_sentinel()` across all 6 `override_01594F50` cases; added `b1e00`/`b1372010` probes (`runtime.cpp` `+167/-11` L) | **FIX + DIAG (ROOT CAUSE!)** | **`b1372010: f14f=1 f1da=0 w28=7a074ea468 id=4e036f5d0b r8f1c0=1`**; **`b1e00` spun 1,500+ times on `f40=1 f50=0` (`0x04BAE14F=1 && [g_04B9C670+0x1DA]=0`)**, blocking `sub_02BF1C30` -> `0x02BF1EA0` -> `cmd 5` (`wm.c0`/`dst`) | 430s (alive) / Present(1500) | draws=13500(real=7500,null=0,off=6000) idx=0 inst=0 pfail=0 AAudio cb=215400 ur=21 nz=0 | 01e2b42 |
| postlift178 | Trace `0x01331460` (`f1da=1` setter) & `0x01371B00`/`0x00872C60` | Added `b1331460`/`b171b00`/`g872c60` diagnostic overrides (`runtime.cpp` `+157` L) | DIAG | **`b1331460`, `b171b00`, and `g872c60` all fired 0 times!** `0x01331460` (registered at `0x0421B428`, desc `0x0421BAE0`) never invoked; PE scan proved `blob[0x04BAE14F]==0` with zero `=1` RIP-rel writers in `.text` (`0x01372070` only writes `0`) | 365s (alive) / Present(420) | draws=3780(real=2100,null=0,off=1680) idx=0 inst=0 pfail=0 AAudio cb=182800 ur=21 nz=0 | 9e248f1 |
| postlift179 | Remove temporary probes + final clean capture | Stripped `ws-gate`/`ws-gate-wm` (`bink_mediacodec.cpp` `-76` L) and `wm-c*`/`wm-f6b0`/`8240`/`2bf1ea0`/`g86c440`/`b1e00`/`b1372010`/`b1331460`/`b171b00`/`g872c60` (`runtime.cpp` `-528` L); kept `is_empty_mip_sentinel` fixes | **CLEAN FINAL** | `0` probe/err leaks, `0 VK_ERROR_*`, `pfail=0`, `verify_exports` PASS 5/5 (`0` undef user), `3/4` Bink closed; upright 16:9 `350s` UbisoftLogo (`99.0%` crop nonblk, `30,673` uniq) & `356s`/`363s` disclaimer (`99.0%` crop); `380s`/`410s` black fade (`0.0%` crop, `pc_WarningSaving` awaiting `f1da=1`) | 420s (alive) / Present(1380) | draws=12420(real=6900,null=0,off=5520) idx=0 inst=0 pfail=0 AAudio cb=210600 ur=28 nz=0 | `17b00a8` |
| postlift180 | Trace `0x04BAE14F` `0->1` writer & `0x01372010` HSM table | Added temp `b14f-chk`/`b14f-edge`/`b138ea50-pre/post` + `override_01372010` (`runtime.cpp`) | DIAG | Pinned `0x04BAE14F` `0->1` during `_initterm` (`rva=32443e8`) and empty HSM table `tcnt=0 tarr=0` at `0x013720D1` | 430s (alive) / Present(1500) | draws=13500(real=7500,null=0,off=6000) idx=0 inst=0 pfail=0 AAudio cb=215200 ur=21 nz=0 | `938ad89` |
| postlift181 | Pin exact `.CRT$XCU` ctor writing `0x04BAE14F=1` | Added temp `xcu-b14f` guard in `InittermAbiGuard` (`runtime.cpp`) | DIAG | Confirmed intentional retail init: `.CRT$XCU` slot `0x349cda8` -> `0x00156880` -> `sub_015894E0(0x04BACAB0)` sets `0x04BAE14F=1` | 25s (alive) / - | AAudio cb=10800 ur=21 nz=0 | `d82df7f` |
| postlift182 | Fix HSM bare-RVA `lea [rip+disp]` vs `.data` `0x140000000` | Stripped `b14f`/`xcu-b14f`/`b138ea50`; added `norm_pe_va()`, `override_0084C2D0`/`override_0084C340` (+ `sub_` wrappers) + temp `override_01331460`/`0136BDB0` probes (`runtime.cpp`) | **FIX (ROOT CAUSE #1)** | Unlocked HSM transitions (`act_cnt=2, tcnt=3->5`, registered `0x01331460`!); new stop `SIGTRAP unknown-target a=5da951 b=109e710` (5-chunk `.pdata`-split UTF-16 `vsnwprintf`) | 345s / - | AAudio cb=167800 ur=29 nz=0 | `b402e28` |
| postlift183 | Fix `0x005DA460`, 58 HSM `call [rsp+0x70]` dispatchers, & `0x027DB2AE` | Added `override_005DA460`, templated `hsm_ev0_override` (58 `kRvaOverrides` + 58 link-time `sub_` wrappers), and `override_027DB2AE` (`runtime.cpp` `+353` L) | **FIX (ROOT CAUSE #2)** | **`b1331460-poll` fired 4x (`call#0..#3 w=0 ready=0`)**, `Present(frame=0..3)`, `Epilepsy.mp4` opened; new stop `SIGSEGV 0x10000004c` (`0x00875280` `kind==2` layout overlap) | 360s (exit 353s) / Present(3) | draws=27(real=15,null=0,off=12) idx=0 inst=0 pfail=0 AAudio cb=175400 ur=22 nz=0 | `0dadb19` |
| postlift184 | Fix `override_00875280` `kind==2` overlap + full temp-probe cleanup | Advanced `cur_off = child_sz` for `kind==2u` (matches PE `0x00875364`); deleted `log_hsm_state`, `override_01331460`/`0136BDB0`/`01372010`, 3 `kRvaOverrides`, 2 `sub_` wrappers (`runtime.cpp` `+5/-162` L) | **CLEAN FINAL (+70s!)** | **`0` probe leaks**, **`0 VK_ERROR_*`**, `pfail=0`, `oodle-fail=0`, `bcnHw=2320` (+23!), `3/4` Bink closed; upright 16:9 `360s` UbisoftLogo (`99.00%` crop, `113,240` uniq) & `375s` disclaimer (`99.00%` crop); new stop `SIGTRAP unknown-target a=32a85b0 b=2d7c2e0` (`leaf-fail-p1 b=32a85c3`, `movdqu [rip+...]`) | 429s (exit 423s) / Present(900) | draws=8100(real=4500,null=0,off=3600) idx=0 inst=0 pfail=0 AAudio cb=210600 ur=38(21 ss) nz=0 | `468c570` |
