# AC-ORIGIN-ARM64-Port — Static x86-64 → ARM64 Recompilation on Android

An ahead-of-time (AOT) static recompilation of **Assassin's Creed Origins** (**AnvilNext 2.0**, 273,567 unwind-valid x86-64 functions) into `arm64-v8a` C++20 for Android (`android-29`, 16 KB page-aligned), with native **Vulkan 1.1**, **AAudio**, **MediaCodec**, **Oodle (`ooz` + `LZB16`)**, and **LZO1X-1** backends — **zero JIT, zero emulator**.

> **Clean-Room & Copyright Notice:** This repository contains **no game binaries, no `.forge`/`.pck`/`.bnk`/`.bk2`/`.mp4`/`.avi` assets, no `shaders.pack` or shader dumps, no cracked loaders, and no generated lifted C++ shards**. All addresses, struct layouts, ABI findings, and diagnostic notes are original engineering research. The only image files committed are 5 small runtime proof screenshots under `docs/screenshots/`. **Developers building the APK locally:** read the [Developer Disclaimer](#developer-disclaimer-building-the-apk-locally) first.

---

## Current Milestone: `postlift184` (`468c570`) — Upright 16:9 Video + HSM Fixes + Startup Profile

Live **upright, properly framed 16:9 rendered frames** captured on real ARM64 hardware (**Lenovo TB320FC / Legion Y700**, Snapdragon 8+ Gen 1 / SM8475, **Adreno 730**, Android 15, stock **Vulkan `1.1.128`**) — running steadily to **`429s`**, **`Present(frame=900)`**, **`8,100` draws (`4,500` swapchain + `3,600` offscreen, `0` null RTVs, `pfail=0`, `0` `VK_ERROR_*`)**, **`bcnHw=2,320`**, **`Init.bnk` loaded (`20/29` `.pck`)**, **`XInputGetState idx=0..3` polled**, and **3 of 4 intro videos closed cleanly** (`Epilepsy`, `UbisoftLogo`, `warning_disclaimer`, plus `pc_WarningSaving` opened).

<table>
  <tr>
    <th align="center">Before (<code>postlift168</code>)</th>
    <th align="center"><code>postlift169</code> (Rotated)</th>
    <th align="center">Latest (<code>postlift184</code>) — UbisoftLogo</th>
    <th align="center">Latest (<code>postlift184</code>) — Disclaimer</th>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/postlift168_before_black.png" alt="postlift168 pure black before offscreen VkRenderPass" width="200"/></td>
    <td align="center"><img src="docs/screenshots/postlift169_ubisoft_logo.png" alt="postlift169 golden-bronze Ubisoft logo rotated 90 degrees CCW" width="200"/></td>
    <td align="center"><img src="docs/screenshots/postlift184_ubisoft_logo.png" alt="postlift184 upright centered 16:9 Ubisoft hieroglyphic logo" width="200"/></td>
    <td align="center"><img src="docs/screenshots/postlift184_warning_disclaimer.png" alt="postlift184 upright centered 16:9 warning disclaimer screen" width="200"/></td>
  </tr>
  <tr>
    <td align="center"><sub><code>postlift168_before_black.png</code><br/><code>36,313 B</code> · <code>0.0%</code> crop non-black · <code>1</code> color<br/>No offscreen <code>VkRenderPass</code></sub></td>
    <td align="center"><sub><code>postlift169_ubisoft_logo.png</code><br/><code>2,709,266 B</code> · <code>74.1%</code> crop non-black<br/>90° CCW (<code>preTransform</code> bug)</sub></td>
    <td align="center"><sub><code>postlift184_ubisoft_logo.png</code><br/><code>4,033,544 B</code> · <code>99.0%</code> crop · <code>113,240</code> colors<br/>Upright 16:9 centered (<code>360s</code>)</sub></td>
    <td align="center"><sub><code>postlift184_warning_disclaimer.png</code><br/><code>253,542 B</code> · <code>99.0%</code> crop · <code>1,891</code> colors<br/>Upright 16:9 centered (<code>375s</code>)</sub></td>
  </tr>
</table>

### Verified Screenshot Stats (`2560×1600`, `crop[60:2500,100:1500]`)

| File | Bytes | Full (`mean/std/uniq/nonblk`) | Crop (`mean/std/uniq/nonblk`) | Visual Check |
|---|---:|---|---|---|
| [postlift168_before_black.png](docs/screenshots/postlift168_before_black.png) | `36,313` | — | `RGB [0,0,0] / [0,0,0] / 1 / 0.0%` | Pure black before offscreen `VkRenderPass` |
| [postlift169_ubisoft_logo.png](docs/screenshots/postlift169_ubisoft_logo.png) | `2,709,266` | — | `RGB [70.6,59.0,38.4] / 9,136 / 74.1%` | First live logo (90° CCW, lower strip) |
| [postlift169_warning_disclaimer.png](docs/screenshots/postlift169_warning_disclaimer.png) | `223,253` | — | `RGB [14.6,14.6,14.5] / 277 / 74.1%` | First disclaimer (90° CCW, lower strip) |
| [postlift184_ubisoft_logo.png](docs/screenshots/postlift184_ubisoft_logo.png) | `4,033,544` | `72.39 / 42.67 / 115,613 / 96.25%` | **`73.29 / 40.90 / 113,240 / 99.00%`** | Upright centered 16:9 golden **UbisoftLogo** |
| [postlift184_warning_disclaimer.png](docs/screenshots/postlift184_warning_disclaimer.png) | `253,542` | `24.56 / 32.82 / 1,927 / 96.25%` | **`18.87 / 22.38 / 1,891 / 99.00%`** | Upright centered 16:9 **warning_disclaimer** |

*(Black framing captures at `340s`, `390s`, `405s`, and `420s` in `postlift184` measured `CROP 0.00 / 0.00 / 1 / 0.00%` — kept locally under gitignored `phase4/logs/`.)*

### Verified Build & Live Runtime Telemetry (`postlift184` @ `468c570`, PID `14143`)

| Metric | Verified Value |
|---|---|
| **`libacorigins.so`** | `901,966,880 B` (dev build w/ symbols; Phase 2.5 stripped baseline was `388.7 MB`) |
| **SHA-256** | `9BC3E276D63131CB2B22AB50D2E9D27DC0CB9F695EF9F1F54EDC75E66358F970` |
| **ELF Build ID** | `19a3ee77a2af35acd4ae2bb627513d32cd53e206` |
| **Export lock (`verify_exports.ps1`)** | **PASS** — exact `5/5` exports (`ac_host_main`, `ac_input_inject_gamepad`, `ac_input_inject_mouse_delta`, `ac_register_touch_callback`, `JNI_OnLoad`), `needed_libs: 8`, `undefined_total: 340`, `undefined_user: 0` |
| **GPU / Swapchain** | `Adreno (TM) 730` · stock **Vulkan `1.1.128`** · `preTransform=VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR` · guest `1920×1080` centered in `2560×1472` · `6` images, `fmt=37`, `shaderDrawParameters=1` |
| **Live Shaders (`shaders.pack`)** | `6,744` entries loaded (`data_off=188864`), `4` unique shaders using builtin fallback `@Present(frame=900)`; pipeline cache prebaked **`47,195 B`** |
| **Render counters (`@frame=900`)** | `clears=4500 (sc=900, off=3600)` · `draws=8100 (real=4500, null=0, off=3600, offReal=3600)` · `idx=0 inst=0 idxInst=0` · `pfail=0` · `disp=2 (real=2)` · `unmapUp=2704` · `cmdFin=10876 / cmdExec=10876 (ops=1391400)` · `bcnHw=2320 (bcnSkip=6)` |
| **Asset / Decompression I/O** | `oodle-ok 1,000+/0` (`8c 02` LZB16 + `8c 0a` Mermaid) · `lzo-ok 4/0` · `CreateFile miss 1` (`benchmark_session_results.bin`) · `GetFileAttributes miss 59` (optional sibling probes) |
| **Video (`bink_mediacodec.cpp`)** | `Epilepsy.mp4` (`90/90` closed), `UbisoftLogo.mp4` (`180/180` closed), `warning_disclaimer.mp4` (`180/180` closed), `pc_WarningSaving.mp4` (`180/180` @ EOF, open awaiting scene gate) · `audio_tracks=1 [STUB:no-audio]` |
| **Audio (`WASAPI → AAudio`)** | `Init.bnk loaded! pck_mounted=20/29 flag_4278FF0=1` · `48000 Hz / 2ch / F32 / SHARED` (`cap=4096, burst=192`) · `cb=210,600 wr=20,062,208 pl=20,059,008 ur=38` (`21` steady-state) `pad=3,200` (`peak=0.0000`, silent so far) |
| **Input** | `XInputGetState idx=0..3` actively polled (`input-poll`) |
| **Runtime Overrides / Shims** | **`697` `kRvaOverrides`** · **`42` `kRvaShims`** · `0` `sub_0060F560+492` races (fixed `postlift76`) · `0` `VK_ERROR_*` |
| **Current Stop (`t=423s`, uptime `429s`)** | `SIGTRAP unknown-target a=32a85b0 b=2d7c2e0` (`leaf-fail-p1 b=32a85c3`, `movdqu xmm0, [rip+0x638e35]`, worker tid `14265`) |

*(Stability note: `postlift161` `257ae3a` ran crash-free past `670s+` / `Present(2400)` before video + `WhiteRoom` staging; `postlift179` ran alive `420s` / `Present(1380)` before unlocking the HSM transitions in `postlift182`–`184`, which pushed past `0x005DA460`, 58 HSM dispatchers, `0x027DB2AE`, and `0x00875280` to `429s`.)*

---

## Latest Discoveries (`postlift170`–`postlift184` + Startup Profiling)

### 1. Upright 16:9 Framing Fixed (`postlift170`–`173`, `68c8fe2`..`7343f89`)
- Switching `ci.preTransform` to `VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR` (when supported), recreating `VkSurfaceKHR` on resize (`2560×1079` → `2560×1472`), and reporting `guest_w`/`guest_h` (`1920×1080`) from `CreateSwapChain`/`GetBuffer`/`GetDesc` fixed both the 90° CCW rotation and the right-side clipping strip (`74.1%` → **`99.0%`** centered 16:9 crop coverage).

### 2. Why `pc_WarningSaving.mp4` Waited (`postlift174`–`184`, `a466784`..`468c570`)
- **`0x04BAE14F == 1` is intentional retail behavior:** `.CRT$XCU` slot `0x349cda8` → `0x00156880` → `sub_015894E0(0x04BACAB0)` sets `0x04BAE14F=1` (`postlift181` `d82df7f`).
- **Bare-RVA `lea [rip+disp]` broke HSM state matching (`postlift182` `b402e28`):** Lifted code passes bare RVAs (`0x04220410`) while static `.data` stores `0x140000000`-based VAs (`0x144220410`), causing `0x00869BC0` to miss common ancestors (`act_cnt=1, tcnt=0`). Normalizing pointers in `override_0084C2D0` / `override_0084C340` unlocked HSM transitions (`act_cnt=2, tcnt=3→5`) and registered the `f1da=1` poller **`0x01331460`**.
- **Systemic `emitter.py:475-489` `call [rsp+N]` / `call reg` bug (`postlift183` `0dadb19`):** `emitter.py` emits `stack_push()` *before* evaluating the target operand (`ac_dispatch(c, l64(c.rsp + 0x70))`), reading `this_obj` (`[orig_rsp+0x68]`) instead of `fn_ptr` (`[orig_rsp+0x70]`). PE `.text` contains **`689`** `ff 54 24` sites. Worked around via `hsm_ev0_override` for all **58** byte-verified HSM dispatchers (both `kRvaOverrides` and link-time `sub_` wrappers).
- **`override_00875280` `kind == 2u` layout overlap (`postlift184` `468c570`):** Orthogonal (`AND`) region children were overlapping in `[rcx+0x98]` instead of advancing `cur_off = child_sz` (PE `0x00875364: mov ebp, [rsp+0x70]`), causing `SIGSEGV 0x10000004c`. Fixing it cleared the crash (`+70s`, `Present(900)`, `bcnHw=2320`).
- **Supporting fixes:** `is_empty_mip_sentinel()` across all 6 `override_01594F50` cases (`postlift177`), 5-chunk UTF-16 `vsnwprintf` `override_005DA460` (`postlift183`), and shared switch tail `override_027DB2AE` (`postlift183`).

### 3. Timed Startup Profiling (`HA21MMD4`, `360.90s` → `UbisoftLogo`)
A single read-only timed launch (`adb logcat -v threadtime` + `top -H`, `Start proc` → `BinkOpen(UbisoftLogo.mp4)` = **`360.90s`**, `356.28s` from Launch tap) proved **the linker, shaders, and file I/O are NOT the bottleneck**:

| Stage | Duration | % to Logo | Key Finding |
|---|---:|---:|---|
| `loadLibrary` / `JNI_OnLoad` / `HW Gate` | `0.08s` | `0.02%` | `.init_array` = 10 tiny entries; no `RELR` (`279,284` `R_AARCH64_RELATIVE`, `6.7 MB`) |
| `shaders.pack` + Vulkan 1.1 + `VkPipelineCache` | `0.07s` | `0.02%` | Cache prebaked (`47,195 B`); `Displayed` in **`+186ms`** |
| Launcher idle / `uiautomator` + tap | `4.47s` | `1.2%` | Test harness wait |
| `map_pe_sections` (`91.6 MB`) + TLS/IAT/mprotect | `0.07s` | `0.02%` | Fast `memcpy` |
| Guest CRT + early init → `oodle-ok #0` | `4.85s` | `1.3%` | `AAudio` started at `8.44s` |
| `oodle-ok #0 → #999` (`tid 26195` @ `100%` CPU) | `63.94s` | `17.7%` | **`~850k disp/s`**, 44 other threads sleeping |
| `oodle-ok #999 → Init.bnk` (`tid 26195` @ `88–103%`) | **`255.78s`** | **`70.9%`** | Drops **`850k → 423k disp/s`**; `VmRSS 2.6→3.4 GiB`, swap `2.07 GiB` |
| `.forge` mounts + swapchain + `bcnHw` → `Present(0)` | `23.55s` | `6.5%` | `SharedGroup_*` / `WhiteRoom_*` |
| `Epilepsy.mp4` (`90f`) → `UbisoftLogo.mp4` | `8.05s` | `2.2%` | `~11.2 FPS` clip (`14.0–14.4 FPS` steady-state vs `30 FPS`) |

**Root bottlenecks (no full rebuild needed for #1 and #2):**
1. **`ac_dispatch()` overhead across `162.6M` calls (`runtime.cpp`):** `try_rva_override()` linearly scans **`697` unsorted** `kRvaOverrides` entries on every dispatch (`~113B` compares), `guest_trace()` bounces global `g_disp_seq.fetch_add(1)` on one cache line across 45 threads, and binary search scans `274,678` `g_ac_function_table` entries (`~4.4 MB`).
2. **Global lock-table scans & Oodle reallocs:** `find_cs()`/`find_srw()` (`host_core.cpp:608-651`) lock a global mutex and scan `std::vector` on every lock call; `sh_ReadFile` (`host_win32.cpp:194-206`) uses `fseek`/`fread` instead of `pread64`; `OodleLZ_Decompress` (`oodle_bridge.cpp:78-88`) allocates, zero-fills, and `memcpy`s scratch buffers (up to `16 MiB` prefix) per chunk.
3. **`-O1` lifted shards + APK packaging:** Shards compile at `-O1 -g0` (`CMakeLists.txt:17-60`, full-rebuild only for `-O2`/`-O3`). Separately, `build_apk.ps1:78-79` writes `libacorigins.so` as ZIP `method=8` deflate-stored (`comp=902,104,535 > raw=901,966,880`, `data_off=9710` unaligned) with `extractNativeLibs="true"`, hurting **install** time and disk usage (not launch).

---

## Architecture & Pipeline

```mermaid
flowchart LR
    PE["x86-64 PE Image<br/>(273,579 .pdata records)"] --> P1["Phase 1: Static Analysis<br/>IAT, Unwind/EH, RTTI,<br/>CFG/ISA, Switch Recovery,<br/>SCC Topological Batching"]
    P1 --> P2["Phase 2 / 2.5: AOT Lifter<br/>11.25M insns → 142 C++20 shards<br/>sse2neon + SSE4.2 helpers<br/>5-export lock + 16 KB align"]
    P2 --> P3["Phase 3: Android Backends<br/>io_uring (+ pread64 fallback),<br/>ooz + LZB16 Oodle, WASAPI→AAudio,<br/>Bink2→MediaCodec FD/NV12"]
    P3 --> P4["Phase 4: Vulkan 1.1 & Bring-Up<br/>Host-trampoline COM vtables,<br/>SPAK 6,744/6,744, offscreen RP/FB,<br/>635 overrides + 42 shims"]
```

| Stage | Status | Outcome |
|---|---|---|
| **Phase 1** ([report](phase1/PHASE1_EVIDENCE_REPORT.md)) | Complete | `273,567 / 273,567` unwind-valid functions decomposed into 7 SCC batches; `857` switch tables; `839` RTTI classes; `1,658` imports across 11 PE images. |
| **Phase 2 / 2.5** ([report](phase2/PHASE2_EVIDENCE_REPORT.md)) | Complete (re-lifted `postlift30`) | `11.25M` insns lowered across 450 mnemonics; re-lifted into **142** shards fixing `crc32v(w*8)`, 16/32-bit `bsrv()`, and `.pdata`-split merging; locked to **5 exports**, 16 KB aligned. |
| **Phase 3** ([report](phase3/PHASE3_EVIDENCE_REPORT.md)) | Live / evolving | `pread64` fallback (Android `seccomp`), real `ooz` + `LZB16` Oodle (`1,000+/0`), clean-room `LZO1X-1` (`4/0`), live `WASAPI → AAudio` (`Init.bnk` loaded), live `Bink2 → MediaCodec` FD/NV12 playback. |
| **Phase 4** ([report](phase4/PHASE4_EVIDENCE_REPORT.md)) | **Upright 16:9 + HSM Unblock (`postlift184`)** | Stock **Vulkan `1.1.128`** backend with `6,744` `SPAK` shaders, hw-BCn (`2,320`), pooled deferred cmdlists, cached offscreen RTV/DSV `VkRenderPass`, upright centered 16:9 video (`99.0%` crop), `697` overrides + `42` shims. |

---

## Documentation Index

Focused deep-dive guides for systems, recompiler, and Android-port developers *(note: these notes are live research from an in-progress port — the game is not playable yet, so some findings, offsets, or assumptions may contain bugs or change as bring-up continues)*:

- **[DX11 & DXGI → Vulkan 1.1 Matrix (`docs/DX11_DXGI_MATRIX.md`)](docs/DX11_DXGI_MATRIX.md)** — Slot-by-slot `[REAL]` / `[PARTIAL]` / `[STUB]` matrix for all 7 COM vtables (`ID3D11Device` 43, `DeviceContext` 134, `SwapChain` 36, `Factory1` 14, `Adapter1` 11, `DXGIDevice1` 14, `Child`/`Resource` 11), all 21 `IID_*` GUIDs, and full `DXGI_FORMAT → VkFormat` mapping.
- **[MSVC x64 CRT/SEH/TLS Cheat Sheet (`docs/MSVC_X64_CHEATSHEET.md`)](docs/MSVC_X64_CHEATSHEET.md)** — Consolidated reference for Win64 calling convention, PE image mapping, `.pdata`/`UNW_FLAG_CHAININFO`, `NO_PDATA` leaves, TEB/PEB/static `.tls`, `.CRT$XCU`/`_initterm`, SEH/EH, UCRT/Win32 shims, and every systemic lifter/Clang/ARM64 bug.
- **[AnvilNext 2.0 Containers & Subsystem Map (`docs/ANVIL_CONTAINERS_AND_SUBSYSTEMS.md`)](docs/ANVIL_CONTAINERS_AND_SUBSYSTEMS.md)** — `.forge` discovery/mounting, 14-arg Oodle (`8c 02` LZB16 + `8c 0a` Mermaid) & `LZO1X-1`, `SPAK` binary format, Wwise `.pck`/`Init.bnk` + `AAudio`, 64 KB page-table allocator, global RVA/subsystem map, and `postlift184` startup profile.
- **[Complete Bring-Up History (`docs/BRINGUP_HISTORY.md`)](docs/BRINGUP_HISTORY.md)** — Full sanitized chronicle of every split from `postlift4` (`2edb1c4`) through `postlift184` (`468c570`).
- **[Static Recompiler & Runtime Notes (`docs/RECOMPILER_NOTES.md`)](docs/RECOMPILER_NOTES.md)** — MSVC x64 `.pdata`/chained-unwind census (`105,710` split entries), `NO_PDATA` thunks, switch jump tables, RTTI/EH anomalies, systemic `emitter.py` bugs (`crc32v`, `bsrv`, `movq`, scalar `mulss`, `call [rsp+N]`, bare-RVA `lea`), `leaf_is_func_entry()`, diagnostic playbook, and milestone timeline.
- **[Bink 2 & Android 15 `MediaCodec` (`docs/BINK2_MEDIACODEC.md`)](docs/BINK2_MEDIACODEC.md)** — `134` `.bk2` (`682.20 MB`) manifest, `radvideo64.exe BinkConv` → H.264 workflow, `GuestBink` (`0x400 B`) & `BINKFRAMEBUFFERS` (`0xB8 B`), Android 15 `setDataSourceFd` workaround, live `postlift184` playback stats, and the `0x009F2140` `pc_WarningSaving.mp4` scene gate.
- **[AnvilNext 2.0 & Vulkan 1.1 (`docs/ANVIL_AND_VULKAN.md`)](docs/ANVIL_AND_VULKAN.md)** — Host-trampoline COM vtables, `override_00B75F30` 113-split `BindFlags` post-mortem, stock Vulkan `1.1.128` offscreen `VkRenderPass` cache, `postlift170`–`173` upright 16:9 framing fix, `SPAK` pipeline, HSM state-machine deep dive (`postlift174`–`184`), and startup profile.
- **[Post-Rebuild Research (`POST_REBUILD_RESEARCH.md`)](POST_REBUILD_RESEARCH.md)** — ARM64 weak memory ordering, `cmpxchg16b` alignment, Adreno 730 driver quirks, `lmkd`/`ADPF`, modular `.so` split plan, parked full-rebuild fixes, and `postlift184` profiling checklist.
- **Phase Reports:** [Phase 1](phase1/PHASE1_EVIDENCE_REPORT.md) · [Phase 2](phase2/PHASE2_EVIDENCE_REPORT.md) · [Phase 3](phase3/PHASE3_EVIDENCE_REPORT.md) · [Phase 4](phase4/PHASE4_EVIDENCE_REPORT.md) · [ooz Third-Party Notice](phase3/src/io/ooz/THIRD_PARTY_NOTICE.md) · [Asset Modding Map](phase4/ASSET_MODDING_MAP.md)

---

## Target Hardware Tiers

> **Note:** These targets are **for reference only** (baseline configuration from [phase4/src/gfx/vk_backend.hpp](phase4/src/gfx/vk_backend.hpp) and [phase2/src/android_host/hardware_gate.cpp](phase2/src/android_host/hardware_gate.cpp)) and **do not guarantee** that the port will meet these resolution, frame-rate, or RAM targets on final builds.

| Profile | Target Tier | Render Res / Target FPS | RAM Ceiling | Shadows / AO | Texture / TBDR Strategy |
|---|---|---|---:|---|---|
| **Profile A** | Adreno (12 GB floor) | `1600×900` @ `40 FPS` or `1280×720` @ `60 FPS` *(note: `40 FPS` judders on `144 Hz`)* | `7.2 GB` | 4 cascades, AO on | hw-BCn (`BC6H_UF16` verified) / ASTC `4×4` |
| **Profile B** | Mali (8 GB floor) | `1280×720` @ `30 FPS` | `4.6 GB` | 4 cascades, AO off | ASTC `6×6`, `DONT_CARE` |
| **Profile C** | Mali (6 GB floor) | `1280×720` @ `30 FPS` | `3.2 GB` | 2 cascades, AO off | ASTC `6×6`, mip 0/1 stripped |

---

## Known Issues & Next Steps

1. **Fast-path startup speedup (no full rebuild, 1–3 splits, est. `~80–260s` saved out of `361s`):**
   - Replace `try_rva_override()` linear scan (`697` entries) with a sorted/hashed lookup + cache `g_ac_function_table` lookups in `runtime.cpp`.
   - Move `g_disp_seq`/`g_disp_rva` to thread-local counters (eliminate global atomic bounce across 45 threads).
   - Replace `find_cs()`/`find_srw()` global-mutex `std::vector` scans (`host_core.cpp`), use `pread64` in `sh_ReadFile` (`host_win32.cpp`), and reuse `thread_local` scratch buffers without zero-fill in `OodleLZ_Decompress` (`oodle_bridge.cpp`).
2. **Clear `0x032A85B0` stop & reach Title Screen (`postlift185+`):** Support `movdqu xmm, [rip+disp]` (and verify `punpcklwd`/`cvtdq2ps`/`mulps [rip+disp]`/`shufps`) in `leaf_step` or override `0x032A85B0`, then verify whether `pc_WarningSaving.mp4` closes (`f1da=1` / `cmd 5` / `dst!=0`) and live indexed 3D draws (`idx`/`inst`/`idxInst > 0`) start.
3. **Audio playback gaps:**
   - **Bink `.mp4` audio:** `audio_tracks=1 [STUB:no-audio]` — decode/resample embedded video audio into `AAudio`.
   - **Wwise mix output:** `Init.bnk` loaded (`20/29` `.pck`) and `AAudio` streams steadily, yet remains silent (`peak=0.0000`, `rms=0.00000`, `nz=0`) pending live events/voices.
4. **APK packaging & display pacing:** Fix `build_apk.ps1` to write true ZIP `STORED` (`method=0`) + 16 KB page alignment; enable `RELR` packing when relinking; rebuild swapchain cleanly on `surfaceDestroyed`/`VK_ERROR_SURFACE_LOST_KHR`; tune `Profile A` FPS (`40 FPS` judders on 144 Hz panels).
5. **Parked for the next full 142-shard rebuild** (documented in [POST_REBUILD_RESEARCH.md](POST_REBUILD_RESEARCH.md#systemic-emitterpy-bugs-discovered-post-rebuild-keep-for-next-full-rebuild)):
   - [emitter.py:475-489](phase2/scripts/lifter/emitter.py#L475-L489): `stack_push()` emitted before evaluating `call [rsp+N]` / `call reg` (`689` `ff 54 24` sites).
   - Bare-RVA `lea reg, [rip+disp]` vs `0x140000000`-based static `.data` (breaks pointer compares; bypassed in `override_0084C2D0`/`override_0084C340`).
   - [emitter.py:841](phase2/scripts/lifter/emitter.py#L841): `movq [mem], xmm` stores `u32[0]` instead of `u64[0]` (~`408` sites; bypassed by `override_014F5330`).
   - `sub_00B3EC80`: scalar `mulss` 4-byte load emits 16-byte `ldr q3` (page-boundary `SIGSEGV`; bypassed by `override_00B3EC80`).
   - Audit `cmpxchg16b` 16-byte alignment warning at [runtime.cpp:24832](phase2/src/runtime/runtime.cpp#L24832), and evaluate `-O2`/`-O3` for generated shards (`~2×–3×` pure CPU gain).
6. **Future optimizations (post-stability):** Zero-copy `AHardwareBuffer` + `VK_KHR_sampler_ycbcr_conversion` video output, modular `.so` split (`libac_shards.so` + `libac_host.so`), and pruning redundant `.pdata`-stitching overrides.

---

## Developer Disclaimer: Building the APK Locally

No prebuilt APK or `libacorigins.so` is distributed in this repository or its releases. If you build the Android APK yourself from source, keep the following in mind *(technical context, not formal legal advice)*:

1. **Why no APK is shipped:** While the thin Android shell (`AndroidManifest.xml`, `NativeBridge.java`, `ProfileConfig.java`) and our native Vulkan/Bink2/AAudio/I/O bridges are original code, the compiled `lib/arm64-v8a/libacorigins.so` (~902 MB) contains **statically recompiled machine code derived from `ACOrigins.exe`** (273,567 lifted functions) **plus the embedded `pe_image_blob.bin`** (~91.6 MB of original PE sections, headers, tables, and strings). Redistributing that `.so` or any APK that bundles it redistributes copyrighted game code and data.
2. **Bring your own legally owned copy:** Only run the lifter, shader translator (`build_shaders_pack.py`), and media conversion workflow (`radvideo64.exe BinkConv` → FFmpeg H.264) locally against **your own legally purchased PC copy** of *Assassin's Creed Origins*. Keep the resulting APK, `libacorigins.so`, `pe_image_blob.bin`, lifted C++ shards, `shaders.pack`, shader dumps, `.forge`/`.pck`/`.bnk` files, converted `.mp4`/`.avi` clips, and local `debug.keystore` **strictly private** (all are excluded by `.gitignore`).
3. **GPL-3.0-or-later notice (`ooz`):** The local Oodle decompression bridge links vendored `zao/ooz` (GPL-3.0-or-later) alongside MIT-licensed `Lzb16` code — see [phase3/src/io/ooz/THIRD_PARTY_NOTICE.md](phase3/src/io/ooz/THIRD_PARTY_NOTICE.md). If you ever distribute a binary built with `ooz`, GPL source-disclosure obligations apply in addition to the copyright restriction above.
4. **Not reproducible from repository source alone:** The current `postlift184` progression **cannot** be reproduced cleanly from a fresh clone alone — it depends on the matching PC version of `ACOrigins.exe` and game assets, uncommitted external toolchains (Android NDK r27c, SDK, JDK 21, `vkd3d 2.2` `ac_dxbc2spv.exe`, RAD Video Tools, FFmpeg), regenerated/gitignored build artifacts (`phase1/output/`, `phase2/data/`, `phase2/src/generated/`, `pe_image_blob.bin`, `function_table.inc`, `shaders.pack`, converted `.mp4` boot clips), and scripts that currently contain hardcoded local paths (`F:\AC-ORIGIN`, JDK path).
5. **No warranty / non-affiliation:** This is an experimental research port with **no playable build yet**. Use at your own risk; this project is not affiliated with, endorsed by, or sponsored by Ubisoft, Microsoft, Khronos, Google, Qualcomm, MediaTek, Havok, RAD Game Tools, Tobii, NVIDIA, Valve, or Audiokinetic.

---

## Repository Map

| Path | Contents |
|---|---|
| [docs/](docs/) | Full encyclopedia (`RECOMPILER_NOTES.md`, `ANVIL_AND_VULKAN.md`, `DX11_DXGI_MATRIX.md`, `MSVC_X64_CHEATSHEET.md`, `ANVIL_CONTAINERS_AND_SUBSYSTEMS.md`, `BINK2_MEDIACODEC.md`, `BRINGUP_HISTORY.md`) + `screenshots/` proof PNGs |
| [phase1/](phase1/) | Static PE / IAT / unwind / RTTI / CFG analyzers, evidence report, and offline/vendor C++20 stubs |
| [phase2/scripts/](phase2/scripts/) | x86-64 → C++20 lifter (`emitter.py`, `lift_to_cpp20.py`), SSE repair patchers, symbol & shim generators |
| [phase2/include/](phase2/include/) | Runtime/host ABI headers (`ac_runtime.hpp`, `sse_xlate_wrap.hpp`) |
| [phase2/src/runtime/](phase2/src/runtime/) | PE loader, per-thread TEB/TLS, `NO_PDATA` leaf interpreter, host-trampoline registry, `697` overrides + `42` shims (`runtime.cpp`), SSE4.2 helpers |
| [phase2/src/shim/](phase2/src/shim/) | Win32, UCRT, 64 KB `VirtualAlloc`/`VirtualQuery`, sync (`SRWLOCK`/event/semaphore), crypto, `D3DCompile`, `dinput8`, `OodleLZ_Decompress` 14-arg ABI |
| [phase3/](phase3/) | `io_uring` (+ `pread64`), `ooz` + `LZB16` Oodle bridge, `WASAPI → AAudio`, `Bink2 → MediaCodec`, ASTC/SPAK tooling |
| [phase4/](phase4/) | Vulkan 1.1 backend (`vk_backend.{hpp,cpp}`), `build_shaders_pack.py`, `verify_exports.ps1`, thin APK tooling, modding map |
| [POST_REBUILD_RESEARCH.md](POST_REBUILD_RESEARCH.md) | ARM64/Adreno 730/Android 15/modular-`.so` research checklist + parked full-rebuild items |
