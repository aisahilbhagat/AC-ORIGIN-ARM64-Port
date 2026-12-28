# AC-ORIGIN-ARM64-Port — Static x86-64 → ARM64 Recompilation on Android

An ahead-of-time (AOT) static recompilation of **Assassin's Creed Origins** (**AnvilNext 2.0**, 273,567 unwind-valid x86-64 functions) into `arm64-v8a` C++20 for Android (`android-29`, 16 KB page-aligned), with native **Vulkan 1.1**, **AAudio**, **MediaCodec**, **Oodle (`ooz` + `LZB16`)**, and **LZO1X-1** backends — **zero JIT, zero emulator**.

> **Clean-Room & Copyright Notice:** This repository contains **no game binaries, no `.forge`/`.pck`/`.bnk`/`.bk2`/`.mp4`/`.avi` assets, no `shaders.pack` or shader dumps, no cracked loaders, and no generated lifted C++ shards**. All addresses, struct layouts, ABI findings, and diagnostic notes are original engineering research. The only image files committed are 3 small runtime proof screenshots under `docs/screenshots/`. **Developers building the APK locally:** read the [Developer Disclaimer](#developer-disclaimer-building-the-apk-locally) first.

---

## Current Milestone: `postlift169` (`d045ddd`) — Visual Milestone Reached

First **live, full-color rendered frames** captured on real ARM64 hardware (**Lenovo TB320FC / Legion Y700**, Snapdragon 8+ Gen 1 / SM8475, **Adreno 730**, Android 15, stock **Vulkan `1.1.128`**) — running steadily past **`363s`**, **`1,020` real swapchain frames**, **`9,180` real draws (`0` null RTVs, `0` pipeline failures, `0` `VK_ERROR_*`)**, **`6,744 / 6,744` live Vulkan 1.1 shaders**, **`Init.bnk` loaded (`20/29` `.pck`)**, and **3 decoded intro videos** (`Epilepsy`, `UbisoftLogo`, `warning_disclaimer`, plus `pc_WarningSaving` opened).

<table>
  <tr>
    <th align="center">Before (<code>postlift168</code>)</th>
    <th align="center">After (<code>postlift169</code>) — Frame 0</th>
    <th align="center">After (<code>postlift169</code>) — Frame 1</th>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/postlift168_before_black.png" alt="postlift168 pure black before offscreen VkRenderPass" width="260"/></td>
    <td align="center"><img src="docs/screenshots/postlift169_ubisoft_logo.png" alt="postlift169 golden-bronze Ubisoft hieroglyphic logo" width="260"/></td>
    <td align="center"><img src="docs/screenshots/postlift169_warning_disclaimer.png" alt="postlift169 warning disclaimer screen" width="260"/></td>
  </tr>
  <tr>
    <td align="center"><sub><code>postlift168_before_black.png</code><br/><code>36,313 B</code> · <code>0.0%</code> non-black · <code>1</code> color<br/>Real RTVs created, no offscreen <code>VkRenderPass</code></sub></td>
    <td align="center"><sub><code>postlift169_ubisoft_logo.png</code><br/><code>2,709,266 B</code> · <code>74.1%</code> non-black · <code>9,136</code> colors<br/>Golden-bronze Ubisoft hieroglyphic logo</sub></td>
    <td align="center"><sub><code>postlift169_warning_disclaimer.png</code><br/><code>223,253 B</code> · <code>74.1%</code> non-black · <code>277</code> colors<br/><code>warning_disclaimer.mp4</code></sub></td>
  </tr>
</table>

> **Framing Caveat (Known Visual Issue):** Both rendered frames appear rotated **90° CCW** in the **lower `74.1%`** of the `2560x1600` tablet capture (below a top black strip). This comes from `ci.preTransform = caps.currentTransform` ([vk_backend.cpp:1093](phase4/src/gfx/vk_backend.cpp#L1093)) combined with `Draw #7`'s `vp=(0,0 1920x1080)` inside the `2560x1079` swapchain — queued as the next targeted visual fix.

### Verified Screenshot Stats (`2560×1600`, `crop[60:2500,100:1500]`)

| File | Bytes | Mean RGB | Std RGB | Unique Colors | Non-Black % | Dominant Non-Black |
|---|---:|---|---|---:|---:|---|
| [postlift168_before_black.png](docs/screenshots/postlift168_before_black.png) | `36,313` | `[0.0, 0.0, 0.0]` | `[0.0, 0.0, 0.0]` | `1` | `0.0%` | `none` |
| [postlift169_ubisoft_logo.png](docs/screenshots/postlift169_ubisoft_logo.png) | `2,709,266` | `[70.6, 58.95, 38.42]` | `[57.9, 50.54, 37.3]` | `9,136` | `74.1%` | `(47, 38, 21)` (`0.4%`) |
| [postlift169_warning_disclaimer.png](docs/screenshots/postlift169_warning_disclaimer.png) | `223,253` | `[14.56, 14.61, 14.54]` | `[22.68, 22.86, 22.59]` | `277` | `74.1%` | `(16, 16, 16)` (`70.3%`) |

### Verified Build & Live Runtime Telemetry (`postlift169` @ `d045ddd`, PID `18046`)

| Metric | Verified Value |
|---|---|
| **`libacorigins.so`** | `902,005,696 B` (dev build w/ symbols; Phase 2.5 stripped baseline was `388.7 MB`) |
| **SHA-256** | `762FC8BB08AFD8BCCE3A2E8593E518BFFD5521B49CDECFAF04661E290A6B0825` |
| **ELF Build ID** | `1737eeca9e1299f41c35f898f0179b14d8efa460` |
| **Export lock (`verify_exports.ps1`)** | **PASS** — exact `5/5` exports (`ac_host_main`, `ac_input_inject_gamepad`, `ac_input_inject_mouse_delta`, `ac_register_touch_callback`, `JNI_OnLoad`), `needed_libs: 8`, `undefined_total: 338`, `undefined_user: 0` |
| **GPU / Swapchain** | `Adreno (TM) 730` · stock **Vulkan `1.1.128`** · `2560×1079`, `6` images, `fmt=37`, `shaderDrawParameters=1` |
| **Live Shaders (`shaders.pack`)** | **`6,744 / 6,744`** valid Vulkan 1.1 (`data_off=188864`, `fallback=0`); pipeline cache flushed **`47,195 B`** |
| **Render counters (`@frame=1020`)** | `clears=5100 (sc=1020, off=4080)` · `draws=9180 (real=5100, null=0, off=4080, offReal=4080)` · `pfail=0` · `disp=2 (real=2)` · `unmapUp=3064` · `cmdFin=12303 / cmdExec=12303 (ops=1576920)` · `bcnHw=2315 (bcnSkip=2)` |
| **Asset / Decompression I/O** | `oodle-ok 1,000+/0` (`8c 02` LZB16 + `8c 0a` Mermaid) · `lzo-ok 4/0` · `CreateFile miss 1` (`benchmark_session_results.bin`) · `GetFileAttributes miss 51` (optional sibling probes) |
| **Video (`bink_mediacodec.cpp`)** | `Epilepsy.mp4` (`91f`), `UbisoftLogo.mp4` (`181f`), `warning_disclaimer.mp4` (`181f`), `pc_WarningSaving.mp4` (`181f`) — NV12 `cf=0x15`, `YA=1920x1088 cRcB=960x544`, `audio_tracks=1 [STUB:no-audio]` |
| **Audio (`WASAPI → AAudio`)** | `Init.bnk loaded! pck_mounted=20/29 flag_4278FF0=1` · `48000 Hz / 2ch / F32 / SHARED` (`cap=4096, burst=192`) · `cb=199,600 wr=19,014,656 pl=19,011,072 ur=21 pad=3584` (`peak=0.0000`, silent so far) |
| **Runtime Overrides / Shims** | **`635` `kRvaOverrides`** · **`42` `kRvaShims`** · `0` `sub_0060F560+492` races (fixed `postlift76`) · `0` `VK_ERROR_*` |

*(Stability note: `postlift161` `257ae3a` ran crash-free past **`670s+` / `Present(2400)`** before staging `WhiteRoom` + video playback; `postlift169` ran alive past **`363s`** when stopped at the visual milestone.)*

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
| **Phase 4** ([report](phase4/PHASE4_EVIDENCE_REPORT.md)) | **Visual Milestone (`postlift169`)** | Stock **Vulkan `1.1.128`** backend with `6,744/6,744` `SPAK` shaders, hw-BCn/`BC6H_UF16`, pooled deferred cmdlists, real `VkGraphicsPipeline`/`VkDescriptorSet`/CS `Dispatch`, and cached offscreen RTV/DSV `VkRenderPass` rendering the first live Ubisoft logo & disclaimer frames. |

---

## Documentation Index

Focused deep-dive guides for systems, recompiler, and Android-port developers:

- **[Static Recompiler & Runtime Notes (`docs/RECOMPILER_NOTES.md`)](docs/RECOMPILER_NOTES.md)** — MSVC x64 `.pdata`/chained-unwind census (`105,710` split entries), `NO_PDATA` thunks, switch jump tables, RTTI/EH anomalies, MS x64 shadow-space & per-thread TLS contracts, UCRT/Win32 quirks, systemic `emitter.py` bugs (`crc32v`, `bsrv`, `movq`, scalar `mulss`), `leaf_is_func_entry()`, diagnostic playbook, and `postlift1`–`169` milestone timeline.
- **[Bink 2 & Android 15 `MediaCodec` (`docs/BINK2_MEDIACODEC.md`)](docs/BINK2_MEDIACODEC.md)** — `134` `.bk2` (`682.20 MB`) manifest, why FFmpeg 9.1 fails on `KB2j`/`KB2i`, `radvideo64.exe BinkConv` → H.264 workflow, reverse-engineered `GuestBink` (`0x400 B`) & `BINKFRAMEBUFFERS` (`0xB8 B`), `BinkWait` polarity, Android 15 `AMediaExtractor_setDataSourceFd` `EACCES` workaround, and backpressured NV12 YUV plane upload.
- **[AnvilNext 2.0 & Vulkan 1.1 (`docs/ANVIL_AND_VULKAN.md`)](docs/ANVIL_AND_VULKAN.md)** — Host-trampoline COM vtables, `override_00B75F30` 113-split `BindFlags` post-mortem, stock Vulkan `1.1.128` offscreen RTV/DSV `VkRenderPass`/`VkFramebuffer` cache, `SPAK` `6,744/6,744` shader translation & `vkd3d 2.2` fixes, 3-stacked-blocker visual post-mortem, 64 KB page-table allocator, JudyL/`sparsehash`, `.forge`/Oodle/LZO, and Wwise/`AAudio`.
- **[Post-Rebuild Research (`POST_REBUILD_RESEARCH.md`)](POST_REBUILD_RESEARCH.md)** — ARM64 weak memory ordering, `cmpxchg16b` alignment, Adreno 730 driver quirks, `lmkd`/`ADPF`, modular `.so` split plan, and parked full-rebuild fixes.
- **Phase Reports:** [Phase 1](phase1/PHASE1_EVIDENCE_REPORT.md) · [Phase 2](phase2/PHASE2_EVIDENCE_REPORT.md) · [Phase 3](phase3/PHASE3_EVIDENCE_REPORT.md) · [Phase 4](phase4/PHASE4_EVIDENCE_REPORT.md) · [ooz Third-Party Notice](phase3/src/io/ooz/THIRD_PARTY_NOTICE.md) · [Asset Modding Map](phase4/ASSET_MODDING_MAP.md)

*(Full per-split bring-up log `phase4/logs/postlift_batch_summary.md` is intentionally kept local/gitignored alongside device logs and PNG dumps.)*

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

1. **90° CCW rotation & viewport framing (`postlift169`):** Fix `ci.preTransform = caps.currentTransform` ([vk_backend.cpp:1093](phase4/src/gfx/vk_backend.cpp#L1093)) and `Draw #7` `vp=(0,0 1920x1080)` inside the `2560×1079` swapchain so frames render upright and full-width.
2. **Push past intro videos into Title Screen & live 3D rendering:** Advance beyond `pc_WarningSaving.mp4` into the Title Screen menu, indexed 3D draws (`idx`/`inst`/`idxInst` are still `0` during intro video playback), depth/stencil G-buffer passes, and on-demand staging of remaining `.forge` packs.
3. **Audio playback gaps:**
   - **Bink `.mp4` audio:** `audio_tracks=1 [STUB:no-audio]` — decode/resample embedded video audio into `AAudio` (or sync with Wwise).
   - **Wwise mix output:** `Init.bnk` is loaded (`20/29` `.pck`) and `AAudio` runs cleanly, yet output remains silent (`peak=0.0000`, `rms=0.00000`, `nz=0`) until live events/voices fire.
4. **Surface lifecycle & display pacing:** Rebuild swapchain cleanly on `surfaceDestroyed` / `VK_ERROR_SURFACE_LOST_KHR`; tune `Profile A` target FPS (`40 FPS` judders on 144 Hz panels; prefer `36`/`48 FPS` or 120 Hz mode).
5. **Parked for the next full 142-shard rebuild** (documented in [POST_REBUILD_RESEARCH.md](POST_REBUILD_RESEARCH.md#systemic-emitterpy-bugs-discovered-post-rebuild-keep-for-next-full-rebuild)):
   - [emitter.py:841](phase2/scripts/lifter/emitter.py#L841): `movq [mem], xmm` stores `u32[0]` instead of `u64[0]` (~`408` sites; bypassed by `override_014F5330`).
   - `sub_00B3EC80`: scalar `mulss` 4-byte load emits 16-byte `ldr q3` (page-boundary `SIGSEGV`; bypassed by `override_00B3EC80`).
   - Audit `cmpxchg16b` 16-byte alignment warning at [runtime.cpp:24501](phase2/src/runtime/runtime.cpp#L24501).
6. **Future optimizations (post-stability):** Zero-copy `AHardwareBuffer` + `VK_KHR_sampler_ycbcr_conversion` video output, modular `.so` split (`libac_shards.so` + `libac_host.so`) to eliminate 902 MB relinks, and pruning redundant `.pdata`-stitching overrides.

---

## Developer Disclaimer: Building the APK Locally

No prebuilt APK or `libacorigins.so` is distributed in this repository or its releases. If you build the Android APK yourself from source, keep the following in mind *(technical context, not formal legal advice)*:

1. **Why no APK is shipped:** While the thin Android shell (`AndroidManifest.xml`, `NativeBridge.java`, `ProfileConfig.java`) and our native Vulkan/Bink2/AAudio/I/O bridges are original code, the compiled `lib/arm64-v8a/libacorigins.so` (~902 MB) contains **statically recompiled machine code derived from `ACOrigins.exe`** (273,567 lifted functions) **plus the embedded `pe_image_blob.bin`** (~91.6 MB of original PE sections, headers, tables, and strings). Redistributing that `.so` or any APK that bundles it redistributes copyrighted game code and data.
2. **Bring your own legally owned copy:** Only run the lifter, shader translator (`build_shaders_pack.py`), and media conversion workflow (`radvideo64.exe BinkConv` → FFmpeg H.264) locally against **your own legally purchased PC copy** of *Assassin's Creed Origins*. Keep the resulting APK, `libacorigins.so`, `pe_image_blob.bin`, lifted C++ shards, `shaders.pack`, shader dumps, `.forge`/`.pck`/`.bnk` files, converted `.mp4`/`.avi` clips, and local `debug.keystore` **strictly private** (all are excluded by `.gitignore`).
3. **GPL-3.0-or-later notice (`ooz`):** The local Oodle decompression bridge links vendored `zao/ooz` (GPL-3.0-or-later) alongside MIT-licensed `Lzb16` code — see [phase3/src/io/ooz/THIRD_PARTY_NOTICE.md](phase3/src/io/ooz/THIRD_PARTY_NOTICE.md). If you ever distribute a binary built with `ooz`, GPL source-disclosure obligations apply in addition to the copyright restriction above.
4. **Not reproducible from repository source alone:** The current `postlift169` progression **cannot** be reproduced cleanly from a fresh clone alone — it depends on the matching PC version of `ACOrigins.exe` and game assets, uncommitted external toolchains (Android NDK r27c, SDK, JDK 21, `vkd3d 2.2` `ac_dxbc2spv.exe`, RAD Video Tools, FFmpeg), regenerated/gitignored build artifacts (`phase1/output/`, `phase2/data/`, `phase2/src/generated/`, `pe_image_blob.bin`, `function_table.inc`, `shaders.pack`, converted `.mp4` boot clips), and scripts that currently contain hardcoded local paths (`F:\AC-ORIGIN`, JDK path).
5. **No warranty / non-affiliation:** This is an experimental research port with **no playable build yet**. Use at your own risk; this project is not affiliated with, endorsed by, or sponsored by Ubisoft, Microsoft, Khronos, Google, Qualcomm, MediaTek, Havok, RAD Game Tools, Tobii, NVIDIA, Valve, or Audiokinetic.

---

## Repository Map

| Path | Contents |
|---|---|
| [docs/](docs/) | Deep developer guides (`RECOMPILER_NOTES.md`, `BINK2_MEDIACODEC.md`, `ANVIL_AND_VULKAN.md`) + `screenshots/` proof PNGs |
| [phase1/](phase1/) | Static PE / IAT / unwind / RTTI / CFG analyzers, evidence report, and offline/vendor C++20 stubs |
| [phase2/scripts/](phase2/scripts/) | x86-64 → C++20 lifter (`emitter.py`, `lift_to_cpp20.py`), SSE repair patchers, symbol & shim generators |
| [phase2/include/](phase2/include/) | Runtime/host ABI headers (`ac_runtime.hpp`, `sse_xlate_wrap.hpp`) |
| [phase2/src/runtime/](phase2/src/runtime/) | PE loader, per-thread TEB/TLS, `NO_PDATA` leaf interpreter, host-trampoline registry, `635` overrides + `42` shims (`runtime.cpp`), SSE4.2 helpers |
| [phase2/src/shim/](phase2/src/shim/) | Win32, UCRT, 64 KB `VirtualAlloc`/`VirtualQuery`, sync (`SRWLOCK`/event/semaphore), crypto, `D3DCompile`, `dinput8`, `OodleLZ_Decompress` 14-arg ABI |
| [phase3/](phase3/) | `io_uring` (+ `pread64`), `ooz` + `LZB16` Oodle bridge, `WASAPI → AAudio`, `Bink2 → MediaCodec`, ASTC/SPAK tooling |
| [phase4/](phase4/) | Vulkan 1.1 backend (`vk_backend.{hpp,cpp}`), `build_shaders_pack.py`, `verify_exports.ps1`, thin APK tooling, modding map |
| [POST_REBUILD_RESEARCH.md](POST_REBUILD_RESEARCH.md) | ARM64/Adreno 730/Android 15/modular-`.so` research checklist + parked full-rebuild items |
