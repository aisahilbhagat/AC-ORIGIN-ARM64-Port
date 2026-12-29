# AC-ORIGIN-ARM64-Port — Static x86-64 → ARM64 Recompilation on Android

An ahead-of-time (AOT) static recompilation of **Assassin's Creed Origins** (**AnvilNext 2.0**, 273,567 unwind-valid x86-64 functions) into `arm64-v8a` C++20 for Android (`android-29`, 16 KB page-aligned), with native **Vulkan 1.1**, **AAudio**, **MediaCodec**, **Oodle (`ooz` + `LZB16`)**, and **LZO1X-1** backends — **zero JIT, zero emulator**.

> **Fun Fact:** **No Claude Code, Codex, or premium AI models were used anywhere in this project** — all analysis, lifter fixes, Vulkan 1.1 rendering bring-up, AAudio/MediaCodec bridges, debugging, and documentation were built using **only cheap and free models**.
>
> **Clean-Room & Copyright Notice:** This repository contains **no game binaries, no `.forge`/`.pck`/`.bnk`/`.bk2`/`.mp4`/`.avi` assets, no `shaders.pack` or shader dumps, no cracked loaders, and no generated lifted C++ shards**. All addresses, struct layouts, ABI findings, and diagnostic notes are original engineering research. The only image files committed are 8 small runtime proof screenshots under `docs/screenshots/`. **Developers building the APK locally:** read the [Developer Disclaimer](#developer-disclaimer-building-the-apk-locally) first.

---

## Current Milestone: `postlift264` (`3dcf5cd`) — Main Menu Reached (`postlift259`), `91s` Boot, Live Audio & Full 3D Vulkan 1.1

Running on real ARM64 hardware (**Lenovo TB320FC / Legion Y700**, Snapdragon 8+ Gen 1 / SM8475, **Adreno 730**, Android 15, stock **Vulkan `1.1.128`**) with **zero crashes, zero `VK_ERROR_*`, zero `pfail`, zero `df`, and zero shader fallbacks (`6,778` `SPAK` entries)**:

- **Startup cut `3.96×`:** `StartProc → UbisoftLogo` **`360.90s → 91.08s`** (`Tap → Logo` **`86.60s`**, `4.11×` faster) via pure runtime/I/O optimization — no 142-shard rebuild.
- **All `4/4` boot videos play & close cleanly (`postlift195`):** `Epilepsy`, `UbisoftLogo`, `warning_disclaimer`, and `pc_WarningSaving` (`fn=180/180`), with **live AAC → `AAudio` audio** (`peak=0.7075`, `-3.0 dB`, `nz=556,976`, `clipPush=1,007,955`).
- **Full 3D Title Logo (`postlift211`/`237`) & Main Menu (`postlift259`):** Real `Draw*Indirect`, `DispatchIndirect`, `Texture3D`, `Cube`/`Array`, reverse-Z `D32_SFLOAT_S8_UINT` + `SRV-STENCIL`, `GenerateMips`, `dualSrcBlend`, `bcn-zero`, `geom`/`tess`/`siWwo`/`siRwo`, and live **touchscreen + mouse + XInput** hover highlight on **`Play`** (`arrow ↔ Xbox circle` cursor!).
- **Honest status at clean `postlift264` (`3dcf5cd`):** `366s` alive, `offReal=259,303`, `disp=123,366`, `inst=112,133`, `idxInst=51,053`, `bcnHw=2,365 (bcnSkip=6)`, `snap=902,073/443`, `PROBE_LEAKS=0`. An **intermittent `SC-comp` flash** (black / `(224,224,224)` / `(255,255,255)`) still affects frames in `postlift260`/`264`, and `Play → Save Slots → New Game` is the next frontier.

<table>
  <tr>
    <th align="center">Before (<code>postlift168</code>)</th>
    <th align="center"><code>postlift169</code> (Rotated)</th>
    <th align="center"><code>postlift184</code> — UbisoftLogo</th>
    <th align="center"><code>postlift184</code> — Disclaimer</th>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/postlift168_before_black.png" alt="postlift168 pure black before offscreen VkRenderPass" width="200"/></td>
    <td align="center"><img src="docs/screenshots/postlift169_ubisoft_logo.png" alt="postlift169 golden-bronze Ubisoft logo rotated 90 degrees CCW" width="200"/></td>
    <td align="center"><img src="docs/screenshots/postlift184_ubisoft_logo.png" alt="postlift184 upright centered 16:9 Ubisoft hieroglyphic logo" width="200"/></td>
    <td align="center"><img src="docs/screenshots/postlift184_warning_disclaimer.png" alt="postlift184 upright centered 16:9 warning disclaimer screen" width="200"/></td>
  </tr>
  <tr>
    <td align="center"><sub><code>36,313 B</code> · <code>0.0%</code> non-black<br/>No offscreen <code>VkRenderPass</code></sub></td>
    <td align="center"><sub><code>2,709,266 B</code> · <code>74.1%</code> non-black<br/>90° CCW (<code>preTransform</code> bug)</sub></td>
    <td align="center"><sub><code>4,033,544 B</code> · <code>99.0%</code> crop<br/>Upright 16:9 (<code>360s</code>)</sub></td>
    <td align="center"><sub><code>253,542 B</code> · <code>99.0%</code> crop<br/>Upright 16:9 (<code>375s</code>)</sub></td>
  </tr>
</table>

<table>
  <tr>
    <th align="center"><code>postlift237</code> — 3D Title Logo</th>
    <th align="center"><code>postlift259</code> — Main Menu</th>
    <th align="center"><code>postlift259</code> — <code>Play</code> Hover &amp; Cursor</th>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/postlift237_title_logo.png" alt="postlift237 beveled 3D gold Assassin's Creed Origins title logo" width="270"/></td>
    <td align="center"><img src="docs/screenshots/postlift259_main_menu.png" alt="postlift259 live Main Menu with Play, Store, Options, Ubisoft Club, Quit to Desktop" width="270"/></td>
    <td align="center"><img src="docs/screenshots/postlift259_play_hover.png" alt="postlift259 Main Menu with Play highlighted and Xbox circle cursor" width="270"/></td>
  </tr>
  <tr>
    <td align="center"><sub><code>postlift237_title_logo.png</code><br/><code>669,435 B</code> · <code>2560×1600</code> · <code>uniq=733</code><br/>Real 3D beveled gold crest (<code>300s</code>)</sub></td>
    <td align="center"><sub><code>postlift259_main_menu.png</code><br/><code>770,868 B</code> · <code>2560×1600</code><br/>3/3 crisp captures (<code>315/340/360s</code>)</sub></td>
    <td align="center"><sub><code>postlift259_play_hover.png</code><br/><code>846,210 B</code> · <code>2560×1600</code><br/>Live touch → mouse/XInput cursor</sub></td>
  </tr>
</table>

### Verified Build & Live Runtime Telemetry (`postlift264` @ `3dcf5cd`, PID `16594`)

| Metric | `postlift184` (`468c570`) | **`postlift264` (`3dcf5cd`)** |
|---|---:|---:|
| **`libacorigins.so` (dev w/ syms)** | `901,966,880 B` | **`902,125,952 B`** (`SHA-256: 83F321CD…B80F7`, Build ID `11ff4e27…e177`) |
| **APK (`extractNativeLibs="false"`)** | `method=8`, unaligned `data_off=9710` | **`902,163,805 B`**, `ZIP_STORED` `method=0`, **`data_off=16384`** (`16 KB` aligned) |
| **Export lock (`verify_exports.ps1`)** | PASS (`5/5`, `0` undef user, `8 NEEDED`) | **PASS** (`5/5`, `0` undef user, `8 NEEDED`, `356` undef total) |
| **`StartProc → UbisoftLogo`** | `360.90s` (`Tap: 356.28s`) | **`91.08s`** (`Tap: 86.60s` @ `postlift189`; `Displayed → Present(0) = 90.0s` @ `264`) |
| **Vulkan 1.1 Features** | basic `shaderDrawParameters=1` | **`aniso=1 nonSolid=1 depthClamp=1 dbClamp=1 indBl=1 cubeArr=1 fStore=1 gather=1 texBC=1 texASTC=1 siWwo=1 siRwo=1 geom=1 tess=1 dualSrc=1`** |
| **Shaders (`shaders.pack` / `SPAK`)** | `6,744` (`4` fallbacks) | **`6,778`** (`217,950,596 B`, `data_off=189,816`, **`pack_ok=6744 fallback=0`**) |
| **Draws / Dispatches (`@frame=2340`)** | `8,100` (`offReal=3,600`, `idxInst=0`, `disp=2`) | **`107,817`** (`offReal=259,303`, `inst=112,133`, `idxInst=51,053`, **`disp=123,366`**, **`pfail=0`**) |
| **Cmdlists / BCn / Buffers** | `cmdFin=10,876`, `bcnHw=2,320` | **`cmdFin=90,199 ops=29,201,941`**, `bcnHw=2,365 (bcnSkip=6)`, `bcn-zero OK`, `snap=902,073/443 (p=11, m5=21,060M, df=0)` |
| **Video (`bink_mediacodec.cpp`)** | `3/4` closed (`pc_WarningSaving` stuck) | **`4/4` closed cleanly** (`Epilepsy`, `UbisoftLogo`, `warning_disclaimer`, `pc_WarningSaving` `180/180`) |
| **Audio (`WASAPI/AAC → AAudio`)** | `peak=0.0000` (silent) | **`[REAL:aac->aaudio]` `peak=0.7075` (`-3.0 dB`), `rms=0.00918`, `nz=556,976`, `clipPush=1,007,955`** *(Wwise `.pck` mix still silent)* |
| **Memory (`VmRSS` / `VmSwap`)** | `~3.45 GiB` / `2.07 GiB` | **`3.76 GiB` / `251.8 MiB`** *(down to `18.8 MiB` in `postlift248b`)* |
| **Overrides / Shims / Stability** | `697` / `42` · crashed @ `423s` (`0x032A85B0`) | **`871` `kRvaOverrides` / `42` `kRvaShims`** · **`366s` alive, `0` crashes, `0` `VK_ERROR_*`, `PROBE_LEAKS=0`** |

*(Stability note: `postlift189` proved `91.08s` boot; `postlift211` ran `3.9h` / `157,860` frames across sleep/wake `surfaceDestroyed`; `postlift245`–`247` held `500–502s` alive; `postlift259` captured `3/3` crisp Main Menu frames + live hover; `postlift264` stopped at `366s` cleanly because tablet battery hit `15%`.)*

---

## Biggest Engineering Discoveries (`postlift185`–`postlift264`)

1. **`3.96×` Startup Speedup Without a Recompile (`postlift185`–`189`, `7822797`..`7d9bedf`):**
   - Cutting `StartProc → UbisoftLogo` from `360.90s → 91.08s` (`#999 → Init.bnk` dropped **`255.78s → 45.38s`**, `5.64×`!) came from: 2048-slot open-addressed `kRvaOverrides` hash, 4096-entry `thread_local` `t_fn_cache`, `alignas(64)` `DispSlot[512]` (killing global atomic bounce), `AC_ENABLE_DISPATCH_ABI_GUARDS=0`, 64-sharded `CsShard`/`SrwShard` + 16-slot `thread_local` caches, `thread_local` `t_src_pad`/`t_dst_pad` in Oodle (no zero-fill), lock-free `::pread64`/`::fstat` in `host_win32.cpp`, and 8 exact native overrides for the hottest unlifted RVAs.
   - Fixed `build_apk.ps1` + `AndroidManifest.xml`: true `ZIP_STORED` (`method=0`), `0xD935` TLV **`16 KB` `data_off=16384`**, `extractNativeLibs="false"` (freed `~1 GB` on device, `adb install -r` `~32s`).
2. **220 HSM `call [rsp+0x70]` Dispatchers + `4/4` Videos + Live AAC Audio (`postlift190`–`198`):**
   - Cleared `0x032A85B0`, added SSE2 `66 0F 73` shift-imm (`psrlq`/`psrldq`/`psllq`/`pslldq`), expanded `hsm_ev*` overrides from `58 → 220`, and decoded `override_02382AC0` (40-case switch) → **`4/4 BinkClose`**.
   - Wired lock-free SPSC stereo F32 `clip_ring` (`xaudio2_aaudio.cpp`) + `AMediaCodec` audio thread (`bink_mediacodec.cpp`). Caught **3-arg `BinkSetVolume(bnk, trackid, vol)` ABI** (`32768 = 1.0`) and a **`dup(fd)` shared file-offset race** (fixed with fresh `open()` fd) → live **`peak=0.7075`**.
3. **Adreno 730 2s KGSL TDR Post-Mortem (`postlift205`–`210`, `9079c24`..`0f8196d`):**
   - Enabling `Draw*Indirect` spiked frames to `2,001–2,031 ms` → `VK_ERROR_DEVICE_LOST (-4)`. Dumping GPU-written `VkDrawIndexedIndirectCommand` structs caught **`indexCount = 0x2FA00000 (799,014,912)`**!
   - Root cause: `dxgi=0` / `R32_TYPELESS (39)` `StructuredBuffer` texel views didn't match SPIR-V `OpTypeImage` `img_sampled_type` (`42u` `R32_UINT`, `43u` `R32_SINT`, `2u` float4). Fixing it dropped frame times **`2,001 ms → 66–69 ms` (`15 FPS`)** with zero `-4` ever since.
4. **`csBoth=31,905` Layout UB, `SRV-STENCIL`, `dyn_buf` & `cpu_mirror` (`postlift215`–`260`):**
   - Enabling real `Texture3D` (`16/16` boot), `Cube`/`Array`, `B10G11R11`/`A2B10G10R10`/`R8_SNORM`, `IndependentBlendEnable`, `dualSrcBlend` (`SRC1_*`), and **`GENERAL` layout when CS binds one image as both SRV+UAV (`csBoth=31,905`)** wiped out the `5×2` halftone cutouts permanently.
   - Added `64 MiB` per-frame `dyn_buf` ring, pooled `SnapBuf` (cap `48`, O(1) swap — `VmSwap` **`243 → 19 MiB`** in `248b`), `4 MiB` `cpu_mirror` + 4 KiB page-diff for `Map(WRITE_NO_OVERWRITE)` + full coherence across `Map(4)`/`UpdateSubresource`/deferred replay, `kCmdClearUAVUint` fallthrough fix, `OMSetRTAndUAVs` `KEEP` (`0xFFFFFFFFu`) + `om_uav[8]`, **`SRV-STENCIL`** (`VK_IMAGE_ASPECT_STENCIL_BIT`), **`A8_UNORM` SRV swizzle** (crisp fonts!), real `vkCmdBlitImage` **`GenerateMips`** (`1,760` calls), per-subresource `sub_views` + disjoint-mip `gen_rt_mask` `GENERAL` (killed `OPS99(RT)`), and small `init=0` BCn zero-init (`#22`/`#23`, killed `OPS52`/`53`).
5. **Input Stack Bypassing a Quarantined Stub (`postlift199`, `240`–`242`, `249`–`253`):**
   - `DispatchMessageA` originally dropped `WM_KEYDOWN/UP`, and `wndproc` `0x02BF0E40` was a 28 B quarantined stub. Building a 64-entry 48 B `RAWINPUT` ring calling lifted **`sub_0082BFC0`** directly (plus `RIM_TYPEMOUSE`, `1920×1080` letterboxed touch, and one-poll XInput latch) unlocked live **`Play` hover + arrow↔Xbox circle cursor**!

---

## Architecture & Pipeline

```mermaid
flowchart LR
    PE["x86-64 PE Image<br/>(273,579 .pdata records)"] --> P1["Phase 1: Static Analysis<br/>IAT, Unwind/EH, RTTI,<br/>CFG/ISA, Switch Recovery,<br/>SCC Topological Batching"]
    P1 --> P2["Phase 2 / 2.5: AOT Lifter<br/>11.25M insns → 142 C++20 shards<br/>sse2neon + SSE4.2 helpers<br/>5-export lock + 16 KB align"]
    P2 --> P3["Phase 3: Android Backends<br/>pread64, ooz + LZB16 Oodle,<br/>WASAPI + AAC→AAudio,<br/>Bink2→MediaCodec FD/NV12"]
    P3 --> P4["Phase 4: Vulkan 1.1 & Bring-Up<br/>Host-trampoline COM vtables,<br/>SPAK 6,778 (0 fallbacks),<br/>871 overrides + 42 shims"]
```

| Stage | Status | Outcome |
|---|---|---|
| **Phase 1** ([report](phase1/PHASE1_EVIDENCE_REPORT.md)) | Complete | `273,567 / 273,567` unwind-valid functions decomposed into 7 SCC batches; `857` switch tables; `839` RTTI classes; `1,658` imports across 11 PE images. |
| **Phase 2 / 2.5** ([report](phase2/PHASE2_EVIDENCE_REPORT.md)) | Complete (re-lifted `postlift30`) | `11.25M` insns lowered across 450 mnemonics; **142** shards fixing `crc32v(w*8)`, 16/32-bit `bsrv()`, and `.pdata`-split merging; locked to **5 exports**, 16 KB aligned. |
| **Phase 3** ([report](phase3/PHASE3_EVIDENCE_REPORT.md)) | Live | `pread64` fallback (`seccomp`), `ooz` + `LZB16` Oodle (`1,000+/0`), clean-room `LZO1X-1` (`4/0`), live **`WASAPI` + MP4 AAC → `AAudio`** (`peak=0.7075`), **`4/4` `Bink2 → MediaCodec`** FD/NV12. |
| **Phase 4** ([report](phase4/PHASE4_EVIDENCE_REPORT.md)) | **Main Menu Verified (`postlift259` / `264`)** | Stock **Vulkan `1.1.128`** backend, `6,778` `SPAK` (`0` fallbacks), `Draw*Indirect`/`DispatchIndirect`, `Texture3D`/Cube/Array, `SRV-STENCIL`, `GenerateMips`, `dualSrcBlend`, `bcn-zero`, `dyn_buf`/`SnapBuf`/`cpu_mirror`, `871` overrides + `42` shims. |

---

## Documentation Index

Focused deep-dive guides for systems, recompiler, and Android-port developers *(WIP note: the game is not playable yet, so some findings, offsets, or assumptions may contain bugs or evolve as deeper code paths execute)*:

- **[DX11 & DXGI → Vulkan 1.1 Matrix (`docs/DX11_DXGI_MATRIX.md`)](docs/DX11_DXGI_MATRIX.md)** — Slot-by-slot `[REAL]` / `[PARTIAL]` / `[STUB]` matrix for all 7 COM vtables, all `IID_*` GUIDs, `DXGI_FORMAT → VkFormat` (incl. `B10G11R11`, `A2B10G10R10`, `A8_UNORM`, `D32_S8`, `SRV-STENCIL`), and feature flags through `postlift264`.
- **[AnvilNext 2.0 & Vulkan 1.1 (`docs/ANVIL_AND_VULKAN.md`)](docs/ANVIL_AND_VULKAN.md)** — `BindFlags` post-mortem, classic offscreen `VkRenderPass`, `0x2FA00000` KGSL TDR post-mortem, `csBoth=31,905`, `dyn_buf`/`SnapBuf`/`cpu_mirror`, `dualSrcBlend`, `sub_views`, `bcn-zero`, `GenerateMips`, HSM deep dive, `SC-comp` flash status, and `91.08s` boot profile.
- **[Bink 2 & Android 15 `MediaCodec` (`docs/BINK2_MEDIACODEC.md`)](docs/BINK2_MEDIACODEC.md)** — `134` `.bk2` manifest, `radvideo64.exe BinkConv` → H.264 workflow, `GuestBink` (`0x400 B`), `setDataSourceFd`, **`4/4 BinkClose`**, and **live AAC → `AAudio`** (`clip_ring`, 3-arg `BinkSetVolume`, fresh `open()` fd).
- **[AnvilNext 2.0 Containers & Subsystems (`docs/ANVIL_CONTAINERS_AND_SUBSYSTEMS.md`)](docs/ANVIL_CONTAINERS_AND_SUBSYSTEMS.md)** — `.forge` mounting, 14-arg Oodle (`t_src_pad`/`t_dst_pad`) & `LZO1X-1`, `6,778`-entry `SPAK`, Wwise `.pck`/`Init.bnk`, `pread64`, `CsShard`/`SrwShard`, global RVA map, and `91.08s` profile.
- **[MSVC x64 CRT/SEH/TLS Cheat Sheet (`docs/MSVC_X64_CHEATSHEET.md`)](docs/MSVC_X64_CHEATSHEET.md)** — Win64 ABI, PE mapping, `.pdata`/`UNW_FLAG_CHAININFO`, `NO_PDATA` leaves, TEB/TLS, `.CRT$XCU`, `BinkSetVolume` 3-arg & `dup(fd)` traps, `0xD935` 16 KB APK alignment, and systemic lifter/Clang/ARM64 bugs.
- **[Static Recompiler & Runtime Notes (`docs/RECOMPILER_NOTES.md`)](docs/RECOMPILER_NOTES.md)** — `.pdata` census, `leaf_is_func_entry()`, `leaf_step` ISA (`66 0F 73`), `871` overrides incl. `220` HSM dispatchers, `0x032A85B0`, `0x02382AC0`, `0x0085B1F0`, `0x00967ED0`, `0x0082BFC0`, and milestone timeline.
- **[Complete Bring-Up History (`docs/BRINGUP_HISTORY.md`)](docs/BRINGUP_HISTORY.md)** — Full public chronicle from `postlift4` (`2edb1c4`) through **`postlift264` (`3dcf5cd`)**.
- **[Post-Rebuild Research (`POST_REBUILD_RESEARCH.md`)](POST_REBUILD_RESEARCH.md)** — ARM64 weak memory ordering, `cmpxchg16b` alignment, Adreno quirks, `lmkd`/`ADPF`, modular `.so` split plan, and parked full-rebuild fixes.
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

## Known Issues, Constraints & Next Steps

1. **Intermittent `SC-comp` flash (`sh_6b41bdeb4c1e5e9c.spv`):** Even after `postlift260` fixed `cb5` `m=0` stale `mapped` and `s86↔s87` swap (`0` flips `f=1900..2400`), frames still intermittently render solid black (`194 KB`, `crop_mean=0.43`), `(224,224,224)` (`23,040 B`), or `(255,255,255)` (`23,054 B`). Next step: read back GPU `b5` (`ps_cb[5]`) + `t86`/`t87` pixels on a `(224,224,224)` frame and trace the `cb5.w = -0.3790` writer / `kCmdCopyBufRegion` ordering / Scaleform `t86` alpha.
2. **`Play` → Save Slots → `New Game` transition:** Clicking `Play` held the Menu and `ENTER`/`BUTTON_A` flashed dark/red before returning (`postlift259`). Also check whether `CreateTexture2D #40..#43` (`6336×6336` `init=0` `dxgi=77/83/71/80`, still `BCn-skip`) are bound by Save Slots or the 3D world.
3. **Minor gaps & deferred polish:**
   - **Wwise `.pck` mix:** Still silent pending gameplay voice events (all audible sound so far is MP4 AAC → `AAudio`).
   - **`QI` misses:** Only `ID3D11DeviceContext2` (`420d5b32-…`) and `ID3D11Device2` (`9d06dffa-…`).
   - **Pacing:** `kFrames=2` already verified **`+52%` FPS** in `postlift248`, temporarily reverted to `kFrames=1` until the Menu flash is solved; `preTransform=IDENTITY` intentionally logs `VK_SUBOPTIMAL_KHR` until full clip-space pre-rotation lands.
   - **RAM/size:** Dev `.so` is `902.1 MB` unstripped (`388.7 MB` stripped baseline in Phase 2.5); `VmRSS=3.76 GiB` leaves headroom on 12 GB but will need Profile B/C trimming for 6–8 GB devices.
   - **On-demand PC assets:** Multi-GB Egypt `.forge` packs stay on PC until the engine requests them past Save Slots.
4. **Parked for the next full 142-shard rebuild** (see [POST_REBUILD_RESEARCH.md](POST_REBUILD_RESEARCH.md)):
   - [emitter.py:475-489](phase2/scripts/lifter/emitter.py#L475-L489): `stack_push()` emitted before evaluating `call [rsp+N]` / `call reg` (`689` `ff 54 24` sites; `220` HSM dispatchers overridden today).
   - Bare-RVA `lea reg, [rip+disp]` vs `0x140000000`-based static `.data`.
   - [emitter.py:841](phase2/scripts/lifter/emitter.py#L841): `movq [mem], xmm` stores `u32[0]` instead of `u64[0]` (`~408` sites; bypassed by `override_014F5330`).
   - `sub_00B3EC80`: scalar `mulss` 4-byte load emits 16-byte `ldr q3` (page-boundary `SIGSEGV`).
   - `cmpxchg16b` 16-byte alignment warning ([runtime.cpp:25882](phase2/src/runtime/runtime.cpp#L25882)), `-O1 → -O2/-O3` shard opt, and modular `.so` split.

---

## Developer Disclaimer: Building the APK Locally

No prebuilt APK or `libacorigins.so` is distributed in this repository or its releases. If you build the Android APK yourself from source, keep the following in mind *(technical context, not formal legal advice)*:

1. **Why no APK is shipped:** While the thin Android shell (`AndroidManifest.xml`, `NativeBridge.java`, `ProfileConfig.java`) and our native Vulkan/Bink2/AAudio/I/O bridges are original code, the compiled `lib/arm64-v8a/libacorigins.so` (~902 MB) contains **statically recompiled machine code derived from `ACOrigins.exe`** (273,567 lifted functions) **plus the embedded `pe_image_blob.bin`** (~91.6 MB of original PE sections, headers, tables, and strings). Redistributing that `.so` or any APK that bundles it redistributes copyrighted game code and data.
2. **Bring your own legally owned copy:** Only run the lifter, shader translator (`build_shaders_pack.py`), and media conversion workflow (`radvideo64.exe BinkConv` → FFmpeg H.264) locally against **your own legally purchased PC copy** of *Assassin's Creed Origins*. Keep the resulting APK, `libacorigins.so`, `pe_image_blob.bin`, lifted C++ shards, `shaders.pack`, shader dumps, `.forge`/`.pck`/`.bnk` files, converted `.mp4`/`.avi` clips, and local `debug.keystore` **strictly private** (all are excluded by `.gitignore`).
3. **GPL-3.0-or-later notice (`ooz`):** The local Oodle decompression bridge links vendored `zao/ooz` (GPL-3.0-or-later) alongside MIT-licensed `Lzb16` code — see [phase3/src/io/ooz/THIRD_PARTY_NOTICE.md](phase3/src/io/ooz/THIRD_PARTY_NOTICE.md). If you ever distribute a binary built with `ooz`, GPL source-disclosure obligations apply in addition to the copyright restriction above.
4. **Not reproducible from repository source alone:** The current `postlift264` progression **cannot** be reproduced cleanly from a fresh clone alone — it depends on the matching PC version of `ACOrigins.exe` and game assets, uncommitted external toolchains (Android NDK r27c, SDK, JDK 21, `vkd3d 2.2` `ac_dxbc2spv.exe`, RAD Video Tools, FFmpeg), regenerated/gitignored build artifacts (`phase1/output/`, `phase2/data/`, `phase2/src/generated/`, `pe_image_blob.bin`, `function_table.inc`, `shaders.pack`, converted `.mp4` boot clips), and scripts that currently contain hardcoded local paths (`F:\AC-ORIGIN`, JDK path).
5. **No warranty / non-affiliation:** This is an experimental research port with **no playable build yet**. Use at your own risk; this project is not affiliated with, endorsed by, or sponsored by Ubisoft, Microsoft, Khronos, Google, Qualcomm, MediaTek, Havok, RAD Game Tools, Tobii, NVIDIA, Valve, or Audiokinetic.

---

## Repository Map

| Path | Contents |
|---|---|
| [docs/](docs/) | Full encyclopedia (`RECOMPILER_NOTES.md`, `ANVIL_AND_VULKAN.md`, `DX11_DXGI_MATRIX.md`, `MSVC_X64_CHEATSHEET.md`, `ANVIL_CONTAINERS_AND_SUBSYSTEMS.md`, `BINK2_MEDIACODEC.md`, `BRINGUP_HISTORY.md`) + `screenshots/` (8 proof PNGs) |
| [phase1/](phase1/) | Static PE / IAT / unwind / RTTI / CFG analyzers, evidence report, and offline/vendor C++20 stubs |
| [phase2/scripts/](phase2/scripts/) | x86-64 → C++20 lifter (`emitter.py`, `lift_to_cpp20.py`), SSE repair patchers, symbol & shim generators |
| [phase2/include/](phase2/include/) | Runtime/host ABI headers (`ac_runtime.hpp`, `sse_xlate_wrap.hpp`) |
| [phase2/src/runtime/](phase2/src/runtime/) | PE loader, per-thread TEB/TLS, O(1) override hash & `t_fn_cache`, `NO_PDATA` leaf interpreter, **`871` overrides + `42` shims** (`runtime.cpp`), SSE4.2 helpers |
| [phase2/src/shim/](phase2/src/shim/) | Win32, UCRT, 64 KB `VirtualAlloc`/`VirtualQuery`, sharded sync (`CsShard`/`SrwShard`), `::pread64`, `RAWINPUT` → `sub_0082BFC0`, `D3DCompile`, `dinput8`, 14-arg `OodleLZ_Decompress` |
| [phase3/](phase3/) | `io_uring` (+ `pread64`), `ooz` + `LZB16` Oodle bridge, `WASAPI` + AAC `clip_ring` → `AAudio`, `Bink2 → MediaCodec` FD/NV12+AAC |
| [phase4/](phase4/) | Vulkan 1.1 backend (`vk_backend.{hpp,cpp}`), `input_bridge.cpp`, `build_shaders_pack.py`, `verify_exports.ps1`, 16 KB `ZIP_STORED` APK tooling, modding map |
| [POST_REBUILD_RESEARCH.md](POST_REBUILD_RESEARCH.md) | ARM64/Adreno 730/Android 15/modular-`.so` research checklist + parked full-rebuild items |
