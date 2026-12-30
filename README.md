# AC-ORIGIN-ARM64-Port — Static x86-64 → ARM64 Recompilation on Android

An ahead-of-time (AOT) static recompilation of **Assassin's Creed Origins** (**AnvilNext 2.0**, 273,567 unwind-valid x86-64 functions) into `arm64-v8a` C++20 for Android (`android-29`, 16 KB page-aligned), with native **Vulkan 1.1**, **AAudio**, **MediaCodec**, **Oodle (`ooz` + `LZB16`)**, and **LZO1X-1** backends — **zero JIT, zero emulator**.

> **Fun Fact:** **No Claude Code, Codex, or premium AI models were used anywhere in this project** — only free models were used (because I'm poor and a high school student), plus a human brain.
>
> **Clean-Room & Copyright Notice:** This repository contains **no game binaries, no `.forge`/`.pck`/`.bnk`/`.bk2`/`.mp4`/`.avi` assets, no `shaders.pack` or shader dumps, no cracked loaders, and no generated lifted C++ shards**. All addresses, struct layouts, ABI findings, and diagnostic notes are original engineering research. The only image files committed are 13 small runtime proof screenshots under `docs/screenshots/`. **Developers building the APK locally:** read the [Developer Disclaimer](#developer-disclaimer-building-the-apk-locally) first.
>
> **Knowledge-Sharing Policy (Public Docs):** Recent encyclopedia updates share **generalizable engineering discoveries only** (API contracts, engine architecture, container behavior, Android/Vulkan pitfalls, and measurement gotchas). Maintainer-specific fixes, private workarounds, and memory-trimming implementation details are intentionally omitted from the public write-ups.

---

## Current Milestone: All 4 Dynamic UI Pages Live (`postlift300` / `postlift305`) — Flash-Free Menu, Local Saves & `6,785` Valid Shaders

Running on real ARM64 hardware (**Lenovo TB320FC / Legion Y700**, Snapdragon 8+ Gen 1 / SM8475, **Adreno 730**, Android 15, stock **Vulkan `1.1.128`**) with **zero crashes, zero `VK_ERROR_*`, zero `pfail`, zero `df`, and zero shader fallbacks (`6,785 / 6,785` `SPAK` entries)**:

- **All 4 dynamic UI pages render & populate naturally (`postlift292`–`305`):** **`MainMenuPage`** (with all 3 populated news tiles), **`OptionsPage`** (`6` tabs, `VRAM 1936 MB / 4096 MB`), **`StorePage`** (`7` tabs, `Helix Credits Balance: 0 H`, Season Pass + 4 cards), and **`NewGamePage`** (`5` `New Game` save slots + `Animus Control Panel` → `Easy / Normal / Hard / Nightmare` + hold-to-start prompt).
- **Flash-free Menu & real local save slots (`postlift270`–`275`):** Resolved the intermittent dark/`(224,224,224)`/`(255,255,255)` Menu flash (`D3D11_BUFFER_SRV`/`UAV` sub-range offset contract) and verified local `UPLAY_SAVE_*` persistence (`1835 B` slots).
- **All `4/4` boot videos play & close cleanly (`postlift195`):** `Epilepsy`, `UbisoftLogo`, `warning_disclaimer`, and `pc_WarningSaving` (`fn=180/180`), with **live AAC → `AAudio` audio** (`peak=0.7075`, `-3.0 dB`, `nz=556,976`, `clipPush=1,007,955`).
- **Full 3D Title Logo & Vulkan 1.1 pipeline:** Real `Draw*Indirect`, `DispatchIndirect`, `Texture3D`, `Cube`/`Array`, reverse-Z `D32_SFLOAT_S8_UINT` + `SRV-STENCIL`, `GenerateMips`, `dualSrcBlend`, `bcn-zero`, `geom`/`tess`/`siWwo`/`siRwo`, and live **touchscreen + mouse + XInput** input.
- **Current frontier:** Holding `Easy` on `NewGamePage` writes local saves and advances past `New Game` with zero crashes and `0` shader fallbacks (`6,785` valid SPIR-V), arriving at an open **`194 KB` post-New Game black screen** ahead of Egypt world mounting (`DataPC_ACE_Egypt*.forge` not yet requested).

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
    <th align="center"><code>postlift305</code> — Main Menu (3 News Tiles)</th>
    <th align="center"><code>postlift305</code> — StorePage (7 Tabs)</th>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/postlift237_title_logo.png" alt="postlift237 beveled 3D gold Assassin's Creed Origins title logo" width="270"/></td>
    <td align="center"><img src="docs/screenshots/postlift305_main_menu.png" alt="postlift305 live Main Menu with populated news tiles" width="270"/></td>
    <td align="center"><img src="docs/screenshots/postlift305_store.png" alt="postlift305 StorePage with 7 tabs, Helix Credits 0 H, Season Pass, and 4 cards" width="270"/></td>
  </tr>
  <tr>
    <td align="center"><sub><code>postlift237_title_logo.png</code><br/><code>669,435 B</code> · <code>2560×1600</code> · <code>uniq=733</code><br/>Real 3D beveled gold crest</sub></td>
    <td align="center"><sub><code>postlift305_main_menu.png</code><br/><code>3,052,418 B</code> · <code>2560×1600</code><br/>Flash-free + 3 dynamic news tiles</sub></td>
    <td align="center"><sub><code>postlift305_store.png</code><br/><code>3,753,730 B</code> · <code>2560×1600</code><br/>7 tabs · <code>0 H</code> · Season Pass + 4 cards</sub></td>
  </tr>
</table>

<table>
  <tr>
    <th align="center"><code>postlift305</code> — OptionsPage (6 Tabs)</th>
    <th align="center"><code>postlift305</code> — Save Slots (×5)</th>
    <th align="center"><code>postlift305</code> — Difficulty Select</th>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/postlift305_options.png" alt="postlift305 OptionsPage with 6 tabs and Adreno 730 VRAM bar" width="270"/></td>
    <td align="center"><img src="docs/screenshots/postlift305_save_slots.png" alt="postlift305 NewGamePage with 5 New Game save slots and Animus Control Panel" width="270"/></td>
    <td align="center"><img src="docs/screenshots/postlift305_difficulty.png" alt="postlift305 Difficulty selection screen showing Easy, Normal, Hard, Nightmare" width="270"/></td>
  </tr>
  <tr>
    <td align="center"><sub><code>postlift305_options.png</code><br/><code>2,622,726 B</code> · <code>2560×1600</code><br/>Adreno 730 VRAM <code>1936 / 4096 MB</code></sub></td>
    <td align="center"><sub><code>postlift305_save_slots.png</code><br/><code>2,916,639 B</code> · <code>2560×1600</code><br/>5× <code>New Game</code> + Animus Control Panel</sub></td>
    <td align="center"><sub><code>postlift305_difficulty.png</code><br/><code>2,657,628 B</code> · <code>2560×1600</code><br/><code>Easy / Normal / Hard / Nightmare</code></sub></td>
  </tr>
</table>

### Key Runtime Facts (`postlift300` Baseline Snapshot, `TB320FC` / Adreno 730)

| Metric | `postlift184` (`468c570`) | **`postlift300` (`ed4626b`)** |
|---|---:|---:|
| **Export lock (`verify_exports.ps1`)** | PASS (`5/5`, `0` undef user, `8 NEEDED`) | **PASS** (`5/5`, `0` undef user, `8 NEEDED`, `356` undef total) |
| **APK Packaging (`extractNativeLibs="false"`)** | `method=8`, unaligned `data_off=9710` | **`ZIP_STORED` `method=0`, `data_off=16384`** (`16 KB` aligned) |
| **Vulkan 1.1 Features** | basic `shaderDrawParameters=1` | **`aniso=1 nonSolid=1 depthClamp=1 dbClamp=1 indBl=1 cubeArr=1 fStore=1 gather=1 texBC=1 texASTC=1 siWwo=1 siRwo=1 geom=1 tess=1 dualSrc=1`** |
| **Shaders (`shaders.pack` / `SPAK`)** | `6,744` (`4` fallbacks) | **`6,785`** (`218,109,316 B`, `data_off=190,012`, **`pack_ok=6744 fallback=0`**) |
| **Draws / Dispatches (`@frame=1500` post-NG)** | `8,100` (`offReal=3,600`, `idxInst=0`, `disp=2`) | **`57,683`** (`offReal=133,771`, `inst=56,147`, `idxInst=27,441`, **`disp=65,054`**, **`pfail=0`**, `bcnHw=2,465`, `bcnSkip=6`) |
| **Video (`bink_mediacodec.cpp`)** | `3/4` closed (`pc_WarningSaving` stuck) | **`4/4` closed cleanly** (`Epilepsy`, `UbisoftLogo`, `warning_disclaimer`, `pc_WarningSaving` `180/180`) |
| **Audio (`WASAPI/AAC → AAudio`)** | `peak=0.0000` (silent) | **`[REAL:aac->aaudio]` `peak=0.7075` (`-3.0 dB`), `nz=556,976`** *(Wwise `.pck` mix still silent)* |
| **Local Saves (`UPLAY_SAVE_*`)** | not wired | **`12` calls, `1835 B` slots (`AC4BF[8]` / `AC4BF[58]`)** |
| **Baseline Memory (`dumpsys meminfo`, pre-Egypt)** | `~3.45 GiB` RSS / `2.07 GiB` swap | **`4,800,553 KB` `TOTAL PSS`** (`397,182 KB` `SwapPss`, `629.9 MiB` non-swappable `Gfx dev`) |
| **Dynamic UI Pages** | not reached | **4/4 live** (`MainMenuPage`, `OptionsPage`, `StorePage`, `NewGamePage`) |

*(Stability note: `postlift211` ran `3.9h` / `157,860` frames across sleep/wake `surfaceDestroyed`; `postlift300` ran `245.2s` post-New Game with `0` crashes and `0` `VK_ERROR_*`; `postlift305` soaked past `@frame=6000` visiting all 4 dynamic UI pages with `0` crashes.)*

---

## Biggest Engineering Discoveries (`postlift185`–`postlift305`)

*(High-level generalizable findings only; maintainer-specific workarounds and memory-trimming recipes are kept private.)*

1. **Sub-Range `D3D11_BUFFER_SRV`/`UAV` Offsets & `cs_f4b4` Indirect Draws (`postlift265`–`274`):**
   - Ignoring `FirstElement`/`NumElements` (always binding buffer view `offset=0`) caused compute shader `cs_f4b4` to read `float4(1.0f, -0.0f, 0.0f, 0.0f)` (`ptr2=0`) from `t81` (`128 MiB`, `dxgi=2`) and emit `indexCount=0` indirect draws — driving the intermittent dark/`(224,224,224)`/`(255,255,255)` Menu flash.
   - `t81` (`128 MiB`) and `t88` (`8 MiB`) are **never** `Map(5)`'d on deferred contexts; Vulkan 1.1 also requires `INDIRECT_COMMAND_READ` / `DRAW_INDIRECT` barrier visibility before `vkCmdDrawIndexedIndirect` consumes compute-written arguments.
2. **AnvilNext 2.0 Dynamic UI `WeakPtr::Null` Sentinel Mismatch (`postlift285`–`293`):**
   - All 4 dynamic pages (`MainMenuPage`, `OptionsPage`, `StorePage`, `NewGamePage`) populated their backend ViewModels cleanly in memory (`5` `SaveGameViewModel`s, `6` Options tabs, GPU VRAM string) while rendering blank/stuck-loading rows in the UI.
   - Root cause: `ItemsControl` / `CollectionWrapper` (`sub_01542B40`) compares `col->q18` (image-based VA `0x1447B05A0`) against a bare RVA (`0x047B05A0`), silently aborting data binding. Adjacent UI paths (`sub_0154FB10`, `sub_01574070`, `sub_013638B0`) also exposed the `movq` `u32` truncation lifter bug (`emitter.py:841`).
3. **Win32, UCRT, Uplay & XInput Contracts (`postlift275`–`289`):**
   - Save slots use `AC4BF[8]` / `AC4BF[58]` naming (`1835 B` files); `UPLAY_INSTALLER_Init`, `UpdateInstallOrder`, `FRIENDS_Init`, and `PARTY_Init` expect nonzero returns; `XINPUT_STATE.dwPacketNumber` **must** remain strictly monotonic across latched presses.
   - Delay-loaded `kernel32` APIs (`CondVar`, `SRWLock`, `Fls*`, locale APIs, `GetLogicalProcessorInformation`, `GetCurrentPackageId = 15700`) are queried dynamically via `GetProcAddress` during UI initialization.
4. **Android 15 Memory Accounting, `DT_RELR`, TBDR & Threading Facts (`postlift300`–`305`):**
   - On Android 10+, `dumpsys meminfo` individual row `Pss Total` **excludes** `SwapPss`, while `TOTAL PSS` **includes** it. `Gfx dev` (KGSL) pages are **non-swappable**, whereas cold `Unknown` anonymous pages swap to zRAM under low `MemFree` (`VmRSS + VmSwap` separates real leaks from reclaim pressure).
   - Android API 29 bionic ignores standard `DT_RELR` unless `-Wl,--use-android-relr-tags` is also passed (`SIGSEGV` in `.init_array` otherwise).
   - `am exit-info` distinguishes user task removal (`reason=10, subreason=22`) from `lmkd` kills. Profiling named guest threads revealed a CRT `_beginthreadex` worker (`0x03252F84`) spinning at `~96%` of one core after UI navigation, alongside 8 job-pool workers and Wwise audio (`0x02CA0670`).
   - On both Adreno 730 and ARM Mali CSF, `VK_PIPELINE_STAGE_ALL_COMMANDS_BIT` barriers and un-fused `LOAD_OP_LOAD`/`STORE_OP_STORE` clears defeat tile-memory overlap.
5. **Earlier Foundation Milestones (`postlift185`–`264`):**
   - `3.96×` startup improvement (`360.90s → 91.08s`, no 142-shard rebuild), `220` HSM `call [rsp+0x70]` dispatchers, `4/4 BinkClose` + live AAC → `AAudio` (`peak=0.7075`), Adreno 730 `0x2FA00000` 2s KGSL TDR post-mortem (`postlift209`–`210`), `csBoth=31,905` layout UB, `SRV-STENCIL`, `GenerateMips`, `dualSrcBlend`, `RAWINPUT` → `sub_0082BFC0`, and `SPAK` growth to **`6,785`** valid Vulkan 1.1 SPIR-V shaders (`0` fallbacks).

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
| **Phase 4** ([report](phase4/PHASE4_EVIDENCE_REPORT.md)) | **All 4 UI Pages Live (`postlift300` / `305`)** | Stock **Vulkan `1.1.128`** backend, `6,785` `SPAK` (`0` fallbacks), `Draw*Indirect`/`DispatchIndirect`, `Texture3D`/Cube/Array, `SRV-STENCIL`, `GenerateMips`, `dualSrcBlend`, `bcn-zero`, sub-range buffer views, local `UPLAY_SAVE_*`. |

---

## Documentation Index

Focused deep-dive guides for systems, recompiler, and Android-port developers *(WIP note: the game is not playable yet, so some findings, offsets, or assumptions may contain bugs or evolve as deeper code paths execute)*:

- **[DX11 & DXGI → Vulkan 1.1 Matrix (`docs/DX11_DXGI_MATRIX.md`)](docs/DX11_DXGI_MATRIX.md)** — Slot-by-slot `[REAL]` / `[PARTIAL]` / `[STUB]` matrix for all 7 COM vtables, all `IID_*` GUIDs, `DXGI_FORMAT → VkFormat` (incl. `B10G11R11`, `A2B10G10R10`, `A8_UNORM`, `D32_S8`, `SRV-STENCIL`), sub-range buffer view requirements, and feature flags.
- **[AnvilNext 2.0 & Vulkan 1.1 (`docs/ANVIL_AND_VULKAN.md`)](docs/ANVIL_AND_VULKAN.md)** — `BindFlags` post-mortem, classic offscreen `VkRenderPass`, `0x2FA00000` KGSL TDR post-mortem, `csBoth=31,905`, `t81`/`cs_f4b4` indirect-draw anatomy, Dynamic UI `ItemsControl` / `WeakPtr::Null` sentinel mismatch, `6,785`-entry `SPAK`, and Android 15 TBDR / memory accounting notes.
- **[Bink 2 & Android 15 `MediaCodec` (`docs/BINK2_MEDIACODEC.md`)](docs/BINK2_MEDIACODEC.md)** — `134` `.bk2` manifest, `radvideo64.exe BinkConv` → H.264 workflow, `GuestBink` (`0x400 B`), `setDataSourceFd`, **`4/4 BinkClose`**, and **live AAC → `AAudio`** (`clip_ring`, 3-arg `BinkSetVolume`, fresh `open()` fd).
- **[AnvilNext 2.0 Containers & Subsystems (`docs/ANVIL_CONTAINERS_AND_SUBSYSTEMS.md`)](docs/ANVIL_CONTAINERS_AND_SUBSYSTEMS.md)** — `.forge` mounting & optional PC-absent packs, `Documents/` & `UPLAY_SAVE_*` quirks, 14-arg Oodle & `LZO1X-1`, `6,785`-entry `SPAK`, Wwise `.pck`/`Init.bnk`, global RVA map, and thread observations.
- **[MSVC x64 CRT/SEH/TLS Cheat Sheet (`docs/MSVC_X64_CHEATSHEET.md`)](docs/MSVC_X64_CHEATSHEET.md)** — Win64 ABI, PE mapping, `.pdata`/`UNW_FLAG_CHAININFO`, `NO_PDATA` leaves, TEB/TLS, `.CRT$XCU`, locale/`CondVar`/`GetProcAddress`/`XInput` contracts, `DT_RELR` & `dumpsys meminfo` Android traps, and systemic lifter/Clang/ARM64 bugs.
- **[Static Recompiler & Runtime Notes (`docs/RECOMPILER_NOTES.md`)](docs/RECOMPILER_NOTES.md)** — `.pdata` census, `leaf_is_func_entry()`, `leaf_step` ISA (`66 0F 73`), `movq`/bare-RVA re-confirmations in UI paths, `0x02387400`/`sub_00857AC0`/`0x00ADB200`, and milestone timeline.
- **[Complete Bring-Up History (`docs/BRINGUP_HISTORY.md`)](docs/BRINGUP_HISTORY.md)** — Public engineering chronicle from `postlift4` (`2edb1c4`) through **`postlift305`** (discovery-only summaries for `postlift265`–`305`).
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

1. **Post-New Game `194 KB` black screen (`postlift296`–`300`):** Holding `Easy` writes local saves (`slot=1`, `slot=2`, `1835 B`) and advances past `New Game` with zero crashes, **`6,785 / 6,785`** valid shaders (`fallback=0`), **`0`** `ResolveSubresource` calls, and **`0`** missing `.forge`/`.pck`/`.bk2` misses — yet renders a `194 KB` black frame while pushing `~143` offscreen draws/f, `5` swapchain draws/f, and `84` compute dispatches/f (`DataPC_ACE_Egypt*.forge` is not queried yet).
2. **`OptionsPage` cosmetic gap:** Left-side option row labels render blank (`Active Monitor`/`Aspect Ratio` tooltips and the right-side VRAM bar render cleanly).
3. **Post-UI CPU hotspot:** Profiling named threads (`postlift305`) identified a CRT `_beginthreadex` worker (`0x03252F84`) spinning at `~96%` of one core after UI navigation, alongside 8 active job-pool workers and Wwise audio (`0x02CA0670`).
4. **Minor gaps & deferred polish:**
   - **Wwise `.pck` mix:** Still silent pending gameplay voice events (all audible sound so far is MP4 AAC → `AAudio`).
   - **Mega-texture atlas:** `CreateTexture2D #40..#43` (`6336×6336` `init=0` `dxgi=77/83/71/80`) reserve `114.86 MiB` upfront on PC/D3D11.
   - **Pacing / pre-rotation:** `kFrames=2` previously measured `+52%` FPS (`postlift248`), currently kept at `kFrames=1`; `preTransform=IDENTITY` intentionally logs `VK_SUBOPTIMAL_KHR` until clip-space pre-rotation is evaluated.
   - **On-demand PC assets:** Multi-GB Egypt `.forge` packs stay on PC until the engine requests them past New Game loading.
5. **Parked for the next full 142-shard rebuild** (see [POST_REBUILD_RESEARCH.md](POST_REBUILD_RESEARCH.md)):
   - [emitter.py:475-489](phase2/scripts/lifter/emitter.py#L475-L489): `stack_push()` emitted before evaluating `call [rsp+N]` / `call reg` (`689` `ff 54 24` sites).
   - Bare-RVA `lea reg, [rip+disp]` vs `0x140000000`-based static `.data` (confirmed again across UI `ItemsControl` & `25` static `.data` slots!).
   - [emitter.py:841](phase2/scripts/lifter/emitter.py#L841): `movq [mem], xmm` stores `u32[0]` instead of `u64[0]` (`~408` sites; hit again in UI `sub_0154FB10`/`01574070`/`013638B0`).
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
| [docs/](docs/) | Full encyclopedia (`RECOMPILER_NOTES.md`, `ANVIL_AND_VULKAN.md`, `DX11_DXGI_MATRIX.md`, `MSVC_X64_CHEATSHEET.md`, `ANVIL_CONTAINERS_AND_SUBSYSTEMS.md`, `BINK2_MEDIACODEC.md`, `BRINGUP_HISTORY.md`) + `screenshots/` (13 proof PNGs) |
| [phase1/](phase1/) | Static PE / IAT / unwind / RTTI / CFG analyzers, evidence report, and offline/vendor C++20 stubs |
| [phase2/scripts/](phase2/scripts/) | x86-64 → C++20 lifter (`emitter.py`, `lift_to_cpp20.py`), SSE repair patchers, symbol & shim generators |
| [phase2/include/](phase2/include/) | Runtime/host ABI headers (`ac_runtime.hpp`, `sse_xlate_wrap.hpp`) |
| [phase2/src/runtime/](phase2/src/runtime/) | PE loader, per-thread TEB/TLS, O(1) override hash & `t_fn_cache`, `NO_PDATA` leaf interpreter, **`871` overrides + `42` shims** (`runtime.cpp`), SSE4.2 helpers |
| [phase2/src/shim/](phase2/src/shim/) | Win32, UCRT, 64 KB `VirtualAlloc`/`VirtualQuery`, sharded sync (`CsShard`/`SrwShard`), `::pread64`, `RAWINPUT` → `sub_0082BFC0`, `D3DCompile`, `dinput8`, 14-arg `OodleLZ_Decompress` |
| [phase3/](phase3/) | `io_uring` (+ `pread64`), `ooz` + `LZB16` Oodle bridge, `WASAPI` + AAC `clip_ring` → `AAudio`, `Bink2 → MediaCodec` FD/NV12+AAC |
| [phase4/](phase4/) | Vulkan 1.1 backend (`vk_backend.{hpp,cpp}`), `input_bridge.cpp`, `build_shaders_pack.py`, `verify_exports.ps1`, 16 KB `ZIP_STORED` APK tooling, modding map |
| [POST_REBUILD_RESEARCH.md](POST_REBUILD_RESEARCH.md) | ARM64/Adreno 730/Android 15/modular-`.so` research checklist + parked full-rebuild items |
