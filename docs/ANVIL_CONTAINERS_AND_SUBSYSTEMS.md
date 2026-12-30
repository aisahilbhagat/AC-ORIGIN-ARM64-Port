# AnvilNext 2.0 Containers, Compression, Audio & Runtime Subsystem Map

Engineering map of *Assassin's Creed Origins*' **AnvilNext 2.0 / Scimitar** containers, decompression bridges, Wwise + AAC audio stack, shader pack format, memory allocator, and verified engine globals/RVAs — accurate through **`postlift305`** *(knowledge-only updates for `postlift265`–`305`; private fixes and memory-trimming details omitted)*.

> **Clean-Room & Copyright Notice:** Zero proprietary `.forge`, `.pck`, `.bnk`, `.bk2`, `.mp4`, DXBC, or `shaders.pack` files are shipped in this repository.
>
> **WIP Accuracy Note:** The game is not running/playable yet — these discoveries reflect active bring-up through `postlift305` and may contain bugs or incomplete details that will be corrected as deeper code paths execute.

← Back to [README.md](../README.md) · Related: [AnvilNext 2.0 & Vulkan 1.1](ANVIL_AND_VULKAN.md) · [DX11/DXGI Matrix](DX11_DXGI_MATRIX.md) · [MSVC x64 Cheat Sheet](MSVC_X64_CHEATSHEET.md) · [Bink 2 & MediaCodec](BINK2_MEDIACODEC.md) · [Bring-Up History](BRINGUP_HISTORY.md)

---

## 1. On-Device Asset Layout & Path Resolution

Unified POSIX resolution runs in [host_android.cpp:50–83](../phase2/src/android_host/host_android.cpp#L50-L83) (`resolve_asset_path()`) and [host_win32.cpp](../phase2/src/shim/host_win32.cpp):
- Root: `/storage/emulated/0/Android/data/com.acorigins.port/files/`
- Checks `<asset_root>/mods/<norm_path>` **first** (mod override hook), then `<asset_root>/<norm_path>`.
- Normalizes `\` → `/`, strips `C:/` and `./`, rejects `..` traversal.

| On-Device Path | Format / Contents | Staged Role |
|---|---|---|
| `forge/DataPC*.forge` | AnvilNext 2.0 archives (`DataPC.forge`, `DataPC_assets.forge`, `DataPC_dx11.forge`, `DataPC_extra*.forge`, `DataPC_SharedGroup_00/01/02.forge`, `DataPC_TitleScreen*.forge`, `DataPC_WhiteRoom*.forge`, etc.) | Primary world/asset packages (currently `DataPC_SharedGroup_03.forge` absent even on PC; optional `_v2`/`_ext`/`_patch_*` probes log benign `GetFileAttributes miss`) |
| `ShaderDataDX11.bin` | Raw DXBC shader archive (`30 MiB`) | Parsed by engine at boot |
| `shaders.pack` | Offline `SPAK` (`218,109,316 B`, **`6,785`** SPIR-V entries, `data_off=190,012`) | O(1) lookup via `dxbc_hash` (`0` fallbacks in `postlift297`–`305`!) |
| `shader_cache/<vendor>_<dev>_<drv>_<uuid>.bin` | Persisted `VkPipelineCache` (`3.55–3.66 MiB` after UI/Menu pipelines) | Cuts repeat launch pipeline compile drastically |
| `saves/` | Local `UPLAY_SAVE_*` files (`1835 B` slots) | Engine names slots `AC4BF[8]-tm_*` / `AC4BF[58]-tm_*` (legacy Ubisoft naming!) |
| `documents/` | Mapped `Documents/` (`ControlMappings.xml`, `ACO.ini` lookup target) | Input mapping & optional desktop graphics config |
| `sounddata/PC/*.pck` + `Init.bnk` | `30` Wwise streaming packs (`3.42 GiB`) | `pck_mounted=20/29`, `Init.bnk` loaded (`flag_4278FF0=1`) |
| `videos/*.mp4`, `videos/en/*.mp4` | Transcoded H.264 `yuv420p` (`4` boot clips staged; `134` `.bk2` total local on PC) | Decoded via Android 15 `AMediaExtractor_setDataSourceFd` + `AMediaCodec` |
| `localization.lang` | `23 B` locale descriptor | Language selection |
| `mods/` | Optional mod overrides | Checked ahead of base asset root |

*Note on `io_uring` & `sh_ReadFile`:* Android `seccomp` terminates `io_uring_setup` with **`SIGSYS`** (not `ENOSYS`), so [forge_io_uring.cpp:56–62](../phase3/src/io/forge_io_uring.cpp#L56-L62) selects `pread64` immediately on Android. In **`postlift186` (`7e106bd`)**, `sh_ReadFile` in [host_win32.cpp:206–213](../phase2/src/shim/host_win32.cpp#L206-L213) was also upgraded from `std::fseek`/`std::fread` to lock-free concurrent **`::pread64` + `::fstat`**.

---

## 2. Container & Compression Pipeline

### 2.1 `.forge` Discovery, Mounting & Known Quirks
- The engine discovers sibling archives via `GetFileAttributes*` and opens base archives via `CreateFile*` (`Data%s.forge` format string at `0x034EEEC0` — fixed in `override_007FF420`, `postlift143` `b4ab8de`, after a typo pointed at `0x034EEF20` `" J6B "`).
- **Path truncation trap (`postlift49`–`51`):** `override_0061E4E0` missed `c.r8 = capacity`, collapsing paths to `"C:\\"` and later emitting `"C://DataPC*.forge"`.
- **Silent mount failure (`0x0080F4D0` → `0x008136C0`):** Ignoring `sub_0080EF40 == false` left `[pkg_mgr + 0x40] == 0`, causing `xlate(0) + 0x60` (`"t be run"` DOS stub) inside `JudyLGet`.
- **Confirmed absent optional `.forge` probes (`postlift286`):** `DataPC_extra_chr.forge`, `DataPC_SharedGroup_03.forge`, `DataPC_WhiteRoom_dx11_patch_02.forge`, and `DataPC_TitleScreen_dx11_patch_02.forge` do **not** exist on the retail PC install either — misses are harmless.
- **Large archive staging status:** `DataPC.forge` (`260.4 MB`), `DataPC_assets.forge` (`679.9 MB`), `DataPC_extra.forge` (`1,000.8 MB`), `DataPC_SharedGroup_00/01/02.forge`, `DataPC_TitleScreen*.forge`, and `DataPC_WhiteRoom*.forge` are mounted; multi-GB Egypt packs are not yet requested at the current `New Game` black screen (`postlift300`).
- **Uplay save/content quirk (`postlift275`):** `UPLAY_SAVE_GetSavegames` / `Open` / `Read` / `Write` / `SetName` operate on `1835 B` slots named `AC4BF[8]` and `AC4BF[58]`. `Documents/` (`ControlMappings.xml`) and `dlc_` paths are also queried during startup/UI.
- *(Scope note: `phase3/tools/transcode_assets.py` contains a placeholder ASTC/`.forge` repacker skeleton; live Android runtime reads raw PC `.forge` archives directly via `host_win32.cpp` + `oodle_bridge.cpp` + `override_007EF850`.)*

### 2.2 Oodle (`oo2core_4_win64.dll` → `ooz` + `LZB16`)
Implemented in [phase3/src/io/oodle_bridge.cpp](../phase3/src/io/oodle_bridge.cpp) (`postlift53`, `29487b1`), wrapping vendored `zao/ooz` (**GPL-3.0-or-later**) + `Lzb16_DecodeQuantum` (**MIT**, see [THIRD_PARTY_NOTICE.md](../phase3/src/io/ooz/THIRD_PARTY_NOTICE.md)):
- **Exact 14-arg Win64 ABI (`sh_OodleLZ_Decompress`):**
  `(compBuf, compBufSize, rawBuf, rawLen, fuzzSafe, checkCRC, verbosity, decBufBase, decBufSize, fpCallback, callbackUserData, decoderMemory, decoderMemorySize, threadPhase)` → returns `rawLen` on success, `0` on failure (`OO_SINTa`).
- **Observed compressed chunk headers live:**
  - `0x8c 0x02` = **Oodle `LZB16`** (`decoder_type == 2`, e.g., `comp=0x7e → raw=0x117` `"Default Diffuse Texture"`, `comp=0xf9 → raw=0x254`).
  - `0x8c 0x0a` = **Oodle `Mermaid`** (e.g., `comp=0x1a70b → raw=0x40000`).
- **Sliding-window prefix:** Supports `decBufBase < rawBuf` up to `kMaxWindowPrefix = 16 MiB`; pads input/output with `kOozSafeSpace = 64` bytes.
- **Health (`postlift184`–`264`):** `oodle-ok 1,000+`, **`oodle-fail = 0`**.
- **Scratch-buffer optimization (`postlift186`, `7e106bd`):** Switched [oodle_bridge.cpp:79–84](../phase3/src/io/oodle_bridge.cpp#L79-L84) to **`thread_local` `t_src_pad` / `t_dst_pad`** (skipping per-chunk alloc and zero-fill). Profiling in `postlift187` proved total Oodle decode time across the first 1,000+ boot chunks is only **`327.9 ms`**.
- **Streaming API:** Also exports `OodleLZDecoder_Create`, `OodleLZDecoder_DecodeSome`, and `OodleLZDecoder_Destroy` (`g_decoders` guarded by `g_decoder_mutex`).

### 2.3 `LZO1X-1` (`override_007EF850`)
Clean-room bounds-checked `LZO1X-1` decompressor ([runtime.cpp:18396](../phase2/src/runtime/runtime.cpp#L18396), `postlift56` `a350ca0`) replacing `LZOPRO_LZO1X_W03_15`. Live health: `lzo-ok 4/0` (`0x64c → 0x10db`, `0x4a7d → 0xbc66`, `0x55e → 0x12d6`, `0x54a0 → 0x10000`).

### 2.4 `SPAK` (`shaders.pack`) Binary Format
Offline-generated by [phase4/tools/build_shaders_pack.py](../phase4/tools/build_shaders_pack.py) (`vkd3d 2.2` `ac_dxbc2spv.exe` + NDK `spirv-val --target-env vulkan1.1`) and parsed in [vk_backend.cpp:265–284, 722–754](../phase4/src/gfx/vk_backend.cpp#L722-L754):

| Struct | Size | Fields |
|---|---:|---|
| `SpakHeader` | `32 B` | `u32 magic` (`0x4B415053` = `'SPAK'`), `u32 version` (`1`), `u64 count` (`6,785`), `u64 index_off` (`32`), `u64 data_off` (`190,012`) |
| `SpakEntry` | `28 B` | `u64 dxbc_hash` (FNV-1a 64-bit), `u64 spirv_hash`, `u32 offset` (rel. to `data_off`), `u32 length` (`20 B..64 MiB`), `u16 stage`, `u16 flags` |

- `DXBC` audit (`postlift119`–`305`): **`8,394 / 8,394`** (`106.5 MB`: `VS=3,966`, `PS=3,562`, `CS=805`, `GS=31`, `HS=15`, `DS=15`).
- `SPAK` coverage (`postlift297`): **`6,785`** entries (`218,109,316 B`, `7` post-New Game shaders added on top of `postlift247`'s `6,778`: `5` VS + `2` PS) → **`pack_ok=6744 pack_fail=0 fallback=0`**.

### 2.5 Wwise Audio (`sounddata/PC/*.pck` & `Init.bnk`)
Implemented via guest Wwise overrides + [phase3/src/audio/xaudio2_aaudio.cpp](../phase3/src/audio/xaudio2_aaudio.cpp):
- **VFS prefix fix (`postlift120`, `9aa04d0`):** `CAkDefaultIOHookBlocking` stored bare `"sounddata/PC/"` at `io + 0x20`; VFS table `0x479FBC8` requires `"C:/sounddata/PC/"`. Prepending `L"C:/"` cleared `AK_Fail (2)`.
- **Verified Wwise overrides:** `0x014D96D0` (`Close`), `0x014E82F0` (`GetBlockSize`), `0x014E8C40`, `0x014EFAA0` (`C:/` prefix), `0x02CE0D00` (`CAkSinkWasapi::Start`), `0x02C2F6E0` (`CompressorFX::SetParamsBlock`), `0x02C46FB0` (`ParametricEQFX::SetParamsBlock`), `0x02C48DD0` (`PeakLimiterFX::SetParamsBlock`), `0x02C85F80` (refcount dec), `0x02CEAC80`/`AEA0` (64-bit bank cursor increment — fixed `>4 GiB` `inc eax` wrap!).
- **`Init.bnk` check (`runtime.cpp:21318–21348`):** `pck_total = l32(rdi + 0x120) >> 17`; `pck_arr = l64(rdi + 0x118)` (`stride 0x18`, `+0x8 != 0xFFFFFFFF` = mounted); `L"Init.bnk"` at `kImageBase + 0x035EB610`; sets `[0x04278FF0] = 1` on success (`pck_mounted=20/29`).
- **WASAPI + MP4 AAC → `AAudio`:** `CLSID_MMDeviceEnumerator` → `IAudioClient` → `AAudio` (`48000 Hz / 2ch / F32 / SHARED`, `cap=4096`, `burst=192`). **`postlift197`–`198` (`e02e92a`/`ef70a8a`)** added lock-free SPSC `clip_ring` ([xaudio2_aaudio.cpp:685](../phase3/src/audio/xaudio2_aaudio.cpp#L685)) fed by `AMediaCodec` AAC decode → live **`peak=0.7075` (`-3.0 dB`), `rms=0.00918`, `nz=556,976`, `clipPush=1,007,955`** in `postlift264`! (Wwise `.pck` mix itself stays silent pending gameplay events.)

---

## 3. Verified AnvilNext 2.0 Global RVA & Subsystem Map

| Global / Function RVA | Role / Subsystem |
|---|---|
| `0x03244DFC` | Guest PE entry point (`kEntryRva`) |
| `0x0349CDA8` → `0x00156880` | `.CRT$XCU` ctor calling `sub_015894E0(0x04BACAB0)` → sets `0x04BAE14F = 1` |
| `0x034EEEC0` | `"Data%s.forge"` format string (used by `0x007FF420`) |
| `0x035EB610` | `L"Init.bnk"` string |
| `0x04278FF0` | Wwise initialized flag (`1` = `Init.bnk` loaded) |
| `0x0479FBC8` | VFS device prefix table (`"C:/sounddata/PC/"`) |
| `0x047A94B0` | `.forge` package lookup manager |
| `0x047B0540` | Scene/world readiness manager (`+0x3D0`, `+0x2E8`, `+0x288`, `+0x188`) |
| `0x047B05A0` / `0x1447B05A0` | Empty mip/slot dual sentinel (`is_empty_mip_sentinel()`) |
| `0x047F4170` | Current world/scene handle (`cur`) |
| `0x049AF780` | Render-category registry (`Default`, `Forward`, `UI`, `Deferred` + 16 subcategories) |
| `0x04B9C670` | Boot gate holder (`+0x1DA` = ready flag set by `0x01331460`) |
| `0x04BAC970` | Destination world/scene holder (`dst` at `[+0xC0] → [+0x1F50] → [+0x10]`) |
| `0x04BAE14F` | Retail boot gate byte (`== 1` from `.CRT$XCU`) |
| `0x04BAF220` / `0x04BAF268` / `0x04BAF278` | UI queue / video player holder (`+0x70` = `vobj`) / boot video playlist |
| `0x0528BEC0` | Global singleton registry (`[TlsGetValue(slot)+0x58]`) |
| `0x00770B10` / `0x00771360` | `JudyLGet` / `JudyLIns` |
| `0x0084C2D0` / `0x0084C340` | HSM node parent / transition registration (`norm_pe_va`) |
| `0x00875280` | HSM recursive layout pass (`kind==1` XOR, `kind==2` AND) |
| `0x009F2140` | `pc_WarningSaving.mp4` scene-gate poller |
| `0x00B75F30` | D3D11 texture descriptor / `BindFlags` builder (`UAV=0x80, DSV=0x40, RTV=0x20, SRV=0x08`) |
| `0x01331460` / `0x02BF1E00` | `f1da=1` poller / wait-gate loop queueing `cmd 5` (`dst`) |
| `0x01594F50` | Async world-mount / slot command dispatcher |
| `0x0082BFC0` / `0x02BF0E40` | Lifted `RAWINPUT*` handler (`7,304 B`) / quarantined 28 B `wndproc` stub bypassed in `postlift242` |
| `0x00967ED0` | 6-face cubemap camera loop tail (`override_00967ED0`, `postlift243`) |
| `0x02382AC0` | 40-case switch factory (`override_02382AC0`, `postlift195`, unlocked `4/4 BinkClose`) |
| `0x0085B1F0` | 13-case switch (`override_0085B1F0`, `postlift200`, entered 3D render loop) |
| `0x032A85B0` | Havok packed-keyframe unpack (`override_032A85B0`, cleared `postlift190` `ee06cbc`) |
| `0x03252F84` | CRT `_beginthreadex` job-pool worker entry (8 baseline workers; an extra instance spins at `~96%` CPU post-UI navigation, `postlift305`) |
| `0x02CA0670` | Wwise audio thread (`~7–11%` CPU on Menu) |
| `0x037741E8` / `0x0376C9E0` | `MainMenuPageViewModel` (`mm+0x48` = `5` `SaveGameViewModel`s) / `OptionsPageViewModel` (`6` tabs, `VRAM` bar) vtables |
| `0x01542DD0` / `0x01570320` / `0x01542B40` | UI `ItemsControl` / `CollectionWrapper` (`GetCount` / `Refresh` / `WeakPtr::Null` sentinel check) |
| `0x0154FB10` / `0x01574070` / `0x013638B0` | UI data-binding routines hitting `emitter.py:841` `movq` `u32` truncation |
| `0x02214EE0` / `0x02387400` | `OpenPage(NewGamePage=0x32e84c33)` / 49-entry switch hit after New Game save |
| `0x00857AC0` / `0x00ADB200` | Switch table `0x008582AC` / `NO_PDATA` `uint16_t[]` `0xFFFF` scan hit post-New Game |

---

## 4. Threading, Android Memory Accounting & `postlift189` / `postlift305` Observations
- **Two-level 64 KB page-table allocator:** Every `VirtualAlloc` must return **64 KB-aligned** addresses (`ptr >> 16` indexes `l1`/`l2` pool ownership tables; 4 KB `mmap` collides adjacent pages).
- **Per-thread context & hotspots:** `64 MiB` `MAP_NORESERVE` guest stack + dedicated `TEB` + cloned static `.tls` block (`ac_make_context()`). Baseline Menu runs `52–55` threads; naming guest threads (`ac_<rva>`) in `postlift305` showed **8 baseline `ac_3252f84` job workers** (`11–37%` each), **`ac_2ca0670` Wwise audio** (`7–11%`), `AudioTrack` (`3.7%`), and one extra **`ac_3252f84` worker** spinning at **`96.2%` CPU** after UI navigation (matching `postlift300`'s unnamed `TID 12937` at `96.4%`).
- **`exit-info` vs `lmkd`:** Checking `adb shell dumpsys activity exit-info com.acorigins.port` distinguishes user task removal (`reason=10, subreason=22`) from actual Android `lmkd` kills.
- **`dumpsys meminfo` & zRAM baseline (`postlift300` pre-Egypt):** `4,800,553 KB` `TOTAL PSS` (includes `397,182 KB` `SwapPss`; row `Pss Total` excludes it!), dominated by `Unknown` (`3,045.9 MiB` committed — guest heaps/pools/stacks/image copy) and non-swappable KGSL `Gfx dev` (`629.9 MiB`, incl. `114.86 MiB` for `#40–#43` `6336×6336` `init=0` textures). *(Private memory-reduction techniques are intentionally omitted from this public doc.)*
- **Startup speedup achieved (`postlift184 → postlift189`, `360.90s → 91.08s`, `3.96×`):**
  - `oodle #0 → #999`: `63.94s → 24.36s` (`2.62×`); **`#999 → Init.bnk`: `255.78s → 45.38s` (`5.64×`!)**; `Init.bnk → Present(0)`: `23.55s → 11.32s`.
  - `ac_dispatch()` rate: `850k/423k → 2.33M/1.14M disp/s`.
  - APK packaging fixed (`postlift188` `c0e19d2`): true `ZIP_STORED` (`method=0`), `0xD935` TLV `data_off=16384`, `extractNativeLibs="false"` (`adb install -r` `~32s`).
