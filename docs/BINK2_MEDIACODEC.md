# Bink 2 (`bink2w64.dll`) ABI & Android 15 `MediaCodec` Bridge

Technical reference documenting the reverse-engineered **RAD Bink 2** guest ABI contracts, the **offline `.bk2` → H.264 `.mp4` transcoding workflow**, the **Android 15 `AMediaExtractor` / `AMediaCodec` YUV + live AAC → `AAudio` playback bridge** in [phase3/src/video/bink_mediacodec.cpp](../phase3/src/video/bink_mediacodec.cpp), **`4/4 BinkClose` (`postlift195`)**, and the resolved **`0x009F2140` `pc_WarningSaving.mp4` scene gate** through **`postlift264` (`3dcf5cd`)**.

> **Clean-Room & Copyright Notice:** This repository contains no `.bk2`, `.mp4`, or `.avi` video assets and no proprietary RAD/Ubisoft binaries. All media conversions are performed locally by the user on legally owned game files and remain gitignored (`*.mp4`, `*.avi`, `*.bk2`).
>
> **WIP Accuracy Note:** The game is not running/playable yet — these discoveries reflect active bring-up through `postlift264` (`3dcf5cd`) and may contain bugs or incomplete details that will be corrected as deeper code paths execute.

← Back to [README.md](../README.md) · Related: [Recompiler Notes](RECOMPILER_NOTES.md) · [AnvilNext 2.0 & Vulkan 1.1](ANVIL_AND_VULKAN.md) · [DX11/DXGI Matrix](DX11_DXGI_MATRIX.md) · [Containers & Subsystems](ANVIL_CONTAINERS_AND_SUBSYSTEMS.md) · [Bring-Up History](BRINGUP_HISTORY.md)

---

## 1. Why `.bk2` Requires Offline Transcoding

- *Assassin's Creed Origins* imports **19** `bink2w64.dll` entry points (`FirstThunk = 0x03492f30..0x03492fc0`).
- A scan of the PC game install finds **134** loose `.bk2` files totaling **682.20 MB** (zero other movie extensions).
- **FFmpeg 9.1** decodes Bink 1 (`binkvideo`) and `binkaudio_dct` audio tracks, **not** Bink 2 video (`KB2j` / `0x6a32424b`, `KB2i` — exact probe error: `Bink 2 video is not implemented`), so Android `MediaCodec` cannot decode raw `.bk2` bitstreams directly.
- **Workflow used (`postlift164`–`postlift165`, `7c0f07a`):**
  1. Keep all intermediate `.avi` and output `.mp4` files inside gitignored paths (`.gitignore` excludes `*.mp4`, `*.avi`, `*.bk2`, `*.bik`).
  2. Decode `.bk2` one clip at a time with **RAD Video Tools** (`radvideo64.exe BinkConv ... /InputTrack0 /OutputSndRate48000 /O /#`) into a temporary `.avi` (do **not** use FFmpeg to decode `.bk2`).
  3. Inspect exported audio streams with `ffprobe` before encoding (some clips such as `UbisoftLogo.bk2` split surround audio across **4 separate audio tracks** rather than a single interleaved 5.1 stream).
  4. Encode to **H.264 `yuv420p`** with `-movflags +faststart` (and AAC 2ch 48 kHz) via FFmpeg, then delete the temporary `.avi`.
  5. Stage **only** the 4 boot clips requested on startup (`videos/en/Epilepsy.mp4`, `videos/UbisoftLogo.mp4`, `videos/en/warning_disclaimer.mp4`, `videos/en/pc_WarningSaving.mp4`), leaving the remaining clips local on PC for on-demand staging.

---

## 2. Reverse-Engineered Bink 2 Guest ABI Contracts

Verified directly against the guest PE callers (`0x00B1A230`, `0x00B26D90`, `0x00B55200`; documented at [bink_mediacodec.cpp:35–72](../phase3/src/video/bink_mediacodec.cpp#L35-L72)):

### 2.1 `HBINK` (`GuestBink`, `0x400` bytes)

`BinkOpen` cannot return a dummy integer like `1`: *AC Origins* **dereferences the returned `HBINK` pointer directly**. Returning `1` causes guest reads into `__ImageBase` (`"MZ\x90\x00..."`). Our bridge returns `&bink->guest` directly:

| Offset | Type | Field | Notes |
|---:|---|---|---|
| `+0x00` | `uint32_t` | `Width` | Video width in pixels (e.g., `1920`) |
| `+0x04` | `uint32_t` | `Height` | Video height in pixels (e.g., `1080`) |
| `+0x08` | `uint32_t` | `Frames` | Total frame count |
| `+0x0C` | `uint32_t` | `FrameNum` | **1-based** current frame index |
| `+0x10` | `uint32_t` | `LastFrameNum` | Last decoded frame index |
| `+0x14` | `uint32_t` | `OpenFlags` | Original open flags |
| `+0x18` | `uint32_t` | `FrameRate` | Numerator (e.g., `30`) |
| `+0x1C` | `uint32_t` | `FrameRateDiv` | Denominator (`0x00B26E68` compares against `0`!) |
| `+0x20` | `uint32_t` | `ReadError` | Bit `0x10` checked at `0x00B554E6` to select BT.709 color matrix |
| `+0x24..0x3FF` | `uint8_t[]` | `pad` | Zero-filled opaque fields up to `0x400` bytes |

### 2.2 `BINKFRAMEBUFFERS` (`0xB8` bytes, double-buffered, stride `0x50`)

Verified with `static_assert` at [bink_mediacodec.cpp:71–72](../phase3/src/video/bink_mediacodec.cpp#L71-L72):

```cpp
struct GuestBinkPlane {
    uint64_t Buffer;      // +0x00 (guest-writable plane pointer)
    uint32_t Allocate;    // +0x08
    uint32_t BufferPitch; // +0x0C (row stride in bytes)
};

struct GuestBinkFramePlaneSet {
    GuestBinkPlane YPlane;   // +0x00
    GuestBinkPlane cRPlane;  // +0x10 (V)
    GuestBinkPlane cBPlane;  // +0x20 (U)
    GuestBinkPlane APlane;   // +0x30
    GuestBinkPlane HPlane;   // +0x40
}; // sizeof == 0x50

struct GuestBinkFrameBuffers {
    int32_t  TotalFrames;               // +0x00 (2 = double-buffered)
    uint32_t YABufferWidth;             // +0x04 (macroblock-aligned: 1920)
    uint32_t YABufferHeight;            // +0x08 (macroblock-aligned: 1088)
    uint32_t cRcBBufferWidth;           // +0x0C (960)
    uint32_t cRcBBufferHeight;          // +0x10 (544)
    int32_t  FrameNum;                  // +0x14 (active slot 0..TotalFrames-1)
    GuestBinkFramePlaneSet Frames[2];   // +0x18
}; // sizeof == 0xB8
```

The guest allocates **3 separate D3D11 `R8_UNORM` textures (`dxgi=61`)** for Y (`1920x1080`), cR (`960x540`), and cB (`960x540`), passes their CPU-mapped staging pointers into `BinkRegisterFrameBuffers`, and uploads them per frame (`unmapUp` = 3 plane uploads/frame) before running its Y/cR/cB/A → RGB pixel shader (`31a9e93d0f2a98c6`).

### 2.3 `BinkWait` Polarity & Other Subtle Traps
- **`BinkWait` polarity:** Returns **`0` = frame ready**, **non-zero = wait**. Returning the opposite stalls or skips playback (`postlift167`, `4be3a07`).
- **Missing video files:** Must return a valid **quick-EOF blank handle** (`playing = false`, `eof = true`, valid `GuestBink` fields) so missing localized/optional clips never crash or hang boot (`postlift164`, `7c0f07a`).
- **Path normalization (`postlift108`, `469e6c9`):** Unconditionally prepending `videos/` produced doubled `videos/videos/en/Epilepsy.mp4`. `normalize_bink_rel_path` strips duplicate prefixes, flips `\` → `/`, rewrites `.bk2` → `.mp4`, and falls back to case-insensitive directory lookup.
- **Null/bounds guards:** Null-safe `BinkCopyToBuffer`, `fps_num == 0` guard, and single-EOS transition prevent decoder thread teardown races.

---

## 3. Android 15 `AMediaExtractor` `EACCES` Workaround (`postlift166`, `17445c6`)

On **Android 15** (`HA21MMD4`, Lenovo TB320FC), passing a file path inside app-private external storage (`/storage/emulated/0/Android/data/<pkg>/files/videos/...`) to `AMediaExtractor_setDataSource(path)` fails with **`EACCES`** because the separate `media.extractor` service lacks direct path permission.

**Fix ([bink_mediacodec.cpp:536–596](../phase3/src/video/bink_mediacodec.cpp#L536-L596)):**
1. Open the `.mp4` directly in-process with `open(path.c_str(), O_RDONLY)` and verify size with `fstat(fd, &st)`.
2. Hand the already-open file descriptor to `AMediaExtractor_setDataSourceFd(bink->extractor, fd, 0, file_sz)` (no cross-process path lookup required).
3. Transfer ownership of the selected video track's `AMediaFormat*` (`csd-0` / `csd-1` codec-specific data) directly into `BinkHandle::video_format` instead of deleting it prematurely before `AMediaCodec_configure()`.

---

## 4. Live AAC Audio → `AAudio` & `4/4 BinkClose` Metrics (`postlift195`–`264`)

Without backpressure, the hardware `AMediaCodec` thread decodes all 91–181 frames ahead of *AC Origins*' swapchain cadence. Our decode loop holds **at most 1 ready frame** guarded by `frame_mutex` + `consume_cv.wait_for(lk, 20ms, ...)`.

### Live MP4 AAC → `AAudio` (`postlift197`–`198`, `e02e92a` / `ef70a8a`)
- Added a lock-free SPSC stereo F32 **`clip_ring`** in [xaudio2_aaudio.cpp:685](../phase3/src/audio/xaudio2_aaudio.cpp#L685) fed by a dedicated `AMediaExtractor`/`AMediaCodec` audio thread (`ac_aaudio_clip_push_f32`, [bink_mediacodec.cpp:555](../phase3/src/video/bink_mediacodec.cpp#L555)).
- **Two real ABI/OS traps caught live:**
  1. **3-arg `BinkSetVolume` ABI:** Signature is `BinkSetVolume(uint64_t handle, uint32_t trackid, int volume)` (`32768 = 1.0`, [bink_mediacodec.cpp:1063](../phase3/src/video/bink_mediacodec.cpp#L1063)) — treating arg 2 as `volume` read `trackid=2` (`0.0002`, near-silent!).
  2. **`dup(fd)` shared file-offset bug:** Sharing a single `dup(fd)` between video and audio `AMediaExtractor`s caused offset races. Opening a **fresh `open(path.c_str(), O_RDONLY)`** fd for audio ([bink_mediacodec.cpp:795](../phase3/src/video/bink_mediacodec.cpp#L795)) fixed it completely.

Verified clean output from **`postlift264` (`3dcf5cd`, PID `16594`)**:

```text
BinkOpen: opened .../videos/en/Epilepsy.mp4 (1920x1080 @ 30/1 fps, flags=0x1100400, mime=video/avc, est_frames=90, audio_tracks=1 [REAL:aac->aaudio]) [REAL:video-open]
BinkSetVolume: track=0 raw=32768 -> 1.0000 (.../videos/en/Epilepsy.mp4)
BinkClose: clip=.../videos/en/Epilepsy.mp4 fn=90/90 eof=1 playing=0 paused=1 delivered=90 reg=2
BinkClose: clip=.../videos/UbisoftLogo.mp4 fn=180/180 eof=1 playing=0 paused=1 delivered=180 reg=2
BinkClose: clip=.../videos/en/warning_disclaimer.mp4 fn=180/180 eof=1 playing=0 paused=1 delivered=180 reg=2
BinkClose: clip=.../videos/en/pc_WarningSaving.mp4 fn=180/180 eof=1 playing=0 paused=1 delivered=180 reg=2
AAudio health: sr=48000 ch=2 fmt=2 cb=183600 wr=17431552 pl=17429248 ur=636 pad=2304 peak=0.7075 rms=0.00918 nz=556976 clipPush=1007955
```

| Clip | `open` Flags | Frames | `postlift264` Wall Time | Peak / Status |
|---|---|---:|---:|---|
| `en/Epilepsy.mp4` | `0x1100400` | `90` | `3.23s` (`34.3–36.7 FPS` peak!) | Closed cleanly (`paused=1`) |
| `UbisoftLogo.mp4` | `0x1104400` | `180` | `10.57s` (`20.4–42.0 FPS` peak) | Closed cleanly (`peak=0.7075` `-3.0 dB`!) |
| `en/warning_disclaimer.mp4` | `0x1104400` | `180` | `7.95s` | Closed cleanly (`paused=1`) |
| `en/pc_WarningSaving.mp4` | `0x1104400` | `180` | `8.08s` | **Closed cleanly (`fn=180/180`, `postlift195`+!)** |

- `cf=0x15` = `COLOR_FormatYUV420SemiPlanar` (**NV12**, `stride=1920`, `slice_h=1080`); I420 is also supported when returned by other SoC decoders.
- **Display framing (`postlift170`–`173`):** Upright centered 16:9 (`fit_vp=(0,16 2560×1440)` inside `2560×1472`, `99.00%` crop non-black).
- **Speedup win (`postlift185`–`189`):** Dispatch/sync optimization lifted `Epilepsy` from `11.2 FPS → 34.3–36.7 FPS` (faster than native 30 FPS!).
- **Future optimization:** Zero-copy `AHardwareBuffer` + `VK_KHR_sampler_ycbcr_conversion` video output (documented in [POST_REBUILD_RESEARCH.md](../POST_REBUILD_RESEARCH.md#14-deep-dive-bink2w64dll--zero-copy-mediacodec--vulkan-phase3srcvideobink_mediacodeccpp)).

---

## 5. `0x009F2140` — The `pc_WarningSaving.mp4` Scene Gate (RESOLVED `postlift195`)

Historical note explaining why `pc_WarningSaving.mp4` originally looped at EOF until `postlift195` (`5eb0605`):

1. `0x015B2CE0` queues `pc_WarningSaving.bk2` with `loop=1` (`[rsi+0x3d] = 1`), waiting for **`0x009F2140`** to increment `[vobj + 0x70]` (`rdy`) past `2` so `0x009F21EF` clears loop bit `0x04`.
2. **Readiness globals polled by `0x009F2140` (`postlift174`, `a466784`):**

| Global / Object | Relevant Offsets | Observed State (`postlift174`) |
|---|---|---|
| `[0x047B0540]` (`mgr_s`) | `+0x3D0`, `+0x2E8`, `+0x288`, `+0x188` | `(0, 0, 0, 0)` — idle |
| `[0x04BAF220]` (`ui_q`) | `+0xE0`, `+0xF0` | `(0x4, 0)` — idle |
| `[0x04BAF268] → [+0x70]` (`vobj`) | `+0x68` (`st`), `+0x70` (`rdy`), `+0xC0/+0xC4/+0xC8`, `+0xD7/+0xD8/+0xD9` | `st=1, rdy=0, c0=1→1201, c4=-1, c8=-1` |
| `[0x04BAC970] → [+0xC0] → [+0x1F50] → [+0x10]` (`dst`) | Target world/scene ID | **`0`** (never written!) |
| `[0x047F4170] → [+0x0] → (masked) → [+0x10]` (`cur`) | Current world/scene ID | **`0x7a045b4708`** |

3. **Root cause trace (`postlift175`–`184`):**
   - `0x009F2193..0x009F21C3` requires `dst == cur`, so `dst == 0` kept `pc_WarningSaving.mp4` looping indefinitely.
   - `0x013720CC` intentionally passes `cb=0, a6=0`; the real caller passing callback `r8 = 0x02BF1EA0` (→ `0x015B0AD0` → `cmd 5` → `wm.c0` / `dst`) is `sub_02BF1C30` via **`0x02BF1E00`**.
   - `0x02BF1E00` spun 1,500+ times re-queuing itself via `sub_0158F300` because `[0x04BAE14F] == 1 && [g_04B9C670 + 0x1DA] == 0`.
   - `postlift182`–`195` fixed the bare-RVA HSM bug (`0x0084C2D0`/`C340`), **220** HSM `call [rsp+0x70]` dispatchers, `0x00875280` `kind==2` layout overlap, `0x032A85B0`, `66 0F 73`, and the 40-case switch factory `override_02382AC0` (`5eb0605`) — **resolving the gate cleanly and closing all `4/4` boot videos (`fn=180/180`)** without force-bypassing `dst == cur`, `0x04BAE14F`, or loop bit `0x04`.
