# Bink 2 (`bink2w64.dll`) ABI & Android 15 `MediaCodec` Bridge

Technical reference documenting the reverse-engineered **RAD Bink 2** guest ABI contracts, the **offline `.bk2` → H.264 `.mp4` transcoding workflow**, and the **Android 15 `AMediaExtractor` / `AMediaCodec` YUV playback bridge** in [phase3/src/video/bink_mediacodec.cpp](../phase3/src/video/bink_mediacodec.cpp) (`postlift108` → `postlift169`).

> **Clean-Room & Copyright Notice:** This repository contains no `.bk2`, `.mp4`, or `.avi` video assets and no proprietary RAD/Ubisoft binaries. All media conversions are performed locally by the user on legally owned game files and remain gitignored (`*.mp4`, `*.avi`, `*.bk2`).

← Back to [README.md](../README.md) · Related: [Recompiler Notes](RECOMPILER_NOTES.md) · [AnvilNext 2.0 & Vulkan 1.1](ANVIL_AND_VULKAN.md)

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

## 4. Backpressured Decode Thread & Live `postlift169` Evidence

Without backpressure, the hardware `AMediaCodec` thread decodes all 91–181 frames ahead of *AC Origins*' swapchain cadence. Our decode loop ([bink_mediacodec.cpp:298–307](../phase3/src/video/bink_mediacodec.cpp#L298-L307)) holds **at most 1 ready frame** guarded by `frame_mutex` + `consume_cv.wait_for(lk, 20ms, ...)`.

Verified live output from `device_postlift169_late.log` (`d045ddd`, PID `18046`):

```text
BinkOpen: opened .../videos/en/Epilepsy.mp4 (1920x1080 @ 30/1 fps, mime=video/avc, est_frames=90, audio_tracks=1 [STUB:no-audio]) [REAL:video-open]
BinkGetFrameBuffersInfo: total=2 YA=1920x1088 cRcB=960x544 [REAL:yuv-fb]
BinkRegisterFrameBuffers: total=2 s0(y=0x79a6680000/1920 cr=0x79a6a7c000/1024 cb=0x79a6b04000/1024) [REAL:yuv-fb]
BinkDecode: out_fmt cf=0x15 stride=1920 slice_h=1080 raw=1920x1080 crop=(0,0)-(0,0) eff=1920x1080
BinkDecode: EOS after 91 frames
BinkOpen: opened .../videos/UbisoftLogo.mp4 (... est_frames=180 ...) -> EOS after 181 frames
BinkOpen: opened .../videos/en/warning_disclaimer.mp4 (... est_frames=180 ...) -> EOS after 181 frames
BinkOpen: opened .../videos/en/pc_WarningSaving.mp4 (... est_frames=180 ...) -> EOS after 181 frames
```

- `cf=0x15` = `COLOR_FormatYUV420SemiPlanar` (**NV12**, `stride=1920`, `slice_h=1080`); I420 is also supported when returned by other SoC decoders.
- **Unfinished / `[STUB]`:** Embedded `.mp4` audio tracks (`audio_tracks=1 [STUB:no-audio]`) are detected and logged but not yet decoded/mixed into `AAudio`. Zero-copy `AHardwareBuffer` + `VK_KHR_sampler_ycbcr_conversion` remains a future optimization (documented in [POST_REBUILD_RESEARCH.md](../POST_REBUILD_RESEARCH.md#14-deep-dive-bink2w64dll--zero-copy-mediacodec--vulkan-phase3srcvideobink_mediacodeccpp)).
