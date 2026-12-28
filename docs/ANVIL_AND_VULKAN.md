# AnvilNext 2.0 Internals, D3D11 → Vulkan 1.1 & Shader/Audio Pipeline

Deep developer reference covering **AnvilNext 2.0 / Scimitar** engine internals, **COM/D3D11 → Vulkan 1.1** translation lessons, the **`override_00B75F30` `BindFlags` post-mortem**, the **`postlift169` offscreen `VkRenderPass` cache**, the **`SPAK` `6,744 / 6,744` shader pipeline**, and **`.forge` / Oodle / LZO / Wwise / `AAudio`** bring-up through **`postlift169` (`d045ddd`)**.

> **Clean-Room & Copyright Notice:** No proprietary game binaries, `.forge` archives, `.pck`/`.bnk` audio packs, DXBC/SPIR-V dumps, or `shaders.pack` binaries are included in this repository.

← Back to [README.md](../README.md) · Related: [Recompiler Notes](RECOMPILER_NOTES.md) · [Bink 2 & MediaCodec](BINK2_MEDIACODEC.md) · [Post-Rebuild Research](../POST_REBUILD_RESEARCH.md)

---

## 1. D3D11, DXGI & COM Translation on Static AOT ARM64

### 1.1 Synthetic Host-Trampoline Vtables
Lifted guest code calls COM methods via `ac_dispatch(c, vtable[slot])`, which cannot execute raw ARM64 C++ vtable pointers. [runtime.cpp:670](../phase2/src/runtime/runtime.cpp#L670) reserves a **synthetic host-trampoline range** (`kHostTrampBase = 0x200000000`, `1,024` slots):

```mermaid
sequenceDiagram
    participant G as Lifted Guest Code
    participant D as ac_dispatch()
    participant R as Host Tramp Registry<br/>(0x200000000..+1024)
    participant H as Vulkan / WASAPI Handler

    G->>G: vtbl = *(obj), fn = vtbl[slot]
    G->>G: push64(c, guest_ret_rva)
    G->>D: ac_dispatch(c, fn)
    D->>R: Matches kHostTrampBase range?
    R->>H: Invoke handler(CPUContext& c)
    H->>H: Read rcx..r9 & stack args (MS x64 ABI)<br/>Write HRESULT to c.rax
    D->>D: Pop guest_ret_rva
    D-->>G: Resume caller
```

### 1.2 Verified MSVC x64 COM Vtable Traps Caught Live
Implemented in [phase4/src/gfx/vk_backend.hpp](../phase4/src/gfx/vk_backend.hpp) and [vk_backend.cpp](../phase4/src/gfx/vk_backend.cpp):

- **`ID3D11Device` (43 slots, `postlift19` `96b192a`):** Extending from 40 → 43 slots fixed `GetFeatureLevel` (37), `GetCreationFlags` (38), `GetDeviceRemovedReason` (39), `GetImmediateContext` (40), `SetExceptionMode` (41), `GetExceptionMode` (42), and `CreateDeferredContext` (27).
- **`ID3D11DeviceChild` (`vk_child_vtbl`, 11 slots, `postlift21`–`22`):** `GetType` (7) and `GetDesc` (10) backed by saved `D3D11_TEXTURE{1D,2D,3D}_DESC` / `BUFFER_DESC` bytes.
- **`IDXGISwapChain(+1)` off-by-one (`postlift92`, `5cbd416`):** Missing `kScGetPrivateData = 5` shifted `Present`, `GetBuffer`, `GetDesc`, `Resize*`, and `Present1` by 1 slot — plus fixed `IID_ID3D11Texture2D_` (`35,D3,4F,9C`).
- **`IDXGIDevice1` (`postlift91`, `8923180`):** Added `kObjDXGIDevice`, `QI` support, and `SetMaximumFrameLatency(2) [REAL]` at slot `14`.
- **`ID3D11DeviceContext` command lists (`postlift100`, `b4e1b81` & `postlift119`, `f3af7da`):** `ExecuteCommandList` (`58`) and `FinishCommandList` (`114`), later upgraded to pooled deferred command lists (`cmdFin=12303`, `cmdExec=12303`, `ops=1,576,920` in `postlift169`).
- **MS x64 parameter register traps (`postlift20`, `88e7299`):** `CheckMultisampleQualityLevels` writes `*pNumQualityLevels` via **`r9`** (`r8` is `SampleCount` by value); `GetPrivateData`, `CheckFormatSupport`, and `GetParent` write via **`r8`**; `CreateInputLayout` reads arg 5 from the guest stack; `D3D11CreateDevice` reads output pointers `ppDevice` (`[rsp+0x40]`), `pFeatureLevel` (`[rsp+0x48]`), and `ppImmediateContext` (`[rsp+0x50]`) directly from the stack.
- **`UpdateSubresource` (`postlift101`, `3ac5824`):** Ignoring `pDstBox` (`c.r9`) and sign-extending pitch triggered a `~220 MB` `memcpy` `SIGSEGV`.

---

## 2. The 113-Split `BindFlags` Bug (`override_00B75F30`)

During `postlift54` (`457e87e`), `override_00B75F30` ([runtime.cpp:18080](../phase2/src/runtime/runtime.cpp#L18080)) was written with a **1-bit right-shift bug** that stayed hidden for **113 consecutive splits** (`postlift54` → `postlift167`):

- **Buggy (`postlift54`):** shifted `bit6/bit5/bit4/bit3` down to `<< 3/2/1/0` then `<< 3`, yielding `UAV = 0x40`, `DSV = 0x20`, `RTV = 0x10` (instead of D3D11's `0x80`, `0x40`, `0x20`).
- **Result:** Every offscreen render target (`1920x1080` `fmt=28/41/26`) lacked `D3D11_BIND_RENDER_TARGET` (`0x20`), so `CreateRTV` returned `NULL`, causing **`draws_null_rtv = 3,600`** and **`clears=off = 0`**, **`draws=off = 0`**.
- **Fix (`postlift168`, `3eee9a4`, [runtime.cpp:18145–18149](../phase2/src/runtime/runtime.cpp#L18145-L18149)):**
  ```cpp
  // PE 0x00B76077..0x00B760AA: bit6->0x80(UAV), bit5->0x40(DSV), bit4->0x20(RTV), bit3->0x08(SRV).
  uint32_t bind = (((ebp >> 6) & 1u) << 4) | (((ebp >> 5) & 1u) << 3) |
                  (((ebp >> 4) & 1u) << 2) | ((ebp >> 3) & 1u);
  uint32_t r9d = bind << 3;
  ```
  Plus `dxgi=19/20/21` → `VK_FORMAT_D32_SFLOAT_S8_UINT` (`vk=130`, [vk_backend.cpp:1685](../phase4/src/gfx/vk_backend.cpp#L1685)).
- **Immediate impact (`postlift168`):** `draws_null_rtv` dropped **`3,600 → 0`**, `clears=off` jumped **`0 → 3,840`**, `draws=off` jumped **`0 → 3,840`**, and `OMSetRT #2..#5` bound real `1920x1080` offscreen targets!

---

## 3. Stock Vulkan `1.1.128` Offscreen `VkRenderPass` Cache (`postlift169`, `d045ddd`)

**Critical mobile reality:** Even on Android 15 (Lenovo TB320FC / Snapdragon 8+ Gen 1), the stock Qualcomm Adreno 730 driver reports **`API 1.1.128`** — **not** Vulkan 1.3. Dynamic rendering (`VK_KHR_dynamic_rendering`) cannot be assumed.

`postlift118` (`a9b0afb`) ported the swapchain path to classic Vulkan 1.1 `VkRenderPass`, and **`postlift169` (`d045ddd`, `vk_backend.cpp` `+476/-102` lines)** added full offscreen RTV/DSV rendering:

1. **Offscreen `VkRenderPass` cache ([vk_backend.cpp:2730–2795](../phase4/src/gfx/vk_backend.cpp#L2730-L2795)):** Keyed by FNV-1a over `(num_color, color_fmts[], depth_fmt)`. Uses `LOAD_OP_LOAD` / `STORE_OP_STORE` with `COLOR_ATTACHMENT_OPTIMAL` / `DEPTH_STENCIL_ATTACHMENT_OPTIMAL` and an `EXTERNAL → subpass 0` dependency covering fragment shader reads, transfer writes, color writes, and early fragment tests.
2. **Offscreen `VkFramebuffer` cache (`off_fb_cache`, [vk_backend.cpp:2797](../phase4/src/gfx/vk_backend.cpp#L2797)):** Cached per `(rp, w, h, color_views[], depth_view)`.
3. **Swapchain `sc_load_rp` ([vk_backend.cpp:1065, 1593](../phase4/src/gfx/vk_backend.cpp#L1065)):** Separate `LOAD_OP_LOAD` swapchain render pass so returning to the backbuffer mid-frame preserves prior clears/draws instead of re-clearing.
4. **Explicit attachment → SRV transitions (`end_active_rp_locked`, [vk_backend.cpp:1511–1552](../phase4/src/gfx/vk_backend.cpp#L1511-L1552)):** Ends the active render pass and emits `COLOR_ATTACHMENT_OPTIMAL → SHADER_READ_ONLY_OPTIMAL` (and `DEPTH_STENCIL_ATTACHMENT_OPTIMAL → DEPTH_STENCIL_READ_ONLY_OPTIMAL`) barriers so subsequent composite passes safely sample offscreen targets on Adreno TBDR.
5. **In-stream `vkCmdClearColorImage` ([vk_backend.cpp:3526](../phase4/src/gfx/vk_backend.cpp#L3526)):** Records clears directly onto the active `frame_cmd` buffer.
6. **Render-pass-aware pipeline keys ([vk_backend.cpp:3318](../phase4/src/gfx/vk_backend.cpp#L3318)):** Selects `sc_load_rp` vs `render_pass` vs `target_rp` cleanly inside `gfx_pipe_cache`.
7. **Self-sample SRV hazard guard ([vk_backend.cpp:2952–2954](../phase4/src/gfx/vk_backend.cpp#L2952-L2954)):** Detects when a bound SRV matches an active render-target resource to prevent illegal simultaneous read/write layouts.
8. **Hardware BCn & `BC6H_UF16` (`postlift119`, `f3af7da`):** `dxgi=94/95` → `VK_FORMAT_BC6H_UFLOAT_BLOCK` (`vk=143`), `dxgi=96` → `VK_FORMAT_BC6H_SFLOAT_BLOCK`, uploading **`bcnHw=2,315`** (`bcnSkip=2`) directly in `postlift169`.
9. **Rotation caveat (`postlift169`):** [vk_backend.cpp:1093](../phase4/src/gfx/vk_backend.cpp#L1093) sets `ci.preTransform = caps.currentTransform;`, causing the rendered `1920x1080` frame inside the `2560x1079` swapchain to appear rotated **90° CCW** in the lower `74.1%` of the tablet screenshot until a `preTransform` rotation/blit fix is added.

---

## 4. `SPAK` Shader Pipeline (`6,744 / 6,744` Valid Vulkan 1.1)

Offline translation via [phase4/tools/build_shaders_pack.py](../phase4/tools/build_shaders_pack.py) (`vkd3d 2.2` `ac_dxbc2spv.exe` + NDK `spirv-val --target-env vulkan1.1`):

### 4.1 `SPAK` Binary Layout ([vk_backend.cpp:265–284](../phase4/src/gfx/vk_backend.cpp#L265-L284))
- **`SpakHeader` (32 bytes):** `uint32_t magic` (`0x4B415053` = `'SPAK'`), `version`, `uint64_t count`, `index_off`, `data_off`.
- **`SpakEntry` (28 bytes):** `uint64_t dxbc_hash` (FNV-1a 64-bit), `uint64_t spirv_hash`, `uint32_t offset`, `length`, `uint16_t stage`, `flags`.
- **Pipeline cache isolation:** Persisted under `<asset_root>/shader_cache/<vendor>_<device>_<driver>_<pipelineCacheUUID>.bin` (`47,195 B` flushed in `postlift169`).

### 4.2 Three Translation Bugs Fixed (`postlift130`–`postlift138`)
1. **`vkd3d 2.2` Vulkan 1.1 validation quirks (`build_shaders_pack.py:18–75`, `27a5ffa`):**
   - Deduplicated repeated `OpDecorate <id> ArrayStride <n>` emitted on multi-SSBO compute shaders.
   - Rewrote invalid scalar `OpCompositeExtract %scalar_t %scalar 0` → `OpCopyObject %scalar_t %scalar`, lifting valid shaders from `6,712` → **`6,744 / 6,744` (100.00%, `fallback=0`)**.
2. **Swapped `Block` / `BufferBlock` + `ISGN` offset (`postlift132`–`133`, `ac1a7df`/`e13c40c`):**
   - Fixed SPIR-V `Block=2` / `BufferBlock=3` reflection so real UBOs (`b3`, `b5`, `b7`) bind properly.
   - Extracted vertex `ISGN` directly from live VS DXBC on shader creation (bypassing dummy `D3DCompile` blobs; `attrs=3` exact match on `Draw #8`).
3. **Compute `DescriptorSet 2` layout (`postlift138`, `33811a1`):**
   - Fixed `setLayoutCount=3` / `firstSet=2` for CS so **`disp=2(real=2)`, `pfail=0`** succeeds cleanly.
   - `DXBC` audit (`postlift119`): `8,394 / 8,394` (`106.5 MB`: `VS=3,966`, `PS=3,562`, `CS=805`, `GS=31`, `HS=15`, `DS=15`).

### 4.3 Live `postlift169` Per-Frame Draw Sequence (`device_postlift169_late.log`)

| Pass | Target | Shaders (`vs` / `ps`) | Viewport | Notes |
|---|---|---|---|---|
| `OFFSCREEN DRAW #1` | `1920x1080 nrt=1 vk=37` | `4f6b682cf620384e` / `31a9e93d0f2a98c6` | `(0,0 1920x1080)` | Bink Y/cR/cB/A → RGB pass |
| `OFFSCREEN DRAW #2` | `1920x1080 nrt=1 vk=37` | `7fe025fdf020323f` / `0f672ac7cdfeb448` | `(0,0 1920x1080)` | Blit copy pass |
| `OFFSCREEN DRAW #3` | `1920x1080 nrt=2 vk=100` | `f58bb9acbfe9cfa2` / `9b9fbfba52993fe5` | `(0,0 1920x1080)` | MRT 2-target pass (`vk=100`) |
| `OFFSCREEN DRAW #4` | `1920x1080 nrt=1 vk=37` | `f58bb9acbfe9cfa2` / `0f672ac7cdfeb448` | `(0,0 1920x1080)` | Blit copy pass |
| `REAL DRAW #1` | `sc=2560x1079` | `b26eacc7da79b884` / `6b41bdeb4c1e5e9c` | `(0,0 1920x1080)` | Fullscreen UI-over-scene gamma composite |
| `REAL DRAW #2..#5` | `sc=2560x1079` | `89bd22bc7cbf08be` / `762e5269b5a3ee12` | `(0,0 2560x1079)` | Overlay quads (`u=(6,0,0)`) |

### 4.4 Post-Mortem: The 3 Stacked Blockers Behind Pure-Black Frames (`postlift164`–`169`)
1. **No video frames decoded (`postlift166`–`167`):** Android 15 `AMediaExtractor_setDataSource(path)` `EACCES`, dummy `HBINK = 1`, empty `BINKFRAMEBUFFERS`, inverted `BinkWait` polarity, and missing NV12 → Y/cR/cB upload.
2. **Broken `BindFlags` (`postlift168`):** 113-split `override_00B75F30` 1-bit right shift turned `RTV=0x20` into `0x10`, sending all 4 offscreen passes per frame into `NULL` RTVs (`draws_null_rtv=3,600`).
3. **No offscreen `VkRenderPass` (`postlift169`):** Even with real RTVs created, Vulkan 1.1 only opened a render pass for the swapchain. Adding the cached offscreen RTV/DSV `VkRenderPass` + barriers unlocked the golden-bronze Ubisoft logo (`pl169_0.png`, `9,136` colors) immediately on the first run.

---

## 5. AnvilNext 2.0 / Scimitar Engine Internals

### 5.1 Binary & Middleware Census (Phase 1)
- **273,567** unwind-valid functions (**11,283,796** instructions, **585,391** direct calls, **273,428** SCCs — largest SCC is only **26** functions).
- **ISA mix:** SSE/SIMD `50,543` funcs (`1,314,886` insns → NEON via `sse2neon.h`); atomics `15,005` funcs (`45,303` insns → `__ATOMIC_SEQ_CST`); x87 `49` funcs; AVX `20` funcs; FMA `16` funcs; AES-NI `3` funcs; AVX-512 `0`.
- **Middleware (11 PE images, 1,658 imports, 839 RTTI classes):** Havok Physics/Animation (`664 / 839` RTTI classes), CryptoPP (`42 / 839`), Oodle (`oo2core_4_win64.dll`), Bink 2 (`bink2w64.dll`), Wwise (`.pck`/`.bnk`), `d3dcompiler_47.dll`, AMD AGS, NVIDIA Aftermath, Tobii, `libcurl`, OpenSSL, JSON.

### 5.2 Two-Level 64 KB Page-Table Allocator
AnvilNext maps any allocation back to its owning pool via `ptr >> 16`:

```text
64-bit guest pointer
  ├── bits 47..32 : l1_idx ──► *(mgr + 0x370)[l1_idx]
  ├── bits 31..16 : l2_idx ──► l2_tbl[l2_idx] (0xFF = default *(mgr + 0x774), else byte & 0x7F)
  └── bits 15..0  : page offset
Slot ──► *(uint64_t*)(mgr + 0x378 + slot * 8) ──► owning slab / pool allocator
```

Any `VirtualAlloc` shim returning 4 KB-aligned `mmap` pointers collides adjacent pages inside `l2_idx` and corrupts allocator free lists.

### 5.3 Core Containers, Singletons & Render Categories
- **JudyL radix trees:** Sensitive to `Leaf3` key ordering and shared `.tls` allocator races (`postlift76`).
- **Google `sparsehash` / `dense_hash_map`:** `reserve()` loops infinitely if `_mm_load_ss` yields `0.0f` for `max_load_factor`.
- **48-bit tagged lock-free freelists** & **13** identical 3-chunk slab-pool initializers; Scimitar recursive spinlocks; RW-lock observer lists; intrusive RB-trees.
- **Global singleton registry (`0x528BEC0`):** Intrusive list lazily allocates singletons using `[TlsGetValue(slot) + 0x58]` with atomic refcount updates (`15` split targets share the same 23-byte wrapper).
- **Render-category registry (`0x49AF780`):** 4 top-level CRC32C-hashed categories (`Default` `0x27189258`, `Forward` `0x3BEE72CC`, `UI` `0x55527F8C`, `Deferred` `0x639A1776`) + 16 subcategories. `Default`'s static constructor (`0x0006F950`) inlined `crc32`, exposing the `crc32v(w*8)` lifter bug.
- **CPU topology & `MXCSR`:** Core count clamped to `32`; TSC calibration via 5-chunk split backed by `QueryPerformanceFrequency`; subsystem init sets **`MXCSR` bit 15** (Flush-To-Zero).

### 5.4 `.forge` Streaming, Oodle (`ooz` + `LZB16`) & `LZO1X-1`
- **Package lookup (`0x47A94B0`):** `sub_0080F4D0` ignores `sub_0080EF40 == false`, causing `sub_008136C0` to dereference `[0x140000000 + 0x60]` (`"t be run"`) if `DataPC.forge` is missing.
- **Double-slash / `J6B` traps (`postlift49`–`51`, `postlift143`):** `override_0061E4E0` missed `c.r8 = capacity` (truncating paths to `"C:\\"`), then emitted `"C://DataPC*.forge"`. Later, `override_007FF420` line `14310` had typo `0x034EEF20` (`" J6B "`) instead of `0x034EEEC0` (`"Data%s.forge"`), blocking `DataPC_SharedGroup_00/01/02.forge` mounting until `b4ab8de`.
- **Real Oodle (`postlift53`, `29487b1`):** Vendored `zao/ooz` (GPL-3.0-or-later) + `Lzb16_DecodeQuantum` (`decoder_type == 2`, MIT, see [THIRD_PARTY_NOTICE.md](../phase3/src/io/ooz/THIRD_PARTY_NOTICE.md)) and fixed the **14-arg Win64 ABI** of `sh_OodleLZ_Decompress` (args 9–14 at `c.rsp + 0x48..0x70`). Decodes **`1,000+` chunks / `0` fails** (`8c 02` LZB16 + `8c 0a` Mermaid).
- **Clean-room `LZO1X-1` (`postlift56`, `a350ca0`):** `override_007EF850` replaces `LZOPRO_LZO1X_W03_15` (`lzo-ok` ×4, `0` fails in `postlift169`).

### 5.5 Wwise Audio (`sounddata/PC/`) & WASAPI → `AAudio`
- **VFS root quirk (`postlift117` → `postlift120`, `9aa04d0`):** Wwise's `io+0x20` stored bare `"sounddata/PC/"`, failing VFS device match (`0x479FBC8` expects `"C:/sounddata/PC/"`). Prepending `L"C:/"` cleared `AK_Fail (2)`.
- **Live `WASAPI → AAudio` (`postlift121`–`122`, `0eca199`/`1abb171`):** [phase3/src/audio/xaudio2_aaudio.cpp](../phase3/src/audio/xaudio2_aaudio.cpp) implements `CLSID_MMDeviceEnumerator` → `IAudioClient` → `AAudio` (`48000 Hz / 2ch / F32 / SHARED / cap=4096 / burst=192`).
- **`Init.bnk` loaded (`postlift125`, `32aedbf`):** Overriding `CAkPeakLimiterFXParams::SetParamsBlock` (`0x02C48DD0`) and 64-bit bank-cursor increments (`0x02CEAC80`/`AEA0`, `postlift128` `c78b49f`) achieved **`Init.bnk loaded! pck_mounted=20/29 flag_4278FF0=1`**.
- **Current audio status (`postlift169`):** `AAudio` streams steadily (`cb=199,600`, `wr=19,014,656`, `pl=19,011,072`, `ur=21` startup-only, `pad=3,584`), still silent (`peak=0.0000`, `rms=0.00000`, `nz=0`) pending live audio event triggering and Bink `.mp4` audio decoding.
