# AnvilNext 2.0 Internals, D3D11 → Vulkan 1.1 & Shader/Audio Pipeline

Deep developer reference covering **AnvilNext 2.0 / Scimitar** engine internals, **COM/D3D11 → Vulkan 1.1** translation lessons, the **`override_00B75F30` `BindFlags` post-mortem**, the **`postlift169` offscreen `VkRenderPass` cache**, **upright 16:9 framing (`postlift170`–`173`)**, the **AnvilNext HSM state-machine unlock (`postlift174`–`194`)**, the **Adreno 730 `0x2FA00000` KGSL TDR post-mortem (`postlift205`–`210`)**, **`csBoth=31,905`, `dyn_buf`/`SnapBuf`/`cpu_mirror`, `dualSrcBlend`, `sub_views`, `bcn-zero`, and `GenerateMips` (`postlift215`–`264`)**, the **`SPAK` `6,778`-entry shader pipeline (`0` fallbacks)**, and the **`360.90s → 91.08s` startup speedup (`postlift185`–`189`)**.

> **Clean-Room & Copyright Notice:** No proprietary game binaries, `.forge` archives, `.pck`/`.bnk` audio packs, DXBC/SPIR-V dumps, or `shaders.pack` binaries are included in this repository.
>
> **WIP Accuracy Note:** The game is not running/playable yet — these discoveries reflect active bring-up through `postlift305` and may contain bugs or incomplete details that will be corrected as deeper code paths execute.
>
> **Knowledge-Only Policy:** Sections covering `postlift265`–`305` document **generalizable engine, Vulkan 1.1, and Android discoveries only** — maintainer-specific patches, private workarounds, and memory-trimming recipes are intentionally excluded.

← Back to [README.md](../README.md) · Related: [DX11/DXGI Matrix](DX11_DXGI_MATRIX.md) · [Containers & Subsystems](ANVIL_CONTAINERS_AND_SUBSYSTEMS.md) · [MSVC x64 Cheat Sheet](MSVC_X64_CHEATSHEET.md) · [Recompiler Notes](RECOMPILER_NOTES.md) · [Bink 2 & MediaCodec](BINK2_MEDIACODEC.md) · [Bring-Up History](BRINGUP_HISTORY.md) · [Post-Rebuild Research](../POST_REBUILD_RESEARCH.md)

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
8. **Hardware BCn & `BC6H_UF16` (`postlift119`, `f3af7da`):** `dxgi=94/95` → `VK_FORMAT_BC6H_UFLOAT_BLOCK` (`vk=143`), `dxgi=96` → `VK_FORMAT_BC6H_SFLOAT_BLOCK`, uploading **`bcnHw=2,315`** (`bcnSkip=2`) in `postlift169` and **`bcnHw=2,320`** (`bcnSkip=6`) in `postlift184`.
9. **Upright 16:9 Framing Fix (`postlift170`–`173`, `68c8fe2`..`7343f89` — supersedes `postlift169` rotation caveat):**
   - `postlift169` originally set `ci.preTransform = caps.currentTransform` (`VK_SURFACE_TRANSFORM_ROTATE_90_BIT_KHR`, `0x2`), producing 90° CCW frames inside the lower `74.1%` of the `2560×1600` capture.
   - `postlift170` (`68c8fe2`) switched `ci.preTransform` to **`VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR` (`0x1`)** when supported in `caps.supportedTransforms` (`0x1ff`) and added centered 16:9 swapchain viewport fitting (`fit_vp`).
   - `postlift171`–`173` (`a63e750` / `7343f89`) recreated `VkSurfaceKHR` on `ANativeWindow` resize (`2560×1079` → `2560×1472`) and stored/returned `guest_w`/`guest_h` (`1920×1080`) from `CreateSwapChain`, `GetBuffer`, `GetDesc`, and swapchain recreate — eliminating the right-edge `640×1079` black clip and bringing crop non-black coverage from `74.1%` → **`99.00%`** (`postlift184_ubisoft_logo.png`: `113,240` unique colors; `postlift184_warning_disclaimer.png`: `1,891` colors).
   - *Note:* `vkQueuePresentKHR` still logs `VK_SUBOPTIMAL_KHR` (`1000001003`) while `preTransform=IDENTITY` bypasses compositor pre-rotation — intentional until full clip-space pre-rotation is evaluated post-stability.
   - Full slot-by-slot `[REAL]` vs `[STUB]` table: see **[DX11_DXGI_MATRIX.md](DX11_DXGI_MATRIX.md)**.

---

## 4. `SPAK` Shader Pipeline (`6,778` Valid Vulkan 1.1, `0` Fallbacks)

Offline translation via [phase4/tools/build_shaders_pack.py](../phase4/tools/build_shaders_pack.py) (`vkd3d 2.2` `ac_dxbc2spv.exe` + NDK `spirv-val --target-env vulkan1.1`):

### 4.1 `SPAK` Binary Layout ([vk_backend.cpp:345–362](../phase4/src/gfx/vk_backend.cpp#L345-L362))
- **`SpakHeader` (32 bytes):** `uint32_t magic` (`0x4B415053` = `'SPAK'`), `uint32_t version` (`1`), `uint64_t count` (`6,778`), `index_off` (`32`), `data_off` (`189,816`).
- **`SpakEntry` (28 bytes):** `uint64_t dxbc_hash` (FNV-1a 64-bit), `uint64_t spirv_hash`, `uint32_t offset`, `length`, `uint16_t stage`, `flags`.
- **Pipeline cache isolation:** Persisted under `<asset_root>/shader_cache/<vendor>_<device>_<driver>_<pipelineCacheUUID>.bin` (`47,195 B` flushed in `postlift169`).
- **Missing-34 repack (`postlift247`, `29ac97e`):** Live-dumped the `34` missing DXBC shaders (`22` VS + `12` PS) absent from `shader_dump_live`, translated them with the exact same `vkd3d 2.2` toolchain so bindings matched, and repacked `phase4/shaders.pack` from `6,744 → 6,778` entries (`217,950,596 B`, **`pack_ok=6744 pack_fail=0 fallback=0`**).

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

### 4.5 Adreno 730 2s KGSL TDR Post-Mortem (`postlift205`–`210`, `9079c24`..`0f8196d`)
Enabling `Draw*Indirect`, `DispatchIndirect`, and `VK_VERTEX_INPUT_RATE_INSTANCE` (`postlift205`) jumped real 3D pipelines **`88 → 158`**, but immediately triggered Qualcomm Adreno 730 **`VK_ERROR_DEVICE_LOST (-4)`** (`2,001–2,031 ms` hang = exact 2s KGSL TDR):
1. **Binary isolation (`postlift206`–`208`):** Gating off `DispatchIndirect` and `DrawIndirect` left `-4` firing inside `DrawIndexedIndirect` (`f=660: 66 ms` → `f=669: 2,031 ms` hang).
2. **Smoking gun (`postlift209`, `e481dec`):** Capturing GPU-written `VkDrawIndexedIndirectCommand` structs on lost-device revealed `IND[4,5,7,8]` all held **`indexCount = 0x2FA00000` (`799,014,912` indices!)** against a `61.8 MB` index buffer. Frame time scaled linearly with instance count: `2× → 355 ms`, `3× → 560 ms`, `4× → 1,023 ms`, **`5× → 2,001 ms` TDR**.
3. **Root cause & fix (`postlift210`, `0f8196d`):** `get_buf_texel_view_locked()` created default views for `dxgi=0` / `R32_TYPELESS (39)` `StructuredBuffer`s that disagreed with SPIR-V `OpTypeImage` `img_sampled_type` (`42u` `R32_UINT`, `43u` `R32_SINT`, `2u` float4). Matching the `VkBufferView` format (plus `case 43` in `dxgi_to_vk`) collapsed frame times **`2,001 ms → 66–69 ms` (`15 FPS`)** with **zero `-4` TDRs ever since**, jumping `F720` from `7 → 154` lines and unlocking live 3D geometry (`postlift211` `c55b561`, **first *AC Origins* Title Logo**!).

### 4.6 3D Render Pipeline Fixes (`postlift211`–`264`)
Driver-agnostic bugs fixed across stock Adreno 730 (and kept portable for Mali):
- **Window lifetime (`postlift211`, `c55b561`):** `ANativeWindow_acquire`/`release` + `vk_backend_set_window(nullptr)` on `surfaceDestroyed` prevented `RefBase::incStrong` null crashes across sleep/wake (`3.9h` / `157,860` frames survived).
- **Reverse-Z `D32_SFLOAT_S8_UINT` & `SRV-STENCIL` (`postlift212`, `234`):** Added `vk=130` (`D32_S8`) / `D16_S8` to `is_depth_vk` (`ClearDSV vk=130 d=0.000 s=1 [REAL]`, `GREATER_OR_EQUAL`), plus `tm.srv_view_stencil` (`VK_IMAGE_ASPECT_STENCIL_BIT`, `tex_dxgi=19 srv_dxgi=21`).
- **`csBoth=31,905` layout UB (`postlift218`, `228837f`):** Compute shaders bound the **same `VkImage`** as both SRV (`SHADER_READ_ONLY_OPTIMAL`) and UAV (`GENERAL`). Switching both to `VK_IMAGE_LAYOUT_GENERAL` on conflict (plus real `Texture3D` `16/16` boot, `Cube`/`Array` slices, `B10G11R11`/`A2B10G10R10`/`R8_SNORM`, `IndependentBlendEnable`, VS-only depth-only pipeline retry → `pfail=0`) **permanently eliminated halftone / `5×2` L-cutouts**.
- **`64 MiB` `dyn_buf` ring, pooled `SnapBuf` & `cpu_mirror` (`postlift230`, `241`, `248`, `260`):**
  - `Map(WRITE_DISCARD)` (`map_type==4`) and `UpdateSubresource(Buffer)` snapshot into a `64 MiB` per-frame ring replayed via in-order `kCmdCopyBufRegion` (`df=0`).
  - `kMaxSnapBufSize` raised `1 → 4 MiB` (`postlift241`) to cover a `3 MiB` VB that had bypassed `dyn_buf`, plus `BufferMeta::cpu_mirror` + **4 KiB page-diff** replay for `Map(WRITE_NO_OVERWRITE)` (`map_type==5`).
  - `SnapBuf` pool (`cap=48`, O(1) swap, zero-fill skip, `postlift248` `b156155`) dropped `VmSwap` **`243.4 → 18.8 MiB`** (`-92%`!).
  - `postlift260` (`3dcf5cd`) fixed `cpu_mirror` coherence across ALL `<= 4 MiB` `Map(4)`, `UpdateSubresource`, deferred `Map(5)`, and deferred `kCmdCopyBufRegion` replay + offscreen `ClearRTV` mip/slice — eliminating `SC-comp` `cb5` oscillation (`0.0000`/`7.0000`/`0.0225`) and `s86↔s87` swaps (`0` flips `f=1900..2400`).
- **UAV/OM/Storage/Format completeness (`postlift234`, `240`, `246`, `251`, `256`–`259`):**
  - Moved `kCmdClearUAVUint` out of `kCmdCopyBufRegion` switch fallthrough to `kCmdClearUAVFloat` (`postlift234`).
  - `OMSetRenderTargetsAndUAVs` honors `KEEP` (`0xFFFFFFFFu`) + `om_uav[8]` (`postlift234`).
  - Enabled `shaderStorageImageWriteWithoutFormat` & `shaderStorageImageReadWithoutFormat` (`424` shaders use `CapabilityStorageImageWriteWithoutFormat`), `geometryShader`, `tessellationShader`, `independentBlend`, `imageCubeArray`, `depthBiasClamp`, `fragmentStoresAndAtomics`, `shaderImageGatherExtended`, and `dualSrcBlend` (`SRC1_*`, `D3D11_BLEND 16..19`).
  - `DXGI_FORMAT_A8_UNORM` (`dxgi=65`) SRV swizzle → crisp UI/menu fonts (`postlift246` `5b55951`).
  - Real `vkCmdBlitImage` **`GenerateMips`** (`1,760` calls incl. `1024×512` `mips=11` HDR chains, `dxgi=10`, `postlift246`).
  - `get_gfx_pipeline_locked`: hashed `vb_strides[0..7]` (was `[0..3]`, `postlift256`).
  - Per-subresource `RTV`/`DSV`/`SRV` + `TextureMeta::sub_views` cache + disjoint-mip `gen_rt_mask` `GENERAL` layout (eliminated `OPS99(RT)` mip-pyramid self-hazard, `postlift258`).
  - Zero-initialized small `init=0` BCn textures (`<= 4 MiB`: `#22` `128×128×8` & `#23` `128×128×48` cube `BC1_SRGB`, killing `OPS52`/`OPS53` dummy-black binds, `postlift259`).
  - `kFrames=2` A/B (`postlift248`) verified **`+52%` FPS**; temporarily kept at `kFrames=1` + `vkQueueWaitIdle` while debugging the Menu flash.

### 4.7 Sub-Range Buffer Views, Indirect-Draw Anatomy & Flash Root Cause (`postlift265`–`274`)
Earlier `postlift260`/`264` frames intermittently flashed black (`194 KB`), `(224,224,224)`, or `(255,255,255)` even after `cb5` oscillation was eliminated:
- **Exact culprit (`t81` / `cs_f4b4` `0xf4b4e4593f36e94c`):** `cs_f4b4` reads `cb5[0]`, `cb3[19].y` (`rel`, wraps at `0x300000`), `t86` (`7,488 B`), `t87` (`9,472 B`), `t88` (`8,388,604 B`), and **`t81` (`134,217,728 B`, `dxgi=2`)**, emitting 5 `uint32`s per indirect draw `(indexCount, 1, firstIndex, 0, tid)` into `u0` (`args_buf`, `3,031,040 B`).
- **GPU-driven buffer pattern:** Neither `t81` (`128 MiB`) nor `t88` (`8 MiB`) is ever `Map(5)`'d on deferred contexts (`dm5=0`).
- **D3D11 → Vulkan trap:** Ignoring **`D3D11_BUFFER_SRV::FirstElement`/`NumElements`** and **`D3D11_BUFFER_UAV::FirstElement`/`NumElements`** (creating `VkBufferView` with `offset = 0`) misaligns sub-range reads into `t81`, returning `float4(1.0f, -0.0f, 0.0f, 0.0f)` (`ptr2 = 0` → `args = (0, 1, 7102219, 0, 51)` instead of valid `(192, 1, 2112, 0, ...)`). Uninitialized host-visible buffers can also expose heap residue (`0xb400007e` Scudo tags) when read before write.
- **Additional Vulkan 1.1 requirements observed:** Answering `D3D11_FEATURE_THREADING` and emitting explicit `VK_ACCESS_INDIRECT_COMMAND_READ_BIT` / `VK_PIPELINE_STAGE_DRAW_INDIRECT_BIT` visibility barriers before `vkCmdDrawIndexedIndirect` consumes compute-written argument buffers eliminated the intermittent Menu flash (`9/9` crisp frames across cold boots).

### 4.8 Post-New Game Shader Coverage, Android Memory & TBDR Research Notes (`postlift297`–`305`)
- **`SPAK` expanded `6,778 → 6,785` (`218,109,316 B`, `data_off=190,012`):** Entering `New Game` hit `7` additional DXBC shaders (`5` VS: `61a2cf9e497d7a6b`, `a911c1a55b9b2427`, `ae2ac5df0b7f817b`, `dd05c5e0486eaa48`, `301b788e417b9b13`; `2` PS: `3088356a484f525e`, `a44be2082cf7b2be`), all valid Vulkan 1.1 SPIR-V (`pack_ok=6744`, `pack_fail=0`, `fallback=0`). Zero `ResolveSubresource` calls occur even past New Game.
- **Open post-New Game frontier (`194 KB` black screen):** Holding `Easy` writes local saves (`1835 B`) and keeps rendering `~143` offscreen draws/f, `5` swapchain draws/f, and `84` compute dispatches/f (`bcnHw=2,465`, `0` crashes, `0` shader/asset misses), without querying `DataPC_ACE_Egypt*.forge` yet.
- **General Android 15 + UMA GPU observations (knowledge only — no implementation recipes):**
  - **`dumpsys meminfo` trap (Android 10+):** Individual row `Pss Total` **excludes** `SwapPss`, while the printed **`TOTAL PSS` includes `SwapPss`**. In a `postlift300` pre-Egypt snapshot (`4,800,553 KB` `TOTAL PSS`), `387.9 MiB` sat in zRAM (`98.7%` inside `Unknown`).
  - **zRAM reclaim vs leak:** Comparing `VmRSS + VmSwap` separates real leaks from Linux reclaim pressure (`MemFree` dropping to `91–101 MiB` pushes cold anonymous pages into zRAM while total footprint stays flat).
  - **KGSL `Gfx dev` is non-swappable:** On Qualcomm Android, Vulkan `VkImage`/`VkBuffer` allocations never page out to zRAM. Notably, AnvilNext reserves **`114.86 MiB`** upfront for `4` empty `6336×6336` `init=0` BCn textures (`#40` `dxgi=77` `38.29 MiB`, `#41` `dxgi=83` `38.29 MiB`, `#42` `dxgi=71` `19.14 MiB`, `#43` `dxgi=80` `19.14 MiB`).
  - **Vulkan 1.1 `VkShaderModule` lifetime:** The Vulkan 1.1 spec permits destroying a `VkShaderModule` immediately after `vkCreateGraphicsPipelines` / `vkCreateComputePipelines` returns (compiled ISA is owned by the pipeline).
  - **Mobile TBDR pitfalls (Adreno 730 & ARM Mali CSF):** `VK_PIPELINE_STAGE_ALL_COMMANDS_BIT` with `ACCESS_MEMORY_READ|WRITE`, un-fused `LOAD_OP_LOAD`/`STORE_OP_STORE` passes after clears, and omitting `TRANSIENT_ATTACHMENT_BIT` / `LAZILY_ALLOCATED_BIT` on ephemeral depth/scratch attachments stall tile-RAM overlap and force DDR round-trips.
  - **VRAM reporting & internal scale:** Hardcoding `4 GiB` dedicated + `4 GiB` shared in `DXGI_ADAPTER_DESC` hides real UMA pressure on 6–8 GB devices (`VK_EXT_memory_budget` exposes live `heapUsage`/`heapBudget`). On PC/desktop engines, `ACO.ini`'s `ResolutionModifier` scales 3D render targets independently of crisp native UI.
  - **Observed `QI` misses:** Only `ID3D11DeviceContext2` (`420d5b32-b90c-4da4-bef0-359f6a24a83a`) and `ID3D11Device2` (`9d06dffa-d1e5-4d07-83a8-1bb123f2f841`).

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
- **Current audio status (`postlift264`):** Live **MP4 AAC → `AAudio`** audio plays via lock-free SPSC `clip_ring` (`peak=0.7075`, `-3.0 dB`, `rms=0.00918`, `nz=556,976`, `clipPush=1,007,955` — see [Bink 2 & MediaCodec](BINK2_MEDIACODEC.md#4-live-aac-audio--aaudio--postlift198-44-binkclose-metrics)). The Wwise `.pck` mix itself remains silent (`peak=0` outside video clips) pending gameplay voice events.

### 5.6 Hierarchical State Machine (HSM) & `postlift174`–`184` Deep Dive
*AC Origins* drives boot flow, playlist transitions, and world-loading gates through a custom **Hierarchical State Machine (HSM)** supporting both **XOR (exclusive)** and **AND (orthogonal)** composite regions:

| Struct / Offset | Meaning | Verified From |
|---|---|---|
| `node + 0x00` | `uint64_t children_arr` (`node*[]`) | `0x00875280` (`PE 0x00875310`) |
| `node + 0x08` | Packed flags/count (`cnt = u32 >> 17`) | `0x00875280` (`PE 0x00875313`) |
| `node + 0x30` | `parent_node*` (full `0x140000000+` VA in static `.data`) | `override_0084C2D0` |
| `node + 0x40` | `uint32_t kind` (`1` = XOR/exclusive, `2` = AND/orthogonal) | `PE 0x008752F3..0x0087538A` |
| `node + 0x48` | `uint16_t depth` (`parent->depth + 1`) | `override_0084C2D0` |
| `node + 0x4C` / `+0x4E` | DFS enter / exit timestamps | `0x00875280` |
| `node + 0x52` / `+0x54` | Leaf marker (`0xFFFF` = composite) / leaf order | `0x00875280` |
| `node + 0x58` / `+0x5A` / `+0x5C` | Instance offset / size / alignment | `0x00875280` |
| `tr + 0x00` / `+0x08` / `+0x10` / `+0x12` | `from*`, `to*`, `uint16_t ev1`, `uint16_t ev2` | `override_0084C340` |
| `obj + 0x1C` / `+0x20` / `+0x40` / `+0x88` | Active count (`>> 17`), `def*`, root state ptr, state instance | `postlift182` diag |

**Four real bugs uncovered unlocking `0x02BF1E00` (`postlift175`–`184`):**
1. **Dual-sentinel `is_empty_mip_sentinel()` (`postlift177`, `01e2b42`, [runtime.cpp:18354](../phase2/src/runtime/runtime.cpp#L18354)):** Static `.data` stores `0x1447B05A0` while lifted `lea [rip+disp]` passes bare RVA `0x047B05A0`. Checking only `kImageBase + 0x047B05A0` broke all 6 `override_01594F50` queue/slot cases.
2. **Intentional `0x04BAE14F == 1` (`postlift180`–`181`, `938ad89`/`d82df7f`):** `.CRT$XCU` slot `0x349cda8` → `0x00156880` → `sub_015894E0(0x04BACAB0)` writes `0x04BAE14F=1` (`[rbp+0x169e]=0x100`). Do **not** force-clear it.
3. **Bare-RVA HSM node/transition mismatch (`postlift182`, `b402e28`, [runtime.cpp:19800](../phase2/src/runtime/runtime.cpp#L19800)):** `0x00869BC0` compared `0x144220410 != 0x04220410`, saw no common ancestor, and left `act_cnt=1, tcnt=0` — silently dropping `ev74=0x5251` and never registering `0x01331460` (`[g_04B9C670+0x1DA]=1` poller). Normalizing pointers with `norm_pe_va()` in `override_0084C2D0` / `override_0084C340` unlocked `act_cnt=2, tcnt=3→5` (`0x14421BC40` → `0x14421BAF0`).
4. **220 HSM `call [rsp+0x70]` dispatchers (`postlift183`, `192`–`194`) & `override_00875280` `kind==2` overlap (`postlift184`, `468c570`):**
   - `emitter.py:475-489` pushes `ret` before reading `[rsp+0x70]` (689 `ff 54 24` sites in `.text`). Expanded from `58` (`ev0` / `ev0_deref`) to **`220` byte-verified HSM dispatchers** (`ev0`, `ev1`, `evn`, `ev1_u8`, `ev2_u8`, `ev3`) across both `kRvaOverrides` and link-time `sub_` wrappers.
   - `override_00875280` ([runtime.cpp:8876](../phase2/src/runtime/runtime.cpp#L8876)) previously reset `child_sz = off` for every `kind == 2u` (`AND`/orthogonal) child instead of advancing `ebp = [rsp+0x70]` (PE `0x00875364`), causing sibling overlap and `SIGSEGV 0x10000004c`. Fixing it cleared the crash (`+70s`, `429s`, `Present(900)`).
   - Clearing `0x032A85B0` (`postlift190`), `66 0F 73` (`postlift191`), all `220` HSM dispatchers (`postlift192`–`194`), and `override_02382AC0` (40-case switch, `postlift195` `5eb0605`) unlocked **`4/4 BinkClose`**, including `pc_WarningSaving.mp4` (`fn=180/180`)!

### 5.7 Startup Speedup: `360.90s → 91.08s` (`postlift184` → `postlift189`)
One timed baseline (`postlift184`, `Start proc → UbisoftLogo = 360.90s`, `Tap → Logo = 356.28s`) proved linker/Vulkan/`VkPipelineCache`/PE map took only **`0.22s`** while **`319.72s` (`88.6%`)** burned inside `tid 26195` doing `162.6M` `ac_dispatch()` calls. Pure incremental fixes (**no 142-shard rebuild**) cut launch **`3.96×`** (`4.11×` from tap):
- **`postlift185` (`7822797`, `-154.7s`):** 2048-slot open-addressed override hash (`g_ov_keys`/`g_ov_fns`), 4096-entry `thread_local` `t_fn_cache`, `alignas(64)` `DispSlot[512]`, `AC_ENABLE_DISPATCH_ABI_GUARDS=0`.
- **`postlift186` (`7e106bd`, `-12.7s`, `-658 MiB` swap):** 64-sharded `CsShard`/`SrwShard`, `thread_local` `t_src_pad`/`t_dst_pad` in Oodle (no zero-fill), lock-free `::pread64` + `::fstat`.
- **`postlift187` (`1b36dbc`, `-99.8s`):** Per-thread `t_import_trace`, 16-slot `thread_local` CS/SRW caches, cached `gettid()`, plus 8 native overrides for the hottest unlifted RVAs (`0x005D45B0`, `0x005D7E80`, `0x00630320`, `0x0063D8C0`, `0x00641F70`, `0x00643AC0`, `0x00661DD0`, `0x00814D40`).
- **`postlift188`–`189` (`c0e19d2` / `7d9bedf`):** True `ZIP_STORED` (`method=0`) + `0xD935` TLV **`16 KB` `data_off=16384`** + `extractNativeLibs="false"` (`adb install -r` `~31.8–32.6s`, `+1 GB` freed) → **`StartProc → UbisoftLogo = 91.08s`**, `#999 → Init.bnk` **`255.78s → 45.38s` (`5.64×`)**, `disp/s` **`2.33M` early / `1.14M` late**, `Epilepsy` **`11.2 → 34.3 FPS`**.

### 5.8 Dynamic UI `ItemsControl` / `DataBinding` Architecture (`postlift285`–`296`)
*AC Origins* renders all four primary frontend screens (`MainMenuPage`, `OptionsPage` `0xde9bfe2f`, `StorePage` `0x1de950e8`, `NewGamePage` `0x32e84c33`) through a dynamic ViewModel / `ItemsControl` / `DataBinding` layer:
- **ViewModels are populated before UI instantiation:**
  - `MainMenuPageViewModel` (`vtbl=0x37741e8`): `mm+0x48` holds **`5` `SaveGameViewModel`s** (`id=0,1,2,6,7`, `b55=0`, `b200=1`), each pointing `cb0 = 0x2214ee0` (`OpenPage(NewGamePage=0x32e84c33)`).
  - `OptionsPageViewModel` (`vtbl=0x376c9e0`): `o218` holds **`6` tabs** (`rows=1/4/1/1/1/4`), `o228` holds `cnt=1`, `vram=4096`, and `OPTGPU = 'Qualcomm Adreno (TM) 730'`.
- **Shared binding failure discovery (`postlift290`–`291`):** `0x01542DD0` (`GetCount`) returned `6` and `0x01570320` (`Refresh`) created `6` entries, yet `ctrl->dc` remained `0` because `sub_01542B40` compared `col->q18` (full image VA `0x1447B05A0`) against bare RVA **`0x047B05A0`** (`WeakPtr::Null`). Twenty-five static `.data` slots also embed `0x1447B05A0`, and adjacent UI code (`sub_0154FB10`, `sub_01574070`, `sub_013638B0`) hits the `emitter.py:841` `movq` `u32` truncation bug.
- **Post-New Game control-flow targets encountered (`postlift294`–`296`):** `0x02387400` (49-entry switch invoking `0x013664F0` / `0x00EA0270`), `sub_00857AC0` (switch table `0x008582AC`, incl. `0x00857E94`/`0x00857FBE`/`0x00857CB2`), and `NO_PDATA` leaf `0x00ADB200` (`uint16_t[]` scan for `0xFFFF`). *(Cosmetic open note: `OptionsPage` left-side row labels still render blank even while tabs, tooltips, and the VRAM bar display cleanly.)*
