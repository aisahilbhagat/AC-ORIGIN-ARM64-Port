# DX11 & DXGI → Vulkan 1.1 Implementation Matrix

Complete slot-by-slot reference of every synthetic COM vtable wired in [phase4/src/gfx/vk_backend.hpp](../phase4/src/gfx/vk_backend.hpp) and [phase4/src/gfx/vk_backend.cpp](../phase4/src/gfx/vk_backend.cpp) (`build_vtables()`, lines `4273–4415`), accurate through **`postlift184` (`468c570`)**. Intended for developers reusing or building a similar D3D11 → Vulkan 1.1 translation layer on ARM64 Android.

> **Legend:** **`[REAL]`** = backed by Vulkan 1.1 objects/commands or faithful guest ABI state · **`[PARTIAL]`** = tracks state / validates subset or skips unsupported sub-cases · **`[STUB]`** = returns `S_OK` / `0` / `tramp_ok` no-op (default for every unlisted slot in `build_vtables()`).
>
> **WIP Accuracy Note:** The game is not running/playable yet — these discoveries reflect active bring-up through `postlift184` and may contain bugs or incomplete details that will be corrected as deeper code paths execute.

← Back to [README.md](../README.md) · Related: [AnvilNext 2.0 & Vulkan 1.1](ANVIL_AND_VULKAN.md) · [MSVC x64 Cheat Sheet](MSVC_X64_CHEATSHEET.md) · [Containers & Subsystems](ANVIL_CONTAINERS_AND_SUBSYSTEMS.md)

---

## 1. Host-Trampoline Dispatch Contract

Every COM vtable slot stores a synthetic guest address allocated via `ac_host_tramp_alloc()` ([runtime.cpp:670–682](../phase2/src/runtime/runtime.cpp#L670-L682)):
- Range: `kHostTrampBase = 0x200000000`, `kHostTrampMax = 1024` (8-byte stride).
- Calling convention: MS x64 ABI (`rcx = this`, `rdx = arg1`, `r8 = arg2`, `r9 = arg3`, stack args at `rsp + 0x28 + (n - 4) * 8` via `host_arg(c, n)`). Return `HRESULT` / `ULONG` / `BOOL` in `c.rax`.
- Trampoline **does not** pop the guest return address — `ac_dispatch()` / `dispatch_direct()` executes `c.rsp += 8` after the handler returns.
- Every guest COM object starts with the 32-byte `GuestObject` header (`vk_backend.hpp:160–165`):
  - `+0x00`: `uint64_t vtbl`
  - `+0x08`: `uint64_t kind` (`GuestKind` enum: `Device=1..CommandList=25`, locals `UAV=26, GS=27, HS=28, DS=29`)
  - `+0x10`: `uint64_t self`
  - `+0x18`: `uint64_t aux`

---

## 2. `ID3D11Device` (`dev_vtbl`, `43` slots: `0..42`)

| Slot | Method | Trampoline | Status | Notes |
|---:|---|---|---|---|
| `0` | `QueryInterface` | `tramp_qi` | `[REAL]` | Handles `IUnknown`, `ID3D11Device`, `IDXGIDevice`/`1`, etc. (see §9) |
| `1` | `AddRef` | `tramp_addref` | `[PARTIAL]` | Returns constant `2` (objects live for process lifetime) |
| `2` | `Release` | `tramp_release` | `[PARTIAL]` | Returns constant `1` (no refcount teardown yet) |
| `3` | `CreateBuffer` | `tramp_create_buffer` | `[REAL]` | `HOST_VISIBLE | HOST_COHERENT` `VkBuffer`, mapped persistently; flags `0x1` VB / `0x2` IB / `0x4` CB / `0x8,0x80` SSBO; saves 24 B `D3D11_BUFFER_DESC` |
| `4` | `CreateTexture1D` | `tramp_create_texture1d` | `[PARTIAL]` | Shares `tramp_create_texture_nd` (32 B desc) |
| `5` | `CreateTexture2D` | `tramp_create_texture2d` | `[REAL]` | Uncompressed + depth/stencil + hw-BCn (`BC1`–`BC7`, `BC6H_UF16`); saves 44 B `D3D11_TEXTURE2D_DESC` |
| `6` | `CreateTexture3D` | `tramp_create_texture3d` | `[PARTIAL]` | Shares `tramp_create_texture_nd` (36 B desc) |
| `7` | `CreateShaderResourceView` | `tramp_create_srv` | `[REAL]` | Tracks `SrvMeta`; lazy/cached `VkImageView` |
| `8` | `CreateUnorderedAccessView` | `tramp_create_uav` | `[REAL]` | Tracks `UavMeta` (`kObjUAVLocal = 26`) |
| `9` | `CreateRenderTargetView` | `tramp_create_rtv` | `[REAL]` | Backed by swapchain or offscreen `VkImageView`; requires `BindFlags & 0x20` |
| `10` | `CreateDepthStencilView` | `tramp_create_dsv` | `[REAL]` | Backed by depth/stencil `VkImageView` (`D32_SFLOAT`, `D24_S8`, `D16`, `D32_S8` for `dxgi=19/20/21`) |
| `11` | `CreateInputLayout` | `tramp_create_input_layout` | `[REAL]` | Stores `InputElementMeta[]`; reads arg 5 (`ppInputLayout`) from stack; matches VS `ISGN` semantics |
| `12` | `CreateVertexShader` | `tramp_create_vs` | `[REAL]` | `SPAK` FNV-1a lookup → `VkShaderModule`, SPIR-V reflection, live DXBC `ISGN` parse |
| `13` | `CreateGeometryShader` | `tramp_create_gs` | `[PARTIAL]` | Creates `ShaderMeta` via `tramp_create_shader(stage=3)` |
| `14` | `CreateGeometryShaderWithStreamOutput` | `tramp_create_gs_so` | `[STUB]` | Placeholder object handle |
| `15` | `CreatePixelShader` | `tramp_create_ps` | `[REAL]` | `SPAK` FNV-1a lookup → `VkShaderModule` + reflection |
| `16` | `CreateHullShader` | `tramp_create_hs` | `[PARTIAL]` | Creates `ShaderMeta` via `tramp_create_shader(stage=4)` |
| `17` | `CreateDomainShader` | `tramp_create_ds` | `[PARTIAL]` | Creates `ShaderMeta` via `tramp_create_shader(stage=5)` |
| `18` | `CreateComputeShader` | `tramp_create_cs` | `[REAL]` | `SPAK` lookup + reflection + `VkComputePipeline` (`setLayoutCount=3`, `firstSet=2`) |
| `19` | `CreateClassLinkage` | `tramp_create_class_linkage` | `[STUB]` | Returns handle |
| `20` | `CreateBlendState` | `tramp_create_blend` | `[REAL]` | Stores 264 B `D3D11_BLEND_DESC` |
| `21` | `CreateDepthStencilState` | `tramp_create_depthstencil` | `[REAL]` | Stores 56 B `D3D11_DEPTH_STENCIL_DESC` |
| `22` | `CreateRasterizerState` | `tramp_create_rasterizer` | `[REAL]` | Stores 40 B `D3D11_RASTERIZER_DESC` |
| `23` | `CreateSamplerState` | `tramp_create_sampler` | `[REAL]` | Stores 52 B desc + creates `VkSampler` |
| `24–26` | `CreateQuery` / `Predicate` / `Counter` | `tramp_create_state` | `[STUB]` | Returns guest state handle |
| `27` | `CreateDeferredContext` | `tramp_create_deferred_context` | `[REAL]` | Allocates `ContextState` object for pooled deferred command recording |
| `28` | `OpenSharedResource` | `tramp_ok` | `[STUB]` | Default no-op |
| `29` | `CheckFormatSupport` | `tramp_check_format_support` | `[REAL]` | Queries `vkGetPhysicalDeviceFormatProperties`; writes flags to **`r8`** |
| `30` | `CheckMultisampleQualityLevels` | `tramp_check_msaa` | `[REAL]` | Writes quality level to **`r9`** (`r8` is `SampleCount` by value) |
| `31–32` | `CheckCounterInfo` / `CheckCounter` | `tramp_ok` | `[STUB]` | No-op |
| `33` | `CheckFeatureSupport` | `tramp_check_feature` | `[PARTIAL]` | Answers core feature queries |
| `34` | `GetPrivateData` | `tramp_get_private_data` | `[PARTIAL]` | Returns `DXGI_ERROR_NOT_FOUND` / zeroed |
| `35–36` | `SetPrivateData` / `Interface` | `tramp_ok` | `[STUB]` | No-op |
| `37` | `GetFeatureLevel` | `tramp_get_feature_level` | `[REAL]` | Reports `D3D_FEATURE_LEVEL_11_0` (`0xB000`) |
| `38` | `GetCreationFlags` | `tramp_zero` | `[REAL]` | Returns `0` |
| `39` | `GetDeviceRemovedReason` | `tramp_ok` | `[REAL]` | Returns `S_OK` |
| `40` | `GetImmediateContext` | `tramp_get_immediate_context` | `[REAL]` | Returns `g_context_obj` |
| `41` | `SetExceptionMode` | `tramp_ok` | `[STUB]` | No-op |
| `42` | `GetExceptionMode` | `tramp_zero` | `[REAL]` | Returns `0` |

---

## 3. `ID3D11DeviceContext` (`ctx_vtbl`, `134` slots: `0..133`)

Slots not listed below default to `tramp_ok` (`[STUB]`). Deferred contexts record `CmdOp` entries into pooled `std::vector<CmdOp>` (`cmd_op_pool`, cap `64`), replayed in `ExecuteCommandList`.

| Slot | Method | Trampoline | Status | Notes |
|---:|---|---|---|---|
| `0–2` | `QI` / `AddRef` / `Release` | `tramp_qi` / `addref` / `release` | `[REAL]`/`[PARTIAL]` | Same lifetime contract as `ID3D11Device` |
| `3` | `GetDevice` | `tramp_get_device` | `[REAL]` | Returns `g_device_obj` |
| `4` | `GetPrivateData` | `tramp_get_private_data` | `[PARTIAL]` | Returns not found |
| `7, 16, 71` | `{VS,PS,CS}SetConstantBuffers` | `tramp_{vs,ps,cs}_set_cb` | `[REAL]` | Up to `16` slots per stage (`CmdOp`) |
| `8, 25, 67` | `{PS,VS,CS}SetShaderResources` | `tramp_{ps,vs,cs}_set_srv` | `[REAL]` | Up to `128` slots per stage; self-sample guard active |
| `9, 11, 69` | `{PS,VS,CS}SetShader` | `tramp_{ps,vs,cs}_set_shader` | `[REAL]` | Binds `ShaderMeta` |
| `10, 26, 70` | `{PS,VS,CS}SetSamplers` | `tramp_{ps,vs,cs}_set_samp` | `[REAL]` | Up to `16` slots per stage |
| `12` | `DrawIndexed` | `tramp_draw_indexed` | `[REAL]` | Recorded & dispatched via `VkPipeline` |
| `13` | `Draw` | `tramp_draw` | `[REAL]` | Verified live (`draws=8100` in `postlift184`) |
| `14` | `Map` | `tramp_map` | `[REAL]` / `[STUB]` | Buffers: direct `bm.mapped` `[REAL]`; textures: `cpu_staging` vector `[STUB:tex-cpu-staging]` |
| `15` | `Unmap` | `tramp_unmap` | `[REAL]` | Uploads modified `cpu_staging` texture planes (`unmapUp=2704`, e.g., Bink Y/cR/cB) |
| `17` | `IASetInputLayout` | `tramp_ia_set_il` | `[REAL]` | Used in `gfx_pipe_cache` |
| `18` | `IASetVertexBuffers` | `tramp_ia_set_vb` | `[REAL]` | Up to `8` slots (`strides`, `offsets` from stack args 4/5) |
| `19` | `IASetIndexBuffer` | `tramp_ia_set_ib` | `[REAL]` | Stores buffer, DXGI format, byte offset |
| `20` | `DrawIndexedInstanced` | `tramp_draw_indexed_instanced` | `[REAL]` | Wired (`idxInst=0` so far during intro videos) |
| `21` | `DrawInstanced` | `tramp_draw_instanced` | `[REAL]` | Wired (`inst=0` so far during intro videos) |
| `24` | `IASetPrimitiveTopology` | `tramp_ia_set_topo` | `[REAL]` | Drives `VkPrimitiveTopology` |
| `27–30` | `Begin` / `End` / `GetData` / `SetPredication` | `tramp_ok` | `[STUB]` | Query ops currently no-op |
| `33` | `OMSetRenderTargets` | `tramp_om_set_rt` | `[REAL]` | Up to `8` RTVs + DSV; opens swapchain or cached offscreen `VkRenderPass` |
| `34` | `OMSetRenderTargetsAndUAVs` | `tramp_om_set_rt_and_uavs` | `[REAL]` | Extends slot `33` with UAV range |
| `35` | `OMSetBlendState` | `tramp_om_set_blend` | `[REAL]` | Uses stored 264 B desc |
| `36` | `OMSetDepthStencilState` | `tramp_om_set_ds` | `[REAL]` | Uses stored 56 B desc + stencil ref |
| `41` | `Dispatch` | `tramp_dispatch` | `[REAL]` | Real compute dispatch (`disp=2(real=2)`, `pfail=0`, `setLayoutCount=3`, `firstSet=2`) |
| `43` | `RSSetState` | `tramp_rs_set_state` | `[REAL]` | Uses stored 40 B desc |
| `44` | `RSSetViewports` | `tramp_rs_set_viewports` | `[REAL]` | Centered 16:9 `fit_vp` on swapchain (`postlift170`–`173`) |
| `45` | `RSSetScissorRects` | `tramp_rs_set_scissors` | `[REAL]` | Scales/clips to active target |
| `46–47` | `CopySubresourceRegion` / `CopyResource` | `tramp_ok` | `[STUB]` | Not yet implemented |
| `48` | `UpdateSubresource` | `tramp_update_subresource` | `[REAL]` | Honors `pDstBox` (`c.r9`) & unsigned row pitch (`postlift101`) |
| `50` | `ClearRenderTargetView` | `tramp_clear_rtv` | `[REAL]` | In-stream `vkCmdClearColorImage` / RP clear (`clears=4500` in `postlift184`) |
| `53` | `ClearDepthStencilView` | `tramp_clear_dsv` | `[STUB]` | Currently returns `S_OK` no-op (needed once 3D passes render) |
| `58` | `ExecuteCommandList` | `tramp_execute_command_list` | `[REAL]` | Replays `CmdOp` list into immediate context & returns vector to `cmd_op_pool` |
| `68` | `CSSetUnorderedAccessViews` | `tramp_cs_set_uav` | `[REAL]` | Up to `64` UAV slots |
| `114` | `FinishCommandList` | `tramp_finish_command_list` | `[REAL]` | Moves recorded `CmdOp[]` into `kObjCommandList` handle |

*(Notice: `kCtxCSSet*Local = 67..71` live outside the original enum in `vk_backend.hpp` — see [vk_backend.cpp:386–390](../phase4/src/gfx/vk_backend.cpp#L386-L390).)*

---

## 4. `IDXGISwapChain` (`sc_vtbl`, `36` slots)

| Slot | Method | Trampoline | Status | Notes |
|---:|---|---|---|---|
| `0–2` | `QI` / `AddRef` / `Release` | `tramp_qi`/`addref`/`release` | `[REAL]`/`[PARTIAL]` | Standard base |
| `5` | `GetPrivateData` | `tramp_ok` | `[STUB]` | **Critical placeholder** — omitting shifted slots `6..22` by `-1` (`postlift92`) |
| `7` | `GetDevice` | `tramp_get_device` | `[REAL]` | Returns `g_device_obj` |
| `8, 22` | `Present` / `Present1` | `tramp_present` | `[REAL]` | Submits `frame_cmd`, calls `vkQueuePresentKHR`, flushes `VkPipelineCache`, logs `render-stats` |
| `9` | `GetBuffer` | `tramp_getbuffer` | `[REAL]` | Returns swapchain `kObjTexture` sized to `guest_w × guest_h` (`1920×1080`) |
| `10` | `SetFullscreenState` | `tramp_set_fullscreen_state` | `[STUB]` | Returns `S_OK` |
| `11` | `GetFullscreenState` | `tramp_get_fullscreen_state` | `[REAL]` | Writes `FALSE` (`0`) and `NULL` target |
| `12` | `GetDesc` | `tramp_getdesc` | `[REAL]` | Writes exact **`0x48` B** `DXGI_SWAP_CHAIN_DESC` (`guest_w`, `guest_h`, `fmt=87 BGRA8`, `usage=0x20`, `bufs=2`, `windowed=1`) |
| `13` | `ResizeBuffers` | `tramp_resize_buffers` | `[STUB]` | Returns `S_OK` (Android window resize recreates `VkSurfaceKHR` via `vk_backend_set_window`) |
| `16` | `GetFrameStatistics` | `tramp_get_frame_stats` | `[PARTIAL]` | Zero-fills `0x18` B |
| `17` | `GetLastPresentCount` | `tramp_get_last_present` | `[PARTIAL]` | Writes `0` |

---

## 5. `IDXGIFactory1` (`fac_vtbl`, `14` slots)

| Slot | Method | Trampoline | Status | Notes |
|---:|---|---|---|---|
| `0–2` | `QI` / `AddRef` / `Release` | `tramp_qi`/`addref`/`release` | `[REAL]`/`[PARTIAL]` | Standard base |
| `7, 12` | `EnumAdapters` / `EnumAdapters1` | `tramp_enum_adapters` | `[REAL]` | Index `0` → `g_adapter_obj`; index `>0` → `DXGI_ERROR_NOT_FOUND` (`0x887A0002`) |
| `9` | `GetWindowAssociation` | `tramp_ok` | `[STUB]` | No-op |
| `10` | `CreateSwapChain` | `tramp_create_swapchain` | `[REAL]` | Captures `guest_w`/`guest_h` from `pDesc` (`1920×1080`) |
| `13` | `IsCurrent` | `tramp_is_current` | `[REAL]` | Returns `TRUE` (`1`) |

---

## 6. `IDXGIAdapter1` (`adapter_vtbl`, `11` slots)

| Slot | Method | Trampoline | Status | Notes |
|---:|---|---|---|---|
| `0–2` | `QI` / `AddRef` / `Release` | `tramp_qi`/`addref`/`release` | `[REAL]`/`[PARTIAL]` | Standard base |
| `6` | `GetParent` | `tramp_adapter_get_parent` | `[REAL]` | Returns `g_factory_obj` |
| `7` | `EnumOutputs` | `tramp_adapter_enum_outputs` | `[PARTIAL]` | Returns `DXGI_ERROR_NOT_FOUND` (`*pp = NULL`) |
| `8, 10` | `GetDesc` / `GetDesc1` | `tramp_adapter_get_desc{,1}` | `[REAL]` | `"Qualcomm Adreno (TM) 730"`, `VendorId=0x5143`, `DeviceId=0x0730`, `DedicatedVRAM=4 GiB`, `Shared=4 GiB`, `LUID=1` (`0x130`/`0x138` B) |
| `9` | `CheckInterfaceSupport` | `tramp_adapter_check_iface` | `[REAL]` | Writes UMD version `0x0001000000010000` |

---

## 7. `IDXGIDevice1` (`dxgi_dev_vtbl`, `14` slots)

| Slot | Method | Trampoline | Status | Notes |
|---:|---|---|---|---|
| `0–2` | `QI` / `AddRef` / `Release` | `tramp_qi`/`addref`/`release` | `[REAL]`/`[PARTIAL]` | Standard base |
| `6, 7` | `GetParent` / `GetAdapter` | `tramp_dxgi_get_{parent,adapter}` | `[REAL]` | Returns `g_adapter_obj` |
| `10, 11` | `Set/GetGPUThreadPriority` | `tramp_dxgi_{set,get}_priority` | `[REAL]` | Persists `g_gpu_thread_priority` |
| `12, 13` | `Set/GetMaximumFrameLatency` | `tramp_dxgi_{set,get}_max_latency` | `[REAL]` | Persists `g_max_frame_latency` (guest sets `2`) |

---

## 8. `ID3D11DeviceChild` / `ID3D11Resource` (`child_vtbl`, `11` slots)

| Slot | Method | Trampoline | Status | Notes |
|---:|---|---|---|---|
| `0–2` | `QI` / `AddRef` / `Release` | `tramp_qi`/`addref`/`release` | `[REAL]`/`[PARTIAL]` | Standard base |
| `3` | `GetDevice` | `tramp_get_device` | `[REAL]` | Returns `g_device_obj` |
| `4` | `GetPrivateData` | `tramp_get_private_data` | `[PARTIAL]` | Not found |
| `7` | `GetType` | `tramp_res_get_type` | `[REAL]` | Maps `kObj*` → `BUFFER(1)` / `TEX1D(2)` / `TEX2D(3)` / `TEX3D(4)` |
| `10` | `GetDesc` | `tramp_res_get_desc` | `[REAL]` | Copies saved `Buffer` (`24 B`), `Tex1D` (`32 B`), `Tex2D` (`44 B`), or `Tex3D` (`36 B`) desc |

---

## 9. Supported COM IIDs ([vk_backend.hpp:175–216](../phase4/src/gfx/vk_backend.hpp#L175-L216))

`IUnknown`, `ID3D11Device`, `ID3D11DeviceContext`, `IDXGISwapChain`, `IDXGIFactory`, `IDXGIFactory1`, `IDXGIDevice`, `IDXGIDevice1`, `IDXGIAdapter`, `IDXGIAdapter1`, `ID3D11Buffer`, **`ID3D11Texture2D`** (note `d4 = {..., 0x35, 0xD3, 0x4F, 0x9C}` — fixed in `postlift92`), `ID3D11ShaderResourceView`, `ID3D11RenderTargetView`, `ID3D11DepthStencilView`, `ID3D11VertexShader`, `ID3D11PixelShader`, `ID3D11ComputeShader`, `ID3D11InputLayout`, `ID3D11SamplerState`, `ID3D11CommandList`.

---

## 10. `DXGI_FORMAT` → `VkFormat` Mapping ([vk_backend.cpp:522–608](../phase4/src/gfx/vk_backend.cpp#L522-L608))

| Category | DXGI IDs | Vulkan Format (`vk_backend.cpp`) |
|---|---|---|
| **Color 8-bit / 16-bit / 32-bit** | `27,28,30` / `29` | `R8G8B8A8_UNORM` / `SRGB` |
| | `87,90,92` / `88,91,93` | `B8G8R8A8_UNORM` / `SRGB` |
| | `9,10` / `11` | `R16G16B16A16_SFLOAT` / `UNORM` |
| | `15,16` / `1,2` | `R32G32_SFLOAT` / `R32G32B32A32_SFLOAT` |
| | `33,34` / `35` | `R16G16_SFLOAT` / `UNORM` |
| | `39,41` / `42` | `R32_SFLOAT` / `UINT` |
| | `48,49` / `50` | `R8G8_UNORM` / `UINT` |
| | `53,54` / `56` / `57` | `R16_SFLOAT` / `UNORM` / `UINT` |
| | `60,61,65` / `62` | `R8_UNORM` (Bink Y/cR/cB) / `UINT` |
| **Depth / Stencil** | `40` / `45` / `55` | `D32_SFLOAT` / `D24_UNORM_S8_UINT` / `D16_UNORM` |
| | `19, 20, 21` (DSV path) | `D32_SFLOAT_S8_UINT` (`vk=130`, `postlift168`) |
| **Hardware BCn (`dxgi_bcn_to_vk`)** | `70,71` / `72` | `BC1_RGBA_UNORM` / `SRGB` (8 B/block) |
| | `73,74` / `75` | `BC2_UNORM` / `SRGB` (16 B/block) |
| | `76,77` / `78` | `BC3_UNORM` / `SRGB` (16 B/block) |
| | `79,80` / `81` | `BC4_UNORM` / `SNORM` (8 B/block) |
| | `82,83` / `84` | `BC5_UNORM` / `SNORM` (16 B/block) |
| | `94,95` / `96` | `BC6H_UFLOAT` / `SFLOAT` (16 B/block, verified `ok=1` on Adreno 730) |
| | `97,98` / `99` | `BC7_UNORM` / `SRGB` (16 B/block) |
| **ASTC Fallback** | `70..84, 94..99` (non-hw-BCn) | `astc_vk_format(astc_block)` (for transcoded packs) |
