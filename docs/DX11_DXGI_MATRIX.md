# DX11 & DXGI → Vulkan 1.1 Implementation Matrix

Complete slot-by-slot reference of every synthetic COM vtable wired in [phase4/src/gfx/vk_backend.hpp](../phase4/src/gfx/vk_backend.hpp) and [phase4/src/gfx/vk_backend.cpp](../phase4/src/gfx/vk_backend.cpp), baseline accurate through **`postlift264` (`3dcf5cd`)** with API-contract updates through **`postlift305`** (knowledge-only; private teardown/memory-trimming details omitted). Intended for developers building a similar D3D11 → Vulkan 1.1 translation layer on ARM64 Android.

> **Legend:** **`[REAL]`** = backed by Vulkan 1.1 objects/commands or faithful guest ABI state · **`[PARTIAL]`** = tracks state / validates subset or skips unsupported sub-cases · **`[STUB]`** = returns `S_OK` / `0` / `tramp_ok` no-op (default for every unlisted slot in `build_vtables()`).
>
> **WIP Accuracy Note:** The game is not running/playable yet — these discoveries reflect active bring-up through `postlift305` and may contain bugs or incomplete details that will be corrected as deeper code paths execute.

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
| `5` | `CreateTexture2D` | `tramp_create_texture2d` | `[REAL]` | Uncompressed + depth/stencil + hw-BCn (`BC1`–`BC7`, `BC6H_UF16`) + `arrayLayers`/cubemap slices + multi-mip RT/HDR/UAV + `init=0` 2D zero-clear + small `init=0` BCn zero-init (`<=4 MiB`, `#22`/`#23` `[REAL:bcn-zero]`); saves 44 B desc (`#40..#43` `6336×6336` still `BCn-skip`) |
| `6` | `CreateTexture3D` | `tramp_create_texture3d` | `[REAL]` | Full GPU `VkImage` creation + upload (`16/16` boot 3D textures, `postlift217`); saves 36 B desc |
| `7` | `CreateShaderResourceView` | `tramp_create_srv` | `[REAL]` | Tracks `SrvMeta`; typed `2DArr`/`3D`/`Cube`/`CubeArr`, per-subresource `sub_views`, `A8_UNORM` swizzle, **`SRV-STENCIL`**, auto `GENERAL` transitions. **Critical contract:** honor **`D3D11_BUFFER_SRV::FirstElement`/`NumElements`** (ignoring causes `t81`/`cs_f4b4` indirect-draw corruption, `postlift270`–`274`) |
| `8` | `CreateUnorderedAccessView` | `tramp_create_uav` | `[REAL]` | Tracks `UavMeta` (`kObjUAVLocal = 26`); real `STORAGE_IMAGE` (incl. 3D) & `TEXEL_BUFFER` `VkBufferView`s (`dxgi=0`/typeless matched to SPIR-V `img_sampled_type`, `postlift210`). **Must honor `D3D11_BUFFER_UAV::FirstElement`/`NumElements`** |
| `9` | `CreateRenderTargetView` | `tramp_create_rtv` | `[REAL]` | Backed by swapchain or offscreen `VkImageView`; requires `BindFlags & 0x20` |
| `10` | `CreateDepthStencilView` | `tramp_create_dsv` | `[REAL]` | Backed by depth/stencil `VkImageView` (`D32_SFLOAT`, `D24_S8`, `D16`, `D32_S8` for `dxgi=19/20/21`) |
| `11` | `CreateInputLayout` | `tramp_create_input_layout` | `[REAL]` | Stores `InputElementMeta[]`; reads arg 5 (`ppInputLayout`) from stack; matches VS `ISGN` semantics |
| `12` | `CreateVertexShader` | `tramp_create_vs` | `[REAL]` | `SPAK` FNV-1a lookup → `VkShaderModule`, SPIR-V reflection, live DXBC `ISGN` parse |
| `13` | `CreateGeometryShader` | `tramp_create_gs` | `[REAL]` | Creates `ShaderMeta` (`stage=3`); `geometryShader=1` enabled (`postlift251`) |
| `14` | `CreateGeometryShaderWithStreamOutput` | `tramp_create_gs_so` | `[STUB]` | Placeholder object handle |
| `15` | `CreatePixelShader` | `tramp_create_ps` | `[REAL]` | `SPAK` FNV-1a lookup + reflection (**`6,785` pack entries**, `0` fallbacks as of `postlift297`; note Vulkan 1.1 allows destroying `VkShaderModule` immediately after pipeline creation) |
| `16` | `CreateHullShader` | `tramp_create_hs` | `[REAL]` | Creates `ShaderMeta` (`stage=4`); `tessellationShader=1` enabled (`postlift251`) |
| `17` | `CreateDomainShader` | `tramp_create_ds` | `[REAL]` | Creates `ShaderMeta` (`stage=5`); `tessellationShader=1` enabled (`postlift251`) |
| `18` | `CreateComputeShader` | `tramp_create_cs` | `[REAL]` | `SPAK` lookup + reflection + `VkComputePipeline` (`setLayoutCount=3`, `firstSet=2`, `siWwo=1 siRwo=1`) |
| `19` | `CreateClassLinkage` | `tramp_create_class_linkage` | `[STUB]` | Returns handle |
| `20` | `CreateBlendState` | `tramp_create_blend` | `[REAL]` | Stores 264 B `D3D11_BLEND_DESC`; `IndependentBlendEnable` + `dualSrcBlend=1` (`SRC1_*` `16..19`) |
| `21` | `CreateDepthStencilState` | `tramp_create_depthstencil` | `[REAL]` | Stores full 52/56 B `D3D11_DEPTH_STENCIL_DESC` + reverse-Z `GREATER_OR_EQUAL` + dynamic stencil ref |
| `22` | `CreateRasterizerState` | `tramp_create_rasterizer` | `[REAL]` | Stores 40 B `D3D11_RASTERIZER_DESC` |
| `23` | `CreateSamplerState` | `tramp_create_sampler` | `[REAL]` | Stores 52 B desc + creates `VkSampler` |
| `24–26` | `CreateQuery` / `Predicate` / `Counter` | `tramp_create_state` | `[STUB]` | Returns guest state handle |
| `27` | `CreateDeferredContext` | `tramp_create_deferred_context` | `[REAL]` | Allocates `ContextState` object for pooled deferred command recording |
| `28` | `OpenSharedResource` | `tramp_ok` | `[STUB]` | Default no-op |
| `29` | `CheckFormatSupport` | `tramp_check_format_support` | `[REAL]` | Queries `vkGetPhysicalDeviceFormatProperties`; writes flags to **`r8`** |
| `30` | `CheckMultisampleQualityLevels` | `tramp_check_msaa` | `[REAL]` | Writes quality level to **`r9`** (`r8` is `SampleCount` by value) |
| `31–32` | `CheckCounterInfo` / `CheckCounter` | `tramp_ok` | `[STUB]` | No-op |
| `33` | `CheckFeatureSupport` | `tramp_check_feature` | `[PARTIAL]` | Answers core queries incl. **`D3D11_FEATURE_THREADING`** (`postlift274`) |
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
| `13` | `Draw` | `tramp_draw` | `[REAL]` | Verified live (`draws=107,817`, `offReal=259,303` in `postlift264`) |
| `14` | `Map` | `tramp_map` | `[REAL]` / `[PARTIAL]` | Buffers `<=4 MiB`: `64 MiB` `dyn_buf` ring + pooled `SnapBuf` (`cap=48`, O(1) swap) + `cpu_mirror` 4 KiB page-diff (`map_type 4 & 5`, coherent w/ `UpdateSubresource` & deferred replay); textures: `cpu_staging` `[STUB:tex-cpu-staging]` |
| `15` | `Unmap` | `tramp_unmap` | `[REAL]` | Flushes `SnapBuf`/page-diff copies & uploads modified `cpu_staging` texture planes (`unmapUp=1,921` @ `postlift264`) |
| `17` | `IASetInputLayout` | `tramp_ia_set_il` | `[REAL]` | Used in `gfx_pipe_cache` (`vb_strides[0..7]` hashed, `postlift256`) |
| `18` | `IASetVertexBuffers` | `tramp_ia_set_vb` | `[REAL]` | Up to `8` slots (`strides`, `offsets` from stack args 4/5; `VERTEX_INPUT_RATE_INSTANCE`) |
| `19` | `IASetIndexBuffer` | `tramp_ia_set_ib` | `[REAL]` | Stores buffer, DXGI format, byte offset |
| `20` | `DrawIndexedInstanced` | `tramp_draw_indexed_instanced` | `[REAL]` | Live (`idxInst=51,053` in `postlift264`) |
| `21` | `DrawInstanced` | `tramp_draw_instanced` | `[REAL]` | Live (`inst=112,133` in `postlift264`) |
| `24` | `IASetPrimitiveTopology` | `tramp_ia_set_topo` | `[REAL]` | Drives `VkPrimitiveTopology` |
| `27–30` | `Begin` / `End` / `GetData` / `SetPredication` | `tramp_ok` | `[STUB]` | Query ops currently no-op |
| `33` | `OMSetRenderTargets` | `tramp_om_set_rt` | `[REAL]` | Up to `8` RTVs + DSV; opens swapchain or cached offscreen `VkRenderPass` (depth-only VS-only retry → `pfail=0`; disjoint-mip `gen_rt_mask` `GENERAL`) |
| `34` | `OMSetRenderTargetsAndUAVs` | `tramp_om_set_rt_and_uavs` | `[REAL]` | Honors `KEEP` (`0xFFFFFFFFu`) + `om_uav[8]` (`postlift234`) |
| `35` | `OMSetBlendState` | `tramp_om_set_blend` | `[REAL]` | Stored 264 B desc + `IndependentBlendEnable` + `dualSrcBlend` (`SRC1_*`) |
| `36` | `OMSetDepthStencilState` | `tramp_om_set_ds` | `[REAL]` | Stored 52/56 B desc + dynamic stencil ref |
| `39` | `DrawIndexedInstancedIndirect` | `tramp_unimpl_39` | `[REAL]` | Real `vkCmdDrawIndexedIndirect` (`postlift205`, TDR fixed `postlift210`; requires `INDIRECT_COMMAND_READ` / `DRAW_INDIRECT` barriers after CS writes, `postlift266`–`274`) |
| `40` | `DrawInstancedIndirect` | `tramp_unimpl_40` | `[REAL]` | Real `vkCmdDrawIndirect` (`postlift205`/`211`) |
| `41` | `Dispatch` | `tramp_dispatch` | `[REAL]` | In-frame CS dispatch (`disp=123,366(real=123,366)`, `csBoth` `GENERAL` layout fix) |
| `42` | `DispatchIndirect` | `tramp_unimpl_42` | `[REAL]` | Real `vkCmdDispatchIndirect` (`postlift205`/`211`) |
| `43` | `RSSetState` | `tramp_rs_set_state` | `[REAL]` | Uses stored 40 B desc (`depthBiasClamp`) |
| `44` | `RSSetViewports` | `tramp_rs_set_viewports` | `[REAL]` | Centered 16:9 `fit_vp` on swapchain (`postlift170`–`173`) |
| `45` | `RSSetScissorRects` | `tramp_rs_set_scissors` | `[REAL]` | Dynamic scissor, scales/clips to active target |
| `46` | `CopySubresourceRegion` | `tramp_unimpl_46` | `[REAL]` | GPU `vkCmdCopyBuffer` / `vkCmdCopyImage` (`postlift204`, `CopySub SKIP=0`) |
| `47` | `CopyResource` | `tramp_unimpl_47` | `[REAL]` | GPU `vkCmdCopyBuffer` / `vkCmdCopyImage` (`postlift204`) |
| `48` | `UpdateSubresource` | `tramp_update_subresource` | `[REAL]` | Honors `pDstBox` (`c.r9`), unsigned row pitch, 2D textures, `cpu_mirror` + `dyn_buf` GPU replay |
| `50` | `ClearRenderTargetView` | `tramp_clear_rtv` | `[REAL]` | In-stream `vkCmdClearColorImage` w/ offscreen mip/slice (`clears=16,798` in `postlift264`) |
| `51` | `ClearUnorderedAccessViewUint` | `tramp_unimpl_51` | `[REAL]` | GPU `vkCmdFillBuffer` / `vkCmdClearColorImage` (switch fallthrough fixed `postlift234`) |
| `52` | `ClearUnorderedAccessViewFloat` | `tramp_unimpl_52` | `[REAL]` | GPU `vkCmdFillBuffer` / `vkCmdClearColorImage` (`postlift204`) |
| `53` | `ClearDepthStencilView` | `tramp_clear_dsv` | `[REAL]` | Real `ClearDSV 1920x1080 vk=130 flags=0x3 d=0.000 s=1 [REAL]` (`postlift203`/`212`) |
| `54` | `GenerateMips` | `tramp_unimpl_54` | `[REAL]` | Real `vkCmdBlitImage` w/ `VK_REMAINING_*` barriers (`1,760` calls incl. `1024×512` `mips=11` HDR, `postlift246`) |
| `57` | `ResolveSubresource` | `tramp_unimpl_57` | `[STUB]` | Tracked placeholder (no MSAA resolve hit yet) |
| `58` | `ExecuteCommandList` | `tramp_execute_command_list` | `[REAL]` | Replays `CmdOp` list (incl. deferred `kCmdCopyBufRegion`) into immediate context (`cmdExec=90,199`) |
| `68` | `CSSetUnorderedAccessViews` | `tramp_cs_set_uav` | `[REAL]` | Up to `64` UAV slots |
| `114` | `FinishCommandList` | `tramp_finish_command_list` | `[REAL]` | Moves recorded `CmdOp[]` into `kObjCommandList` handle (`cmdFin=90,199`) |

*(Note: `tramp_unimpl_39/40/42/46/47/51/52/54` kept their original function names in `vk_backend.cpp:6486–6558`, even though `39..54` are now fully `[REAL]`! Only `57` remains `[STUB]`. `kFrames=1` is temporarily kept for Phase C Menu debugging; `kFrames=2` already verified `+52%` FPS in `postlift248`.)*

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

*(Only observed `QI` misses through `postlift305`: `ID3D11DeviceContext2` `420d5b32-b90c-4da4-bef0-359f6a24a83a` and `ID3D11Device2` `9d06dffa-d1e5-4d07-83a8-1bb123f2f841`.)*
*(Note on `Release()` / resource lifetime: on open-world streaming workloads, non-swappable KGSL `Gfx dev` allocations require real COM refcounting with fence-deferred teardown so in-flight GPU work never hits UAF.)*

---

## 10. `DXGI_FORMAT` → `VkFormat` Mapping ([vk_backend.cpp:666–719](../phase4/src/gfx/vk_backend.cpp#L666-L719))

| Category | DXGI IDs | Vulkan Format (`vk_backend.cpp`) |
|---|---|---|
| **Color 8-bit / 16-bit / 32-bit** | `27,28,30` / `29` / `31` / `32` | `R8G8B8A8_UNORM` / `SRGB` / `SNORM` / `SINT` |
| | `26` / `23,24` / `25` | `B10G11R11_UFLOAT_PACK32` / `A2B10G10R10_UNORM_PACK32` / `UINT` |
| | `87,90,92` / `88,91,93` | `B8G8R8A8_UNORM` / `SRGB` |
| | `9,10` / `11` / `12` / `13` / `14` | `R16G16B16A16_SFLOAT` / `UNORM` / `UINT` / `SNORM` / `SINT` |
| | `15,16` / `17` / `18` / `1,2` / `3` / `4` | `R32G32_SFLOAT`/`UINT`/`SINT` · `R32G32B32A32_SFLOAT`/`UINT`/`SINT` |
| | `33,34` / `35` / `36` / `37` / `38` | `R16G16_SFLOAT` / `UNORM` / `UINT` / `SNORM` / `SINT` |
| | `39,41` / `42` / `43` | `R32_SFLOAT` / `UINT` / `SINT` (`postlift210` `StructuredBuffer` match) |
| | `48,49` / `50` / `51` / `52` | `R8G8_UNORM` / `UINT` / `SNORM` / `SINT` |
| | `53,54` / `56` / `57` / `58` / `59` | `R16_SFLOAT` / `UNORM` / `UINT` / `SNORM` / `SINT` |
| | `60,61,65` / `62` / `63` / `64` | `R8_UNORM` (Bink Y/cR/cB; `65` `A8_UNORM` SRV swizzle!) / `UINT` / `SNORM` / `SINT` |
| **Depth / Stencil** | `40` / `45` / `55` | `D32_SFLOAT` / `D24_UNORM_S8_UINT` / `D16_UNORM` |
| | `19, 20, 21` (DSV & `SRV-STENCIL`) | `D32_SFLOAT_S8_UINT` (`vk=130`, `is_depth_vk` `postlift212`, `VK_IMAGE_ASPECT_STENCIL_BIT` `postlift234`) |
| **Enabled Vulkan 1.1 Features (`postlift264`)** | — | `aniso=1 nonSolid=1 depthClamp=1 dbClamp=1 indBl=1 cubeArr=1 fStore=1 gather=1 texBC=1 texASTC=1 siWwo=1 siRwo=1 geom=1 tess=1 dualSrc=1` |
| **Hardware BCn (`dxgi_bcn_to_vk`)** | `70,71` / `72` | `BC1_RGBA_UNORM` / `SRGB` (8 B/block) |
| | `73,74` / `75` | `BC2_UNORM` / `SRGB` (16 B/block) |
| | `76,77` / `78` | `BC3_UNORM` / `SRGB` (16 B/block) |
| | `79,80` / `81` | `BC4_UNORM` / `SNORM` (8 B/block) |
| | `82,83` / `84` | `BC5_UNORM` / `SNORM` (16 B/block) |
| | `94,95` / `96` | `BC6H_UFLOAT` / `SFLOAT` (16 B/block, verified `ok=1` on Adreno 730) |
| | `97,98` / `99` | `BC7_UNORM` / `SRGB` (16 B/block) |
| **ASTC Fallback** | `70..84, 94..99` (non-hw-BCn) | `astc_vk_format(astc_block)` (for transcoded packs) |
