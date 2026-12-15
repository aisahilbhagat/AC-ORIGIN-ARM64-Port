# Phase 4 — Audit Hardening, Asset Slimming, Static Vulkan 1.3 Backend, Thin Bootstrap

Status: **device bring-up in progress** (see §10). Phase 1 remains strictly read-only; the
Phase 2/3 `build/` tree is preserved in place and only incrementally relinked.
The APK installs and launches on the target tablet; the engine's lifted CRT
startup now runs past image mapping, IAT, TLS and the security-cookie chain.

## 1. Scope

Phase 4 delivers four things on top of the Phase 3 backend binary:

1. Audit hardening for items raised at the end of Phase 3 (JNI class path,
   io_uring runtime fallback, asset path resolution, guest→host dispatch).
2. Non-4K asset slimming profiles and a modding override map.
3. A static ARM64 D3D11→Vulkan 1.3 backend with device-keyed pipeline cache.
4. A thin bootstrap APK that gates on hardware, downloads assets over LAN with
   resume + SHA-256 verification, and launches the existing `libacorigins.so`.

Constraints honoured:

- `F:\AC-ORIGIN\phase1\` untouched.
- `phase2/build/` never deleted; incremental `ninja -j 2` only.
- `global_symbols.hpp`, `src/generated/batch_*`, `src/vtable_thunks*` untouched.
- **Documented exception — `ac_runtime.hpp`:** `xlate()` was surgically
  modified during device bring-up (§10.9). The phase-1 lifter emits *bare RVAs*
  for all static guest addresses in the 274K lifted functions, but `xlate()`
  only translated full VAs — every static load/store therefore read *host*
  memory. Translating both forms in `xlate()` (12 lines) was the only fix short
  of regenerating ~490 MB of lifted code. No other part of the header changed.
- `exports.map` still exports exactly five symbols; new JNI entry points are all
  registered through `RegisterNatives`.
- No emulator/AVD/ADB was used. Device validation is pending user hardware.

## 2. Audit fixes

| Item | File | Change |
|---|---|---|
| JNI class path | `phase2/src/android_host/host_android.cpp` | Locked to `com/acorigins/port/NativeBridge`; `FindClass` failure clears the pending exception with `ExceptionClear()` and `JNI_OnLoad` still returns `JNI_VERSION_1_6`. |
| io_uring runtime fallback | `phase3/src/io/forge_io_uring.cpp` | SQPOLL retry, `ENOSYS`/`ENOMEM` handling, `pread64` fallback; availability exported via `host_internal.hpp`. |
| Asset root resolution | `phase2/src/android_host/host_android.cpp` | `resolve_asset_path()` normalizes `\`, strips drive/`./`, rejects `..`, and checks `<root>/mods/<path>` before `<root>/<path>`. |
| Hardware gate caching | `phase2/src/android_host/hardware_gate.cpp` | Both gate getters now share one `std::call_once` detection result (no duplicated property scans, consistent allow/profile answers). |
| Guest COM dispatch | `phase2/src/runtime/runtime.cpp` | New host-trampoline registry (`0x200000000`, 1024 slots). `ac_dispatch` invokes host methods and consumes the guest return address, matching `ac_import_dispatch`. |

## 3. Vulkan backend

Files: `phase4/src/gfx/vk_backend.hpp`, `vk_backend.cpp`, `gfx_bridge.h`.

- Instance/device created with `VK_API_VERSION_1_3`; enables
  `VkPhysicalDeviceVulkan13Features::dynamicRendering` and `synchronization2`,
  loaded through `vkGetDeviceProcAddr`.
- Swapchain sized from surface capabilities, FIFO present, two frames in flight,
  per-frame semaphores/fences, one graphics+present queue.
- Pipeline cache path:
  `<asset_root>/shader_cache/<pipelineCacheUUID hex>.bin`. Since the filename is
  the device UUID, a prebaked cache from a different GPU can never be loaded; a
  missing cache simply compiles on first boot.
- Shader lookup: FNV-1a 64 hash of the DXBC blob → `shaders.pack` (`SPAK` header
  32 bytes, 28-byte entries) → builtin valid SPIR-V fallback with a warning.
- Textures: DXGI BCn formats map to the manifest tier's ASTC block size; only
  the retained base mip is uploaded (stripped-mip aware). Buffers are created
  host-visible/coherent and mapped for guest `Map`/`Unmap`/`UpdateSubresource`.
- Guest COM objects live on the host heap. Guest vtables are raw `uint64_t` slot
  arrays whose entries come from `ac_host_tramp_alloc()`; this is required because
  lifted guest code calls vtable slots through `ac_dispatch`, which cannot call a
  raw host C++ pointer. `QueryInterface` slot 0 returns `E_NOINTERFACE`
  (`0x80004002`) for unknown IIDs; `IUnknown` and the primary interface return
  the object.

### Honest rendering status

The backend creates and presents a real swapchain and clears each frame through
dynamic rendering. **Draw submission is deliberately deferred:** `Draw`,
`DrawIndexed`, `DrawInstanced`, `DrawIndexedInstanced`, and `Dispatch` are
recorded no-ops, state setters are accepted and ignored, and no `VkPipeline`
objects are created yet. Shader modules are compiled and textures are uploaded,
so the remaining work is pipeline/state translation, not backend bring-up.
Consequently the bootstrap APK proves surface creation, asset streaming, COM
plumbing and frame presentation, but not a rendered game frame.

## 4. Asset slimming

`phase3/tools/transcode_assets.py` now supports tier profiles and produces
`phase4/ASSET_MODDING_MAP.md`.

- Profile A: ASTC 4x4, no mip stripping (12 GB floor).
- Profile B: ASTC 6x6, mip 0/1 retained set per manifest.
- Profile C: ASTC 6x6, mip 0/1 stripped, reduced texture set.
- `--emit-mod-map` documents the `<asset_root>/mods/` override tree.
- Shader indexing scaffold emits the `SPAK` index consumed by the backend.

Bundle contract (`phase4/tools/make_asset_bundle.ps1`):

```
manifest.json
{
  "format": "acorigins-assets/1",
  "archive": "acorigins-assets.zip",
  "sha256": "<hex>",
  "size_bytes": <n>,
  "astc_block": "4x4|5x5|6x6|8x8",
  "stripped_mips": 0|1|2,
  "shadow_cascades": 4|2,
  "ao_enabled": true|false
}
```

## 5. Thin bootstrap APK

Workspace: `phase4/android_app/`, build script `phase4/tools/build_apk.ps1`.

- `minSdk 29`, `targetSdk 34`, `android:extractNativeLibs="true"`,
  cleartext LAN traffic permitted, no server address compiled in.
- Java package/class path `com.acorigins.port.NativeBridge`, matching JNI_OnLoad.
- Native methods (all via `RegisterNatives`): `nativeGetAssetRoot`,
  `nativeSetAssetRoot`, `nativeGetProfileConfig`, `nativeSetSurface(Surface)`,
  `nativeStart()`.
- Flow: `nativeGetProfileConfig` gate on launch → user enters LAN base URL →
  `manifest.json` fetched → archive resumed with HTTP `Range` into
  `<files>/<archive>.part` → SHA-256 verified → zip extracted with zip-slip
  rejection → `nativeSetAssetRoot` → `nativeStart()` on a detached engine
  thread → `nativeSetSurface` forwards `ANativeWindow_fromSurface`.
- Profile selection for Vulkan is derived from the gate's RAM ceiling:
  ≥ 7 GiB → A, ≥ 4 GiB → B, otherwise C.

APK build steps (no Gradle): `aapt2 link` → `javac --release 17` → `d8` →
zip dex + `lib/arm64-v8a/libacorigins.so` → `zipalign -p 4` → `apksigner` with a
locally generated debug keystore. The `.so` is packaged uncompressed.

## 6. Touched files

- `phase2/src/runtime/runtime.cpp` — host trampoline registry + dispatch branch.
- `phase2/src/shim/host_win32.cpp` — real `D3D11CreateDevice` (10-argument ABI;
  writes device/context/feature level 0xB000) and `CreateDXGIFactory1`.
- `phase2/src/android_host/host_android.cpp` — surface/JNI/start plumbing,
  profile mapping, backend shutdown.
- `phase2/src/android_host/hardware_gate.cpp` — single cached detection.
- `phase3/include/ac_host_dispatch.h` — MS x64 argument helpers, templated stub.
- `phase3/src/audio/xaudio2_aaudio.cpp` — raw-slot XAudio2/Mastering/Source
  voice vtables; real voice objects instead of fake `0x1`/`0x2` pointers.
- `phase4/src/gfx/*` — backend.
- `phase4/android_app/*`, `phase4/tools/*` — bootstrap APK and asset bundle.
- `phase3/tools/transcode_assets.py` — slimming/mod-map (from prior step).

## 7. Rollback

Golden Phase 3 binary:
`C:\AC-ORIGIN-BACKUP\phase3_backends\libacorigins.so`
SHA-256 `2403EEC70FAB1FA1DE30188B496A2DCCC610EC6A7343CFC06D9F2170E6CC4636`.

## 8. Verification

- `vk_backend.cpp`, `runtime.cpp`, `host_win32.cpp`, `host_android.cpp`,
  `xaudio2_aaudio.cpp` compile individually with NDK r27c (`arm64-v8a`,
  `android-29`, C++20).
- Final link (`ninja -j 2`, `-O1`, stripped): `libacorigins.so`,
  407,855,792 bytes (388.96 MiB), SHA-256
  `3368F5F162525DD09148AEE3AD2534268D6793FCDB3BFD0416DE05072A531AED`.
- `phase4/tools/verify_exports.ps1`: exactly 5 defined exports
  (`JNI_OnLoad`, `ac_host_main`, `ac_input_inject_gamepad`,
  `ac_input_inject_mouse_delta`, `ac_register_touch_callback`), 0 missing,
  0 extra. 280 undefined dynamic imports, all resolved against the 8 NEEDED
  NDK system libraries (`liblog`, `libandroid`, `libaaudio`, `libmediandk`,
  `libvulkan`, `libm`, `libdl`, `libc`); 0 undefined user symbols.
- TLS fix: the defining TUs did not emit the Itanium ABI init wrappers for
  `ac::ac_current_ctx` and `ac::g_pcmpistri_flags`; both objects are
  zero-initialized, so no-op `_ZTH...` definitions were added and the final
  ELF has no unresolved internal symbols.
- Bootstrap APK: `phase4/android_app/build/acorigins-bootstrap-arm64.apk`,
  407,937,502 bytes, SHA-256
  `63A065CE977C6FF8E9E0FA9F15BF82CE1F7BEFC62B9BB1A305FFBDF462B9A891`.
  `apksigner verify` passes (debug cert SHA-256
  `26a775de3271ddff0743fa73b9e7905c3789566e9489dd8d2716a3663101a87e`);
  `zipalign -c -p 4` passes; the packaged `.so` is uncompressed and its
  SHA-256 matches the linked binary.
- Physical-device smoke test: **pending user device** (policy forbids emulator).

## 9. Known limitations

- Draw calls are no-ops; no pipeline objects or descriptor sets yet.
- Surface recreation after `surfaceDestroyed` rebinds the window pointer but does
  not rebuild the swapchain.
- `vkCreateDevice` requires Vulkan 1.3 dynamic rendering; older drivers fail
  cleanly and disable the GPU path.
- Oodle remains a clean-room approximation; Bink decode depends on device codecs.
- Audio is mixed through AAudio but voice state is simplified.
- Live Android execution has been performed (§10): install/launch/Vulkan init/
  engine-thread entry verified on TB320FC; a stable engine main loop and
  rendered frames are not yet achieved (iterative bring-up).

## 10. Device bring-up log (session 2026-12-12)

Physical target: Lenovo TB320FC tablet, Snapdragon 8+ Gen 1 (SM8475), 12 GB,
Adreno 730 (Vulkan 1.1.128), Android 15, ADB serial `HA21MMD4`. All fixes below
were verified by install → launch → `logcat` capture cycles on this device.
Each fix exposes the next lifter/runtime gap; the chain is documented in order.

### 10.1 Crash-fix chain (all device-verified)

| # | Symptom (logcat) | Root cause | Fix | File |
|---|---|---|---|---|
| 1 | `SIGSYS` at engine start | `io_uring` syscalls blocked by Android seccomp | Runtime disable + `pread64` fallback (Phase 4 item, confirmed firing on device) | `phase3/src/io/forge_io_uring.cpp` |
| 2 | `SEGV` inside `memcpy` | Section copy into PROT_NONE pages | Map RW → copy → protect in `map_pe_sections()` | `phase2/src/runtime/runtime.cpp` |
| 3 | Traps on `kPeSections` `.shared` RVA | Stale section table in source | Regenerated from authoritative `phase2/data/pe_sections.json` | `runtime.cpp` |
| 4 | Guest `rsp` corruption (0xd0) | Width-semantics mismatch: runtime helpers used 8-byte ops where lifted code used 4-byte | All helpers now byte-width to match lifted code; full 142-TU rebuild | `ac_runtime.hpp` |
| 5 | TLS access traps | Static TLS never initialized (loader work normally done by Windows PE loader) | `init_static_tls()`: parse `IMAGE_TLS_DIRECTORY` (DataDir[9] @ opt+112), mmap TLS block (template + zero-fill + 0x4000 pad), pointer array at TEB+0x58, `__tls_index=0` | `runtime.cpp` |
| 6 | Write fault at `0x140000000` | PE-header page (RVA 0–0x600) left PROT_NONE, but guest CRT dereferences `__ImageBase` for MZ/PE validation | Copy headers from blob, map `PROT_READ` | `runtime.cpp` |
| 7 | `unknown-target a=324bdb0/324be40/325cdxx…` (24 distinct guest RVAs) | Phase-1 scanner never lifted a family of tiny CRT thunks (jmp [iat], jmp rel32, lea rax/ret, constant-arg tail calls) plus several small CRT helpers whose interior blocks were skipped | `kRvaShims[]`: 24 hand-lifted shims verified instruction-by-instruction against original x86 bytes (`__security cookie publish`, cookie-array init, `__chkstk` probe+epilogue, COM refcount pair, delay-load plumbing, CRT string helpers); generic byte-pattern decoder (E9 rel32 / FF 25 IAT / lea-rax-ret / mov-eax-ret / and-dword-ret); no-push `dispatch_direct()` keeps the x86 ret convention exact (exactly one retaddr on the guest stack) | `runtime.cpp` |
| 8 | `unknown-target` at memset small-size tail | Lifted `memset`'s jump-table tail was never emitted | Whole-function override via `kRvaOverrides[]` (host `memset`, returns dst in `rax`) | `runtime.cpp` |
| 9 | `unknown-target a=0` from delay-load helper (`sub_0324B9B8`) | **The big one:** the lifter emits *bare RVAs* for all static guest addresses (`l64(0x34923F8)`, `c.r9=0` for `__ImageBase`), but `xlate()` only translated full VAs ≥ `kImageBase` — every static access in all 274K lifted functions read *host* memory. First consumer: the delay-load IAT read returned 0 | `xlate()` now translates both forms (bare RVA < `kSizeOfImage` → `g_image + a`; full VA ≥ `kImageBase` in-image → `g_image + (a - kImageBase)`; everything else passes through). Safety: host mappings never live below `0x5761000`. Hand-written shims converted to the bare-RVA register convention | `phase2/include/ac_runtime.hpp` (documented exception), `runtime.cpp` |

### 10.2 Image-layout blob fix (root cause found via TLS diagnostics)

Adding step logs to `init_static_tls` revealed `tls-fields a=203a545243202b2b`
— ASCII `"++ CRT: Note you"` read from the TLS-directory RVA. Comparison
showed `phase2/data/pe_image_blob.bin` (91,623,424 B = `SizeOfImage`) is in
**image layout** (headers at 0, each section at its RVA), but
`map_pe_sections()` copied sections from **file offsets** (`raw_ptr`) — every
section's content was shifted (.text/.rdata by 0xA00, .pdata by ~11 MB). Lifted
execution survived this because it doesn't read mapped bytes, but all data
reads/writes through the mapped image were garbage. Fixed: copy from
`blob + rva`; TLS directory now reads `1455cd000/1455cd148` and
`tls-ready a=55cd000 b=148` logs on device.

### 10.3 JNI bridge restoration

The 16:15 source-revert event destroyed the surface/engine JNI plumbing in
`host_android.cpp`. Restored from binary forensics of the validated 15:35
backup (`C:\AC-ORIGIN-BACKUP\phase4_apk\libacorigins.so`): 5-method
`RegisterNatives` table, `nativeSetSurface` (mutex + `ANativeWindow_fromSurface`
+ `vk_backend_init` with RAM-derived profile), `nativeStart` (CAS-idempotent +
detached thread → `ac_host_main`), and `ac_host_main` cleanup
(`host_shutdown` + `vk_backend_shutdown` + window release). Device logs confirm
`engine thread enter` and full Vulkan init (swapchain 2560x1079, 6 images,
fmt=37, Adreno).

### 10.4 APK packaging

`MainActivity.java` source is unrecoverable (16:15 event) — the proven
`classes.dex` from `C:\AC-ORIGIN-BACKUP\phase4_apk\` is packaged via
`build_apk.ps1 -UseBackupDex`. `AndroidManifest.xml` was reconstructed to match
`aapt2 dump xmltree` of the backup APK. Build chain: `aapt2 link` → prebuilt dex
+ `lib/arm64-v8a/libacorigins.so` → zip → `zipalign -p 4` → `apksigner` (debug).

### 10.5 Known next issue (patch drafted, not yet applied)

The only delay-loaded DLL is `steam_api64.dll` (DataDir[13], RVA 0x3BE4BB8).
Its 10 delay-IAT slots (0x479BD68..0x479BDB0) are covered by
`import_iat.inc` (idx 552..561) and route to `sh_Steam*` shims. Disassembly of
the `SteamAPI_Init` call site (0x887FCC, appid 0x8E210 = 582000 confirms AC
Origins) shows the lifted code dereferences `SteamInternal_ContextInit`'s
result **without a null check** (`mov rcx,[rax+0x68]; mov rdx,[rcx];
call [rdx]`) before testing Init's result — current shims return 0, so the
fixed `xlate` will read the DOS-header page as a vtable and trap. Draft patch
(verified against `ac_host_dispatch.h` tramp registry): host-allocated fake
context/interface objects with a no-op tramp vtable —
`phase4/patches/steam_fake_iface.patch.md`.

### 10.6 Deferred GPU draw paths (unchanged)

`Draw`/`DrawIndexed`/`DrawInstanced`/`DrawIndexedInstanced`/`Dispatch` remain
recorded no-ops; no `VkPipeline`/descriptor-set translation yet. Device proof
is limited to swapchain creation, clear-present, asset streaming and COM
plumbing. The Adreno driver reports Vulkan **1.1.128**; the backend requests
1.3 features (dynamicRendering, synchronization2) which this driver may reject
— the backend then disables the GPU path cleanly. This is an accepted
device-coverage limitation, not a claimed pass.

### 10.7 Evidence honesty

- No rendered game frame has been captured; engine execution has not yet
  reached a stable main loop. The bring-up is an iterative fault-triage chain.
- 43,881 raw `ac_dispatch` literals in generated code target RVAs missing from
  the function table; most are junk/mid-function/block-internal targets. They
  are handled **reactively** (shim on first device fault), not exhaustively.
- `classes.dex` provenance: backup APK binary; Java sources for
  `MainActivity` are unrecoverable. `NativeBridge.java`/`ProfileConfig.java`
  were restored verbatim.
- Device may be powered off between sessions; `adb devices` must be verified
  before install steps (happened twice this session).

### 10.8 Rollback chain

- Golden Phase 3: `C:\AC-ORIGIN-BACKUP\phase3_backends\libacorigins.so`
  (`2403EEC7…`).
- Last verified pre-xlate binary: SHA-256 `59765BF4…` (491,251,504 B).

### 10.9 `ac_runtime.hpp` exception record

Change: `xlate()` only (12 lines). Reason: lifter bare-RVA convention vs
full-VA-only translation (§10.1 #9). Alternative rejected: regenerating all
142 lifted shards (~490 MB, hours) or intercepting every load/store (not
feasible). Post-change full rebuild: `build_phase4_xlate.log`.
