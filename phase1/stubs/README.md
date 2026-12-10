# Phase 1 online/platform and vendor no-op stubs

Generated from the actual IAT of `ACOrigins.exe` and its co-located
runtime modules. These are ABI-opaque
placeholders intended to make the imported surface explicit and linkable;
they are not behavioral reimplementations. Each symbol returns 0 and does
nothing. Replace signatures and semantics in Phase 2/3.

## Modules

- `GFSDK_Aftermath_Lib.x64.dll` (VENDOR_EXTENSIONS): 6 symbols (6 C, 0 C++ mangled) -> `vendor_extensions/GFSDK_Aftermath_Lib_x64.hpp`
- `IPHLPAPI.DLL` (ONLINE_AND_PLATFORM): 4 symbols (4 C, 0 C++ mangled) -> `online_and_platform/IPHLPAPI.hpp`
- `Tobii.GameIntegration.dll` (VENDOR_EXTENSIONS): 14 symbols (13 C, 1 C++ mangled) -> `vendor_extensions/Tobii_GameIntegration.hpp`
- `WS2_32.dll` (ONLINE_AND_PLATFORM): 43 symbols (43 C, 0 C++ mangled) -> `online_and_platform/WS2_32.hpp`
- `steam_api64.dll` (ONLINE_AND_PLATFORM): 10 symbols (10 C, 0 C++ mangled) -> `online_and_platform/steam_api64.hpp`
- `uplay_r1_loader64.dll` (ONLINE_AND_PLATFORM): 45 symbols (45 C, 0 C++ mangled) -> `online_and_platform/uplay_r1_loader64.hpp`

## Build

Compile each `.cpp` as C++20 and link the resulting objects, or build the
provided CMake target. For DLL replacement, use the generated `.def` files;
the Tobii C++ constructor is exported through a `.def` alias because its
decorated name cannot be written as a C identifier.

## Important ABI caveat

The opaque `(uintptr_t, ...)` signatures are link-compatible on x86-64 for
integer/pointer arguments, but not for floating-point/vector arguments or
by-value structs. Phase 2 must recover exact prototypes from call sites and
RTTI before these stubs are used in anger.
