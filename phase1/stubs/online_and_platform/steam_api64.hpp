// Auto-generated Phase 1 no-op ABI skeletons. Do not edit by hand.
// Module: steam_api64.dll
// Bucket: ONLINE_AND_PLATFORM
// ABI note: argument/return types are intentionally opaque. Replace with
// recovered signatures in Phase 2; calling-convention compatibility is x64 SysV/MS-x64.
#ifndef REA_PHASE1_STUB_STEAM_API64_HPP
#define REA_PHASE1_STUB_STEAM_API64_HPP

#include <cstdint>

extern "C" {
// bucket=ONLINE_AND_PLATFORM subcategory=steam_platform iat_rva=0x479BD98
std::uintptr_t SteamAPI_GetHSteamPipe(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=steam_platform iat_rva=0x479BDA0
std::uintptr_t SteamAPI_GetHSteamUser(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=steam_platform iat_rva=0x479BD68
std::uintptr_t SteamAPI_Init(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=steam_platform iat_rva=0x479BD88
std::uintptr_t SteamAPI_RegisterCallback(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=steam_platform iat_rva=0x479BD78
std::uintptr_t SteamAPI_RestartAppIfNecessary(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=steam_platform iat_rva=0x479BD80
std::uintptr_t SteamAPI_RunCallbacks(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=steam_platform iat_rva=0x479BD70
std::uintptr_t SteamAPI_Shutdown(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=steam_platform iat_rva=0x479BD90
std::uintptr_t SteamAPI_UnregisterCallback(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=steam_platform iat_rva=0x479BDA8
std::uintptr_t SteamInternal_ContextInit(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=steam_platform iat_rva=0x479BDB0
std::uintptr_t SteamInternal_CreateInterface(std::uintptr_t = 0, ...) noexcept;
} // extern "C"

#endif // REA_PHASE1_STUB_STEAM_API64_HPP
