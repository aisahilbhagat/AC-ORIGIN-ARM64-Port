// Auto-generated Phase 1 no-op ABI skeletons. Do not edit by hand.
// Module: uplay_r1_loader64.dll
// Bucket: ONLINE_AND_PLATFORM
// ABI note: argument/return types are intentionally opaque. Replace with
// recovered signatures in Phase 2; calling-convention compatibility is x64 SysV/MS-x64.
#ifndef REA_PHASE1_STUB_UPLAY_R1_LOADER64_HPP
#define REA_PHASE1_STUB_UPLAY_R1_LOADER64_HPP

#include <cstdint>

extern "C" {
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493160
std::uintptr_t UPLAY_ACH_EarnAchievement(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493150
std::uintptr_t UPLAY_ACH_GetAchievements(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493158
std::uintptr_t UPLAY_ACH_ReleaseAchievementList(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34930C0
std::uintptr_t UPLAY_FRIENDS_Init(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493210
std::uintptr_t UPLAY_GetLastError(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493200
std::uintptr_t UPLAY_GetNextEvent(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493148
std::uintptr_t UPLAY_GetOverlappedOperationResult(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493140
std::uintptr_t UPLAY_HasOverlappedOperationCompleted(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493110
std::uintptr_t UPLAY_INSTALLER_AreChunksInstalled(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34930C8
std::uintptr_t UPLAY_INSTALLER_Init(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34930D0
std::uintptr_t UPLAY_INSTALLER_UpdateInstallOrder(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493130
std::uintptr_t UPLAY_OPTIONS_Apply(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493188
std::uintptr_t UPLAY_OPTIONS_Close(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493120
std::uintptr_t UPLAY_OPTIONS_Enumerate(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493118
std::uintptr_t UPLAY_OPTIONS_Open(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493180
std::uintptr_t UPLAY_OPTIONS_ReleaseKeyValueList(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493128
std::uintptr_t UPLAY_OPTIONS_Set(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493190
std::uintptr_t UPLAY_OPTIONS_SetInGameState(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34931A0
std::uintptr_t UPLAY_OVERLAY_SetShopUrl(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493198
std::uintptr_t UPLAY_OVERLAY_Show(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34931B0
std::uintptr_t UPLAY_OVERLAY_ShowNotification(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34931A8
std::uintptr_t UPLAY_OVERLAY_ShowShopUrl(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34931B8
std::uintptr_t UPLAY_PARTY_Init(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34930D8
std::uintptr_t UPLAY_PRESENCE_SetPresence(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493218
std::uintptr_t UPLAY_Quit(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34931D0
std::uintptr_t UPLAY_SAVE_Close(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34931C0
std::uintptr_t UPLAY_SAVE_GetSavegames(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34931C8
std::uintptr_t UPLAY_SAVE_Open(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34931D8
std::uintptr_t UPLAY_SAVE_Read(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34931E8
std::uintptr_t UPLAY_SAVE_Remove(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34931E0
std::uintptr_t UPLAY_SAVE_SetName(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493220
std::uintptr_t UPLAY_SAVE_Write(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34931F8
std::uintptr_t UPLAY_Start(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493168
std::uintptr_t UPLAY_USER_GetAccountIdUtf8(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34930E8
std::uintptr_t UPLAY_USER_GetCPUScore(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34930F0
std::uintptr_t UPLAY_USER_GetConsumableItems(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493170
std::uintptr_t UPLAY_USER_GetEmailUtf8(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34930E0
std::uintptr_t UPLAY_USER_GetGPUScore(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493178
std::uintptr_t UPLAY_USER_GetGPUScoreConfidenceLevel(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493108
std::uintptr_t UPLAY_USER_GetNameUtf8(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34930F8
std::uintptr_t UPLAY_USER_GetTicketUtf8(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493100
std::uintptr_t UPLAY_USER_IsInOfflineMode(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493138
std::uintptr_t UPLAY_USER_IsOwned(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x3493208
std::uintptr_t UPLAY_Update(std::uintptr_t = 0, ...) noexcept;
// bucket=ONLINE_AND_PLATFORM subcategory=uplay_platform iat_rva=0x34931F0
std::uintptr_t UPLAY_WIN_RefreshActions(std::uintptr_t = 0, ...) noexcept;
} // extern "C"

#endif // REA_PHASE1_STUB_UPLAY_R1_LOADER64_HPP
