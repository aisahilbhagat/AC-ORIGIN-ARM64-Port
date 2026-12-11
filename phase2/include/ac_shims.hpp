// Phase 2 host shim ABI: typed Win32/CRT/graphics import dispatch.
#pragma once
#include "ac_runtime.hpp"

namespace acshim {

enum class Profile { A, B, C };

Profile profile();
void host_init();
void host_shutdown();
void host_pump();

uint32_t last_error();
void set_last_error(uint32_t e);

void* guest_alloc(uint64_t size);
void guest_free(void* p);
void* guest_realloc(void* p, uint64_t size);

// Ported Win32-visible status codes.
constexpr uint32_t kErrorSuccess = 0;
constexpr uint32_t kErrorFileNotFound = 2;
constexpr uint32_t kErrorPathNotFound = 3;
constexpr uint32_t kErrorAccessDenied = 5;
constexpr uint32_t kErrorInvalidHandle = 6;
constexpr uint32_t kErrorNotEnoughMemory = 8;
constexpr uint32_t kErrorInvalidParameter = 87;
constexpr uint32_t kErrorCallNotImplemented = 120;
constexpr uint32_t kErrorInsufficientBuffer = 122;
constexpr uint32_t kErrorDeviceNotConnected = 1167;
constexpr uint32_t kWaitObject0 = 0;
constexpr uint32_t kWaitTimeout = 0x102;
constexpr uint32_t kWaitFailed = 0xFFFFFFFFu;
constexpr uint64_t kInvalidHandleValue = ~0ull;

// ------------------------------------------------------------- dispatch
// The generated import wrappers extract up to eight positional argument
// slots (four register slots, four stack slots) into raw 64-bit form and
// invoke this dispatcher with the import index.
uint64_t dispatch(CPUContext& c, uint32_t sym, uint32_t nargs, uint64_t* a);

// ------------------------------------------------------------- input bridge
// Used by both USER32/DINPUT8/XINPUT shims and the host profile gate.
struct InputState {
    float lx, ly, rx, ry, lt, rt;
    uint32_t buttons;      // XINPUT_GAMEPAD_* bit mask
    uint8_t keys[256];
    int32_t mouse_x, mouse_y, mouse_dx, mouse_dy;
    uint32_t mouse_buttons;
    uint8_t connected;
};
const InputState& input_state();
void input_pump();
bool raw_input_available();

// Set by the generated acimp_NNNN wrappers on return.
void finish_import(CPUContext& c, uint64_t ret, uint32_t float_kind);
// float_kind: 0 = integer/pointer in RAX, 1 = float in XMM0, 2 = double in XMM0

// Exposed for host integration/tests.
void* guest_to_host(uint64_t addr);
uint64_t host_to_guest_ptr(void* p);

// ------------------------------------------------------------- external asset root
// Path to external assets (.forge, ASTC textures, video files) on Android storage.
// Defaults to /sdcard/Android/data/com.acorigins.port/files/
void set_asset_root(const char* path);
const char* asset_root();

} // namespace acshim
