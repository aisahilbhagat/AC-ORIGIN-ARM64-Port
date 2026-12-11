// ACOrigins Phase 2.5 — Stable C ABI Input Bridge for Android (NDK r27+)
// This header defines the *only* exported C ABI entry points for the engine's
// XInput / RawInput / Touch integration. No C++, no virtual joysticks, no HUD.

#pragma once

#include <cstdint>

#ifdef __cplusplus
extern "C" {
#endif

// Export macro for default visibility on Android shared libraries.
#if defined(__GNUC__) || defined(__clang__)
#define AC_EXPORT __attribute__((visibility("default")))
#else
#define AC_EXPORT
#endif

// Forward-declare NDK AInputEvent (from <android/input.h>).
struct AInputEvent;

// ---------------------------------------------------------------------
// XInput-compatible gamepad state (mirrors XINPUT_GAMEPAD layout)
// All values are normalised: sticks [-1,1], triggers [0,1], buttons bitmask.
struct AcGamepadState {
    uint32_t buttons;    // XINPUT_GAMEPAD_* bitmask
    uint8_t  lt;         // Left trigger  [0, 255]
    uint8_t  rt;         // Right trigger [0, 255]
    int16_t  lx;         // Left  stick X [-32768, 32767]
    int16_t  ly;         // Left  stick Y [-32768, 32767]
    int16_t  rx;         // Right stick X [-32768, 32767]
    int16_t  ry;         // Right stick Y [-32768, 32767]
    uint64_t timestamp_ns; // Monotonic timestamp for frame sync
};

// Touch callback type — receives raw NDK AInputEvent for AMOTION_EVENT_* handling.
typedef void (*AcTouchCallback)(const AInputEvent* event, void* user_data);

// ---------------------------------------------------------------------
// Thread-safe C ABI entry points (call from any thread; internally lock-free
// or guarded by atomic state used by the engine's input pump).

// Merge a virtual / overlaid gamepad frame into the engine's XInput snapshot.
// Intended for: virtual on-screen joystick overlays, remote play, test automation.
AC_EXPORT void ac_input_inject_gamepad(const AcGamepadState* state) noexcept;

// Feed relative mouse deltas (dx, dy) + button mask into the Win32 RawInput queue.
// dx/dy are signed, unaccelerated mickeys; buttons = Win32 RI_MOUSE_* flags.
AC_EXPORT void ac_input_inject_mouse_delta(float dx, float dy, uint32_t buttons) noexcept;

// Register a touch-screen callback. If cb == nullptr, touch events are dropped.
// The callback is invoked on the engine's input pump thread (same thread as
// ac_host_main / ac_run). user_data is passed through uninterpreted.
AC_EXPORT void ac_register_touch_callback(AcTouchCallback cb, void* user_data) noexcept;

// Poll the AInputQueue for new events (call once per frame from engine pump).
AC_EXPORT void ac_input_poll() noexcept;

#ifdef __cplusplus
}
#endif
