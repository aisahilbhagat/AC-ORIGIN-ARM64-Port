// Phase 2.5 — NDK Input Bridge for Android (API 29+)
// Routes:
//   - Gamepad / DPad / Joystick -> XInput snapshot (slot 0 physical, slot 1 virtual)
//   - Keyboard -> Win32 VK key buffer
//   - Mouse / Trackpad / Stylus -> RawInput relative delta & button buffer
//   - Touchscreen -> ac_register_touch_callback hook (dropped when nullptr)

#include "ac_input_bridge.h"
#include "ac_runtime.hpp"
#include "ac_shims.hpp"
#include <android/input.h>
#include <android/log.h>
#include <android/native_activity.h>
#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstring>
#include <mutex>

namespace acshim {

// ---------------------------------------------------------------------
// Internal XInput / RawInput state (mirrors engine's expectations)
struct InternalInputState {
    // XInput gamepad state (slot 0 = physical, slot 1 = virtual overlay)
    struct {
        uint32_t buttons = 0;
        uint8_t lt = 0, rt = 0;
        int16_t lx = 0, ly = 0, rx = 0, ry = 0;
        bool connected = false;
    } gamepad[2];

    // RawInput mouse state
    int64_t mouse_x = 0, mouse_y = 0;
    int64_t mouse_dx = 0, mouse_dy = 0;
    uint32_t mouse_buttons = 0;

    // Keyboard state (256 VK codes)
    uint8_t keys[256] = {};
};

static InternalInputState g_input{};
static std::atomic<AcTouchCallback> g_touch_cb{nullptr};
static void* g_touch_user_data = nullptr;
static std::mutex g_input_mutex;

// Global AInputQueue pointer attached by host activity
static AInputQueue* g_input_queue = nullptr;

// ---------------------------------------------------------------------
// Helpers
static inline int16_t norm_axis_to_i16(float v) {
    if (std::fabs(v) < 0.08f) return 0; // deadzone
    v = std::clamp(v, -1.0f, 1.0f);
    return static_cast<int16_t>(v >= 0.0f ? v * 32767.0f : v * 32768.0f);
}

static inline uint8_t norm_trigger_to_u8(float v) {
    if (v < 0.02f) return 0;
    v = std::clamp(v, 0.0f, 1.0f);
    return static_cast<uint8_t>(v * 255.0f + 0.5f);
}

static inline float pick_dominant_stick(int16_t phys, int16_t virt) {
    float p = phys >= 0 ? (phys / 32767.0f) : (phys / 32768.0f);
    float v = virt >= 0 ? (virt / 32767.0f) : (virt / 32768.0f);
    return (std::fabs(v) > std::fabs(p)) ? v : p;
}

// Button/axis mapping from Android keycodes to XINPUT_GAMEPAD_*
static uint32_t android_key_to_xinput(int32_t keycode) {
    switch (keycode) {
        case AKEYCODE_BUTTON_A:      return 0x1000; // XINPUT_GAMEPAD_A
        case AKEYCODE_BUTTON_B:      return 0x2000; // XINPUT_GAMEPAD_B
        case AKEYCODE_BUTTON_X:      return 0x4000; // XINPUT_GAMEPAD_X
        case AKEYCODE_BUTTON_Y:      return 0x8000; // XINPUT_GAMEPAD_Y
        case AKEYCODE_BUTTON_L1:     return 0x0100; // XINPUT_GAMEPAD_LEFT_SHOULDER
        case AKEYCODE_BUTTON_R1:     return 0x0200; // XINPUT_GAMEPAD_RIGHT_SHOULDER
        case AKEYCODE_BUTTON_L2:     return 0x0400; // Digital L2 fallback
        case AKEYCODE_BUTTON_R2:     return 0x0800; // Digital R2 fallback
        case AKEYCODE_BUTTON_SELECT: return 0x0020; // XINPUT_GAMEPAD_BACK
        case AKEYCODE_BUTTON_START:  return 0x0010; // XINPUT_GAMEPAD_START
        case AKEYCODE_BUTTON_THUMBL: return 0x0040; // XINPUT_GAMEPAD_LEFT_THUMB
        case AKEYCODE_BUTTON_THUMBR: return 0x0080; // XINPUT_GAMEPAD_RIGHT_THUMB
        case AKEYCODE_DPAD_UP:       return 0x0001; // XINPUT_GAMEPAD_DPAD_UP
        case AKEYCODE_DPAD_DOWN:     return 0x0002; // XINPUT_GAMEPAD_DPAD_DOWN
        case AKEYCODE_DPAD_LEFT:     return 0x0004; // XINPUT_GAMEPAD_DPAD_LEFT
        case AKEYCODE_DPAD_RIGHT:    return 0x0008; // XINPUT_GAMEPAD_DPAD_RIGHT
        default:                     return 0;
    }
}

// Android keycode -> Win32 VK
static uint8_t android_key_to_vk(int32_t keycode) {
    switch (keycode) {
        case AKEYCODE_ESCAPE:      return 0x1B;
        case AKEYCODE_TAB:         return 0x09;
        case AKEYCODE_ENTER:       return 0x0D;
        case AKEYCODE_SPACE:       return 0x20;
        case AKEYCODE_SHIFT_LEFT:  return 0x10;
        case AKEYCODE_SHIFT_RIGHT: return 0x10;
        case AKEYCODE_CTRL_LEFT:   return 0x11;
        case AKEYCODE_CTRL_RIGHT:  return 0x11;
        case AKEYCODE_ALT_LEFT:    return 0x12;
        case AKEYCODE_ALT_RIGHT:   return 0x12;
        case AKEYCODE_DPAD_UP:     return 0x26;
        case AKEYCODE_DPAD_DOWN:   return 0x28;
        case AKEYCODE_DPAD_LEFT:   return 0x25;
        case AKEYCODE_DPAD_RIGHT:  return 0x27;
        case AKEYCODE_F1:          return 0x70;
        case AKEYCODE_F2:          return 0x71;
        case AKEYCODE_F3:          return 0x72;
        case AKEYCODE_F4:          return 0x73;
        case AKEYCODE_A: return 'A'; case AKEYCODE_B: return 'B'; case AKEYCODE_C: return 'C';
        case AKEYCODE_D: return 'D'; case AKEYCODE_E: return 'E'; case AKEYCODE_F: return 'F';
        case AKEYCODE_G: return 'G'; case AKEYCODE_H: return 'H'; case AKEYCODE_I: return 'I';
        case AKEYCODE_J: return 'J'; case AKEYCODE_K: return 'K'; case AKEYCODE_L: return 'L';
        case AKEYCODE_M: return 'M'; case AKEYCODE_N: return 'N'; case AKEYCODE_O: return 'O';
        case AKEYCODE_P: return 'P'; case AKEYCODE_Q: return 'Q'; case AKEYCODE_R: return 'R';
        case AKEYCODE_S: return 'S'; case AKEYCODE_T: return 'T'; case AKEYCODE_U: return 'U';
        case AKEYCODE_V: return 'V'; case AKEYCODE_W: return 'W'; case AKEYCODE_X: return 'X';
        case AKEYCODE_Y: return 'Y'; case AKEYCODE_Z: return 'Z';
        case AKEYCODE_1: return '1'; case AKEYCODE_2: return '2'; case AKEYCODE_3: return '3';
        case AKEYCODE_4: return '4'; case AKEYCODE_5: return '5'; case AKEYCODE_6: return '6';
        case AKEYCODE_7: return '7'; case AKEYCODE_8: return '8'; case AKEYCODE_9: return '9';
        case AKEYCODE_0: return '0';
        default: return static_cast<uint8_t>(keycode & 0xFF);
    }
}

// ---------------------------------------------------------------------
// Event dispatcher invoked from poll_input_queue()
static int32_t on_input_event(AInputQueue* queue, AInputEvent* event, void* user_data) {
    (void)queue;
    (void)user_data;
    int32_t type = AInputEvent_getType(event);
    int32_t source = AInputEvent_getSource(event);

    // 1. Touchscreen events -> optional extension callback or drop
    if (type == AINPUT_EVENT_TYPE_MOTION && (source & AINPUT_SOURCE_TOUCHSCREEN)) {
        AcTouchCallback cb = g_touch_cb.load(std::memory_order_acquire);
        if (cb) {
            cb(event, g_touch_user_data);
        }
        return 1; // consumed (never leaked to mouse emulation)
    }

    // 2. Gamepad / Joystick analog axes & HAT D-pad
    if (type == AINPUT_EVENT_TYPE_MOTION &&
        (source & (AINPUT_SOURCE_JOYSTICK | AINPUT_SOURCE_GAMEPAD))) {
        float lx = AMotionEvent_getAxisValue(event, AMOTION_EVENT_AXIS_X, 0);
        float ly = -AMotionEvent_getAxisValue(event, AMOTION_EVENT_AXIS_Y, 0);
        float rx = AMotionEvent_getAxisValue(event, AMOTION_EVENT_AXIS_Z, 0);
        float ry = -AMotionEvent_getAxisValue(event, AMOTION_EVENT_AXIS_RZ, 0);

        float lt = std::max(
            AMotionEvent_getAxisValue(event, AMOTION_EVENT_AXIS_LTRIGGER, 0),
            AMotionEvent_getAxisValue(event, AMOTION_EVENT_AXIS_BRAKE, 0));
        float rt = std::max(
            AMotionEvent_getAxisValue(event, AMOTION_EVENT_AXIS_RTRIGGER, 0),
            AMotionEvent_getAxisValue(event, AMOTION_EVENT_AXIS_GAS, 0));

        float hat_x = AMotionEvent_getAxisValue(event, AMOTION_EVENT_AXIS_HAT_X, 0);
        float hat_y = AMotionEvent_getAxisValue(event, AMOTION_EVENT_AXIS_HAT_Y, 0);

        std::lock_guard<std::mutex> lk(g_input_mutex);
        g_input.gamepad[0].lx = norm_axis_to_i16(lx);
        g_input.gamepad[0].ly = norm_axis_to_i16(ly);
        g_input.gamepad[0].rx = norm_axis_to_i16(rx);
        g_input.gamepad[0].ry = norm_axis_to_i16(ry);
        g_input.gamepad[0].lt = norm_trigger_to_u8(lt);
        g_input.gamepad[0].rt = norm_trigger_to_u8(rt);

        constexpr uint32_t kDpadMask = 0x000Fu;
        g_input.gamepad[0].buttons &= ~kDpadMask;
        if (hat_y < -0.5f) g_input.gamepad[0].buttons |= 0x0001u;
        if (hat_y >  0.5f) g_input.gamepad[0].buttons |= 0x0002u;
        if (hat_x < -0.5f) g_input.gamepad[0].buttons |= 0x0004u;
        if (hat_x >  0.5f) g_input.gamepad[0].buttons |= 0x0008u;

        g_input.gamepad[0].connected = true;
        return 1;
    }

    // 3. Gamepad / DPad / Joystick buttons
    if (type == AINPUT_EVENT_TYPE_KEY &&
        (source & (AINPUT_SOURCE_GAMEPAD | AINPUT_SOURCE_DPAD | AINPUT_SOURCE_JOYSTICK))) {
        int32_t action = AKeyEvent_getAction(event);
        int32_t keycode = AKeyEvent_getKeyCode(event);
        int32_t flags = AKeyEvent_getFlags(event);
        bool is_down = (action == AKEY_EVENT_ACTION_DOWN);
        bool is_repeat = (flags & AKEY_EVENT_FLAG_LONG_PRESS) != 0;

        uint32_t xinput_bit = android_key_to_xinput(keycode);
        if (xinput_bit) {
            std::lock_guard<std::mutex> lk(g_input_mutex);
            if (is_down && !is_repeat) g_input.gamepad[0].buttons |= xinput_bit;
            else if (!is_down) g_input.gamepad[0].buttons &= ~xinput_bit;
            g_input.gamepad[0].connected = true;
        }
        return 1;
    }

    // 4. Physical Keyboard
    if (type == AINPUT_EVENT_TYPE_KEY && (source & AINPUT_SOURCE_KEYBOARD)) {
        int32_t action = AKeyEvent_getAction(event);
        int32_t keycode = AKeyEvent_getKeyCode(event);
        int32_t flags = AKeyEvent_getFlags(event);
        bool is_down = (action == AKEY_EVENT_ACTION_DOWN);
        bool is_repeat = (flags & AKEY_EVENT_FLAG_LONG_PRESS) != 0;

        uint8_t vk = android_key_to_vk(keycode);
        std::lock_guard<std::mutex> lk(g_input_mutex);
        if (is_down && !is_repeat) g_input.keys[vk] = 1;
        else if (!is_down) g_input.keys[vk] = 0;
        return 1;
    }

    // 5. Mouse / Trackpad / Stylus
    if (type == AINPUT_EVENT_TYPE_MOTION &&
        (source & (AINPUT_SOURCE_MOUSE | AINPUT_SOURCE_STYLUS | AINPUT_SOURCE_TRACKBALL))) {
        int32_t action = AMotionEvent_getAction(event);
        int32_t action_masked = action & AMOTION_EVENT_ACTION_MASK;
        float dx = 0.0f;
        float dy = 0.0f;
        uint32_t buttons = 0;

        if (action_masked == AMOTION_EVENT_ACTION_HOVER_MOVE ||
            action_masked == AMOTION_EVENT_ACTION_MOVE) {
            float cur_x = AMotionEvent_getX(event, 0);
            float cur_y = AMotionEvent_getY(event, 0);
            static float last_x = cur_x;
            static float last_y = cur_y;
            dx = cur_x - last_x;
            dy = cur_y - last_y;
            last_x = cur_x;
            last_y = cur_y;
        } else if (action_masked == AMOTION_EVENT_ACTION_BUTTON_PRESS ||
                   action_masked == AMOTION_EVENT_ACTION_BUTTON_RELEASE) {
            int32_t btn = (action >> 16) & 0xFF;
            if (btn == AMOTION_EVENT_BUTTON_PRIMARY) buttons |= 0x0001u;
            else if (btn == AMOTION_EVENT_BUTTON_SECONDARY) buttons |= 0x0004u;
            else if (btn == AMOTION_EVENT_BUTTON_TERTIARY) buttons |= 0x0010u;
        }

        if (dx != 0.0f || dy != 0.0f || buttons != 0) {
            std::lock_guard<std::mutex> lk(g_input_mutex);
            g_input.mouse_dx += static_cast<int64_t>(dx);
            g_input.mouse_dy += static_cast<int64_t>(dy);
            if (action_masked == AMOTION_EVENT_ACTION_BUTTON_PRESS) {
                g_input.mouse_buttons |= buttons;
            } else if (action_masked == AMOTION_EVENT_ACTION_BUTTON_RELEASE) {
                g_input.mouse_buttons &= ~buttons;
            }
        }
        return 1;
    }

    return 0; // not consumed
}

// ---------------------------------------------------------------------
// API 29-compatible AInputQueue polling loop
static void poll_input_queue() {
    if (!g_input_queue) return;

    AInputEvent* event = nullptr;
    while (AInputQueue_getEvent(g_input_queue, &event) >= 0) {
        if (AInputQueue_preDispatchEvent(g_input_queue, event)) {
            continue;
        }
        int32_t handled = on_input_event(g_input_queue, event, nullptr);
        AInputQueue_finishEvent(g_input_queue, event, handled);
    }
}

// ---------------------------------------------------------------------
// Public C ABI exports (5 exported C symbols)

extern "C" {

AC_EXPORT void ac_input_inject_gamepad(const AcGamepadState* state) noexcept {
    if (!state) return;
    std::lock_guard<std::mutex> lk(g_input_mutex);
    g_input.gamepad[1].buttons = state->buttons;
    g_input.gamepad[1].lt = state->lt;
    g_input.gamepad[1].rt = state->rt;
    g_input.gamepad[1].lx = state->lx;
    g_input.gamepad[1].ly = state->ly;
    g_input.gamepad[1].rx = state->rx;
    g_input.gamepad[1].ry = state->ry;
    g_input.gamepad[1].connected = true;
}

AC_EXPORT void ac_input_inject_mouse_delta(float dx, float dy, uint32_t buttons) noexcept {
    std::lock_guard<std::mutex> lk(g_input_mutex);
    g_input.mouse_dx += static_cast<int64_t>(dx);
    g_input.mouse_dy += static_cast<int64_t>(dy);
    g_input.mouse_buttons = buttons;
}

AC_EXPORT void ac_register_touch_callback(AcTouchCallback cb, void* user_data) noexcept {
    g_touch_cb.store(cb, std::memory_order_release);
    g_touch_user_data = user_data;
}

AC_EXPORT void ac_input_attach_queue(AInputQueue* queue) noexcept {
    g_input_queue = queue;
}

AC_EXPORT void ac_input_poll() noexcept {
    poll_input_queue();
}

} // extern "C"

// ---------------------------------------------------------------------
// Internal C++ linkage functions (matching ac_shims.hpp)

const InternalInputState* ac_input_internal_state() {
    return &g_input;
}

const InputState& input_state() {
    static InputState public_state{};
    std::lock_guard<std::mutex> lk(g_input_mutex);

    public_state.lx = pick_dominant_stick(g_input.gamepad[0].lx, g_input.gamepad[1].lx);
    public_state.ly = pick_dominant_stick(g_input.gamepad[0].ly, g_input.gamepad[1].ly);
    public_state.rx = pick_dominant_stick(g_input.gamepad[0].rx, g_input.gamepad[1].rx);
    public_state.ry = pick_dominant_stick(g_input.gamepad[0].ry, g_input.gamepad[1].ry);

    uint8_t lt_max = std::max(g_input.gamepad[0].lt, g_input.gamepad[1].lt);
    uint8_t rt_max = std::max(g_input.gamepad[0].rt, g_input.gamepad[1].rt);
    public_state.lt = lt_max / 255.0f;
    public_state.rt = rt_max / 255.0f;

    public_state.buttons = g_input.gamepad[0].buttons | g_input.gamepad[1].buttons;
    std::memcpy(public_state.keys, g_input.keys, 256);

    public_state.mouse_x = static_cast<int32_t>(g_input.mouse_x);
    public_state.mouse_y = static_cast<int32_t>(g_input.mouse_y);
    public_state.mouse_dx = static_cast<int32_t>(g_input.mouse_dx);
    public_state.mouse_dy = static_cast<int32_t>(g_input.mouse_dy);
    public_state.mouse_buttons = g_input.mouse_buttons;
    public_state.connected = (g_input.gamepad[0].connected || g_input.gamepad[1].connected) ? 1 : 0;

    return public_state;
}

bool raw_input_available() {
    return g_input_queue != nullptr;
}

} // namespace acshim