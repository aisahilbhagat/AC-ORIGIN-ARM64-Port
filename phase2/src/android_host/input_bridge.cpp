// Phase 2.5 — NDK Input Bridge for Android (API 29+)
// Routes:
//   - Gamepad / DPad / Joystick -> XInput snapshot (slot 0 physical, slot 1 virtual)
//   - Keyboard -> Win32 VK key buffer
//   - Mouse / Trackpad / Stylus -> RawInput relative delta & button buffer
//   - Touchscreen -> ac_register_touch_callback hook (dropped when nullptr)

#include "ac_input_bridge.h"
#include "host_internal.hpp"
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

    // RawInput mouse state (default to 1920x1080 center so cursor isn't pinned at (0,0))
    int64_t mouse_x = 960, mouse_y = 540;
    int64_t mouse_dx = 0, mouse_dy = 0;
    uint32_t mouse_buttons = 0;

    // Keyboard state (256 VK codes; 1 when down -> GetKeyboardState maps to 0x80)
    uint8_t keys[256] = {};

    // postlift199: XInput packet counter (increments ONLY when slot state changes).
    uint32_t xinput_packet = 1;
    uint16_t prev_buttons = 0;
    uint8_t  prev_lt = 0, prev_rt = 0;
    int16_t  prev_lx = 0, prev_ly = 0, prev_rx = 0, prev_ry = 0;

    // postlift199: Pending WM_KEYDOWN / WM_KEYUP messages for PeekMessageA.
    struct WmKeyMsg { uint32_t msg; uint32_t vk; };
    WmKeyMsg wm_q[64] = {};
    uint32_t wm_head = 0, wm_tail = 0;

    // postlift249: Pending RIM_TYPEMOUSE events for PeekMessageA / DispatchMessageA -> 0x0082BFC0.
    struct WmMouseMsg { int32_t dx; int32_t dy; uint16_t btn_flags; };
    WmMouseMsg wm_mouse_q[64] = {};
    uint32_t wm_mouse_head = 0, wm_mouse_tail = 0;
    uint32_t prev_mouse_buttons = 0;

    // postlift251: One-poll latch so sub-frame taps (<212 ms at ~5 FPS) are never lost between polls.
    uint16_t xinput_latched_buttons = 0;
};

static InternalInputState g_input{};
static std::atomic<AcTouchCallback> g_touch_cb{nullptr};
static void* g_touch_user_data = nullptr;
static std::mutex g_input_mutex;

// Global AInputQueue pointer attached by host activity
static AInputQueue* g_input_queue = nullptr;

// ---------------------------------------------------------------------
// Helpers (standard XInput deadzones: L=7849/32767, R=8689/32767, trigger=30/255)
static inline int16_t norm_axis_to_i16(float v, float dz = 0.24f) {
    v = std::clamp(v, -1.0f, 1.0f);
    const float av = std::fabs(v);
    if (av < dz) return 0;
    const float scaled = (av - dz) / (1.0f - dz);
    const float out = (v < 0.0f) ? -scaled : scaled;
    const float lim = out >= 0.0f ? 32767.0f : 32768.0f;
    return static_cast<int16_t>(std::clamp(out * lim, -32768.0f, 32767.0f));
}

static inline uint8_t norm_trigger_to_u8(float v) {
    v = std::clamp(v, 0.0f, 1.0f);
    constexpr float kDz = 30.0f / 255.0f;
    if (v < kDz) return 0;
    const float scaled = (v - kDz) / (1.0f - kDz);
    return static_cast<uint8_t>(std::clamp(scaled * 255.0f + 0.5f, 0.0f, 255.0f));
}

static void bump_xinput_packet_locked() {
    const uint16_t buttons = static_cast<uint16_t>(g_input.gamepad[0].buttons | g_input.gamepad[1].buttons);
    const uint8_t lt = std::max(g_input.gamepad[0].lt, g_input.gamepad[1].lt);
    const uint8_t rt = std::max(g_input.gamepad[0].rt, g_input.gamepad[1].rt);
    const int16_t lx = (std::abs((int)g_input.gamepad[1].lx) > std::abs((int)g_input.gamepad[0].lx)) ? g_input.gamepad[1].lx : g_input.gamepad[0].lx;
    const int16_t ly = (std::abs((int)g_input.gamepad[1].ly) > std::abs((int)g_input.gamepad[0].ly)) ? g_input.gamepad[1].ly : g_input.gamepad[0].ly;
    const int16_t rx = (std::abs((int)g_input.gamepad[1].rx) > std::abs((int)g_input.gamepad[0].rx)) ? g_input.gamepad[1].rx : g_input.gamepad[0].rx;
    const int16_t ry = (std::abs((int)g_input.gamepad[1].ry) > std::abs((int)g_input.gamepad[0].ry)) ? g_input.gamepad[1].ry : g_input.gamepad[0].ry;
    if (buttons != g_input.prev_buttons || lt != g_input.prev_lt || rt != g_input.prev_rt ||
        lx != g_input.prev_lx || ly != g_input.prev_ly || rx != g_input.prev_rx || ry != g_input.prev_ry) {
        g_input.prev_buttons = buttons;
        g_input.prev_lt = lt; g_input.prev_rt = rt;
        g_input.prev_lx = lx; g_input.prev_ly = ly;
        g_input.prev_rx = rx; g_input.prev_ry = ry;
        ++g_input.xinput_packet;
    }
}

static void push_wm_key_locked(uint32_t msg, uint32_t vk) {
    uint32_t next = (g_input.wm_head + 1u) & 63u;
    if (next == g_input.wm_tail) return; // drop oldest-safe if queue full
    g_input.wm_q[g_input.wm_head] = {msg, vk};
    g_input.wm_head = next;
}

static uint16_t mouse_btn_flags_locked(uint32_t cur_btns) {
    const uint32_t prev = g_input.prev_mouse_buttons;
    g_input.prev_mouse_buttons = cur_btns;
    uint16_t bf = 0;
    if ((cur_btns & 0x01u) && !(prev & 0x01u)) bf |= 0x0001u; // RI_MOUSE_LEFT_BUTTON_DOWN
    if (!(cur_btns & 0x01u) && (prev & 0x01u)) bf |= 0x0002u; // RI_MOUSE_LEFT_BUTTON_UP
    if ((cur_btns & 0x04u) && !(prev & 0x04u)) bf |= 0x0004u; // RI_MOUSE_RIGHT_BUTTON_DOWN
    if (!(cur_btns & 0x04u) && (prev & 0x04u)) bf |= 0x0008u; // RI_MOUSE_RIGHT_BUTTON_UP
    if ((cur_btns & 0x10u) && !(prev & 0x10u)) bf |= 0x0010u; // RI_MOUSE_MIDDLE_BUTTON_DOWN
    if (!(cur_btns & 0x10u) && (prev & 0x10u)) bf |= 0x0020u; // RI_MOUSE_MIDDLE_BUTTON_UP
    return bf;
}

static void push_wm_mouse_locked(int32_t dx, int32_t dy, uint16_t btn_flags) {
    if (dx == 0 && dy == 0 && btn_flags == 0) return;
    uint32_t next = (g_input.wm_mouse_head + 1u) & 63u;
    if (next == g_input.wm_mouse_tail) return;
    g_input.wm_mouse_q[g_input.wm_mouse_head] = {dx, dy, btn_flags};
    g_input.wm_mouse_head = next;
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
        case AKEYCODE_ESCAPE:       return 0x1B;
        case AKEYCODE_BACK:         return 0x1B;
        case AKEYCODE_TAB:          return 0x09;
        case AKEYCODE_ENTER:        return 0x0D;
        case AKEYCODE_NUMPAD_ENTER: return 0x0D;
        case AKEYCODE_DEL:          return 0x08;
        case AKEYCODE_SPACE:        return 0x20;
        case AKEYCODE_SHIFT_LEFT:   return 0x10;
        case AKEYCODE_SHIFT_RIGHT:  return 0x10;
        case AKEYCODE_CTRL_LEFT:    return 0x11;
        case AKEYCODE_CTRL_RIGHT:   return 0x11;
        case AKEYCODE_ALT_LEFT:     return 0x12;
        case AKEYCODE_ALT_RIGHT:    return 0x12;
        case AKEYCODE_DPAD_UP:      return 0x26;
        case AKEYCODE_DPAD_DOWN:    return 0x28;
        case AKEYCODE_DPAD_LEFT:    return 0x25;
        case AKEYCODE_DPAD_RIGHT:   return 0x27;
        case AKEYCODE_MINUS:        return 0xBD;
        case AKEYCODE_EQUALS:       return 0xBB;
        case AKEYCODE_COMMA:        return 0xBC;
        case AKEYCODE_PERIOD:       return 0xBE;
        case AKEYCODE_SLASH:        return 0xBF;
        case AKEYCODE_F1:           return 0x70;
        case AKEYCODE_F2:           return 0x71;
        case AKEYCODE_F3:           return 0x72;
        case AKEYCODE_F4:           return 0x73;
        case AKEYCODE_F5:           return 0x74;
        case AKEYCODE_F6:           return 0x75;
        case AKEYCODE_F7:           return 0x76;
        case AKEYCODE_F8:           return 0x77;
        case AKEYCODE_F9:           return 0x78;
        case AKEYCODE_F10:          return 0x79;
        case AKEYCODE_F11:          return 0x7A;
        case AKEYCODE_F12:          return 0x7B;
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
        default: return 0;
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
            push_wm_mouse_locked(static_cast<int32_t>(dx), static_cast<int32_t>(dy),
                                 mouse_btn_flags_locked(g_input.mouse_buttons));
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
    push_wm_mouse_locked(static_cast<int32_t>(dx), static_cast<int32_t>(dy),
                         mouse_btn_flags_locked(buttons));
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

// ---------------------------------------------------------------------
// postlift199: Phase 3 JNI entry points + XINPUT_STATE snapshot + WM_KEY queue

void ac_input_on_motion_event(float lx, float ly, float rx, float ry,
                              float lt, float rt, float hat_x, float hat_y) {
    std::lock_guard<std::mutex> lk(g_input_mutex);
    g_input.gamepad[0].lx = norm_axis_to_i16(lx, 7849.0f / 32767.0f);
    g_input.gamepad[0].ly = norm_axis_to_i16(-ly, 7849.0f / 32767.0f);
    g_input.gamepad[0].rx = norm_axis_to_i16(rx, 8689.0f / 32767.0f);
    g_input.gamepad[0].ry = norm_axis_to_i16(-ry, 8689.0f / 32767.0f);
    g_input.gamepad[0].lt = norm_trigger_to_u8(lt);
    g_input.gamepad[0].rt = norm_trigger_to_u8(rt);
    constexpr uint32_t kDpadMask = 0x000Fu;
    g_input.gamepad[0].buttons &= ~kDpadMask;
    if (hat_y < -0.5f) g_input.gamepad[0].buttons |= 0x0001u;
    if (hat_y >  0.5f) g_input.gamepad[0].buttons |= 0x0002u;
    if (hat_x < -0.5f) g_input.gamepad[0].buttons |= 0x0004u;
    if (hat_x >  0.5f) g_input.gamepad[0].buttons |= 0x0008u;
    g_input.gamepad[0].connected = true;
    bump_xinput_packet_locked();
}

void ac_input_on_key_event(int32_t action, int32_t keycode, int32_t repeat_count, int32_t source) {
    if (action != AKEY_EVENT_ACTION_DOWN && action != AKEY_EVENT_ACTION_UP) return;
    const bool is_down = (action == AKEY_EVENT_ACTION_DOWN);
    const bool is_repeat = is_down && (repeat_count > 0);
    const uint32_t xbit = android_key_to_xinput(keycode);
    const uint8_t vk = android_key_to_vk(keycode);
    const bool from_pad = (source & (AINPUT_SOURCE_GAMEPAD | AINPUT_SOURCE_JOYSTICK)) != 0;
    const bool is_dpad_key = (keycode == AKEYCODE_DPAD_UP || keycode == AKEYCODE_DPAD_DOWN ||
                            keycode == AKEYCODE_DPAD_LEFT || keycode == AKEYCODE_DPAD_RIGHT);
    const bool is_pad_btn = (keycode >= AKEYCODE_BUTTON_A && keycode <= AKEYCODE_BUTTON_MODE);

    std::lock_guard<std::mutex> lk(g_input_mutex);
    if (xbit && (from_pad || is_pad_btn || is_dpad_key)) {
        if (is_down && !is_repeat) {
            g_input.gamepad[0].buttons |= xbit;
            g_input.xinput_latched_buttons |= static_cast<uint16_t>(xbit);
        } else if (!is_down) {
            g_input.gamepad[0].buttons &= ~xbit;
        }
        // Also mirror digital L2/R2 onto trigger bytes when analog triggers are idle.
        if (keycode == AKEYCODE_BUTTON_L2) g_input.gamepad[0].lt = is_down ? 255 : 0;
        if (keycode == AKEYCODE_BUTTON_R2) g_input.gamepad[0].rt = is_down ? 255 : 0;
        g_input.gamepad[0].connected = true;
        bump_xinput_packet_locked();
    }
    if (vk && !is_pad_btn) {
        const uint8_t prev = g_input.keys[vk];
        g_input.keys[vk] = is_down ? 1 : 0;
        if (!is_repeat && prev != g_input.keys[vk]) {
            push_wm_key_locked(is_down ? 0x0100u : 0x0101u, vk); // WM_KEYDOWN / WM_KEYUP
        }
    }
    __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                        "[P251-DIAG] key act=%d kc=%d src=0x%x vk=0x%x xbit=0x%x pad=%d",
                        action, keycode, source, vk, xbit, (int)(from_pad || is_pad_btn));
}

void ac_input_on_touch_event(int32_t action, float x, float y, float view_w, float view_h) {
    // postlift253: Map 16:9 letterboxed touch view -> 1920x1080 guest cursor + RIM_TYPEMOUSE + VK_LBUTTON.
    if (view_w <= 0.0f || view_h <= 0.0f) return;
    constexpr float kGuestAspect = 16.0f / 9.0f;
    float vp_x = 0.0f, vp_y = 0.0f, vp_w = view_w, vp_h = view_h;
    if (view_w / view_h > kGuestAspect) {
        vp_w = view_h * kGuestAspect;
        vp_x = 0.5f * (view_w - vp_w);
    } else {
        vp_h = view_w / kGuestAspect;
        vp_y = 0.5f * (view_h - vp_h);
    }
    const int64_t gx = std::clamp<int64_t>(static_cast<int64_t>((x - vp_x) * 1920.0f / vp_w), 0, 1919);
    const int64_t gy = std::clamp<int64_t>(static_cast<int64_t>((y - vp_y) * 1080.0f / vp_h), 0, 1079);
    std::lock_guard<std::mutex> lk(g_input_mutex);
    const int32_t dx = static_cast<int32_t>(gx - g_input.mouse_x);
    const int32_t dy = static_cast<int32_t>(gy - g_input.mouse_y);
    g_input.mouse_x = gx;
    g_input.mouse_y = gy;
    g_input.mouse_dx += dx;
    g_input.mouse_dy += dy;
    uint16_t bf = 0;
    if (action == 0) { // ACTION_DOWN
        g_input.mouse_buttons |= 0x01u;
        g_input.keys[0x01] = 1; // VK_LBUTTON
        bf = 0x0001u;           // RI_MOUSE_LEFT_BUTTON_DOWN
    } else if (action == 1 || action == 3) { // ACTION_UP / ACTION_CANCEL
        g_input.mouse_buttons &= ~0x01u;
        g_input.keys[0x01] = 0;
        bf = 0x0002u;           // RI_MOUSE_LEFT_BUTTON_UP
    }
    if (dx != 0 || dy != 0) push_wm_mouse_locked(dx, dy, 0);
    if (bf != 0) push_wm_mouse_locked(0, 0, bf);
    __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                        "[P253-DIAG] touch act=%d g=(%lld,%lld) d=(%d,%d) bf=0x%x",
                        action, (long long)gx, (long long)gy, dx, dy, bf);
}

void ac_input_clear_all() {
    std::lock_guard<std::mutex> lk(g_input_mutex);
    std::memset(g_input.keys, 0, sizeof(g_input.keys));
    g_input.gamepad[0].buttons = 0;
    g_input.gamepad[0].lt = g_input.gamepad[0].rt = 0;
    g_input.gamepad[0].lx = g_input.gamepad[0].ly = 0;
    g_input.gamepad[0].rx = g_input.gamepad[0].ry = 0;
    bump_xinput_packet_locked();
}

bool ac_input_get_xinput(uint32_t user_idx, AcXInputSnapshot& out) {
    if (user_idx != 0u) return false;
    std::lock_guard<std::mutex> lk(g_input_mutex);
    // postlift249: Expose a clean neutral connected XInput slot 0 (no phantom input)
    // so XInputGetState polling stays active across Title -> Menu -> Gameplay.
    out.packet = g_input.xinput_packet;
    const uint16_t live_btns = static_cast<uint16_t>(g_input.gamepad[0].buttons | g_input.gamepad[1].buttons);
    out.buttons = static_cast<uint16_t>(live_btns | g_input.xinput_latched_buttons);
    if (g_input.xinput_latched_buttons != 0u) {
        out.packet++;
        g_input.xinput_latched_buttons = 0u;
    }
    out.lt = std::max(g_input.gamepad[0].lt, g_input.gamepad[1].lt);
    out.rt = std::max(g_input.gamepad[0].rt, g_input.gamepad[1].rt);
    out.lx = (std::abs((int)g_input.gamepad[1].lx) > std::abs((int)g_input.gamepad[0].lx)) ? g_input.gamepad[1].lx : g_input.gamepad[0].lx;
    out.ly = (std::abs((int)g_input.gamepad[1].ly) > std::abs((int)g_input.gamepad[0].ly)) ? g_input.gamepad[1].ly : g_input.gamepad[0].ly;
    out.rx = (std::abs((int)g_input.gamepad[1].rx) > std::abs((int)g_input.gamepad[0].rx)) ? g_input.gamepad[1].rx : g_input.gamepad[0].rx;
    out.ry = (std::abs((int)g_input.gamepad[1].ry) > std::abs((int)g_input.gamepad[0].ry)) ? g_input.gamepad[1].ry : g_input.gamepad[0].ry;
    out.connected = true;
    return true;
}

bool ac_input_pop_wm_key(uint32_t& msg, uint32_t& vk, bool remove) {
    std::lock_guard<std::mutex> lk(g_input_mutex);
    if (g_input.wm_tail == g_input.wm_head) return false;
    msg = g_input.wm_q[g_input.wm_tail].msg;
    vk  = g_input.wm_q[g_input.wm_tail].vk;
    if (remove) g_input.wm_tail = (g_input.wm_tail + 1u) & 63u;
    return true;
}

bool ac_input_pop_wm_mouse(int32_t& dx, int32_t& dy, uint16_t& btn_flags, bool remove) {
    std::lock_guard<std::mutex> lk(g_input_mutex);
    if (g_input.wm_mouse_tail == g_input.wm_mouse_head) return false;
    const auto& m = g_input.wm_mouse_q[g_input.wm_mouse_tail];
    dx = m.dx;
    dy = m.dy;
    btn_flags = m.btn_flags;
    if (remove) g_input.wm_mouse_tail = (g_input.wm_mouse_tail + 1u) & 63u;
    return true;
}

} // namespace acshim