// Internal helpers shared by the Phase 2 host shim translation units.
#pragma once
#include "ac_shims.hpp"
#include <string>
#include <vector>
#include <mutex>
#include <condition_variable>
#include <thread>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cmath>
#include <ctime>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <dirent.h>
#include <sys/mman.h>

using namespace ac;

namespace acshim {

// ------------------------------------------------------------- guest strings
inline const char* guest_cstr(uint64_t a) { return (const char*)xlate(a); }
inline char* guest_buf(uint64_t a) { return (char*)xlate(a); }

std::string read_ansi(uint64_t a);
std::u16string read_wide(uint64_t a);
void write_ansi(uint64_t dst, const std::string& s, size_t cap);
void write_wide(uint64_t dst, const std::u16string& s, size_t cap);
std::u16string utf8_to_wide(const std::string& s);
std::string wide_to_utf8(const std::u16string& s);
void write_u16(uint64_t a, uint16_t v);
uint16_t read_u16(uint64_t a);

// ------------------------------------------------------------- handle table
enum HKind : uint32_t {
    HK_NONE = 0, HK_FILE, HK_EVENT, HK_SEMAPHORE, HK_MUTEX, HK_THREAD,
    HK_FIND, HK_TIMER, HK_MISC
};

struct HObj {
    HKind kind = HK_NONE;
    FILE* fp = nullptr;
    int fd = -1;
    uint8_t* map = nullptr;
    size_t map_size = 0;
    std::mutex m;
    std::condition_variable cv;
    bool signaled = false;
    bool manual = false;
    uint32_t count = 0;
    std::thread th;
    std::vector<std::string> names;
    size_t cursor = 0;
    ~HObj();
};

uint64_t handle_new(HObj* o);
HObj* handle_get(uint64_t h);
void handle_close(uint64_t h);

// ------------------------------------------------------------- misc
uint64_t now_filetime();
uint32_t now_ms();
void fill_systemtime(uint64_t dst, bool local);
int win_error_from_errno(int e);

// Thread-local CRT errno storage.
int* crt_errno();

// Placeholder context for handlers invoked without a live CPUContext.
CPUContext& dummy_ctx();

// Unimplemented import bookkeeping.
uint64_t missing_import(CPUContext& c, uint32_t index, const char* name);

// Input pump (called from host_core.cpp on each frame)
void host_pump();

// Use the InputState from ac_shims.hpp
const acshim::InputState& input_state();
bool raw_input_available();

// External asset root path registry
void set_asset_root(const char* path);
const char* asset_root();

// Phase 3: io_uring forge streaming
void forge_io_init();
void forge_io_shutdown();
extern std::atomic<bool> g_io_uring_available;  // Runtime fallback flag

// Phase 4: unified asset path resolver with mods/ override
std::string resolve_asset_path(std::string_view rel_path);

// postlift199: Phase 3 keyboard + Xbox-layout XInput bridge (internal linkage; exports.map stays 5).
struct AcXInputSnapshot {
    uint32_t packet;
    uint16_t buttons;
    uint8_t  lt;
    uint8_t  rt;
    int16_t  lx, ly, rx, ry;
    bool     connected;
};
void ac_input_on_key_event(int32_t action, int32_t keycode, int32_t repeat_count, int32_t source);
void ac_input_on_motion_event(float lx, float ly, float rx, float ry, float lt, float rt, float hat_x, float hat_y);
void ac_input_on_touch_event(int32_t action, float x, float y, float view_w, float view_h);
void ac_input_clear_all();
bool ac_input_get_xinput(uint32_t user_idx, AcXInputSnapshot& out);
bool ac_input_pop_wm_key(uint32_t& msg, uint32_t& vk, bool remove);
bool ac_input_pop_wm_mouse(int32_t& dx, int32_t& dy, uint16_t& btn_flags, bool remove);

} // namespace acshim
