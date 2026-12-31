// Phase 2 host shim core: dispatch, handles, memory, time, threads/sync,
// CRT string/math/formatting and C++ exception bridging.
#include "host_internal.hpp"
#include "hardware_gate.h"
#include <random>
#include <shared_mutex>
#include <unordered_map>
#include <memory>
#include <cctype>
#include <cwctype>
#include <cstring>
#include <malloc.h>
#include <cstdarg>
#include <cerrno>
#include <climits>
#include <algorithm>
#if defined(__ANDROID__)
#include <pthread.h>
#endif

namespace acshim {

// ------------------------------------------------------------------ state
static thread_local uint32_t t_last_error = 0;
static thread_local int t_errno = 0;
static const auto t_start = std::chrono::steady_clock::now();
// Profile is now determined by hardware gate; g_profile kept for compat.
static Profile g_profile = Profile::B;
static std::mutex g_handle_mutex;
static std::vector<HObj*> g_handles;
// postlift186: 64-sharded O(1) maps replace global mutex + linear std::vector scan.
// postlift187: per-shard gen counter + 16-slot thread_local caches eliminate shard
// mutex + unordered_map lookup + shared_ptr refcount traffic on hot CS/SRW paths.
static constexpr size_t kSyncShards = 64u;
struct CsShard {
    std::mutex mtx;
    std::atomic<uint64_t> gen{1};
    std::unordered_map<uint64_t, std::shared_ptr<std::recursive_mutex>> map;
};
struct SrwShard {
    std::mutex mtx;
    std::unordered_map<uint64_t, std::shared_ptr<std::shared_mutex>> map;
};
static CsShard g_cs_shards[kSyncShards];
static SrwShard g_srw_shards[kSyncShards];
static inline size_t sync_shard_idx(uint64_t addr) {
    return (size_t)(((addr >> 4) ^ (addr >> 13)) & (kSyncShards - 1u));
}
static thread_local void* t_tls[128] = {};
static std::mutex g_tls_mutex;
static bool t_tls_used[128] = {};
static std::mutex g_vm_mutex;
static std::vector<std::pair<uint64_t, uint64_t>> g_vm;

Profile profile() {
    // Query hardware gate for actual profile (thread-safe, cached after first call)
    const ProfileConfig* cfg = ac_hardware_get_profile_config();
    if (!cfg) return Profile::B; // fallback

    // Map ProfileConfig to Profile enum using GPU vendor and RAM ceiling
    if (cfg->gpu_vendor && strcmp(cfg->gpu_vendor, "Adreno") == 0) return Profile::A;
    if (cfg->gpu_vendor && strcmp(cfg->gpu_vendor, "Mali") == 0) {
        // B vs C: B has higher RAM ceiling
        if (cfg->ram_ceiling_bytes > 4000ull * 1024 * 1024) return Profile::B;
        return Profile::C;
    }
    return Profile::B;
}
uint32_t last_error() { return t_last_error; }
void set_last_error(uint32_t e) { t_last_error = e; }
int* crt_errno() { return &t_errno; }
CPUContext& dummy_ctx() { static CPUContext c{}; return c; }

uint64_t missing_import(CPUContext&, uint32_t index, const char* name) {
    static std::atomic<uint64_t> noted[(kImportCount + 63) / 64];
    uint32_t w = index >> 6, b = index & 63;
    uint64_t bit = 1ull << b;
    uint64_t old = noted[w].fetch_or(bit, std::memory_order_relaxed);
    if (!(old & bit)) {
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_WARN, "ACOrigins", "unimplemented import #%u %s", index, name);
#endif
    }
    set_last_error(kErrorCallNotImplemented);
    return 0;
}

void finish_import(CPUContext& c, uint64_t ret, uint32_t float_kind) {
    if (float_kind == 1) c.xmm[0].u32[0] = (uint32_t)ret;
    else if (float_kind == 2) c.xmm[0].u64[0] = ret;
}

void host_init() {
    // Profile is now determined by hardware gate at ac_host_main entry.
    // If hardware gate hasn't run (e.g., tests), default to Profile B.
    if (!ac_hardware_get_profile_config()) {
        g_profile = Profile::B;
    }
    // Input is now event-driven via AInputQueue; no pump needed here.

    // Initialize Phase 3 subsystems
    forge_io_init();
}
void host_shutdown() {
    forge_io_shutdown();
    host_pump();
}

// ------------------------------------------------------------------ strings
std::string read_ansi(uint64_t a) {
    if (!a) return {};
    return std::string(guest_cstr(a));
}
std::u16string read_wide(uint64_t a) {
    std::u16string s;
    if (!a) return s;
    const uint16_t* p = (const uint16_t*)xlate(a);
    while (*p) s.push_back((char16_t)*p++);
    return s;
}
void write_ansi(uint64_t dst, const std::string& s, size_t cap) {
    if (!dst || cap == 0) return;
    size_t n = std::min(s.size(), cap - 1);
    std::memcpy(guest_buf(dst), s.data(), n);
    guest_buf(dst)[n] = 0;
}
void write_wide(uint64_t dst, const std::u16string& s, size_t cap) {
    if (!dst || cap == 0) return;
    size_t n = std::min(s.size(), cap - 1);
    uint16_t* p = (uint16_t*)xlate(dst);
    for (size_t i = 0; i < n; i++) p[i] = (uint16_t)s[i];
    p[n] = 0;
}
std::u16string utf8_to_wide(const std::string& s) {
    std::u16string out;
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = (unsigned char)s[i++];
        uint32_t cp = c;
        int extra = 0;
        if (c >= 0xF0) { cp = c & 7; extra = 3; }
        else if (c >= 0xE0) { cp = c & 0xF; extra = 2; }
        else if (c >= 0xC0) { cp = c & 0x1F; extra = 1; }
        for (int k = 0; k < extra && i < s.size(); k++)
            cp = (cp << 6) | ((unsigned char)s[i++] & 0x3F);
        if (cp >= 0x10000) {
            cp -= 0x10000;
            out.push_back((char16_t)(0xD800 + (cp >> 10)));
            out.push_back((char16_t)(0xDC00 + (cp & 0x3FF)));
        } else {
            out.push_back((char16_t)cp);
        }
    }
    return out;
}
std::string wide_to_utf8(const std::u16string& s) {
    std::string out;
    for (size_t i = 0; i < s.size(); i++) {
        uint32_t cp = s[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < s.size()) {
            uint32_t lo = s[i + 1];
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                i++;
            }
        }
        if (cp < 0x80) out.push_back((char)cp);
        else if (cp < 0x800) {
            out.push_back((char)(0xC0 | (cp >> 6)));
            out.push_back((char)(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back((char)(0xE0 | (cp >> 12)));
            out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back((char)(0x80 | (cp & 0x3F)));
        } else {
            out.push_back((char)(0xF0 | (cp >> 18)));
            out.push_back((char)(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back((char)(0x80 | (cp & 0x3F)));
        }
    }
    return out;
}
void write_u16(uint64_t a, uint16_t v) { s16(a, v); }
uint16_t read_u16(uint64_t a) { return l16(a); }

// ------------------------------------------------------------------ handles
HObj::~HObj() {
    if (fp) std::fclose(fp);
    if (map) std::free(map);
    if (th.joinable()) th.detach();
}
uint64_t handle_new(HObj* o) {
    std::lock_guard<std::mutex> g(g_handle_mutex);
    g_handles.push_back(o);
    return 0x10000ull + (uint64_t)(g_handles.size() - 1) * 16ull;
}
HObj* handle_get(uint64_t h) {
    if (h < 0x10000ull) return nullptr;
    uint64_t idx = (h - 0x10000ull) / 16ull;
    std::lock_guard<std::mutex> g(g_handle_mutex);
    if (idx >= g_handles.size()) return nullptr;
    return g_handles[idx];
}
void handle_close(uint64_t h) {
    HObj* o = nullptr;
    {
        std::lock_guard<std::mutex> g(g_handle_mutex);
        if (h < 0x10000ull) return;
        uint64_t idx = (h - 0x10000ull) / 16ull;
        if (idx >= g_handles.size()) return;
        o = g_handles[idx];
        g_handles[idx] = nullptr;
    }
    delete o;
}

// ------------------------------------------------------------------ time
uint64_t now_filetime() {
    // 100ns ticks since 1601-01-01.
    constexpr uint64_t kEpochDiff = 116444736000000000ull;
    auto now = std::chrono::system_clock::now().time_since_epoch();
    uint64_t ns = (uint64_t)std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
    return ns / 100ull + kEpochDiff;
}
uint32_t now_ms() {
    auto d = std::chrono::steady_clock::now() - t_start;
    return (uint32_t)std::chrono::duration_cast<std::chrono::milliseconds>(d).count();
}
uint64_t now_qpc() {
    auto d = std::chrono::steady_clock::now() - t_start;
    return (uint64_t)std::chrono::duration_cast<std::chrono::nanoseconds>(d).count() / 100ull;
}
static void write_systemtime_from_unix(uint64_t dst, int64_t secs, bool local) {
    if (local) { std::tm tm{}; time_t t = (time_t)secs; localtime_r(&t, &tm); secs = (int64_t)t; }
    // Convert to FILETIME then break down using gmtime/localtime consistently.
    time_t t = (time_t)secs;
    std::tm tm{};
    if (local) localtime_r(&t, &tm); else gmtime_r(&t, &tm);
    uint16_t* p = (uint16_t*)xlate(dst);
    p[0] = (uint16_t)(tm.tm_year + 1900);
    p[1] = (uint16_t)(tm.tm_mon + 1);
    p[2] = (uint16_t)tm.tm_wday;
    p[3] = (uint16_t)tm.tm_mday;
    p[4] = (uint16_t)tm.tm_hour;
    p[5] = (uint16_t)tm.tm_min;
    p[6] = (uint16_t)tm.tm_sec;
    p[7] = (uint16_t)tm.tm_yday;
}
void fill_systemtime(uint64_t dst, bool local) {
    write_systemtime_from_unix(dst, (int64_t)time(nullptr), local);
}
int win_error_from_errno(int e) {
    switch (e) {
        case 0: return 0;
        case ENOENT: return 2;
        case EACCES: return 5;
        case EEXIST: return 183;
        case ENOSPC: return 112;
        case ENOMEM: return 8;
        case EINVAL: return 87;
        default: return 1;
    }
}

// ------------------------------------------------------------------ args
static inline uint64_t a_u64(uint64_t* a, int i) { return a[i]; }
static inline uint32_t a_u32(uint64_t* a, int i) { return (uint32_t)a[i]; }
static inline int32_t a_i32(uint64_t* a, int i) { return (int32_t)a[i]; }
static inline const char* a_str(uint64_t* a, int i) { return guest_cstr(a[i]); }

// exFAT-compatible one-shot dispatch for symbols without curated behavior.
uint64_t generic(CPUContext& c, uint32_t sym, uint64_t* a) {
    (void)c; (void)sym; (void)a;
    set_last_error(kErrorCallNotImplemented);
    return 0;
}

// ------------------------------------------------------------------ misc
extern "C" uint64_t sh_GetLastError(CPUContext&, uint64_t*) { return last_error(); }
extern "C" uint64_t sh_SetLastError(CPUContext&, uint64_t* a) { set_last_error(a_u32(a, 0)); return 0; }
extern "C" uint64_t sh_GetTickCount(CPUContext&, uint64_t*) { return now_ms(); }
extern "C" uint64_t sh_GetTickCount64(CPUContext&, uint64_t*) { return now_ms(); }
extern "C" uint64_t sh_timeGetTime(CPUContext&, uint64_t*) { return now_ms(); }
extern "C" uint64_t sh_QueryPerformanceCounter(CPUContext&, uint64_t* a) {
    auto d = std::chrono::steady_clock::now() - t_start;
    s64(a[0], (uint64_t)std::chrono::duration_cast<std::chrono::nanoseconds>(d).count() / 100ull);
    return 1;
}
extern "C" uint64_t sh_QueryPerformanceFrequency(CPUContext&, uint64_t* a) { s64(a[0], 10000000ull); return 1; }
extern "C" uint64_t sh_GetSystemTimeAsFileTime(CPUContext&, uint64_t* a) { s64(a[0], now_filetime()); return 0; }
extern "C" uint64_t sh_GetSystemTimePreciseAsFileTime(CPUContext&, uint64_t* a) { s64(a[0], now_filetime()); return 0; }
extern "C" uint64_t sh_GetCurrentPackageId(CPUContext&, uint64_t*) { return 15700ull; } // APPMODEL_ERROR_NO_PACKAGE
extern "C" uint64_t sh_GetSystemTime(CPUContext&, uint64_t* a) { fill_systemtime(a[0], false); return 0; }
extern "C" uint64_t sh_GetLocalTime(CPUContext&, uint64_t* a) { fill_systemtime(a[0], true); return 0; }
extern "C" uint64_t sh_Sleep(CPUContext&, uint64_t* a) {
    if (profile() == Profile::A) return 0;
    uint32_t ms = a_u32(a, 0);
    if (ms) std::this_thread::sleep_for(std::chrono::milliseconds(ms));
    return 0;
}
extern "C" uint64_t sh_SleepEx(CPUContext& c, uint64_t* a) { return sh_Sleep(c, a); }
extern "C" uint64_t sh_SwitchToThread(CPUContext&, uint64_t*) { std::this_thread::yield(); return 1; }
extern "C" uint64_t sh_GetCurrentProcess(CPUContext&, uint64_t*) { return ~0ull; }
extern "C" uint64_t sh_GetCurrentThread(CPUContext&, uint64_t*) { return ~1ull; }
extern "C" uint64_t sh_GetCurrentProcessId(CPUContext&, uint64_t*) { return (uint64_t)getpid(); }
extern "C" uint64_t sh_GetCurrentThreadId(CPUContext&, uint64_t*) {
    // postlift187: cache Linux TID (matches teb+0x48 and Win32 32-bit DWORD semantics).
    static thread_local uint32_t t_tid = 0;
    if (__builtin_expect(!t_tid, 0)) t_tid = (uint32_t)gettid();
    return (uint64_t)t_tid;
}
extern "C" uint64_t sh_GetCurrentProcessorNumber(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_OutputDebugStringA(CPUContext&, uint64_t* a) {
    if (a[0]) {
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_DEBUG, "ACOrigins", "%s", guest_cstr(a[0]));
#endif
    }
    return 0;
}
extern "C" uint64_t sh_OutputDebugStringW(CPUContext&, uint64_t* a) {
    std::string s = wide_to_utf8(read_wide(a[0]));
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_DEBUG, "ACOrigins", "%s", s.c_str());
#endif
    return 0;
}
extern "C" uint64_t sh_IsDebuggerPresent(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_IsProcessorFeaturePresent(CPUContext&, uint64_t* a) {
    // Baseline x64 + common SIMD features the MSVC CRT and engine query:
    // 10=SSE2, 13=SSE3, 14=CMPXCHG16B, 17=XSAVE, 23=FASTFAIL, 32+, 36-38=SSSE3/SSE4.1/SSE4.2.
    switch (a_u32(a, 0)) {
        case 10: case 13: case 14: case 17: case 23: case 32: case 36: case 37: case 38: case 39:
            return 1;
        default:
            return 0;
    }
}
extern "C" uint64_t sh_SetErrorMode(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_EncodePointer(CPUContext&, uint64_t* a) { return a[0]; }
extern "C" uint64_t sh_DecodePointer(CPUContext&, uint64_t* a) { return a[0]; }
extern "C" uint64_t sh_IsBadReadPtr(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_AreFileApisANSI(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetACP(CPUContext&, uint64_t*) { return 65001; }
extern "C" uint64_t sh_GetOEMCP(CPUContext&, uint64_t*) { return 437; }
extern "C" uint64_t sh_IsValidCodePage(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetCPInfo(CPUContext&, uint64_t* a) {
    if (a[0]) { std::memset(guest_buf(a[0]), 0, 20); *(uint32_t*)guest_buf(a[0]) = 65001;
                ((uint8_t*)guest_buf(a[0]))[4] = 1; ((uint8_t*)guest_buf(a[0]))[5] = '?'; }
    return 1;
}
extern "C" uint64_t sh_GetUserDefaultLCID(CPUContext&, uint64_t*) { return 0x409; }
extern "C" uint64_t sh_IsValidLocale(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_EnumSystemLocalesW(CPUContext&, uint64_t*) { return 1; }
static const char* win_locale_info_str(uint32_t lctype) {
    // Strip LOCALE_NOUSEROVERRIDE (0x80000000) and LOCALE_RETURN_* flags.
    switch (lctype & 0x0000FFFFu) {
        case 0x00000002u: return "English (United States)"; // LOCALE_SLOCALIZEDDISPLAYNAME
        case 0x0000000Eu: return ".";                       // LOCALE_SDECIMAL
        case 0x0000000Fu: return ",";                       // LOCALE_STHOUSAND
        case 0x00000014u: return "$";                       // LOCALE_SCURRENCY
        case 0x00000059u: return "en";                      // LOCALE_SISO639LANGNAME
        case 0x0000005Au: return "US";                      // LOCALE_SISO3166CTRYNAME
        case 0x0000005Cu: return "en-US";                   // LOCALE_SNAME
        case 0x00000067u: return "eng";                     // LOCALE_SISO639LANGNAME2
        case 0x00000068u: return "USA";                     // LOCALE_SISO3166CTRYNAME2
        case 0x0000006Du: return "en";                      // LOCALE_SPARENT
        case 0x00001001u: return "English";                 // LOCALE_SENGLISHLANGUAGENAME
        case 0x00001002u: return "United States";           // LOCALE_SENGLISHCOUNTRYNAME
        default:          return nullptr;
    }
}
static uint64_t locale_out_a(const char* s, uint64_t dst, int cch) {
    if (!s) return 0;
    const int need = (int)std::strlen(s) + 1;
    if (!dst || cch == 0) return (uint64_t)need;
    if (cch < need) { set_last_error(122u); return 0; }
    std::memcpy(guest_buf(dst), s, (size_t)need);
    return (uint64_t)need;
}
static uint64_t locale_out_w(const char* s, uint64_t dst, int cch) {
    if (!s) return 0;
    const int need = (int)std::strlen(s) + 1;
    if (!dst || cch == 0) return (uint64_t)need;
    if (cch < need) { set_last_error(122u); return 0; }
    uint16_t* out = (uint16_t*)guest_buf(dst);
    for (int i = 0; i < need; ++i) out[i] = (uint16_t)(unsigned char)s[i];
    return (uint64_t)need;
}
extern "C" uint64_t sh_GetStringTypeW(CPUContext&, uint64_t* a) {
    // Minimal ASCII/UTF-16 C1 classification for CRT/UI string helpers.
    if ((uint32_t)a[0] != 1u || !a[1] || !a[3]) return 0; // CT_CTYPE1 only
    int cnt = (int)a[2];
    const uint16_t* src = (const uint16_t*)guest_buf(a[1]);
    uint16_t* dst = (uint16_t*)guest_buf(a[3]);
    if (cnt < 0) { cnt = 0; while (src[cnt]) ++cnt; ++cnt; }
    for (int i = 0; i < cnt; ++i) {
        uint16_t ch = src[i], t = 0;
        if (ch >= 'A' && ch <= 'Z') t |= 0x0001u | 0x0100u;      // C1_UPPER | C1_ALPHA
        else if (ch >= 'a' && ch <= 'z') t |= 0x0002u | 0x0100u; // C1_LOWER | C1_ALPHA
        if (ch >= '0' && ch <= '9') t |= 0x0004u | 0x0080u;      // C1_DIGIT | C1_XDIGIT
        else if ((ch >= 'A' && ch <= 'F') || (ch >= 'a' && ch <= 'f')) t |= 0x0080u;
        if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\v' || ch == '\f') t |= 0x0008u;
        if (ch == ' ' || ch == '\t') t |= 0x0040u;               // C1_BLANK
        if (ch < 0x20 || ch == 0x7F) t |= 0x0020u;               // C1_CNTRL
        if (ch > 0x20 && ch < 0x7F && !(t & (0x0100u | 0x0004u))) t |= 0x0010u; // C1_PUNCT
        if (ch >= 0x80) t |= 0x0100u;
        dst[i] = t;
    }
    return 1;
}
extern "C" uint64_t sh_GetStringTypeA(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_LCMapStringW(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_LCMapStringA(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GetLocaleInfoA(CPUContext&, uint64_t* a) {
    return locale_out_a(win_locale_info_str((uint32_t)a[1]), a[2], (int)a[3]);
}
extern "C" uint64_t sh_GetLocaleInfoW(CPUContext&, uint64_t* a) {
    return locale_out_w(win_locale_info_str((uint32_t)a[1]), a[2], (int)a[3]);
}
extern "C" uint64_t sh_GetLocaleInfoEx(CPUContext&, uint64_t* a) {
    return locale_out_w(win_locale_info_str((uint32_t)a[1]), a[2], (int)a[3]);
}
extern "C" uint64_t sh_GetDateFormatW(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GetTimeFormatW(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GetDateFormatEx(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GetTimeFormatEx(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GetSystemDefaultLocaleName(CPUContext&, uint64_t* a) {
    write_wide(a[0], u"en-US", a[1] ? (size_t)a[1] : 6); return 6;
}
extern "C" uint64_t sh_GetUserDefaultLocaleName(CPUContext&, uint64_t* a) {
    write_wide(a[0], u"en-US", a[1] ? (size_t)a[1] : 6); return 6;
}
extern "C" uint64_t sh_IsValidLocaleName(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_LCIDToLocaleName(CPUContext&, uint64_t* a) {
    // (LCID, lpName, cchName, dwFlags)
    if (!a[2]) return 6;
    if (!a[1]) { set_last_error(87u); return 0; }
    write_wide(a[1], u"en-US", (size_t)a[2]);
    return 6;
}
extern "C" uint64_t sh_LocaleNameToLCID(CPUContext&, uint64_t*) { return 0x0409u; }
extern "C" uint64_t sh_CompareStringEx(CPUContext& c, uint64_t* a) {
    // Win64: (lpLocaleName, dwCmpFlags, lpString1, cchCount1, lpString2, cchCount2, ...)
    // Wait: a[0..3] = rcx,rdx,r8,r9; a[4] = lpString2, a[5] = cchCount2.
    // Callers coming through ac_import_dispatch supply a[0..5] directly; guard c.rsp too.
    uint32_t flags = (uint32_t)a[1];
    auto read_n = [](uint64_t ptr, int32_t cnt) -> std::u16string {
        if (!ptr) return {};
        if (cnt < 0) return read_wide(ptr);
        const uint16_t* p = (const uint16_t*)xlate(ptr);
        return std::u16string((const char16_t*)p, (size_t)cnt);
    };
    uint64_t s2_ptr = a[4];
    int32_t s2_cnt = (int32_t)a[5];
    (void)c;
    std::u16string x = read_n(a[2], (int32_t)a[3]);
    std::u16string y = read_n(s2_ptr, s2_cnt);
    if (flags & 0x1u) { // NORM_IGNORECASE
        auto low = [](std::u16string& s) {
            for (char16_t& ch : s) if (ch >= u'A' && ch <= u'Z') ch = (char16_t)(ch + 32);
        };
        low(x); low(y);
    }
    return x == y ? 2u : (x < y ? 1u : 3u); // CSTR_EQUAL=2, LESS_THAN=1, GREATER_THAN=3
}
extern "C" uint64_t sh_LCMapStringEx(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GetUserPreferredUILanguages(CPUContext&, uint64_t* a) {
    // Win32 ABI: (DWORD dwFlags, PULONG pulNumLanguages, PZZWSTR pwszLanguagesBuffer, PULONG pcchLanguagesBuffer)
    // Multi-sz "en-US\0\0" = 7 UTF-16 code units.
    static const uint16_t kEnUs[7] = {'e', 'n', '-', 'U', 'S', 0, 0};
    if (a[1]) *(uint32_t*)guest_buf(a[1]) = 1u;
    if (!a[3]) return 0;
    uint32_t* pcch = (uint32_t*)guest_buf(a[3]);
    const uint32_t cap = *pcch;
    *pcch = 7u;
    if (a[2] && cap > 0u) {
        if (cap < 7u) { set_last_error(122u); return 0; } // ERROR_INSUFFICIENT_BUFFER
        std::memcpy(guest_buf(a[2]), kEnUs, sizeof(kEnUs));
    }
    return 1;
}
extern "C" uint64_t sh_CompareStringW(CPUContext&, uint64_t* a) {
    std::u16string x = read_wide(a[2]), y = read_wide(a[3]);
    return x == y ? 2 : (x < y ? 1 : 3);
}

// ------------------------------------------------------------------ memory
extern "C" uint64_t sh_GetProcessHeap(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_HeapCreate(CPUContext&, uint64_t*) { return 2; }
extern "C" uint64_t sh_HeapDestroy(CPUContext&, uint64_t*) { return 1; }
// HeapAlloc(hHeap, dwFlags, dwBytes). HEAP_ZERO_MEMORY (0x8) is load-bearing:
// the guest CRT's calloc path is HeapAlloc(heap, 8, size), so dropping the flag
// hands back stale, recycled heap bytes instead of zeroed storage.
extern "C" uint64_t sh_HeapAlloc(CPUContext&, uint64_t* a) {
    const size_t size = (size_t)(a[2] ? a[2] : 1);
    void* p = (a[1] & 0x8u) ? std::calloc(1, size) : guest_alloc(size);
    return (uint64_t)p;
}
extern "C" uint64_t sh_HeapFree(CPUContext&, uint64_t* a) { guest_free((void*)a[2]); return 1; }
extern "C" uint64_t sh_HeapReAlloc(CPUContext&, uint64_t* a) { return (uint64_t)guest_realloc((void*)a[2], a[3] ? a[3] : 1); }
extern "C" uint64_t sh_HeapSize(CPUContext&, uint64_t* a) {
    if (!a[2]) return ~0ull;
    return (uint64_t)malloc_usable_size((void*)a[2]);
}
extern "C" uint64_t sh_HeapQueryInformation(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_HeapSetInformation(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_LocalAlloc(CPUContext&, uint64_t* a) {
    const size_t size = (size_t)(a[1] ? a[1] : 1);
    void* p = (a[0] & 0x40u) ? std::calloc(1, size) : guest_alloc(size); // LMEM_ZEROINIT
    return (uint64_t)p;
}
extern "C" uint64_t sh_LocalFree(CPUContext&, uint64_t* a) { guest_free((void*)a[0]); return 0; }
extern "C" uint64_t sh_GlobalAlloc(CPUContext&, uint64_t* a) {
    const size_t size = (size_t)(a[1] ? a[1] : 1);
    void* p = (a[0] & 0x40u) ? std::calloc(1, size) : guest_alloc(size); // GMEM_ZEROINIT
    return (uint64_t)p;
}
extern "C" uint64_t sh_GlobalFree(CPUContext&, uint64_t* a) { guest_free((void*)a[0]); return 0; }
extern "C" uint64_t sh_GlobalLock(CPUContext&, uint64_t* a) { return a[0]; }
extern "C" uint64_t sh_GlobalUnlock(CPUContext&, uint64_t*) { return 1; }
void* guest_alloc(uint64_t size) { return std::malloc((size_t)(size ? size : 1)); }
void guest_free(void* p) { std::free(p); }
void* guest_realloc(void* p, uint64_t size) { return std::realloc(p, (size_t)(size ? size : 1)); }
extern "C" uint64_t sh_VirtualAlloc(CPUContext&, uint64_t* a) {
    uint64_t req = a[0];
    uint64_t raw_size = a[1];
    uint64_t flType = a[2];
    uint64_t size = (raw_size + 0xFFFull) & ~0xFFFull;
    if (!size) size = 4096;
    if (req != 0 && (flType & 0x2000ull) == 0 && req + raw_size >= req) {
        uint64_t p_req = req & ~0xFFFull;
        uint64_t p_end = (req + raw_size + 0xFFFull) & ~0xFFFull;
        if (p_end == p_req) p_end = p_req + 4096;
        std::lock_guard<std::mutex> g(g_vm_mutex);
        for (const auto& r : g_vm) {
            if (p_req >= r.first && p_end <= r.first + r.second) return p_req;
        }
    }
    // Windows VirtualAlloc guarantees 64 KB (dwAllocationGranularity) alignment;
    // AnvilNext's allocator indexes its L2 page table by (ptr >> 16).
    const size_t gran = 0x10000u;
    const size_t alloc_sz = (size_t)size;
    if (alloc_sz > SIZE_MAX - gran) return 0;
    uint8_t* raw = (uint8_t*)mmap(nullptr, alloc_sz + gran, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (raw == MAP_FAILED) return 0;
    uintptr_t raw_addr = (uintptr_t)raw;
    uintptr_t aligned = (raw_addr + (gran - 1u)) & ~(gran - 1u);
    size_t lead = aligned - raw_addr;
    size_t trail = gran - lead;
    if (lead) munmap((void*)raw_addr, lead);
    if (trail) munmap((void*)(aligned + alloc_sz), trail);
    { std::lock_guard<std::mutex> g(g_vm_mutex); g_vm.push_back({(uint64_t)aligned, (uint64_t)alloc_sz}); }
    return (uint64_t)aligned;
}
extern "C" uint64_t sh_VirtualFree(CPUContext&, uint64_t* a) {
    uint64_t addr = a[0];
    uint64_t req_size = a[1];
    uint64_t free_type = a[2]; // MEM_DECOMMIT=0x4000, MEM_RELEASE=0x8000
    if (!addr) return 0;
    // GUARD: never unmap or wipe the guest image (0x140000000..0x145761000)
    if (addr >= 0x140000000ull && addr < 0x145761000ull) {
        __android_log_print(ANDROID_LOG_WARN, "ACOrigins",
                            "VirtualFree blocked on guest image: addr=%llx size=%llx type=%llx",
                            (unsigned long long)addr, (unsigned long long)req_size, (unsigned long long)free_type);
        return 1;
    }
    if ((free_type & 0x4000ull) != 0 && (free_type & 0x8000ull) == 0) {
        // MEM_DECOMMIT: keep mapping reserved (MADV_DONTNEED drops backing pages and zeroes on reuse)
        // so VirtualFree never punches an unmapped hole inside a live g_vm reservation.
        if (addr + req_size < addr) return 0;
        uint64_t page_addr = addr & ~0xFFFull;
        uint64_t page_end = (addr + req_size + 0xFFFull) & ~0xFFFull;
        if (page_end == page_addr) page_end = page_addr + 4096;
        std::lock_guard<std::mutex> g(g_vm_mutex);
        for (const auto& r : g_vm) {
            if (page_addr >= r.first && page_end <= r.first + r.second) {
                madvise((void*)page_addr, (size_t)(page_end - page_addr), MADV_DONTNEED);
                return 1;
            }
        }
        return 0;
    }
    uint64_t size = 0;
    {
        std::lock_guard<std::mutex> g(g_vm_mutex);
        for (auto it = g_vm.begin(); it != g_vm.end(); ++it) {
            if (it->first == addr) { size = it->second; g_vm.erase(it); break; }
        }
    }
    if (!size) {
        static std::atomic<int> unk_cnt{0};
        int n = unk_cnt.fetch_add(1, std::memory_order_relaxed);
        if (n < 4) {
            __android_log_print(ANDROID_LOG_WARN, "ACOrigins",
                                "VirtualFree(MEM_RELEASE) unknown base: addr=%llx size=%llx type=%llx",
                                (unsigned long long)addr, (unsigned long long)req_size, (unsigned long long)free_type);
        }
        return 0;
    }
    munmap((void*)addr, (size_t)size);
    return 1;
}
extern "C" uint64_t sh_VirtualProtect(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_VirtualQuery(CPUContext&, uint64_t* a) {
    if (!a[1] || a[2] < 48) return 0;
    uint8_t* p = (uint8_t*)guest_buf(a[1]);
    std::memset(p, 0, 48);
    uint64_t q = a[0] & ~0xFFFull;
    {
        std::lock_guard<std::mutex> g(g_vm_mutex);
        for (const auto& r : g_vm) {
            if (q >= r.first && q < r.first + r.second) {
                *(uint64_t*)(p + 0) = q;
                *(uint64_t*)(p + 8) = r.first;
                *(uint32_t*)(p + 16) = 0x04;              // AllocationProtect = PAGE_READWRITE
                *(uint64_t*)(p + 24) = (r.first + r.second) - q;
                *(uint32_t*)(p + 32) = 0x1000;            // State = MEM_COMMIT
                *(uint32_t*)(p + 36) = 0x04;              // Protect = PAGE_READWRITE
                *(uint32_t*)(p + 40) = 0x20000;           // Type = MEM_PRIVATE
                return 48;
            }
        }
    }
    *(uint64_t*)(p + 0) = q;
    *(uint64_t*)(p + 8) = q;
    *(uint32_t*)(p + 16) = 0x04;
    *(uint64_t*)(p + 24) = 0x10000; // MEM_FREE 64KB chunk
    *(uint32_t*)(p + 32) = 0x10000; // State = MEM_FREE
    *(uint32_t*)(p + 36) = 0x01;    // PAGE_NOACCESS
    *(uint32_t*)(p + 40) = 0;
    return 48;
}
extern "C" uint64_t sh_GetSystemInfo(CPUContext&, uint64_t* a) {
    if (!a[0]) return 0;
    uint8_t* p = (uint8_t*)guest_buf(a[0]);
    std::memset(p, 0, 48);       // sizeof(SYSTEM_INFO) on x64 is 48 bytes
    *(uint16_t*)(p + 0) = 9;     // PROCESSOR_ARCHITECTURE_AMD64
    *(uint32_t*)(p + 4) = 0x1000;
    *(uint32_t*)(p + 8) = 0x10000;
    *(uint32_t*)(p + 20) = 0x10000000;
    *(uint32_t*)(p + 24) = 0x10000;
    *(uint32_t*)(p + 32) = 64;
    *(uint32_t*)(p + 36) = 0x10000;
    *(uint32_t*)(p + 40) = 0x10000000;
    return 0;
}
extern "C" uint64_t sh_GlobalMemoryStatus(CPUContext&, uint64_t* a) {
    if (!a[0]) return 0;
    uint8_t* p = (uint8_t*)guest_buf(a[0]);
    std::memset(p, 0, 32);
    *(uint32_t*)p = 32;
    *(uint32_t*)(p + 4) = 40;
    *(uint32_t*)(p + 8) = 40;
    *(uint32_t*)(p + 12) = 60;
    return 0;
}
extern "C" uint64_t sh_GlobalMemoryStatusEx(CPUContext&, uint64_t* a) {
    if (!a[0]) return 0;
    uint8_t* p = (uint8_t*)guest_buf(a[0]);
    std::memset(p, 0, 64);
    *(uint32_t*)p = 64;
    *(uint64_t*)(p + 8) = 12ull << 30;
    *(uint64_t*)(p + 16) = 4ull << 30;
    return 1;
}

// ------------------------------------------------------------------ threads/sync
struct GuestThreadExit { uint32_t code; };
[[noreturn]] static void guest_thread_exit(uint64_t code) {
    throw GuestThreadExit{(uint32_t)code};
}
static std::mutex g_sl_mutex;
extern "C" uint64_t sh_CreateThread(CPUContext&, uint64_t* a) {
    uint64_t start = a[2], param = a[3];
    HObj* o = new HObj(); o->kind = HK_THREAD;
    o->count = (a[4] & 4u) ? 1u : 0u; // CREATE_SUSPENDED (logical count only)
    o->th = std::thread([start, param]() {
#if defined(__ANDROID__)
        char tname[16];
        std::snprintf(tname, sizeof(tname), "ac_%llx", (unsigned long long)(start & 0xffffffffull));
        pthread_setname_np(pthread_self(), tname);
#endif
        CPUContext* t = ac_make_context();
        if (!t) return;
        try {
            t->rcx = param;
            ac_dispatch(*t, start);
        } catch (const GuestThreadExit&) {
            // ExitThread/FreeLibraryAndExitThread unwind to this host frame.
        }
        ac_destroy_context(t);
    });
    uint64_t h = handle_new(o);
    if (a[5]) *(uint32_t*)guest_buf(a[5]) = (uint32_t)(h & 0xffffffffu);
    return h;
}
extern "C" uint64_t sh_ExitThread(CPUContext&, uint64_t* a) {
    guest_thread_exit(a[0]);
}
extern "C" uint64_t sh_TerminateThread(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetExitCodeThread(CPUContext&, uint64_t* a) { if (a[1]) *(uint32_t*)guest_buf(a[1]) = 259; return 1; }
extern "C" uint64_t sh_SetThreadPriority(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetThreadPriorityBoost(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetThreadPriority(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SuspendThread(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o || o->kind != HK_THREAD) return 0xffffffff;
    std::lock_guard<std::mutex> g(o->m);
    return o->count++;
}
extern "C" uint64_t sh_ResumeThread(CPUContext&, uint64_t* a) {
    // Host threads start immediately, but preserve Win32's logical suspend
    // count: each resume returns the previous count and decrements it.
    HObj* o = handle_get(a[0]);
    if (!o || o->kind != HK_THREAD) return 0xffffffff;
    std::lock_guard<std::mutex> g(o->m);
    const uint32_t previous = o->count;
    if (o->count) --o->count;
    return previous;
}
extern "C" uint64_t sh_OpenThread(CPUContext&, uint64_t*) { return ~1ull; }
extern "C" uint64_t sh_TerminateProcess(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_DuplicateHandle(CPUContext&, uint64_t* a) { if (a[3]) *(uint64_t*)guest_buf(a[3]) = a[1]; return 1; }
extern "C" uint64_t sh_GetThreadTimes(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetThreadIdealProcessor(CPUContext&, uint64_t*) { return 0xffffffff; }
extern "C" uint64_t sh_GetThreadContext(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SetThreadContext(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GetThreadPriorityBoost(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CreateToolhelp32Snapshot(CPUContext&, uint64_t*) { return ~0ull; }
extern "C" uint64_t sh_Thread32First(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_Thread32Next(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_Module32First(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_Module32Next(CPUContext&, uint64_t*) { return 0; }

// critical sections
// NOTE: returns BOOL-success (nonzero). InitializeCriticalSectionEx and
// InitializeCriticalSectionAndSpinCount must report success or the UCRT's
// __scrt_initialize_crt fails and the process fastfails (int 0x29, code 7).
extern "C" uint64_t sh_InitializeCriticalSection(CPUContext&, uint64_t* a) {
    CsShard& sh = g_cs_shards[sync_shard_idx(a[0])];
    std::lock_guard<std::mutex> g(sh.mtx);
    sh.map[a[0]] = std::make_shared<std::recursive_mutex>();
    sh.gen.fetch_add(1ull, std::memory_order_release);
    return 1;
}
extern "C" uint64_t sh_InitializeCriticalSectionEx(CPUContext& c, uint64_t* a) { return sh_InitializeCriticalSection(c, a); }
extern "C" uint64_t sh_InitializeCriticalSectionAndSpinCount(CPUContext& c, uint64_t* a) { return sh_InitializeCriticalSection(c, a); }
static inline std::recursive_mutex* find_cs(uint64_t addr) {
    if (__builtin_expect(!addr, 0)) return nullptr;
    struct CsCacheSlot {
        uint64_t addr = 0;
        uint64_t gen = 0;
        std::shared_ptr<std::recursive_mutex> mtx;
    };
    static thread_local CsCacheSlot t_cs_cache[16];
    CsShard& sh = g_cs_shards[sync_shard_idx(addr)];
    const uint64_t cur_gen = sh.gen.load(std::memory_order_acquire);
    CsCacheSlot& slot = t_cs_cache[((addr >> 4) ^ (addr >> 9)) & 15u];
    if (__builtin_expect(slot.addr == addr && slot.gen == cur_gen, 1)) {
        return slot.mtx.get();
    }
    std::shared_ptr<std::recursive_mutex> found;
    {
        std::lock_guard<std::mutex> g(sh.mtx);
        auto it = sh.map.find(addr);
        if (it != sh.map.end()) found = it->second;
    }
    if (!found) return nullptr;
    slot.addr = addr;
    slot.gen = cur_gen;
    slot.mtx = std::move(found);
    return slot.mtx.get();
}
extern "C" uint64_t sh_EnterCriticalSection(CPUContext&, uint64_t* a) {
    if (auto* m = find_cs(a[0])) m->lock();
    return 0;
}
extern "C" uint64_t sh_LeaveCriticalSection(CPUContext&, uint64_t* a) {
    if (auto* m = find_cs(a[0])) m->unlock();
    return 0;
}
extern "C" uint64_t sh_TryEnterCriticalSection(CPUContext&, uint64_t* a) {
    auto* m = find_cs(a[0]);
    return m && m->try_lock() ? 1 : 0;
}
extern "C" uint64_t sh_DeleteCriticalSection(CPUContext&, uint64_t* a) {
    CsShard& sh = g_cs_shards[sync_shard_idx(a[0])];
    std::lock_guard<std::mutex> g(sh.mtx);
    sh.map.erase(a[0]);
    sh.gen.fetch_add(1ull, std::memory_order_release);
    return 0;
}
static inline std::shared_mutex* find_srw(uint64_t addr) {
    if (__builtin_expect(!addr, 0)) return nullptr;
    struct SrwCacheSlot {
        uint64_t addr = 0;
        std::shared_ptr<std::shared_mutex> mtx;
    };
    static thread_local SrwCacheSlot t_srw_cache[16];
    SrwCacheSlot& slot = t_srw_cache[((addr >> 4) ^ (addr >> 9)) & 15u];
    if (__builtin_expect(slot.addr == addr, 1)) {
        return slot.mtx.get();
    }
    SrwShard& sh = g_srw_shards[sync_shard_idx(addr)];
    std::shared_ptr<std::shared_mutex> m;
    {
        std::lock_guard<std::mutex> g(sh.mtx);
        auto it = sh.map.find(addr);
        if (it != sh.map.end()) {
            m = it->second;
        } else {
            // Win32 SRWLOCK is valid when zero-initialized (SRWLOCK_INIT) without InitializeSRWLock.
            m = std::make_shared<std::shared_mutex>();
            sh.map.emplace(addr, m);
        }
    }
    slot.addr = addr;
    slot.mtx = std::move(m);
    return slot.mtx.get();
}
extern "C" uint64_t sh_InitializeSRWLock(CPUContext&, uint64_t* a) {
    if (!a[0]) return 0;
    SrwShard& sh = g_srw_shards[sync_shard_idx(a[0])];
    std::lock_guard<std::mutex> g(sh.mtx);
    sh.map.try_emplace(a[0], std::make_shared<std::shared_mutex>());
    return 0;
}
extern "C" uint64_t sh_AcquireSRWLockExclusive(CPUContext&, uint64_t* a) { if (auto m = find_srw(a[0])) m->lock(); return 0; }
extern "C" uint64_t sh_AcquireSRWLockShared(CPUContext&, uint64_t* a) { if (auto m = find_srw(a[0])) m->lock_shared(); return 0; }
extern "C" uint64_t sh_ReleaseSRWLockExclusive(CPUContext&, uint64_t* a) { if (auto m = find_srw(a[0])) m->unlock(); return 0; }
extern "C" uint64_t sh_ReleaseSRWLockShared(CPUContext&, uint64_t* a) { if (auto m = find_srw(a[0])) m->unlock_shared(); return 0; }
extern "C" uint64_t sh_TryAcquireSRWLockExclusive(CPUContext&, uint64_t* a) { auto m = find_srw(a[0]); return m && m->try_lock() ? 1 : 0; }

// events / semaphores / mutexes
static uint64_t make_event(bool manual, bool initial) {
    HObj* o = new HObj(); o->kind = HK_EVENT; o->manual = manual; o->signaled = initial;
    return handle_new(o);
}
extern "C" uint64_t sh_CreateEventA(CPUContext&, uint64_t* a) { return make_event(a[1] != 0, a[2] != 0); }
extern "C" uint64_t sh_CreateEventW(CPUContext&, uint64_t* a) { return make_event(a[1] != 0, a[2] != 0); }
extern "C" uint64_t sh_CreateEventExW(CPUContext&, uint64_t* a) {
    // (lpEventAttributes, lpName, dwFlags: bit0=MANUAL_RESET, bit1=INITIAL_SET, dwDesiredAccess)
    uint32_t fl = (uint32_t)a[2];
    return make_event((fl & 1u) != 0u, (fl & 2u) != 0u);
}
extern "C" uint64_t sh_SetEvent(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o) return 0;
    { std::lock_guard<std::mutex> g(o->m); o->signaled = true; }
    o->cv.notify_all();
    return 1;
}
extern "C" uint64_t sh_ResetEvent(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o) return 0;
    std::lock_guard<std::mutex> g(o->m); o->signaled = false;
    return 1;
}
extern "C" uint64_t sh_WSAResetEvent(CPUContext& c, uint64_t* a) { return sh_ResetEvent(c, a); }
static inline void consume_wait_obj_locked(HObj* o) {
    if (o->kind == HK_SEMAPHORE) {
        if (o->count > 0) o->count--;
        o->signaled = (o->count > 0);
    } else if (!o->manual) {
        o->signaled = false;
    }
}
extern "C" uint64_t sh_WaitForSingleObject(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o) return kWaitFailed;
    uint32_t ms = a_u32(a, 1);
    if (o->kind == HK_THREAD) {
        if (ms == 0xffffffffu) { if (o->th.joinable()) o->th.join(); return kWaitObject0; }
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (std::chrono::steady_clock::now() < deadline) {
            if (!o->th.joinable()) return kWaitObject0;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return kWaitTimeout;
    }
    std::unique_lock<std::mutex> lk(o->m);
    if (o->signaled) {
        consume_wait_obj_locked(o);
        return kWaitObject0;
    }
    if (ms == 0) return kWaitTimeout;
    bool ok;
    if (ms == 0xffffffffu) { o->cv.wait(lk, [&]{ return o->signaled; }); ok = true; }
    else ok = o->cv.wait_for(lk, std::chrono::milliseconds(ms), [&]{ return o->signaled; });
    if (!ok) return kWaitTimeout;
    consume_wait_obj_locked(o);
    return kWaitObject0;
}
extern "C" uint64_t sh_WaitForSingleObjectEx(CPUContext& c, uint64_t* a) { return sh_WaitForSingleObject(c, a); }
extern "C" uint64_t sh_WaitForMultipleObjects(CPUContext&, uint64_t* a) {
    uint32_t n = a_u32(a, 0);
    uint64_t arr = a[1];
    bool wait_all = a_u32(a, 2) != 0;
    uint32_t ms = a_u32(a, 3);
    if (n > 64) n = 64;
    if (n == 0) return 0xFFFFFFFFu; // WAIT_FAILED
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms == 0xffffffffu ? 0 : ms);
    for (;;) {
        if (wait_all) {
            bool all_ok = true;
            for (uint32_t i = 0; i < n; i++) {
                HObj* o = handle_get(l64(arr + i * 8));
                if (!o) { all_ok = false; break; }
                if (o->kind == HK_THREAD) { if (o->th.joinable()) { all_ok = false; break; } continue; }
                std::lock_guard<std::mutex> g(o->m);
                if (!o->signaled) { all_ok = false; break; }
            }
            if (all_ok) {
                for (uint32_t i = 0; i < n; i++) {
                    HObj* o = handle_get(l64(arr + i * 8));
                    if (!o || o->kind == HK_THREAD) continue;
                    std::lock_guard<std::mutex> g(o->m);
                    consume_wait_obj_locked(o);
                }
                return 0;
            }
        } else {
            for (uint32_t i = 0; i < n; i++) {
                uint64_t h = l64(arr + i * 8);
                HObj* o = handle_get(h);
                if (!o) continue;
                if (o->kind == HK_THREAD) { if (!o->th.joinable()) return i; continue; }
                std::lock_guard<std::mutex> g(o->m);
                if (o->signaled) { consume_wait_obj_locked(o); return i; }
            }
        }
        if (ms == 0) return kWaitTimeout;
        if (ms != 0xffffffffu && std::chrono::steady_clock::now() >= deadline) return kWaitTimeout;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}
extern "C" uint64_t sh_WaitForMultipleObjectsEx(CPUContext& c, uint64_t* a) { return sh_WaitForMultipleObjects(c, a); }
extern "C" uint64_t sh_SignalObjectAndWait(CPUContext& c, uint64_t* a) {
    uint64_t arr[2] = { a[0], 0 };
    sh_SetEvent(c, arr);
    uint64_t w[2] = { a[1], a[2] };
    return sh_WaitForSingleObject(c, w);
}
extern "C" uint64_t sh_CreateSemaphoreA(CPUContext&, uint64_t* a) {
    HObj* o = new HObj(); o->kind = HK_SEMAPHORE; o->count = a_u32(a, 1); o->signaled = o->count > 0;
    return handle_new(o);
}
extern "C" uint64_t sh_CreateSemaphoreW(CPUContext& c, uint64_t* a) { return sh_CreateSemaphoreA(c, a); }
extern "C" uint64_t sh_CreateSemaphoreExW(CPUContext& c, uint64_t* a) {
    // (attrs, init, max, name, flags, access) -> same first 4 args as CreateSemaphoreA
    return sh_CreateSemaphoreA(c, a);
}
extern "C" uint64_t sh_ReleaseSemaphore(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    uint32_t rel = a_u32(a, 1);
    if (!o || o->kind != HK_SEMAPHORE || rel == 0) return 0;
    uint32_t prev = 0;
    {
        std::lock_guard<std::mutex> g(o->m);
        prev = o->count;
        o->count += rel;
        o->signaled = (o->count > 0);
    }
    if (rel == 1) o->cv.notify_one();
    else o->cv.notify_all();
    if (a[2]) *(uint32_t*)guest_buf(a[2]) = prev;
    return 1;
}
extern "C" uint64_t sh_CreateMutexA(CPUContext&, uint64_t* a) {
    HObj* o = new HObj(); o->kind = HK_MUTEX; o->signaled = true; o->manual = true;
    return handle_new(o);
}
extern "C" uint64_t sh_CreateMutexW(CPUContext& c, uint64_t* a) { return sh_CreateMutexA(c, a); }
extern "C" uint64_t sh_OpenMutexA(CPUContext&, uint64_t*) { return ~1ull; }
extern "C" uint64_t sh_ReleaseMutex(CPUContext&, uint64_t*) { return 1; }
struct CvEntry {
    std::mutex m;
    std::condition_variable cv;
};
struct CvShard {
    std::mutex mtx;
    std::unordered_map<uint64_t, std::shared_ptr<CvEntry>> map;
};
static CvShard g_cv_shards[kSyncShards];
static std::shared_ptr<CvEntry> find_cv(uint64_t addr) {
    if (!addr) return nullptr;
    CvShard& sh = g_cv_shards[sync_shard_idx(addr)];
    std::lock_guard<std::mutex> g(sh.mtx);
    auto it = sh.map.find(addr);
    if (it != sh.map.end()) return it->second;
    auto e = std::make_shared<CvEntry>();
    sh.map.emplace(addr, e);
    return e;
}
extern "C" uint64_t sh_InitializeConditionVariable(CPUContext&, uint64_t* a) {
    if (a[0]) {
        std::memset(guest_buf(a[0]), 0, 8);
        CvShard& sh = g_cv_shards[sync_shard_idx(a[0])];
        std::lock_guard<std::mutex> g(sh.mtx);
        sh.map.try_emplace(a[0], std::make_shared<CvEntry>());
    }
    return 0;
}
extern "C" uint64_t sh_SleepConditionVariableCS(CPUContext&, uint64_t* a) {
    auto e = find_cv(a[0]);
    auto* cs = find_cs(a[1]);
    uint32_t ms = a_u32(a, 2);
    if (!e) { set_last_error(87u); return 0; }
    bool ok = true;
    {
        std::unique_lock<std::mutex> lk(e->m);
        if (cs) cs->unlock();
        if (ms == 0xFFFFFFFFu) {
            e->cv.wait(lk);
        } else {
            ok = (e->cv.wait_for(lk, std::chrono::milliseconds(ms)) == std::cv_status::no_timeout);
        }
    }
    if (cs) cs->lock();
    if (!ok) { set_last_error(1460u); return 0; } // ERROR_TIMEOUT
    return 1;
}
extern "C" uint64_t sh_SleepConditionVariableSRW(CPUContext&, uint64_t* a) {
    // (cv, srw, ms, flags: bit0=LOCKMODE_SHARED)
    auto e = find_cv(a[0]);
    auto* srw = find_srw(a[1]);
    uint32_t ms = a_u32(a, 2);
    bool shared = (a_u32(a, 3) & 1u) != 0u;
    if (!e) { set_last_error(87u); return 0; }
    bool ok = true;
    {
        std::unique_lock<std::mutex> lk(e->m);
        if (srw) {
            if (shared) srw->unlock_shared();
            else srw->unlock();
        }
        if (ms == 0xFFFFFFFFu) {
            e->cv.wait(lk);
        } else {
            ok = (e->cv.wait_for(lk, std::chrono::milliseconds(ms)) == std::cv_status::no_timeout);
        }
    }
    if (srw) {
        if (shared) srw->lock_shared();
        else srw->lock();
    }
    if (!ok) { set_last_error(1460u); return 0; } // ERROR_TIMEOUT
    return 1;
}
extern "C" uint64_t sh_WakeConditionVariable(CPUContext&, uint64_t* a) {
    if (auto e = find_cv(a[0])) {
        std::lock_guard<std::mutex> lk(e->m);
        e->cv.notify_one();
    }
    return 0;
}
extern "C" uint64_t sh_WakeAllConditionVariable(CPUContext&, uint64_t* a) {
    if (auto e = find_cv(a[0])) {
        std::lock_guard<std::mutex> lk(e->m);
        e->cv.notify_all();
    }
    return 0;
}

// TLS
extern "C" uint64_t sh_TlsAlloc(CPUContext&, uint64_t*) {
    std::lock_guard<std::mutex> g(g_tls_mutex);
    for (int i = 1; i < 128; i++) if (!t_tls_used[i]) { t_tls_used[i] = true; return i; }
    return 0xffffffffu;
}
extern "C" uint64_t sh_TlsGetValue(CPUContext&, uint64_t* a) { uint32_t i = a_u32(a, 0); return i < 128 ? (uint64_t)t_tls[i] : 0; }
extern "C" uint64_t sh_TlsSetValue(CPUContext&, uint64_t* a) { uint32_t i = a_u32(a, 0); if (i < 128) { t_tls[i] = (void*)a[1]; return 1; } return 0; }
extern "C" uint64_t sh_TlsFree(CPUContext&, uint64_t* a) {
    uint32_t i = a_u32(a, 0);
    std::lock_guard<std::mutex> g(g_tls_mutex);
    if (i < 128) t_tls_used[i] = false;
    return 1;
}
extern "C" uint64_t sh_FlsAlloc(CPUContext& c, uint64_t* a) { return sh_TlsAlloc(c, a); }
extern "C" uint64_t sh_FlsGetValue(CPUContext& c, uint64_t* a) { return sh_TlsGetValue(c, a); }
extern "C" uint64_t sh_FlsSetValue(CPUContext& c, uint64_t* a) { return sh_TlsSetValue(c, a); }
extern "C" uint64_t sh_FlsFree(CPUContext& c, uint64_t* a) { return sh_TlsFree(c, a); }

// SLIST
static std::mutex g_slist_mutex;
extern "C" uint64_t sh_InitializeSListHead(CPUContext&, uint64_t* a) { if (a[0]) std::memset(guest_buf(a[0]), 0, 16); return 0; }
extern "C" uint64_t sh_InterlockedPushEntrySList(CPUContext&, uint64_t* a) {
    std::lock_guard<std::mutex> g(g_slist_mutex);
    uint64_t head = a[0], entry = a[1];
    uint64_t old = l64(head);
    if (entry) { s64(entry, old); s64(head, entry); }
    return old;
}
extern "C" uint64_t sh_InterlockedPopEntrySList(CPUContext&, uint64_t* a) {
    std::lock_guard<std::mutex> g(g_slist_mutex);
    uint64_t head = a[0];
    uint64_t e = l64(head);
    if (e) s64(head, l64(e));
    return e;
}
extern "C" uint64_t sh_InterlockedFlushSList(CPUContext&, uint64_t* a) {
    std::lock_guard<std::mutex> g(g_slist_mutex);
    uint64_t head = a[0];
    uint64_t e = l64(head);
    if (a[0]) std::memset(guest_buf(head), 0, 16);
    return e;
}
extern "C" uint64_t sh_QueryDepthSList(CPUContext&, uint64_t* a) { return a[0] ? (l16(a[0]) & 0xffff) : 0; }

// ------------------------------------------------------------------ modules
extern "C" uint64_t sh_GetModuleHandleA(CPUContext&, uint64_t*) { return kImageBase; }
extern "C" uint64_t sh_GetModuleHandleW(CPUContext&, uint64_t*) { return kImageBase; }
extern "C" uint64_t sh_GetModuleHandleExA(CPUContext&, uint64_t* a) { if (a[2]) *(uint64_t*)guest_buf(a[2]) = kImageBase; return 1; }
extern "C" uint64_t sh_GetModuleHandleExW(CPUContext&, uint64_t* a) { if (a[2]) *(uint64_t*)guest_buf(a[2]) = kImageBase; return 1; }
static bool is_absent_optional_dll(const std::string& raw) {
    if (raw.empty()) return false;
    size_t slash = raw.find_last_of("\\/");
    std::string base = (slash == std::string::npos) ? raw : raw.substr(slash + 1);
    for (char& ch : base) if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
    return base == "opencl.dll" || base == "opencl";
}
extern "C" uint64_t sh_LoadLibraryA(CPUContext&, uint64_t* a) {
    if (a[0] && is_absent_optional_dll(read_ansi(a[0]))) { set_last_error(126); return 0; }
    return 0x50000000ull;
}
extern "C" uint64_t sh_LoadLibraryW(CPUContext&, uint64_t* a) {
    if (a[0] && is_absent_optional_dll(wide_to_utf8(read_wide(a[0])))) { set_last_error(126); return 0; }
    return 0x50000000ull;
}
extern "C" uint64_t sh_LoadLibraryExA(CPUContext&, uint64_t* a) {
    if (a[0] && is_absent_optional_dll(read_ansi(a[0]))) { set_last_error(126); return 0; }
    return 0x50000000ull;
}
extern "C" uint64_t sh_LoadLibraryExW(CPUContext&, uint64_t* a) {
    if (a[0] && is_absent_optional_dll(wide_to_utf8(read_wide(a[0])))) { set_last_error(126); return 0; }
    return 0x50000000ull;
}
extern "C" uint64_t sh_FreeLibrary(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_FreeLibraryAndExitThread(CPUContext&, uint64_t* a) {
    guest_thread_exit(a[1]);
}
extern "C" uint64_t sh_GetModuleFileNameA(CPUContext&, uint64_t* a) {
    std::string s = "C:\\ACOrigins.exe";
    uint32_t cap = a_u32(a, 2);
    if (!a[1] || cap == 0) { set_last_error(122); return 0; }
    write_ansi(a[1], s, (size_t)cap);
    if ((size_t)cap <= s.size()) { set_last_error(122); return cap; }
    return (uint64_t)s.size();
}
extern "C" uint64_t sh_GetModuleFileNameW(CPUContext&, uint64_t* a) {
    std::u16string s = u"C:\\ACOrigins.exe";
    uint32_t cap = a_u32(a, 2);
    if (!a[1] || cap == 0) { set_last_error(122); return 0; }
    write_wide(a[1], s, (size_t)cap);
    if ((size_t)cap <= s.size()) { set_last_error(122); return cap; }
    return (uint64_t)s.size();
}
extern "C" uint64_t sh_GetCommandLineA(CPUContext&, uint64_t*) {
    static char cmd[] = "ACOrigins.exe"; return (uint64_t)cmd;
}
extern "C" uint64_t sh_GetCommandLineW(CPUContext&, uint64_t*) {
    static char16_t cmd[] = u"ACOrigins.exe"; return (uint64_t)cmd;
}
extern "C" uint64_t sh_GetEnvironmentStringsW(CPUContext&, uint64_t*) {
    static char16_t env[] = u"PATH=C:\\\0TEMP=C:\\Temp\0\0"; return (uint64_t)env;
}
extern "C" uint64_t sh_FreeEnvironmentStringsW(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_FreeEnvironmentStringsA(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetEnvironmentStrings(CPUContext&, uint64_t*) {
    static char env[] = "PATH=C:\\\0TEMP=C:\\Temp\0\0"; return (uint64_t)env;
}
extern "C" uint64_t sh_GetEnvironmentVariableA(CPUContext&, uint64_t* a) {
    const char* v = a[0] ? std::getenv(guest_cstr(a[0])) : nullptr;
    if (!v) return 0;
    size_t len = std::strlen(v);
    uint32_t cap = a_u32(a, 2);
    if (a[1] && cap > len) { write_ansi(a[1], v, (size_t)cap); return (uint64_t)len; }
    return (uint64_t)(len + 1);
}
extern "C" uint64_t sh_GetEnvironmentVariableW(CPUContext&, uint64_t* a) {
    std::u16string name = read_wide(a[0]);
    const char* v = name.empty() ? nullptr : std::getenv(wide_to_utf8(name).c_str());
    if (!v) return 0;
    std::u16string w = utf8_to_wide(v);
    uint32_t cap = a_u32(a, 2);
    if (a[1] && cap > w.size()) { write_wide(a[1], w, (size_t)cap); return (uint64_t)w.size(); }
    return (uint64_t)(w.size() + 1);
}
extern "C" uint64_t sh_SetEnvironmentVariableA(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetEnvironmentVariableW(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_ExpandEnvironmentStringsA(CPUContext&, uint64_t* a) {
    std::string s = read_ansi(a[0]); write_ansi(a[1], s, (size_t)(a[2] ? a[2] : s.size() + 1));
    return (uint64_t)s.size() + 1;
}
extern "C" uint64_t sh_ExpandEnvironmentStringsW(CPUContext&, uint64_t* a) {
    std::u16string s = read_wide(a[0]); write_wide(a[1], s, (size_t)(a[2] ? a[2] : s.size() + 1));
    return (uint64_t)s.size() + 1;
}
static uint64_t path_out(uint64_t cap, uint64_t dst, const std::string& s) {
    if (cap <= s.size()) return (uint64_t)s.size() + 1;
    if (dst) write_ansi(dst, s, (size_t)cap);
    return (uint64_t)s.size();
}
static uint64_t path_out(uint64_t cap, uint64_t dst, const std::u16string& s) {
    if (cap <= s.size()) return (uint64_t)s.size() + 1;
    if (dst) write_wide(dst, s, (size_t)cap);
    return (uint64_t)s.size();
}
extern "C" uint64_t sh_GetCurrentDirectoryA(CPUContext&, uint64_t* a) { return path_out(a_u32(a, 0), a[1], std::string("C:\\")); }
extern "C" uint64_t sh_GetCurrentDirectoryW(CPUContext&, uint64_t* a) { return path_out(a_u32(a, 0), a[1], std::u16string(u"C:\\")); }
extern "C" uint64_t sh_SetCurrentDirectoryW(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetTempPathA(CPUContext&, uint64_t* a) { return path_out(a_u32(a, 0), a[1], std::string("/data/local/tmp/")); }
extern "C" uint64_t sh_GetTempPathW(CPUContext&, uint64_t* a) { return path_out(a_u32(a, 0), a[1], std::u16string(u"/data/local/tmp/")); }
extern "C" uint64_t sh_GetSystemDirectoryA(CPUContext&, uint64_t* a) { return path_out(a_u32(a, 1), a[0], std::string("C:\\Windows\\System32")); }
extern "C" uint64_t sh_GetSystemDirectoryW(CPUContext&, uint64_t* a) { return path_out(a_u32(a, 1), a[0], std::u16string(u"C:\\Windows\\System32")); }
extern "C" uint64_t sh_GetWindowsDirectoryA(CPUContext&, uint64_t* a) { return path_out(a_u32(a, 1), a[0], std::string("C:\\Windows")); }
extern "C" uint64_t sh_GetFullPathNameA(CPUContext&, uint64_t* a) { std::string s = read_ansi(a[0]); write_ansi(a[2], s, (size_t)(a[1] ? a[1] : s.size() + 1)); return (uint64_t)s.size(); }
extern "C" uint64_t sh_GetFullPathNameW(CPUContext&, uint64_t* a) { std::u16string s = read_wide(a[0]); write_wide(a[2], s, (size_t)(a[1] ? a[1] : s.size() + 1)); return (uint64_t)s.size(); }
extern "C" uint64_t sh_GetDriveTypeW(CPUContext&, uint64_t*) { return 3; }
extern "C" uint64_t sh_GetDiskFreeSpaceA(CPUContext&, uint64_t* a) { if (a[1]) *(uint32_t*)guest_buf(a[1]) = 8; if (a[2]) *(uint32_t*)guest_buf(a[2]) = 4096; if (a[3]) *(uint32_t*)guest_buf(a[3]) = 1000000; if (a[4]) *(uint32_t*)guest_buf(a[4]) = 500000000; return 1; }
extern "C" uint64_t sh_GetDiskFreeSpaceW(CPUContext& c, uint64_t* a) { return sh_GetDiskFreeSpaceA(c, a); }
extern "C" uint64_t sh_GetLogicalDriveStringsA(CPUContext&, uint64_t* a) { std::string s = "C:\\"; write_ansi(a[1], s, a[0] ? (size_t)a[0] : 4); return (uint64_t)s.size() + 1; }
extern "C" uint64_t sh_GetComputerNameExA(CPUContext&, uint64_t* a) {
    std::string s = "android";
    write_ansi(a[1], s, (size_t)(a[2] ? (uint32_t)l32(a[2]) : s.size() + 1));
    if (a[2]) s32(a[2], (uint32_t)s.size());
    return 1;
}
extern "C" uint64_t sh_GetUserNameA(CPUContext&, uint64_t* a) { std::string s = "player"; write_ansi(a[0], s, a[1] ? (size_t)a[1] : s.size() + 1); if (a[1]) *(uint32_t*)guest_buf(a[1]) = (uint32_t)s.size(); return 1; }
extern "C" uint64_t sh_GetVersion(CPUContext&, uint64_t*) { return 0x0A00A3C4u; }
extern "C" uint64_t sh_GetVersionExA(CPUContext&, uint64_t* a) {
    if (!a[0]) return 0;
    uint8_t* p = (uint8_t*)guest_buf(a[0]);
    uint32_t sz = *(uint32_t*)p;
    std::memset(p, 0, std::min<uint32_t>(sz ? sz : 276, 276));
    *(uint32_t*)p = 276;
    *(uint32_t*)(p + 4) = 10; *(uint32_t*)(p + 8) = 0; *(uint32_t*)(p + 12) = 19045;
    *(uint32_t*)(p + 16) = 2; *(uint16_t*)(p + 20) = 0;
    return 1;
}
extern "C" uint64_t sh_GetVersionExW(CPUContext& c, uint64_t* a) { return sh_GetVersionExA(c, a); }
extern "C" uint64_t sh_VerifyVersionInfoA(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_VerifyVersionInfoW(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_VerSetConditionMask(CPUContext&, uint64_t* a) { return a[0]; }
extern "C" uint64_t sh_GetSystemPowerStatus(CPUContext&, uint64_t* a) {
    if (a[0]) { uint8_t* p = (uint8_t*)guest_buf(a[0]); std::memset(p, 0, 12); p[0] = 1; p[1] = 255; p[2] = 100; p[3] = 1; p[4] = 100; }
    return 1;
}
extern "C" uint64_t sh_MulDiv(CPUContext&, uint64_t* a) {
    int64_t n = (int64_t)a[0], d = (int64_t)a[2];
    if (!d) return 0xffffffffu;
    return (uint64_t)((n * (int64_t)a[1]) / d);
}

// ------------------------------------------------------------------ multipart conversions
extern "C" uint64_t sh_MultiByteToWideChar(CPUContext&, uint64_t* a) {
    uint32_t cp = a_u32(a, 0); (void)cp;
    int32_t cb = (int32_t)a_u32(a, 3);
    int32_t cch = (int32_t)a_u32(a, 5);
    if (a[2] == 0 || cb == 0) { set_last_error(87); return 0; }
    bool incl_nul = (cb < 0);
    std::string s = incl_nul ? read_ansi(a[2]) : std::string(guest_cstr(a[2]), (size_t)cb);
    std::u16string w = utf8_to_wide(s);
    size_t needed = w.size() + (incl_nul ? 1u : 0u);
    if (cch == 0) return (uint64_t)needed;
    if (a[4] == 0 || cch < 0) { set_last_error(87); return 0; }
    uint16_t* dst = (uint16_t*)xlate(a[4]);
    if (needed > (size_t)cch) {
        for (size_t i = 0; i < (size_t)cch && i < w.size(); i++) dst[i] = (uint16_t)w[i];
        set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    for (size_t i = 0; i < w.size(); i++) dst[i] = (uint16_t)w[i];
    if (incl_nul) dst[w.size()] = 0;
    return (uint64_t)needed;
}
extern "C" uint64_t sh_WideCharToMultiByte(CPUContext&, uint64_t* a) {
    if (a[7]) s32(a[7], 0);
    int32_t cch = (int32_t)a_u32(a, 3);
    int32_t cb = (int32_t)a_u32(a, 5);
    if (a[2] == 0 || cch == 0) { set_last_error(87); return 0; }
    bool incl_nul = (cch < 0);
    std::u16string w;
    if (incl_nul) {
        w = read_wide(a[2]);
    } else {
        const uint16_t* p = (const uint16_t*)xlate(a[2]);
        w.reserve((size_t)cch);
        for (int32_t i = 0; i < cch; i++) w.push_back((char16_t)p[i]);
    }
    std::string s = wide_to_utf8(w);
    size_t needed = s.size() + (incl_nul ? 1u : 0u);
    if (cb == 0) return (uint64_t)needed;
    if (a[4] == 0 || cb < 0) { set_last_error(87); return 0; }
    char* dst = guest_buf(a[4]);
    if (needed > (size_t)cb) {
        if (!s.empty()) std::memcpy(dst, s.data(), std::min<size_t>(s.size(), (size_t)cb));
        set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    if (!s.empty()) std::memcpy(dst, s.data(), s.size());
    if (incl_nul) dst[s.size()] = 0;
    return (uint64_t)needed;
}

// ------------------------------------------------------------------ startup
extern "C" uint64_t sh_GetStartupInfoA(CPUContext&, uint64_t* a) { if (a[0]) { std::memset(guest_buf(a[0]), 0, 104); *(uint32_t*)guest_buf(a[0]) = 104; } return 0; }
extern "C" uint64_t sh_GetStartupInfoW(CPUContext& c, uint64_t* a) { return sh_GetStartupInfoA(c, a); }

// ------------------------------------------------------------------ CRT
extern "C" uint64_t sh_memcpy(CPUContext&, uint64_t* a) { std::memcpy((void*)xlate(a[0]), (const void*)xlate(a[1]), (size_t)a[2]); return a[0]; }
extern "C" uint64_t sh_memmove(CPUContext&, uint64_t* a) { std::memmove((void*)xlate(a[0]), (const void*)xlate(a[1]), (size_t)a[2]); return a[0]; }
extern "C" uint64_t sh_memset(CPUContext&, uint64_t* a) { std::memset((void*)xlate(a[0]), (int)a[1], (size_t)a[2]); return a[0]; }
extern "C" uint64_t sh_memcmp(CPUContext&, uint64_t* a) { return (uint64_t)(int64_t)std::memcmp((const void*)xlate(a[0]), (const void*)xlate(a[1]), (size_t)a[2]); }
extern "C" uint64_t sh_memcpy_s(CPUContext&, uint64_t* a) {
    if (a[3] > a[2]) { if (a[0] && a[2]) *(uint8_t*)guest_buf(a[0]) = 0; return 34; }
    if (a[3]) std::memcpy((void*)xlate(a[0]), (const void*)xlate(a[2]), (size_t)a[3]);
    return 0;
}
extern "C" uint64_t sh_strcpy_s(CPUContext&, uint64_t* a) {
    size_t n = std::strlen(guest_cstr(a[2])); if (n + 1 > a[1]) { if (a[1]) guest_buf(a[0])[0] = 0; return 34; }
    std::memcpy(guest_buf(a[0]), guest_cstr(a[2]), n + 1); return 0;
}
extern "C" uint64_t sh_strncpy_s(CPUContext&, uint64_t* a) {
    size_t cap = (size_t)a[1]; const char* s = guest_cstr(a[2]); size_t n = std::min(std::strlen(s), (size_t)a[3]);
    if (cap && n >= cap) { guest_buf(a[0])[0] = 0; return 34; }
    std::memcpy(guest_buf(a[0]), s, n); if (cap) guest_buf(a[0])[n] = 0; return 0;
}
extern "C" uint64_t sh_strcat_s(CPUContext&, uint64_t* a) {
    size_t c = std::strlen(guest_cstr(a[0])); size_t n = std::strlen(guest_cstr(a[2]));
    if (c + n + 1 > a[1]) { if (a[1]) guest_buf(a[0])[0] = 0; return 34; }
    std::memcpy(guest_buf(a[0]) + c, guest_cstr(a[2]), n + 1); return 0;
}
extern "C" uint64_t sh_strcmp(CPUContext&, uint64_t* a) { return (uint64_t)(int64_t)std::strcmp(guest_cstr(a[0]), guest_cstr(a[1])); }
extern "C" uint64_t sh_strncmp(CPUContext&, uint64_t* a) { return (uint64_t)(int64_t)std::strncmp(guest_cstr(a[0]), guest_cstr(a[1]), (size_t)a[2]); }
static int ci_cmp(const char* x, const char* y) {
    for (;; x++, y++) { int a = std::tolower((unsigned char)*x), b = std::tolower((unsigned char)*y);
        if (a != b || !a) return a - b; }
}
extern "C" uint64_t sh__stricmp(CPUContext&, uint64_t* a) { return (uint64_t)(int64_t)ci_cmp(guest_cstr(a[0]), guest_cstr(a[1])); }
extern "C" uint64_t sh__strnicmp(CPUContext&, uint64_t* a) {
    size_t n = (size_t)a[2]; const char* x = guest_cstr(a[0]); const char* y = guest_cstr(a[1]);
    for (size_t i = 0; i < n; i++) { int p = std::tolower((unsigned char)x[i]), q = std::tolower((unsigned char)y[i]);
        if (p != q || !p) return (uint64_t)(int64_t)(p - q); }
    return 0;
}
extern "C" uint64_t sh_strchr(CPUContext&, uint64_t* a) { const char* p = std::strchr(guest_cstr(a[0]), (int)a[1]); return p ? (uint64_t)(p - (char*)xlate(a[0]) + a[0]) : 0; }
extern "C" uint64_t sh_strrchr(CPUContext&, uint64_t* a) { const char* p = std::strrchr(guest_cstr(a[0]), (int)a[1]); return p ? (uint64_t)(p - (char*)xlate(a[0]) + a[0]) : 0; }
extern "C" uint64_t sh_strstr(CPUContext&, uint64_t* a) { const char* p = std::strstr(guest_cstr(a[0]), guest_cstr(a[1])); return p ? (uint64_t)(p - (char*)xlate(a[0]) + a[0]) : 0; }
extern "C" uint64_t sh_strnlen(CPUContext&, uint64_t* a) { return (uint64_t)strnlen(guest_cstr(a[0]), (size_t)a[1]); }
extern "C" uint64_t sh__strdup(CPUContext&, uint64_t* a) {
    const char* s = guest_cstr(a[0]); size_t n = std::strlen(s) + 1; char* p = (char*)std::malloc(n);
    if (p) std::memcpy(p, s, n); return (uint64_t)p;
}
extern "C" uint64_t sh__strlwr(CPUContext&, uint64_t* a) { for (char* p = guest_buf(a[0]); *p; p++) *p = (char)std::tolower((unsigned char)*p); return a[0]; }
extern "C" uint64_t sh_strtoul(CPUContext&, uint64_t* a) { return (uint64_t)std::strtoul(guest_cstr(a[0]), nullptr, 10); }
extern "C" uint64_t sh__strtoui64(CPUContext&, uint64_t* a) { return (uint64_t)std::strtoull(guest_cstr(a[0]), nullptr, (int)a[2]); }
extern "C" uint64_t sh_strtod(CPUContext&, uint64_t* a) { return 0; } // float return handled by wrapper
extern "C" uint64_t sh_atoi(CPUContext&, uint64_t* a) { return (uint64_t)(int64_t)std::atoi(guest_cstr(a[0])); }
extern "C" uint64_t sh_atol(CPUContext&, uint64_t* a) { return (uint64_t)(int64_t)std::atol(guest_cstr(a[0])); }
extern "C" uint64_t sh__atoi64(CPUContext&, uint64_t* a) { return (uint64_t)(int64_t)std::strtoll(guest_cstr(a[0]), nullptr, 10); }
extern "C" uint64_t sh_strnlen(CPUContext&, uint64_t* a);
extern "C" uint64_t sh_setlocale(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_getenv(CPUContext&, uint64_t* a) { const char* v = std::getenv(guest_cstr(a[0])); return (uint64_t)v; }
extern "C" uint64_t sh__wgetenv(CPUContext&, uint64_t* a) {
    std::u16string n = read_wide(a[0]); const char* v = std::getenv(wide_to_utf8(n).c_str());
    if (!v) return 0;
    static thread_local std::u16string buf; buf = utf8_to_wide(v); return (uint64_t)buf.c_str();
}
extern "C" uint64_t sh__wcsdup(CPUContext&, uint64_t* a) {
    std::u16string s = read_wide(a[0]); uint16_t* p = (uint16_t*)std::malloc((s.size() + 1) * 2);
    if (p) { for (size_t i = 0; i < s.size(); i++) p[i] = (uint16_t)s[i]; p[s.size()] = 0; } return (uint64_t)p;
}
static int wcscmp16(const std::u16string& x, const std::u16string& y) { return x == y ? 0 : (x < y ? -1 : 1); }
extern "C" uint64_t sh_wcsncmp(CPUContext&, uint64_t* a) { return (uint64_t)(int64_t)wcscmp16(read_wide(a[0]).substr(0, (size_t)a[2]), read_wide(a[1]).substr(0, (size_t)a[2])); }
static int wci_cmp(const std::u16string& x, const std::u16string& y) {
    size_t n = std::min(x.size(), y.size());
    for (size_t i = 0; i < n; i++) { int p = std::tolower((int)x[i]), q = std::tolower((int)y[i]); if (p != q) return p - q; }
    return (int)x.size() - (int)y.size();
}
extern "C" uint64_t sh__wcsicmp(CPUContext&, uint64_t* a) { return (uint64_t)(int64_t)wci_cmp(read_wide(a[0]), read_wide(a[1])); }
extern "C" uint64_t sh__wcsnicmp(CPUContext&, uint64_t* a) { return (uint64_t)(int64_t)wci_cmp(read_wide(a[0]).substr(0, (size_t)a[2]), read_wide(a[1]).substr(0, (size_t)a[2])); }
extern "C" uint64_t sh_wcsrchr(CPUContext&, uint64_t* a) {
    const uint16_t* p = (const uint16_t*)xlate(a[0]); size_t n = read_wide(a[0]).size();
    for (size_t i = n; i-- > 0;) if (p[i] == (uint16_t)a[1]) return a[0] + i * 2;
    return 0;
}
extern "C" uint64_t sh_wcschr(CPUContext&, uint64_t* a) {
    const uint16_t* p = (const uint16_t*)xlate(a[0]); size_t n = read_wide(a[0]).size();
    for (size_t i = 0; i <= n; i++) if (p[i] == (uint16_t)a[1]) return a[0] + i * 2;
    return 0;
}
extern "C" uint64_t sh_wcsstr(CPUContext&, uint64_t* a) {
    std::u16string h = read_wide(a[0]), n = read_wide(a[1]); size_t p = h.find(n);
    return p == std::u16string::npos ? 0 : a[0] + p * 2;
}
extern "C" uint64_t sh__wcslwr(CPUContext&, uint64_t* a) {
    uint16_t* p = (uint16_t*)guest_buf(a[0]); for (; *p; p++) *p = (uint16_t)std::tolower((int)*p); return a[0];
}
extern "C" uint64_t sh_wcscpy_s(CPUContext&, uint64_t* a) {
    std::u16string s = read_wide(a[2]); if (s.size() + 1 > a[1]) { if (a[1]) *(uint16_t*)guest_buf(a[0]) = 0; return 34; }
    write_wide(a[0], s, (size_t)a[1]); return 0;
}
extern "C" uint64_t sh_wcsncpy_s(CPUContext&, uint64_t* a) {
    std::u16string s = read_wide(a[2]).substr(0, (size_t)a[3]);
    if (s.size() + 1 > a[1]) { if (a[1]) *(uint16_t*)guest_buf(a[0]) = 0; return 34; }
    write_wide(a[0], s, (size_t)a[1]); return 0;
}
extern "C" uint64_t sh_wcscat_s(CPUContext&, uint64_t* a) {
    std::u16string x = read_wide(a[0]), y = read_wide(a[2]);
    if (x.size() + y.size() + 1 > a[1]) { if (a[1]) *(uint16_t*)guest_buf(a[0]) = 0; return 34; }
    x += y; write_wide(a[0], x, (size_t)a[1]); return 0;
}
extern "C" uint64_t sh_wcsncat_s(CPUContext&, uint64_t* a) {
    std::u16string x = read_wide(a[0]), y = read_wide(a[2]).substr(0, (size_t)a[3]);
    if (x.size() + y.size() + 1 > a[1]) { if (a[1]) *(uint16_t*)guest_buf(a[0]) = 0; return 34; }
    x += y; write_wide(a[0], x, (size_t)a[1]); return 0;
}
extern "C" uint64_t sh_wcstol(CPUContext&, uint64_t* a) { return (uint64_t)(int64_t)std::strtoll(wide_to_utf8(read_wide(a[0])).c_str(), nullptr, (int)a[2]); }
extern "C" uint64_t sh_wcstoul(CPUContext&, uint64_t* a) { return (uint64_t)std::strtoull(wide_to_utf8(read_wide(a[0])).c_str(), nullptr, 10); }
extern "C" uint64_t sh_towlower(CPUContext&, uint64_t* a) { return (uint64_t)std::tolower((int)a[0]); }
extern "C" uint64_t sh_tolower(CPUContext&, uint64_t* a) { return (uint64_t)std::tolower((int)a[0]); }
extern "C" uint64_t sh_toupper(CPUContext&, uint64_t* a) { return (uint64_t)std::toupper((int)a[0]); }
extern "C" uint64_t sh_isdigit(CPUContext&, uint64_t* a) { return (uint64_t)(std::isdigit((int)a[0]) ? 1 : 0); }
extern "C" uint64_t sh_isalpha(CPUContext&, uint64_t* a) { return (uint64_t)(std::isalpha((int)a[0]) ? 1 : 0); }
extern "C" uint64_t sh_isalnum(CPUContext&, uint64_t* a) { return (uint64_t)(std::isalnum((int)a[0]) ? 1 : 0); }
extern "C" uint64_t sh_isspace(CPUContext&, uint64_t* a) { return (uint64_t)(std::isspace((int)a[0]) ? 1 : 0); }
extern "C" uint64_t sh_isxdigit(CPUContext&, uint64_t* a) { return (uint64_t)(std::isxdigit((int)a[0]) ? 1 : 0); }
extern "C" uint64_t sh_iswspace(CPUContext&, uint64_t* a) { return (uint64_t)(std::iswspace((wint_t)a[0]) ? 1 : 0); }
extern "C" uint64_t sh_iswdigit(CPUContext&, uint64_t* a) { return (uint64_t)(std::iswdigit((wint_t)a[0]) ? 1 : 0); }
extern "C" uint64_t sh_iswprint(CPUContext&, uint64_t* a) { return (uint64_t)(std::iswprint((wint_t)a[0]) ? 1 : 0); }
extern "C" uint64_t sh_iswxdigit(CPUContext&, uint64_t* a) { return (uint64_t)(std::iswxdigit((wint_t)a[0]) ? 1 : 0); }
extern "C" uint64_t sh_isleadbyte(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh__ismbblead(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh__isnan(CPUContext&, uint64_t* a) { double d; uint64_t u = a[0]; std::memcpy(&d, &u, 8); return std::isnan(d) ? 1 : 0; }
extern "C" uint64_t sh__finite(CPUContext&, uint64_t* a) { double d; uint64_t u = a[0]; std::memcpy(&d, &u, 8); return std::isfinite(d) ? 1 : 0; }
extern "C" uint64_t sh__fpclass(CPUContext&, uint64_t* a) { double d; uint64_t u = a[0]; std::memcpy(&d, &u, 8); return std::isnan(d) ? 1 : std::isinf(d) ? 2 : std::fpclassify(d) == FP_ZERO ? 0 : 4; }
extern "C" uint64_t sh__controlfp(CPUContext&, uint64_t*) { return 0x1f80; }
extern "C" uint64_t sh__clearfp(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh__errno(CPUContext&, uint64_t*) { return (uint64_t)crt_errno(); }
extern "C" uint64_t sh__initterm(CPUContext& c, uint64_t* a) {
    for (uint64_t p = a[0]; p < a[1]; p += 8) {
        uint64_t fn = l64(p);
        if (fn) { push64(c, 0); ac_dispatch(c, fn); }
    }
    return 0;
}
extern "C" uint64_t sh__amsg_exit(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh__XcptFilter(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh__callnewh(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh__purecall(CPUContext&, uint64_t*) { ac_bad_memory(0); return 0; }
extern "C" uint64_t sh_terminate(CPUContext&, uint64_t*) { ac_bad_memory(0); return 0; }
extern "C" uint64_t sh__CxxThrowException(CPUContext& c, uint64_t* a) { ac_throw(c, a[0], a[1]); return 0; }
extern "C" uint64_t sh_CxxFrameHandler3(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_CxxFrameHandler(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_C_specific_handler(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh__onexit(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh___dllonexit(CPUContext&, uint64_t* a) { return a[0]; }
extern "C" uint64_t sh__lock(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh__unlock(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_bsearch(CPUContext&, uint64_t* a) {
    uint8_t* key = (uint8_t*)xlate(a[0]); uint8_t* base = (uint8_t*)xlate(a[1]);
    size_t n = a[2], w = a[3];
    uint64_t cmp = a[4];
    size_t lo = 0, hi = n;
    CPUContext& c = *ac_current_ctx;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        uint8_t* p = base + mid * w;
        push64(c, 0);
        c.rcx = (uint64_t)p; c.rdx = (uint64_t)key;
        ac_dispatch(c, cmp);
        int r = (int)c.rax;
        if (r < 0) lo = mid + 1; else if (r > 0) hi = mid; else return (uint64_t)p;
    }
    return 0;
}
extern "C" uint64_t sh_qsort(CPUContext&, uint64_t* a) {
    // Simple insertion sort using the guest comparator.
    uint8_t* base = (uint8_t*)xlate(a[0]); size_t n = a[1], w = a[2];
    uint64_t cmp = a[3];
    auto call_cmp = [&](uint64_t x, uint64_t y) -> int {
        CPUContext& c = *ac_current_ctx;
        push64(c, 0); c.rcx = x; c.rdx = y; ac_dispatch(c, cmp); return (int)c.rax;
    };
    std::vector<uint8_t> tmp(w);
    for (size_t i = 1; i < n; i++) {
        std::memcpy(tmp.data(), base + i * w, w);
        size_t j = i;
        while (j > 0 && call_cmp((uint64_t)(base + (j - 1) * w), (uint64_t)tmp.data()) > 0) {
            std::memcpy(base + j * w, base + (j - 1) * w, w); j--;
        }
        std::memcpy(base + j * w, tmp.data(), w);
    }
    return 0;
}
extern "C" uint64_t sh_time(CPUContext&, uint64_t* a) { time_t t = std::time(nullptr); if (a[0]) s64(a[0], (uint64_t)t); return (uint64_t)t; }
extern "C" uint64_t sh__time64(CPUContext& c, uint64_t* a) { return sh_time(c, a); }
extern "C" uint64_t sh_ctime(CPUContext&, uint64_t* a) {
    time_t t = (time_t)(a[0] ? (int64_t)l64(a[0]) : std::time(nullptr));
    char* s = std::ctime(&t); static thread_local char buf[32];
    std::strncpy(buf, s ? s : "", sizeof(buf) - 1); return (uint64_t)buf;
}
extern "C" uint64_t sh__wctime(CPUContext&, uint64_t* a) {
    time_t t = (time_t)(a[0] ? (int64_t)l64(a[0]) : std::time(nullptr));
    char* s = std::ctime(&t); static thread_local std::u16string w;
    w = utf8_to_wide(s ? s : ""); return (uint64_t)w.c_str();
}
extern "C" uint64_t sh_wctomb(CPUContext&, uint64_t* a) { if (a[0]) { guest_buf(a[0])[0] = (char)(a[1] & 0x7f); } return 1; }
extern "C" uint64_t sh_mbtowc(CPUContext&, uint64_t* a) { if (a[0]) *(uint16_t*)guest_buf(a[0]) = (uint16_t)((uint8_t)guest_cstr(a[1])[0]); return 1; }
extern "C" uint64_t sh__unDName(CPUContext&, uint64_t* a) { if (a[0]) guest_buf(a[0])[0] = 0; return 0; }

// operators
extern "C" uint64_t sh_op_new(CPUContext&, uint64_t* a) { return (uint64_t)guest_alloc(a[0]); }
extern "C" uint64_t sh_op_delete(CPUContext&, uint64_t* a) { guest_free((void*)a[0]); return 0; }

// printf-lite: integer/string/char/pointer formats, enough for logging paths.
static void fmt_out(char*& o, char* end, const char* s, size_t n) {
    while (n-- && o < end) *o++ = *s++;
}
static void fmt_pad(char*& o, char* end, int width, char pad) { while (width-- > 0 && o < end) *o++ = pad; }
uint64_t sh_format(CPUContext&, uint64_t out, uint64_t cap, uint64_t fmt_addr, uint64_t* a, int first) {
    if (!out || cap == 0) return 0;
    const char* fmt = guest_cstr(fmt_addr);
    char* o = guest_buf(out); char* end = o + cap - 1;
    int ai = first;
    for (const char* p = fmt; *p && o < end; p++) {
        if (*p != '%') { *o++ = *p; continue; }
        p++;
        char pad = (*p == '0') ? '0' : ' ';
        int width = 0;
        while (*p >= '0' && *p <= '9') { width = width * 10 + (*p - '0'); p++; }
        if (*p == 'l' || *p == 'h' || *p == 'z') p++;
        if (*p == 'l') p++;
        switch (*p) {
            case '%': *o++ = '%'; break;
            case 'c': { char v = (char)a[ai++]; fmt_out(o, end, &v, 1); break; }
            case 's': { const char* s = a[ai] ? guest_cstr(a[ai]) : "(null)"; ai++;
                        int n = (int)std::strlen(s); if (n < width) fmt_pad(o, end, width - n, pad); fmt_out(o, end, s, (size_t)n); break; }
            case 'd': case 'i': { char b[32]; int n = std::snprintf(b, sizeof b, "%lld", (long long)(int64_t)a[ai++]);
                        if (n < width) fmt_pad(o, end, width - n, pad); fmt_out(o, end, b, (size_t)n); break; }
            case 'u': { char b[32]; int n = std::snprintf(b, sizeof b, "%llu", (unsigned long long)a[ai++]);
                        if (n < width) fmt_pad(o, end, width - n, pad); fmt_out(o, end, b, (size_t)n); break; }
            case 'x': case 'X': { char b[32]; int n = std::snprintf(b, sizeof b, (*p == 'x' ? "%llx" : "%llX"), (unsigned long long)a[ai++]);
                        if (n < width) fmt_pad(o, end, width - n, pad); fmt_out(o, end, b, (size_t)n); break; }
            case 'p': { char b[32]; int n = std::snprintf(b, sizeof b, "%llx", (unsigned long long)a[ai++]);
                        fmt_out(o, end, "0x", 2); if (n < width) fmt_pad(o, end, width - n, pad); fmt_out(o, end, b, (size_t)n); break; }
            default: *o++ = '%'; if (o < end) *o++ = *p; break;
        }
    }
    *o = 0;
    return (uint64_t)(o - guest_buf(out));
}
extern "C" uint64_t sh_sprintf_s(CPUContext& c, uint64_t* a) { return sh_format(c, a[0], a[1], a[2], a, 3); }
extern "C" uint64_t sh__snprintf(CPUContext& c, uint64_t* a) { return sh_format(c, a[0], a[1], a[2], a, 3); }
extern "C" uint64_t sh__vsnprintf(CPUContext& c, uint64_t* a) { return sh_format(c, a[0], a[1], a[2], a, 3); }
extern "C" uint64_t sh__snwprintf_s(CPUContext&, uint64_t* a) { if (a[0] && a[1]) *(uint16_t*)guest_buf(a[0]) = 0; return 0; }
extern "C" uint64_t sh__vsnwprintf(CPUContext&, uint64_t* a) { if (a[0] && a[1]) *(uint16_t*)guest_buf(a[0]) = 0; return 0; }
extern "C" uint64_t sh_swprintf_s(CPUContext&, uint64_t* a) { if (a[0] && a[1]) *(uint16_t*)guest_buf(a[0]) = 0; return 0; }
extern "C" uint64_t sh_sscanf_s(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh__itoa(CPUContext&, uint64_t* a) { std::snprintf(guest_buf(a[0]), 32, "%d", (int)a[1]); return a[0]; }
extern "C" uint64_t sh__ltoa(CPUContext&, uint64_t* a) { std::snprintf(guest_buf(a[0]), 32, "%ld", (long)a[1]); return a[0]; }

// ------------------------------------------------------------------ exceptions
extern "C" uint64_t sh_RaiseException(CPUContext& c, uint64_t* a) {
    // MSVC's SetThreadName uses this debugger-only notification. There is no
    // Windows debugger to consume it on Android, and it is not a C++ throw.
    if ((uint32_t)a[0] == 0x406D1388u) return 0;
    ac_throw(c, a[0], 0);
    return 0;
}
extern "C" uint64_t sh_RtlUnwindEx(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_RtlUnwind(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_RtlCaptureContext(CPUContext&, uint64_t* a) { if (a[0]) std::memset(guest_buf(a[0]), 0, 0x4d0); return 0; }
extern "C" uint64_t sh_RtlLookupFunctionEntry(CPUContext&, uint64_t* a) { if (a[2]) s64(a[2], 0); return 0; }
extern "C" uint64_t sh_RtlVirtualUnwind(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_RtlPcToFileHeader(CPUContext&, uint64_t* a) { if (a[1]) s64(a[1], kImageBase); return kImageBase; }
extern "C" uint64_t sh_UnhandledExceptionFilter(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetUnhandledExceptionFilter(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_AddVectoredExceptionHandler(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_RemoveVectoredExceptionHandler(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetConsoleCtrlHandler(CPUContext&, uint64_t*) { return 1; }

// ------------------------------------------------------------------ math (double bits in argument slots)
static inline double dbits(uint64_t u) { double d; std::memcpy(&d, &u, 8); return d; }
static inline uint64_t dto64(double d) { uint64_t u; std::memcpy(&u, &d, 8); return u; }
#define ACD1(name, expr) extern "C" uint64_t sh_##name(CPUContext&, uint64_t* a) { double x = dbits(a[0]); return dto64(expr); }
#define ACD2(name, expr) extern "C" uint64_t sh_##name(CPUContext&, uint64_t* a) { double x = dbits(a[0]), y = dbits(a[1]); return dto64(expr); }
ACD1(sin, std::sin(x))
ACD1(cos, std::cos(x))
ACD1(tan, std::tan(x))
ACD1(asin, std::asin(x))
ACD1(acos, std::acos(x))
ACD1(atan, std::atan(x))
ACD2(atan2, std::atan2(x, y))
ACD1(exp, std::exp(x))
ACD1(log, std::log(x))
ACD2(pow, std::pow(x, y))
ACD1(sinh, std::sinh(x))
ACD1(cosh, std::cosh(x))
ACD1(tanh, std::tanh(x))
ACD1(ceil, std::ceil(x))
ACD1(floor, std::floor(x))
ACD2(fmod, std::fmod(x, y))
ACD1(sqrt, std::sqrt(x))
extern "C" uint64_t sh_floorf(CPUContext&, uint64_t* a) {
    float f; uint32_t u = (uint32_t)a[0]; std::memcpy(&f, &u, 4); f = std::floor(f);
    std::memcpy(&u, &f, 4); return u;
}
extern "C" uint64_t sh_modf(CPUContext&, uint64_t* a) {
    double ip = 0; double r = std::modf(dbits(a[0]), &ip);
    if (a[1]) s64(a[1], dto64(ip));
    return dto64(r);
}
extern "C" uint64_t sh_strtod_ret(CPUContext&, uint64_t* a) { return dto64(std::strtod(guest_cstr(a[0]), nullptr)); }
extern "C" uint64_t sh_atof_ret(CPUContext&, uint64_t* a) { return dto64(std::atof(guest_cstr(a[0]))); }
static inline float fbits(uint64_t u) { float f; uint32_t v = (uint32_t)u; std::memcpy(&f, &v, 4); return f; }
static inline uint64_t fto64(float f) { uint32_t v; std::memcpy(&v, &f, 4); return v; }
#define ACF1(name, expr) extern "C" uint64_t sh_##name(CPUContext&, uint64_t* a) { float x = fbits(a[0]); return fto64(expr); }
#define ACF2(name, expr) extern "C" uint64_t sh_##name(CPUContext&, uint64_t* a) { float x = fbits(a[0]), y = fbits(a[1]); return fto64(expr); }
ACF1(ceilf, std::ceil(x))
ACF1(sqrtf, std::sqrt(x))
ACF1(sinf, std::sin(x))
ACF1(cosf, std::cos(x))
ACF1(tanf, std::tan(x))
ACF1(expf, std::exp(x))
ACF1(logf, std::log(x))
ACF2(atan2f, std::atan2(x, y))
ACF2(powf, std::pow(x, y))
ACF2(fmodf, std::fmod(x, y))
extern "C" uint64_t sh_strtof_ret(CPUContext&, uint64_t* a) { return fto64(std::strtof(guest_cstr(a[0]), nullptr)); }

} // namespace acshim
