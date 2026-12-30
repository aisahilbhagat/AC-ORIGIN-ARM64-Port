// Phase 2 host shim misc: handle close, CRT stdio/lseek, CRT data objects,
// FILETIME/SYSTEMTIME conversion, INI helpers and remaining leaf imports.
#include "host_internal.hpp"
#include "ac_host_dispatch.h"
#include <signal.h>
#include <sys/stat.h>
#include <cctype>
#include <cstdarg>
#include <cstring>

namespace acshim {

// ------------------------------------------------------------ CRT data
extern "C" {
uint8_t ac_data_iob[0x1000] = {};
void*   ac_data_pioinfo[256] = {};
uint8_t ac_data_badpioinfo[32] = {};
int     ac_data_mb_cur_max = 1;
}

static inline uint64_t* A(uint64_t* a) { return a; }

// ------------------------------------------------------------ handles
extern "C" uint64_t sh_CloseHandle(CPUContext&, uint64_t* a) {
    if (a[0] == kInvalidHandleValue) { set_last_error(kErrorInvalidHandle); return 0; }
    handle_close(a[0]);
    return 1;
}
extern "C" uint64_t sh_SetHandleCount(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetHandleInformation(CPUContext&, uint64_t*) { return 1; }

// ------------------------------------------------------------ process
extern "C" uint64_t sh_ExitProcess(CPUContext&, uint64_t* a) {
    std::fflush(nullptr);
    _exit((int)(uint32_t)a[0]);
}
extern "C" uint64_t sh_CreateProcessA(CPUContext&, uint64_t*) {
    set_last_error(kErrorFileNotFound);
    return 0;
}
extern "C" uint64_t sh_DebugBreak(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_DelayLoadFailureHook(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_DisableThreadLibraryCalls(CPUContext&, uint64_t*) { return 1; }
// The UCRT delay-loads a few kernel32 APIs BY NAME (e.g. InitializeCriticalSectionEx
// via its custom helper at RVA 0x324BA0C). GetProcAddress must return a non-null
// DISPATCHABLE pointer (host tramp) so the guest can call the result through
// ac_dispatch. Tramp body forwards to the static-import shim so bookkeeping
// (critical-section registry) stays in one place.
extern "C" uint64_t sh_InitializeCriticalSectionEx(CPUContext&, uint64_t*);
extern "C" uint64_t sh_FlsAlloc(CPUContext&, uint64_t*);
extern "C" uint64_t sh_FlsFree(CPUContext&, uint64_t*);
extern "C" uint64_t sh_FlsGetValue(CPUContext&, uint64_t*);
extern "C" uint64_t sh_FlsSetValue(CPUContext&, uint64_t*);
extern "C" uint64_t sh_InitializeConditionVariable(CPUContext&, uint64_t*);
extern "C" uint64_t sh_WakeConditionVariable(CPUContext&, uint64_t*);
extern "C" uint64_t sh_WakeAllConditionVariable(CPUContext&, uint64_t*);
extern "C" uint64_t sh_SleepConditionVariableCS(CPUContext&, uint64_t*);
extern "C" uint64_t sh_SleepConditionVariableSRW(CPUContext&, uint64_t*);
extern "C" uint64_t sh_InitializeSRWLock(CPUContext&, uint64_t*);
extern "C" uint64_t sh_AcquireSRWLockExclusive(CPUContext&, uint64_t*);
extern "C" uint64_t sh_TryAcquireSRWLockExclusive(CPUContext&, uint64_t*);
extern "C" uint64_t sh_ReleaseSRWLockExclusive(CPUContext&, uint64_t*);
extern "C" uint64_t sh_GetTickCount64(CPUContext&, uint64_t*);
extern "C" uint64_t sh_GetCurrentProcessorNumber(CPUContext&, uint64_t*);
extern "C" uint64_t sh_GetLocaleInfoEx(CPUContext&, uint64_t*);
extern "C" uint64_t sh_GetUserDefaultLocaleName(CPUContext&, uint64_t*);
extern "C" uint64_t sh_IsValidLocaleName(CPUContext&, uint64_t*);
extern "C" uint64_t sh_LCIDToLocaleName(CPUContext&, uint64_t*);
extern "C" uint64_t sh_LocaleNameToLCID(CPUContext&, uint64_t*);
extern "C" uint64_t sh_CompareStringEx(CPUContext&, uint64_t*);
extern "C" uint64_t sh_AreFileApisANSI(CPUContext&, uint64_t*);
extern "C" uint64_t sh_GetSystemTimePreciseAsFileTime(CPUContext&, uint64_t*);
extern "C" uint64_t sh_GetLogicalProcessorInformation(CPUContext&, uint64_t*);
extern "C" uint64_t sh_GetCurrentPackageId(CPUContext&, uint64_t*);
extern "C" uint64_t sh_CreateEventExW(CPUContext&, uint64_t*);
extern "C" uint64_t sh_CreateSemaphoreW(CPUContext&, uint64_t*);
extern "C" uint64_t sh_CreateSemaphoreExW(CPUContext&, uint64_t*);
extern "C" uint64_t sh_CreateDXGIFactory1(CPUContext&, uint64_t*);
extern "C" uint64_t sh_GetSystemInfo(CPUContext&, uint64_t*);
extern "C" uint64_t sh_RegOpenKeyExW(CPUContext&, uint64_t*);

using ShimFn = uint64_t (*)(CPUContext&, uint64_t*);
template <ShimFn Fn>
static void gpa_tramp(ac::CPUContext& c) {
    uint64_t a[6] = { c.rcx, c.rdx, c.r8, c.r9, 0ull, 0ull };
    if (c.rsp) {
        a[4] = l64(c.rsp + 0x28ull);
        a[5] = l64(c.rsp + 0x30ull);
    }
    c.rax = Fn(c, a);
}
static void get_product_info_tramp(ac::CPUContext& c) {
    // BOOL GetProductInfo(major, minor, spMajor, spMinor, PDWORD outType)
    uint64_t out_ptr = 0;
    std::memcpy(&out_ptr, (const void*)xlate(c.rsp + 0x28ull), 8);
    if (out_ptr) {
        uint32_t product = 0x30u; // PRODUCT_PROFESSIONAL (Windows Pro)
        std::memcpy((void*)xlate(out_ptr), &product, 4);
    }
    c.rax = 1ull; // TRUE
}
extern "C" uint64_t sh_GetProcAddress(CPUContext&, uint64_t* a) {
    if (a[1] >= 0x10000ull) {               // named lookup (not MAKEINTRESOURCE ordinal)
        const char* name = guest_cstr(a[1]);
        struct GpaEntry { const char* name; void (*fn)(ac::CPUContext&); uint64_t tramp; };
        static std::mutex g_gpa_mtx;
        static GpaEntry kEntries[] = {
            {"InitializeCriticalSectionEx",           &gpa_tramp<sh_InitializeCriticalSectionEx>,    0},
            {"InitializeCriticalSectionAndSpinCount", &gpa_tramp<sh_InitializeCriticalSectionEx>,    0},
            {"InitializeCriticalSection",             &gpa_tramp<sh_InitializeCriticalSectionEx>,    0},
            {"GetProductInfo",                        &get_product_info_tramp,                       0},
            {"FlsAlloc",                              &gpa_tramp<sh_FlsAlloc>,                       0},
            {"FlsFree",                               &gpa_tramp<sh_FlsFree>,                        0},
            {"FlsGetValue",                           &gpa_tramp<sh_FlsGetValue>,                    0},
            {"FlsSetValue",                           &gpa_tramp<sh_FlsSetValue>,                    0},
            {"InitializeConditionVariable",           &gpa_tramp<sh_InitializeConditionVariable>,    0},
            {"WakeConditionVariable",                 &gpa_tramp<sh_WakeConditionVariable>,          0},
            {"WakeAllConditionVariable",              &gpa_tramp<sh_WakeAllConditionVariable>,       0},
            {"SleepConditionVariableCS",              &gpa_tramp<sh_SleepConditionVariableCS>,       0},
            {"SleepConditionVariableSRW",             &gpa_tramp<sh_SleepConditionVariableSRW>,      0},
            {"InitializeSRWLock",                     &gpa_tramp<sh_InitializeSRWLock>,              0},
            {"AcquireSRWLockExclusive",               &gpa_tramp<sh_AcquireSRWLockExclusive>,        0},
            {"TryAcquireSRWLockExclusive",            &gpa_tramp<sh_TryAcquireSRWLockExclusive>,     0},
            {"ReleaseSRWLockExclusive",               &gpa_tramp<sh_ReleaseSRWLockExclusive>,        0},
            {"GetTickCount64",                        &gpa_tramp<sh_GetTickCount64>,                 0},
            {"GetCurrentProcessorNumber",             &gpa_tramp<sh_GetCurrentProcessorNumber>,      0},
            {"GetLocaleInfoEx",                       &gpa_tramp<sh_GetLocaleInfoEx>,                0},
            {"GetUserDefaultLocaleName",              &gpa_tramp<sh_GetUserDefaultLocaleName>,       0},
            {"IsValidLocaleName",                     &gpa_tramp<sh_IsValidLocaleName>,              0},
            {"LCIDToLocaleName",                      &gpa_tramp<sh_LCIDToLocaleName>,               0},
            {"LocaleNameToLCID",                      &gpa_tramp<sh_LocaleNameToLCID>,               0},
            {"CompareStringEx",                       &gpa_tramp<sh_CompareStringEx>,                0},
            {"AreFileApisANSI",                       &gpa_tramp<sh_AreFileApisANSI>,                0},
            {"GetSystemTimePreciseAsFileTime",        &gpa_tramp<sh_GetSystemTimePreciseAsFileTime>, 0},
            {"GetLogicalProcessorInformation",        &gpa_tramp<sh_GetLogicalProcessorInformation>, 0},
            {"GetCurrentPackageId",                   &gpa_tramp<sh_GetCurrentPackageId>,            0},
            {"CreateEventExW",                        &gpa_tramp<sh_CreateEventExW>,                 0},
            {"CreateSemaphoreW",                      &gpa_tramp<sh_CreateSemaphoreW>,               0},
            {"CreateSemaphoreExW",                    &gpa_tramp<sh_CreateSemaphoreExW>,             0},
            {"CreateDXGIFactory",                     &gpa_tramp<sh_CreateDXGIFactory1>,             0},
            {"GetNativeSystemInfo",                   &gpa_tramp<sh_GetSystemInfo>,                  0},
            {"RegOpenKeyExW",                         &gpa_tramp<sh_RegOpenKeyExW>,                  0},
        };
        if (name) {
            for (auto& e : kEntries) {
                if (std::strcmp(name, e.name) == 0) {
                    std::lock_guard<std::mutex> lk(g_gpa_mtx);
                    if (!e.tramp) e.tramp = ac_host_tramp_alloc(e.fn);
                    return e.tramp;
                }
            }
        }
    }
    set_last_error(127);
    return 0;
}

// ------------------------------------------------------------ stdio on handles
static uint64_t crt_file(const char* path, const char* mode) {
    FILE* f = std::fopen(path, mode);
    if (!f) return kInvalidHandleValue;
    HObj* o = new HObj(); o->kind = HK_FILE; o->fp = f;
    return handle_new(o);
}
extern "C" uint64_t sh_fopen(CPUContext&, uint64_t* a) {
    return crt_file(guest_cstr(a[0]), guest_cstr(a[1]));
}
extern "C" uint64_t sh__wfopen(CPUContext&, uint64_t* a) {
    return crt_file(wide_to_utf8(read_wide(a[0])).c_str(),
                    wide_to_utf8(read_wide(a[1])).c_str());
}
extern "C" uint64_t sh__wfsopen(CPUContext&, uint64_t* a) { return sh__wfopen(dummy_ctx(), a); }
extern "C" uint64_t sh_fclose(CPUContext&, uint64_t* a) {
    handle_close(a[0]); return 0;
}
extern "C" uint64_t sh_fread(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[3]);
    if (!o || !o->fp) return 0;
    return (uint64_t)std::fread(guest_buf(a[0]), (size_t)a[1], (size_t)a[2], o->fp);
}
extern "C" uint64_t sh_fwrite(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[3]);
    if (!o || !o->fp) return 0;
    return (uint64_t)std::fwrite((const void*)xlate(a[0]), (size_t)a[1], (size_t)a[2], o->fp);
}
extern "C" uint64_t sh_fseek(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o || !o->fp) return -1;
    return (uint64_t)(int64_t)std::fseek(o->fp, (long)(int32_t)a[1], (int)a[2]);
}
extern "C" uint64_t sh_ftell(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o || !o->fp) return (uint64_t)-1ll;
    return (uint64_t)(int64_t)std::ftell(o->fp);
}
extern "C" uint64_t sh_ferror(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    return o && o->fp ? (uint64_t)std::ferror(o->fp) : 1;
}
extern "C" uint64_t sh_feof(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    return o && o->fp ? (uint64_t)std::feof(o->fp) : 1;
}
extern "C" uint64_t sh_fflush(CPUContext&, uint64_t* a) {
    if (!a[0]) { std::fflush(nullptr); return 0; }
    HObj* o = handle_get(a[0]);
    return o && o->fp ? (uint64_t)std::fflush(o->fp) : 0;
}
extern "C" uint64_t sh_fgetc(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    return o && o->fp ? (uint64_t)std::fgetc(o->fp) : (uint64_t)-1ll;
}
extern "C" uint64_t sh_fputc(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[1]);
    return o && o->fp ? (uint64_t)std::fputc((int)a[0], o->fp) : (uint64_t)-1ll;
}
extern "C" uint64_t sh_fgets(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[2]);
    if (!o || !o->fp) return 0;
    return std::fgets(guest_buf(a[0]), (int)a[1], o->fp) ? a[0] : 0;
}
extern "C" uint64_t sh_fputs(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[1]);
    return o && o->fp ? (uint64_t)std::fputs(guest_cstr(a[0]), o->fp) : (uint64_t)-1ll;
}
extern "C" uint64_t sh__fileno(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o || !o->fp) return (uint64_t)-1ll;
    return (uint64_t)fileno(o->fp);
}
extern "C" uint64_t sh__get_osfhandle(CPUContext&, uint64_t* a) { return a[0]; }
extern "C" uint64_t sh__open_osfhandle(CPUContext&, uint64_t* a) { return a[0]; }
extern "C" uint64_t sh__isatty(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh__read(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o || !o->fp) return (uint64_t)-1ll;
    return (uint64_t)(int64_t)std::fread(guest_buf(a[1]), 1, (size_t)a[2], o->fp);
}
extern "C" uint64_t sh__write(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o || !o->fp) return (uint64_t)-1ll;
    return (uint64_t)(int64_t)std::fwrite((const void*)xlate(a[1]), 1, (size_t)a[2], o->fp);
}
extern "C" uint64_t sh__lseeki64(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o || !o->fp) return (uint64_t)-1ll;
    if (std::fseek(o->fp, (long)(int64_t)a[1], (int)a[2])) return (uint64_t)-1ll;
    return (uint64_t)std::ftell(o->fp);
}
extern "C" uint64_t sh__filelengthi64(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o || !o->fp) return (uint64_t)-1ll;
    long cur = std::ftell(o->fp);
    std::fseek(o->fp, 0, SEEK_END);
    long n = std::ftell(o->fp);
    std::fseek(o->fp, cur, SEEK_SET);
    return (uint64_t)n;
}
extern "C" uint64_t sh__chsize(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o || !o->fp) return (uint64_t)-1ll;
    std::fflush(o->fp);
    return ftruncate(fileno(o->fp), (off_t)(int64_t)a[1]) == 0 ? 0 : (uint64_t)-1ll;
}
extern "C" uint64_t sh__chsize_s(CPUContext& c, uint64_t* a) {
    uint64_t r = sh__chsize(c, a);
    return r ? 13 : 0;
}
extern "C" uint64_t sh__close(CPUContext&, uint64_t* a) { handle_close(a[0]); return 0; }
extern "C" uint64_t sh__wsopen(CPUContext&, uint64_t* a) {
    std::string path = wide_to_utf8(read_wide(a[0]));
    uint32_t oflag = (uint32_t)a[1];
    bool rd = (oflag & 3) != 1, wr = (oflag & 3) != 0;
    bool create = (oflag & 0x100) != 0, trunc = (oflag & 0x200) != 0, app = (oflag & 8) != 0;
    const char* mode = "rb";
    if (wr && rd && (create || trunc)) mode = "w+b";
    else if (wr && rd) mode = "r+b";
    else if (wr && app) mode = "ab";
    else if (wr && (create || trunc)) mode = "wb";
    else if (wr) mode = "r+b";
    return crt_file(path.c_str(), mode);
}
extern "C" uint64_t sh__iob(CPUContext&, uint64_t*) { return (uint64_t)ac_data_iob; }
extern "C" uint64_t sh___pioinfo(CPUContext&, uint64_t*) { return (uint64_t)ac_data_pioinfo; }
extern "C" uint64_t sh___badioinfo(CPUContext&, uint64_t*) { return (uint64_t)ac_data_badpioinfo; }
extern "C" uint64_t sh___mb_cur_max(CPUContext&, uint64_t*) { return (uint64_t)&ac_data_mb_cur_max; }
extern "C" uint64_t sh___chkstk(CPUContext&, uint64_t*) { return 0; }

// ------------------------------------------------------------ allocation
extern "C" uint64_t sh_malloc(CPUContext&, uint64_t* a) { return (uint64_t)guest_alloc(a[0]); }
extern "C" uint64_t sh_calloc(CPUContext&, uint64_t* a) {
    uint64_t n = a[0] * a[1];
    void* p = guest_alloc(n);
    if (p) std::memset(p, 0, (size_t)n);
    return (uint64_t)p;
}
extern "C" uint64_t sh_realloc(CPUContext&, uint64_t* a) { return (uint64_t)guest_realloc((void*)a[0], a[1]); }
extern "C" uint64_t sh_free(CPUContext&, uint64_t* a) { guest_free((void*)a[0]); return 0; }

// ------------------------------------------------------------ strings
extern "C" uint64_t sh_lstrcmpiA(CPUContext&, uint64_t* a) {
    const char* x = guest_cstr(a[0]); const char* y = guest_cstr(a[1]);
    for (;; x++, y++) {
        int p = std::tolower((unsigned char)*x), q = std::tolower((unsigned char)*y);
        if (p != q || !p) return (uint64_t)(int64_t)(p - q);
    }
}
extern "C" uint64_t sh_lstrcmpiW(CPUContext&, uint64_t* a) {
    std::u16string x = read_wide(a[0]), y = read_wide(a[1]);
    size_t n = std::min(x.size(), y.size());
    for (size_t i = 0; i < n; i++) {
        int p = std::tolower((int)x[i]), q = std::tolower((int)y[i]);
        if (p != q) return (uint64_t)(int64_t)(p - q);
    }
    return (uint64_t)(int64_t)(x.size() - y.size());
}
extern "C" uint64_t sh___isascii(CPUContext&, uint64_t* a) { return (a[0] & ~0x7Fu) == 0; }
extern "C" uint64_t sh__mbscmp(CPUContext&, uint64_t* a) { return (uint64_t)(int64_t)std::strcmp(guest_cstr(a[0]), guest_cstr(a[1])); }
extern "C" uint64_t sh__mbstrlen(CPUContext&, uint64_t* a) { return (uint64_t)std::strlen(guest_cstr(a[0])); }
extern "C" uint64_t sh__memicmp(CPUContext&, uint64_t* a) {
    const unsigned char* x = (const unsigned char*)xlate(a[0]);
    const unsigned char* y = (const unsigned char*)xlate(a[1]);
    size_t n = (size_t)a[2];
    for (size_t i = 0; i < n; i++) {
        int p = std::tolower(x[i]), q = std::tolower(y[i]);
        if (p != q) return (uint64_t)(int64_t)(p - q);
    }
    return 0;
}
extern "C" uint64_t sh_IsDBCSLeadByte(CPUContext&, uint64_t*) { return 0; }

// path helpers
extern "C" uint64_t sh__wfullpath(CPUContext&, uint64_t* a) {
    std::u16string s = read_wide(a[1]);
    if (s.empty()) { write_wide(a[0], u"", 1); return 0; }
    write_wide(a[0], s, (size_t)a[2]);
    return a[0];
}
extern "C" uint64_t sh__wmakepath_s(CPUContext&, uint64_t* a) {
    // (dst, size, drive, dir, fname, ext)
    std::u16string out;
    if (a[2]) out += read_wide(a[2]);
    if (a[3]) out += read_wide(a[3]);
    if (a[4]) out += read_wide(a[4]);
    if (a[5]) out += read_wide(a[5]);
    write_wide(a[0], out, (size_t)a[1]);
    return 0;
}
extern "C" uint64_t sh__wsplitpath_s(CPUContext& c, uint64_t* a) {
    // (path, drive, dn, dir, dn, fname, fn, ext, en)
    std::u16string p = read_wide(a[0]);
    size_t slash = p.find_last_of(u"\\/");
    size_t dot = p.find_last_of(u'.');
    std::u16string drive, dir, name, ext;
    size_t start = 0;
    if (p.size() >= 2 && p[1] == u':') { drive = p.substr(0, 2); start = 2; }
    if (slash != std::u16string::npos && slash >= start) { dir = p.substr(start, slash - start + 1); start = slash + 1; }
    size_t name_end = (dot != std::u16string::npos && dot >= start) ? dot : p.size();
    name = p.substr(start, name_end - start);
    if (dot != std::u16string::npos && dot >= start) ext = p.substr(dot);
    if (a[1] && a[2]) write_wide(a[1], drive, (size_t)a[2]);
    if (a[3] && a[4]) write_wide(a[3], dir, (size_t)a[4]);
    if (a[5] && a[6]) write_wide(a[5], name, (size_t)a[6]);
    uint64_t ext_cap = a[7] ? l64(c.rsp + 0x48ull) : 0ull;
    if (a[7] && ext_cap) write_wide(a[7], ext, (size_t)ext_cap);
    return 0;
}

// ------------------------------------------------------------ time conversion
static void unix_us_to_systemtime(uint64_t us, uint64_t dst) {
    if (!dst) return;
    time_t secs = (time_t)(us / 1000000ull);
    uint32_t ms = (uint32_t)((us / 1000ull) % 1000ull);
    std::tm tm{};
    gmtime_r(&secs, &tm);
    uint16_t* p = (uint16_t*)xlate(dst);
    p[0] = (uint16_t)(tm.tm_year + 1900);
    p[1] = (uint16_t)(tm.tm_mon + 1);
    p[2] = (uint16_t)tm.tm_wday;
    p[3] = (uint16_t)tm.tm_mday;
    p[4] = (uint16_t)tm.tm_hour;
    p[5] = (uint16_t)tm.tm_min;
    p[6] = (uint16_t)tm.tm_sec;
    p[7] = (uint16_t)ms;
}
static uint64_t systemtime_to_unix_us(uint64_t src) {
    if (!src) return 0;
    const uint16_t* p = (const uint16_t*)xlate(src);
    std::tm tm{};
    tm.tm_year = p[0] - 1900; tm.tm_mon = p[1] - 1; tm.tm_mday = p[3];
    tm.tm_hour = p[4]; tm.tm_min = p[5]; tm.tm_sec = p[6];
    time_t t = timegm(&tm);
    return (uint64_t)t * 1000000ull + (uint64_t)p[7] * 1000ull;
}
extern "C" uint64_t sh_FileTimeToSystemTime(CPUContext&, uint64_t* a) {
    if (!a[0] || !a[1]) return 0;
    uint64_t ft = ((uint64_t)l32(a[0] + 4) << 32) | l32(a[0]);
    if (ft < 116444736000000000ull) { std::memset(guest_buf(a[1]), 0, 16); return 1; }
    unix_us_to_systemtime((ft - 116444736000000000ull) / 10ull, a[1]);
    return 1;
}
extern "C" uint64_t sh_SystemTimeToFileTime(CPUContext&, uint64_t* a) {
    if (!a[0] || !a[1]) return 0;
    uint64_t ft = systemtime_to_unix_us(a[0]) * 10ull + 116444736000000000ull;
    s32(a[1], (uint32_t)ft); s32(a[1] + 4, (uint32_t)(ft >> 32));
    return 1;
}
extern "C" uint64_t sh_GetTimeZoneInformation(CPUContext&, uint64_t* a) {
    if (!a[0]) return 0;
    uint8_t* p = (uint8_t*)guest_buf(a[0]);
    std::memset(p, 0, 172);
    *(int32_t*)p = 0;
    write_wide(a[0] + 4, u"UTC", 32);
    write_wide(a[0] + 84, u"UTC", 32);
    return 1; // TIME_ZONE_ID_UNKNOWN
}
extern "C" uint64_t sh_SystemTimeToTzSpecificLocalTime(CPUContext&, uint64_t* a) {
    if (a[1] && a[2]) std::memcpy(guest_buf(a[2]), (const void*)xlate(a[1]), 16);
    return 1;
}
extern "C" uint64_t sh_TzSpecificLocalTimeToSystemTime(CPUContext&, uint64_t* a) {
    if (a[1] && a[2]) std::memcpy(guest_buf(a[2]), (const void*)xlate(a[1]), 16);
    return 1;
}

// ------------------------------------------------------------ INI / resources
extern "C" uint64_t sh_GetPrivateProfileStringW(CPUContext&, uint64_t* a) {
    std::u16string def = a[2] ? read_wide(a[2]) : std::u16string();
    write_wide(a[3], def, (size_t)(a[4] ? a[4] : def.size() + 1));
    return (uint64_t)def.size();
}
extern "C" uint64_t sh_GetPrivateProfileIntW(CPUContext&, uint64_t* a) {
    return (uint64_t)(uint32_t)a[2]; // a[2] is INT nDefault
}
extern "C" uint64_t sh_GetPrivateProfileSectionNamesW(CPUContext&, uint64_t* a) {
    if (a[0] && a[1]) { *(uint16_t*)guest_buf(a[0]) = 0; *(uint16_t*)guest_buf(a[0] + 2) = 0; }
    return 0;
}
extern "C" uint64_t sh_WritePrivateProfileStringW(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_FindResourceA(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_LoadResource(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_LockResource(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SizeofResource(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_FormatMessageA(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_FormatMessageW(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_ReadDirectoryChangesW(CPUContext&, uint64_t*) { return 1; }

// ------------------------------------------------------------ cert / crypt msg
extern "C" uint64_t sh_CertCloseStore(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_CertFindCertificateInStore(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CertFreeCertificateContext(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_CryptMsgClose(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_CryptMsgGetParam(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CryptQueryObject(CPUContext&, uint64_t*) { return 0; }

// ------------------------------------------------------------ C++ metadata
extern "C" uint64_t sh_typeinfo_dtor(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_missing_data(CPUContext&, uint64_t*) {
    set_last_error(kErrorCallNotImplemented);
    return 0;
}

} // namespace acshim
