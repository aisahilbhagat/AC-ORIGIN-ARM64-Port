// Phase 2/3 host shim Win32 surface: files, console, registry, user32/gdi,
// networking, COM, graphics and vendor SDK entry points.
// Phase 3: io_uring .forge streaming, Oodle decompression, XAudio2/AAudio, Bink/MediaCodec
#include "host_internal.hpp"
#include "gfx_bridge.h"
#include "ac_host_dispatch.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <cerrno>
#include <cctype>
#include <android/log.h>
#include <algorithm>
#include <chrono>
#include <thread>
#include <random>
#include <string>
#include <mutex>
#include <functional>

// Windows type definitions for COM
typedef long HRESULT;
#define S_OK 0
#define E_INVALIDARG 0x80070057
#define E_NOINTERFACE 0x80004002
#define CLASS_E_CLASSNOTAVAILABLE 0x80040111
#define E_POINTER 0x80004003

// Forward declarations for Phase 3 components
extern "C" {
    void forge_io_init();
    bool forge_async_read(int fd, uint64_t guest_buffer, uint64_t offset, uint32_t length,
                          std::function<void(int)> callback, int* out_bytes);
    void forge_io_shutdown();
    size_t OodleLZ_Decompress(const void* compBuf, size_t compBufSize,
                              void* rawBuf, size_t rawLen,
                              int fuzzSafe, int checkCRC, int verbosity,
                              void* decBufBase, size_t decBufSize,
                              void* fpCallback, void* callbackUserData,
                              void* decoderMemory, size_t decoderMemorySize,
                              int threadPhase);
    void* OodleLZDecoder_Create(int compressor, int max_window_size);
    int OodleLZDecoder_DecodeSome(void* decoder, const void* src_buf, size_t src_len,
                                  void* dst_buf, size_t dst_len,
                                  int flush, int* used_input);
    void OodleLZDecoder_Destroy(void* decoder);
    uint64_t BinkOpen(const char* filename, uint32_t flags);
    void BinkClose(uint64_t handle);
    int BinkDoFrame(uint64_t handle);
    int BinkNextFrame(uint64_t handle);
    int BinkWait(uint64_t handle);
    int BinkCopyToBuffer(uint64_t handle, void* buffer, uint32_t pitch, uint32_t height, uint32_t format, uint32_t flags);
    void BinkSetVolume(uint64_t handle, uint32_t trackid, int volume);
    void BinkSetSpeakerVolumes(uint64_t handle, int num_speakers, const int* volumes);
    void BinkPause(uint64_t handle, int pause);
    void BinkGoto(uint64_t handle, uint32_t frame, int pause);
    void BinkSetSoundTrack(uint64_t handle, int track);
    void BinkSetSoundSystem2(uint64_t handle, void* system);
    void BinkSetOSFileCallbacks(uint64_t handle, void* callbacks);
    void BinkSetIOSize(uint64_t handle, uint32_t size);
    void BinkSetMemory(uint64_t handle, void* memory, uint32_t size);
    int BinkGetFrameBuffersInfo(uint64_t handle, void* info);
    int BinkRegisterFrameBuffers(uint64_t handle, void* buffers);
    int BinkShouldSkip(uint64_t handle);
    int BinkOpenXAudio27(uint64_t handle, void* xaudio2);
    int BinkOpenXAudio28(uint64_t handle, void* xaudio2);
    bool is_xaudio2_clsid(const void* clsid);
    HRESULT xaudio2_cocreate(const void* clsid, const void* iid, void** ppv);
    bool is_wasapi_clsid(const void* clsid);
    HRESULT wasapi_cocreate(const void* clsid, const void* iid, uint64_t* ppv);
}

namespace acshim {

extern "C" uint64_t sh_VirtualQuery(CPUContext&, uint64_t*);
uint64_t create_file(uint64_t* a, bool wide);
uint64_t create_mapping(uint64_t* a, bool wide);

static inline uint32_t U32(uint64_t* a, int i) { return (uint32_t)a[i]; }
static inline int32_t I32(uint64_t* a, int i) { return (int32_t)a[i]; }
static std::string path_of(uint64_t p, bool wide) {
    std::string s = wide ? wide_to_utf8(read_wide(p)) : read_ansi(p);
    std::replace(s.begin(), s.end(), '\\', '/');
    return s;
}
static void zero_guest(uint64_t a, size_t n) { if (a) std::memset(guest_buf(a), 0, n); }

// Resolve game asset paths using asset_root (checking mods/ first) for .forge,
// video, known asset subdirectories, and bare loose root files.
static void ensure_parent_dirs(const std::string& full_path) {
    size_t pos = full_path.find('/');
    while ((pos = full_path.find('/', pos + 1)) != std::string::npos) {
        std::string sub = full_path.substr(0, pos);
        if (!sub.empty()) ::mkdir(sub.c_str(), 0755);
    }
}

static std::string resolve_asset_path(const std::string& path) {
    // Map virtual Windows game-root & Documents paths into asset_root.
    std::string norm = path;
    if (norm.size() >= 3 && std::isalpha((unsigned char)norm[0]) && norm[1] == ':' && norm[2] == '/') {
        std::string tail = norm.substr(3);
        while (!tail.empty() && tail[0] == '/') tail.erase(0, 1);
        std::string tlo = tail;
        for (char& ch : tlo) ch = (char)std::tolower((unsigned char)ch);
        if (tlo.rfind("users/player/documents/", 0) == 0) {
            const char* root = asset_root();
            if (root && *root) {
                return std::string(root) + "documents/" + tail.substr(23);
            }
            return path;
        }
        if (tail.find('/') == std::string::npos && !tail.empty()) {
            norm = tail;
        } else if (tlo.rfind("data/", 0) == 0 || tlo.rfind("forge/", 0) == 0 ||
                   tlo.rfind("videos/", 0) == 0 || tlo.rfind("sound", 0) == 0 ||
                   tlo.rfind("audio/", 0) == 0 || tlo.rfind("dlc_", 0) == 0) {
            norm = tail;
        } else {
            return path;
        }
    } else if (norm.empty() || norm[0] == '/' || norm.find(':') != std::string::npos) {
        return path;
    }
    if (norm.rfind("./", 0) == 0) norm = norm.substr(2);
    if (norm.empty() || norm.find("..") != std::string::npos) {
        return path;
    }
    const char* root = asset_root();
    if (!root || !*root) return path;

    auto with_mods = [&](const std::string& rel) -> std::string {
        std::string r = acshim::resolve_asset_path(std::string_view(rel));
        return r.empty() ? (std::string(root) + rel) : r;
    };
    // Check for known game asset prefixes
    static const char* prefixes[] = {
        "data/", "Data/", "forge/", "Forge/", "videos/", "Videos/",
        "textures/", "Textures/", "audio/", "Audio/", "sound/", "Sound/",
        "sounddata/", "Sounddata/", "dlc_"
    };
    for (const char* p : prefixes) {
        if (norm.rfind(p, 0) == 0) {
            return with_mods(norm);
        }
    }
    // Check for .forge extension (bare filename -> <asset_root>/[mods/]forge/<name>)
    if (norm.size() >= 6 && norm.substr(norm.size() - 6) == ".forge") {
        return with_mods("forge/" + norm);
    }
    // Check for video extensions (bare filename -> <asset_root>/[mods/]videos/<name>)
    if (norm.size() >= 4) {
        std::string ext = norm.substr(norm.size() - 4);
        if (ext == ".bik" || ext == ".bk2" || ext == ".mp4") {
            return with_mods("videos/" + norm);
        }
    }
    // Bare loose root files (e.g. localization.lang, ShaderDataDX11.bin) -> <asset_root>/[mods/]<name>
    if (norm.find('/') == std::string::npos) {
        return with_mods(norm);
    }
    return path;
}

// ------------------------------------------------------------------ files
extern "C" uint64_t sh_CreateFileA(CPUContext&, uint64_t* a) { return acshim::create_file(a, false); }
static bool is_asset_log_path(const std::string& p) {
    std::string lo = p;
    for (char& ch : lo) ch = (char)std::tolower((unsigned char)ch);
    static const char* kTerms[] = {".forge", ".pck", ".bin", ".lang", ".bk2", ".bik", ".mp4", ".ini", ".map", ".cfg", ".xml", ".json", ".save", "forge/", "data/", "sound", "video", "dlc_"};
    for (const char* t : kTerms) if (lo.find(t) != std::string::npos) return true;
    return false;
}

uint64_t create_file(uint64_t* a, bool wide) {
    std::string raw = path_of(a[0], wide);
    std::string path = resolve_asset_path(raw);
    uint32_t access = U32(a, 1), disp = U32(a, 4);
    bool want_write = (access & 0x40000000u) != 0;
    if (want_write && !path.empty() && path[0] == '/') ensure_parent_dirs(path);
    const char* mode = "rb";
    if (want_write) {
        switch (disp) {
            case 1: case 2: mode = "w+b"; break;
            case 5: mode = "w+b"; break;
            case 4: mode = "r+b"; break;
            default: mode = "r+b"; break;
        }
    }
    FILE* f = std::fopen(path.c_str(), mode);
    if (!f && want_write && (disp == 4 || disp == 3)) f = std::fopen(path.c_str(), "w+b");
    if (!f) {
        int err = errno;
        if (is_asset_log_path(raw) || is_asset_log_path(path)) {
            __android_log_print(ANDROID_LOG_WARN, "ACOrigins",
                                "CreateFile miss wide=%d raw='%s' resolved='%s' errno=%d",
                                (int)wide, raw.c_str(), path.c_str(), err);
        }
        set_last_error((uint32_t)win_error_from_errno(err));
        return kInvalidHandleValue;
    }
    HObj* o = new HObj(); o->kind = HK_FILE; o->fp = f;
    return handle_new(o);
}
extern "C" uint64_t sh_CreateFileW(CPUContext& c, uint64_t* a) { (void)c; return create_file(a, true); }
extern "C" uint64_t sh_ReadFile(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o || !o->fp) {
        set_last_error(kErrorInvalidHandle);
        return 0;
    }
    const uint32_t want = U32(a, 2);
    const uint64_t ov = a[4];
    char* dst = guest_buf(a[1]);
    size_t n = 0;
    bool used_pread = false;
    if (ov != 0) {
        // postlift186: lock-free concurrent positional read via pread64 (fallback on ESPIPE/bad fd).
        const uint64_t ov_off = (uint64_t)l32(ov + 0x10ull) | ((uint64_t)l32(ov + 0x14ull) << 32);
        const int fd = fileno(o->fp);
        if (fd >= 0) {
            used_pread = true;
            size_t got = 0;
            while (got < (size_t)want) {
                const ssize_t r = ::pread64(fd, dst + got, (size_t)want - got, (off64_t)(ov_off + got));
                if (r > 0) { got += (size_t)r; continue; }
                if (r == 0) break;
                if (errno == EINTR) continue;
                if (errno == ESPIPE && got == 0) { used_pread = false; break; }
                break;
            }
            if (used_pread) n = got;
        }
        if (!used_pread) {
            std::fseek(o->fp, (long)ov_off, SEEK_SET);
            n = std::fread(dst, 1, (size_t)want, o->fp);
        }
    } else {
        n = std::fread(dst, 1, (size_t)want, o->fp);
    }
    if (n == 0 && want > 0) {
        static int s_rf_eof = 0;
        if (s_rf_eof++ < 8) {
            __android_log_print(ANDROID_LOG_WARN, "ACOrigins",
                                "ReadFile 0/eof h=%llx want=%u pos=%ld ov=%llx err=%d",
                                (unsigned long long)a[0], want, used_pread ? -1L : std::ftell(o->fp),
                                (unsigned long long)ov, used_pread ? errno : std::ferror(o->fp));
        }
    }
    if (a[3]) s32(a[3], (uint32_t)n);
    if (ov != 0) {
        const uint64_t hev = l64(ov + 0x18ull);
        s64(ov + 0x00ull, 0ull);
        s64(ov + 0x08ull, (uint64_t)n);
        if (hev != 0) {
            if (HObj* eo = handle_get(hev)) {
                { std::lock_guard<std::mutex> g(eo->m); eo->signaled = true; }
                eo->cv.notify_all();
            }
        }
    }
    set_last_error(0);
    return 1;
}
extern "C" uint64_t sh_WriteFile(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o || !o->fp) {
        set_last_error(kErrorInvalidHandle);
        return 0;
    }
    size_t n = std::fwrite((const void*)xlate(a[1]), 1, (size_t)U32(a, 2), o->fp);
    if (a[3]) s32(a[3], (uint32_t)n);
    if (a[4]) zero_guest(a[4], 32);
    return 1;
}
extern "C" uint64_t sh_SetFilePointer(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o || !o->fp) { set_last_error(kErrorInvalidHandle); return 0xffffffffu; }
    int64_t dist = a[2]
        ? (int64_t)(((uint64_t)l32(a[2]) << 32) | (uint64_t)U32(a, 1))
        : (int64_t)(int32_t)U32(a, 1);
    if (std::fseek(o->fp, (long)dist, (int)U32(a, 3)) != 0) {
        set_last_error((uint32_t)win_error_from_errno(errno));
        return 0xffffffffu;
    }
    long pos = std::ftell(o->fp);
    if (pos < 0) {
        set_last_error((uint32_t)win_error_from_errno(errno));
        return 0xffffffffu;
    }
    if (a[2]) s32(a[2], (uint32_t)((uint64_t)pos >> 32));
    set_last_error(0);
    return (uint64_t)(uint32_t)pos;
}
extern "C" uint64_t sh_SetFilePointerEx(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o || !o->fp) {
        set_last_error(kErrorInvalidHandle);
        return 0;
    }
    if (std::fseek(o->fp, (long)(int64_t)a[1], (int)U32(a, 3)) != 0) {
        set_last_error((uint32_t)win_error_from_errno(errno));
        return 0;
    }
    long pos = std::ftell(o->fp);
    if (pos < 0) {
        set_last_error((uint32_t)win_error_from_errno(errno));
        return 0;
    }
    if (a[2]) s64(a[2], (uint64_t)pos);
    set_last_error(0);
    return 1;
}
extern "C" uint64_t sh_GetFileSize(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o || !o->fp) return 0xffffffffu;
    struct stat st{};
    uint64_t n = 0;
    if (::fstat(fileno(o->fp), &st) == 0) {
        n = (uint64_t)st.st_size;
    } else {
        long cur = std::ftell(o->fp);
        std::fseek(o->fp, 0, SEEK_END); n = (uint64_t)std::ftell(o->fp); std::fseek(o->fp, cur, SEEK_SET);
    }
    if (a[1]) s32(a[1], (uint32_t)(n >> 32));
    return (uint64_t)(uint32_t)n;
}
extern "C" uint64_t sh_GetFileSizeEx(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]);
    if (!o || !o->fp) return 0;
    struct stat st{};
    uint64_t n = 0;
    if (::fstat(fileno(o->fp), &st) == 0) {
        n = (uint64_t)st.st_size;
    } else {
        long cur = std::ftell(o->fp); std::fseek(o->fp, 0, SEEK_END); n = (uint64_t)std::ftell(o->fp);
        std::fseek(o->fp, cur, SEEK_SET);
    }
    s64(a[1], n); return 1;
}
extern "C" uint64_t sh_FlushFileBuffers(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]); if (o && o->fp) std::fflush(o->fp); return 1;
}
extern "C" uint64_t sh_DeleteFileA(CPUContext&, uint64_t* a) { return std::remove(path_of(a[0], false).c_str()) == 0; }
extern "C" uint64_t sh_DeleteFileW(CPUContext&, uint64_t* a) { return std::remove(path_of(a[0], true).c_str()) == 0; }
extern "C" uint64_t sh_MoveFileW(CPUContext&, uint64_t* a) { return std::rename(path_of(a[0], true).c_str(), path_of(a[1], true).c_str()) == 0; }
extern "C" uint64_t sh_MoveFileExW(CPUContext&, uint64_t* a) { return std::rename(path_of(a[0], true).c_str(), path_of(a[1], true).c_str()) == 0; }
extern "C" uint64_t sh_CopyFileW(CPUContext&, uint64_t* a) {
    std::string s = path_of(a[0], true), d = path_of(a[1], true);
    FILE* fi = std::fopen(s.c_str(), "rb"); if (!fi) return 0;
    FILE* fo = std::fopen(d.c_str(), "wb"); if (!fo) { std::fclose(fi); return 0; }
    char buf[65536]; size_t n; while ((n = std::fread(buf, 1, sizeof buf, fi)) > 0) std::fwrite(buf, 1, n, fo);
    std::fclose(fi); std::fclose(fo); return 1;
}
static bool eq_ascii_ci(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower((unsigned char)a[i]) != std::tolower((unsigned char)b[i])) return false;
    }
    return true;
}

static bool try_stat_video_mp4_sidecar(const std::string& resolved, struct stat& st) {
    if (resolved.size() < 4) return false;
    std::string ext = resolved.substr(resolved.size() - 4);
    for (char& ch : ext) ch = (char)std::tolower((unsigned char)ch);
    if (ext != ".bk2" && ext != ".bik") return false;
    std::string mp4 = resolved.substr(0, resolved.size() - 4) + ".mp4";
    if (stat(mp4.c_str(), &st) == 0) return true;
    size_t marker = mp4.find("/files/");
    if (marker == std::string::npos) return false;
    std::string cur = mp4.substr(0, marker + 6);
    std::string tail = mp4.substr(marker + 7);
    size_t pos = 0;
    int depth = 0;
    while (pos < tail.size() && depth < 8) {
        size_t next = tail.find('/', pos);
        std::string seg = (next == std::string::npos) ? tail.substr(pos) : tail.substr(pos, next - pos);
        if (!seg.empty()) {
            DIR* d = opendir(cur.c_str());
            if (!d) return false;
            std::string hit;
            while (struct dirent* ent = readdir(d)) {
                if (eq_ascii_ci(ent->d_name, seg)) { hit = ent->d_name; break; }
            }
            closedir(d);
            if (hit.empty()) return false;
            cur += "/";
            cur += hit;
            ++depth;
        }
        if (next == std::string::npos) break;
        pos = next + 1;
    }
    return depth > 0 && stat(cur.c_str(), &st) == 0;
}

static uint64_t get_file_attrs(uint64_t p, bool wide) {
    std::string raw = path_of(p, wide);
    std::string path = resolve_asset_path(raw);
    struct stat st;
    if (stat(path.c_str(), &st) != 0 && !try_stat_video_mp4_sidecar(path, st)) {
        if (is_asset_log_path(raw) || is_asset_log_path(path)) {
            __android_log_print(ANDROID_LOG_WARN, "ACOrigins",
                                "GetFileAttributes miss raw='%s' resolved='%s' errno=%d",
                                raw.c_str(), path.c_str(), errno);
        }
        set_last_error((uint32_t)win_error_from_errno(errno));
        return 0xffffffffu;
    }
    set_last_error(0);
    return (st.st_mode & S_IFDIR) ? 0x10u : 0x80u;
}
extern "C" uint64_t sh_GetFileAttributesA(CPUContext&, uint64_t* a) { return get_file_attrs(a[0], false); }
extern "C" uint64_t sh_GetFileAttributesW(CPUContext&, uint64_t* a) { return get_file_attrs(a[0], true); }
extern "C" uint64_t sh_SetFileAttributesW(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetFileAttributesExW(CPUContext&, uint64_t* a) {
    std::string raw = path_of(a[0], true);
    std::string path = resolve_asset_path(raw);
    struct stat st;
    if (stat(path.c_str(), &st) != 0 && !try_stat_video_mp4_sidecar(path, st)) {
        if (is_asset_log_path(raw) || is_asset_log_path(path)) {
            __android_log_print(ANDROID_LOG_WARN, "ACOrigins",
                                "GetFileAttributesExW miss raw='%s' resolved='%s' errno=%d",
                                raw.c_str(), path.c_str(), errno);
        }
        set_last_error((uint32_t)win_error_from_errno(errno));
        return 0;
    }
    if (a[2]) {
        zero_guest(a[2], 36);
        s32(a[2], (st.st_mode & S_IFDIR) ? 0x10u : 0x80u);
        uint64_t sz = (uint64_t)st.st_size;
        s32(a[2] + 28, (uint32_t)(sz >> 32));
        s32(a[2] + 32, (uint32_t)sz);
    }
    set_last_error(0);
    return 1;
}
extern "C" uint64_t sh_GetFileTime(CPUContext&, uint64_t* a) {
    if (a[1]) s64(a[1], 0); if (a[2]) s64(a[2], 0); if (a[3]) s64(a[3], 0); return 1;
}
extern "C" uint64_t sh_SetFileTime(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetEndOfFile(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]); if (!o || !o->fp) return 0;
    long cur = std::ftell(o->fp);
    if (cur < 0) return 0;
    return ftruncate(fileno(o->fp), cur) == 0;
}
extern "C" uint64_t sh_GetFileInformationByHandle(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CreateDirectoryA(CPUContext&, uint64_t* a) {
    std::string p = resolve_asset_path(path_of(a[0], false));
    if (!p.empty() && p[0] == '/') ensure_parent_dirs(p + "/_");
    if (mkdir(p.c_str(), 0777) == 0) return 1;
    set_last_error(errno == EEXIST ? 183 : (uint32_t)win_error_from_errno(errno));
    return 0;
}
extern "C" uint64_t sh_CreateDirectoryW(CPUContext&, uint64_t* a) {
    std::string p = resolve_asset_path(path_of(a[0], true));
    if (!p.empty() && p[0] == '/') ensure_parent_dirs(p + "/_");
    if (mkdir(p.c_str(), 0777) == 0) return 1;
    set_last_error(errno == EEXIST ? 183 : (uint32_t)win_error_from_errno(errno));
    return 0;
}
extern "C" uint64_t sh_RemoveDirectoryW(CPUContext&, uint64_t* a) { return rmdir(path_of(a[0], true).c_str()) == 0; }
extern "C" uint64_t sh_LockFile(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_LockFileEx(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_UnlockFile(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_CancelIo(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_CancelIoEx(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetOverlappedResult(CPUContext&, uint64_t* a) {
    const uint64_t ov = a[1];
    if (a[2]) s32(a[2], ov ? (uint32_t)l64(ov + 0x08ull) : 0u);
    set_last_error(0);
    return 1;
}
extern "C" uint64_t sh_DeviceIoControl(CPUContext&, uint64_t* a) { if (a[6]) s32(a[6], 0); return 0; }
extern "C" uint64_t sh_PeekNamedPipe(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CreateNamedPipeA(CPUContext&, uint64_t*) { return kInvalidHandleValue; }
extern "C" uint64_t sh_WaitNamedPipeA(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SetNamedPipeHandleState(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_ConnectNamedPipe(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CallNamedPipeA(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CreateFileMappingA(CPUContext&, uint64_t* a) { return acshim::create_mapping(a, false); }
extern "C" uint64_t sh_CreateFileMappingW(CPUContext&, uint64_t* a) { return acshim::create_mapping(a, true); }
uint64_t create_mapping(uint64_t* a, bool wide) {
    (void)wide;
    uint64_t size = a[3] ? a[3] : a[4];
    if (!size) size = 1 << 20;
    HObj* o = new HObj(); o->kind = HK_MISC; o->map_size = (size_t)size; o->map = (uint8_t*)std::malloc((size_t)size);
    if (!o->map) { delete o; return 0; }
    std::memset(o->map, 0, (size_t)size);
    return handle_new(o);
}
extern "C" uint64_t sh_MapViewOfFile(CPUContext&, uint64_t* a) {
    HObj* o = handle_get(a[0]); if (!o || !o->map) return 0;
    uint64_t off = a[2];
    return (uint64_t)(o->map + (off % (o->map_size ? o->map_size : 1)));
}
extern "C" uint64_t sh_MapViewOfFileEx(CPUContext& c, uint64_t* a) { return sh_MapViewOfFile(c, a); }
extern "C" uint64_t sh_UnmapViewOfFile(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_FlushViewOfFile(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_FlushViewOfFile(CPUContext&, uint64_t*);

// ------------------------------------------------------------- find files
static bool glob_match_ci(const std::string& pat, const std::string& name) {
    size_t pi = 0, ni = 0, star = std::string::npos, match = 0;
    while (ni < name.size()) {
        if (pi < pat.size() && (pat[pi] == '?' ||
            std::tolower((unsigned char)pat[pi]) == std::tolower((unsigned char)name[ni]))) {
            ++pi; ++ni;
        } else if (pi < pat.size() && pat[pi] == '*') {
            star = pi++; match = ni;
        } else if (star != std::string::npos) {
            pi = star + 1; ni = ++match;
        } else {
            return false;
        }
    }
    while (pi < pat.size() && pat[pi] == '*') ++pi;
    return pi == pat.size();
}
static void fill_find_data(uint64_t dst, const std::string& name, bool wide) {
    if (!dst) return;
    zero_guest(dst, wide ? 592 : 320);
    s32(dst, 0x80);
    std::string base = name;
    size_t slash = base.find_last_of('/');
    if (slash != std::string::npos) base = base.substr(slash + 1);
    if (wide) write_wide(dst + 44, utf8_to_wide(base), 260);
    else write_ansi(dst + 44, base, 260);
}
static uint64_t find_first(uint64_t pattern, uint64_t data, bool wide, bool ex) {
    (void)ex;
    std::string p = path_of(pattern, wide);
    std::replace(p.begin(), p.end(), '\\', '/');
    std::string dir = ".", pat = p;
    size_t slash = p.find_last_of('/');
    if (slash != std::string::npos) {
        dir = p.substr(0, slash);
        if (dir.empty()) dir = "/";
        pat = p.substr(slash + 1);
    }
    const char* root_c = asset_root();
    std::string root = (root_c && *root_c) ? std::string(root_c) : std::string();
    if (!root.empty() && !dir.empty()) {
        if (dir == ".") {
            std::string lo = pat;
            for (char& ch : lo) ch = (char)std::tolower((unsigned char)ch);
            if (lo.size() >= 6 && lo.substr(lo.size() - 6) == ".forge") dir = root + "forge";
            else if (lo.size() >= 4 && (lo.substr(lo.size() - 4) == ".bik" || lo.substr(lo.size() - 4) == ".bk2" || lo.substr(lo.size() - 4) == ".mp4")) dir = root + "videos";
            else dir = root;
        } else {
            std::string resolved = resolve_asset_path(dir);
            if (resolved != dir) {
                dir = resolved;
            } else if (dir[0] != '/' && dir.find(':') == std::string::npos) {
                if (dir.rfind("./", 0) == 0) dir = dir.substr(2);
                dir = root + dir;
            }
        }
    }
    DIR* d = opendir(dir.c_str());
    if (!d) {
        if (is_asset_log_path(p) || is_asset_log_path(dir)) {
            __android_log_print(ANDROID_LOG_WARN, "ACOrigins",
                                "FindFirstFile miss raw='%s' dir='%s' pat='%s' errno=%d",
                                p.c_str(), dir.c_str(), pat.c_str(), errno);
        }
        set_last_error(kErrorPathNotFound);
        return kInvalidHandleValue;
    }
    HObj* o = new HObj(); o->kind = HK_FIND;
    struct dirent* e;
    while ((e = readdir(d))) {
        std::string n = e->d_name;
        if (n == "." || n == "..") continue;
        if (!pat.empty() && pat != "*.*" && pat != "*" && !glob_match_ci(pat, n)) continue;
        o->names.push_back(n);
    }
    closedir(d);
    std::sort(o->names.begin(), o->names.end());
    if (is_asset_log_path(p) || is_asset_log_path(dir)) {
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                            "FindFirstFile dir='%s' pat='%s' count=%zu",
                            dir.c_str(), pat.c_str(), o->names.size());
    }
    uint64_t h = handle_new(o);
    if (o->names.empty()) {
        handle_close(h); set_last_error(kErrorFileNotFound); return kInvalidHandleValue;
    }
    fill_find_data(data, o->names[0], wide);
    o->cursor = 1;
    return h;
}
extern "C" uint64_t sh_FindFirstFileA(CPUContext&, uint64_t* a) { return find_first(a[0], a[1], false, false); }
extern "C" uint64_t sh_FindFirstFileW(CPUContext&, uint64_t* a) { return find_first(a[0], a[1], true, false); }
extern "C" uint64_t sh_FindFirstFileExA(CPUContext&, uint64_t* a) { return find_first(a[0], a[2], false, true); }
extern "C" uint64_t sh_FindFirstFileExW(CPUContext&, uint64_t* a) { return find_first(a[0], a[2], true, true); }
static uint64_t find_next(uint64_t h, uint64_t data, bool wide) {
    HObj* o = handle_get(h);
    if (!o || o->cursor >= o->names.size()) { set_last_error(kErrorFileNotFound); return 0; }
    fill_find_data(data, o->names[o->cursor++], wide);
    return 1;
}
extern "C" uint64_t sh_FindNextFileA(CPUContext&, uint64_t* a) { return find_next(a[0], a[1], false); }
extern "C" uint64_t sh_FindNextFileW(CPUContext&, uint64_t* a) { return find_next(a[0], a[1], true); }
extern "C" uint64_t sh_FindClose(CPUContext&, uint64_t* a) { handle_close(a[0]); return 1; }

// ------------------------------------------------------------- console
extern "C" uint64_t sh_GetStdHandle(CPUContext&, uint64_t* a) { return 0x9001ull + (U32(a, 0) == 0xFFFFFFF5u ? 1 : U32(a, 0) == 0xFFFFFFF4u ? 2 : 0); }
extern "C" uint64_t sh_SetStdHandle(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetFileType(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetConsoleCP(CPUContext&, uint64_t*) { return 65001; }
extern "C" uint64_t sh_GetConsoleMode(CPUContext&, uint64_t* a) { if (a[1]) s32(a[1], 3); return 1; }
extern "C" uint64_t sh_SetConsoleMode(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_FlushConsoleInputBuffer(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_WriteConsoleW(CPUContext&, uint64_t* a) {
    std::string s = wide_to_utf8(read_wide(a[1]).substr(0, (size_t)a[2]));
    std::fwrite(s.data(), 1, s.size(), stderr);
    if (a[3]) s32(a[3], (uint32_t)a[2]);
    return 1;
}
extern "C" uint64_t sh_ReadConsoleW(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_ReadConsoleInputA(CPUContext&, uint64_t*) { return 0; }

// ------------------------------------------------------------- registry
extern "C" uint64_t sh_RegOpenKeyExA(CPUContext&, uint64_t* a) { if (a[4]) s64(a[4], 0); return kErrorFileNotFound; }
extern "C" uint64_t sh_RegOpenKeyExW(CPUContext&, uint64_t* a) { if (a[4]) s64(a[4], 0); return kErrorFileNotFound; }
extern "C" uint64_t sh_RegQueryValueExA(CPUContext&, uint64_t* a) { if (a[4]) s32(a[4], 0); if (a[5]) s32(a[5], 0); return kErrorFileNotFound; }
extern "C" uint64_t sh_RegQueryValueExW(CPUContext&, uint64_t* a) { if (a[4]) s32(a[4], 0); if (a[5]) s32(a[5], 0); return kErrorFileNotFound; }
extern "C" uint64_t sh_RegEnumKeyExA(CPUContext&, uint64_t*) { return kErrorFileNotFound; }
extern "C" uint64_t sh_RegEnumKeyExW(CPUContext&, uint64_t*) { return kErrorFileNotFound; }
extern "C" uint64_t sh_RegQueryInfoKeyW(CPUContext&, uint64_t*) { return kErrorFileNotFound; }
extern "C" uint64_t sh_RegCloseKey(CPUContext&, uint64_t*) { return 0; }

// ------------------------------------------------------------- crypto
extern "C" uint64_t sh_CryptAcquireContextA(CPUContext&, uint64_t* a) { if (a[0]) s64(a[0], 0x6001); return 1; }
extern "C" uint64_t sh_CryptAcquireContextW(CPUContext&, uint64_t* a) { if (a[0]) s64(a[0], 0x6001); return 1; }
extern "C" uint64_t sh_CryptReleaseContext(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_CryptGenRandom(CPUContext&, uint64_t* a) {
    uint32_t len = U32(a, 1);
    if (!a[2]) return 0;
    std::random_device rd; uint8_t* p = (uint8_t*)xlate(a[2]);
    for (uint32_t i = 0; i < len; i++) p[i] = (uint8_t)rd();
    return 1;
}
extern "C" uint64_t sh_CryptCreateHash(CPUContext&, uint64_t* a) { if (a[4]) s64(a[4], 0x6002); return 1; }
extern "C" uint64_t sh_CryptHashData(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_CryptDestroyHash(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_CryptGetHashParam(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CryptGenKey(CPUContext&, uint64_t* a) { if (a[3]) s64(a[3], 0x6003); return 1; }
extern "C" uint64_t sh_CryptDestroyKey(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_CryptEncrypt(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CryptDecrypt(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_RegisterEventSourceW(CPUContext&, uint64_t*) { return 0x8001; }
extern "C" uint64_t sh_DeregisterEventSource(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_ReportEventW(CPUContext&, uint64_t*) { return 1; }

// ------------------------------------------------------------- user32
static void fill_rect(uint64_t dst, int32_t l, int32_t t, int32_t r, int32_t b) {
    if (!dst) return; s32(dst, (uint32_t)l); s32(dst + 4, (uint32_t)t); s32(dst + 8, (uint32_t)r); s32(dst + 12, (uint32_t)b);
}
extern "C" uint64_t sh_GetClientRect(CPUContext&, uint64_t* a) { fill_rect(a[1], 0, 0, 1920, 1080); return 1; }
extern "C" uint64_t sh_GetWindowRect(CPUContext&, uint64_t* a) { fill_rect(a[1], 0, 0, 1920, 1080); return 1; }
extern "C" uint64_t sh_AdjustWindowRect(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetRect(CPUContext&, uint64_t* a) { fill_rect(a[0], I32(a,1), I32(a,2), I32(a,3), I32(a,4)); return 1; }
extern "C" uint64_t sh_ClientToScreen(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_ScreenToClient(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetCursorPos(CPUContext&, uint64_t* a) {
    if (a[0]) { s32(a[0], (uint32_t)input_state().mouse_x); s32(a[0] + 4, (uint32_t)input_state().mouse_y); }
    return 1;
}
extern "C" uint64_t sh_SetCursorPos(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_ClipCursor(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_ShowCursor(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GetAsyncKeyState(CPUContext&, uint64_t* a) {
    const uint32_t k = U32(a, 0) & 0xFF;
    const InputState& s = input_state();
    return s.keys[k] ? 0x8000u : 0;
}
extern "C" uint64_t sh_GetKeyboardState(CPUContext&, uint64_t* a) {
    if (a[0]) {
        // postlift199: Win32 GetKeyboardState uses high bit (0x80) for key-down, not 0x01.
        const InputState& s = input_state();
        uint8_t* dst = (uint8_t*)guest_buf(a[0]);
        for (int i = 0; i < 256; ++i) dst[i] = s.keys[i] ? 0x80u : 0x00u;
    }
    return 1;
}
extern "C" uint64_t sh_GetKeyNameTextW(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_keybd_event(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GetSystemMetrics(CPUContext&, uint64_t* a) {
    switch (U32(a, 0)) { case 0: case 1: return 1920; case 2: return 1080; case 4: return 1; default: return 0; }
}
extern "C" uint64_t sh_GetDesktopWindow(CPUContext&, uint64_t*) { return 0x9004; }
extern "C" uint64_t sh_GetForegroundWindow(CPUContext&, uint64_t*) { return 0x9006; }
extern "C" uint64_t sh_GetActiveWindow(CPUContext&, uint64_t*) { return 0x9006; }
extern "C" uint64_t sh_GetTopWindow(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GetWindow(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CreateWindowExA(CPUContext&, uint64_t*) { return 0x9006; }
// postlift241: Real WndProc dispatch + WM_INPUT (GetRawInputData) keyboard ring.
static std::atomic<uint64_t> g_wndproc{0};
static std::mutex g_raw_mtx;
static constexpr uint32_t kRawRing = 64u;
static uint8_t g_raw_ring[kRawRing][48]{};
static uint64_t g_raw_tag[kRawRing]{};
static uint32_t g_raw_next = 0u;
static uint64_t g_raw_serial = 1u;

static uint16_t vk_to_scancode(uint32_t vk, bool& is_ext) {
    is_ext = false;
    switch (vk) {
        case 0x08: return 0x0E; // Backspace
        case 0x09: return 0x0F; // Tab
        case 0x0D: return 0x1C; // Enter
        case 0x10: return 0x2A; // Shift
        case 0x11: return 0x1D; // Ctrl
        case 0x12: return 0x38; // Alt
        case 0x1B: return 0x01; // Escape
        case 0x20: return 0x39; // Space
        case 0x25: is_ext = true; return 0x4B; // Left
        case 0x26: is_ext = true; return 0x48; // Up
        case 0x27: is_ext = true; return 0x4D; // Right
        case 0x28: is_ext = true; return 0x50; // Down
        case '0': return 0x0B; case '1': return 0x02; case '2': return 0x03; case '3': return 0x04; case '4': return 0x05;
        case '5': return 0x06; case '6': return 0x07; case '7': return 0x08; case '8': return 0x09; case '9': return 0x0A;
        case 'A': return 0x1E; case 'B': return 0x30; case 'C': return 0x2E; case 'D': return 0x20; case 'E': return 0x12;
        case 'F': return 0x21; case 'G': return 0x22; case 'H': return 0x23; case 'I': return 0x17; case 'J': return 0x24;
        case 'K': return 0x25; case 'L': return 0x26; case 'M': return 0x32; case 'N': return 0x31; case 'O': return 0x18;
        case 'P': return 0x19; case 'Q': return 0x10; case 'R': return 0x13; case 'S': return 0x1F; case 'T': return 0x14;
        case 'U': return 0x16; case 'V': return 0x2F; case 'W': return 0x11; case 'X': return 0x2D; case 'Y': return 0x15;
        case 'Z': return 0x2C;
        case 0x70: return 0x3B; case 0x71: return 0x3C; case 0x72: return 0x3D; case 0x73: return 0x3E;
        case 0x74: return 0x3F; case 0x75: return 0x40; case 0x76: return 0x41; case 0x77: return 0x42;
        case 0x78: return 0x43; case 0x79: return 0x44; case 0x7A: return 0x57; case 0x7B: return 0x58;
        default: return 0;
    }
}

static uint64_t enqueue_raw_keyboard(uint32_t msg, uint32_t vk) {
    bool is_ext = false;
    uint16_t make = vk_to_scancode(vk, is_ext);
    uint16_t flags = (msg == 0x101u ? 1u : 0u) | (is_ext ? 2u : 0u); // RI_KEY_BREAK | RI_KEY_E0
    std::lock_guard<std::mutex> lk(g_raw_mtx);
    uint32_t idx = g_raw_next & (kRawRing - 1u);
    g_raw_next++;
    uint64_t hraw = 0x52410000ull | ((g_raw_serial++ & 0xFFFFull) << 8) | idx;
    uint8_t* p = g_raw_ring[idx];
    std::memset(p, 0, 48);
    // RAWINPUTHEADER (24 bytes): dwType=RIM_TYPEKEYBOARD(1), dwSize=48, hDevice=0x10001, wParam=RIM_INPUT(0)
    uint32_t dwType = 1u, dwSize = 48u;
    uint64_t hDev = 0x10001ull, wParam = 0ull;
    std::memcpy(p + 0x00, &dwType, 4);
    std::memcpy(p + 0x04, &dwSize, 4);
    std::memcpy(p + 0x08, &hDev, 8);
    std::memcpy(p + 0x10, &wParam, 8);
    // RAWKEYBOARD (16 bytes at +0x18; trailing 8 bytes zeroed so 48-byte copy in sub_0082BFC0 stays valid)
    uint16_t vkey = (uint16_t)(vk & 0xFFFFu);
    std::memcpy(p + 0x18, &make, 2);
    std::memcpy(p + 0x1A, &flags, 2);
    std::memcpy(p + 0x1E, &vkey, 2);
    std::memcpy(p + 0x20, &msg, 4);
    g_raw_tag[idx] = hraw;
    return hraw;
}

static uint64_t enqueue_raw_mouse(int32_t dx, int32_t dy, uint16_t btn_flags) {
    std::lock_guard<std::mutex> lk(g_raw_mtx);
    uint32_t idx = g_raw_next & (kRawRing - 1u);
    g_raw_next++;
    uint64_t hraw = 0x524D0000ull | ((g_raw_serial++ & 0xFFFFull) << 8) | idx;
    uint8_t* p = g_raw_ring[idx];
    std::memset(p, 0, 48);
    // RAWINPUTHEADER (24 bytes): dwType=RIM_TYPEMOUSE(0), dwSize=48, hDevice=0x10002, wParam=RIM_INPUT(0)
    uint32_t dwType = 0u, dwSize = 48u;
    uint64_t hDev = 0x10002ull, wParam = 0ull;
    std::memcpy(p + 0x00, &dwType, 4);
    std::memcpy(p + 0x04, &dwSize, 4);
    std::memcpy(p + 0x08, &hDev, 8);
    std::memcpy(p + 0x10, &wParam, 8);
    // RAWMOUSE (24 bytes at +0x18): usFlags=0 (MOUSE_MOVE_RELATIVE), usButtonFlags at +0x1C, lLastX/Y at +0x24/+0x28
    std::memcpy(p + 0x1C, &btn_flags, 2);
    std::memcpy(p + 0x24, &dx, 4);
    std::memcpy(p + 0x28, &dy, 4);
    g_raw_tag[idx] = hraw;
    return hraw;
}

extern "C" uint64_t sh_RegisterClassA(CPUContext&, uint64_t* a) {
    if (a[0]) {
        uint64_t wndproc = l64(a[0] + 8);
        if (wndproc) g_wndproc.store(wndproc, std::memory_order_release);
    }
    return 1;
}
extern "C" uint64_t sh_RegisterClassExA(CPUContext&, uint64_t* a) {
    if (a[0]) {
        uint64_t wndproc = l64(a[0] + 8);
        if (wndproc) g_wndproc.store(wndproc, std::memory_order_release);
    }
    return 1;
}
extern "C" uint64_t sh_UnregisterClassA(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_DestroyWindow(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_ShowWindow(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_MoveWindow(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetWindowPos(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetWindowLongA(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SetWindowLongPtrA(CPUContext&, uint64_t* a) {
    if (static_cast<int32_t>(U32(a, 1)) == -4 && a[0] == 0x9006ull) {
        return g_wndproc.exchange(a[2], std::memory_order_acq_rel);
    }
    return 0;
}
extern "C" uint64_t sh_SetWindowLongPtrW(CPUContext& c, uint64_t* a) { return sh_SetWindowLongPtrA(c, a); }
extern "C" uint64_t sh_GetWindowLongA(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GetWindowLongPtrA(CPUContext&, uint64_t* a) {
    if (static_cast<int32_t>(U32(a, 1)) == -4 && a[0] == 0x9006ull) {
        return g_wndproc.load(std::memory_order_acquire);
    }
    return 0;
}
extern "C" uint64_t sh_GetWindowLongPtrW(CPUContext& c, uint64_t* a) { return sh_GetWindowLongPtrA(c, a); }
extern "C" uint64_t sh_GetWindowTextA(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SetWindowTextA(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetDlgItemTextA(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetWindowPlacement(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_AttachThreadInput(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_IsWindow(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_IsWindowVisible(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetForegroundWindow(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetWindowThreadProcessId(CPUContext&, uint64_t* a) { if (a[1]) s32(a[1], (uint32_t)getpid()); return 1; }
extern "C" uint64_t sh_DefWindowProcA(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CallWindowProcW(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_PeekMessageA(CPUContext&, uint64_t* a) {
    // postlift199: Deliver queued WM_KEYDOWN/WM_KEYUP messages before sleeping.
    uint32_t msg = 0, vk = 0;
    const bool remove = (U32(a, 4) & 1u) != 0; // PM_REMOVE
    if (ac_input_pop_wm_key(msg, vk, remove)) {
        if (a[0]) {
            zero_guest(a[0], 48);
            s64(a[0] + 0x00, 0x9006ull);  // hwnd
            s32(a[0] + 0x08, msg);        // message (WM_KEYDOWN=0x100, WM_KEYUP=0x101)
            s64(a[0] + 0x10, vk);         // wParam
            s64(a[0] + 0x18, 0ull);       // lParam
            s32(a[0] + 0x20, now_ms());   // time
        }
        return 1;
    }
    int32_t mdx = 0, mdy = 0;
    uint16_t mbf = 0;
    if (ac_input_pop_wm_mouse(mdx, mdy, mbf, remove)) {
        const uint64_t hraw = remove ? enqueue_raw_mouse(mdx, mdy, mbf) : 0ull;
        if (a[0]) {
            zero_guest(a[0], 48);
            s64(a[0] + 0x00, 0x9006ull);  // hwnd
            s32(a[0] + 0x08, 0x00FFu);    // WM_INPUT
            s64(a[0] + 0x10, 0ull);       // wParam (RIM_INPUT)
            s64(a[0] + 0x18, hraw);       // lParam (HRAWINPUT)
            s32(a[0] + 0x20, now_ms());   // time
        }
        return 1;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
    return 0;
}
extern "C" uint64_t sh_GetMessageA(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_TranslateMessage(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_DispatchMessageA(CPUContext& c, uint64_t* a) {
    if (!a[0]) return 0;
    uint32_t m = l32(a[0] + 0x08);
    if (m == 0x100u || m == 0x101u || m == 0x00FFu) {
        uint8_t raw_copy[48]{};
        bool have_raw = false;
        if (m == 0x100u || m == 0x101u) {
            uint32_t vk = (uint32_t)l64(a[0] + 0x10);
            // Game WndProc (0x2bf0e40) is quarantined (invalid_bytes, 28B) and its WM_INPUT (0xFF)
            // branch only calls GetRawInputData(RID_INPUT) -> sub_0082BFC0(RAWINPUT*).
            // sub_0082BFC0 is fully lifted (7,304B), so queue the 48-byte RAWINPUT directly.
            uint64_t hraw = enqueue_raw_keyboard(m, vk);
            std::lock_guard<std::mutex> lk(g_raw_mtx);
            uint32_t idx = (uint32_t)(hraw & (kRawRing - 1u));
            std::memcpy(raw_copy, g_raw_ring[idx], 48u);
            have_raw = true;
        } else {
            uint64_t hraw = l64(a[0] + 0x18);
            std::lock_guard<std::mutex> lk(g_raw_mtx);
            uint32_t idx = (uint32_t)(hraw & (kRawRing - 1u));
            if (hraw && g_raw_tag[idx] == hraw) {
                std::memcpy(raw_copy, g_raw_ring[idx], 48u);
                have_raw = true;
            }
        }
        if (have_raw) {
            CPUContext saved = c;
            uint64_t raw_va = (saved.rsp & ~0xFull) - 0x40ull;
            std::memcpy(guest_buf(raw_va), raw_copy, 48u);
            c.rsp = raw_va - 0x40ull;
            push64(c, 0ull);
            c.rcx = raw_va;
            ac_dispatch(c, 0x0082BFC0ull);
            c = saved;
        }
        return 0;
    }
    return 0;
}
extern "C" uint64_t sh_PostQuitMessage(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_PostMessageA(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_PostThreadMessageA(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_MessageBoxA(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_MessageBoxW(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_EnumChildWindows(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetWindowsHookExA(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UnhookWindowsHookEx(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_CallNextHookEx(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_LoadStringA(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_LoadStringW(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_LoadCursorA(CPUContext&, uint64_t*) { return 0x9007; }
extern "C" uint64_t sh_LoadIconA(CPUContext&, uint64_t*) { return 0x9007; }
extern "C" uint64_t sh_LoadImageA(CPUContext&, uint64_t*) { return 0x9007; }
extern "C" uint64_t sh_GetDC(CPUContext&, uint64_t*) { return 0x9008; }
extern "C" uint64_t sh_ReleaseDC(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_DrawTextW(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_FillRect(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_TrackMouseEvent(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_RegisterRawInputDevices(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetRawInputData(CPUContext&, uint64_t* a) {
    const uint64_t hraw = a[0];
    const uint32_t uiCmd = U32(a, 1);
    const uint64_t pData = a[2];
    const uint64_t pcbSize = a[3];
    const uint32_t cbHdr = U32(a, 4);
    if (uiCmd != 0x10000003u || !pcbSize || cbHdr != 24u) return (uint64_t)(uint32_t)-1;
    std::lock_guard<std::mutex> lk(g_raw_mtx);
    uint32_t idx = (uint32_t)(hraw & (kRawRing - 1u));
    if (g_raw_tag[idx] != hraw) return (uint64_t)(uint32_t)-1;
    if (!pData) {
        s32(pcbSize, 48u);
        return 0u;
    }
    uint32_t cap = l32(pcbSize);
    if (cap < 48u) {
        s32(pcbSize, 48u);
        return (uint64_t)(uint32_t)-1;
    }
    std::memcpy(guest_buf(pData), g_raw_ring[idx], 48u);
    s32(pcbSize, 48u);
    return 48u;
}
extern "C" uint64_t sh_RegisterDeviceNotificationA(CPUContext&, uint64_t*) { return 0x9009; }
extern "C" uint64_t sh_RegisterDeviceNotificationW(CPUContext&, uint64_t*) { return 0x9009; }
extern "C" uint64_t sh_UnregisterDeviceNotification(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_UpdateLayeredWindow(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SystemParametersInfoA(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetProcessWindowStation(CPUContext&, uint64_t*) { return 0x9100; }
extern "C" uint64_t sh_GetUserObjectInformationW(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GetDisplayConfigBufferSizes(CPUContext&, uint64_t* a) {
    static uint32_t s_logs = 0;
    if (a[1]) s32(a[1], 1u); // 1 active path
    if (a[2]) s32(a[2], 2u); // 2 modes: [0]=TARGET, [1]=SOURCE
    if (s_logs < 2u) {
        ++s_logs;
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                            "GetDisplayConfigBufferSizes flags=0x%x -> paths=1 modes=2", (uint32_t)a[0]);
    }
    return 0;
}
extern "C" uint64_t sh_QueryDisplayConfig(CPUContext&, uint64_t* a) {
    static uint32_t s_logs = 0;
    const uint32_t flags = (uint32_t)a[0];
    const uint32_t in_paths = a[1] ? l32(a[1]) : 0u;
    const uint32_t in_modes = a[3] ? l32(a[3]) : 0u;
    if (s_logs < 3u) {
        ++s_logs;
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                            "QueryDisplayConfig flags=0x%x in_paths=%u in_modes=%u topo_ptr=0x%llx",
                            flags, in_paths, in_modes, (unsigned long long)a[5]);
    }
    if (!a[1] || !a[2] || !a[3] || !a[4]) return 87; // ERROR_INVALID_PARAMETER
    if (in_paths < 1u || in_modes < 2u) return 122;   // ERROR_INSUFFICIENT_BUFFER
    // DISPLAYCONFIG_PATH_INFO (72 B = 0x48 on Win64; LUID alignment is 4).
    const uint64_t p = a[2];
    zero_guest(p, 72u);
    s32(p + 0x00, 1u);   // sourceInfo.adapterId.LowPart (matches DXGI_ADAPTER_DESC luid_lo=1)
    s32(p + 0x04, 0u);   // sourceInfo.adapterId.HighPart
    s32(p + 0x08, 0u);   // sourceInfo.id
    s32(p + 0x0C, 1u);   // sourceInfo.modeInfoIdx -> mode[1] (SOURCE)
    s32(p + 0x10, 1u);   // sourceInfo.statusFlags = DISPLAYCONFIG_SOURCE_IN_USE
    s32(p + 0x14, 1u);   // targetInfo.adapterId.LowPart
    s32(p + 0x18, 0u);   // targetInfo.adapterId.HighPart
    s32(p + 0x1C, 0u);   // targetInfo.id
    s32(p + 0x20, 0u);   // targetInfo.modeInfoIdx -> mode[0] (TARGET)
    s32(p + 0x24, 11u);  // targetInfo.outputTechnology = DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INTERNAL
    s32(p + 0x28, 1u);   // targetInfo.rotation = DISPLAYCONFIG_ROTATION_IDENTITY
    s32(p + 0x2C, 1u);   // targetInfo.scaling = DISPLAYCONFIG_SCALING_IDENTITY
    s32(p + 0x30, 60u);  // targetInfo.refreshRate.Numerator
    s32(p + 0x34, 1u);   // targetInfo.refreshRate.Denominator
    s32(p + 0x38, 1u);   // targetInfo.scanLineOrdering = PROGRESSIVE
    s32(p + 0x3C, 1u);   // targetInfo.targetAvailable = TRUE
    s32(p + 0x40, 1u);   // targetInfo.statusFlags = DISPLAYCONFIG_TARGET_IN_USE
    s32(p + 0x44, 1u);   // flags = DISPLAYCONFIG_PATH_ACTIVE
    // DISPLAYCONFIG_MODE_INFO (64 B = 0x40 each): [0]=TARGET, [1]=SOURCE.
    const uint64_t m0 = a[4];
    zero_guest(m0, 128u);
    // mode[0]: TARGET (DISPLAYCONFIG_VIDEO_SIGNAL_INFO at +0x10)
    s32(m0 + 0x00, 2u);            // infoType = DISPLAYCONFIG_MODE_INFO_TYPE_TARGET
    s32(m0 + 0x04, 0u);            // id
    s32(m0 + 0x08, 1u);            // adapterId.LowPart
    s64(m0 + 0x10, 124416000ull);  // pixelRate (1920*1080*60)
    s32(m0 + 0x18, 67500u);        // hSyncFreq.Numerator
    s32(m0 + 0x1C, 1u);            // hSyncFreq.Denominator
    s32(m0 + 0x20, 60u);           // vSyncFreq.Numerator
    s32(m0 + 0x24, 1u);            // vSyncFreq.Denominator
    s32(m0 + 0x28, 1920u);         // activeSize.cx
    s32(m0 + 0x2C, 1080u);         // activeSize.cy
    s32(m0 + 0x30, 2200u);         // totalSize.cx
    s32(m0 + 0x34, 1125u);         // totalSize.cy
    s32(m0 + 0x38, 255u);          // videoStandard = D3DKMDT_VSS_OTHER
    s32(m0 + 0x3C, 1u);            // scanLineOrdering = PROGRESSIVE
    // mode[1]: SOURCE (DISPLAYCONFIG_SOURCE_MODE at +0x10)
    const uint64_t m1 = a[4] + 64u;
    s32(m1 + 0x00, 1u);            // infoType = DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE
    s32(m1 + 0x04, 0u);            // id
    s32(m1 + 0x08, 1u);            // adapterId.LowPart
    s32(m1 + 0x10, 1920u);         // width
    s32(m1 + 0x14, 1080u);         // height
    s32(m1 + 0x18, 4u);            // pixelFormat = DISPLAYCONFIG_PIXELFORMAT_32BPP
    s32(m1 + 0x1C, 0u);            // position.x
    s32(m1 + 0x20, 0u);            // position.y
    s32(a[1], 1u);
    s32(a[3], 2u);
    if (a[5]) s32(a[5], 1u);       // DISPLAYCONFIG_TOPOLOGY_INTERNAL
    return 0;
}
extern "C" uint64_t sh_DisplayConfigGetDeviceInfo(CPUContext&, uint64_t* a) {
    if (!a[0]) return 87; // ERROR_INVALID_PARAMETER
    const uint64_t pkt = a[0];
    const uint32_t type = l32(pkt + 0x00);
    const uint32_t size = l32(pkt + 0x04);
    static uint32_t s_seen_mask = 0;
    if (type < 32u) {
        if (!(s_seen_mask & (1u << type))) {
            s_seen_mask |= (1u << type);
            __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                                "DisplayConfigGetDeviceInfo type=%u size=%u", type, size);
        }
    } else {
        static uint32_t s_hi_logs = 0;
        if (s_hi_logs < 4u) {
            ++s_hi_logs;
            __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                                "DisplayConfigGetDeviceInfo type=%u size=%u", type, size);
        }
    }
    if (type == 1u && size >= 84u) { // DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME
        zero_guest(pkt + 0x14, 64u);
        write_wide(pkt + 0x14, u"\\\\.\\DISPLAY1", 32u);
        return 0;
    }
    if (type == 2u && size >= 420u) { // DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME
        zero_guest(pkt + 0x14, size - 0x14);
        s32(pkt + 0x14, 1u);  // flags.friendlyNameFromEdid = 1
        s32(pkt + 0x18, 11u); // outputTechnology = INTERNAL
        s16(pkt + 0x1C, 0x004Cu);
        s16(pkt + 0x1E, 0x0730u);
        s32(pkt + 0x20, 0u);  // connectorInstance
        write_wide(pkt + 0x24, u"Legion Y700 Display", 64u);
        write_wide(pkt + 0xA4, u"\\\\?\\DISPLAY#AC00730#1", 128u);
        return 0;
    }
    if (type == 3u && size >= 28u) { // DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_PREFERRED_MODE
        zero_guest(pkt + 0x14, size - 0x14);
        s32(pkt + 0x14, 1920u); // width
        s32(pkt + 0x18, 1080u); // height
        if (size >= 80u) {
            // targetMode.targetVideoSignalInfo starts at +0x20 (8-byte aligned).
            s64(pkt + 0x20, 124416000ull);
            s32(pkt + 0x28, 67500u); s32(pkt + 0x2C, 1u);
            s32(pkt + 0x30, 60u);    s32(pkt + 0x34, 1u);
            s32(pkt + 0x38, 1920u);  s32(pkt + 0x3C, 1080u);
            s32(pkt + 0x40, 2200u);  s32(pkt + 0x44, 1125u);
            s32(pkt + 0x48, 255u);   s32(pkt + 0x4C, 1u);
        }
        return 0;
    }
    if (type == 4u && size >= 276u) { // DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME
        zero_guest(pkt + 0x14, 256u);
        write_wide(pkt + 0x14, u"\\\\?\\PCI#VEN_5143&DEV_0730", 128u);
        return 0;
    }
    return 50; // ERROR_NOT_SUPPORTED (avoids returning uninitialized buffers)
}
extern "C" uint64_t sh_MonitorFromPoint(CPUContext&, uint64_t*) { return 0x9101; }
extern "C" uint64_t sh_MonitorFromWindow(CPUContext&, uint64_t*) { return 0x9101; }
extern "C" uint64_t sh_GetMonitorInfoA(CPUContext&, uint64_t* a) {
    if (a[1]) { zero_guest(a[1], 40); fill_rect(a[1] + 4, 0, 0, 1920, 1080); fill_rect(a[1] + 20, 0, 0, 1920, 1080); }
    return 1;
}
extern "C" uint64_t sh_GetMonitorInfoW(CPUContext& c, uint64_t* a) { return sh_GetMonitorInfoA(c, a); }
extern "C" uint64_t sh_EnumDisplayMonitors(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_EnumDisplayDevicesA(CPUContext&, uint64_t* a) {
    static uint32_t s_logs = 0;
    const uint32_t dev_num = (uint32_t)a[1];
    const uint64_t dd = a[2];
    if (s_logs < 4u) {
        ++s_logs;
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                            "EnumDisplayDevicesA dev='%s' idx=%u flags=0x%x",
                            a[0] ? guest_cstr(a[0]) : "(null)", dev_num, (uint32_t)a[3]);
    }
    if (!dd || dev_num != 0u) return 0;
    const uint32_t cb = l32(dd);
    if (cb < 0xA8u) return 0;
    const uint32_t clear_n = (cb < 424u) ? cb : 424u;
    zero_guest(dd + 4, clear_n - 4);
    if (!a[0]) {
        write_ansi(dd + 0x04, "\\\\.\\DISPLAY1", 32u);
        write_ansi(dd + 0x24, "Qualcomm Adreno (TM) 730", 128u);
        s32(dd + 0xA4, 5u); // DISPLAY_DEVICE_ATTACHED_TO_DESKTOP | DISPLAY_DEVICE_PRIMARY_DEVICE
    } else {
        write_ansi(dd + 0x04, "\\\\.\\DISPLAY1\\Monitor0", 32u);
        write_ansi(dd + 0x24, "Legion Y700 Display", 128u);
        s32(dd + 0xA4, 1u); // DISPLAY_DEVICE_ACTIVE
    }
    return 1;
}
extern "C" uint64_t sh_EnumDisplaySettingsW(CPUContext&, uint64_t* a) {
    static uint32_t s_logs = 0;
    const uint32_t mode = (uint32_t)a[1];
    const uint64_t dm = a[2];
    if (s_logs < 4u) {
        ++s_logs;
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                            "EnumDisplaySettingsW mode=0x%x dm=0x%llx", mode, (unsigned long long)dm);
    }
    if (!dm) return 0;
    uint32_t w = 0, h = 0;
    if (mode == 0xFFFFFFFFu || mode == 0xFFFFFFFEu || mode == 0u) { w = 1920u; h = 1080u; }
    else if (mode == 1u) { w = 1280u; h = 720u; }
    else return 0;
    // DEVMODEW (220 B = 0xDC).
    zero_guest(dm, 220u);
    write_wide(dm + 0x00, u"\\\\.\\DISPLAY1", 32u);
    s16(dm + 0x40, 0x0401u);     // dmSpecVersion
    s16(dm + 0x44, 220u);        // dmSize
    s32(dm + 0x48, 0x005C0000u); // DM_BITSPERPEL|DM_PELSWIDTH|DM_PELSHEIGHT|DM_DISPLAYFREQUENCY
    s32(dm + 0xA8, 32u);         // dmBitsPerPel
    s32(dm + 0xAC, w);           // dmPelsWidth
    s32(dm + 0xB0, h);           // dmPelsHeight
    s32(dm + 0xB8, 60u);         // dmDisplayFrequency
    return 1;
}

// ------------------------------------------------------------- gdi
extern "C" uint64_t sh_CreateCompatibleDC(CPUContext&, uint64_t*) { return 0x9201; }
extern "C" uint64_t sh_CreateCompatibleBitmap(CPUContext&, uint64_t*) { return 0x9202; }
extern "C" uint64_t sh_CreateDIBSection(CPUContext&, uint64_t* a) { if (a[3]) s64(a[3], 0); return 0; }
extern "C" uint64_t sh_SelectObject(CPUContext&, uint64_t*) { return 0x9203; }
extern "C" uint64_t sh_DeleteObject(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_DeleteDC(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_CreateSolidBrush(CPUContext&, uint64_t*) { return 0x9204; }
extern "C" uint64_t sh_CreateFontIndirectA(CPUContext&, uint64_t*) { return 0x9205; }
extern "C" uint64_t sh_CreateDCW(CPUContext&, uint64_t*) { return 0x9206; }
extern "C" uint64_t sh_SetTextColor(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SetBkColor(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SetBkMode(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetMapMode(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetDeviceCaps(CPUContext&, uint64_t* a) { return U32(a, 1) == 12 ? 32 : U32(a, 1) == 8 ? 1920 : 0; }
extern "C" uint64_t sh_GetDIBits(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GetObjectA(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GetObjectW(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_ExtTextOutW(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_ExtEscape(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_ChoosePixelFormat(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetPixelFormat(CPUContext&, uint64_t*) { return 1; }

// ------------------------------------------------------------- opengl
extern "C" uint64_t sh_glGetString(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_wglCreateContext(CPUContext&, uint64_t*) { return 0x9301; }
extern "C" uint64_t sh_wglMakeCurrent(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_wglDeleteContext(CPUContext&, uint64_t*) { return 1; }

// ------------------------------------------------------------- networking
static thread_local int t_wsa = 0;
static int wsa_from_errno(int e) {
    switch (e) {
        case 0: return 0; case EAGAIN: return 10035; case ECONNRESET: return 10054;
        case ECONNREFUSED: return 10061; case ETIMEDOUT: return 10060; case ENETUNREACH: return 10051;
        case EADDRINUSE: return 10048; case EADDRNOTAVAIL: return 10049; case ENOENT: return 10093;
        default: return 10004;
    }
}
extern "C" uint64_t sh_WSAStartup(CPUContext&, uint64_t* a) { if (a[1]) s16(a[1], 0x0202); return 0; }
extern "C" uint64_t sh_WSACleanup(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_WSAGetLastError(CPUContext&, uint64_t*) { int e = errno; return (uint64_t)(t_wsa ? t_wsa : wsa_from_errno(e)); }
extern "C" uint64_t sh_WSASetLastError(CPUContext&, uint64_t* a) { t_wsa = (int)U32(a, 0); return 0; }
extern "C" uint64_t sh_socket(CPUContext&, uint64_t* a) {
    int fd = ::socket((int)a[0], (int)a[1], (int)a[2]);
    if (fd < 0) { t_wsa = wsa_from_errno(errno); return kInvalidHandleValue; }
    return (uint64_t)fd;
}
extern "C" uint64_t sh_WSASocketW(CPUContext& c, uint64_t* a) { return sh_socket(c, a); }
extern "C" uint64_t sh_bind(CPUContext&, uint64_t* a) { return ::bind((int)a[0], (const sockaddr*)xlate(a[1]), (socklen_t)a[2]) == 0 ? 0 : kInvalidHandleValue; }
extern "C" uint64_t sh_connect(CPUContext&, uint64_t* a) {
    int r = ::connect((int)a[0], (const sockaddr*)xlate(a[1]), (socklen_t)a[2]);
    if (r) { t_wsa = wsa_from_errno(errno); return kInvalidHandleValue; }
    return 0;
}
extern "C" uint64_t sh_listen(CPUContext&, uint64_t* a) { return ::listen((int)a[0], (int)a[1]) == 0 ? 0 : kInvalidHandleValue; }
extern "C" uint64_t sh_accept(CPUContext&, uint64_t* a) {
    socklen_t len = a[2] ? (socklen_t)l32(a[2]) : 0;
    int fd = ::accept((int)a[0], a[1] ? (sockaddr*)xlate(a[1]) : nullptr, a[2] ? &len : nullptr);
    if (a[2]) s32(a[2], len);
    return fd < 0 ? kInvalidHandleValue : (uint64_t)fd;
}
extern "C" uint64_t sh_send(CPUContext&, uint64_t* a) {
    ssize_t n = ::send((int)a[0], (const void*)xlate(a[1]), (size_t)a[2], (int)a[3]);
    if (n < 0) { t_wsa = wsa_from_errno(errno); return kInvalidHandleValue; }
    return (uint64_t)n;
}
extern "C" uint64_t sh_recv(CPUContext&, uint64_t* a) {
    ssize_t n = ::recv((int)a[0], (void*)xlate(a[1]), (size_t)a[2], (int)a[3]);
    if (n < 0) { t_wsa = wsa_from_errno(errno); return kInvalidHandleValue; }
    return (uint64_t)n;
}
extern "C" uint64_t sh_sendto(CPUContext&, uint64_t* a) {
    ssize_t n = ::sendto((int)a[0], (const void*)xlate(a[1]), (size_t)a[2], (int)a[3], (const sockaddr*)xlate(a[4]), (socklen_t)a[5]);
    return n < 0 ? kInvalidHandleValue : (uint64_t)n;
}
extern "C" uint64_t sh_recvfrom(CPUContext&, uint64_t* a) {
    socklen_t len = a[5] ? (socklen_t)l32(a[5]) : 0;
    ssize_t n = ::recvfrom((int)a[0], (void*)xlate(a[1]), (size_t)a[2], (int)a[3], (sockaddr*)xlate(a[4]), a[5] ? &len : nullptr);
    if (a[5]) s32(a[5], len);
    return n < 0 ? kInvalidHandleValue : (uint64_t)n;
}
extern "C" uint64_t sh_shutdown(CPUContext&, uint64_t* a) { return ::shutdown((int)a[0], (int)a[1]) == 0 ? 0 : kInvalidHandleValue; }
extern "C" uint64_t sh_closesocket(CPUContext&, uint64_t* a) { return ::close((int)a[0]) == 0 ? 0 : kInvalidHandleValue; }
extern "C" uint64_t sh_setsockopt(CPUContext&, uint64_t* a) { return ::setsockopt((int)a[0], (int)a[1], (int)a[2], (const void*)xlate(a[3]), (socklen_t)a[4]) == 0 ? 0 : kInvalidHandleValue; }
extern "C" uint64_t sh_getsockopt(CPUContext&, uint64_t* a) {
    socklen_t len = (socklen_t)l32(a[4]);
    int r = ::getsockopt((int)a[0], (int)a[1], (int)a[2], (void*)xlate(a[3]), &len);
    s32(a[4], len); return r == 0 ? 0 : kInvalidHandleValue;
}
extern "C" uint64_t sh_getsockname(CPUContext&, uint64_t* a) { socklen_t len = (socklen_t)l32(a[2]); int r = ::getsockname((int)a[0], (sockaddr*)xlate(a[1]), &len); s32(a[2], len); return r == 0 ? 0 : kInvalidHandleValue; }
extern "C" uint64_t sh_getpeername(CPUContext&, uint64_t* a) { socklen_t len = (socklen_t)l32(a[2]); int r = ::getpeername((int)a[0], (sockaddr*)xlate(a[1]), &len); s32(a[2], len); return r == 0 ? 0 : kInvalidHandleValue; }
extern "C" uint64_t sh_ioctlsocket(CPUContext&, uint64_t* a) {
    int fd = (int)a[0]; long cmd = (long)U32(a, 1);
    if (cmd == 0x8004667Eu) { int nb = (int)(l32(a[2]) != 0); return ioctl(fd, FIONBIO, &nb) == 0 ? 0 : kInvalidHandleValue; }
    if (cmd == 0x4004667Fu) { int avail = 0; ioctl(fd, FIONREAD, &avail); s32(a[2], avail); return 0; }
    return 0;
}
extern "C" uint64_t sh_select(CPUContext&, uint64_t* a) {
    auto read_set = [&](uint64_t p, std::vector<int>& fds) {
        if (!p) return; uint32_t n = l32(p);
        if (n > 64) n = 64;
        for (uint32_t i = 0; i < n; i++) fds.push_back((int)l64(p + 4 + i * 8));
    };
    std::vector<int> rf, wf, ef;
    read_set(a[1], rf); read_set(a[2], wf); read_set(a[3], ef);
    std::vector<pollfd> pf;
    auto add = [&](std::vector<int>& v, short ev) { for (int fd : v) pf.push_back({fd, ev, 0}); };
    add(rf, POLLIN); add(wf, POLLOUT); add(ef, POLLERR);
    int timeout = -1;
    if (a[4]) { timeout = (int)(l32(a[4]) * 1000 + l32(a[4] + 4) / 1000); }
    int r = ::poll(pf.data(), pf.size(), timeout);
    if (r < 0) { t_wsa = wsa_from_errno(errno); return kInvalidHandleValue; }
    auto clear_write = [&](uint64_t p, std::vector<int>& v, short ev) {
        if (!p) return; uint32_t n = 0;
        for (size_t i = 0; i < v.size(); i++) {
            auto it = std::find_if(pf.begin(), pf.end(), [&](const pollfd& q){ return q.fd == v[i]; });
            if (it != pf.end() && (it->revents & ev)) { s64(p + 4 + n * 8, (uint64_t)v[i]); n++; }
        }
        s32(p, n);
    };
    clear_write(a[1], rf, POLLIN); clear_write(a[2], wf, POLLOUT); clear_write(a[3], ef, POLLERR);
    return (uint64_t)r;
}
extern "C" uint64_t sh___WSAFDIsSet(CPUContext&, uint64_t* a) {
    uint32_t n = l32(a[0]); for (uint32_t i = 0; i < n && i < 64; i++) if (l64(a[0] + 4 + i * 8) == a[1]) return 1;
    return 0;
}
extern "C" uint64_t sh_htonl(CPUContext&, uint64_t* a) { return __builtin_bswap32(U32(a, 0)); }
extern "C" uint64_t sh_htons(CPUContext&, uint64_t* a) { return (uint16_t)__builtin_bswap16((uint16_t)U32(a, 0)); }
extern "C" uint64_t sh_ntohl(CPUContext&, uint64_t* a) { return __builtin_bswap32(U32(a, 0)); }
extern "C" uint64_t sh_ntohs(CPUContext&, uint64_t* a) { return (uint16_t)__builtin_bswap16((uint16_t)U32(a, 0)); }
extern "C" uint64_t sh_inet_addr(CPUContext&, uint64_t* a) { uint32_t v; return inet_pton(AF_INET, guest_cstr(a[0]), &v) == 1 ? v : 0xffffffffu; }
extern "C" uint64_t sh_inet_ntoa(CPUContext&, uint64_t* a) {
    static thread_local char buf[32]; uint32_t v = U32(a, 0);
    inet_ntop(AF_INET, &v, buf, sizeof buf); return (uint64_t)buf;
}
extern "C" uint64_t sh_inet_pton(CPUContext&, uint64_t* a) { return inet_pton((int)a[0], guest_cstr(a[1]), (void*)xlate(a[2])) == 1 ? 1 : 0; }
extern "C" uint64_t sh_inet_ntop(CPUContext&, uint64_t* a) { return inet_ntop((int)a[0], (const void*)xlate(a[1]), guest_buf(a[2]), (socklen_t)a[3]) ? (uint64_t)guest_buf(a[2]) : 0; }
extern "C" uint64_t sh_gethostname(CPUContext&, uint64_t* a) { return ::gethostname(guest_buf(a[0]), (size_t)a[1]) == 0 ? 0 : kInvalidHandleValue; }
extern "C" uint64_t sh_gethostbyname(CPUContext&, uint64_t*) { t_wsa = 11001; return 0; }
extern "C" uint64_t sh_getaddrinfo(CPUContext&, uint64_t*) { t_wsa = 11001; return 11001; }
extern "C" uint64_t sh_freeaddrinfo(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_getnameinfo(CPUContext&, uint64_t*) { return 11001; }
extern "C" uint64_t sh_getservbyname(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_WSAIoctl(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_WSACreateEvent(CPUContext&, uint64_t*) {
    HObj* o = new HObj(); o->kind = HK_EVENT; o->manual = true; return handle_new(o);
}
extern "C" uint64_t sh_WSAEventSelect(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_WSAEnumNetworkEvents(CPUContext&, uint64_t* a) { if (a[1]) s64(a[1], 0); return 0; }
extern "C" uint64_t sh_WSAWaitForMultipleEvents(CPUContext&, uint64_t* a) {
    uint32_t n = U32(a, 0); uint32_t ms = U32(a, 3);
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms == 0xFFFFFFFFu ? 0 : ms);
    for (;;) {
        for (uint32_t i = 0; i < n && i < 64; i++) {
            HObj* o = handle_get(l64(a[1] + i * 8));
            if (o) { std::lock_guard<std::mutex> g(o->m); if (o->signaled) return i + 0x100; }
        }
        if (ms == 0) return 258;
        if (ms != 0xFFFFFFFFu && std::chrono::steady_clock::now() >= deadline) return 258;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

// ------------------------------------------------------------- COM / shell
extern "C" uint64_t sh_CoInitializeEx(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_CoInitialize(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CoUninitialize(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CoCreateInstance(CPUContext&, uint64_t* a) {
    // args: rclsid, pUnkOuter, dwClsContext, riid, ppv
    const void* clsid = (void*)xlate(a[0]);
    const void* iid = (void*)xlate(a[3]);

    // Intercept WASAPI MMDeviceEnumerator -> AAudio shim (Wwise audio sink)
    if (is_wasapi_clsid(clsid)) {
        uint64_t out_obj = 0;
        HRESULT hr = wasapi_cocreate(clsid, iid, &out_obj);
        if (a[4]) s64(a[4], out_obj);
        return (uint64_t)(uint32_t)hr;
    }

    // Intercept XAudio2 CLSIDs
    if (is_xaudio2_clsid(clsid)) {
        void* ppv = nullptr;
        HRESULT hr = xaudio2_cocreate(clsid, iid, &ppv);
        if (a[4]) s64(a[4], (uint64_t)ppv);
        return (uint64_t)(uint32_t)hr;
    }

    if (a[4]) s64(a[4], 0);
    return 0x80004002u; // E_NOINTERFACE
}
extern "C" uint64_t sh_CoTaskMemAlloc(CPUContext&, uint64_t* a) { return (uint64_t)guest_alloc(a[0]); }
extern "C" uint64_t sh_CoTaskMemFree(CPUContext&, uint64_t* a) { guest_free((void*)a[0]); return 0; }
extern "C" uint64_t sh_CoCreateGuid(CPUContext&, uint64_t* a) {
    std::random_device rd; uint8_t* p = (uint8_t*)xlate(a[0]);
    for (int i = 0; i < 16; i++) p[i] = (uint8_t)rd();
    p[7] = (uint8_t)((p[7] & 0x0F) | 0x40); p[8] = (uint8_t)((p[8] & 0x3F) | 0x80);
    return 0;
}
extern "C" uint64_t sh_CoSetProxyBlanket(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CoInitializeSecurity(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CreateStreamOnHGlobal(CPUContext&, uint64_t* a) { if (a[2]) s64(a[2], 0); return 0x80004005u; }
extern "C" uint64_t sh_PropVariantClear(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UuidCreate(CPUContext&, uint64_t* a) { return sh_CoCreateGuid(dummy_ctx(), a); }
extern "C" uint64_t sh_VariantInit(CPUContext&, uint64_t* a) { zero_guest(a[0], 24); return 0; }
extern "C" uint64_t sh_VariantClear(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SysAllocString(CPUContext&, uint64_t* a) {
    std::u16string s = read_wide(a[0]); uint32_t bytes = (uint32_t)(s.size() * 2);
    uint8_t* p = (uint8_t*)std::malloc(bytes + 6); if (!p) return 0;
    *(uint32_t*)p = bytes; for (size_t i = 0; i < s.size(); i++) *(uint16_t*)(p + 4 + i * 2) = (uint16_t)s[i];
    *(uint16_t*)(p + 4 + bytes) = 0; return (uint64_t)(p + 4);
}
extern "C" uint64_t sh_SysFreeString(CPUContext&, uint64_t* a) { if (a[0]) std::free((void*)(a[0] - 4)); return 0; }
extern "C" uint64_t sh_SHGetFolderPathW(CPUContext&, uint64_t* a) { write_wide(a[4], u"C:\\Users\\player\\Documents", 260); return 0; }
extern "C" uint64_t sh_SHGetSpecialFolderPathW(CPUContext&, uint64_t* a) { write_wide(a[1], u"C:\\Users\\player\\Documents", 260); return 1; }
extern "C" uint64_t sh_SHCreateDirectoryExW(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_ShellExecuteExW(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_ShellExecuteW(CPUContext&, uint64_t*) { return 33; }
extern "C" uint64_t sh_ShellExecuteA(CPUContext&, uint64_t*) { return 33; }
extern "C" uint64_t sh_PathFindFileNameA(CPUContext&, uint64_t* a) {
    const char* s = guest_cstr(a[0]); const char* p = std::strrchr(s, '\\');
    const char* q = std::strrchr(s, '/'); if (!p || (q && q > p)) p = q;
    return p ? a[0] + (uint64_t)(p - s) + 1 : a[0];
}

// ------------------------------------------------------------- version
extern "C" uint64_t sh_GetFileVersionInfoSizeA(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GetFileVersionInfoA(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_VerQueryValueA(CPUContext&, uint64_t*) { return 0; }

// ------------------------------------------------------------- setupapi / hid / wic
extern "C" uint64_t sh_SetupDiGetClassDevsW(CPUContext&, uint64_t*) { return kInvalidHandleValue; }
extern "C" uint64_t sh_SetupDiDestroyDeviceInfoList(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetupDiEnumDeviceInterfaces(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SetupDiGetDeviceInterfaceDetailW(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SetupDiGetDeviceInstanceIdW(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_HidD_GetHidGuid(CPUContext&, uint64_t* a) {
    if (a[0]) {
        uint8_t g[16] = {0xb2,0x55,0x1e,0x4d,0x6f,0xf1,0xcf,0x11,0x88,0xcb,0x00,0x11,0x11,0x00,0x00,0x30};
        std::memcpy(guest_buf(a[0]), g, 16);
    }
    return 0;
}
extern "C" uint64_t sh_HidD_GetAttributes(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_HidD_GetPreparsedData(CPUContext&, uint64_t* a) { if (a[1]) s64(a[1], 0); return 0; }
extern "C" uint64_t sh_HidD_FreePreparsedData(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_HidD_SetFeature(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_HidD_GetFeature(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_HidD_GetManufacturerString(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_HidD_GetProductString(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_HidD_GetSerialNumberString(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_HidP_GetCaps(CPUContext&, uint64_t*) { return 0xC0110000u; }
extern "C" uint64_t sh_HidP_GetButtonCaps(CPUContext&, uint64_t*) { return 0xC0110000u; }
extern "C" uint64_t sh_HidP_GetValueCaps(CPUContext&, uint64_t*) { return 0xC0110000u; }
extern "C" uint64_t sh_WICConvertBitmapSource(CPUContext&, uint64_t*) { return 0x80004005u; }

// ------------------------------------------------------------- IPC helpers
extern "C" uint64_t sh_GetIfTable(CPUContext&, uint64_t*) { return 232; }
extern "C" uint64_t sh_GetIfEntry(CPUContext&, uint64_t*) { return 232; }
extern "C" uint64_t sh_GetBestInterface(CPUContext&, uint64_t* a) { if (a[1]) s32(a[1], 1); return 0; }
extern "C" uint64_t sh_GetAdaptersAddresses(CPUContext&, uint64_t*) { return 232; }
extern "C" uint64_t sh_WTSRegisterSessionNotification(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_WTSUnRegisterSessionNotification(CPUContext&, uint64_t*) { return 1; }

// ------------------------------------------------------------- xinput / dinput
extern "C" uint64_t sh_XInputGetState(CPUContext&, uint64_t* a) {
    // postlift199: Correct Win32 16-byte XINPUT_STATE layout:
    //   +0 DWORD dwPacketNumber, +4 WORD wButtons, +6 BYTE bLeftTrigger,
    //   +7 BYTE bRightTrigger, +8..+15 SHORT sThumbLX/LY/RX/RY.
    AcXInputSnapshot snap{};
    if (!ac_input_get_xinput(U32(a, 0), snap)) return kErrorDeviceNotConnected;
    if (a[1]) {
        uint8_t* p = (uint8_t*)guest_buf(a[1]);
        std::memset(p, 0, 16);
        std::memcpy(p + 0,  &snap.packet,  4);
        std::memcpy(p + 4,  &snap.buttons, 2);
        p[6] = snap.lt;
        p[7] = snap.rt;
        std::memcpy(p + 8,  &snap.lx, 2);
        std::memcpy(p + 10, &snap.ly, 2);
        std::memcpy(p + 12, &snap.rx, 2);
        std::memcpy(p + 14, &snap.ry, 2);
    }
    return 0;
}
extern "C" uint64_t sh_XInputSetState(CPUContext&, uint64_t* a) {
    AcXInputSnapshot snap{};
    return ac_input_get_xinput(U32(a, 0), snap) ? 0 : kErrorDeviceNotConnected;
}
extern "C" uint64_t sh_XInputGetCapabilities(CPUContext&, uint64_t* a) {
    if (U32(a, 0) != 0u) return kErrorDeviceNotConnected;
    if (a[2]) {
        uint8_t* p = (uint8_t*)guest_buf(a[2]);
        std::memset(p, 0, 20);
        p[0] = 1; // XINPUT_DEVTYPE_GAMEPAD
        p[1] = 1; // XINPUT_DEVSUBTYPE_GAMEPAD
        uint16_t btns = 0xF3FFu;
        int16_t thumb = -1;
        uint16_t vib = 0xFFFFu;
        std::memcpy(p + 4,  &btns, 2);
        p[6] = 0xFF; p[7] = 0xFF;
        std::memcpy(p + 8,  &thumb, 2); std::memcpy(p + 10, &thumb, 2);
        std::memcpy(p + 12, &thumb, 2); std::memcpy(p + 14, &thumb, 2);
        std::memcpy(p + 16, &vib, 2);   std::memcpy(p + 18, &vib, 2);
    }
    return 0;
}
// postlift101: [STUB:headless-dinput8] minimal IDirectInput8W so sub_00824E50 allocates
// [[0x047AA780]+0x78]+8 (preventing NULL vtable call at 0x008358D8). Enumerates 0 devices.
namespace {
struct GuestDi8Obj { uint64_t vtbl; };
uint64_t g_di8_vtbl[11]{};
GuestDi8Obj g_di8_obj{};
std::once_flag g_di8_once;
void di8_qi(CPUContext& c) { if (c.r8) s64(c.r8, 0); c.rax = 0x80004002u; }
void di8_addref(CPUContext& c) { c.rax = 2u; }
void di8_release(CPUContext& c) { c.rax = 1u; }
void di8_create_device(CPUContext& c) {
    if (c.r8) s64(c.r8, 0);
    c.rax = 0x80040154u;
} // DIERR_DEVICENOTREG
void di8_ok(CPUContext& c) { c.rax = 0u; } // DI_OK (EnumDevices reports 0 devices)
void di8_get_status(CPUContext& c) { c.rax = 0x80070015u; } // DIERR_NOTINITIALIZED
void di8_find_device(CPUContext& c) { c.rax = 0x80040154u; }
} // namespace
extern "C" uint64_t sh_DirectInput8Create(CPUContext&, uint64_t* a) {
    if (!a[3]) return E_POINTER;
    std::call_once(g_di8_once, [] {
        g_di8_vtbl[0] = acshim::host_stub(di8_qi);
        g_di8_vtbl[1] = acshim::host_stub(di8_addref);
        g_di8_vtbl[2] = acshim::host_stub(di8_release);
        g_di8_vtbl[3] = acshim::host_stub(di8_create_device);
        g_di8_vtbl[4] = acshim::host_stub(di8_ok);
        g_di8_vtbl[5] = acshim::host_stub(di8_get_status);
        g_di8_vtbl[6] = acshim::host_stub(di8_ok);
        g_di8_vtbl[7] = acshim::host_stub(di8_ok);
        g_di8_vtbl[8] = acshim::host_stub(di8_find_device);
        g_di8_vtbl[9] = acshim::host_stub(di8_ok);
        g_di8_vtbl[10] = acshim::host_stub(di8_ok);
        g_di8_obj.vtbl = reinterpret_cast<uint64_t>(g_di8_vtbl);
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                            "[STUB:headless-dinput8] DirectInput8Create -> empty IDirectInput8W");
    });
    s64(a[3], reinterpret_cast<uint64_t>(&g_di8_obj));
    return S_OK;
}

// ------------------------------------------------------------- audio / video
extern "C" uint64_t sh_timeGetDevCaps(CPUContext&, uint64_t* a) { if (a[0]) { s32(a[0], 1); s32(a[0] + 4, 1000); } return 0; }
extern "C" uint64_t sh_timeBeginPeriod(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_timeEndPeriod(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_waveOutOpen(CPUContext&, uint64_t* a) { if (a[0]) s64(a[0], 0x9701); return 0; }
extern "C" uint64_t sh_waveOutClose(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_waveOutPrepareHeader(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_waveOutUnprepareHeader(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_waveOutWrite(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_waveOutPause(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_waveOutRestart(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_waveOutReset(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_waveOutSetVolume(CPUContext&, uint64_t*) { return 0; }

// Bink: Phase 3 - Hardware video playback via NDK MediaCodec
extern "C" uint64_t sh_BinkOpen(CPUContext&, uint64_t* a) {
    const char* filename = guest_cstr(a[0]);
    uint32_t flags = U32(a, 1);
    return BinkOpen(filename, flags);
}
extern "C" uint64_t sh_BinkClose(CPUContext&, uint64_t* a) {
    BinkClose(a[0]);
    return 0;
}
extern "C" uint64_t sh_BinkDoFrame(CPUContext&, uint64_t* a) {
    return BinkDoFrame(a[0]);
}
extern "C" uint64_t sh_BinkNextFrame(CPUContext&, uint64_t* a) {
    return BinkNextFrame(a[0]);
}
extern "C" uint64_t sh_BinkWait(CPUContext&, uint64_t* a) {
    return BinkWait(a[0]);
}
extern "C" uint64_t sh_BinkPause(CPUContext&, uint64_t* a) {
    BinkPause(a[0], (int)a[1]);
    return 0;
}
extern "C" uint64_t sh_BinkGoto(CPUContext&, uint64_t* a) {
    BinkGoto(a[0], U32(a, 1), (int)a[2]);
    return 0;
}
extern "C" uint64_t sh_BinkSetVolume(CPUContext&, uint64_t* a) {
    // postlift198: Bink 2 Win64 ABI is BinkSetVolume(HBINK bnk, U32 trackid, S32 volume).
    BinkSetVolume(a[0], U32(a, 1), (int)a[2]);
    return 0;
}
extern "C" uint64_t sh_BinkSetSpeakerVolumes(CPUContext&, uint64_t* a) {
    BinkSetSpeakerVolumes(a[0], (int)a[1], (const int*)xlate(a[2]));
    return 0;
}
extern "C" uint64_t sh_BinkSetSoundTrack(CPUContext&, uint64_t* a) {
    BinkSetSoundTrack(a[0], (int)a[1]);
    return 0;
}
extern "C" uint64_t sh_BinkSetSoundSystem2(CPUContext&, uint64_t* a) {
    BinkSetSoundSystem2(a[0], (void*)xlate(a[1]));
    return 0;
}
extern "C" uint64_t sh_BinkSetOSFileCallbacks(CPUContext&, uint64_t* a) {
    BinkSetOSFileCallbacks(a[0], (void*)xlate(a[1]));
    return 0;
}
extern "C" uint64_t sh_BinkSetIOSize(CPUContext&, uint64_t* a) {
    BinkSetIOSize(a[0], U32(a, 1));
    return 0;
}
extern "C" uint64_t sh_BinkSetMemory(CPUContext&, uint64_t* a) {
    BinkSetMemory(a[0], (void*)xlate(a[1]), U32(a, 2));
    return 0;
}
extern "C" uint64_t sh_BinkGetFrameBuffersInfo(CPUContext&, uint64_t* a) {
    return BinkGetFrameBuffersInfo(a[0], (void*)xlate(a[1]));
}
extern "C" uint64_t sh_BinkRegisterFrameBuffers(CPUContext&, uint64_t* a) {
    return BinkRegisterFrameBuffers(a[0], (void*)xlate(a[1]));
}
extern "C" uint64_t sh_BinkShouldSkip(CPUContext&, uint64_t* a) {
    return BinkShouldSkip(a[0]);
}
extern "C" uint64_t sh_BinkOpenXAudio27(CPUContext&, uint64_t* a) {
    return BinkOpenXAudio27(a[0], (void*)xlate(a[1]));
}
extern "C" uint64_t sh_BinkOpenXAudio28(CPUContext&, uint64_t* a) {
    return BinkOpenXAudio28(a[0], (void*)xlate(a[1]));
}

// ------------------------------------------------------------- graphics entry points (Phase 4: D3D11→Vulkan)
extern "C" uint64_t sh_D3D11CreateDevice(CPUContext& c, uint64_t* a) {
    // HRESULT D3D11CreateDevice(pAdapter, DriverType, Software, Flags,
    //   pFeatureLevels, FeatureLevels, SDKVersion, ppDevice, pFeatureLevel, ppImmediateContext)
    // a[] only carries the first 8 slots; the remaining stack arguments are read
    // straight from the guest stack (ret addr + 0x20 shadow space layout).
    (void)a;
    const uint64_t pp_device = l64(c.rsp + 0x40ull);        // arg 7
    const uint64_t p_feature_level = l64(c.rsp + 0x48ull);  // arg 8
    const uint64_t pp_context = l64(c.rsp + 0x50ull);       // arg 9

    uint64_t dev = 0, ctx = 0;
    if (!acshim::d3d11_create_device_objects(&dev, &ctx)) {
        if (pp_device) s64(pp_device, 0);
        if (pp_context) s64(pp_context, 0);
        if (p_feature_level) s32(p_feature_level, 0);
        return 0x80004005u; // E_FAIL
    }
    if (pp_device) s64(pp_device, dev);
    if (pp_context) s64(pp_context, ctx);
    if (p_feature_level) s32(p_feature_level, 0xB000u); // D3D_FEATURE_LEVEL_11_0
    return 0; // S_OK
}
extern "C" uint64_t sh_Direct3DCreate9(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CreateDXGIFactory1(CPUContext&, uint64_t* a) {
    // HRESULT CreateDXGIFactory1(REFIID riid, void **ppFactory)
    // a[0]=riid, a[1]=ppFactory
    uint64_t fac = 0;
    if (!acshim::dxgi_create_factory_object(&fac)) {
        if (a[1]) s64(a[1], 0);
        return 0x80004005u; // E_FAIL
    }
    if (a[1]) s64(a[1], fac);
    return 0; // S_OK
}
// Minimal ID3DBlob for sh_D3DCompile so input-layout synthesis gets a valid object.
struct FakeD3DBlob {
    uint64_t vtbl;
    uint32_t refs;
    uint64_t size;
    uint8_t* data;
};
static void d3dblob_qi(ac::CPUContext& c) {
    if (c.r8) s64(c.r8, 0);
    c.rax = 0x80004002u; // E_NOINTERFACE
}
static void d3dblob_addref(ac::CPUContext& c) {
    auto* b = reinterpret_cast<FakeD3DBlob*>(c.rcx);
    c.rax = b ? ++b->refs : 0;
}
static void d3dblob_release(ac::CPUContext& c) {
    auto* b = reinterpret_cast<FakeD3DBlob*>(c.rcx);
    if (!b) { c.rax = 0; return; }
    if (--b->refs == 0) {
        std::free(b->data);
        std::free(b);
        c.rax = 0;
        return;
    }
    c.rax = b->refs;
}
static void d3dblob_get_ptr(ac::CPUContext& c) {
    auto* b = reinterpret_cast<FakeD3DBlob*>(c.rcx);
    c.rax = b ? reinterpret_cast<uint64_t>(b->data) : 0;
}
static void d3dblob_get_size(ac::CPUContext& c) {
    auto* b = reinterpret_cast<FakeD3DBlob*>(c.rcx);
    c.rax = b ? b->size : 0;
}
static uint64_t d3dblob_vtbl() {
    static uint64_t v[5]{};
    static bool init = false;
    if (!init) {
        v[0] = ac_host_tramp_alloc(&d3dblob_qi);
        v[1] = ac_host_tramp_alloc(&d3dblob_addref);
        v[2] = ac_host_tramp_alloc(&d3dblob_release);
        v[3] = ac_host_tramp_alloc(&d3dblob_get_ptr);
        v[4] = ac_host_tramp_alloc(&d3dblob_get_size);
        init = true;
    }
    return reinterpret_cast<uint64_t>(v);
}
extern "C" uint64_t sh_D3DCompile(CPUContext& c, uint64_t* a) {
    // arg0=pSrcData, arg1=SrcDataSize, ..., arg9=ppCode ([rsp+0x50]), arg10=ppErrorMsgs ([rsp+0x58])
    const uint64_t pp_code = l64(c.rsp + 0x50ull);
    const uint64_t pp_err  = l64(c.rsp + 0x58ull);
    if (pp_err) s64(pp_err, 0);
    if (!pp_code) return 0x80070057u; // E_INVALIDARG
    const uint64_t src_addr = a[0];
    const uint64_t src_size = (a[1] && a[1] <= (1u << 20)) ? a[1] : 0;
    const uint64_t alloc_sz = src_size ? src_size : 16;
    auto* b = static_cast<FakeD3DBlob*>(std::calloc(1, sizeof(FakeD3DBlob)));
    uint8_t* buf = static_cast<uint8_t*>(std::calloc(1, (size_t)alloc_sz));
    if (!b || !buf) { std::free(b); std::free(buf); s64(pp_code, 0); return 0x8007000Eu; }
    if (src_addr && src_size) {
        std::memcpy(buf, reinterpret_cast<const void*>(xlate(src_addr)), (size_t)src_size);
    } else {
        std::memcpy(buf, "DXBC", 4);
    }
    b->vtbl = d3dblob_vtbl();
    b->refs = 1;
    b->size = alloc_sz;
    b->data = buf;
    s64(pp_code, reinterpret_cast<uint64_t>(b));
    return 0; // S_OK
}
extern "C" uint64_t sh_GFSDK_Aftermath_DX11_Initialize(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GFSDK_Aftermath_DX11_CreateContextHandle(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GFSDK_Aftermath_GetData(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GFSDK_Aftermath_GetDeviceStatus(CPUContext&, uint64_t* a) { if (a[1]) s32(a[1], 0); return 0; }
extern "C" uint64_t sh_GFSDK_Aftermath_GetPageFaultInformation(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GFSDK_Aftermath_SetEventMarker(CPUContext&, uint64_t*) { return 0; }

// ------------------------------------------------------------- vendors
extern "C" uint64_t sh_SteamAPI_Init(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SteamAPI_Shutdown(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SteamAPI_RestartAppIfNecessary(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SteamAPI_RunCallbacks(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SteamAPI_RegisterCallback(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SteamAPI_UnregisterCallback(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SteamAPI_GetHSteamPipe(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SteamAPI_GetHSteamUser(CPUContext&, uint64_t*) { return 1; }
// ---- steam_api64.dll emulation (only delay-loaded DLL; slots patched to stubs
// 552..561). Lifted code dereferences SteamInternal_ContextInit's result with no
// null check ([+0x68] -> iface -> vtable[0]/[2] calls), so the context must be a
// real object. Host-allocated; host addresses pass through xlate() unchanged.
static void ac_steam_noop(ac::CPUContext& c) { c.rax = 0; }
struct SteamFake {
    uint64_t vtable[64];
    uint64_t iface[2];
    uint64_t ctx[0x70 / 8];
};
static const SteamFake* steam_fake() {
    static SteamFake* f = nullptr;
    if (!f) {
        f = new SteamFake();
        std::memset(f, 0, sizeof(SteamFake));
        uint64_t tramp = ac_host_tramp_alloc(&ac_steam_noop);
        for (auto& v : f->vtable) v = tramp;
        f->iface[0] = (uint64_t)f->vtable;                // iface -> vtable
        for (auto& m : f->ctx)   m = (uint64_t)f->iface;  // every member "set"
    }
    return f;
}
extern "C" uint64_t sh_SteamInternal_ContextInit(CPUContext&, uint64_t*) {
    return (uint64_t)steam_fake()->ctx;
}
extern "C" uint64_t sh_SteamInternal_CreateInterface(CPUContext&, uint64_t*) {
    return (uint64_t)steam_fake()->iface;
}

extern "C" uint64_t sh_UPLAY_Start(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_Quit(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_Update(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_GetLastError(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_GetNextEvent(CPUContext&, uint64_t* a) { if (a[0]) s32(a[0], 0); return 0; }
extern "C" uint64_t sh_UPLAY_USER_IsInOfflineMode(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_UPLAY_USER_IsOwned(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_UPLAY_USER_GetNameUtf8(CPUContext&, uint64_t*) {
    static const char kName[] = "player";
    return (uint64_t)(uintptr_t)kName;
}
extern "C" uint64_t sh_UPLAY_USER_GetTicketUtf8(CPUContext&, uint64_t*) {
    static const char kTicket[] = "";
    return (uint64_t)(uintptr_t)kTicket;
}
extern "C" uint64_t sh_UPLAY_USER_GetAccountIdUtf8(CPUContext&, uint64_t*) {
    static const char kAcct[] = "00000000-0000-0000-0000-000000000000";
    return (uint64_t)(uintptr_t)kAcct;
}
extern "C" uint64_t sh_UPLAY_USER_GetEmailUtf8(CPUContext&, uint64_t*) {
    static const char kEmail[] = "player@local";
    return (uint64_t)(uintptr_t)kEmail;
}
extern "C" uint64_t sh_UPLAY_USER_GetGPUScore(CPUContext&, uint64_t*) { return 2; }
extern "C" uint64_t sh_UPLAY_USER_GetCPUScore(CPUContext&, uint64_t*) { return 2; }
extern "C" uint64_t sh_UPLAY_USER_GetGPUScoreConfidenceLevel(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_UPLAY_USER_GetConsumableItems(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_OPTIONS_Open(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_OPTIONS_Close(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_OPTIONS_Enumerate(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_OPTIONS_Set(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_OPTIONS_Apply(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_OPTIONS_SetInGameState(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_OPTIONS_ReleaseKeyValueList(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_OVERLAY_Show(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_OVERLAY_SetShopUrl(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_OVERLAY_ShowShopUrl(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_OVERLAY_ShowNotification(CPUContext&, uint64_t*) { return 0; }
// postlift275: [REAL:local-save] Local-file UPLAY_SAVE_* persistence under <asset_root>/saves/
// Verified Uplay R1 ABI against ACOrigins.exe (0x87BCAD..0x87CE19):
//   - UPLAY_SAVE_GameList { uint32_t count, pad; UPLAY_SAVE_Game** list; }
//   - UPLAY_SAVE_Game     { uint32_t id, pad; const char* nameUtf8; uint32_t size, pad; }
//   - UPLAY_SAVE_Buffer   { void* ptr; uint32_t size, pad; }  (passed by ptr in Read/Write!)
//   - UPLAY_GetOverlappedOperationResult(ov, outResult) -> *outResult = 0 (Ok), returns 1.
struct UplaySaveGameGuest {
    uint32_t id;
    uint32_t pad0;
    uint64_t name_ptr;
    uint32_t size;
    uint32_t pad1;
};
struct UplaySaveListGuest {
    uint32_t count;
    uint32_t pad0;
    uint64_t list_ptr;
};
struct UplaySaveHandle {
    uint32_t slot_id = 0;
    int fd = -1;
    bool writable = false;
};
static std::mutex g_uplay_save_mtx;
static std::unordered_map<uint32_t, UplaySaveHandle> g_uplay_save_handles;
static uint32_t g_uplay_next_handle = 1u;
static std::vector<std::unique_ptr<UplaySaveGameGuest>> g_uplay_save_games;
static std::vector<std::string> g_uplay_save_names;
static std::vector<uint64_t> g_uplay_save_ptrs;
static UplaySaveListGuest g_uplay_save_list{};

static std::string uplay_save_dir() {
    const char* root = asset_root();
    std::string dir = (root && root[0]) ? std::string(root) : std::string("/data/local/tmp/");
    if (!dir.empty() && dir.back() != '/') dir.push_back('/');
    dir += "saves";
    ::mkdir(dir.c_str(), 0755);
    return dir;
}
static std::string uplay_save_path(uint32_t slot_id, const char* ext) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "/slot_%u.%s", slot_id, ext);
    return uplay_save_dir() + buf;
}
static uint32_t uplay_pick_free_slot_locked() {
    for (uint32_t id = 1u; id <= 64u; ++id) {
        struct stat st{};
        if (::stat(uplay_save_path(id, "save").c_str(), &st) != 0) return id;
    }
    return 1u;
}
static void uplay_save_log(const char* fmt, ...) {
    static std::atomic<uint32_t> s_cnt{0};
    if (s_cnt.fetch_add(1u) >= 64u) return;
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    __android_log_print(ANDROID_LOG_INFO, "ACOrigins", "%s", msg);
}
static inline void uplay_mark_ov_done(uint64_t ov) {
    // Keep overlapped pointer touched cleanly; HasOverlappedOperationCompleted returns 1.
    (void)ov;
}

extern "C" uint64_t sh_UPLAY_SAVE_GetSavegames(CPUContext&, uint64_t* a) {
    if (!a[0]) return 0;
    std::lock_guard<std::mutex> lk(g_uplay_save_mtx);
    const std::string dir_path = uplay_save_dir();
    g_uplay_save_games.clear();
    g_uplay_save_names.clear();
    g_uplay_save_ptrs.clear();
    std::vector<uint32_t> ids;
    if (DIR* dp = ::opendir(dir_path.c_str())) {
        while (struct dirent* de = ::readdir(dp)) {
            uint32_t id = 0;
            char tail[16]{};
            if (std::sscanf(de->d_name, "slot_%u.%15s", &id, tail) == 2 && std::strcmp(tail, "save") == 0) {
                ids.push_back(id);
            }
        }
        ::closedir(dp);
    }
    std::sort(ids.begin(), ids.end());
    g_uplay_save_names.reserve(ids.size());
    g_uplay_save_games.reserve(ids.size());
    g_uplay_save_ptrs.reserve(ids.size());
    for (uint32_t id : ids) {
        struct stat st{};
        const std::string sp = uplay_save_path(id, "save");
        if (::stat(sp.c_str(), &st) != 0) continue;
        std::string name;
        const std::string np = uplay_save_path(id, "name");
        if (FILE* nf = std::fopen(np.c_str(), "rb")) {
            char nbuf[256]{};
            const size_t nr = std::fread(nbuf, 1, sizeof(nbuf) - 1, nf);
            std::fclose(nf);
            name.assign(nbuf, nr);
        }
        if (name.empty()) {
            char defname[32];
            std::snprintf(defname, sizeof(defname), "Save %u", id);
            name = defname;
        }
        g_uplay_save_names.push_back(std::move(name));
        auto g = std::make_unique<UplaySaveGameGuest>();
        g->id = id;
        g->pad0 = 0;
        g->name_ptr = (uint64_t)(uintptr_t)g_uplay_save_names.back().c_str();
        g->size = (uint32_t)std::min<uint64_t>((uint64_t)st.st_size, 0xFFFFFFFFull);
        g->pad1 = 0;
        g_uplay_save_ptrs.push_back((uint64_t)(uintptr_t)g.get());
        g_uplay_save_games.push_back(std::move(g));
    }
    g_uplay_save_list.count = (uint32_t)g_uplay_save_ptrs.size();
    g_uplay_save_list.pad0 = 0;
    g_uplay_save_list.list_ptr = g_uplay_save_ptrs.empty() ? 0ull : (uint64_t)(uintptr_t)g_uplay_save_ptrs.data();
    s64(a[0], (uint64_t)(uintptr_t)&g_uplay_save_list);
    uplay_mark_ov_done(a[1]);
    uplay_save_log("[REAL:local-save] UPLAY_SAVE_GetSavegames -> count=%u dir=%s", g_uplay_save_list.count, dir_path.c_str());
    return 1;
}
extern "C" uint64_t sh_UPLAY_SAVE_Open(CPUContext&, uint64_t* a) {
    uint32_t slot_id = U32(a, 0);
    const uint32_t mode = U32(a, 1); // 0=Read, 1=Write
    if (!a[2]) return 0;
    std::lock_guard<std::mutex> lk(g_uplay_save_mtx);
    if (mode != 0u && slot_id == 0xFFFFFFFFu) slot_id = uplay_pick_free_slot_locked();
    const std::string sp = uplay_save_path(slot_id, "save");
    const int flags = (mode == 0u) ? O_RDONLY : (O_CREAT | O_RDWR | O_TRUNC);
    const int fd = ::open(sp.c_str(), flags, 0644);
    if (fd < 0) {
        uplay_save_log("[REAL:local-save] UPLAY_SAVE_Open slot=%u mode=%u FAILED errno=%d", slot_id, mode, errno);
        return 0;
    }
    const uint32_t h = g_uplay_next_handle++;
    if (g_uplay_next_handle == 0u) g_uplay_next_handle = 1u;
    g_uplay_save_handles[h] = {slot_id, fd, mode != 0u};
    s32(a[2], h);
    uplay_mark_ov_done(a[3]);
    uplay_save_log("[REAL:local-save] UPLAY_SAVE_Open slot=%u mode=%u -> h=%u", slot_id, mode, h);
    return 1;
}
extern "C" uint64_t sh_UPLAY_SAVE_Close(CPUContext&, uint64_t* a) {
    const uint32_t h = U32(a, 0);
    std::lock_guard<std::mutex> lk(g_uplay_save_mtx);
    auto it = g_uplay_save_handles.find(h);
    if (it == g_uplay_save_handles.end()) return 0;
    if (it->second.fd >= 0) ::close(it->second.fd);
    uplay_save_log("[REAL:local-save] UPLAY_SAVE_Close h=%u slot=%u", h, it->second.slot_id);
    g_uplay_save_handles.erase(it);
    return 1;
}
extern "C" uint64_t sh_UPLAY_SAVE_Read(CPUContext&, uint64_t* a) {
    const uint32_t h = U32(a, 0);
    const uint32_t nreq = U32(a, 1);
    const uint32_t off = U32(a, 2);
    const uint64_t buf_desc = a[3]; // UPLAY_SAVE_Buffer* { void* ptr; uint32_t size; }
    const uint64_t out_read = a[4];
    const uint64_t ov = a[5];
    if (!buf_desc || !out_read) return 0;
    const uint64_t dst_ptr = l64(buf_desc + 0);
    const uint32_t dst_cap = l32(buf_desc + 8);
    if (!dst_ptr) return 0;
    const uint32_t to_read = std::min(nreq, dst_cap);
    std::lock_guard<std::mutex> lk(g_uplay_save_mtx);
    auto it = g_uplay_save_handles.find(h);
    if (it == g_uplay_save_handles.end() || it->second.fd < 0) return 0;
    const ssize_t nr = ::pread(it->second.fd, guest_buf(dst_ptr), to_read, (off_t)off);
    if (nr < 0) {
        uplay_save_log("[REAL:local-save] UPLAY_SAVE_Read h=%u off=%u req=%u FAILED errno=%d", h, off, to_read, errno);
        return 0;
    }
    s32(out_read, (uint32_t)nr);
    uplay_mark_ov_done(ov);
    uplay_save_log("[REAL:local-save] UPLAY_SAVE_Read h=%u off=%u req=%u -> %zd", h, off, to_read, nr);
    return 1;
}
extern "C" uint64_t sh_UPLAY_SAVE_Write(CPUContext&, uint64_t* a) {
    const uint32_t h = U32(a, 0);
    const uint32_t nreq = U32(a, 1);
    const uint64_t buf_desc = a[2]; // UPLAY_SAVE_Buffer* { const void* ptr; uint32_t size; }
    const uint64_t ov = a[3];
    if (!buf_desc) return 0;
    const uint64_t src_ptr = l64(buf_desc + 0);
    const uint32_t src_sz = l32(buf_desc + 8);
    if (!src_ptr && nreq > 0u) return 0;
    const uint32_t to_write = std::min(nreq, src_sz);
    std::lock_guard<std::mutex> lk(g_uplay_save_mtx);
    auto it = g_uplay_save_handles.find(h);
    if (it == g_uplay_save_handles.end() || it->second.fd < 0) return 0;
    uint32_t done = 0;
    const uint8_t* p = (const uint8_t*)guest_buf(src_ptr);
    while (done < to_write) {
        const ssize_t nw = ::write(it->second.fd, p + done, to_write - done);
        if (nw <= 0) {
            uplay_save_log("[REAL:local-save] UPLAY_SAVE_Write h=%u req=%u FAILED errno=%d", h, to_write, errno);
            return 0;
        }
        done += (uint32_t)nw;
    }
    uplay_mark_ov_done(ov);
    uplay_save_log("[REAL:local-save] UPLAY_SAVE_Write h=%u slot=%u wrote=%u", h, it->second.slot_id, done);
    return 1;
}
extern "C" uint64_t sh_UPLAY_SAVE_SetName(CPUContext&, uint64_t* a) {
    const uint32_t h = U32(a, 0);
    const std::string name = a[1] ? read_ansi(a[1]) : std::string();
    std::lock_guard<std::mutex> lk(g_uplay_save_mtx);
    auto it = g_uplay_save_handles.find(h);
    if (it == g_uplay_save_handles.end()) return 0;
    const std::string np = uplay_save_path(it->second.slot_id, "name");
    if (FILE* nf = std::fopen(np.c_str(), "wb")) {
        if (!name.empty()) std::fwrite(name.data(), 1, name.size(), nf);
        std::fclose(nf);
    }
    uplay_save_log("[REAL:local-save] UPLAY_SAVE_SetName h=%u slot=%u name='%s'", h, it->second.slot_id, name.c_str());
    return 1;
}
extern "C" uint64_t sh_UPLAY_SAVE_Remove(CPUContext&, uint64_t* a) {
    const uint32_t slot_id = U32(a, 0);
    std::lock_guard<std::mutex> lk(g_uplay_save_mtx);
    ::unlink(uplay_save_path(slot_id, "save").c_str());
    ::unlink(uplay_save_path(slot_id, "name").c_str());
    uplay_mark_ov_done(a[1]);
    uplay_save_log("[REAL:local-save] UPLAY_SAVE_Remove slot=%u", slot_id);
    return 1;
}
extern "C" uint64_t sh_UPLAY_ACH_GetAchievements(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_ACH_ReleaseAchievementList(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_ACH_EarnAchievement(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_FRIENDS_Init(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_UPLAY_PRESENCE_SetPresence(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_UPLAY_INSTALLER_Init(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_UPLAY_INSTALLER_UpdateInstallOrder(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_UPLAY_INSTALLER_AreChunksInstalled(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_UPLAY_HasOverlappedOperationCompleted(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_UPLAY_GetOverlappedOperationResult(CPUContext&, uint64_t* a) {
    if (a[1]) s32(a[1], 0u); // UPLAY_OverlappedResult_Ok
    return 1;
}
extern "C" uint64_t sh_UPLAY_PARTY_Init(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_UPLAY_WIN_RefreshActions(CPUContext&, uint64_t*) { return 0; }

// Tobii eye tracking: disconnected host.
extern "C" uint64_t sh_Tobii_IsConnected(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_Tobii_Start(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_Tobii_Stop(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_Tobii_Update(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_Tobii_UpdateInteraction(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_Tobii_TimeSinceLastGazePacket(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_Tobii_GetUpdateRate(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_Tobii_GetUserPresence(CPUContext&, uint64_t* a) { if (a[0]) s32(a[0], 0); return 0; }
extern "C" uint64_t sh_Tobii_SetWindow(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_Tobii_GetNewGazePoints(CPUContext&, uint64_t* a) { if (a[1]) s32(a[1], 0); return 0; }
extern "C" uint64_t sh_Tobii_GetInfiniteScreenAngles(CPUContext&, uint64_t* a) { if (a[0]) zero_guest(a[0], 12); return 0; }
extern "C" uint64_t sh_Tobii_UpdateInfiniteScreenSettings(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_Tobii_GetNewHeadPoses(CPUContext&, uint64_t* a) { if (a[1]) s32(a[1], 0); return 0; }
extern "C" uint64_t sh_Tobii_Ctor(CPUContext&, uint64_t*) { return 0; }

// Oodle: Phase 3 - Real decoder (zao/ooz + LZB16) with exact 14-arg Win64 ABI.
// NOTE: acimp_0036 only marshals a[0..7] (rcx, rdx, r8, r9, [rsp+0x28..0x40]);
// read args 9..14 directly from the guest stack (c.rsp + 0x48..0x70).
extern "C" uint64_t sh_OodleLZ_Decompress(CPUContext& c, uint64_t* a) {
    const void* compBuf = a[0] ? (const void*)xlate(a[0]) : nullptr;
    size_t compBufSize = (size_t)a[1];
    void* rawBuf = a[2] ? (void*)xlate(a[2]) : nullptr;
    size_t rawLen = (size_t)a[3];
    int fuzzSafe = (int)(uint32_t)a[4];
    int checkCRC = (int)(uint32_t)a[5];
    int verbosity = (int)(uint32_t)a[6];
    void* decBufBase = a[7] ? (void*)xlate(a[7]) : nullptr;
    size_t decBufSize = (size_t)l64(c.rsp + 0x48ull);
    const uint64_t cb_guest = l64(c.rsp + 0x50ull);
    const uint64_t cb_ctx_guest = l64(c.rsp + 0x58ull);
    const uint64_t mem_guest = l64(c.rsp + 0x60ull);
    size_t decoderMemorySize = (size_t)l64(c.rsp + 0x68ull);
    int threadPhase = (int)l32(c.rsp + 0x70ull);

    void* fpCallback = cb_guest ? (void*)xlate(cb_guest) : nullptr;
    void* callbackUserData = cb_ctx_guest ? (void*)xlate(cb_ctx_guest) : nullptr;
    void* decoderMemory = mem_guest ? (void*)xlate(mem_guest) : nullptr;

    return OodleLZ_Decompress(compBuf, compBufSize, rawBuf, rawLen,
                              fuzzSafe, checkCRC, verbosity,
                              decBufBase, decBufSize,
                              fpCallback, callbackUserData,
                              decoderMemory, decoderMemorySize,
                              threadPhase);
}
extern "C" uint64_t sh_OodleLZ_Compress(CPUContext&, uint64_t*) { return 0; } // Not implemented for decompression-only port
extern "C" uint64_t sh_OodleLZ_GetCompressedBufferSizeNeeded(CPUContext&, uint64_t* a) { return a[1] * 2; }
extern "C" uint64_t sh_OodlePlugins_SetAllocators(CPUContext&, uint64_t*) { return 0; }

// Oodle Streaming Decoder
extern "C" uint64_t sh_OodleLZDecoder_Create(CPUContext&, uint64_t* a) {
    int compressor = (int)a[0];
    int max_window_size = (int)a[1];
    return (uint64_t)OodleLZDecoder_Create(compressor, max_window_size);
}
extern "C" uint64_t sh_OodleLZDecoder_DecodeSome(CPUContext&, uint64_t* a) {
    void* decoder = (void*)a[0];
    const void* src_buf = (void*)xlate(a[1]);
    size_t src_len = (size_t)a[2];
    void* dst_buf = (void*)xlate(a[3]);
    size_t dst_len = (size_t)a[4];
    int flush = (int)a[5];
    int* used_input = (int*)xlate(a[6]);
    return OodleLZDecoder_DecodeSome(decoder, src_buf, src_len, dst_buf, dst_len, flush, used_input);
}
extern "C" uint64_t sh_OodleLZDecoder_Destroy(CPUContext&, uint64_t* a) {
    OodleLZDecoder_Destroy((void*)a[0]);
    return 0;
}

// PDH: inert performance counters.
extern "C" uint64_t sh_PdhOpenQueryA(CPUContext&, uint64_t* a) { if (a[1]) s64(a[1], 1); return 0; }
extern "C" uint64_t sh_PdhCloseQuery(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_PdhCollectQueryData(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_PdhValidatePathW(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_PdhAddCounterW(CPUContext&, uint64_t* a) { if (a[3]) s64(a[3], 1); return 0; }
extern "C" uint64_t sh_PdhGetFormattedCounterValue(CPUContext&, uint64_t* a) {
    if (a[2]) s32(a[2], 0); if (a[3]) { s32(a[3], 0); s64(a[3] + 8, 0); } return 0;
}

// PSAPI / misc process information.
extern "C" uint64_t sh_GetModuleInformation(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_GetPriorityClass(CPUContext&, uint64_t*) { return 0x20; }
extern "C" uint64_t sh_SetPriorityClass(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_OpenProcess(CPUContext&, uint64_t*) { return kInvalidHandleValue; }
extern "C" uint64_t sh_ReadProcessMemory(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_VirtualQueryEx(CPUContext& c, uint64_t* a) { uint64_t vq[3] = {a[1], a[2], a[3]}; return sh_VirtualQuery(c, vq); }
extern "C" uint64_t sh_GetProcessAffinityMask(CPUContext&, uint64_t* a) { if (a[1]) s64(a[1], 0xfff); if (a[2]) s64(a[2], 0xfff); return 1; }
extern "C" uint64_t sh_SetThreadAffinityMask(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_SetProcessAffinityMask(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_GetLogicalProcessorInformation(CPUContext&, uint64_t* a) {
    // Win64 SYSTEM_LOGICAL_PROCESSOR_INFORMATION is 32 bytes per entry.
    constexpr uint32_t kCores = 8u;
    constexpr uint32_t kEntrySz = 32u;
    constexpr uint32_t kNeed = kCores * kEntrySz;
    if (!a[1]) { set_last_error(87u); return 0; }
    uint32_t cap = l32(a[1]);
    s32(a[1], kNeed);
    if (!a[0] || cap < kNeed) {
        set_last_error(kErrorInsufficientBuffer);
        return 0;
    }
    uint8_t* p = (uint8_t*)guest_buf(a[0]);
    std::memset(p, 0, kNeed);
    for (uint32_t i = 0; i < kCores; ++i) {
        uint8_t* e = p + i * kEntrySz;
        uint64_t mask = 1ull << i;
        std::memcpy(e + 0, &mask, 8);
        // Relationship (+8) = 0 (RelationProcessorCore), Flags (+12) = 0
    }
    return 1;
}
extern "C" uint64_t sh_GetNumaHighestNodeNumber(CPUContext&, uint64_t* a) { if (a[0]) s32(a[0], 0); return 1; }

// ------------------------------------------------------------- timers
extern "C" uint64_t sh_CreateTimerQueue(CPUContext&, uint64_t*) { return 0x9801; }
extern "C" uint64_t sh_CreateTimerQueueTimer(CPUContext&, uint64_t* a) { if (a[0]) s64(a[0], 0x9802); return 1; }
extern "C" uint64_t sh_ChangeTimerQueueTimer(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_DeleteTimerQueueTimer(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_RegisterWaitForSingleObject(CPUContext&, uint64_t* a) { if (a[0]) s64(a[0], 0x9803); return 1; }
extern "C" uint64_t sh_UnregisterWait(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_UnregisterWaitEx(CPUContext&, uint64_t*) { return 1; }
extern "C" uint64_t sh_CreateThreadpoolWork(CPUContext&, uint64_t*) { return 0x9804; }
extern "C" uint64_t sh_SubmitThreadpoolWork(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_WaitForThreadpoolWorkCallbacks(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_CloseThreadpoolWork(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_QueueUserAPC(CPUContext&, uint64_t*) { return 0; }

// header helpers referenced before their definition
uint64_t create_file(uint64_t* a, bool wide);
uint64_t create_mapping(uint64_t* a, bool wide);

} // namespace acshim
