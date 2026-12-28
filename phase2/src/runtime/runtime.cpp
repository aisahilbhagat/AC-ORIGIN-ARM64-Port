// Phase 2 runtime implementation: image mapping, dispatch, traps, flags/misc
// helpers, string ops, x87 and C++ EH bridge.
#include "ac_runtime.hpp"
#include "global_symbols.hpp"
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <cstdio>
#include <sys/mman.h>
#include <ucontext.h>
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <thread>
#include <vector>
#include <algorithm>
#include <unordered_set>

namespace acshim {
extern "C" {
extern uint8_t ac_data_iob[];
extern void* ac_data_pioinfo[];
extern uint8_t ac_data_badpioinfo[];
extern int ac_data_mb_cur_max;
}
}

namespace ac {

__asm__(
    ".section .rodata\n"
    ".global _ZN2ac12g_image_blobE\n"
    ".global _ZN2ac12g_image_blob_endE\n"
    ".global _ZN2ac12g_image_blob_sizeE\n"
    ".p2align 4\n"
    "_ZN2ac12g_image_blobE:\n"
    ".incbin \"F:/AC-ORIGIN/phase2/data/pe_image_blob.bin\"\n"
    "_ZN2ac12g_image_blob_endE:\n"
    "_ZN2ac12g_image_blob_sizeE:\n"
    ".quad _ZN2ac12g_image_blob_endE - _ZN2ac12g_image_blobE\n"
);

// g_image is initialized in map_pe_sections()
uint8_t* g_image = nullptr;
static uint8_t* g_image_base = nullptr;

extern const AcFuncEntry g_ac_function_table[] = {
#include "function_table.inc"
};
extern const uint32_t g_ac_function_count = sizeof(g_ac_function_table) / sizeof(g_ac_function_table[0]);
static const uint32_t kFuncCount = g_ac_function_count;

static void (*const kImportTable[])(CPUContext&) = {
#include "import_table.inc"
};

struct AcIatEntry { uint32_t iat_rva; uint32_t index; };
static const AcIatEntry kIatTable[] = {
#include "import_iat.inc"
};

// IAT slots that must hold host data addresses rather than thunk pointers.
struct AcDataImportEntry { uint32_t iat_rva; uint64_t value; };
static const AcDataImportEntry kDataImports[] = {
#include "data_imports.inc"
};

struct AcEhEntryDef { uint32_t function_rva; uint32_t handler_rva; uint8_t in_image; };
static const AcEhEntryDef kEhTable[] = {
#include "eh_table.inc"
};
static const uint32_t kEhCount = sizeof(kEhTable) / sizeof(kEhTable[0]);

static uint8_t* g_teb = nullptr;
static uint32_t g_tls_start_rva = 0;
static uint32_t g_tls_len = 0;
static size_t g_tls_block_sz = 0;
static std::atomic<bool> g_main_teb_assigned{false};
static uint8_t* g_stack = nullptr;
static constexpr uint64_t kStackSize = 64ull * 1024 * 1024;

static void diag_line(const char* what, uint64_t a = 0, uint64_t b = 0) {
    char buf[192];
    int n = std::snprintf(buf, sizeof(buf), "%s %llx %llx\n", what,
                          (unsigned long long)a, (unsigned long long)b);
    if (n <= 0) return;
    int fd = ::open("/sdcard/Android/data/com.acorigins.port/files/ac_diag.txt",
                    O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd < 0) return;
    ssize_t r = ::write(fd, buf, (size_t)n);
    (void)r;
    ::close(fd);
}

static void log_fatal(const char* what, uint64_t a = 0, uint64_t b = 0) {
    diag_line(what, a, b);
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_FATAL, "ACOrigins", "%s a=%llx b=%llx",
                        what, (unsigned long long)a, (unsigned long long)b);
#else
    std::fprintf(stderr, "[ACOrigins FATAL] %s a=%llx b=%llx\n", what,
                 (unsigned long long)a, (unsigned long long)b);
#endif
}

static void log_info(const char* what, uint64_t a = 0, uint64_t b = 0) {
    diag_line(what, a, b);
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_INFO, "ACOrigins", "%s a=%llx b=%llx",
                        what, (unsigned long long)a, (unsigned long long)b);
#else
    std::fprintf(stderr, "[ACOrigins] %s a=%llx b=%llx\n", what,
                 (unsigned long long)a, (unsigned long long)b);
#endif
}

// Phase 4: per-thread ring buffer of guest dispatches. Dumped by the SIGSEGV
// handler to identify the guest call chain that led to a fault.
struct AcGuestTrace { uint64_t rva; uint64_t ret; uint32_t kind; };
static constexpr uint32_t kGuestTraceCount = 64;
static thread_local AcGuestTrace g_guest_trace[kGuestTraceCount];
static thread_local uint32_t g_guest_trace_pos = 0;
static std::atomic<uint64_t> g_disp_seq{0};
static std::atomic<uint64_t> g_disp_rva{0};
static inline void guest_trace(uint64_t rva, uint32_t kind) {
    g_disp_seq.fetch_add(1, std::memory_order_relaxed);
    g_disp_rva.store(rva, std::memory_order_relaxed);
    uint32_t p = g_guest_trace_pos++ & (kGuestTraceCount - 1u);
    g_guest_trace[p].rva  = rva;
    g_guest_trace[p].ret  = (uint64_t)__builtin_return_address(0);
    g_guest_trace[p].kind = kind;
}

extern thread_local CPUContext* ac_current_ctx;

// SIGSEGV handler to diagnose guest memory faults
static struct sigaction g_prev_segv;
static bool g_prev_segv_valid = false;

static void segv_handler(int sig, siginfo_t* info, void* ctx) {
    uint64_t addr = (uint64_t)info->si_addr;
    ucontext_t* uc = (ucontext_t*)ctx;
    uint64_t pc = 0, sp = 0, lr = 0, far = 0;
    if (uc) {
        pc  = (uint64_t)uc->uc_mcontext.pc;
        sp  = (uint64_t)uc->uc_mcontext.sp;
#if defined(__aarch64__)
        lr  = (uint64_t)uc->uc_mcontext.regs[30];
        far = (uint64_t)uc->uc_mcontext.fault_address;
#endif
    }
    Dl_info dli;
    std::memset(&dli, 0, sizeof(dli));
    uint64_t off = 0;
    const char* lib = "(unknown)";
    if (pc && dladdr((void*)pc, &dli)) {
        if (dli.dli_fbase) off = pc - (uint64_t)dli.dli_fbase;
        if (dli.dli_fname) lib = dli.dli_fname;
    }
    __android_log_print(ANDROID_LOG_ERROR, "ACOrigins",
        "SEGV addr=%llx code=%d pc=%llx lr=%llx sp=%llx off=%llx far=%llx lib=%s",
        (unsigned long long)addr, info->si_code, (unsigned long long)pc,
        (unsigned long long)lr, (unsigned long long)sp, (unsigned long long)off,
        (unsigned long long)far, lib);
    if (pc) {
        const uint32_t* ip = (const uint32_t*)pc;
        __android_log_print(ANDROID_LOG_ERROR, "ACOrigins",
            "SEGV insn %08x %08x %08x %08x", ip[0], ip[1], ip[2], ip[3]);
    }
#if defined(__aarch64__)
    if (uc) {
        for (int i = 0; i < 32; i += 8) {
            __android_log_print(ANDROID_LOG_ERROR, "ACOrigins",
                "SEGV x%-2d %llx %llx %llx %llx %llx %llx %llx %llx", i,
                (unsigned long long)uc->uc_mcontext.regs[i+0],
                (unsigned long long)uc->uc_mcontext.regs[i+1],
                (unsigned long long)uc->uc_mcontext.regs[i+2],
                (unsigned long long)uc->uc_mcontext.regs[i+3],
                (unsigned long long)uc->uc_mcontext.regs[i+4],
                (unsigned long long)uc->uc_mcontext.regs[i+5],
                (unsigned long long)uc->uc_mcontext.regs[i+6],
                (unsigned long long)uc->uc_mcontext.regs[i+7]);
        }
    }
#endif
    if (ac_current_ctx) {
        __android_log_print(ANDROID_LOG_ERROR, "ACOrigins",
            "SEGV ctx rip=%llx", (unsigned long long)ac_current_ctx->rip);
    }
    {
        uint32_t total = g_guest_trace_pos < kGuestTraceCount ? g_guest_trace_pos : kGuestTraceCount;
        uint32_t show = total < 24 ? total : 24;
        for (uint32_t i = 0; i < show; ++i) {
            uint32_t idx = (g_guest_trace_pos - show + i) & (kGuestTraceCount - 1u);
            const AcGuestTrace& t = g_guest_trace[idx];
            __android_log_print(ANDROID_LOG_ERROR, "ACOrigins",
                "SEGV trace %u kind=%u rva=%llx ret=%llx", i, t.kind,
                (unsigned long long)t.rva, (unsigned long long)t.ret);
        }
    }
    // Dump /proc/self/maps for the image region
    FILE* f = fopen("/proc/self/maps", "r");
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            uint64_t start, end;
            char perms[16];
            if (sscanf(line, "%lx-%lx %15s", &start, &end, perms) == 3) {
                if (start >= 0x140000000ull && start < 0x145761000ull) {
                    __android_log_print(ANDROID_LOG_ERROR, "ACOrigins", "segv-map %lx-%lx %s", start, end, perms);
                }
            }
        }
        fclose(f);
    }
    // Chain to libc's debuggerd handler so we still get a tombstone/backtrace.
    if (g_prev_segv_valid) {
        if (g_prev_segv.sa_flags & SA_SIGINFO) {
            g_prev_segv.sa_sigaction(sig, info, ctx);
            return;
        }
        if (g_prev_segv.sa_handler != SIG_DFL && g_prev_segv.sa_handler != SIG_IGN) {
            g_prev_segv.sa_handler(sig);
            return;
        }
    }
    signal(SIGSEGV, SIG_DFL);
    raise(SIGSEGV);
}
static void install_segv_handler() {
    struct sigaction sa;
    std::memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = segv_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    g_prev_segv_valid = (sigaction(SIGSEGV, &sa, &g_prev_segv) == 0);
}

void ac_bad_memory(uint64_t addr) {
    log_fatal("bad-memory", addr);
    __builtin_trap();
}
void divide_error(CPUContext&) {
    log_fatal("divide-error");
    __builtin_trap();
}
void quarantine_trap(CPUContext& c, uint32_t rva, const char* reason) {
    log_fatal(reason ? reason : "quarantine", rva, c.rip);
    __builtin_trap();
}
// Ring buffer of the last 12 Win32 imports dispatched (index + return value),
// logged on traps so CRT fastfail paths are attributable to a failing API shim
// even when __scrt_fastfail calls IsProcessorFeaturePresent last.
struct AcImportTrace { uint32_t idx; uint64_t ret; };
static std::atomic<uint32_t> g_import_trace_pos{0};
static AcImportTrace g_import_trace[12] = {};

void unsupported_insn(CPUContext& c, uint32_t rva, const char* mnemonic) {
    // int 0x29 (__fastfail): guest rcx holds the FAST_FAIL code and [rsp] the
    // caller's return address. Dump guest stack slots and the import trace.
    if (mnemonic && mnemonic[0] == 'i' && mnemonic[1] == 'n' && mnemonic[2] == 't' && mnemonic[3] == 0) {
        log_info("fastfail-rsp", c.rsp, c.rsp ? l64(c.rsp) : 0);
        log_info("fastfail-code", c.rcx, c.rsp ? l64(c.rsp + 8) : 0);
        uint32_t pos = g_import_trace_pos.load(std::memory_order_relaxed);
        for (int i = 0; i < 12; i++) {
            const AcImportTrace& t = g_import_trace[(pos + 11 - (uint32_t)i) % 12];
            if (t.idx == 0xFFFFFFFFu) continue;
            log_info("imp-trace", t.idx, t.ret);
        }
    }
    log_fatal(mnemonic ? mnemonic : "unsupported-insn", rva, c.rip);
    __builtin_trap();
}
void unknown_target(CPUContext& c, uint64_t target) {
    log_fatal("unknown-target", target, c.rip);
    log_info("unknown-target-rsp", c.rsp, c.rsp ? l64(c.rsp) : 0);
    log_info("unknown-target-rbx", c.rbx, c.rbx ? l64(c.rbx) : 0);
    log_info("unknown-target-rbx-8", c.rbx - 8, c.rbx >= 8 ? l64(c.rbx - 8) : 0);
    log_info("unknown-target-rcx-rdx", c.rcx, c.rdx);
    log_info("unknown-target-rax", c.rax, c.rip);
    log_info("unknown-target-table-1160", l64(kImageBase + 0x3495680ull),
             l64(kImageBase + 0x3495678ull));
    {
        uint32_t total = g_guest_trace_pos < kGuestTraceCount ? g_guest_trace_pos : kGuestTraceCount;
        uint32_t show = total < 20 ? total : 20;
        for (uint32_t i = 0; i < show; ++i) {
            uint32_t idx = (g_guest_trace_pos - show + i) & (kGuestTraceCount - 1u);
            const AcGuestTrace& t = g_guest_trace[idx];
            log_info("utrace", ((uint64_t)t.kind << 32) | (uint32_t)t.rva, t.ret);
        }
    }
    __builtin_trap();
}

// PE Section mapping table (from phase2/data/pe_sections.json)
struct PeSection {
    uint32_t rva;
    uint32_t vsize;
    uint32_t raw_ptr;
    uint32_t raw_size;
    bool writable;
};

// Values generated from phase2/data/pe_sections.json (must match the embedded
// pe_image_blob.bin; the previous hand-written table was stale and misplaced
// .tls/.shared and several section bounds).
static const PeSection kPeSections[] = {
    {0x00001000, 0x03491000, 0x00000600, 0x03491000, false}, // .text
    {0x03492000, 0x0075BC00, 0x03491600, 0x0075BC00, false}, // .rdata
    {0x03BEE000, 0x016BCC5C, 0x03BED200, 0x00BADE00, true}, // .data
    {0x052AB000, 0x00321A00, 0x0479B000, 0x00321A00, false}, // .pdata
    {0x055CD000, 0x00000200, 0x04ABCA00, 0x00000200, true}, // .tls
    {0x055CE000, 0x00040200, 0x04ABCC00, 0x00020200, true}, // .shared
    {0x0560F000, 0x00000400, 0x04ADCE00, 0x00000400, false}, // .gfids
    {0x05610000, 0x0000A000, 0x04ADD200, 0x0000A000, false}, // _RDATA
    {0x0561A000, 0x00147000, 0x04AE7200, 0x00146E00, false}, // .rsrc
};

static void map_pe_sections() {
    static bool done = false;
    if (done) return;
    done = true;

    // Map the entire SizeOfImage region as PROT_NONE first, then carve out sections
    uint8_t* base = (uint8_t*)mmap((void*)kImageBase, kSizeOfImage,
                                   PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (base == MAP_FAILED) {
        // Fallback: MAP_FIXED_NOREPLACE not supported, try without
        base = (uint8_t*)mmap((void*)kImageBase, kSizeOfImage,
                              PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (base == MAP_FAILED) {
            log_fatal("image-mmap");
            __builtin_trap();
        }
    }

    // PE headers (DOS/NT/section table) must be readable: guest CRT code
    // dereferences __ImageBase (== kImageBase) for MZ/PE validation and
    // delay-load checks.
    {
        uint32_t size_of_headers = 0;
        uint32_t e_lfanew = 0;
        std::memcpy(&e_lfanew, g_image_blob + 0x3C, 4);
        std::memcpy(&size_of_headers, g_image_blob + e_lfanew + 4 + 20 + 60, 4);
        if (size_of_headers == 0 || size_of_headers > 0x1000) size_of_headers = 0x600;
        if (mprotect(base, size_of_headers, PROT_READ | PROT_WRITE) != 0) {
            log_fatal("hdr-mprotect-rw");
            __builtin_trap();
        }
        std::memcpy(base, g_image_blob, size_of_headers);
        if (mprotect(base, size_of_headers, PROT_READ) != 0) {
            log_fatal("hdr-mprotect-r");
            __builtin_trap();
        }
    }

    // Copy each section while the whole image is still writable. Final
    // permissions are applied by protect_pe_sections() only after the IAT
    // fixups, because IAT slots live in read-only sections such as .rdata.
    //
    // pe_image_blob.bin is stored in *image layout* (SizeOfImage bytes,
    // headers at 0, each section at its RVA) — NOT raw file layout — so the
    // source offset is the section RVA. The old raw_ptr-based copy shifted
    // every section's content (0xA00 for .text/.rdata, ~11 MB for .pdata).
    for (const auto& sec : kPeSections) {
        if (sec.vsize == 0) continue;
        uint8_t* dst = base + sec.rva;
        const uint8_t* src = g_image_blob + sec.rva;
        if (mprotect(dst, sec.vsize, PROT_READ | PROT_WRITE) != 0) {
            log_fatal("mprotect-rw", sec.rva);
            __builtin_trap();
        }
        std::memcpy(dst, src, sec.vsize);
    }

    // Point g_image to the mapped base
    g_image_base = base;
    g_image = base;
    log_info("image-mapped", (uint64_t)base, (uint64_t)kSizeOfImage);
    // Dump /proc/self/maps for the image region to diagnose mmap coverage
    {
        FILE* f = fopen("/proc/self/maps", "r");
        if (f) {
            char line[512];
            while (fgets(line, sizeof(line), f)) {
                uint64_t start, end;
                char perms[16];
                if (sscanf(line, "%lx-%lx %15s", &start, &end, perms) == 3) {
                    if (start >= (uint64_t)base && start < (uint64_t)base + kSizeOfImage) {
                        __android_log_print(ANDROID_LOG_INFO, "ACOrigins", "map %lx-%lx %s", start, end, perms);
                    }
                }
            }
            fclose(f);
        }
    }
}

static void protect_pe_sections() {
    static bool done = false;
    if (done) return;
    done = true;

    // Force a full TLB flush by doing a single mprotect on the entire image
    // with PROT_READ | PROT_EXEC, then set per-section permissions.
    // On ARM64 Android, stale UXN bits from PROT_NONE mappings can cause
    // SEGV_MAPERR even when /proc/self/maps shows r-xp.
    if (mprotect(g_image_base, kSizeOfImage, PROT_READ | PROT_EXEC) != 0) {
        log_fatal("mprotect-flush");
        __builtin_trap();
    }

    for (const auto& sec : kPeSections) {
        if (sec.vsize == 0) continue;
        uint8_t* dst = g_image_base + sec.rva;
        int prot = PROT_READ | (sec.writable ? PROT_WRITE : 0);
        // Executable sections (.text and code-containing sections) need PROT_EXEC on ARM64 Android
        if (sec.rva >= 0x1000 && sec.rva < 0x3492000) prot |= PROT_EXEC;  // .text
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins", "protect sec rva=%x size=%x prot=%x", sec.rva, sec.vsize, prot);
        if (mprotect(dst, sec.vsize, prot) != 0) {
            log_fatal("mprotect", sec.rva);
            __builtin_trap();
        }
    }
    // Verify /proc/self/maps after protection
    {
        FILE* f = fopen("/proc/self/maps", "r");
        if (f) {
            char line[512];
            while (fgets(line, sizeof(line), f)) {
                uint64_t start, end;
                char perms[16];
                if (sscanf(line, "%lx-%lx %15s", &start, &end, perms) == 3) {
                    if (start >= (uint64_t)g_image_base && start < (uint64_t)g_image_base + kSizeOfImage) {
                        __android_log_print(ANDROID_LOG_INFO, "ACOrigins", "prot-map %lx-%lx %s", start, end, perms);
                    }
                }
            }
            fclose(f);
        }
    }
}

// Static TLS: the Windows loader allocates the module TLS block, points
// TEB->ThreadLocalStoragePointer (gs:[0x58]) at a per-module pointer array and
// stores the module slot in __tls_index. Lifted code performs exactly
//   rax = [gs:0x58]; rcx = tls_index; rax = [rax + rcx*8]; access rax + offset
// so build that chain here from the IMAGE_TLS_DIRECTORY in the mapped headers.
static void init_static_tls() {
    static bool done = false;
    if (done) return;
    done = true;

    auto rd16 = [&](size_t off) { uint16_t v; std::memcpy(&v, g_image_blob + off, 2); return v; };
    auto rd32 = [&](size_t off) { uint32_t v; std::memcpy(&v, g_image_blob + off, 4); return v; };

    uint32_t e_lfanew = rd32(0x3C);
    if (rd16(e_lfanew) != 0x4550) return;              // "PE"
    uint32_t opt = e_lfanew + 4 + 20;                  // optional header
    if (rd16(opt) != 0x20B) return;                    // PE32+ only
    uint32_t dd = opt + 112;                           // DataDirectory
    uint32_t tls_rva = rd32(dd + 9 * 8);
    uint32_t tls_sz  = rd32(dd + 9 * 8 + 4);
    if (!tls_rva || tls_sz < 24) return;

    // The directory lives in .rdata, which map_pe_sections() already copied.
    const uint64_t* t = (const uint64_t*)(g_image + tls_rva);
    uint64_t start_va = t[0], end_va = t[1], index_va = t[2];
    uint32_t zero_fill;
    std::memcpy(&zero_fill, (const uint8_t*)t + 32, 4);
    if (start_va < kImageBase || end_va <= start_va || index_va < kImageBase) return;

    uint32_t start_rva = (uint32_t)(start_va - kImageBase);
    uint32_t len = (uint32_t)(end_va - start_va);
    if (start_rva >= kSizeOfImage || start_rva + len > kSizeOfImage) return;

    // TLS block: raw data + zero-fill, with generous padding for late writers.
    g_tls_start_rva = start_rva;
    g_tls_len = len;
    g_tls_block_sz = (size_t)len + zero_fill + 0x4000;
    uint8_t* block = (uint8_t*)mmap(nullptr, g_tls_block_sz, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (block == MAP_FAILED) { log_fatal("tls-block"); __builtin_trap(); }
    std::memcpy(block, g_image + start_rva, len);

    // Per-module pointer array; the EXE is slot 0.
    uint64_t* arr = (uint64_t*)mmap(nullptr, 8 * 64, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (arr == MAP_FAILED) { log_fatal("tls-array"); __builtin_trap(); }
    arr[0] = (uint64_t)block;
    s32(kImageBase + (uint32_t)(index_va - kImageBase), 0);   // __tls_index = 0
    *(uint64_t*)(g_teb + 0x58) = (uint64_t)arr;               // TLS pointer array
    log_info("tls-ready", start_rva, len);
}

void ac_init_image() {
    install_segv_handler();
    // 1. Map PE sections with correct permissions
    map_pe_sections();

    // 2. TEB/PEB setup
    if (!g_teb) {
        g_teb = (uint8_t*)aligned_alloc(4096, 0x3000);
        std::memset(g_teb, 0, 0x3000);
        uint64_t teb = (uint64_t)g_teb;
        uint64_t peb = teb + 0x1000;
        *(uint64_t*)(teb + 0x30) = teb;
        *(uint64_t*)(teb + 0x60) = peb;
        *(uint64_t*)(peb + 0x10) = kImageBase;
        *(uint32_t*)(peb + 0x118) = 10; // OS major version
        *(uint32_t*)(peb + 0x11c) = 0;
        *(uint8_t*)(peb + 0x120) = 1;   // IsDebuggerPresent = false
        *(uint32_t*)(teb + 0x40) = (uint32_t)getpid();
        uint64_t ldr = teb + 0x2000;
        *(uint64_t*)(peb + 0x18) = ldr;
        *(uint64_t*)(ldr + 0x10) = ldr + 0x10;
        *(uint64_t*)(ldr + 0x18) = ldr + 0x10;
        *(uint64_t*)(ldr + 0x20) = ldr + 0x20;
        *(uint64_t*)(ldr + 0x28) = ldr + 0x20;
        *(uint64_t*)(ldr + 0x30) = ldr + 0x30;
        *(uint64_t*)(ldr + 0x38) = ldr + 0x30;
    }
    // 2b. Static TLS (loader work normally done by the Windows PE loader).
    init_static_tls();
    // 3. IAT fixups
    // Sidecar DLL IAT entries extracted into import_iat.inc have module-local
    // RVAs in [0x1000, 0x36f0c0], whereas ACOrigins.exe's real IAT/delay-IAT
    // starts at .rdata (0x03492000). Skip anything below .rdata so we don't
    // overwrite .text machine code bytes before protect_pe_sections().
    for (const auto& e : kIatTable) {
        if (e.iat_rva < 0x03492000u) continue;
        if (e.iat_rva < kSizeOfImage - 8)
            s64(kImageBase + e.iat_rva, kImportStubBase + (uint64_t)e.index * 8ull);
    }
    for (const auto& d : kDataImports) {
        if (d.iat_rva < kSizeOfImage - 8)
            s64(kImageBase + d.iat_rva, d.value);
    }

    // 4. Lock section permissions now that all image patching is complete.
    protect_pe_sections();
}

CPUContext* ac_make_context() {
    void* p = mmap(nullptr, kStackSize, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) {
        log_fatal("stack-mmap");
        __builtin_trap();
    }
    CPUContext* c = new CPUContext{};
    c->stack = (uint8_t*)p;
    c->stack_size = kStackSize;
    c->rsp = (uint64_t)(c->stack + kStackSize - 0x1000) & ~0xfull;
    if (!g_main_teb_assigned.exchange(true, std::memory_order_acq_rel)) {
        if (g_teb) *(uint32_t*)(g_teb + 0x48) = (uint32_t)gettid();
        c->gs_base = (uint64_t)g_teb;
    } else {
        // Give every worker thread its own TEB and static .tls block (sharing process PEB).
        // Fixes cross-thread races on *(tls+0x18) (Judy allocator -> sub_0060F560+492 r9=0),
        // *(tls+0x10) (cached GetCurrentThreadId), *(tls+0x84), and *(tls+0x144) (_Init_thread_epoch).
        uint8_t* teb = (uint8_t*)mmap(nullptr, 0x1000, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (teb == MAP_FAILED) { log_fatal("teb-mmap"); __builtin_trap(); }
        if (g_teb) {
            *(uint64_t*)(teb + 0x30) = (uint64_t)teb;
            *(uint64_t*)(teb + 0x60) = *(uint64_t*)(g_teb + 0x60);
            *(uint32_t*)(teb + 0x40) = (uint32_t)getpid();
            *(uint32_t*)(teb + 0x48) = (uint32_t)gettid();
        }
        if (g_tls_block_sz) {
            uint8_t* block = (uint8_t*)mmap(nullptr, g_tls_block_sz, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            uint64_t* arr = (uint64_t*)mmap(nullptr, 8 * 64, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (block == MAP_FAILED || arr == MAP_FAILED) { log_fatal("worker-tls"); __builtin_trap(); }
            if (g_tls_len && g_image) std::memcpy(block, g_image + g_tls_start_rva, g_tls_len);
            if (g_tls_block_sz >= 0x18) *(uint32_t*)(block + 0x14) = 0x7FFFFFFFu; // TlsCallback[0] 0xE400
            arr[0] = (uint64_t)block;
            *(uint64_t*)(teb + 0x58) = (uint64_t)arr;
        }
        c->gs_base = (uint64_t)teb;
    }
    c->fs_base = 0;
    c->fcw = 0x037f;
    c->mxcsr = 0x1f80;
    fpu_init(*c);
    return c;
}

void ac_destroy_context(CPUContext* c) {
    if (!c) return;
    if (c->gs_base && c->gs_base != (uint64_t)g_teb) {
        uint8_t* teb = (uint8_t*)c->gs_base;
        uint64_t* arr = (uint64_t*)(*(uint64_t*)(teb + 0x58));
        if (arr) {
            if (arr[0] && g_tls_block_sz) munmap((void*)arr[0], g_tls_block_sz);
            munmap(arr, 8 * 64);
        }
        munmap(teb, 0x1000);
    }
    if (c->stack) munmap(c->stack, (size_t)c->stack_size);
    delete c;
}

uint64_t ac_run(uint32_t rva) {
    ac_init_image();
    CPUContext* c = ac_make_context();
    log_info("entry-start", rva, (uint64_t)c->rsp);
    std::atomic<bool> done{false};
    pthread_t eng = pthread_self();
    std::thread hb([&]() {
        uint64_t prev_seq = 0;
        int stalled = 0;
        // postlift79: 2s cadence for 0..30s, then 10s cadence up to 330s (checked every 2s).
        for (int tick = 0; tick < 165 && !done.load(std::memory_order_relaxed); ++tick) {
            sleep(2);
            if (done.load(std::memory_order_relaxed)) break;
            if (tick >= 15 && ((tick - 15) % 5) != 0) continue;
            uint64_t cur_seq = g_disp_seq.load(std::memory_order_relaxed);
            uint64_t cur_rva = g_disp_rva.load(std::memory_order_relaxed);
            log_info("hb-disp", cur_seq, cur_rva);
            uint32_t ipos = g_import_trace_pos.load(std::memory_order_relaxed);
            uint32_t last_imp = g_import_trace[(ipos + 11) % 12].idx;
            log_info("hb-ctx", c->rip, ((uint64_t)ipos << 32) | last_imp);
            if (cur_seq == prev_seq) {
                if (++stalled >= 2) {
                    log_info("hb-stall-trap", cur_seq, cur_rva);
                    pthread_kill(eng, SIGSEGV);
                    break;
                }
            } else {
                stalled = 0;
                prev_seq = cur_seq;
            }
        }
    });
    ac_dispatch(*c, rva);
    done.store(true, std::memory_order_relaxed);
    hb.join();
    uint64_t r = c->rax;
    log_info("entry-return", rva, r);
    ac_destroy_context(c);
    return r;
}

thread_local CPUContext* ac_current_ctx = nullptr;

// Phase 4: the defining TU emitted no Itanium ABI TLS-init wrapper for this
// variable, leaving a weak-undefined reference in the linked image. The object
// is constant-initialized to nullptr, so the wrapper is a valid no-op.
extern "C" void _ZTHN2ac14ac_current_ctxE() {}

namespace {
struct CtxGuard {
    CPUContext* prev;
    explicit CtxGuard(CPUContext& c) : prev(ac_current_ctx) { ac_current_ctx = &c; }
    ~CtxGuard() { ac_current_ctx = prev; }
};
}

// ---------------------------------------------------------------- host trampolines
// Phase 3/4: guest-visible COM vtables (D3D11, DXGI, XAudio2) must contain guest
// addresses that ac_dispatch can resolve. Host C++ function pointers are not
// callable by lifted guest code, so host methods register here and receive a
// synthetic stub address in a dedicated range. The callee-ret convention matches
// ac_import_dispatch(): the trampoline body does not pop the return address;
// ac_dispatch pops it after the method returns.
namespace {
constexpr uint64_t kHostTrampBase = 0x200000000ull;
constexpr uint32_t kHostTrampMax = 1024;
void (*g_host_tramps[kHostTrampMax])(CPUContext&) = {};
std::atomic<uint32_t> g_host_tramp_next{0};
} // namespace

extern "C" uint64_t ac_host_tramp_alloc(void (*fn)(CPUContext&)) {
    if (!fn) return 0;
    uint32_t i = g_host_tramp_next.fetch_add(1, std::memory_order_relaxed);
    if (i >= kHostTrampMax) return 0;
    g_host_tramps[i] = fn;
    return kHostTrampBase + (uint64_t)i * 8ull;
}

// ---------------------------------------------------------------------
// Missing-target recovery. The phase-1 scanner never lifted a family of
// tiny CRT thunks (jmp [iat], jmp rel32, lea rax/ret, constant-arg tail
// calls) plus a handful of small CRT helpers. Decode the simple instruction
// patterns directly from the mapped image and hand-lift the rest, so CRT
// startup can proceed. All shims follow the plain x86 convention: entered
// with c.rsp pointing at the pushed return address; "ret" = c.rsp += 8.
static bool thunk_dispatch(CPUContext& c, uint32_t rva);
static bool try_rva_override(CPUContext& c, uint32_t rva);

// Resolve target WITHOUT pushing a return address (used for tail-jmp chains so
// exactly one retaddr — the caller's — exists on the guest stack). Accepts
// either a plain image RVA (< kImageBase) or an absolute guest address.
static void dispatch_direct(CPUContext& c, uint64_t target) {
    if (target >= kHostTrampBase && target < kHostTrampBase + (uint64_t)kHostTrampMax * 8ull) {
        uint32_t idx = (uint32_t)((target - kHostTrampBase) >> 3);
        void (*fn)(CPUContext&) = g_host_tramps[idx];
        if (!fn) unknown_target(c, target);
        fn(c);
        c.rsp += 8;
        return;
    }
    if (target >= kImportStubBase && target < kImportStubBase + (uint64_t)kImportCount * 8ull) {
        ac_import_dispatch(c, (uint32_t)((target - kImportStubBase) / 8ull));
        return;
    }
    uint32_t rva = (uint32_t)(target < kImageBase ? target : target - kImageBase);
    if (target >= kImageBase && (uint64_t)rva >= kSizeOfImage) { unknown_target(c, target); return; }
    guest_trace(rva, 1);
    if (try_rva_override(c, rva)) return;
    uint32_t lo = 0, hi = kFuncCount;
    while (lo < hi) {
        uint32_t mid = (lo + hi) >> 1;
        if (g_ac_function_table[mid].rva < rva) lo = mid + 1; else hi = mid;
    }
    if (lo < kFuncCount && g_ac_function_table[lo].rva == rva) {
        c.rip = rva;
        g_ac_function_table[lo].fn(c);
        return;
    }
    if (!thunk_dispatch(c, rva)) unknown_target(c, target);
}

// -- terminal shims (do their own ret) --------------------------------
static void shim_0324BE40(CPUContext& c) {
    // __security cookie publish: rax = ror64(0, 64-(cookie&63)) ^ cookie == cookie.
    c.rax = l64(kImageBase + 0x477B810);
    s64(kImageBase + 0x52A6FF8, c.rax);
    c.rsp += 8;
}
static void shim_0324BDB0(CPUContext& c) {
    // Cookie-derived value stored to a 9-qword array at 0x52A6FB0.
    uint64_t cookie = l64(kImageBase + 0x477B810);
    for (int i = 0; i < 9; i++) s64(kImageBase + 0x52A6FB0 + 8ull * i, cookie);
    c.rax = 0x52A6FF8;  // bare-RVA convention
    c.rsp += 8;
}
static void shim_03244441(CPUContext& c) {
    // __chkstk probe loop + epilogue (probe is a no-op here: gs:[0x10] == 0).
    while (c.r10 != c.r11) { c.r11 -= 0x1000; s8(c.r11, 0); }
    c.r10 = l64(c.rsp);
    c.r11 = l64(c.rsp + 8);
    c.rsp += 0x18;  // 0x10 frame + ret
}
static void shim_03244452(CPUContext& c) {
    c.r10 = l64(c.rsp);
    c.r11 = l64(c.rsp + 8);
    c.rsp += 0x18;
}
static void shim_032452A4(CPUContext& c) {
    c.rax = (l32(kImageBase + 0x52AAC58) != 0) ? 1u : 0u;
    c.rsp += 8;
}
static void shim_032452B0(CPUContext& c) {
    s32(kImageBase + 0x52A6F10, 0);   // rip-after of the 7-byte `and [rip+d],0` insn
    c.rsp += 8;
}
static void shim_0325E964(CPUContext& c) {
    uint32_t key = (uint32_t)c.rcx;
    uint64_t table = kImageBase + 0x38D4FA0;
    for (uint32_t i = 0; i < 0x2C; i++) {
        if (l32(table + 8ull * i) == key) { c.rax = l32(table + 8ull * i + 4); c.rsp += 8; return; }
    }
    if ((uint32_t)(key - 0x13) <= 0x11) { c.rax = 0xD; c.rsp += 8; return; }
    c.rax = ((uint32_t)(key + 0xFFFFFF44u) >= 0xE) ? 8u : 22u;
    c.rsp += 8;
}
static void shim_03266CFC(CPUContext& c) {
    uint32_t oldv = 1;
    __atomic_exchange_n((uint32_t*)xlate(kImageBase + 0x52A7194), oldv, __ATOMIC_SEQ_CST);
    c.rax = oldv;
    c.rsp += 8;
}
static void shim_0326D118(CPUContext& c) {
    uint64_t n = c.r8;
    if (!n) { c.rax = 0; c.rsp += 8; return; }
    for (uint64_t i = 0; ; i++) {
        uint16_t a = l16(c.rcx + 2 * i), b = l16(c.rdx + 2 * i);
        if (a == 0 || a != b || i + 1 == n) { c.rax = (uint32_t)(a - b); break; }
    }
    c.rsp += 8;
}
static void shim_03272F1C(CPUContext& c) {
    uint64_t i = 0;
    while (i < c.rdx && l8(c.rcx + i) != 0) i++;
    c.rax = i;
    c.rsp += 8;
}
static void shim_03275BE8(CPUContext& c) {
    c.rax = l32(kImageBase + 0x52A755C);
    c.rsp += 8;
}
static void shim_0327E6E8(CPUContext& c) {
    uint64_t p = c.rcx;
    if (p == 0 || p == 0x38D91E0ull || p == kImageBase + 0x38D91E0ull) { c.rax = 0x7FFFFFFF; c.rsp += 8; return; }
    uint32_t oldv = __atomic_fetch_add((uint32_t*)xlate(p + 0x15C), 1u, __ATOMIC_SEQ_CST);
    c.rax = (uint32_t)(oldv + 1);
    c.rsp += 8;
}
static void shim_0327E748(CPUContext& c) {
    uint64_t p = c.rcx;
    if (p == 0 || p == 0x38D91E0ull || p == kImageBase + 0x38D91E0ull) { c.rax = 0x7FFFFFFF; c.rsp += 8; return; }
    uint32_t oldv = __atomic_fetch_sub((uint32_t*)xlate(p + 0x15C), 1u, __ATOMIC_SEQ_CST);
    c.rax = (uint32_t)(oldv - 1);
    c.rsp += 8;
}
static void shim_0327E4E4(CPUContext& c) {
    __atomic_add_fetch((uint32_t*)xlate(c.rcx + 0x10), 1u, __ATOMIC_SEQ_CST);
    const uint64_t offs[] = {0xE0, 0xF0, 0xE8, 0x100};
    for (uint64_t off : offs) {
        uint64_t p = l64(c.rcx + off);
        if (p) __atomic_add_fetch((uint32_t*)xlate(p), 1u, __ATOMIC_SEQ_CST);
    }
    uint64_t rax = c.rcx + 0x38;
    uint64_t sentinel = 0x477BB98;  // bare-RVA convention
    for (int i = 0; i < 6; i++, rax += 0x20) {
        uint64_t v = l64(rax - 0x10);
        if (v != sentinel && v != kImageBase + sentinel) {
            uint64_t p = l64(rax);
            if (p) __atomic_add_fetch((uint32_t*)xlate(p), 1u, __ATOMIC_SEQ_CST);
        }
        if (l64(rax - 0x18) != 0) {
            uint64_t p = l64(rax - 8);
            if (p) __atomic_add_fetch((uint32_t*)xlate(p), 1u, __ATOMIC_SEQ_CST);
        }
    }
    c.rcx = l64(c.rcx + 0x120);
    dispatch_direct(c, 0x0327E6E8u);
}

// -- tail-jmp shims (set regs, resolve target without pushing) --------
static void shim_0325CD04(CPUContext& c) { c.rdx = 2; c.rcx = 0; c.r8 = 1; dispatch_direct(c, 0x0325CB98u); }
static void shim_0325CD14(CPUContext& c) { c.rdx = 0; c.rcx = 0; c.r8 = 1; dispatch_direct(c, 0x0325CB98u); }
static void shim_0325CD24(CPUContext& c) { c.r8 = 0; c.rdx = 2;             dispatch_direct(c, 0x0325CB98u); }
static void shim_0325CD74(CPUContext& c) { c.r8 = 0; c.rdx = 0;             dispatch_direct(c, 0x0325CB98u); }
// -- CRT cookie/pointer guard stores (called from 0x327566c chain) ------
static void shim_0325CCFC(CPUContext& c) {
    // mov [0x52A7188], rcx; ret  -- pointer guard store
    s64(0x52A7188, c.rcx);
    c.rsp += 8;
}
static void shim_0327582C(CPUContext& c) {
    // mov [0x52A7550], rcx; ret  -- pointer guard store
    s64(0x52A7550, c.rcx);
    c.rsp += 8;
}
// -- CRT init-once helper (called by lifted initializer 0x3275638) ------
static void shim_0327559C(CPUContext& c) {
    // 0x327559C: rcx = init-once state { qword cur; qword pad; qword init; }
    //   null            -> return -1
    //   cur == init     -> store __security_cookie into all three qwords
    //   always returns 0 otherwise
    uint64_t p = c.rcx;
    if (!p) { c.rax = (uint64_t)-1; c.rsp += 8; return; }
    if (l64(p) == l64(p + 0x10)) {
        uint64_t cookie = l64(kImageBase + 0x477B810);
        s64(p, cookie);
        s64(p + 8, cookie);
        s64(p + 0x10, cookie);
    }
    c.rax = 0;
    c.rsp += 8;
}
// -- CRT startup stubs called from 0x3244BA8 (_initterm/main path) ------
static void shim_03275804(CPUContext& c) {
    // mov dword [0x52A7548], ecx; ret
    s32(0x52A7548, (uint32_t)c.rcx);
    c.rsp += 8;
}
static void shim_00992020(CPUContext& c) {
    // mov eax, 0x4000; ret
    c.rax = 0x4000;
    c.rsp += 8;
}
static void shim_03244F44(CPUContext& c) {
    // lea rcx, [0x52A6990]; jmp qword ptr [0x3492210]  (KERNEL32!InitializeSListHead)
    c.rcx = 0x52A6990;  // bare-RVA convention
    dispatch_direct(c, l64(kImageBase + 0x3492210));
}
static void shim_03246478(CPUContext& c) {
    // xor eax,eax; cmp dword [0x477B820], eax; sete al; ret
    c.rax = (l32(kImageBase + 0x477B820) == 0) ? 1u : 0u;
    c.rsp += 8;
}
static void shim_03275864(CPUContext& c) {
    // r8 = __security_cookie; r9 = rcx; ror r9, (0x40 - (cookie & 0x3f)) & 63;
    // r9 ^= cookie; [0x52A7550] = r9; ret
    uint64_t cookie = l64(kImageBase + 0x477B810);
    uint64_t r9 = c.rcx;
    uint32_t sh = (uint32_t)((0x40u - (cookie & 0x3fu)) & 0x3fu);
    if (sh) r9 = (r9 >> sh) | (r9 << (64 - sh));
    r9 ^= cookie;
    c.r9 = r9;
    s64(0x52A7550, r9);
    c.rsp += 8;
}
static void shim_03244F38(CPUContext& c) { c.rcx = (c.rcx >> 16) | (c.rcx << 48); dispatch_direct(c, 0x0324503Cu); }
static void shim_03272F08(CPUContext& c) { c.rdx = c.rcx; c.r9 = 4; c.rcx = 0; c.r8 = 0; dispatch_direct(c, 0x03272E90u); }
static void shim_032757B4(CPUContext& c) {
    c.rdx = 0x38D91E0; c.rcx = 0x38D90F0;  // bare-RVA convention
    dispatch_direct(c, 0x03283944u);
}
static void shim_032757C8(CPUContext& c) {
    c.rdx = 0x38D91E0; c.rcx = 0x38D90F0;  // bare-RVA convention
    dispatch_direct(c, 0x032839C4u);
}
// -- _initterm_e missing initializers (from tables 0x34C7C80 / 0x38D90F0) --
static void shim_03275624(CPUContext& c) {
    // PE 0x3275624: lea rax, [rip+0x1506405] (-> 0x477BA30);
    //               mov [rip+0x2031f36], rax (-> 0x52A7568); mov al, 1; ret
    c.rax = 0x477BA30ull;  // bare-RVA convention (matches sub_0327E888)
    s64(0x52A7568, c.rax);
    c.al = 1;
    c.rsp += 8;
}
static void shim_0327BE9C(CPUContext& c) {
    // PE 0x327BE9C: and qword [rip+0x202bcbc], 0 (-> 0x52A7B60); mov al, 1; ret
    s64(0x52A7B60, 0);
    c.al = 1;
    c.rsp += 8;
}
static void shim_032756C0(CPUContext& c) {
    // xor ecx, ecx; jmp 0x324B9EC (tail-jump)
    dispatch_direct(c, 0x0324B9ECu);
}
static void shim_03280C38(CPUContext& c) {
    // lea rax,[0x477C2C0]; mov dword [0x52A7B88],0x7080;
    // mov [0x52A7B98],rax; xor eax,eax; mov dword [0x52A7B8C],1;
    // mov dword [0x52A7B90],0xFFFFF1F0; ret
    s32(0x52A7B88, 0x7080);
    s64(0x52A7B98, 0x477C2C0);
    c.rax = 0;                      // _initterm_e checks this return value
    s32(0x52A7B8C, 1);
    s32(0x52A7B90, 0xFFFFF1F0);
    c.rsp += 8;
}
static void shim_032557F0(CPUContext& c) {
    // __security_cookie / pointer guard store: mov [0x52A7168], rcx; ret
    s64(0x52A7168, c.rcx);
    c.rsp += 8;
}
static void shim_03272DC8(CPUContext& c) {
    // mov [0x52A73E8], rcx; ret
    s64(0x52A73E8, c.rcx);
    c.rsp += 8;
}
static void shim_03281A64(CPUContext& c) {
    // PE 0x3281A64: mov [0x52A7C78],rcx; mov [0x52A7C80],rcx;
    //               mov [0x52A7C88],rcx; mov [0x52A7C90],rcx; ret
    // These are the CRT signal-handler slots for SIGINT/SIGBREAK/SIGABRT/SIGTERM,
    // initialized to the encoded-null (= security cookie at 0x477B810). raise()
    // decodes them with ror64(slot ^ cookie, cookie & 63); a zero slot decodes to
    // ror64(cookie,32) = 0xF21764600000E596, which was the bogus dispatch target.
    s64(0x52A7C78, c.rcx);
    s64(0x52A7C80, c.rcx);
    s64(0x52A7C88, c.rcx);
    s64(0x52A7C90, c.rcx);
    c.rsp += 8;
}
static void shim_03272244(CPUContext& c) {
    uint64_t idx = (uint64_t)(int64_t)(int32_t)(uint32_t)c.rcx;
    c.rcx = 0x52A71B0 + idx * 40;          // bare-RVA convention
    uint64_t stub = l64(kImageBase + 0x34925C0);
    dispatch_direct(c, stub);
}
static void shim_03272298(CPUContext& c) {
    uint64_t idx = (uint64_t)(int64_t)(int32_t)(uint32_t)c.rcx;
    c.rcx = 0x52A71B0 + idx * 40;          // bare-RVA convention
    uint64_t stub = l64(kImageBase + 0x34925C8);
    dispatch_direct(c, stub);
}
static void shim_03256D5C(CPUContext& c) {
    // mov eax, ecx; lea rcx, [0x477B840]; imul rax, rax, 0x58; add rax, rcx; ret
    // Indexed accessor into the 0x58-byte record array at 0x477B840.
    c.rax = kImageBase + 0x477B840ull + (uint64_t)(uint32_t)c.ecx * 0x58ull;
    c.rsp += 8;
}
static void shim_032528D8(CPUContext& c) {
    // mov dword [rsp+0x10], 0; mov eax, [rsp+0x10]; jmp 0x3272F34 (free)
    s32(c.rsp + 0x10, 0);
    c.rax = 0;
    dispatch_direct(c, 0x03272F34u);
}
static void shim_03242918(CPUContext& c) {
    // PE 0x3242918: std::ios_base::Init::_Init_cnt / cout/cerr/clog ptr setup
    uint64_t r8 = 0x52A62E0ull;
    s64(0x52A6628, r8);
    uint64_t r10 = c.rcx;
    for (uint64_t slot : {0x52A6620ull, 0x52A6630ull, 0x52A6638ull}) {
        uint64_t p = l64(slot);
        if (p) {
            uint64_t vb = l64(p);
            int32_t off = (int32_t)l32(vb + 4);
            s64(p + (int64_t)off + 0x50, r8);
            r8 = l64(0x52A6628);
        }
    }
    c.rax = r10;
    c.rsp += 8;
}
struct AcRvaShim { uint32_t rva; void (*fn)(CPUContext&); };
static const AcRvaShim kRvaShims[] = {
    {0x0324BE40u, &shim_0324BE40},
    {0x0324BDB0u, &shim_0324BDB0},
    {0x03244441u, &shim_03244441},
    {0x03244452u, &shim_03244452},
    {0x032452A4u, &shim_032452A4},
    {0x032452B0u, &shim_032452B0},
    {0x0325CD04u, &shim_0325CD04},
    {0x0325CD14u, &shim_0325CD14},
    {0x0325CD24u, &shim_0325CD24},
    {0x0325CD74u, &shim_0325CD74},
    {0x0325CCFCu, &shim_0325CCFC},
    {0x0327582Cu, &shim_0327582C},
    {0x0327559Cu, &shim_0327559C},
    {0x03275804u, &shim_03275804},
    {0x00992020u, &shim_00992020},
    {0x03244F44u, &shim_03244F44},
    {0x03246478u, &shim_03246478},
    {0x03275864u, &shim_03275864},
    {0x0325E964u, &shim_0325E964},
    {0x03266CFCu, &shim_03266CFC},
    {0x0326D118u, &shim_0326D118},
    {0x03272F1Cu, &shim_03272F1C},
    {0x03275BE8u, &shim_03275BE8},
    {0x0327E4E4u, &shim_0327E4E4},
    {0x0327E6E8u, &shim_0327E6E8},
    {0x0327E748u, &shim_0327E748},
    {0x03244F38u, &shim_03244F38},
    {0x03272F08u, &shim_03272F08},
    {0x032757B4u, &shim_032757B4},
    {0x032757C8u, &shim_032757C8},
    {0x03275624u, &shim_03275624},
    {0x0327BE9Cu, &shim_0327BE9C},
    {0x032756C0u, &shim_032756C0},
    {0x03280C38u, &shim_03280C38},
    {0x032557F0u, &shim_032557F0},
    {0x03272DC8u, &shim_03272DC8},
    {0x03281A64u, &shim_03281A64},
    {0x03272244u, &shim_03272244},
    {0x03272298u, &shim_03272298},
    {0x03256D5Cu, &shim_03256D5C},
    {0x032528D8u, &shim_032528D8},
    {0x03242918u, &shim_03242918},
};

// Function-table overrides: lifted bodies with unlifted interior jump-table
// blocks or broken SSE store lifting are replaced by exact host implementations.
static void shim_03248C00_memset(CPUContext& c) {
    const uint64_t dst = c.rcx;
    const uint64_t size = c.r8;
    if (size) std::memset((void*)xlate(dst), (int)(uint8_t)c.rdx, (size_t)size);
    c.rax = dst;
    c.rdx = (uint8_t)c.rdx;
    c.r11 = dst;
    // The optimized CRT routine's callers also rely on its post-fill register
    // state (notably rcx advancing past the complete 16-byte blocks).
    if (size <= 0x10) {
        c.rcx = dst + size;
        c.r8 = size;
    } else {
        const uint64_t cur = size > 0x80 ? ((dst + 0x10) & ~0xFull) : dst;
        const uint64_t remaining = dst + size - cur;
        const uint64_t full_blocks = remaining & ~0xFull;
        c.rcx = cur + full_blocks;
        c.r8 = remaining - full_blocks;
        c.r9 = 0;
    }
    c.rsp += 8;
}
static bool eval_005D52C0(uint64_t info, uint32_t leaf) {
    uint32_t vendor = l32(info + 0x48);
    int32_t fam = (int32_t)l32(info + 0x40);
    int32_t mod = (int32_t)l32(info + 0x44);
    if (vendor == 0) {
        if (fam < 5 || (fam == 5 && mod < 6)) return false;
    } else if (vendor == 4) {
        if (fam < 5 || (fam == 5 && mod < 4)) return false;
        if (fam == 6 && mod < 5) return false;
    } else if (vendor == 6) {
        if (fam < 5 || (fam == 5 && mod < 8)) return false;
    } else if (vendor == 8) {
        if (fam < 5) return false;
    }
    uint32_t r9d = leaf & 0x7FFFFFFFu;
    CPUContext tmp{};
    ac_cpuid(tmp, 0x80000000u, 0);
    if (r9d == 5 && vendor == 1) return false;
    uint32_t max_ext = (uint32_t)tmp.rax & 0x7FFFFFFFu;
    return r9d <= max_ext;
}
static void override_005D52C0(CPUContext& c) {
    c.al = eval_005D52C0(c.rcx, (uint32_t)c.rdx) ? 1 : 0;
    c.rsp += 8;
}
static void override_005D5230(CPUContext& c) {
    uint64_t rdi = c.rcx;
    s64(rdi + 0x0C, 0xFFFFFFFFFFFFFFFFull);
    s32(rdi + 0x14, 0xFFFFFFFFu);
    if (eval_005D52C0(rdi, 0x80000005u)) {
        CPUContext tmp{};
        ac_cpuid(tmp, 0x80000005u, 0);
        s32(rdi + 0x0C, (uint32_t)(tmp.rcx >> 24));
    }
    if (eval_005D52C0(rdi, 0x80000006u)) {
        CPUContext tmp{};
        ac_cpuid(tmp, 0x80000006u, 0);
        s32(rdi + 0x10, ((uint32_t)(tmp.rcx >> 16)) << 10);
    }
    s32(rdi + 0x14, 0xFFFFFFFFu);
    c.al = (l32(rdi + 0x0C) != 0xFFFFFFFFu && l32(rdi + 0x10) != 0xFFFFFFFFu) ? 1 : 0;
    c.rsp += 8;
}
static void override_005D5540(CPUContext& c) {
    // PE 0x5D5540: CPUID leaf 2 cache-descriptor parser. With ac_cpuid(2)
    // returning eax=2, ebx=ecx=edx=0 (no descriptors), sets L1=-1, L3=-1, al=1.
    s32(c.rcx + 0x0C, 0xFFFFFFFFu);
    s32(c.rcx + 0x14, 0xFFFFFFFFu);
    c.al = 1;
    c.rsp += 8;
}
static void override_03242BB4(CPUContext& c) {
    // PE 0x3242BB4: snapshot current codepage, 0x200-byte ctype table, and locale name.
    uint64_t obj = c.rcx;
    push64(c, 0x3242BC2ull);
    ac_dispatch(c, 0x03272400u);
    s32(obj, (uint32_t)c.rax);
    c.rcx = 0x100;
    c.rdx = 2;
    push64(c, 0x3242BD3ull);
    ac_dispatch(c, 0x032722D4u);
    uint64_t tbl = c.rax;
    s64(obj + 8, tbl);
    push64(c, 0x3242BE1ull);
    ac_dispatch(c, 0x0327234Cu);
    if (tbl) {
        std::memcpy((void*)xlate(tbl), (const void*)xlate(c.rax), 0x200);
        s32(obj + 0x10, 1);
    } else {
        s32(obj + 0x10, 0);
        s64(obj + 8, c.rax);
    }
    push64(c, 0x3242C53ull);
    ac_dispatch(c, 0x03272430u);
    uint64_t s = l64(c.rax + 8);
    s64(obj + 0x18, s);
    if (s) {
        c.rcx = s;
        push64(c, 0x3242C65ull);
        ac_dispatch(c, 0x0327237Cu);
        s64(obj + 0x18, c.rax);
    }
    c.rax = obj;
    c.rsp += 8;
}
static void override_032484D0_memcpy(CPUContext& c) {
    uint64_t dst = c.rcx;
    if (c.r8) std::memmove((void*)xlate(dst), (const void*)xlate(c.rdx), (size_t)c.r8);
    c.rax = dst;    // memcpy/memmove returns dst
    c.rsp += 8;
}
static void override_03267000(CPUContext& c) {
    // PE 0x3267000 (__acrt_copy_locale_data): if (rdx && rcx && rcx != rdx),
    // copy 0x158 bytes, zero refcount at +0x10, and call 0x327E4E4(rcx).
    if (c.rdx && c.rcx && c.rcx != c.rdx) {
        std::memcpy((void*)xlate(c.rcx), (const void*)xlate(c.rdx), 0x158);
        s32(c.rcx + 0x10, 0);
        push64(c, 0x32670B9ull);
        ac_dispatch(c, 0x0327E4E4u);
    }
    c.rsp += 8;
}
static void override_0327E710(CPUContext& c) {
    // PE 0x327E710 (__acrt_locale_free_time): skip null or static .rdata sentinel
    // 0x38D91E0 (both bare RVA and full VA kImageBase + 0x38D91E0).
    uint64_t p = c.rcx;
    if (p && p != 0x38D91E0ull && p != kImageBase + 0x38D91E0ull && l32(p + 0x15C) == 0) {
        push64(c, 0x327E738ull);
        ac_dispatch(c, 0x0327E154u);
        c.rcx = p;
        push64(c, 0x327E740ull);
        ac_dispatch(c, 0x03272F34u);
    }
    c.rsp += 8;
}
// ------------------------------------------------------- split function 0x64BCB0
// 0x64BCB0 is a .pdata-split function: the first chunk (0x64BCB0-0x64BCE6)
// falls straight into the next chunk (0x64BCE6) — there is no branch at the
// boundary — and the success path of the second chunk falls into 0x64BD65.
// The lifter emits each chunk as an independent function and truncates those
// fall-throughs: sub_0064BCB0 returns without touching the out-slot and
// sub_0064BCE6 skips the destructor. The bodies below reproduce the machine
// code exactly. The entry of the lifted sub_0064BCB0 is redirected here at
// startup (install_entry_patches) because its only caller, sub_0063C7C0, uses
// a direct intra-TU call that dispatch overrides cannot see.
static void ov64_BD6F(CPUContext& c) {
    // 0x64BD6F: lea r11,[rsp+0xB0]; eax=2; rbp=[r11+0x20]; rsi=[r11+0x28];
    //           rsp=r11; pop rdi; ret
    uint64_t r11 = c.rsp + 0xB0;
    c.rax = 2;                        // normal completion (caller tests rax==-1)
    c.rbp = l64(r11 + 0x20);
    c.rsi = l64(r11 + 0x28);
    c.rsp = r11;
    c.rdi = pop64(c);
    c.rsp += 8;                       // emulate guest ret
}

static void ov64_BD65(CPUContext& c) {
    // 0x64BD65: lea rcx,[rsp+0x40]; call 0x63EEC0; fall into epilogue
    c.rcx = c.rsp + 0x40;
    push64(c, 0x64BD6Full);
    sub_0063EEC0(c);
    ov64_BD6F(c);
}

static void ov64_BCE6(CPUContext& c) {
    // 0x64BCE6-0x64BD65: allocate 0x30 bytes, install vtable 0x37E24E0, copy
    // two 16-byte fields into the new object, store it through *rsi, then run
    // chunk 0x64BD65 on the `test dil,1` success path.
    s64(c.rsp + 0xC8, c.rbx);
    push64(c, 0x64BCF3ull);
    sub_03244464(c);                  // operator new(ecx = 0x30)
    c.rbx = c.rax;
    if (c.rax == 0) {
        c.rbx = c.rdi;                // L_0064BD51: out-slot receives NULL
    } else {
        c.rax = l64(c.rbp + 8);
        if (c.rax != 0) {
            c.rdx = l64(c.rax + 0x28);
            if (c.rdx == 0) c.rdx = c.rax + 0x30;
        } else {
            c.rdx = 0x34C83B6ull;
        }
        c.rcx = c.rsp + 0x40;
        push64(c, 0x64BD24ull);
        sub_0063E0C0(c);
        s32(c.rbx + 8, 0);            // edi is still 0 here
        c.rcx = c.rsp + 0x20;
        s64(c.rbx, 0x37E24E0ull);     // vtable
        push64(c, 0x64BD3Bull);
        sub_03242BB4(c);
        c.rdi = 1;
        uint64_t a0 = l64(c.rax), a1 = l64(c.rax + 8);
        s64(c.rbx + 0x10, a0);
        s64(c.rbx + 0x18, a1);
        uint64_t b0 = l64(c.rax + 0x10), b1 = l64(c.rax + 0x18);
        s64(c.rbx + 0x20, b0);
        s64(c.rbx + 0x28, b1);
    }
    s64(c.rsi, c.rbx);                // *out = object (or NULL)
    c.rbx = l64(c.rsp + 0xC8);
    if (c.rdi & 1) ov64_BD65(c);      // test dil,1
    else           ov64_BD6F(c);
}

static void override_00805570(CPUContext& c) {
    // PE 0x805570: lifted body emits sps(c.rdi, _mm_loadu_ps((const float*)0)),
    // causing Clang -O2 to delete the zero/flag guards and unconditionally call 0x62D560.
    uint64_t rdi = c.rcx;
    uint64_t r14 = c.rdx;
    uint32_t ebp = c.r8d;
    uint32_t ebx = c.r9d;
    uint64_t rsi = l64(rdi);
    uint8_t arg6 = l8(c.rsp + 0x30ull);
    uint8_t arg9 = l8(c.rsp + 0x48ull);
    if (rsi != 0 && ((l32(rdi + 0xCull) >> 30) & 1u) != 0) {
        uint64_t saved_rsp = c.rsp;
        uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi;
        uint64_t saved_rdi = c.rdi, saved_r14 = c.r14;
        c.rsp -= 0x38ull;
        c.rcx = l64(0x47A6980ull);
        c.rdx = rsi;
        push64(c, 0x8055B7ull);
        ac_dispatch(c, 0x62D560ull);
        uint64_t tbl = l64(l64(0x47A6990ull));
        c.r8 = c.rax;
        c.rdx = rsi;
        c.rcx = tbl;
        c.r9 = l64(tbl);
        push64(c, 0x8055CEull);
        ac_dispatch(c, l64(c.r9 + 0x28ull));
        c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi;
        c.rdi = saved_rdi; c.r14 = saved_r14;
        c.rsp = saved_rsp;
    }
    uint32_t ecx = (uint32_t)(arg6 & 1u) | (uint32_t)(arg9 + arg9);
    ebx = ((ebx & 0x1FFFFFFFu) | 0xC0000000u) & 0x3FFFFFFFu;
    ecx = (ecx << 30) | ebx;
    c.xmm[0].u64[0] = r14;
    c.xmm[0].u32[2] = ebp;
    c.xmm[0].u32[3] = ecx;
    sdq(rdi, c.xmm[0].i);
    c.rsp += 8;
}

static void override_0064BCB0(CPUContext& c) {
    static bool logged = false;
    if (!logged) { logged = true; log_info("chunkfix-64bcb0", c.rcx, c.rdx); }
    // 0x64BCB0-0x64BCE3, then the fall-through into 0x64BCE6
    s64(c.rsp + 0x18, c.rbp);
    s64(c.rsp + 0x20, c.rsi);
    push64(c, c.rdi);
    c.rsp -= 0xB0;
    c.rdi = 0;                        // xor edi,edi
    c.rbp = c.rdx;
    s32(c.rsp + 0xC0, 0);
    c.rsi = c.rcx;
    if (c.rcx == 0 || l64(c.rcx) != 0) { ov64_BD6F(c); return; }
    c.rcx = 0x30;                     // lea ecx,[rdi+0x30]
    ov64_BCE6(c);
}

static void override_0064BCE6(CPUContext& c) { ov64_BCE6(c); }
static void override_0064BD65(CPUContext& c) { ov64_BD65(c); }
static void override_0064BD6F(CPUContext& c) { ov64_BD6F(c); }

// 0x5D4540 is another .pdata-split chain (0x5D4540-0x5D457C, 0x5D457C-0x5D45A2,
// shared epilogue 0x5D45A2-0x5D45B0): Scimitar's recursive spinlock Enter().
// Chunk 0x5D4540 is truncated after the `je 0x5D45A2` owner fast path - the
// not-owner fall-through into 0x5D457C is dropped, so the frame is never
// unwound (leaks 0x30 bytes and lets sub_005D6B30 restore rbx from the wrong
// slot). sub_005D6B30 calls it directly, so the entry also needs the
// link-time wrapper below in addition to kRvaOverrides.
static void ov5d_45A2(CPUContext& c) {
    // 0x5D45A2-0x5D45AF: inc [rbx+8]; mov rbx,[rsp+0x38]; add rsp,0x20;
    //                    pop rdi; ret
    s32(c.rbx + 8, incv(c, l32(c.rbx + 8), 4));
    c.rbx = l64(c.rsp + 0x38);
    c.rsp += 0x20;
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void ov5d_457C(CPUContext& c) {
    // 0x5D457C-0x5D45A1: spin until the lock word is 0, then publish the
    // owner thread id and fall through into the shared epilogue.
    s64(c.rsp + 0x30, c.rsi);
    c.rsi = 1;
    for (;;) {
        uint32_t cur = l32(c.rbx);
        c.rax = cur;
        if (cur == 0) {
            uint32_t old = atomic_cmpxchg<uint32_t>(c, c.rbx, 0u, (uint32_t)c.esi, 4);
            c.rax = old;
            if (old == 0) break;
        }
        push64(c, 0x5D4598ull);
        ac_dispatch(c, l64(0x3492620ull)); // SwitchToThread
    }
    c.rsi = l64(c.rsp + 0x30);
    s32(c.rbx + 4, (uint32_t)c.edi);
    ov5d_45A2(c);
}

static void override_005D4540(CPUContext& c) {
    // 0x5D4540-0x5D457B: recursive spinlock enter; the not-owner path falls
    // through to 0x5D457C.
    s64(c.rsp + 0x10, c.rbx);
    push64(c, c.rdi);
    c.rsp -= 0x20;
    uint32_t tls_idx = l32(0x52A6934ull);
    c.rdx = tls_idx;
    c.rbx = c.rcx;
    uint64_t tls_arr = l64(c.gs_base + 0x58ull);
    c.rax = tls_arr;
    c.rcx = 0x10ull;
    uint64_t tid_slot = l64(tls_arr + (uint64_t)tls_idx * 8ull) + 0x10ull;
    c.rdi = tid_slot;
    if (l32(tid_slot) == 0xFFFFFFFFu) {
        push64(c, 0x5D4573ull);
        ac_dispatch(c, l64(0x3492630ull)); // GetCurrentThreadId
        s32(tid_slot, (uint32_t)c.eax);
    }
    uint32_t tid = l32(tid_slot);
    c.rdi = tid;
    if (l32(c.rbx + 4) == tid) {
        ov5d_45A2(c);
        return;
    }
    ov5d_457C(c);
}

// 0xA88BA0: find-or-insert in the 0x108-byte slot table at 0x4926640.
// The lifted body emitted its update/append paths as
// `sps(..., _mm_loadu_ps((const float*)0))`; -O1 treats that NULL load as UB
// and deleted both exits, folding the scan into a pure increment loop (the
// split2 stall).  Reimplemented from PE 0xA88BA0-0xA88C4E: rcx = table base,
// r8 = key, rdx = &slot index.  A slot holds at most 16 16-byte entries.
static void override_00A88BA0(CPUContext& c) {
    s64(c.rsp + 0x10, c.rbx);
    push64(c, c.rdi);
    c.rsp -= 0x30;
    uint32_t idx = (uint32_t)l16(c.rdx);
    c.rbx = c.r8;
    c.rdi = c.rdx;
    uint64_t slot = c.rcx + 0xA018ull + (uint64_t)idx * 0x108ull;
    uint32_t count = l32(slot);
    if (count > 16u) {
        log_info("a88ba0-bad", ((uint64_t)idx << 32) | count, slot);
        count = 0;
    }
    uint64_t begin = slot + 8ull;
    uint64_t end = begin + (uint64_t)count * 0x10ull;
    c.r10 = count;
    c.r8 = slot;
    c.r11 = begin;
    uint64_t p = begin;
    c.rax = p;
    c.rcx = end;
    while (p != end && l64(p) != c.rbx) p += 0x10ull;
    c.rax = p;
    s64(c.rsp + 0x20, c.rbx);
    s32(c.rsp + 0x28, (uint32_t)c.r9d);
    c.xmm[0].f = _mm_loadu_ps((const float*)(c.rsp + 0x20ull));
    if (p != end) {
        sps(p, c.xmm[0].f);              // 0xA88C0F: update matched entry
    } else {
        s32(slot, count + 1);            // 0xA88C03: append at end
        sps(end, c.xmm[0].f);            // 0xA88C0A
    }
    // 0xA88C12: notify with (begin, end, count, &flag), then publish the index.
    c.rdx = slot + 8ull;
    c.rax = 0;
    s8(c.rsp + 0x40, 0);
    c.r9 = c.rsp + 0x40;
    c.rax = l32(slot);
    c.rcx = c.r11;
    c.rax = shlv(c, c.rax, 0x4ull, 8);
    c.rdx = addv(c, c.rdx, c.rax, 8);
    c.r8 = c.rdx;
    c.r8 = subv(c, c.r8, c.r11, 8);
    c.r8 = sarv(c, c.r8, 0x4ull, 8);
    push64(c, 0xA88C3Dull);
    ::sub_00A62CC0(c);
    c.rax = (uint32_t)l16(c.rdi);
    s16(c.rbx + 0x38ull, (uint16_t)c.ax);
    c.rbx = l64(c.rsp + 0x48ull);
    c.rsp += 0x30;
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_02E1CC50(CPUContext& c) {
    // PE 0x02E1CC50..0x02E1CD6E is .pdata-split across 7 chunks, causing lifted
    // sub_02E1CC50 to subtract 0x1050 from c.rsp and return early without
    // restoring stack/registers, corrupting caller _initterm's rbx to 0 (-> 8).
    uint64_t r15_in = c.rcx;
    uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi;
    uint64_t sv_rdi = c.rdi, sv_r14 = c.r14, sv_r15 = c.r15;
    uint64_t sv_rsp = c.rsp;
    c.rsp -= 0x1050ull;
    c.rcx = c.rsp + 0x20ull;
    push64(c, 0x2E1CC7Dull);
    ac_dispatch(c, l64(0x3492688ull)); // GetSystemInfo
    uint32_t edi = l32(c.rsp + 0x40ull);
    uint32_t ebp = 1;
    c.rcx = 0x34C9AE8ull;
    push64(c, 0x2E1CC8Eull);
    ac_dispatch(c, l64(0x34926C0ull)); // LoadLibraryA
    uint64_t r14 = c.rax;
    if (r14 != 0) {
        c.rdx = 0x384E440ull;
        c.rcx = r14;
        push64(c, 0x2E1CCB2ull);
        ac_dispatch(c, l64(0x34926B8ull)); // GetProcAddress
        uint64_t rsi = c.rax;
        if (rsi != 0) {
            uint32_t ebx = 0;
            s32(c.rsp + 0x1070ull, 0);
            c.rdx = c.rsp + 0x1070ull;
            c.rcx = 0;
            push64(c, 0x2E1CCDBull);
            ac_dispatch(c, rsi);
            uint32_t len = l32(c.rsp + 0x1070ull);
            if (len <= 0x1000u) {
                c.rdx = c.rsp + 0x1070ull;
                c.rcx = c.rsp + 0x50ull;
                push64(c, 0x2E1CCF7ull);
                ac_dispatch(c, rsi);
                len = l32(c.rsp + 0x1070ull);
                if (len != 0) {
                    uint32_t cnt = ((len - 1u) >> 5) + 1u;
                    uint64_t p = c.rsp + 0x58ull;
                    do {
                        if (l32(p) == 0) ++ebx;
                        p += 0x20ull;
                    } while (--cnt != 0);
                }
                if (ebx != 0) {
                    ebp = (uint32_t)((int32_t)edi / (int32_t)ebx);
                    edi = ebx;
                }
            }
        }
        c.rcx = r14;
        push64(c, 0x2E1CD41ull);
        ac_dispatch(c, l64(0x34926A8ull)); // FreeLibrary
    }
    if (r15_in) s32(r15_in, ebp);
    int32_t out = (int32_t)edi < 0x20 ? (int32_t)edi : 0x20;
    c.rax = (uint32_t)out;
    c.rbx = sv_rbx; c.rbp = sv_rbp; c.rsi = sv_rsi;
    c.rdi = sv_rdi; c.r14 = sv_r14; c.r15 = sv_r15;
    c.rsp = sv_rsp + 8;
}

static void override_008A4D20(CPUContext& c) {
    // PE 0x008A4D20..0x008A5025 is .pdata-split (0x8A4D20 / 0x8A4D65 / 0x8A4F99):
    // lifted sub_008A4D20 pushes rdi then drops fallthrough when len >= 0x20,
    // returning without popping rdi or ret (+8), shifting rsp by -16 and leaving rdi=0x47B0D80.
    uint32_t crc = ~(uint32_t)c.ecx;
    uint64_t len = c.r8;
    if (len) {
        const uint8_t* buf = (const uint8_t*)xlate(c.rdx);
        const uint32_t* tbl = (const uint32_t*)xlate(0x047B0D80ull);
        for (uint64_t k = 0; k < len; ++k)
            crc = tbl[buf[k] ^ (crc & 0xFFu)] ^ (crc >> 8);
    }
    c.rax = (uint32_t)(~crc);
    c.rsp += 8;
}

static void override_00850CB0(CPUContext& c) {
    // PE 0x00850CB0..0x00850E74 is .pdata-split (0x850CB0 / 0x850D10 / 0x850E68):
    // lifted sub_00850CB0 and sub_00850D10 drop linear fallthroughs to the next chunk,
    // returning with rsp shifted -0x78 when inserting a new key ("workingdir").
    push64(c, c.rbp);
    push64(c, c.rsi);
    push64(c, c.r14);
    c.rsp = subv(c, c.rsp, 0x60ull, 8);
    c.rsi = c.rdx;
    c.rbp = c.rcx;
    push64(c, 0x850CC4ull);
    ::sub_00873700(c);
    c.rdx = l64(c.rbp + 0x8ull);
    s32(c.rsp + 0x30ull, (uint32_t)c.eax);
    c.r9 = c.rdx;
    c.r8 = l64(c.rdx + 0x8ull);
    subv(c, l8(c.r8 + 0x19ull), 0x0ull, 1);
    if (!cond(c.flags, 5)) {
        for (;;) {
            subv(c, l32(c.r8 + 0x20ull), c.eax, 4);
            if (cond(c.flags, 3)) {
                c.r9 = c.r8;
                c.r8 = l64(c.r8);
            } else {
                c.r8 = l64(c.r8 + 0x10ull);
            }
            subv(c, l8(c.r8 + 0x19ull), 0x0ull, 1);
            if (!cond(c.flags, 4)) break;
        }
    }
    bool not_found = false;
    subv(c, c.r9, c.rdx, 8);
    if (cond(c.flags, 4)) {
        not_found = true;
    } else {
        subv(c, c.eax, l32(c.r9 + 0x20ull), 4);
        if (!cond(c.flags, 3)) not_found = true;
    }
    const uint64_t frame_rsp = c.rsp;
    if (not_found) {
        c.r9 = c.rdx;
        ::sub_00850D10(c);
    }
    if (c.rsp == frame_rsp) {
        ::sub_00850E68(c);
    }
}

static void override_00874B70(CPUContext& c) {
    // PE 0x00874B70..0x00874CA0 is .pdata-split (0x874B70 / 0x874B8F / 0x874C97):
    // lifted sub_00874B70 and sub_00874B8F drop linear fallthroughs to the next chunk.
    c.rax = c.rsp;
    s64(c.rax + 0x18ull, c.r8);
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x420ull, 8);
    s64(c.rcx, c.rdx);
    c.rdi = c.rcx;
    const uint64_t frame_rsp = c.rsp;
    subv(c, l8(c.r8), 0x0ull, 1);
    if (!cond(c.flags, 4)) {
        ::sub_00874B8F(c);
    }
    if (c.rsp == frame_rsp) {
        ::sub_00874C97(c);
    }
}

static void override_00875BF0(CPUContext& c) {
    // PE 0x00875BF0..0x00875D28 is .pdata-split (0x875BF0 / 0x875C62 / 0x875CE9):
    // lifted sub_00875BF0 and sub_00875C62 drop linear fallthroughs to the next chunk.
    s64(c.rsp + 0x10ull, c.rbx);
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x420ull, 8);
    c.rax = l64(c.rdx);
    c.rdi = c.r8;
    c.rbx = c.rdx;
    subv(c, l8(c.rax), 0x0ull, 1);
    if (!cond(c.flags, 4)) {
        for (;;) {
            c.rax = l64(c.rdx);
            subv(c, l8(c.rax), 0x20ull, 1);
            if (cond(c.flags, 5)) break;
            c.rax = incv(c, c.rax, 8);
            s64(c.rdx, c.rax);
            subv(c, l8(c.rax), 0x0ull, 1);
            if (!cond(c.flags, 5)) break;
        }
    }
    c.rcx = l64(c.rdx);
    c.rax = (uint32_t)(uint8_t)l8(0x3C0FFD1ull);
    subv(c, l8(c.rcx), c.al, 1);
    if (cond(c.flags, 5)) {
        // Jump to 0x00875D17 epilogue
        c.rbx = l64(c.rsp + 0x438ull);
        c.rsp = addv(c, c.rsp, 0x420ull, 8);
        c.rdi = pop64(c);
        c.rsp += 8;
        return;
    }
    c.rax = c.rcx + 0x1ull;
    c.r9 = 0ull;
    s64(c.rdx, c.rax);
    subv(c, l8(c.rax), c.r9b, 1);
    if (!cond(c.flags, 4)) {
        for (;;) {
            subv(c, l8(c.rax), 0x20ull, 1);
            if (cond(c.flags, 5)) break;
            c.rax = incv(c, c.rax, 8);
            s64(c.rdx, c.rax);
            subv(c, l8(c.rax), c.r9b, 1);
            if (!cond(c.flags, 5)) break;
        }
    }
    c.rdx = l64(c.rdx);
    c.rcx = (uint32_t)(uint8_t)l8(c.rdx);
    const uint64_t frame_rsp = c.rsp;
    andv(c, c.cl, c.cl, 1);
    if (!cond(c.flags, 4)) {
        ::sub_00875C62(c);
    }
    if (c.rsp == frame_rsp) {
        ::sub_00875CE9(c);
    }
}

static void override_0088F430(CPUContext& c) {
    // PE 0x0088F430..0x0088F7F4 is .pdata-split (0x88F430 / 0x88F445 / 0x88F7E7):
    // lifted sub_0088F430 and sub_0088F445 drop fallthroughs to the next chunk.
    s64(c.rsp + 0x18ull, c.r8);
    push64(c, c.r14);
    push64(c, c.r15);
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    subv(c, l8(c.r8 + 0x19ull), 0x0ull, 1);
    c.r15 = c.rdx;
    uint64_t frame_rsp = c.rsp;
    ::sub_0088F445(c);
    if (c.rsp == frame_rsp) {
        ::sub_0088F7E7(c);
    }
}

static void override_008A4970(CPUContext& c) {
    // PE 0x008A4970..0x008A4A87 is .pdata-split (0x8A4970 / 0x8A499D / 0x8A4A19 / 0x8A4A3B):
    // lifted sub_008A4970 drops fallthrough into 0x8A499D, skipping wstring growth and
    // corrupting SSO buffers (e.g. L"localization.lang" overwriting _Myres).
    s64(c.rsp + 0x18ull, c.rbx);
    s64(c.rsp + 0x20ull, c.rbp);
    push64(c, c.r14);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    c.r14 = (uint32_t)(uint16_t)c.r8w;
    c.rbp = c.rdx;
    c.r8 = l64(c.rcx + 0x10ull);
    c.rbx = c.rcx;
    c.rax = notv(c.r8, 8);
    subv(c, c.rax, c.rdx, 8);
    if (cond(c.flags, 6)) {
        ac_dispatch(c, 0x8A4A6Dull);
        return;
    }
    uint64_t frame_rsp = c.rsp;
    ::sub_008A499D(c);
    if (c.rsp == frame_rsp) {
        ::sub_008A4A19(c);
    }
    if (c.rsp == frame_rsp) {
        ::sub_008A4A3B(c);
    }
}

static void override_00866350(CPUContext& c) {
    // PE 0x00866350..0x008665AF is .pdata-split (0x866350 / 0x8663C0 / 0x8663FD / 0x8664E1 / 0x866591):
    // jmp 0x866416 at 0x8663B1 jumps into the middle of chunk 0x8663FD..0x8664E1,
    // which leaf_dispatch rejects on call 0x3244678.
    push64(c, c.rbp);
    push64(c, c.rsi);
    push64(c, c.rdi);
    c.rbp = c.rsp - 0x47ull;
    c.rsp = subv(c, c.rsp, 0xB0ull, 8);
    uint32_t edi = 0;
    uint32_t esi = (uint32_t)c.edx;
    uint32_t r8d = (uint32_t)c.r8d;
    for (uint32_t ecx = 0; ecx < 0x18u; ++ecx) {
        if (esi & (1u << ecx)) {
            edi = ecx;
            break;
        }
    }
    if ((esi >> (r8d & 31u)) & 1u) {
        edi = r8d;
    }
    uint64_t tls_ptr = l64(c.gs_base + 0x58ull);
    uint32_t tls_idx = l32(0x052A6934ull);
    uint64_t tls_blk = l64(tls_ptr + (uint64_t)tls_idx * 8ull);
    int32_t tls_epoch = (int32_t)l32(tls_blk + 0x144ull);
    if ((int32_t)l32(0x047B0D20ull) > tls_epoch) {
        c.rcx = 0x047B0D20ull;
        push64(c, 0x00866422ull);
        ::sub_03244678(c);
        if ((int32_t)l32(0x047B0D20ull) == -1) {
            s64(c.rsp + 0xD0ull, c.rbx);
            int32_t ebx = (int32_t)l32(0x03C12BE0ull);
            if (ebx >= 0x18) {
                s64(c.rsp + 0x20ull, c.rbp + 0x7Full);
                c.r9 = 0x20219u;
                c.r8 = 0u;
                c.rdx = 0x034F7970ull;
                c.rcx = 0xFFFFFFFF80000002ull;
                push64(c, 0x00866468ull);
                ac_dispatch(c, l64(0x03492060ull)); // RegOpenKeyExW
                if ((int32_t)c.eax != 0) {
                    s32(0x03C12BE0ull, 0u);
                    ebx = 0;
                } else {
                    s32(c.rbp + 0x6Full, 0x40u);
                    for (int off = -0x39; off <= -1; off += 8) {
                        s64((uint64_t)((int64_t)c.rbp + off), 0ull);
                    }
                    s64(c.rsp + 0x28ull, c.rbp + 0x6Full);
                    s64(c.rsp + 0x20ull, c.rbp - 0x39ull);
                    c.r9 = 0u;
                    c.r8 = 0u;
                    c.rdx = 0x034EED00ull;
                    c.rcx = l64(c.rbp + 0x7Full);
                    push64(c, 0x008664CFull);
                    ac_dispatch(c, l64(0x03492058ull)); // RegQueryValueExW
                    uint32_t qret = (uint32_t)c.eax;
                    c.rcx = l64(c.rbp + 0x7Full);
                    push64(c, 0x008664DBull);
                    ac_dispatch(c, l64(0x03492050ull)); // RegCloseKey
                    if (qret != 0u) {
                        s32(0x03C12BE0ull, 0u);
                        ebx = 0;
                    } else {
                        for (int off = 0x07; off <= 0x3F; off += 8) {
                            s64(c.rbp + (uint64_t)off, 0ull);
                        }
                        bool matched = false;
                        for (int32_t i = 0; i < 0x18; ++i) {
                            int64_t stride = (int64_t)i * 24;
                            s64(c.rsp + 0x20ull, 0x03C12BF0ull + (uint64_t)(stride + 0xF));
                            c.r9 = 0x03C12BF0ull + (uint64_t)(stride + 0xC);
                            c.r8 = 0x034F7998ull;
                            c.rdx = 0x40u;
                            c.rcx = c.rbp + 0x07ull;
                            push64(c, 0x00866541ull);
                            ac_dispatch(c, 0x0063BEC0ull);
                            const char* s1 = (const char*)xlate(c.rbp + 0x07ull);
                            const char* s2 = (const char*)xlate(c.rbp - 0x39ull);
                            if (std::strcmp(s1, s2) == 0) {
                                ebx = i;
                                s32(0x03C12BE0ull, (uint32_t)ebx);
                                matched = true;
                                break;
                            }
                        }
                        if (!matched) {
                            const char* s2 = (const char*)xlate(c.rbp - 0x39ull);
                            const char* s3 = (const char*)xlate(0x034F79A0ull);
                            if (std::memcmp(s2, s3, 6) == 0) {
                                ebx = 0x13;
                            } else {
                                s32(0x03C12BE0ull, 0u);
                                ebx = 0;
                            }
                        }
                    }
                }
            }
            s32(0x047B0D1Cull, (uint32_t)ebx);
            c.rcx = 0x047B0D20ull;
            push64(c, 0x008665A3ull);
            ::sub_03244618(c);
            c.rbx = l64(c.rsp + 0xD0ull);
        }
    }
    uint32_t fb = l32(0x047B0D1Cull);
    if ((esi >> (fb & 31u)) & 1u) {
        edi = fb;
    }
    c.rax = edi;
    c.rsp = addv(c, c.rsp, 0xB0ull, 8);
    c.rdi = pop64(c);
    c.rsi = pop64(c);
    c.rbp = pop64(c);
    c.rsp += 8;
}

static void override_00898E00(CPUContext& c) {
    // PE 0x00898E00..0x00898EE3 is .pdata-split (0x898E00 / 0x898E16 / 0x898ECF / 0x898EDE).
    c.rsp = subv(c, c.rsp, 0x38ull, 8);
    uint32_t eax = l32(0x3C15C84ull);
    if (eax != 0xFFFFFFFFu) {
        c.rax = eax;
        c.rsp += 0x38ull + 8;
        return;
    }
    s64(c.rsp + 0x30ull, c.rbx);
    s64(c.rsp + 0x20ull, 0ull);
    s64(c.rsp + 0x28ull, 0ull);
    c.rdx = 0x034F8EB0ull;
    c.rcx = 0x03C146C0ull;
    push64(c, 0x00898E34ull);
    ac_dispatch(c, 0x032497ACull);
    c.rbx = c.rax;
    if (c.rax != 0) {
        c.rbx += 8ull;
        c.rdx = 0x034C9B20ull;
        c.rcx = c.rbx;
        push64(c, 0x00898E53ull);
        ac_dispatch(c, 0x032497ACull);
        if (c.rax != 0) {
            uint64_t len = c.rax - c.rbx;
            c.rcx = c.rsp + 0x20ull;
            c.r9 = len;
            c.r8 = c.rbx;
            c.rdx = 0x10ull;
            push64(c, 0x00898E70ull);
            ac_dispatch(c, 0x03252C14ull);
            uint32_t ecx = 0;
            uint64_t p = c.rsp + 0x20ull;
            s32(0x3C15C84ull, 0u);
            while (l8(p) == 0x20) ++p;
            uint8_t ch = l8(p);
            const uint8_t* ctype = (const uint8_t*)xlate(0x034C7F90ull);
            if (ctype[ch] & 2) {
                for (;;) {
                    uint32_t edx = ecx * 5u;
                    int32_t dig = (int8_t)ch;
                    ecx = (uint32_t)(dig + (int32_t)(edx * 2u) - 0x30);
                    ++p;
                    ch = l8(p);
                    if (!(ctype[ch] & 2)) break;
                }
                c.rbx = l64(c.rsp + 0x30ull);
                c.rax = ecx;
                s32(0x3C15C84ull, ecx);
                c.rsp += 0x38ull + 8;
                return;
            }
            c.rbx = l64(c.rsp + 0x30ull);
            c.rax = ecx;
            c.rsp += 0x38ull + 8;
            return;
        }
    }
    s32(0x3C15C84ull, 0u);
    c.rbx = l64(c.rsp + 0x30ull);
    c.rax = 0ull;
    c.rsp += 0x38ull + 8;
}

static void override_01366290(CPUContext& c) {
    // PE 0x01366290..0x0136635B is .pdata-split (0x1366290 / 0x13662B2 / 0x1366344).
    c.rsp = subv(c, c.rsp, 0x48ull, 8);
    const uint64_t frame_rsp = c.rsp;
    c.rcx = l64(0x4B9C598ull);
    if (!c.rcx) {
        c.r8 = l64(0x47F3B80ull);
        c.rdx = 8ull;
        c.rcx = 8ull;
        ::sub_013662B2(c);
    }
    if (c.rsp == frame_rsp) {
        ::sub_01366344(c);
    }
}

static void override_01480E80(CPUContext& c) {
    // PE 0x01480E80..0x01480F12 is .pdata-split (0x1480E80 / 0x1480EE9 / 0x1480F0C).
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    c.rax = l64(0x426A1C0ull);
    c.rdi = (uint32_t)c.ecx;
    andv(c, c.ecx, c.ecx, 4);
    bool picked = false;
    if (!cond(c.flags, 4)) {
        btv(c, c.eax, (unsigned)c.ecx, 4);
        c.dl = cond(c.flags, 2) ? 1 : 0;
        if (c.dl) picked = true;
    }
    if (!picked) {
        c.rdi = (uint32_t)l32(0x426A1C4ull);
        if (c.edi != 0) {
            btv(c, c.eax, (unsigned)c.edi, 4);
            c.al = cond(c.flags, 2) ? 1 : 0;
            if (c.al) picked = true;
        }
        if (!picked) c.rdi = 1u;
    }
    c.rcx = (uint32_t)c.edi;
    push64(c, 0x1480EBDull);
    ac_dispatch(c, 0x887D80ull);
    const uint64_t frame_rsp = c.rsp;
    c.rcx = l64(0x4BA2C18ull);
    if (c.rcx != 0 && l8(c.rcx + 0x114ull) == 0) {
        c.r9 = 0u;
        c.r8 = (uint32_t)c.edi;
        c.rdx = 0u;
        push64(c, 0x1480EDFull);
        ac_dispatch(c, 0x0147BCF0ull);
        if (l64(0x4BA97B0ull) != 0) {
            ::sub_01480EE9(c);
        }
    }
    if (c.rsp == frame_rsp) {
        ::sub_01480F0C(c);
    }
}

static void override_01480D30(CPUContext& c) {
    // PE 0x01480D30..0x01480E18 is .pdata-split (0x1480D30 / 0x1480D45 / 0x1480E0C).
    push64(c, c.rbx);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    c.rbx = (uint32_t)c.ecx;
    push64(c, 0x1480D3Dull);
    ::sub_014740F0(c);
    const uint64_t frame_rsp = c.rsp;
    if ((c.al & 0xFFu) == 0) {
        ::sub_01480D45(c);
    }
    if (c.rsp == frame_rsp) {
        ::sub_01480E0C(c);
    }
}

static void override_00866800(CPUContext& c) {
    // PE 0x00866800..0x008669D8 is .pdata-split (0x866800 / 0x866869 / 0x8668E3 / 0x8669CF).
    push64(c, c.rbp);
    c.rbp = c.rsp - 0x57ull;
    c.rsp = subv(c, c.rsp, 0xB0ull, 8);
    int32_t cached = (int32_t)l32(0x3C12BE0ull);
    if (cached < 0x18) {
        c.rax = (uint32_t)cached;
        ::sub_008669CF(c);
        return;
    }
    c.r9 = 0x20219u;
    c.r8 = 0u;
    s64(c.rsp + 0x20ull, c.rbp + 0x6Full);
    c.rdx = 0x034F7970ull;
    c.rcx = 0xFFFFFFFF80000002ull;
    push64(c, 0x00866843ull);
    ac_dispatch(c, l64(0x3492060ull));
    if ((int32_t)c.eax != 0) {
        s32(0x3C12BE0ull, 0u);
        c.rax = 0u;
        c.rsp = addv(c, c.rsp, 0xB0ull, 8);
        c.rbp = pop64(c);
        c.rsp += 8;
        return;
    }
    c.rcx = l64(c.rbp + 0x6Full);
    c.rdx = 0x034EED00ull;
    c.rax = 0u;
    ::sub_00866869(c);
}

static void override_01470FA0(CPUContext& c) {
    // PE 0x01470FA0..0x01471A3F is .pdata-split (0x1470FA0 / 0x1470FC0 / 0x1470FEB / 0x1471860 / 0x1471A36).
    c.r11 = c.rsp;
    push64(c, c.rbp);
    c.rbp = c.r11 - 0x98ull;
    c.rsp = subv(c, c.rsp, 0x190ull, 8);
    const uint64_t frame_rsp = c.rsp;
    c.rax = (uint32_t)l32(0x4BA47E8ull);
    if ((uint32_t)c.eax == 0) {
        ::sub_01470FC0(c);
        if (c.rsp != frame_rsp) return; // took 0x1471A0E -> ret or stitched chain
        ::sub_01470FEB(c);
        if (c.rsp != frame_rsp) return;
        ::sub_01471860(c);
        if (c.rsp != frame_rsp) return;
    }
    ::sub_01471A36(c);
}

static void override_0147BCF0(CPUContext& c) {
    // PE 0x0147BCF0..0x0147BEB4 is .pdata-split (0x147BCF0 / 0x147BCFF / 0x147BD9B / 0x147BE7C / 0x147BEA2).
    c.rax = c.rsp;
    s8(c.rax + 0x20ull, c.r9b);
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x80ull, 8);
    uint64_t frame_rsp = c.rsp;
    // sub_0147BCFF
    s64(c.rax + 0x10ull, c.rbx);
    c.rdi = c.rcx + 0xE8ull;
    s64(c.rax - 0x10ull, c.rbp);
    c.rbp = c.rcx;
    s64(c.rax - 0x18ull, c.rsi);
    s64(c.rax - 0x20ull, c.r12);
    c.r12 = (uint32_t)c.r8d;
    s64(c.rax - 0x28ull, c.r13);
    s64(c.rax - 0x38ull, c.r15);
    c.r13 = (uint32_t)c.edx;
    s64(c.rsp + 0x40ull, c.rdi);
    if (c.rdi != 0) {
        ac_rdtsc(c);
        c.rdx = shlv(c, c.rdx, 0x20ull, 8);
        c.rcx = c.rdi;
        c.rax = orv(c, c.rax, c.rdx, 8);
        c.rbx = c.rax;
        push64(c, 0x147BD45ull);
        ac_dispatch(c, 0x5D45B0ull);
        ac_rdtsc(c);
        c.rdx = shlv(c, c.rdx, 0x20ull, 8);
        c.rcx = 0x3BEF1A8ull;
        c.rax = orv(c, c.rax, c.rdx, 8);
        c.rdx = c.rbx;
        c.r8 = c.rax;
        push64(c, 0x147BD60ull);
        ::sub_00D59590(c);
    }
    c.r15 = (uint32_t)l32(c.rbp + 0x20ull);
    c.rsi = l64(c.rbp + 0x18ull);
    c.r15 = (uint32_t)shrv(c, c.r15d, 0x11ull, 4);
    c.r15 = (uint32_t)shlv(c, c.r15d, 0x3ull, 4);
    c.r15 = addv(c, c.r15, c.rsi, 8);
    if (c.rsi != c.r15) {
        c.rdi = (uint32_t)(uint8_t)l8(c.rsp + 0xA8ull);
        c.rcx = (c.r13 * 8ull) + 0x18ull;
        s64(c.rsp + 0x90ull, c.rcx);
        c.rdx = 0x47B05A0ull;
        ::sub_0147BD9B(c);
    }
    if (c.rsp == frame_rsp) {
        ::sub_0147BE7C(c);
    }
    if (c.rsp == frame_rsp) {
        ::sub_0147BEA2(c);
    }
}

static void override_015203D0(CPUContext& c) {
    // PE 0x015203D0..0x0152057B is .pdata-split (0x15203D0 / 0x15204DD / 0x15204EE / 0x1520527 / 0x152056D).
    s64(c.rsp + 0x18ull, c.rbp);
    push64(c, c.rsi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    s32(c.rcx + 0x98ull, (uint32_t)c.edx);
    c.r10 = (uint32_t)c.edx;
    s32(c.rcx + 0x9Cull, (uint32_t)c.r8d);
    c.rsi = c.rcx;
    c.r11 = (uint32_t)l32(c.rcx + 0x24ull);
    c.rbp = (uint32_t)c.edx;
    c.r9 = l64(c.rcx + 0x1Cull);
    c.r11 = (uint32_t)shrv(c, c.r11d, 0x11ull, 4);
    c.r11 = (uint32_t)shlv(c, c.r11d, 0x3ull, 4);
    c.r11 = addv(c, c.r11, c.r9, 8);
    if (c.r9 != c.r11) {
        do {
            c.rax = l64(c.r9);
            c.rdx = l64(c.rax + 0x8ull);
            c.rdx = shlv(c, c.rdx, 0x20ull, 8);
            c.rdx = sarv(c, c.rdx, 0x3Full, 8);
            c.rdx = andv(c, c.rdx, l64(c.rax), 8);
            if (c.rdx) {
                c.rcx = l64(c.rdx + 0x18ull);
                c.rdx = (uint32_t)l32(c.rdx + 0x20ull);
                c.rdx = (uint32_t)shrv(c, c.edx, 0x11ull, 4);
                c.rdx = (uint32_t)shlv(c, c.edx, 0x3ull, 4);
                c.rdx = addv(c, c.rdx, c.rcx, 8);
                while (c.rcx != c.rdx) {
                    c.rax = l64(c.rcx);
                    if (c.rax && l32(c.rax + 0x10ull) == (uint32_t)c.r8d) {
                        c.rbp = (uint32_t)c.r8d;
                        goto found_ebp;
                    }
                    c.rcx += 8ull;
                }
            }
            c.r9 += 8ull;
        } while (c.r9 != c.r11);
    }
    c.r8 = l64(c.rsi + 0x1Cull);
    c.rax = (uint32_t)l32(c.rsi + 0x24ull);
    c.rax = (uint32_t)shrv(c, c.eax, 0x11ull, 4);
    c.rax = (uint32_t)shlv(c, c.eax, 0x3ull, 4);
    c.r9 = addv(c, (uint32_t)c.eax, c.r8, 8);
    while (c.r8 != c.r9) {
        c.rax = l64(c.r8);
        c.rcx = l64(c.rax + 0x8ull);
        c.rcx = shlv(c, c.rcx, 0x20ull, 8);
        c.rcx = sarv(c, c.rcx, 0x3Full, 8);
        c.rcx = andv(c, c.rcx, l64(c.rax), 8);
        if (c.rcx) {
            c.rdx = (uint32_t)l32(c.rcx + 0x20ull);
            c.rax = l64(c.rcx + 0x18ull);
            c.rdx = (uint32_t)shrv(c, c.edx, 0x11ull, 4);
            c.rdx = (uint32_t)shlv(c, c.edx, 0x3ull, 4);
            c.rdx = addv(c, c.rdx, c.rax, 8);
            while (c.rax != c.rdx) {
                c.rcx = l64(c.rax);
                if (c.rcx && l32(c.rcx + 0x10ull) == (uint32_t)c.r10d) {
                    c.rbp = (uint32_t)c.r10d;
                    goto found_ebp;
                }
                c.rax += 8ull;
            }
        }
        c.r8 += 8ull;
    }
found_ebp:
    const uint64_t frame_rsp = c.rsp;
    if (c.ebp != 0) {
        s64(c.rsp + 0x30ull, c.rbx);
        c.rbx = c.rsi + 0xA8ull;
        if (c.rbx != 0) {
            ::sub_015204EE(c);
        }
        if (c.rsp == frame_rsp) {
            ::sub_01520527(c);
        }
    }
    if (c.rsp == frame_rsp) {
        ::sub_0152056D(c);
    }
}

static uint32_t bswap32(uint32_t v) {
    return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) |
           ((v & 0x00FF0000u) >> 8) | ((v & 0xFF000000u) >> 24);
}

static void override_01478420(CPUContext& c) {
    // Quarantined PE 0x01478420..0x01478635 (66 0f 18 24 00 nop).
    // Reads localization.lang or falls back to default language id=1 (en).
    push64(c, c.rbp);
    push64(c, c.rbx);
    c.rbp = c.rsp;
    c.rsp = subv(c, c.rsp, 0x58ull, 8);
    s64(c.rsp + 0x50ull, c.rdi);
    s32(c.rbp + 0x30ull, 0u);
    s32(c.rbp + 0x34ull, 1u);
    s32(c.rbp - 0x38ull, 0u);
    s32(c.rbp - 0x34ull, 1u);
    s32(c.rbp - 0x30ull, 0u);
    s32(c.rbp - 0x2Cull, 1u);
    s64(c.rbp + 0x28ull, 0ull);
    c.r9 = 0u;
    c.rdx = 0x035E1A28ull; // "localization.lang"
    c.rcx = c.rbp + 0x28ull;
    c.r8 = 1u;
    push64(c, 0x01478469ull);
    ac_dispatch(c, 0x0080F240ull);
    bool loaded = false;
    if ((c.rax & 0xFFu) != 0) {
        c.rcx = c.rbp + 0x28ull;
        c.rdx = c.rbp + 0x20ull;
        push64(c, 0x0147847Eull);
        ac_dispatch(c, 0x00810B20ull);
        if ((c.rax & 0xFFu) != 0 && bswap32(l32(c.rbp + 0x20ull)) == 0x4C414E47u) {
            c.rdx = c.rbp + 0x20ull;
            c.rcx = c.rbp + 0x28ull;
            push64(c, 0x014784A3ull);
            ac_dispatch(c, 0x00810B20ull);
            if ((c.rax & 0xFFu) != 0 && bswap32(l32(c.rbp + 0x20ull)) == 0u) {
                s64(c.rbp - 0x28ull, c.rbp + 0x30ull);
                s64(c.rbp - 0x20ull, c.rbp - 0x38ull);
                s64(c.rbp - 0x18ull, c.rbp - 0x30ull);
                uint64_t rbx = c.rbp - 0x28ull;
                loaded = true;
                while (rbx != c.rbp - 0x10ull) {
                    uint64_t ptr = l64(rbx);
                    c.rdx = c.rbp + 0x18ull;
                    c.r8 = 1u;
                    c.rcx = c.rbp + 0x28ull;
                    push64(c, 0x014784F4ull);
                    ac_dispatch(c, 0x00810B80ull);
                    if ((c.rax & 0xFFu) == 0 || l8(c.rbp + 0x18ull) >= 0x18u) {
                        loaded = false;
                        break;
                    }
                    c.rdx = c.rbp + 0x20ull;
                    c.rcx = c.rbp + 0x28ull;
                    push64(c, 0x0147850Bull);
                    ac_dispatch(c, 0x00810B20ull);
                    if ((c.rax & 0xFFu) == 0) {
                        loaded = false;
                        break;
                    }
                    s32(ptr + 4ull, (uint32_t)l8(c.rbp + 0x18ull));
                    s32(ptr, bswap32(l32(c.rbp + 0x20ull)));
                    rbx += 8ull;
                }
            }
        }
    }
    c.rcx = c.rbp + 0x28ull;
    push64(c, 0x0147855Full);
    ac_dispatch(c, 0x00801690ull);
    if (loaded) {
        s64(0x0426A1C0ull, l64(c.rbp + 0x30ull));
        s64(0x0426A1D0ull, l64(c.rbp - 0x38ull));
        s64(0x0426A1C8ull, l64(c.rbp - 0x30ull));
    } else {
        s32(0x0426A1C0ull, 2u);
        s32(0x0426A1C4ull, 1u);
        s32(0x0426A1D0ull, 2u);
        s32(0x0426A1D4ull, 1u);
        s32(0x0426A1C8ull, 2u);
        s32(0x0426A1CCull, 1u);
        c.rcx = 1u; push64(c, 0x014785A5ull); ac_dispatch(c, 0x00887D80ull);
        c.rcx = 1u; push64(c, 0x014785AFull); ac_dispatch(c, 0x00887D60ull);
        c.rcx = 1u; push64(c, 0x014785B9ull); ac_dispatch(c, 0x00887D70ull);
    }
    c.rcx = l32(0x0426A1D0ull);
    push64(c, 0x014785C4ull); ac_dispatch(c, 0x00888D30ull);
    push64(c, 0x014785C9ull); ac_dispatch(c, 0x00866290ull);
    c.rcx = (uint32_t)c.eax;
    push64(c, 0x014785D0ull); ac_dispatch(c, 0x01480E80ull);
    push64(c, 0x014785D5ull); ac_dispatch(c, 0x00866270ull);
    c.rcx = (uint32_t)c.eax;
    push64(c, 0x014785DCull); ac_dispatch(c, 0x01480D30ull);
    push64(c, 0x014785E1ull); ac_dispatch(c, 0x00866280ull);
    c.rdi = l64(c.rsp + 0x50ull);
    uint32_t ebx = (uint32_t)c.eax;
    uint32_t mask = l32(0x0426A1C8ull);
    bool ok = false;
    if (ebx != 0 && ((mask >> (ebx & 31u)) & 1u)) ok = true;
    if (!ok) {
        ebx = l32(0x0426A1CCull);
        if (ebx != 0 && ((mask >> (ebx & 31u)) & 1u)) ok = true;
    }
    if (!ok) ebx = 1u;
    c.rcx = ebx;
    push64(c, 0x0147861Cull); ac_dispatch(c, 0x00887D70ull);
    uint64_t obj = l64(0x04BA2C18ull);
    if (obj != 0) {
        c.rcx = obj;
        c.rdx = ebx;
        push64(c, 0x0147862Full); ac_dispatch(c, 0x0147C810ull);
    }
    c.rsp = addv(c, c.rsp, 0x58ull, 8);
    c.rbx = pop64(c);
    c.rbp = pop64(c);
    c.rsp += 8;
}

static void override_01478760(CPUContext& c) {
    // Quarantined PE 0x01478760..0x014789B1 (REX+0f a3 / REX+setcc invalid_bytes).
    push64(c, c.rbp);
    push64(c, c.rbx);
    push64(c, c.rsi);
    push64(c, c.rdi);
    push64(c, c.r12);
    push64(c, c.r13);
    push64(c, c.r14);
    push64(c, c.r15);
    c.rbp = c.rsp;
    c.rsp = subv(c, c.rsp, 0x38ull, 8);
    push64(c, 0x01478778ull); ac_dispatch(c, 0x00867450ull);
    push64(c, 0x0147877Dull); ac_dispatch(c, 0x00867450ull);
    c.rcx = c.rax;
    c.r9 = c.rbp - 0x14ull;
    c.r8 = c.rbp - 0x10ull;
    c.rdx = c.rbp - 0x18ull;
    push64(c, 0x01478791ull); ac_dispatch(c, 0x0086A550ull);
    uint32_t ebx = 0;
    uint8_t sil = 0;
    s32(c.rbp + 0x50ull, 0u);
    s32(c.rbp + 0x58ull, 0u);
    s32(c.rbp + 0x60ull, 0u);
    push64(c, 0x014787A4ull); ac_dispatch(c, 0x008731D0ull);
    if ((c.rax & 0xFFu) == 0) {
        push64(c, 0x014787ADull); ac_dispatch(c, 0x00867450ull);
        push64(c, 0x014787B2ull); ac_dispatch(c, 0x00866800ull);
    } else {
        push64(c, 0x014787B9ull); ac_dispatch(c, 0x00867450ull);
        c.rcx = c.rax;
        push64(c, 0x014787C1ull); ac_dispatch(c, 0x008660B0ull);
    }
    uint32_t edi = (uint32_t)c.eax;
    c.rcx = c.rbp + 0x48ull;
    s32(c.rbp + 0x48ull, 0u);
    push64(c, 0x014787CFull); ac_dispatch(c, 0x01478070ull);
    if ((c.rax & 0xFFu) != 0) {
        sil = (edi != l32(c.rbp + 0x48ull)) ? 1 : 0;
    }
    c.r8 = c.rbp + 0x60ull;
    c.rdx = c.rbp + 0x58ull;
    c.rcx = c.rbp + 0x50ull;
    push64(c, 0x014787F7ull); ac_dispatch(c, 0x01478210ull);
    andv(c, sil, sil, 1); // SF = 0 (sil is 0 or 1)
    uint32_t r15d, r14d;
    if (sil == 0) {
        r15d = l32(c.rbp + 0x50ull);
        r14d = l32(c.rbp + 0x58ull);
        ebx = l32(c.rbp + 0x60ull);
    } else {
        r14d = edi;
        ebx = edi;
        r15d = edi;
    }
    uint32_t r12d = l32(c.rbp - 0x18ull);
    btv(c, r12d, r15d, 4);
    uint32_t eax_m = l32(c.rbp - 0x14ull);
    uint32_t r13d = l32(c.rbp - 0x10ull);
    s32(c.rbp + 0x48ull, eax_m);
    if (!c.flags.sf) {
        push64(c, 0x0147882Aull); ac_dispatch(c, 0x00867450ull);
        push64(c, 0x0147882Full); ac_dispatch(c, 0x01470FA0ull);
        r15d = (uint32_t)c.eax;
        push64(c, 0x01478837ull); ac_dispatch(c, 0x008731D0ull);
        push64(c, 0x01478840ull); ac_dispatch(c, 0x00867450ull);
        c.r8 = r15d; c.rdx = r12d; c.rcx = c.rax;
        push64(c, 0x01478863ull); ac_dispatch(c, 0x00866350ull);
        r15d = (uint32_t)c.eax;
    }
    btv(c, r13d, ebx, 4);
    if (!c.flags.sf) {
        push64(c, 0x01478871ull); ac_dispatch(c, 0x00867450ull);
        push64(c, 0x01478876ull); ac_dispatch(c, 0x01470FA0ull);
        ebx = (uint32_t)c.eax;
        push64(c, 0x0147887Eull); ac_dispatch(c, 0x008731D0ull);
        push64(c, 0x01478887ull); ac_dispatch(c, 0x00867450ull);
        c.r8 = ebx; c.rdx = r13d; c.rcx = c.rax;
        push64(c, 0x014788AAull); ac_dispatch(c, 0x00866350ull);
        ebx = (uint32_t)c.eax;
        r12d = l32(c.rbp + 0x48ull);
    }
    btv(c, r12d, r14d, 4);
    if (!c.flags.sf) {
        push64(c, 0x014788BBull); ac_dispatch(c, 0x00867450ull);
        push64(c, 0x014788C0ull); ac_dispatch(c, 0x01470FA0ull);
        r14d = (uint32_t)c.eax;
        push64(c, 0x014788C8ull); ac_dispatch(c, 0x008731D0ull);
        push64(c, 0x014788D1ull); ac_dispatch(c, 0x00867450ull);
        c.r8 = r14d; c.rdx = r12d; c.rcx = c.rax;
        push64(c, 0x014788F4ull); ac_dispatch(c, 0x00866350ull);
        r14d = (uint32_t)c.eax;
    }
    s32(c.rbp + 0x48ull, l32(c.rbp - 0x18ull));
    s32(c.rbp + 0x50ull, l32(c.rbp - 0x14ull));
    s32(c.rbp + 0x58ull, l32(c.rbp - 0x10ull));
    s32(c.rbp + 0x4Cull, r15d);
    s64(0x0426A1C0ull, (uint64_t)l32(c.rbp + 0x48ull));
    s32(c.rbp + 0x54ull, r14d);
    s64(0x0426A1D0ull, (uint64_t)l32(c.rbp + 0x50ull));
    s32(c.rbp + 0x5Cull, ebx);
    s64(0x0426A1C8ull, (uint64_t)l32(c.rbp + 0x58ull));
    push64(c, 0x01478937ull); ac_dispatch(c, 0x00888D30ull);
    c.rcx = r15d;
    push64(c, 0x0147893Full); ac_dispatch(c, 0x01480E80ull);
    uint64_t rax64 = l64(0x0426A1C8ull);
    bool do_check = true;
    if (ebx == 0) {
        ebx = l32(0x0426A1CCull);
        if (ebx == 0) do_check = false;
    }
    if (do_check) {
        if (((uint32_t)rax64 >> (ebx & 31u)) & 1u) {
            c.rcx = ebx;
        } else {
            ebx = l32(0x0426A1CCull);
            if (ebx != 0) c.rcx = ebx;
        }
    }
    push64(c, 0x01478976ull); ac_dispatch(c, 0x00887D70ull);
    uint64_t obj = l64(0x04BA2C18ull);
    if (obj != 0) {
        c.rcx = obj;
        c.rdx = ebx;
        push64(c, 0x01478989ull); ac_dispatch(c, 0x0147C810ull);
    }
    c.rcx = r14d; push64(c, 0x01478991ull); ac_dispatch(c, 0x00887D60ull);
    c.rcx = edi;  push64(c, 0x01478998ull); ac_dispatch(c, 0x01480FE0ull);
    c.rcx = sil;  push64(c, 0x014789A1ull); ac_dispatch(c, 0x00887D40ull);
    c.rsp = addv(c, c.rsp, 0x38ull, 8);
    c.r15 = pop64(c);
    c.r14 = pop64(c);
    c.r13 = pop64(c);
    c.r12 = pop64(c);
    c.rdi = pop64(c);
    c.rsi = pop64(c);
    c.rbx = pop64(c);
    c.rbp = pop64(c);
    c.rsp += 8;
}

static void override_02C04570(CPUContext& c) {
    // Complete PE 0x02C04570..0x02C045F7 (.pdata-split: 0x2C04570 / 0x2C045A0 / 0x2C045C7).
    const uint64_t saved_rbx = c.rbx;
    const uint64_t saved_rdi = c.rdi;
    push64(c, c.rsi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    const uint64_t rbx = c.rcx;
    const uint64_t rsi = c.rdx;
    const uint64_t old_cnt = l64(rbx + 0x8ull);
    const uint64_t old_ptr = l64(rbx + 0x10ull);
    if (old_cnt == rsi) {
        s64(rbx + 0x10ull, old_ptr);
        s64(rbx + 0x8ull, rsi);
    } else {
        for (uint64_t i = 0; i < old_cnt; ++i) s16(old_ptr + i * 2ull, 0u);
        c.rcx = old_ptr;
        push64(c, 0x02C045B5ull); ac_dispatch(c, 0x02BF8490ull);
        c.rcx = rsi;
        push64(c, 0x02C045BDull); ac_dispatch(c, 0x02BFDA20ull);
        if (rsi == 0ull) {
            s64(rbx + 0x8ull, 0ull);
            s64(rbx + 0x10ull, 0ull);
        } else {
            c.rcx = rsi * 2ull;
            push64(c, 0x02C045E5ull); ac_dispatch(c, 0x02BF8410ull);
            s64(rbx + 0x10ull, c.rax);
            s64(rbx + 0x8ull, rsi);
        }
    }
    c.rbx = saved_rbx;
    c.rdi = saved_rdi;
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rsi = pop64(c);
    c.rsp += 8;
}

static void override_02C01810(CPUContext& c) {
    // Complete PE 0x02C01810..0x02C018D1 (.pdata-split: 0x2C01810 / 0x2C01846 / 0x2C018AA).
    const uint64_t saved_rbx = c.rbx;
    const uint64_t saved_rdi = c.rdi;
    const uint64_t saved_r14 = c.r14;
    push64(c, c.rbp);
    push64(c, c.rsi);
    push64(c, c.r15);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    const uint64_t rsi = c.rcx;
    const uint64_t rbx = c.rdx;
    const uint64_t r15 = l64(rsi + 0x8ull);
    const uint64_t rbp = l64(rsi + 0x10ull);
    if (r15 == rbx) {
        s64(rsi + 0x10ull, rbp);
        s64(rsi + 0x8ull, rbx);
    } else {
        c.rcx = rbx;
        push64(c, 0x02C01858ull); ac_dispatch(c, 0x02BF6560ull);
        uint64_t r14 = 0ull;
        if (rbx != 0ull) {
            c.rcx = rbx;
            if (rbx >= 0x10ull) {
                push64(c, 0x02C01870ull); ac_dispatch(c, 0x02BF8370ull);
            } else {
                push64(c, 0x02C01877ull); ac_dispatch(c, 0x02BF8410ull);
            }
            r14 = c.rax;
        }
        c.r9 = (rbx < r15) ? rbx : r15;
        c.r8 = rbp;
        c.rdx = rbx;
        c.rcx = r14;
        push64(c, 0x02C01892ull); ac_dispatch(c, 0x02C05040ull);
        for (uint64_t i = 0; i < r15; ++i) s8(rbp + i, 0u);
        c.rcx = rbp;
        if (r15 >= 0x10ull) {
            push64(c, 0x02C018AFull); ac_dispatch(c, 0x02BF8400ull);
        } else {
            push64(c, 0x02C018B6ull); ac_dispatch(c, 0x02BF8490ull);
        }
        s64(rsi + 0x10ull, r14);
        s64(rsi + 0x8ull, rbx);
    }
    c.rbx = saved_rbx;
    c.rdi = saved_rdi;
    c.r14 = saved_r14;
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.r15 = pop64(c);
    c.rsi = pop64(c);
    c.rbp = pop64(c);
    c.rsp += 8;
}

static void override_02C04600(CPUContext& c) {
    // Complete PE 0x02C04600..0x02C0468A (.pdata-split: 0x2C04600 / 0x2C04630 / 0x2C04656).
    const uint64_t saved_rbx = c.rbx;
    const uint64_t saved_rdi = c.rdi;
    push64(c, c.rsi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    const uint64_t rbx = c.rcx;
    const uint64_t rsi = c.rdx;
    const uint64_t old_cnt = l64(rbx + 0x8ull);
    const uint64_t old_ptr = l64(rbx + 0x10ull);
    if (old_cnt == rsi) {
        s64(rbx + 0x10ull, old_ptr);
        s64(rbx + 0x8ull, rsi);
    } else {
        for (uint64_t i = 0; i < old_cnt; ++i) s32(old_ptr + i * 4ull, 0u);
        c.rcx = old_ptr;
        push64(c, 0x02C04644ull); ac_dispatch(c, 0x02BF8490ull);
        c.rcx = rsi;
        push64(c, 0x02C0464Cull); ac_dispatch(c, 0x02C02690ull);
        if (rsi == 0ull) {
            s64(rbx + 0x8ull, 0ull);
            s64(rbx + 0x10ull, 0ull);
        } else {
            c.rcx = rsi * 4ull;
            push64(c, 0x02C04678ull); ac_dispatch(c, 0x02BF8410ull);
            s64(rbx + 0x10ull, c.rax);
            s64(rbx + 0x8ull, rsi);
        }
    }
    c.rbx = saved_rbx;
    c.rdi = saved_rdi;
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rsi = pop64(c);
    c.rsp += 8;
}

static void override_02BFC400(CPUContext& c) {
    // NO_PDATA PE 0x02BFC400..0x02BFC4B2: bswap32 word copy (rcx=dst, rdx=src, r8=byte_len).
    // pshufb mask @ 0x34F8FB0 = 03 02 01 00 07 06 05 04 0b 0a 09 08 0f 0e 0d 0c.
    const uint64_t dst = c.rcx;
    const uint64_t src = c.rdx;
    const uint64_t n = c.r8 >> 2;
    for (uint64_t i = 0; i < n; ++i) {
        s32(dst + i * 4ull, __builtin_bswap32(l32(src + i * 4ull)));
    }
    c.rsp += 8;
}

static void override_02BFBE80(CPUContext& c) {
    // Complete PE 0x02BFBE80..0x02BFBF76 (.pdata-split: 0x2BFBE80 / 0x2BFBE9D / 0x2BFBF75).
    if (c.r9 == 0ull) {
        c.rsp += 8;
        return;
    }
    s64(c.rsp + 0x18ull, c.rbp);
    push64(c, c.rsi);
    push64(c, c.rdi);
    push64(c, c.r14);
    c.rsp = subv(c, c.rsp, 0x50ull, 8);
    uint8_t flag = l8(c.rcx + 0x70ull);
    uint64_t rsi = c.r9;
    s64(c.rsp + 0x70ull, c.rbx);
    uint64_t rbp = c.r8;
    s64(c.rsp + 0x78ull, c.r15);
    uint64_t r14 = c.rdx;
    uint64_t rdi = c.rcx;
    if (flag == 0u) {
        c.rcx = l64(rdi + 0x68ull);
        c.r8 = 0x20ull;
        c.r9 = l64(0x05281A30ull);
        c.rdx = l64(rdi + 0x38ull);
        uint64_t vt = l64(c.rcx);
        push64(c, 0x02BFBECDull);
        ac_dispatch(c, l64(vt + 0x30ull));
    }
    s32(c.rsp + 0x38ull, 0u);
    s16(c.rsp + 0x3Cull, 0u);
    s64(c.rsp + 0x30ull, 0x037DF960ull);
    c.rcx = c.rsp + 0x30ull;
    push64(c, 0x02BFBEF1ull);
    ac_dispatch(c, 0x02C09E90ull);
    {
        uint64_t p = l64(rdi + 0x60ull);
        s64(p, l64(p) + c.rax);
    }
    c.rcx = 0ull;
    push64(c, 0x02BFBEFFull);
    ac_dispatch(c, 0x0325337Cull);
    {
        uint64_t p = l64(rdi + 0x60ull);
        s64(p + 0x8ull, l64(p + 0x8ull) + c.rax);
    }
    while (rsi != 0ull) {
        c.rcx = l64(rdi + 0x68ull) + 0x8ull;
        c.r8 = 0ull;
        c.rdx = l64(rdi + 0x60ull);
        c.r9 = c.rdx;
        uint64_t vt = l64(c.rcx);
        push64(c, 0x02BFBF28ull);
        ac_dispatch(c, l64(vt + 0x18ull));
        uint64_t rbx = (rsi < 0x10ull) ? rsi : 0x10ull;
        c.r8 = l64(rdi + 0x60ull);
        s8(c.rsp + 0x28ull, 1u);
        c.rdx = rbp;
        s32(c.rsp + 0x20ull, 0u);
        c.rcx = r14;
        c.r9 = rbx;
        c.rbx = rbx;
        c.rbp = rbp;
        c.rsi = rsi;
        c.rdi = rdi;
        c.r14 = r14;
        c.r15 = 0ull;
        uint64_t vt2 = l64(r14);
        push64(c, 0x02BFBF56ull);
        ac_dispatch(c, l64(vt2 + 0x110ull));
        rsi -= rbx;
    }
    c.r15 = l64(c.rsp + 0x78ull);
    c.rbx = l64(c.rsp + 0x70ull);
    c.rbp = l64(c.rsp + 0x80ull);
    c.rsp = addv(c, c.rsp, 0x50ull, 8);
    c.r14 = pop64(c);
    c.rdi = pop64(c);
    c.rsi = pop64(c);
    c.rsp += 8;
}

static void ac_aes_enc_block(uint64_t blk_addr, uint64_t rk_addr, uint32_t rounds) {
    static const uint8_t kSbox[256] = {
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
    };
    auto xt = [](uint8_t x) -> uint8_t { return (uint8_t)((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0u)); };
    uint8_t s[16];
    for (int i = 0; i < 16; ++i) s[i] = l8(blk_addr + (uint64_t)i) ^ l8(rk_addr + (uint64_t)i);
    for (uint32_t r = 1; r <= rounds; ++r) {
        uint8_t t[16];
        for (int i = 0; i < 16; ++i) t[i] = kSbox[s[i]];
        // ShiftRows
        s[0] = t[0];  s[1] = t[5];  s[2] = t[10]; s[3] = t[15];
        s[4] = t[4];  s[5] = t[9];  s[6] = t[14]; s[7] = t[3];
        s[8] = t[8];  s[9] = t[13]; s[10] = t[2]; s[11] = t[7];
        s[12] = t[12]; s[13] = t[1]; s[14] = t[6]; s[15] = t[11];
        if (r < rounds) {
            for (int c = 0; c < 16; c += 4) {
                uint8_t a = s[c], b = s[c+1], e = s[c+2], d = s[c+3];
                uint8_t u = (uint8_t)(a ^ b ^ e ^ d);
                s[c]   = (uint8_t)(a ^ u ^ xt((uint8_t)(a ^ b)));
                s[c+1] = (uint8_t)(b ^ u ^ xt((uint8_t)(b ^ e)));
                s[c+2] = (uint8_t)(e ^ u ^ xt((uint8_t)(e ^ d)));
                s[c+3] = (uint8_t)(d ^ u ^ xt((uint8_t)(d ^ a)));
            }
        }
        uint64_t rk = rk_addr + (uint64_t)r * 16ull;
        for (int i = 0; i < 16; ++i) s[i] ^= l8(rk + (uint64_t)i);
    }
    for (int i = 0; i < 16; ++i) s8(blk_addr + (uint64_t)i, s[i]);
}

static void override_02BFC6E0(CPUContext& c) {
    // NO_PDATA PE 0x02BFC6E0..0x02BFC758: single-block AES-NI encrypt.
    ac_aes_enc_block(c.rcx, c.rdx, c.r8d);
    c.rsp += 8;
}

static void override_02BFC5E0(CPUContext& c) {
    // NO_PDATA PE 0x02BFC5E0..0x02BFC6D7: 4-block AES-NI encrypt.
    uint64_t rk = l64(c.rsp + 0x28ull);
    uint32_t rounds = l32(c.rsp + 0x30ull);
    ac_aes_enc_block(c.rcx, rk, rounds);
    ac_aes_enc_block(c.rdx, rk, rounds);
    ac_aes_enc_block(c.r8,  rk, rounds);
    ac_aes_enc_block(c.r9,  rk, rounds);
    c.rsp += 8;
}

static void override_02BFCCA0(CPUContext& c) {
    // Complete PE 0x02BFCCA0..0x02BFD9D3 (.pdata-split: 0x2BFCCA0 / 0x2BFCD11 / 0x2BFCE93).
    s64(c.rsp + 0x10ull, c.rdx);
    s64(c.rsp + 0x8ull, c.rcx);
    push64(c, c.rbx);
    push64(c, c.rbp);
    push64(c, c.rsi);
    push64(c, c.r12);
    push64(c, c.r13);
    push64(c, c.r15);
    c.rsp = subv(c, c.rsp, 0x58ull, 8);
    uint64_t r12 = c.r8d;
    uint64_t rsi = c.r8d >> 2;
    uint64_t rbp = c.rdx;
    uint64_t r13 = c.rcx;
    uint64_t r15 = c.rcx + 0x28ull;
    uint32_t rounds = (uint32_t)(rsi + 6ull);
    s32(c.rcx + 0x20ull, rounds);
    c.rdx = rounds * 4u + 4u;
    c.rcx = r15;
    push64(c, 0x02BFCCDFull); ac_dispatch(c, 0x02BFCBE0ull);
    uint64_t rbx = l64(r13 + 0x130ull);
    if (l8(0x05282C90ull) == 0u) {
        push64(c, 0x02BFCCF4ull); ac_dispatch(c, 0x02C0A080ull);
    }
    s64(c.rsp + 0xA8ull, c.rdi);
    s64(c.rsp + 0x50ull, c.r14);
    c.rbx = rbx;
    c.rbp = rbp;
    c.rsi = rsi;
    c.r12 = r12;
    c.r13 = r13;
    c.r15 = r15;
    c.rcx = rbx;
    if (l8(0x05282C92ull) == 0u) {
        ac_dispatch(c, 0x02BFCF10ull);
        return;
    }
    uint64_t frame_rsp = c.rsp;
    ac_dispatch(c, 0x02BFCD11ull);
    if (c.rsp == frame_rsp) {
        // sub_02BFCD11 dropped its fallthrough into 0x2BFCE93 when vt+0x38 returned 0.
        ac_dispatch(c, 0x02BFCE93ull);
    }
}

static void override_02BFD9B8(CPUContext& c) {
    // Shared epilogue chunk of 0x02BFCCA0..0x02BFD9D3 (jumped to by sub_02BFCD11).
    c.r14 = l64(c.rsp + 0x50ull);
    c.rdi = l64(c.rsp + 0xA8ull);
    c.rsp = addv(c, c.rsp, 0x58ull, 8);
    c.r15 = pop64(c);
    c.r13 = pop64(c);
    c.r12 = pop64(c);
    c.rsi = pop64(c);
    c.rbp = pop64(c);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_02C00290(CPUContext& c) {
    // Complete PE 0x02C00290..0x02C00E6F (.pdata-split: 7 chunks).
    s64(c.rsp + 0x10ull, c.rdx);
    push64(c, c.rbx);
    push64(c, c.r13);
    c.rsp = subv(c, c.rsp, 0x158ull, 8);
    uint64_t r13 = c.r8;
    uint64_t r10 = c.rdx;
    uint64_t rbx = c.rcx;
    if (l8(0x05282C90ull) == 0u) {
        push64(c, 0x02C002B6ull); ac_dispatch(c, 0x02C0A080ull);
        r10 = l64(c.rsp + 0x178ull);
    }
    s64(c.rsp + 0x170ull, c.rbp);
    s64(c.rsp + 0x150ull, c.rsi);
    s64(c.rsp + 0x148ull, c.rdi);
    if (l8(0x05282C93ull) != 0u) {
        static std::atomic<bool> once{false};
        if (!once.exchange(true)) log_info("gcm-pclmul-hit", rbx, r13);
    }
    c.r8 = l64(rbx + 0x48ull);
    c.rax = 0ull;
    c.rbx = rbx;
    c.r10 = r10;
    c.r13 = r13;
    const uint64_t frame_rsp = c.rsp;
    subv(c, l64(rbx + 0x40ull), 0x10000ull, 8);
    ac_dispatch(c, 0x02C005EBull);
    if (c.rsp == frame_rsp) {
        ac_dispatch(c, 0x02C00E4Aull);
    }
}

static void override_02C01010(CPUContext& c) {
    // Complete PE 0x02C01010..0x02C01188 (.pdata-split: 5 chunks).
    const uint64_t saved_rbp = c.rbp;
    const uint64_t saved_rsi = c.rsi;
    push64(c, c.rbx);
    push64(c, c.rdi);
    push64(c, c.r15);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    const uint64_t rbx = c.rcx;
    const uint64_t vt = l64(rbx);
    const uint64_t rbp_in = c.rdx;
    const uint64_t rsi_in = c.r8;
    push64(c, 0x02C01035ull); ac_dispatch(c, l64(vt + 0xF8ull));
    const uint64_t r15 = c.rax;
    const uint64_t rdi = l64(rbx + 0x48ull);
    if (rsi_in == 0xCull) {
        s64(rdi + 0x10ull, l64(rbp_in));
        s32(rdi + 0x18ull, l32(rbp_in + 0x8ull));
        s32(rdi + 0x1Cull, 0x01000000u);
    } else {
        s64(rdi + 0x10ull, 0ull);
        s64(rdi + 0x18ull, 0ull);
        uint64_t rbp = rbp_in;
        uint64_t rsi = rsi_in;
        const uint64_t r14 = rsi_in;
        if (rsi >= 0x10ull) {
            c.r8 = rsi; c.rdx = rbp; c.rcx = rbx;
            push64(c, 0x02C01084ull); ac_dispatch(c, 0x02C00290ull);
            rsi = c.rax;
            rbp += (r14 - rsi);
        }
        if (rsi != 0ull) {
            uint64_t hb = l64(rbx + 0x48ull);
            for (uint64_t i = 0; i < rsi; ++i) s8(hb + i, l8(rbp + i));
            for (uint64_t i = rsi; i < 0x10ull; ++i) s8(hb + i, 0u);
            c.rdx = hb; c.r8 = 0x10ull; c.rcx = rbx;
            push64(c, 0x02C010CDull); ac_dispatch(c, 0x02C00290ull);
        }
        uint64_t hb = l64(rbx + 0x48ull);
        s64(hb, 0ull);
        s64(hb + 0x8ull, __builtin_bswap64(r14 * 8ull));
        c.rcx = rbx; c.rdx = hb; c.r8 = 0x10ull;
        push64(c, 0x02C010F9ull); ac_dispatch(c, 0x02C00290ull);
        if (l8(0x05282C90ull) == 0u) {
            push64(c, 0x02C0110Cull); ac_dispatch(c, 0x02C0A080ull);
        }
        if (l8(0x05282C93ull) != 0u) {
            uint64_t base = l64(rbx + 0x48ull) + 0x10ull;
            uint8_t tmp[16];
            for (int i = 0; i < 16; ++i) tmp[i] = l8(base + (uint64_t)(15 - i));
            for (int i = 0; i < 16; ++i) s8(base + (uint64_t)i, tmp[i]);
        }
    }
    uint64_t p50 = rbx + 0x50ull;
    if ((int32_t)l32(rbx + 0x18ull) >= 2) {
        c.rcx = p50; c.rdx = rdi + 0x10ull; c.r8 = 0x10ull;
        uint64_t vt2 = l64(p50);
        push64(c, 0x02C01154ull); ac_dispatch(c, l64(vt2 + 0x58ull));
    } else {
        c.rcx = p50; c.rdx = r15; c.r8 = rdi + 0x10ull; c.r9 = 0ull;
        push64(c, 0x02C01165ull); ac_dispatch(c, 0x02C00120ull);
    }
    uint64_t p58 = rbx + 0x58ull;
    c.rcx = p58; c.rdx = 0x10ull;
    uint64_t vt3 = l64(p58);
    push64(c, 0x02C01175ull); ac_dispatch(c, l64(vt3 + 0x58ull));
    s64(rdi + 0x10ull, 0ull);
    s64(rdi + 0x18ull, 0ull);
    c.rbp = saved_rbp;
    c.rsi = saved_rsi;
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.r15 = pop64(c);
    c.rdi = pop64(c);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_02BF2AA0(CPUContext& c) {
    // Quarantined PE 0x02BF2AA0..0x02BF2E80 (DS prefix / multi-byte nop).
    push64(c, c.rbx);
    c.rsp = subv(c, c.rsp, 0x470ull, 8);
    s64(c.rsp + 0x480ull, c.rsi);
    push64(c, 0x02BF2AB5ull); ac_dispatch(c, 0x0083AA40ull);
    s64(c.rsp + 0x28ull, c.rax);
    c.r9 = c.rsp + 0x50ull;
    c.r8 = 0x034C97C0ull;
    s64(c.rsp + 0x20ull, 0x104ull);
    c.rdx = 0x037DD958ull;
    c.rcx = 0x037DD970ull;
    push64(c, 0x02BF2AE3ull); ac_dispatch(c, l64(0x03492520ull));
    uint8_t cl_arg = 1;
    if ((uint32_t)l64(0x04BAE280ull) == 0u) {
        push64(c, 0x02BF2AF3ull); ac_dispatch(c, 0x0083AA40ull);
        c.r9 = c.rax;
        c.rdx = 0x037DD980ull;
        c.r8 = 1ull;
        c.rcx = 0x037DD970ull;
        push64(c, 0x02BF2B11ull); ac_dispatch(c, l64(0x03492970ull));
        s8(0x03C0E258ull, ((uint32_t)c.eax != 0u) ? 1u : 0u);
        push64(c, 0x02BF2B28ull); ac_dispatch(c, 0x0083AA40ull);
        c.r9 = c.rax;
        c.rdx = 0x037DD9A8ull;
        c.r8 = 1ull;
        c.rcx = 0x037DD970ull;
        push64(c, 0x02BF2B46ull); ac_dispatch(c, l64(0x03492970ull));
        if ((uint32_t)c.eax != 0u) cl_arg = (uint8_t)c.cl;
    }
    c.rcx = (uint8_t)cl_arg;
    push64(c, 0x02BF2B51ull); ac_dispatch(c, 0x01446A70ull);
    push64(c, 0x02BF2B56ull); ac_dispatch(c, 0x0144CAA0ull);
    uint32_t esi = 0;
    if ((c.rax & 0xFFu) != 0) {
        uint32_t ebx = 0;
        s64(c.rsp + 0x488ull, c.rdi);
        uint32_t edi = 0xFFFFFFFFu;
        for (;;) {
            c.rcx = l64(0x047AA780ull);
            push64(c, 0x02BF2B79ull); ac_dispatch(c, 0x00823990ull);
            if ((uint32_t)c.eax != 0) {
                for (;;) {
                    c.rcx = l64(0x047AA780ull);
                    c.rdx = ebx;
                    push64(c, 0x02BF2B9Bull); ac_dispatch(c, 0x00823B00ull);
                    c.r8 = c.rax;
                    c.rcx = c.rsp + 0x260ull;
                    c.rdx = 0x104u;
                    push64(c, 0x02BF2BB0ull); ac_dispatch(c, 0x0326CFB0ull);
                    uint64_t pa = c.rsp + 0x50ull;
                    int64_t diff = (int64_t)(c.rsp + 0x260ull) - (int64_t)pa;
                    int32_t d = 0, ch2 = 0;
                    for (;;) {
                        uint16_t c1 = l16(pa);
                        ch2 = (int32_t)l16((uint64_t)((int64_t)pa + diff));
                        d = (int32_t)c1 - ch2;
                        if (d != 0) break;
                        pa += 2ull;
                        if (ch2 == 0) break;
                    }
                    if (d == 0) {
                        c.rcx = l64(0x047AA780ull);
                        c.rdx = ebx;
                        edi = ebx;
                        push64(c, 0x02BF2BE8ull); ac_dispatch(c, 0x0082A7D0ull);
                        if ((c.rax & 0xFFu) != 0) break;
                        ebx += 1u;
                    }
                    c.rcx = l64(0x047AA780ull);
                    push64(c, 0x02BF2BFBull); ac_dispatch(c, 0x00823990ull);
                    if (edi != (uint32_t)c.eax) break;
                }
                c.rcx = l64(0x047AA780ull);
                c.rdx = edi;
                push64(c, 0x02BF2C0Eull); ac_dispatch(c, 0x00831D80ull);
                // Loop condition at 0x2BF2C10 returns to 0x2BF2BEF if al==0; practically break when edi == -1
            }
            c.rdi = l64(c.rsp + 0x488ull);
            break;
        }
    }
    push64(c, 0x02BF2C30ull); ac_dispatch(c, 0x0083AA40ull);
    c.r9 = c.rax;
    c.rdx = 0x037DD9D8ull;
    c.r8 = 0xFFFFFFFFu;
    c.rcx = 0x034F33F8ull;
    push64(c, 0x02BF2C4Bull); ac_dispatch(c, l64(0x03492970ull));
    uint32_t ebx_v = (uint32_t)c.eax;
    do {
        push64(c, 0x02BF2C52ull); ac_dispatch(c, 0x0159A960ull);
        if (c.rax == 0) break;
    } while (l32(0x04BAE280ull) != esi);
    push64(c, 0x02BF2C64ull); ac_dispatch(c, 0x0159A960ull);
    c.rdx = ebx_v;
    c.rcx = c.rax;
    push64(c, 0x02BF2C6Eull); ac_dispatch(c, 0x015B0E50ull);
    push64(c, 0x02BF2C73ull); ac_dispatch(c, 0x0083B100ull);
    push64(c, 0x02BF2C78ull); ac_dispatch(c, 0x0083B0C0ull);
    push64(c, 0x02BF2C7Dull); ac_dispatch(c, 0x0083B080ull);
    push64(c, 0x02BF2C82ull); ac_dispatch(c, 0x0083B140ull);
    push64(c, 0x02BF2C87ull); ac_dispatch(c, 0x0083B1C0ull);
    static const uint32_t masks[] = {1,2,4,8,0x10,0x20,0x40,0x80,0x100};
    for (uint32_t m : masks) {
        c.rcx = m;
        push64(c, 0x02BF2CE1ull); ac_dispatch(c, 0x0083B2B0ull);
    }
    push64(c, 0x02BF2CE6ull); ac_dispatch(c, 0x0083B200ull);
    push64(c, 0x02BF2CEBull); ac_dispatch(c, 0x02BF2EB0ull);
    push64(c, 0x02BF2CF0ull); ac_dispatch(c, 0x0159A880ull);
    uint64_t cfg = c.rax;
    if (cfg != 0) {
        push64(c, 0x02BF2CFDull); ac_dispatch(c, 0x0083AA40ull);
        c.r9 = c.rax;
        c.rdx = 0x037DDA70ull;
        c.r8 = 1u;
        c.rcx = 0x034F33F8ull;
        push64(c, 0x02BF2D1Aull); ac_dispatch(c, l64(0x03492970ull));
        if ((uint32_t)c.eax == 0u || (uint32_t)c.eax == 1u) {
            s8(cfg + 0x3DDull, (uint8_t)c.eax);
        }
    }
    for (;;) {
        push64(c, 0x02BF2D2Eull); ac_dispatch(c, 0x0159A880ull);
        cfg = c.rax;
        if (cfg != 0) break;
    }
    for (int off = 0x30; off < 0x50; off += 2) s16(c.rsp + (uint64_t)off, 0);
    push64(c, 0x02BF2D65ull); ac_dispatch(c, 0x0083AA40ull);
    s64(c.rsp + 0x28ull, c.rax);
    c.r9 = c.rsp + 0x30ull;
    c.r8 = 0x034D7650ull;
    s64(c.rsp + 0x20ull, 0x10ull);
    c.rdx = 0x037DD910ull;
    c.rcx = 0x034F33F8ull;
    push64(c, 0x02BF2D95ull); ac_dispatch(c, l64(0x03492520ull));
    c.rcx = c.rsp + 0x30ull;
    push64(c, 0x02BF2D9Full); ac_dispatch(c, 0x03269DA0ull);
    double dval1 = 0.0; std::memcpy(&dval1, &c.xmm[0].u64[0], 8);
    float fval1 = (float)dval1;
    uint32_t fbits1 = 0; std::memcpy(&fbits1, &fval1, 4);
    s32(cfg + 0x350ull, fbits1);

    for (int off = 0x30; off < 0x50; off += 2) s16(c.rsp + (uint64_t)off, 0);
    push64(c, 0x02BF2DD8ull); ac_dispatch(c, 0x0083AA40ull);
    s64(c.rsp + 0x28ull, c.rax);
    c.r9 = c.rsp + 0x30ull;
    c.r8 = 0x037DD928ull;
    s64(c.rsp + 0x20ull, 0x10ull);
    c.rdx = 0x037DD938ull;
    c.rcx = 0x034F33F8ull;
    push64(c, 0x02BF2E08ull); ac_dispatch(c, l64(0x03492520ull));
    c.rcx = c.rsp + 0x30ull;
    push64(c, 0x02BF2E12ull); ac_dispatch(c, 0x03269DA0ull);
    double dval2 = 0.0; std::memcpy(&dval2, &c.xmm[0].u64[0], 8);
    float fval2 = (float)dval2;
    uint32_t fbits2 = 0; std::memcpy(&fbits2, &fval2, 4);
    uint64_t obj2 = l64(0x04C0DB88ull);
    uint64_t subobj = l64(obj2 + 0x1638ull);
    s32(subobj + 0x23Cull, fbits2);

    push64(c, 0x02BF2E34ull); ac_dispatch(c, 0x0159A880ull);
    c.rsi = l64(c.rsp + 0x480ull);
    uint64_t inst = c.rax;
    if (inst != 0) {
        push64(c, 0x02BF2E49ull); ac_dispatch(c, 0x0083AA40ull);
        c.r9 = c.rax;
        c.rdx = 0x037DD8E0ull;
        c.r8 = 0xFFFFFFFFu;
        c.rcx = 0x034F33F8ull;
        push64(c, 0x02BF2E64ull); ac_dispatch(c, l64(0x03492970ull));
        if ((uint32_t)c.eax == 0u || (uint32_t)c.eax == 1u) {
            c.rdx = (uint8_t)c.eax;
            c.rcx = inst;
            push64(c, 0x02BF2E78ull); ac_dispatch(c, 0x012E9B90ull);
        }
    }
    c.rsp = addv(c, c.rsp, 0x470ull, 8);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_0060C080(CPUContext& c) {
    // PE 0x0060C080..0x0060C14A (.pdata-split: 0x60C080 / 0x60C0CC / 0x60C120).
    s64(c.rsp + 0x10ull, c.rbx);
    s64(c.rsp + 0x18ull, c.rsi);
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    uint64_t rbx = c.rcx;
    uint32_t edi = (uint32_t)c.edx;
    s64(rbx + 8ull, 0ull);
    s64(rbx, 0ull);
    s64(rbx + 0x10ull, l64(0x047A57E0ull));
    s8(rbx + 0x18ull, 1u);
    s64(rbx + 0x20ull, 0ull);
    s64(rbx + 0x28ull, 0ull);
    s64(rbx + 0x38ull, c.r8);
    s64(0x047A00A8ull, rbx);
    if (edi != 0u) {
        s64(c.rsp + 0x40ull, c.rbp);
        uint64_t ebp = edi;
        s64(c.rsp + 0x20ull, 0ull);
        c.r8 = l64(rbx + 0x10ull);
        c.rdx = 8ull;
        c.rcx = (uint64_t)(edi << 4);
        push64(c, 0x0060C0E0ull); ac_dispatch(c, 0x00840310ull);
        uint64_t arr = c.rax;
        s64(rbx + 0x20ull, arr);
        uint64_t init0 = l64(c.rsp + 0x20ull);
        uint64_t init1 = l64(c.rsp + 0x28ull);
        uint64_t rsi_off = 0;
        for (uint32_t i = 0; i < edi; ++i) {
            uint64_t elem = arr + rsi_off;
            if (elem != 0) {
                s64(elem, init0);
                s64(elem + 8ull, init1);
            }
            rsi_off += 0x10ull;
        }
        s64(rbx + 0x28ull, arr + (ebp << 4));
        c.rbp = l64(c.rsp + 0x40ull);
        while (edi != 0u) {
            --edi;
            c.rcx = rbx;
            c.rdx = l64(rbx + 0x20ull) + ((uint64_t)edi << 4);
            push64(c, 0x0060C134ull); ac_dispatch(c, 0x0061D170ull);
        }
    }
    c.rsi = l64(c.rsp + 0x50ull);
    c.rax = rbx;
    c.rbx = l64(c.rsp + 0x48ull);
    c.rsp = addv(c, c.rsp, 0x30ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_0060BC70(CPUContext& c) {
    // PE 0x0060BC70..0x0060BCDD (.pdata-split: 0x60BC70 / 0x60BC98 / 0x60BCD4).
    if (l8(c.rcx + 8ull) != 0u) {
        uint64_t r8 = c.rcx;
        uint64_t mgr = l64(0x047A6990ull);
        c.r8 = l64(r8);
        c.rdx = l64(c.rdx);
        c.rcx = l64(mgr);
        ac_dispatch(c, l64(l64(c.rcx) + 0x28ull)); // tail jmp
        return;
    }
    uint64_t rbx = l64(c.rdx);
    if (rbx != 0ull) {
        uint64_t saved_rbx = c.rbx;
        c.rcx = l64(0x047A6980ull);
        c.rdx = rbx;
        push64(c, 0x0060BCB4ull); ac_dispatch(c, 0x0062D560ull);
        c.r8 = c.rax;
        c.rdx = rbx;
        c.rcx = l64(l64(0x047A6990ull));
        uint64_t vtbl = l64(c.rcx);
        c.rbx = saved_rbx;
        ac_dispatch(c, l64(vtbl + 0x28ull)); // tail jmp
        return;
    }
    c.rsp += 8;
}

static void override_0060E630(CPUContext& c) {
    // PE 0x0060E630..0x0060E739 (.pdata-split: 0x60E630 / 0x60E662 / 0x60E6E8).
    uint64_t rdi = c.rdx;
    uint64_t rsi = c.rcx;
    if (rdi == rsi) {
        c.rax = rsi;
        c.rsp += 8;
        return;
    }
    uint64_t saved_rsi = c.rsi;
    uint64_t saved_rdi = c.rdi;
    uint64_t rcx = l64(rdi + 0x18ull);
    if (rcx > l64(rsi + 0x10ull)) {
        uint64_t saved_rbx = c.rbx;
        uint64_t saved_rbp = c.rbp;
        uint32_t bytes = l32(rdi + 0x10ull) * 0x18u;
        c.r8 = l64(rsi);
        c.rcx = bytes;
        c.rdx = 8ull;
        push64(c, 0x0060E677ull); ac_dispatch(c, 0x00840310ull);
        uint64_t rbp = c.rax;
        uint64_t r8 = rbp;
        uint64_t cnt = l64(rdi + 0x18ull);
        for (uint64_t r9 = 0ull; r9 < cnt; ++r9) {
            if (r8 != 0ull) {
                uint64_t src = l64(rdi + 0x20ull) + r9 * 0x18ull;
                s64(r8, l64(src));
                s64(r8 + 8ull, l64(src + 8ull));
                s64(r8 + 0x10ull, l64(src + 0x10ull));
            }
            r8 += 0x18ull;
        }
        s64(rsi + 0x18ull, 0ull);
        c.rcx = rsi;
        c.rdx = rsi + 0x20ull;
        push64(c, 0x0060E6D0ull); ac_dispatch(c, 0x0060BC70ull);
        s64(rsi + 0x20ull, rbp);
        s64(rsi + 0x10ull, l64(rdi + 0x10ull));
        c.rbx = saved_rbx;
        c.rbp = saved_rbp;
    } else if (rcx != 0ull) {
        uint64_t dst = l64(rsi + 0x20ull);
        for (uint64_t idx = 0ull; idx < l64(rdi + 0x18ull); ++idx) {
            if (dst != 0ull) {
                uint64_t src = l64(rdi + 0x20ull) + idx * 0x18ull;
                s64(dst, l64(src));
                s64(dst + 8ull, l64(src + 8ull));
                s64(dst + 0x10ull, l64(src + 0x10ull));
            }
            dst += 0x18ull;
        }
    }
    s64(rsi + 0x18ull, l64(rdi + 0x18ull));
    c.rax = rsi;
    c.rsi = saved_rsi;
    c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_00610950(CPUContext& c) {
    // PE 0x00610950..0x00610A28 (.pdata-split: 0x610950 / 0x610969 / 0x610A06 / 0x610A1A).
    uint64_t rbx = c.rcx;
    if (l64(rbx + 0x20ull) != 0ull && l64(rbx + 0x18ull) != 0ull) {
        uint64_t saved_rdi = c.rdi;
        uint64_t saved_rsi = c.rsi;
        uint64_t saved_r14 = c.r14;
        uint64_t saved_rbp = c.rbp;
        uint64_t saved_rbx = c.rbx;
        for (uint64_t idx = 0ull; idx < l64(rbx + 0x18ull); ++idx) {
            uint64_t elem = l64(rbx + 0x20ull) + idx * 0x30ull;
            s64(elem + 0x18ull, 0ull);
            if (l8(elem + 8ull) != 0u) {
                c.r8 = l64(elem);
                c.rdx = l64(elem + 0x20ull);
                c.rcx = l64(l64(0x047A6990ull));
                push64(c, 0x006109DBull); ac_dispatch(c, l64(l64(c.rcx) + 0x28ull));
            } else {
                uint64_t r14 = l64(elem + 0x20ull);
                if (r14 != 0ull) {
                    c.rcx = l64(0x047A6980ull);
                    c.rdx = r14;
                    push64(c, 0x006109C4ull); ac_dispatch(c, 0x0062D560ull);
                    c.r8 = c.rax;
                    c.rdx = r14;
                    c.rcx = l64(l64(0x047A6990ull));
                    push64(c, 0x006109DBull); ac_dispatch(c, l64(l64(c.rcx) + 0x28ull));
                }
            }
        }
        c.rdi = saved_rdi;
        c.rsi = saved_rsi;
        c.r14 = saved_r14;
        c.rbp = saved_rbp;
        c.rbx = saved_rbx;
    }
    s64(rbx + 0x18ull, 0ull);
    c.rsp += 8;
}

static void override_0060E8E0(CPUContext& c) {
    // PE 0x0060E8E0..0x0060EA9D (.pdata-split: 0x60E8E0 / 0x60E8FB / 0x60E924 / 0x60E9B1).
    uint64_t rsi = c.rdx;
    uint64_t r14 = c.rcx;
    if (rsi == r14) {
        c.rax = r14;
        c.rsp += 8;
        return;
    }
    uint64_t saved_rbx = c.rbx;
    uint64_t saved_rbp = c.rbp;
    uint64_t saved_rdi = c.rdi;
    uint64_t saved_r15 = c.r15;
    if (l64(rsi + 0x18ull) > l64(r14 + 0x10ull)) {
        uint64_t saved_r12 = c.r12;
        uint32_t bytes = l32(rsi + 0x10ull) * 0x30u;
        c.r8 = l64(r14);
        c.rcx = bytes;
        c.rdx = 8ull;
        push64(c, 0x0060E934ull); ac_dispatch(c, 0x00840310ull);
        uint64_t r12 = c.rax;
        uint64_t rbx = c.rax;
        for (uint64_t idx = 0ull; idx < l64(rsi + 0x18ull); ++idx) {
            if (rbx != 0ull) {
                uint64_t src = l64(rsi + 0x20ull) + idx * 0x30ull;
                s64(rbx, l64(src));
                s64(rbx + 8ull, l64(src + 8ull));
                s64(rbx + 0x10ull, 0ull);
                s64(rbx + 0x18ull, 0ull);
                s64(rbx + 0x20ull, 0ull);
                c.rcx = rbx;
                c.rdx = src;
                push64(c, 0x0060E976ull); ac_dispatch(c, 0x0060E630ull);
            }
            rbx += 0x30ull;
        }
        c.rcx = r14;
        push64(c, 0x0060E98Full); ac_dispatch(c, 0x00610950ull);
        c.rdx = r14 + 0x20ull;
        c.rcx = r14;
        push64(c, 0x0060E99Bull); ac_dispatch(c, 0x0060BC70ull);
        s64(r14 + 0x20ull, r12);
        s64(r14 + 0x10ull, l64(rsi + 0x10ull));
        c.r12 = saved_r12;
    } else {
        for (uint64_t idx = 0ull; idx < l64(r14 + 0x18ull); ++idx) {
            uint64_t elem = l64(r14 + 0x20ull) + idx * 0x30ull;
            s64(elem + 0x18ull, 0ull);
            if (l8(elem + 8ull) != 0u) {
                c.r8 = l64(elem);
                c.rdx = l64(elem + 0x20ull);
                c.rcx = l64(l64(0x047A6990ull));
                push64(c, 0x0060EA19ull); ac_dispatch(c, l64(l64(c.rcx) + 0x28ull));
            } else {
                uint64_t rbp = l64(elem + 0x20ull);
                if (rbp != 0ull) {
                    c.rcx = l64(0x047A6980ull);
                    c.rdx = rbp;
                    push64(c, 0x0060EA02ull); ac_dispatch(c, 0x0062D560ull);
                    c.r8 = c.rax;
                    c.rdx = rbp;
                    c.rcx = l64(l64(0x047A6990ull));
                    push64(c, 0x0060EA19ull); ac_dispatch(c, l64(l64(c.rcx) + 0x28ull));
                }
            }
        }
        uint64_t rbx = l64(r14 + 0x20ull);
        for (uint64_t idx = 0ull; idx < l64(rsi + 0x18ull); ++idx) {
            if (rbx != 0ull) {
                uint64_t src = l64(rsi + 0x20ull) + idx * 0x30ull;
                s64(rbx, l64(src));
                s64(rbx + 8ull, l64(src + 8ull));
                s64(rbx + 0x10ull, 0ull);
                s64(rbx + 0x18ull, 0ull);
                s64(rbx + 0x20ull, 0ull);
                c.rcx = rbx;
                c.rdx = src;
                push64(c, 0x0060EA66ull); ac_dispatch(c, 0x0060E630ull);
            }
            rbx += 0x30ull;
        }
    }
    s64(r14 + 0x18ull, l64(rsi + 0x18ull));
    c.rax = r14;
    c.rbx = saved_rbx;
    c.rbp = saved_rbp;
    c.rdi = saved_rdi;
    c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_0060F460(CPUContext& c) {
    // PE 0x0060F460..0x0060F53F (.pdata-split: 0x60F460 / 0x60F471 / 0x60F53F).
    uint32_t ebp = (uint32_t)c.r9d;
    if (ebp == 0u) {
        c.rsp += 8;
        return;
    }
    uint64_t saved_rbx = c.rbx;
    uint64_t saved_rbp = c.rbp;
    uint64_t saved_rsi = c.rsi;
    uint64_t saved_rdi = c.rdi;
    uint64_t saved_r12 = c.r12;
    uint64_t saved_r14 = c.r14;
    uint64_t saved_r15 = c.r15;
    uint64_t r14 = c.rdx;
    uint64_t r15 = c.rcx;
    for (uint32_t i = 0u; i < ebp; ++i) {
        uint64_t rdi = r14;
        r14 = l64(r14 + 0x20ull);
        s64(rdi + 0x20ull, 0ull);
        s64(rdi + 8ull, 0ull);
        s64(rdi + 0x18ull, 0ull);
        s32(rdi, 0u);
        s64(rdi + 0x10ull, r15);
        uint64_t rsi = l64(r15 + 0x20ull);
        uint64_t rbx = l64(rsi + 0x10ull);
        c.rcx = rbx;
        push64(c, 0x0060F4CDull); ac_dispatch(c, 0x0061CE70ull);
        uint64_t node = c.rax;
        if (node == 0ull) {
            uint64_t rd = l64(rbx + 0x20ull);
            if (rd == 0ull || ((l64(rbx + 0x28ull) - rd) >> 4) == 0ull) {
                c.r8 = l64(rbx + 0x38ull);
                c.rdx = 8ull;
                c.rcx = 0x10ull;
                push64(c, 0x0060F4FCull); ac_dispatch(c, 0x00840310ull);
                node = c.rax;
                if (node != 0ull) s64(node, 0ull);
            }
        }
        c.rdx = node;
        s64(node + 8ull, rdi);
        c.rcx = rsi;
        push64(c, 0x0060F518ull); ac_dispatch(c, 0x0061D170ull);
    }
    c.r12 = saved_r12;
    c.rdi = saved_rdi;
    c.rsi = saved_rsi;
    c.rbp = saved_rbp;
    c.rbx = saved_rbx;
    c.r14 = saved_r14;
    c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_0060EAA0(CPUContext& c) {
    // PE 0x0060EAA0..0x0060EB49 (.pdata-split: 0x60EAA0 / 0x60EAB6 / 0x60EB19 / 0x60EB41).
    push64(c, c.rbx);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    uint64_t rbx = c.rcx;
    uint64_t rdx = c.rdx;
    if (rdx != rbx) {
        uint64_t saved_rdi = c.rdi;
        uint64_t new_ptr = l64(rdx + 0x10ull);
        uint64_t old_ptr = l64(rbx + 0x10ull);
        if (old_ptr != new_ptr) {
            if (new_ptr != 0) {
                __atomic_fetch_add((uint32_t*)xlate(new_ptr), 1u, __ATOMIC_SEQ_CST);
                new_ptr = l64(rdx + 0x10ull);
                s64(rbx + 0x10ull, new_ptr);
            } else {
                s64(rbx + 0x10ull, 0ull);
            }
            if (old_ptr != 0) {
                uint32_t prev = __atomic_fetch_add((uint32_t*)xlate(old_ptr), 0xFFFFFFFFu, __ATOMIC_SEQ_CST);
                if (prev == 1u) {
                    if (l8(rbx + 8ull) != 0u) {
                        uint64_t mgr = l64(l64(0x047A6990ull));
                        c.r8 = l64(rbx);
                        c.rdx = old_ptr;
                        c.rcx = mgr;
                        push64(c, 0x0060EB0Bull); ac_dispatch(c, l64(l64(mgr) + 0x28ull));
                    } else {
                        c.rcx = l64(0x047A6980ull);
                        c.rdx = old_ptr;
                        push64(c, 0x0060EB25ull); ac_dispatch(c, 0x0062D560ull);
                        c.r8 = c.rax;
                        c.rdx = old_ptr;
                        uint64_t mgr = l64(l64(0x047A6990ull));
                        c.rcx = mgr;
                        push64(c, 0x0060EB3Cull); ac_dispatch(c, l64(l64(mgr) + 0x28ull));
                    }
                }
            }
        }
        c.rdi = saved_rdi;
    }
    c.rax = rbx;
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_005CF960(CPUContext& c) {
    // Complete PE 0x005CF960..0x005CFA6B (.pdata-split: 0x5CF960 /
    // 0x5CF990 / 0x5CFA1F). The generated reallocation path returns before
    // 0x5CF990, leaking its frame and corrupting every outer vector operation.
    s64(c.rsp + 0x10ull, c.rbx);
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    c.rdi = c.rdx;
    c.rbx = c.rcx;
    subv(c, c.rdx, c.rcx, 8);
    if (cond(c.flags, 4)) {
        c.rax = c.rbx;
        c.rbx = l64(c.rsp + 0x38ull);
        c.rsp = addv(c, c.rsp, 0x20ull, 8);
        c.rdi = pop64(c);
        c.rsp += 8;
        return;
    }
    c.r8 = l64(c.rdx + 0x10ull);
    subv(c, c.r8, l64(c.rcx + 8ull), 8);
    if (cond(c.flags, 6)) { sub_005CFA1F(c); return; }

    c.rax = l64(c.rdx + 8ull);
    c.rdx = 0xFFFFFFFEu;
    s64(c.rsp + 0x30ull, c.rsi);
    c.rcx = c.rax + c.rax * 2ull;
    c.rcx = shlv(c, c.rcx, 3ull, 8);
    c.rax = c.rcx - 1ull;
    subv(c, c.rax, c.rdx, 8);
    if (cond(c.flags, 7)) {
        c.rsi = (uint32_t)xorv(c, c.esi, c.esi, 4);
    } else {
        c.r8 = (uint32_t)xorv(c, c.r8d, c.r8d, 4);
        c.r9 = 0x40100001u;
        c.rdx = (uint32_t)(c.r8 + 8ull);
        push64(c, 0x005CF9B8ull);
        sub_0081FFB0(c);
        c.rsi = c.rax;
    }

    c.r8 = l64(c.rdi + 0x10ull);
    c.rdx = c.rsi;
    c.rax = l64(c.rdi + 0x18ull);
    andv(c, c.r8, c.r8, 8);
    if (!cond(c.flags, 4)) {
        do {
            c.rcx = c.rdx;
            c.rdx = addv(c, c.rdx, 0x18ull, 8);
            andv(c, c.rcx, c.rcx, 8);
            if (!cond(c.flags, 4)) {
                c.xmm[0].f = _mm_loadu_ps((const float*)xlate(c.rax));
                sps(c.rcx, c.xmm[0].f);
                c.xmm[1].d = _mm_load_sd((const double*)xlate(c.rax + 0x10ull));
                _mm_store_sd((double*)xlate(c.rcx + 0x10ull), c.xmm[1].d);
            }
            c.rax = addv(c, c.rax, 0x18ull, 8);
            c.r8 = subv(c, c.r8, 1ull, 8);
        } while (cond(c.flags, 5));
    }

    c.rcx = l64(c.rbx + 0x18ull);
    s64(c.rbx + 0x10ull, 0ull);
    andv(c, c.rcx, c.rcx, 8);
    if (!cond(c.flags, 4)) {
        push64(c, 0x005CFA0Cull);
        sub_00820020(c);
    }
    c.rax = l64(c.rdi + 8ull);
    s64(c.rbx + 0x18ull, c.rsi);
    c.rsi = l64(c.rsp + 0x30ull);
    s64(c.rbx + 8ull, c.rax);
    c.rax = l64(c.rdi + 0x10ull);
    s64(c.rbx + 0x10ull, c.rax);
    c.rax = c.rbx;
    c.rbx = l64(c.rsp + 0x38ull);
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_005D8B80(CPUContext& c) {
    // Complete PE 0x005D8B80..0x005D8D57 (.pdata-split: 0x5D8B80 /
    // 0x5D8C90 / 0x5D8D2A). Both generated nonterminal chunks return early;
    // the first skips vector growth and the second skips element insertion.
    auto epilogue = [&]() {
        c.rsp = addv(c, c.rsp, 0x60ull, 8);
        c.rdi = pop64(c);
        c.rsi = pop64(c);
        c.rbx = pop64(c);
        c.rsp += 8;
    };
    auto insert = [&]() { sub_005D8D2A(c); };

    s64(c.rsp + 0x10ull, c.rdx);
    push64(c, c.rbx);
    push64(c, c.rsi);
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x60ull, 8);
    c.rsi = c.rdx;
    c.rbx = c.rcx;
    c.rdx = l64(c.rcx + 0x10ull);
    c.rdi = (uint32_t)xorv(c, c.edi, c.edi, 4);
    c.rcx = l64(c.rcx + 8ull);
    s64(c.rsp + 0x80ull, c.rdx);
    subv(c, c.rdx, c.rcx, 8);
    if (cond(c.flags, 2)) { insert(); return; }
    andv(c, c.rdx, c.rdx, 8);
    if (cond(c.flags, 4)) goto grow;
    c.r8 = l64(c.rbx + 0x18ull);
    subv(c, c.rsi, c.r8, 8);
    if (cond(c.flags, 2)) goto grow;
    c.rax = shlv(c, c.rcx, 5ull, 8);
    c.rax = addv(c, c.rax, 0xFFFFFFFFFFFFFFE0ull, 8);
    c.rax = addv(c, c.rax, c.r8, 8);
    subv(c, c.rsi, c.rax, 8);
    if (cond(c.flags, 7)) goto grow;

    c.rdx = c.rbx;
    s64(c.rsp + 0x38ull, c.rdi);
    c.rcx = c.rsp + 0x30ull;
    s64(c.rsp + 0x48ull, c.rdi);
    s64(c.rsp + 0x40ull, c.rdi);
    push64(c, 0x005D8BF6ull);
    sub_005CFA70(c);
    c.rdx = c.rsi;
    c.rcx = c.rsp + 0x30ull;
    push64(c, 0x005D8C03ull);
    sub_005D8B80(c);
    c.rax = c.rsp + 0x30ull;
    subv(c, c.rbx, c.rax, 8);
    if (cond(c.flags, 4)) goto destroy_temp;
    c.rcx = l64(c.rbx + 0x18ull);
    c.rax = l64(c.rsp + 0x48ull);
    s64(c.rbx + 0x18ull, c.rax);
    c.rax = l64(c.rsp + 0x38ull);
    s64(c.rsp + 0x48ull, c.rcx);
    c.rcx = l64(c.rbx + 8ull);
    s64(c.rbx + 8ull, c.rax);
    c.rax = l64(c.rsp + 0x40ull);
    s64(c.rsp + 0x38ull, c.rcx);
    c.rcx = l64(c.rbx + 0x10ull);
    s64(c.rbx + 0x10ull, c.rax);
    s64(c.rsp + 0x40ull, c.rcx);
destroy_temp:
    c.rcx = c.rsp + 0x30ull;
    push64(c, 0x005D8C4Dull);
    sub_00D6C0C0(c);
    c.rcx = l64(c.rsp + 0x48ull);
    andv(c, c.rcx, c.rcx, 8);
    if (cond(c.flags, 4)) { epilogue(); return; }
    push64(c, 0x005D8C60ull);
    sub_00820020(c);
    epilogue();
    return;

grow:
    c.r8 = c.rdx + 1ull;
    s64(c.rsp + 0x90ull, c.r8);
    subv(c, c.rcx, c.r8, 8);
    if (cond(c.flags, 3)) { insert(); return; }
    c.rsi = l64(c.rbx + 0x18ull);
    c.rax = shrv(c, c.rcx, 1ull, 8);
    c.r9 = 0xFFFFFFFEu;
    c.rcx = addv(c, c.rcx, c.rax, 8);
    const uint64_t frame_rsp = c.rsp;
    sub_005D8C90(c);
    if (c.rsp == frame_rsp) {
        insert();
    }
}

static void override_006305F8(CPUContext& c) {
    // Complete the nonvirtual half of PE 0x006305B0..0x006306CC. The
    // generated 0x6305F8 / 0x63060D / 0x630682 chunks all drop their original
    // fallthrough, skipping the index update, virtual handoff, and unlock.
    s64(c.rsp + 0x40ull, c.rbp);
    c.r8 = (uint32_t)xorv(c, c.r8d, c.r8d, 4);
    c.rbp = l64(c.rsp + 0x60ull);
    andv(c, c.rbp, c.rbp, 8);
    const uint64_t frame_rsp = c.rsp;
    if (!cond(c.flags, 4)) {
        c.rax = c.r15;
        sub_0063060D(c);
    }
    if (c.rsp == frame_rsp) {
        sub_00630682(c);
    }
    if (c.rsp == frame_rsp) {
        sub_006306B1(c);
    }
}

static void override_0062FFD0(CPUContext& c) {
    // Complete PE 0x0062FFD0..0x00630070 (.pdata-split: 0x62FFD0 /
    // 0x630003 / 0x630060, with the shared epilogue at 0x630066). The
    // generated 0x630003 branch targets uncomposed 0x630066 directly.
    const uint64_t key = c.rcx;
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    c.rdi = 0x047A57E8ull;
    c.rdx = (uint32_t)xorv(c, c.edx, c.edx, 4);
    c.r8 = c.rdi;
    bool found = false;
    do {
        c.rax = l64(c.r8);
        andv(c, c.rax, c.rax, 8);
        if (cond(c.flags, 4)) { found = true; break; }
        subv(c, l64(c.rax + 0x28ull), key, 8);
        if (cond(c.flags, 4)) { found = true; break; }
        c.rdx = (uint32_t)incv(c, c.edx, 4);
        c.r8 = addv(c, c.r8, 8ull, 8);
        subv(c, c.edx, 1ull, 4);
    } while (cond(c.flags, 2));

    if (found) {
        s64(c.rsp + 0x40ull, c.rbx);
        c.rbx = (uint32_t)c.edx;
        c.rdx = 0;
        const uint64_t counter = c.rdx + c.rbx * 4ull + 0x047A6950ull;
        s32(counter, (uint32_t)incv(c, l32(counter), 4));
        subv(c, l32(counter), 1ull, 4);
        if (!cond(c.flags, 5)) {
            c.rax = imul3(c, c.rbx, 0xB8ull, 8);
            c.r10 = addv(c, c.rdx + 0x047A57F0ull, c.rax, 8);
            if (cond(c.flags, 4)) {
                c.rax = (uint32_t)xorv(c, c.eax, c.eax, 4);
                s64(c.rdi + c.rbx * 8ull, c.rax);
            } else {
                c.rdx = 0x30u;
                s32(c.rsp + 0x20ull, 0u);
                c.r9 = key;
                c.rcx = c.r10;
                c.r8 = (uint32_t)(c.edx - 0x28u);
                push64(c, 0x00630051ull);
                ac_dispatch(c, 0x006255F0ull);
                s64(c.rdi + c.rbx * 8ull, c.rax);
            }
        }
        c.rbx = l64(c.rsp + 0x40ull);
    } else {
        c.rax = (uint32_t)xorv(c, c.eax, c.eax, 4);
    }
    c.rsp = addv(c, c.rsp, 0x30ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_00620500(CPUContext& c) {
    // PE 0x00620500..0x006205D3. sub_00614B30 currently returns with a code
    // address in the caller-saved manager slot. Preserve the complete
    // nonvolatile ABI state in host locals and restore the expected stack
    // pointer at this call boundary before doing the final path resolution.
    const uint64_t entry_rsp = c.rsp;
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp;
    const uint64_t saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13;
    const uint64_t saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t manager = c.rcx;
    const uint64_t input = c.rdx;

    uint32_t len = 0;
    while (l8(input + len) != 0) ++len;
    auto finish = [&](bool ok) {
        c.al = ok ? 1u : 0u;
        c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
        c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
        c.rsp = entry_rsp + 8;
    };
    auto report_error = [&](uint32_t code) {
        c.rdx = (uint64_t)&code;
        c.rcx = 0;
        push64(c, code == 1 ? 0x00620570ull : 0x006205A1ull);
        ac_dispatch(c, l64(0x03BF06F0ull));
        finish(false);
    };

    if (len > 0xFEu) { report_error(1); return; }
    c.rcx = manager;
    c.rdx = input;
    push64(c, 0x00620588ull);
    sub_00614B30(c);
    c.rsp = entry_rsp;
    if ((uint8_t)c.al == 0) { report_error(9); return; }

    c.r8 = manager + 0x3A0ull;
    c.r9 = 0xFFull;
    c.rdx = input;
    c.rcx = manager;
    push64(c, 0x006205C6ull);
    sub_0061E4E0(c);
    finish(true);
}

static void override_0061E4E0(CPUContext& c) {
    // PE 0x0061E4E0..0x0061E6AC. This resolver is recursive and originally
    // keeps the manager and current list node in guest stack-home slots. After
    // several valid levels, a code address is read back as the manager. Keep
    // that state in host locals while preserving the original lock, compare,
    // recursion, bounded copy, and suffix-append operations.
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp;
    const uint64_t saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t manager = c.rcx;
    const uint64_t input = c.rdx;
    const uint64_t output = c.r8;
    const uint32_t capacity = (uint32_t)c.r9d;

    c.rcx = manager + 0x348ull;
    push64(c, 0x0061E50Full);
    ac_dispatch(c, 0x00631B80ull);

    uint64_t found = 0;
    uint32_t found_len = 0;
    for (uint64_t node = l64(manager + 0x338ull); node != 0 && found == 0; node = l64(node + 8ull)) {
        const uint64_t node_text = l64(node + 0x18ull);
        uint32_t len = 0;
        while (l8(node_text + len) != 0) ++len;
        c.rcx = input;
        c.rdx = node_text;
        c.r8 = len;
        push64(c, 0x0061E58Cull);
        sub_0325F350(c);
        if ((uint32_t)c.eax == 0) {
            found = node;
            found_len = len;
        }
    }

    c.rcx = manager + 0x348ull;
    push64(c, 0x0061E5B9ull);
    ac_dispatch(c, 0x00636CA0ull);

    auto copy_bounded = [](uint64_t dst, uint64_t src, uint32_t cap) {
        if (dst == 0 || cap == 0) return;
        uint32_t pos = 0;
        while (pos + 1 < cap) {
            uint8_t ch = l8(src + pos);
            if (ch == 0) break;
            s8(dst + pos, ch);
            ++pos;
        }
        s8(dst + pos, 0u);
    };

    if (found != 0) {
        char resolved[256];
        std::memset(resolved, 0, sizeof(resolved));
        c.rcx = manager;
        c.rdx = l64(found + 0x20ull);
        c.r8 = (uint64_t)resolved;
        c.r9 = 0xFFull;
        push64(c, 0x0061E5DEull);
        override_0061E4E0(c);
        copy_bounded(output, (uint64_t)resolved, capacity);
        c.rcx = output;
        c.rdx = input + found_len;
        c.r8 = capacity;
        push64(c, 0x0061E644ull);
        ac_dispatch(c, 0x0060BD80ull);
    } else {
        copy_bounded(output, input, capacity);
    }

    c.rbx = saved_rbx;
    c.rbp = saved_rbp;
    c.rsi = saved_rsi;
    c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_00615780(CPUContext& c) {
    // Complete PE 0x00615780..0x00615ED8. The generated .pdata chunks
    // 0x615780 / 0x6157E1 / 0x615EC7 were emitted as independent host
    // functions, but the first two ended with a bare host return instead of
    // their original fallthrough. Compose the unchanged chunks so both the
    // work in 0x6157E1 and the shared epilogue always execute with the
    // original guest stack layout.
    s32(c.rsp + 0x20ull, (uint32_t)c.r9d);
    push64(c, c.rbp);
    push64(c, c.r12);
    push64(c, c.r13);
    push64(c, c.r14);
    push64(c, c.r15);
    c.rbp = c.rsp - 0xA0ull;
    c.rsp = subv(c, c.rsp, 0x1A0ull, 8);
    c.r14 = (uint32_t)xorv(c, c.r14d, c.r14d, 4);
    c.r15 = c.r8;
    s32(c.rsp + 0x30ull, (uint32_t)c.r14d);
    c.r13 = c.rcx;
    push64(c, 0x006157B0ull);
    sub_0061E4E0(c);
    c.rax = l64(c.rbp + 0x100ull);
    c.rdx = c.r15;
    c.r9 = (uint32_t)l32(c.rbp + 0xF8ull);
    c.rcx = c.r13;
    c.r8 = l64(c.rbp + 0xF0ull);
    s64(c.rsp + 0x20ull, c.rax);
    push64(c, 0x006157D5ull);
    sub_0061F740(c);
    c.r12 = c.rax;
    andv(c, c.rax, c.rax, 8);
    if (cond(c.flags, 5)) {
        ac_dispatch(c, 0x00615EC7ull);
        return;
    }
    const uint64_t frame_rsp = c.rsp;
    sub_006157E1(c);
    if (c.rsp == frame_rsp) {
        ac_dispatch(c, 0x00615EC7ull);
    }
}

static void override_0061A670(CPUContext& c) {
    // Complete PE 0x0061A670..0x0061A74E (.pdata-split: 0x61A670 /
    // 0x61A6AA / 0x61A72D). Both terminal chunks include the full epilogue.
    s64(c.rsp + 0x18ull, c.rbx);
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    c.rbx = c.rdx;
    s64(c.rsp + 0x20ull, 0ull);
    c.rdx = l64(c.rdx + 0x18ull);
    c.r8 = c.rsp + 0x48ull;
    c.r9 = (uint32_t)xorv(c, c.r9d, c.r9d, 4);
    c.rdi = c.rcx;
    push64(c, 0x0061A69Aull);
    sub_0061F740(c);
    andv(c, c.rax, c.rax, 8);
    if (cond(c.flags, 5)) {
        sub_0061A72D(c);
        return;
    }
    c.rcx = c.rdi + 0x348ull;
    sub_0061A6AA(c);
}

static void override_0061B3C0(CPUContext& c) {
    // Complete PE 0x0061B3C0..0x0061B4A6 (.pdata-split: 0x61B3C0 /
    // 0x61B3F7 / 0x61B486). The generated first chunk dropped both the
    // normal scan fallthrough and the shared epilogue, leaking 0x38 bytes of
    // guest stack and corrupting every nonvolatile register it had saved.
    s64(c.rsp + 0x10ull, c.rbp);
    s64(c.rsp + 0x18ull, c.rsi);
    s64(c.rsp + 0x20ull, c.rdi);
    push64(c, c.r12);
    push64(c, c.r14);
    push64(c, c.r15);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    c.sil = (uint8_t)xorv(c, c.sil, c.sil, 1);
    c.rdi = c.rcx + 0x30ull;
    c.rbp = (uint32_t)xorv(c, c.ebp, c.ebp, 4);
    c.r15 = c.r8;
    c.r12 = c.rdx;
    c.r14 = c.rcx;
    const uint64_t frame_rsp = c.rsp;
    subv(c, l32(c.rcx + 0x430ull), c.ebp, 4);
    if (cond(c.flags, 5)) {
        sub_0061B3F7(c);
    }
    if (c.rsp == frame_rsp) {
        // 0x61B4A0 is the empty-list entry to this same epilogue.
        c.rax = (uint32_t)(uint8_t)c.sil;
        sub_0061B486(c);
    }
}

static void override_0061DDA0(CPUContext& c) {
    // Complete PE 0x0061DDA0..0x0061DF8E (.pdata-split: 0x61DDA0 /
    // 0x61DDFA / 0x61DF78, with cold exits 0x61DF8F and 0x61DFAF).
    s64(c.rsp + 0x10ull, c.rbx);
    s64(c.rsp + 0x18ull, c.rsi);
    s64(c.rsp + 0x20ull, c.rdi);
    push64(c, c.r14);
    c.rsp = subv(c, c.rsp, 0x60ull, 8);
    c.rbx = c.rcx;
    c.r14 = (uint32_t)c.edx;
    c.rcx = (uint32_t)l32(c.rcx + 0x8E8ull);
    c.rsi = (uint32_t)xorv(c, c.esi, c.esi, 4);
    c.rcx = (uint32_t)imul2(c, c.ecx, c.edx, 4);
    c.r8 = l64(c.rbx + 0x658ull);
    c.rdx = (uint32_t)l32(c.rbx + 0x718ull);
    push64(c, 0x0061DDD8ull);
    sub_0060BCE0(c);
    s64(c.rsp + 0x28ull, c.rax);
    c.rdi = c.rax;
    andv(c, c.rax, c.rax, 8);
    if (cond(c.flags, 4)) {
        c.rax = c.rsi;
        sub_0061DF78(c);
        return;
    }
    c.r8 = l64(c.rbx + 0x658ull);
    c.rcx = (uint32_t)(c.r14 + c.r14 * 8);
    c.rcx = (uint32_t)shlv(c, c.ecx, 0x3ull, 4);
    c.rdx = (uint32_t)(c.rsi + 8ull);
    const uint64_t frame_rsp = c.rsp;
    sub_0061DDFA(c);
    // The cold 0x61DF8F allocation-failure path already ran the epilogue.
    if (c.rsp != frame_rsp) return;
    sub_0061DF78(c);
}

static void override_0061DFC0(CPUContext& c) {
    // Complete PE 0x0061DFC0..0x0061E1A1 (.pdata-split: 0x61DFC0 /
    // 0x61DFD6 / 0x61E194).
    push64(c, c.rsi);
    push64(c, c.r15);
    c.rsp = subv(c, c.rsp, 0x38ull, 8);
    c.r15 = (uint32_t)c.edx;
    c.rsi = c.rcx;
    const uint64_t frame_rsp = c.rsp;
    andv(c, c.edx, c.edx, 4);
    if (cond(c.flags, 5)) sub_0061DFD6(c);
    if (c.rsp == frame_rsp) sub_0061E194(c);
}

static void override_0061F740(CPUContext& c) {
    // Complete PE 0x0061F740..0x0061F8EE (.pdata-split: 0x61F740 /
    // 0x61F7A7 / 0x61F8D4). In particular, a non-empty list must execute the
    // 0x61F7A7 scan before reaching the common 0x61F8D4 epilogue; the empty
    // list tail-jumps there directly. Both generated predecessor chunks had
    // dropped those fallthroughs, leaking their 0x68-byte guest frame.
    s64(c.rsp + 0x18ull, c.r8);
    s64(c.rsp + 0x10ull, c.rdx);
    push64(c, c.rbx);
    push64(c, c.rbp);
    push64(c, c.rsi);
    push64(c, c.rdi);
    push64(c, c.r12);
    push64(c, c.r13);
    push64(c, c.r15);
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    c.rsi = (uint32_t)xorv(c, c.esi, c.esi, 4);
    c.rbp = (uint32_t)xorv(c, c.ebp, c.ebp, 4);
    c.rdi = (uint32_t)xorv(c, c.edi, c.edi, 4);
    c.r12 = (uint32_t)c.r9d;
    c.r15 = c.rcx;
    c.r10 = (uint32_t)c.r9d;
    andv(c, c.r9d, c.r9d, 4);
    if (cond(c.flags, 5)) {
        do {
            c.rax = (uint32_t)(c.r10 - 1ull);
            c.rdi = (uint32_t)incv(c, c.edi, 4);
            c.r10 = (uint32_t)andv(c, c.r10d, c.eax, 4);
        } while (cond(c.flags, 5));
    }
    c.r13 = c.rcx + 0x348ull;
    c.rcx = c.r13;
    s64(c.rsp + 0x70ull, c.r13);
    push64(c, 0x0061F78Full);
    ac_dispatch(c, 0x00631B80ull);
    const uint64_t frame_rsp = c.rsp;
    c.rbx = l64(c.r15 + 0x328ull);
    andv(c, c.rbx, c.rbx, 8);
    if (cond(c.flags, 5)) {
        c.r13 = l64(c.rsp + 0x80ull);
        sub_0061F7A7(c);
    }
    if (c.rsp == frame_rsp) {
        ac_dispatch(c, 0x0061F8D4ull);
    }
}

static void override_0061E890(CPUContext& c) {
    // PE 0x0061E890..0x0061E919 (.pdata-split: 0x61E890 / 0x61E89B / 0x61E904).
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    uint64_t saved_rbx = c.rbx;
    s64(c.rsp + 0x40ull, saved_rbx);
    uint64_t rdi = c.rcx;

    c.rcx = rdi;
    c.rdx = 0x80000005ull;
    push64(c, 0x0061E8A8ull); ac_dispatch(c, 0x0061E920ull);
    if ((uint8_t)c.al != 0u) {
        c.rax = 0x80000005ull;
        c.rcx = 0ull;
        ac_cpuid(c, c.eax, c.ecx);
        uint32_t v = ((uint32_t)c.edx >> 24) + ((uint32_t)c.ecx >> 24);
        s32(rdi + 0xCull, v);
    } else {
        s32(rdi + 0xCull, 0xFFFFFFFFu);
    }

    c.rcx = rdi;
    c.rdx = 0x80000006ull;
    push64(c, 0x0061E8D6ull); ac_dispatch(c, 0x0061E920ull);
    if ((uint8_t)c.al != 0u) {
        c.rax = 0x80000006ull;
        c.rcx = 0ull;
        ac_cpuid(c, c.eax, c.ecx);
        s32(rdi + 0x10ull, (uint32_t)c.ecx >> 16);
    } else {
        s32(rdi + 0x10ull, 0xFFFFFFFFu);
    }

    s32(rdi + 0x14ull, 0xFFFFFFFFu);
    c.rbx = saved_rbx;
    c.al = (l32(rdi + 0xCull) != 0xFFFFFFFFu || l32(rdi + 0x10ull) != 0xFFFFFFFFu) ? 1u : 0u;
    c.rsp = addv(c, c.rsp, 0x30ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_0061EBB0(CPUContext& c) {
    // PE 0x0061EBB0..0x0061EF55 (quarantined for multi-byte NOPs; CPUID leaf 2 cache-descriptor decoder).
    uint64_t r13 = c.rcx;
    int32_t r10d = -1, edi = -1, esi = -1, r11d = -1, ebp = -1, r8d = -1, r9d = -1;
    int32_t iter_cnt = 0;
    while (true) {
        CPUContext tmp{};
        ac_cpuid(tmp, 2u, 0u);
        uint32_t eax_orig = (uint32_t)tmp.rax;
        uint32_t ebx_v = (uint32_t)tmp.rbx;
        uint32_t ecx_v = (uint32_t)tmp.rcx;
        uint32_t edx_v = (uint32_t)tmp.rdx;
        bool fail = false;
        for (int idx = 0; idx < 15; ++idx) {
            uint32_t desc = 0;
            switch (idx) {
                case 0:  desc = (eax_orig >> 8) & 0xFFu; break;
                case 1:  desc = (eax_orig >> 16) & 0xFFu; break;
                case 2:  desc = eax_orig >> 24; break;
                case 3:  desc = ebx_v & 0xFFu; break;
                case 4:  desc = (ebx_v >> 8) & 0xFFu; break;
                case 5:  desc = (ebx_v >> 16) & 0xFFu; break;
                case 6:  desc = ebx_v >> 24; break;
                case 7:  desc = ecx_v & 0xFFu; break;
                case 8:  desc = (ecx_v >> 8) & 0xFFu; break;
                case 9:  desc = (ecx_v >> 16) & 0xFFu; break;
                case 10: desc = ecx_v >> 24; break;
                case 11: desc = edx_v & 0xFFu; break;
                case 12: desc = (edx_v >> 8) & 0xFFu; break;
                case 13: desc = (edx_v >> 16) & 0xFFu; break;
                case 14: desc = edx_v >> 24; break;
            }
            if (desc > 0x9Bu) { fail = true; break; }
            uint8_t cls = l8(0x0061F020ull + desc);
            switch (cls) {
                case 0x00: break;
                case 0x01: if (r10d < 4) r10d = 4; break;
                case 0x02: if (r10d < 0x1000) r10d = 0x1000; break;
                case 0x03: if (edi < 4) edi = 4; break;
                case 0x04: if (edi < 0x1000) edi = 0x1000; break;
                case 0x05: if (esi < 8) esi = 8; break;
                case 0x06: if (esi < 0x10) esi = 0x10; break;
                case 0x07: if (r11d < 8) r11d = 8; break;
                case 0x08: if (r11d < 0x10) r11d = 0x10; break;
                case 0x09: if (r8d < 0x60) r8d = 0x60; break;
                case 0x0A: if (r9d < 0x200) r9d = 0x200; break;
                case 0x0B: if (r9d < 0x400) r9d = 0x400; break;
                case 0x0C: if (r9d < 0x800) r9d = 0x800; break;
                case 0x0D: if (r9d < 0x1000) r9d = 0x1000; break;
                case 0x0E: case 0x18: if (r8d < 0x80) r8d = 0x80; break;
                case 0x0F: case 0x19: if (r8d < 0x100) r8d = 0x100; break;
                case 0x10: if (r8d < 0) r8d = 0; break;
                case 0x11: case 0x1A: if (r8d < 0x200) r8d = 0x200; break;
                case 0x12: case 0x1B: if (r8d < 0x400) r8d = 0x400; break;
                case 0x13: if (r8d < 0x800) r8d = 0x800; break;
                case 0x14: if (r11d < 0x20) r11d = 0x20; break;
                case 0x15: if (ebp < 0xC) ebp = 0xC; break;
                case 0x16: if (ebp < 0x10) ebp = 0x10; break;
                case 0x17: if (ebp < 0x20) ebp = 0x20; break;
                case 0x1C: if (r9d < 0x800) r9d = 0x800; break;
                case 0x1D: if (r9d < 0x1000) r9d = 0x1000; break;
                case 0x1E: if (r9d < 0x2000) r9d = 0x2000; break;
                case 0x1F: if (r9d < 0xC18) r9d = 0xC18; break;
                case 0x20: case 0x21: if (r10d < 0x40000) r10d = 0x40000; break;
                default: fail = true; break;
            }
            if (fail) break;
        }
        if (fail) {
            c.al = 0u;
            c.rsp += 8;
            return;
        }
        ++iter_cnt;
        if ((int32_t)(eax_orig & 0xFFu) <= iter_cnt) break;
    }

    if (esi == -1) {
        s32(r13 + 0xCull, (uint32_t)((r11d == -1) ? ebp : r11d));
    } else if (r11d == -1) {
        s32(r13 + 0xCull, (uint32_t)esi);
    } else {
        s32(r13 + 0xCull, (uint32_t)(r11d + esi));
    }
    s32(r13 + 0x10ull, (uint32_t)r8d);
    s32(r13 + 0x14ull, (uint32_t)r9d);
    c.al = 1u;
    c.rsp += 8;
}

static void dispatch_inline_listeners(CPUContext& c, uint64_t stride, uint64_t cnt_off, uint64_t ret1, uint64_t ret2) {
    s64(c.rsp + 0x10ull, c.rbp);
    s64(c.rsp + 0x18ull, c.rsi);
    s64(c.rsp + 0x20ull, c.rdi);
    push64(c, c.r14);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    int64_t ebp_idx = (int64_t)(int32_t)c.edx;
    uint32_t edi = 0u;
    uint64_t r14 = c.r8;
    uint64_t rsi = (uint64_t)((uint64_t)ebp_idx * stride + c.rcx);
    uint64_t cnt = l64(rsi + cnt_off);
    if (cnt != 0) {
        s64(c.rsp + 0x30ull, c.rbx);
        uint64_t cur = rsi;
        uint64_t end = rsi + (cnt * 3ull) * 8ull;
        while (cur != end) {
            if (l8(cur + 0x10ull) != 0) {
                uint64_t obj = l64(cur);
                c.rcx = obj;
                c.rdx = (uint32_t)ebp_idx;
                c.r8 = r14;
                push64(c, ret1); ac_dispatch(c, l64(l64(obj) + 8ull));
            } else {
                c.rcx = (uint32_t)ebp_idx;
                c.rdx = r14;
                c.r8 = l64(cur + 8ull);
                push64(c, ret2); ac_dispatch(c, l64(cur));
            }
            edi |= (uint32_t)c.eax;
            cur += 0x18ull;
            uint64_t cur_cnt = l64(rsi + cnt_off);
            end = rsi + (cur_cnt * 3ull) * 8ull;
        }
        c.rbx = l64(c.rsp + 0x30ull);
    }
    c.rax = edi;
    c.rbp = l64(c.rsp + 0x38ull);
    c.rsi = l64(c.rsp + 0x40ull);
    c.rdi = l64(c.rsp + 0x48ull);
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.r14 = pop64(c);
    c.rsp += 8;
}

static void override_0060FB80(CPUContext& c) {
    // Complete PE 0x0060FB80..0x00610038 (.pdata-split: 0x60FB80 /
    // 0x60FC21 / 0x60FC2C / 0x60FFD5 / 0x610031).
    push64(c, c.rbp);
    push64(c, c.rbx);
    push64(c, c.rdi);
    push64(c, c.r15);
    c.rbp = c.rsp;
    c.rsp = subv(c, c.rsp, 0x78ull, 8);
    c.rdi = c.rdx;
    s8(c.rbp - 0x50ull, 1u);
    c.rdx = l64(0x047A57E0ull);
    c.r15 = c.rcx;
    s64(c.rbp - 0x58ull, c.rdx);
    s64(c.rbp - 0x48ull, 0ull);
    andv(c, c.rdi, c.rdi, 8);
    if (cond(c.flags, 5)) {
        c.r8 = c.rdi;
        andv(c, c.dil, 0x3ull, 1);
        if (cond(c.flags, 5)) {
            while (true) {
                subv(c, l8(c.r8), 0ull, 1);
                if (cond(c.flags, 4)) break;
                c.r8 = incv(c, c.r8, 8);
                andv(c, c.r8b, 0x3ull, 1);
                if (cond(c.flags, 4)) goto aligned;
            }
            goto length_done;
        }
aligned:
        while (true) {
            c.rax = (uint32_t)l32(c.r8);
            c.rcx = (uint32_t)(c.rax + 0x7EFEFEFFull);
            c.rax = (uint32_t)notv(c.eax, 4);
            c.rcx = (uint32_t)xorv(c, c.ecx, c.eax, 4);
            andv(c, c.ecx, 0x81010100ull, 4);
            if (cond(c.flags, 5)) break;
            c.r8 = addv(c, c.r8, 4ull, 8);
        }
        c.rax = 4u;
        while (true) {
            subv(c, l8(c.r8), 0ull, 1);
            if (cond(c.flags, 4)) break;
            c.r8 = incv(c, c.r8, 8);
            c.rax = (uint32_t)addv(c, c.eax, 0xFFFFFFFFull, 4);
        }
length_done:
        c.r8 = (uint32_t)subv(c, c.r8d, c.edi, 4);
    } else {
        c.r8 = (uint32_t)xorv(c, c.r8d, c.r8d, 4);
    }
    c.rbx = (uint32_t)c.r8d;
    andv(c, c.rdi, c.rdi, 8);
    if (cond(c.flags, 4)) { sub_00610031(c); return; }
    andv(c, c.r8d, c.r8d, 4);
    if (cond(c.flags, 4)) { sub_00610031(c); return; }
    const uint64_t frame_rsp = c.rsp;
    c.rcx = (uint32_t)(c.r8 + 0x21ull);
    sub_0060FC21(c);
    if (c.rsp != frame_rsp) return;
    sub_0060FC2C(c);
    // 0x60FFC4's null-string path already ran 0x610024 and the epilogue.
    if (c.rsp != frame_rsp) return;
    sub_0060FFD5(c);
    if (c.rsp != frame_rsp) return;
    sub_00610031(c);
}

static void override_0325F350(CPUContext& c) {
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    subv(c, l32(0x052A7194ull), 0ull, 4);
    if (cond(c.flags, 5)) {
        c.r9 = (uint32_t)xorv(c, c.r9d, c.r9d, 4);
        c.rsp = addv(c, c.rsp, 0x28ull, 8);
        ac_dispatch(c, 0x0325F3A0ull);
        return;
    }
    andv(c, c.rcx, c.rcx, 8);
    if (cond(c.flags, 5)) goto valid_first;
    goto invalid;
valid_first:
    andv(c, c.rdx, c.rdx, 8);
    if (cond(c.flags, 4)) goto invalid;
    subv(c, c.r8, 0x7FFFFFFFull, 8);
    if (cond(c.flags, 7)) goto invalid;
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    ac_dispatch(c, 0x0325F308ull);
    return;
invalid:
    push64(c, 0x0325F367ull);
    sub_0325EA1C(c);
    s32(c.rax, 0x16u);
    push64(c, 0x0325F372ull);
    sub_032558A8(c);
    c.rax = 0x7FFFFFFFull;
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rsp += 8;
}

static void override_00610420(CPUContext& c) {
    // PE 0x00610420..0x006104BB (.pdata-split: 0x610420 / 0x610451 / 0x6104A1).
    dispatch_inline_listeners(c, 0x70ull, 0x68ull, 0x00610476ull, 0x00610483ull);
}

static void override_006104C0(CPUContext& c) {
    // PE 0x006104C0..0x00610563 (.pdata-split: 0x6104C0 / 0x6104F7 / 0x61054A).
    dispatch_inline_listeners(c, 0xD0ull, 0xC8ull, 0x0061051Cull, 0x00610529ull);
}

static void override_00628860(CPUContext& c) {
    // PE 0x00628860..0x00628903 (.pdata-split: 0x628860 / 0x628897 / 0x6288EA, cold jump 0x628900).
    dispatch_inline_listeners(c, 0x190ull, 0x188ull, 0x006288BCull, 0x006288C9ull);
}

static void override_00628910(CPUContext& c) {
    // PE 0x00628910..0x006289B3 (.pdata-split: 0x628910 / 0x628947 / 0x62899A, cold jump 0x6289B0).
    dispatch_inline_listeners(c, 0x310ull, 0x308ull, 0x0062896Cull, 0x00628979ull);
}

static void override_006289C0(CPUContext& c) {
    // PE 0x006289C0..0x00628A6C (.pdata-split: 0x6289C0 / 0x6289F9 / 0x628A53, cold jump 0x628A69).
    s64(c.rsp + 0x10ull, c.rbp);
    s64(c.rsp + 0x18ull, c.rsi);
    s64(c.rsp + 0x20ull, c.rdi);
    push64(c, c.r14);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    int64_t ebp_idx = (int64_t)(int32_t)c.edx;
    uint32_t edi = 0u;
    uint64_t r14 = c.r8;
    uint64_t rsi = l64(c.rcx + 0x20ull) + (uint64_t)ebp_idx * 0x30ull;
    uint64_t cnt = l64(rsi + 0x18ull);
    if (cnt != 0) {
        s64(c.rsp + 0x30ull, c.rbx);
        uint64_t cur = l64(rsi + 0x20ull);
        uint64_t end = cur + (cnt * 3ull) * 8ull;
        while (cur != end) {
            if (l8(cur + 0x10ull) != 0) {
                uint64_t obj = l64(cur);
                c.rcx = obj;
                c.rdx = (uint32_t)ebp_idx;
                c.r8 = r14;
                push64(c, 0x00628A24ull); ac_dispatch(c, l64(l64(obj) + 8ull));
            } else {
                c.rcx = (uint32_t)ebp_idx;
                c.rdx = r14;
                c.r8 = l64(cur + 8ull);
                push64(c, 0x00628A31ull); ac_dispatch(c, l64(cur));
            }
            edi |= (uint32_t)c.eax;
            cur += 0x18ull;
            uint64_t cur_cnt = l64(rsi + 0x18ull);
            end = l64(rsi + 0x20ull) + (cur_cnt * 3ull) * 8ull;
        }
        c.rbx = l64(c.rsp + 0x30ull);
    }
    c.rax = edi;
    c.rbp = l64(c.rsp + 0x38ull);
    c.rsi = l64(c.rsp + 0x40ull);
    c.rdi = l64(c.rsp + 0x48ull);
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.r14 = pop64(c);
    c.rsp += 8;
}

static void override_0062A290(CPUContext& c) {
    // PE 0x0062A290..0x0062A392 + cold init branch 0x0062FCA0..0x0062FD2E (NO_PDATA).
    uint64_t rcx = c.rcx;
    uint64_t r8 = l64(rcx + 8ull);
    if (r8 == 0ull) {
        c.rax = 0ull;
        c.rsp += 8;
        return;
    }
    uint8_t dl = l8(rcx + 0x118ull);
    if (dl == 0u) {
        s8(rcx + 0x118ull, 0u);
        for (uint64_t off = 0x18ull; off < 0x118ull; off += 8ull) {
            s64(rcx + off, 0ull);
        }
        uint64_t rax = l64(rcx + 8ull);
        while (l64(rax) != 0ull) {
            int64_t sp = (int64_t)(int8_t)l8(rcx + 0x118ull);
            s64(rcx + (uint64_t)sp * 8ull + 0x18ull, l64(rcx + 0x10ull));
            s8(rcx + 0x118ull, (uint8_t)(l8(rcx + 0x118ull) + 1u));
            uint64_t nxt = l64(rax);
            s64(rcx + 8ull, nxt);
            s64(rcx + 0x10ull, rax);
            rax = nxt;
        }
        int64_t sp = (int64_t)(int8_t)l8(rcx + 0x118ull);
        s64(rcx + (uint64_t)sp * 8ull + 0x18ull, l64(rcx + 0x10ull));
        s8(rcx + 0x118ull, (uint8_t)(l8(rcx + 0x118ull) + 1u));
        c.rax = l64(rcx + 8ull);
        c.rsp += 8;
        return;
    }

    uint64_t rax = l64(r8 + 8ull);
    if (rax != 0ull) {
        s64(rcx + 8ull, rax);
        s64(rcx + 0x10ull, r8);
        s64(rcx + (uint64_t)(int64_t)(int8_t)dl * 8ull + 0x18ull, r8);
        s8(rcx + 0x118ull, (uint8_t)(l8(rcx + 0x118ull) + 1u));
        while (l64(l64(rcx + 8ull)) != 0ull) {
            uint64_t rdx = l64(rcx + 8ull);
            uint64_t nxt = l64(rdx);
            s64(rcx + 8ull, nxt);
            int8_t sp = (int8_t)l8(rcx + 0x118ull);
            s64(rcx + 0x10ull, rdx);
            s64(rcx + (uint64_t)(int64_t)sp * 8ull + 0x18ull, rdx);
            s8(rcx + 0x118ull, (uint8_t)(l8(rcx + 0x118ull) + 1u));
        }
        c.rax = l64(rcx + 8ull);
        c.rsp += 8;
        return;
    }

    dl = (uint8_t)(dl - 1u);
    s8(rcx + 0x118ull, dl);
    r8 = l64(rcx + (uint64_t)(int64_t)(int8_t)dl * 8ull + 0x18ull);
    while (r8 != 0ull) {
        if (l64(rcx + 8ull) != l64(r8 + 8ull)) break;
        s64(rcx + 8ull, l64(rcx + 0x10ull));
        dl = (uint8_t)(dl - 1u);
        s8(rcx + 0x118ull, dl);
        r8 = l64(rcx + (uint64_t)(int64_t)(int8_t)dl * 8ull + 0x18ull);
        s64(rcx + 0x10ull, r8);
    }
    if (r8 == 0ull) {
        c.rax = 0ull;
        c.rsp += 8;
        return;
    }
    uint8_t al = l8(rcx + 0x118ull);
    if (al == 0u) {
        c.rax = 0ull;
        c.rsp += 8;
        return;
    }
    int64_t idx = (int64_t)(int8_t)al - 1;
    s64(rcx + 0x10ull, l64(rcx + (uint64_t)idx * 8ull + 0x18ull));
    s64(rcx + 8ull, r8);
    c.rax = r8;
    c.rsp += 8;
}

static void override_00633F10(CPUContext& c) {
    // PE 0x00633F10..0x0063406D (.pdata-split: 0x633F10 / 0x633F5B / 0x634059).
    s64(c.rsp + 0x10ull, c.rbp);
    s64(c.rsp + 0x18ull, c.rsi);
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x140ull, 8);
    uint64_t rsi = c.rcx + 0x1800ull;
    uint64_t rdi = c.rcx;
    uint64_t iter = c.rsp + 0x20ull;
    s64(iter + 8ull, l64(rsi));
    s64(iter, rsi);
    s64(iter + 0x10ull, 0ull);
    s8(iter + 0x118ull, 0u);
    c.rcx = iter;
    push64(c, 0x00633F52ull); ac_dispatch(c, 0x0062A290ull);
    if (c.rax != 0ull) {
        uint64_t saved_rbx = c.rbx;
        while (c.rax != 0ull) {
            uint64_t rbx = l64(iter + 8ull);
            c.rcx = l32(rbx + 0x10ull);
            push64(c, 0x00633F70ull); ac_dispatch(c, 0x00619DD0ull);
            if ((uint8_t)c.al == 0u) {
                c.r8 = rbx;
                c.rdx = 1ull;
                c.rcx = rdi;
                push64(c, 0x00633F88ull); ac_dispatch(c, 0x00628910ull);
                uint64_t rax = l64(rsi);
                uint64_t rdx = 0ull;
                uint32_t key = l32(rbx + 0x10ull);
                while (rax != 0ull) {
                    uint32_t cur_key = l32(rax + 0x10ull);
                    if (key < cur_key) {
                        rdx = rax;
                        rax = l64(rax);
                    } else if (key > cur_key) {
                        rdx = rax;
                        rax = l64(rax + 8ull);
                    } else {
                        break;
                    }
                }
                if (rax != 0ull) {
                    uint64_t rcx = l64(rax);
                    if (rcx != 0ull && l64(rax + 8ull) != 0ull) {
                        c.r8 = rdx;
                        c.rcx = rsi;
                        c.rdx = rax;
                        push64(c, 0x00633FD8ull); ac_dispatch(c, 0x0061DCB0ull);
                    } else {
                        if (rcx == 0ull) rcx = l64(rax + 8ull);
                        if (rdx == 0ull) s64(rsi, rcx);
                        else if (l64(rdx) == rax) s64(rdx, rcx);
                        else s64(rdx + 8ull, rcx);
                        if (l64(rsi) != 0ull) {
                            s64(rax, 0ull);
                            s64(rax + 8ull, 0ull);
                        }
                    }
                }
                if (rbx >= rdi + 0x638ull && rbx < rdi + 0x17B8ull) {
                    uint64_t tail = l64(rdi + 0x17F8ull);
                    if (tail != 0ull) s64(tail, rbx);
                    else s64(rdi + 0x17F0ull, rbx);
                    s64(rdi + 0x17F8ull, rbx);
                }
            }
            c.rcx = iter;
            push64(c, 0x00634048ull); ac_dispatch(c, 0x0062A290ull);
        }
        c.rbx = saved_rbx;
    }
    c.rsp = addv(c, c.rsp, 0x140ull, 8);
    c.rdi = pop64(c);
    c.rbp = l64(c.rsp + 0x10ull);
    c.rsi = l64(c.rsp + 0x18ull);
    c.rsp += 8;
}

static void override_0062E5F0(CPUContext& c) {
    // PE 0x0062E5F0..0x0062E757 (.pdata-split: 0x62E5F0 / 0x62E60E / 0x62E740).
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    uint64_t rdi = c.rcx;
    c.rcx = l32(rdi + 0x1808ull);
    push64(c, 0x0062E605ull); ac_dispatch(c, l64(0x03492660ull)); // TlsGetValue
    if (c.rax == 0ull) {
        uint64_t saved_rbx = c.rbx;
        uint64_t saved_rbp = c.rbp;
        uint64_t saved_rsi = c.rsi;
        push64(c, 0x0062E622ull); ac_dispatch(c, 0x006178F0ull); // GetCurrentThreadId
        uint32_t esi = (uint32_t)c.eax;
        c.rcx = l64(rdi + 0x17B8ull);
        push64(c, 0x0062E631ull); ac_dispatch(c, l64(0x034925C0ull)); // EnterCriticalSection
        uint64_t rbx = l64(rdi + 0x1800ull);
        uint64_t found = 0ull;
        while (rbx != 0ull) {
            uint32_t eax = l32(rbx + 0x10ull);
            if (esi < eax) rbx = l64(rbx);
            else if (esi > eax) rbx = l64(rbx + 8ull);
            else { found = rbx; break; }
        }
        rbx = found;
        if (rbx == 0ull) {
            auto pop_free_node = [&]() -> uint64_t {
                uint64_t node = l64(rdi + 0x17F0ull);
                if (node != 0ull) {
                    uint64_t nxt = l64(node);
                    s64(rdi + 0x17F0ull, nxt);
                    if (nxt == 0ull) s64(rdi + 0x17F8ull, 0ull);
                    s64(node, 0ull);
                    s64(node + 8ull, 0ull);
                }
                return node;
            };
            rbx = pop_free_node();
            if (rbx == 0ull) {
                c.rcx = rdi;
                push64(c, 0x0062E699ull); ac_dispatch(c, 0x00633F10ull);
                rbx = pop_free_node();
            }
            s32(rbx + 0x10ull, esi);
            c.rcx = rbx + 0x18ull;
            c.rdx = 0ull;
            c.r8 = 0x100ull;
            push64(c, 0x0062E6D6ull); ac_dispatch(c, 0x03248C00ull); // memset
            uint64_t cur = l64(rdi + 0x1800ull);
            if (cur == 0ull) {
                s64(rdi + 0x1800ull, rbx);
            } else {
                uint32_t key = l32(rbx + 0x10ull);
                while (cur != 0ull) {
                    if (key < l32(cur + 0x10ull)) {
                        uint64_t nxt = l64(cur);
                        if (nxt == 0ull) { s64(cur, rbx); break; }
                        cur = nxt;
                    } else {
                        uint64_t nxt = l64(cur + 8ull);
                        if (nxt == 0ull) { s64(cur + 8ull, rbx); break; }
                        cur = nxt;
                    }
                }
            }
            c.r8 = rbx;
            c.rdx = 0ull;
            c.rcx = rdi;
            push64(c, 0x0062E724ull); ac_dispatch(c, 0x00628910ull);
        }
        c.rcx = l32(rdi + 0x1808ull);
        c.rdx = rbx;
        push64(c, 0x0062E733ull); ac_dispatch(c, l64(0x03492668ull)); // TlsSetValue
        c.rcx = l64(rdi + 0x17B8ull);
        push64(c, 0x0062E740ull); ac_dispatch(c, l64(0x034925C8ull)); // LeaveCriticalSection
        c.rax = rbx;
        c.rbx = saved_rbx;
        c.rbp = saved_rbp;
        c.rsi = saved_rsi;
    }
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void run_00617C1B_body(CPUContext& c, uint64_t r14, uint64_t r13, uint64_t r12, uint64_t rbx, uint8_t r9b) {
    uint64_t rax = l64(r14 + 0x10ull);
    uint64_t rbp = l64(r14 + 0x20ull);
    uint64_t r15 = rbp;
    if (rax < r13) {
        if (r9b == 0u) {
            rbx = rax + (rax >> 1);
            if (r13 > rbx) rbx = r13;
        }
        uint32_t bytes = (uint32_t)rbx * 0x30u;
        c.r8 = l64(r14);
        c.rcx = bytes;
        c.rdx = 8ull;
        push64(c, 0x00617C59ull); ac_dispatch(c, 0x00840310ull);
        r15 = c.rax;
        s64(r14 + 0x10ull, rbx);
    }
    if (r15 != 0ull && rbp != 0ull) {
        if (r15 != rbp && r12 != 0ull) {
            uint64_t rdi_it = rbp;
            uint64_t rbx_it = r15;
            for (uint64_t i = 0ull; i < r12; ++i) {
                if (rbx_it != 0ull) {
                    s64(rbx_it, l64(rdi_it));
                    s64(rbx_it + 8ull, l64(rdi_it + 8ull));
                    s64(rbx_it + 0x10ull, 0ull);
                    s64(rbx_it + 0x18ull, 0ull);
                    s64(rbx_it + 0x20ull, 0ull);
                    c.rcx = rbx_it;
                    c.rdx = rdi_it;
                    push64(c, 0x00617CB3ull); ac_dispatch(c, 0x0060E630ull);
                }
                s64(rdi_it + 0x18ull, 0ull);
                c.rcx = rdi_it;
                c.rdx = rdi_it + 0x20ull;
                push64(c, 0x00617CC5ull); ac_dispatch(c, 0x0060BC70ull);
                rdi_it += 0x30ull;
                rbx_it += 0x30ull;
            }
        }
        if (r12 != l64(r14 + 0x18ull)) {
            int32_t ecx = (int32_t)l32(r14 + 0x18ull) - 1;
            if (ecx >= (int32_t)r12) {
                uint64_t rbx_bk = r15 + ((int64_t)r13) * 0x30 - 0x30;
                uint64_t rdi_bk = rbp + ((int64_t)ecx) * 0x30;
                uint32_t esi_cnt = (uint32_t)(ecx - (int32_t)r12 + 1);
                for (uint32_t i = 0u; i < esi_cnt; ++i) {
                    if (rbx_bk != 0ull) {
                        s64(rbx_bk, l64(rdi_bk));
                        s64(rbx_bk + 8ull, l64(rdi_bk + 8ull));
                        s64(rbx_bk + 0x10ull, 0ull);
                        s64(rbx_bk + 0x18ull, 0ull);
                        s64(rbx_bk + 0x20ull, 0ull);
                        c.rcx = rbx_bk;
                        c.rdx = rdi_bk;
                        push64(c, 0x00617D35ull); ac_dispatch(c, 0x0060E630ull);
                    }
                    s64(rdi_bk + 0x18ull, 0ull);
                    c.rcx = rdi_bk;
                    c.rdx = rdi_bk + 0x20ull;
                    push64(c, 0x00617D49ull); ac_dispatch(c, 0x0060BC70ull);
                    rdi_bk -= 0x30ull;
                    rbx_bk -= 0x30ull;
                }
            }
        }
        if (r15 != rbp) {
            if (l8(r14 + 8ull) != 0u) {
                c.r8 = l64(r14);
                c.rdx = rbp;
                c.rcx = l64(l64(0x047A6990ull));
                push64(c, 0x00617DADull); ac_dispatch(c, l64(l64(c.rcx) + 0x28ull));
            } else {
                c.rcx = l64(0x047A6980ull);
                c.rdx = rbp;
                push64(c, 0x00617D96ull); ac_dispatch(c, 0x0062D560ull);
                c.r8 = c.rax;
                c.rdx = rbp;
                c.rcx = l64(l64(0x047A6990ull));
                push64(c, 0x00617DADull); ac_dispatch(c, l64(l64(c.rcx) + 0x28ull));
            }
        }
    }
    s64(r14 + 0x20ull, r15);
}

static void override_00617BF0(CPUContext& c) {
    // PE 0x00617BF0..0x00617DC6 (.pdata-split: 0x617BF0 / 0x617C1B / 0x617C74 / 0x617D6B).
    uint64_t rcx = c.rcx;
    uint64_t rdx = c.rdx;
    uint64_t r8 = c.r8;
    if (l64(rcx + 0x10ull) >= rdx && r8 == l64(rcx + 0x18ull)) {
        c.rsp += 8;
        return;
    }
    uint64_t saved_rbx = c.rbx;
    uint64_t saved_rbp = c.rbp;
    uint64_t saved_rsi = c.rsi;
    uint64_t saved_rdi = c.rdi;
    uint64_t saved_r12 = c.r12;
    uint64_t saved_r13 = c.r13;
    uint64_t saved_r14 = c.r14;
    uint64_t saved_r15 = c.r15;
    run_00617C1B_body(c, rcx, rdx, r8, rdx, c.r9b);
    c.rbx = saved_rbx;
    c.rbp = saved_rbp;
    c.rsi = saved_rsi;
    c.rdi = saved_rdi;
    c.r12 = saved_r12;
    c.r13 = saved_r13;
    c.r14 = saved_r14;
    c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_00617C1B(CPUContext& c) {
    // Mid-entry reached from generated sub_00617BF0 after pushing rbx,r12,r13,r14 + sub rsp, 0x28.
    uint64_t saved_rbp = c.rbp;
    uint64_t saved_rsi = c.rsi;
    uint64_t saved_rdi = c.rdi;
    uint64_t saved_r15 = c.r15;
    run_00617C1B_body(c, c.r14, c.r13, c.r12, c.rbx, c.r9b);
    c.rbp = saved_rbp;
    c.rsi = saved_rsi;
    c.rdi = saved_rdi;
    c.r15 = saved_r15;
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.r14 = pop64(c);
    c.r13 = pop64(c);
    c.r12 = pop64(c);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_00628A70(CPUContext& c) {
    // PE 0x00628A70..0x00628AEC (.pdata-split: 0x628A70 / 0x628A96 / 0x628AC0).
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    if ((l32(0x03BF068Cull) & c.ecx) == 0u) {
        c.al = 0u;
        c.rsp = addv(c, c.rsp, 0x20ull, 8);
        c.rdi = pop64(c);
        c.rsp += 8;
        return;
    }
    uint64_t saved_rbx = c.rbx;
    uint64_t r10 = c.r9;
    uint64_t r11 = c.r8;
    uint64_t rdi = c.rdx;
    uint64_t arg5 = l64(c.rsp + 0x50ull);
    uint64_t fn = l64(0x047A6968ull);
    uint8_t bl = 0u;
    if (fn != 0ull) {
        c.r9 = arg5;
        c.r8 = r10;
        c.rdx = r11;
        c.rcx = rdi;
        push64(c, 0x00628AB2ull); ac_dispatch(c, fn);
    } else {
        fn = l64(0x03BF0718ull);
        if (fn != 0ull) {
            c.r9 = arg5;
            c.r8 = r10;
            c.rdx = r11;
            c.rcx = rdi;
            push64(c, 0x00628ADCull); ac_dispatch(c, fn);
            bl = (uint8_t)c.al;
        }
    }
    c.rax = bl;
    c.rbx = saved_rbx;
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_0062EA70(CPUContext& c) {
    // Complete PE 0x0062EA70..0x0062EBB9 (.pdata-split: 0x62EA70 / 0x62EAB3 / 0x62EBAC).
    // Scans page-tag table [rcx+0x370] backwards/forwards to find the contiguous run bounds.
    const uint64_t rbp = c.rcx;
    const uint64_t rdx = c.rdx;
    const uint64_t out_lo = c.r8;
    const uint64_t out_hi = c.r9;
    if (rdx != 0ull) {
        const uint64_t shifted = rdx >> 16;
        const uint32_t hi_idx = (uint32_t)(shifted >> 16);
        const uint32_t lo_idx = (uint32_t)(uint16_t)shifted;
        const uint64_t tbl = l64(rbp + 0x370ull);
        const uint64_t page = l64(tbl + (uint64_t)hi_idx * 8ull);
        if (page != 0ull) {
            const uint8_t tag = (uint8_t)(l8(page + lo_idx) & 0x7Fu);
            if (out_lo != 0ull) {
                uint32_t cur_hi = hi_idx;
                uint32_t cur_lo = lo_idx;
                for (;;) {
                    if (cur_lo == 0u) { cur_lo = 0xFFFFu; --cur_hi; }
                    else { --cur_lo; }
                    const uint64_t p = l64(tbl + (uint64_t)cur_hi * 8ull);
                    const uint8_t b = (p != 0ull) ? l8(p + cur_lo) : 0u;
                    if (b != tag) break;
                }
                ++cur_lo;
                if (cur_lo >= 0x10000u) { cur_lo = 0u; ++cur_hi; }
                s64(out_lo, (((uint64_t)cur_hi << 16) + cur_lo) << 16);
            }
            if (out_hi != 0ull) {
                uint32_t cur_hi = hi_idx;
                uint32_t cur_lo = lo_idx;
                for (;;) {
                    const uint64_t p = l64(tbl + (uint64_t)cur_hi * 8ull);
                    const uint8_t b = (p != 0ull) ? l8(p + cur_lo) : 0u;
                    ++cur_lo;
                    if (cur_lo >= 0x10000u) { cur_lo = 0u; ++cur_hi; }
                    if ((b & 0x7Fu) != tag || (b & 0x80u) != 0u) break;
                }
                s64(out_hi, (((uint64_t)cur_hi << 16) + cur_lo) << 16);
            }
        }
    }
    c.rsp += 8;
}

static void override_0062C110(CPUContext& c) {
    // PE 0x0062C110..0x0062C349 (.pdata-split: 0x62C110 / 0x62C11E / 0x62C349).
    if (c.rdx == 0ull) {
        c.rsp += 8;
        return;
    }
    uint64_t saved_rbx = c.rbx;
    uint64_t saved_rbp = c.rbp;
    uint64_t saved_rsi = c.rsi;
    uint64_t saved_rdi = c.rdi;
    uint64_t rbx = c.rcx;
    uint64_t rdi = c.rdx - 0x10ull;
    c.rcx = l64(rbx + 0x420ull);
    push64(c, 0x0062C141ull); ac_dispatch(c, l64(0x034925C0ull)); // EnterCriticalSection
    uint64_t rcx = l64(rbx + 0x80ull);
    if (rdi < rcx) goto leave_0062C110;
    {
        uint64_t rax = l64(rdi + 8ull);
        if ((rax & 2ull) == 0ull) goto leave_0062C110;
        uint64_t rsi = rax & ~3ull;
        uint64_t rbp = rsi + rdi;
        if ((rax & 1ull) == 0ull) {
            uint64_t r8 = l64(rdi);
            if ((r8 & 1ull) != 0ull) {
                r8 &= ~1ull;
                rsi += 0x20ull;
                rdi -= r8;
                rsi += r8;
                c.r8 = rsi;
                c.rdx = rdi;
                c.rcx = rbx;
                push64(c, 0x0062C191ull); ac_dispatch(c, 0x00628B80ull);
                if (c.rax == 0ull) {
                    s64(rbx + 0x3B8ull, l64(rbx + 0x3B8ull) - rsi);
                }
                goto leave_0062C110;
            }
            rdi -= r8;
            rsi += r8;
            if (rdi < rcx) goto leave_0062C110;
            if (rdi == l64(rbx + 0x88ull)) {
                uint64_t pflg = l8(rbp + 8ull) & 3u;
                if (pflg == 3u) {
                    s64(rbx + 0x70ull, rsi);
                    s64(rbp + 8ull, l64(rbp + 8ull) & ~1ull);
                    s64(rdi + 8ull, rsi | 1ull);
                    s64(rdi + rsi, rsi);
                    goto leave_0062C110;
                }
            } else {
                c.rcx = rbx + 0x68ull;
                c.rdx = rdi;
                c.r8 = r8;
                push64(c, 0x0062C1CEull); ac_dispatch(c, 0x006397B0ull);
            }
        }
        if (rdi >= rbp) goto leave_0062C110;
        uint64_t n_hdr = l64(rbp + 8ull);
        if ((n_hdr & 1ull) == 0ull) goto leave_0062C110;
        if ((n_hdr & 2ull) != 0ull) {
            s64(rbp + 8ull, n_hdr & ~1ull);
            s64(rdi + 8ull, rsi | 1ull);
            s64(rsi + rdi, rsi);
        } else if (rbp == l64(rbx + 0x90ull)) {
            uint64_t new_top_sz = l64(rbx + 0x78ull) + rsi;
            s64(rbx + 0x78ull, new_top_sz);
            s64(rbx + 0x90ull, rdi);
            s64(rdi + 8ull, new_top_sz | 1ull);
            if (rdi == l64(rbx + 0x88ull)) {
                s64(rbx + 0x88ull, 0ull);
                s64(rbx + 0x70ull, 0ull);
            }
            if (new_top_sz > l64(rbx + 0x98ull)) {
                c.rdx = rbx + 0x68ull;
                c.r8 = 0ull;
                c.rcx = rbx;
                push64(c, 0x0062C240ull); ac_dispatch(c, 0x006392B0ull);
            }
            goto leave_0062C110;
        } else if (rbp == l64(rbx + 0x88ull)) {
            uint64_t new_dv_sz = l64(rbx + 0x70ull) + rsi;
            s64(rbx + 0x70ull, new_dv_sz);
            s64(rbx + 0x88ull, rdi);
            s64(rdi + 8ull, new_dv_sz | 1ull);
            s64(new_dv_sz + rdi, new_dv_sz);
            goto leave_0062C110;
        } else {
            uint64_t nxt_sz = n_hdr & ~3ull;
            rsi += nxt_sz;
            c.rcx = rbx + 0x68ull;
            c.r8 = nxt_sz;
            c.rdx = rbp;
            push64(c, 0x0062C2B2ull); ac_dispatch(c, 0x006397B0ull);
            s64(rdi + 8ull, rsi | 1ull);
            s64(rsi + rdi, rsi);
            if (rdi == l64(rbx + 0x88ull)) {
                s64(rbx + 0x70ull, rsi);
                goto leave_0062C110;
            }
        }
        if (rsi >= l64(rbx + 0x58ull)) {
            c.rdx = rbx + 0x68ull;
            c.r9 = rsi;
            c.r8 = rdi;
            c.rcx = rbx;
            push64(c, 0x0062C2FFull); ac_dispatch(c, 0x00636AF0ull);
            if ((uint8_t)c.al != 0u) goto leave_0062C110;
        }
        uint64_t bsz = rsi & ~7ull;
        c.rax = bsz;
        c.rcx = rbx + 0x68ull;
        c.r8 = rsi;
        c.rdx = rdi;
        push64(c, 0x0062C328ull);
        ac_dispatch(c, (bsz < 0x100ull) ? 0x00637670ull : 0x00637510ull);
    }
leave_0062C110:
    c.rcx = l64(rbx + 0x420ull);
    push64(c, 0x0062C335ull); ac_dispatch(c, l64(0x034925C8ull)); // LeaveCriticalSection
    c.rsi = saved_rsi;
    c.rbp = saved_rbp;
    c.rdi = saved_rdi;
    c.rbx = saved_rbx;
    c.rsp += 8;
}

static void override_0062D560(CPUContext& c) {
    // NO_PDATA PE 0x0062D560..0x0062D5AE: page-table allocator lookup.
    const uint64_t mgr = c.rcx;
    const uint64_t ptr = c.rdx;
    const uint64_t p_shifted = ptr >> 16;
    const uint32_t l2_idx = (uint32_t)(p_shifted & 0xFFFFull);
    const uint32_t l1_idx = (uint32_t)(p_shifted >> 16);
    const uint64_t l1_tbl = l64(mgr + 0x370ull);
    const uint64_t l2_tbl = l64(l1_tbl + (uint64_t)l1_idx * 8ull);
    uint8_t slot = 0xFFu;
    if (l2_tbl != 0ull) slot = l8(l2_tbl + l2_idx);
    const uint8_t def_slot = l8(mgr + 0x774ull);
    const uint8_t eff = (slot == 0xFFu) ? def_slot : (uint8_t)(slot & 0x7Fu);
    const uint64_t res = l64(mgr + (uint64_t)eff * 8ull + 0x378ull);
    c.rax = res;
    c.rsp += 8;
}

static void override_006305B0(CPUContext& c) {
    // Complete PE 0x006305B0..0x006306CD (.pdata-split: 5 chunks).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t mgr = c.rcx;
    const uint64_t page = c.rdx;
    uint32_t size = (uint32_t)c.r8d;
    const uint8_t flags = (uint8_t)c.r9b;
    const uint64_t slab = l64(c.rsp + 0x28ull);
    const uint64_t backing = l64(c.rsp + 0x30ull);
    c.rsp = subv(c, c.rsp, 0x38ull, 8);

    c.rcx = l64(mgr + 0x338ull);
    push64(c, 0x006305D8ull); ac_dispatch(c, l64(0x034925C0ull)); // EnterCriticalSection

    if ((flags & 1u) != 0u) {
        c.rcx = backing;
        c.rdx = page;
        c.r8 = size;
        c.r9 = flags;
        push64(c, 0x006305F3ull); ac_dispatch(c, l64(l64(backing) + 0x10ull));
    } else {
        uint32_t pages = 0u;
        if (slab != 0ull) {
            uint64_t p_shifted = page >> 16;
            uint32_t l2_idx = (uint32_t)(p_shifted & 0xFFFFull);
            uint32_t l1_idx = (uint32_t)(p_shifted >> 16);
            uint8_t is_end = 0u;
            const uint32_t limit = (size != 0u) ? (size >> 16) : 0xFFFFFFFFu;
            do {
                const uint64_t l1_tbl = l64(mgr + 0x370ull);
                const uint64_t l2_tbl = l64(l1_tbl + (uint64_t)l1_idx * 8ull);
                if (size == 0u) is_end = (uint8_t)(l8(l2_tbl + l2_idx) >> 7);
                s8(l2_tbl + l2_idx, 0xFFu);
                ++l2_idx;
                if (l2_idx >= 0x10000u) {
                    l2_idx = 0u;
                    ++l1_idx;
                }
                ++pages;
            } while (is_end == 0u && pages < limit);
        }
        if (size == 0u) size = pages << 16;
        c.rcx = backing;
        c.rdx = page;
        c.r8 = size;
        c.r9 = flags;
        push64(c, 0x006306A1ull); ac_dispatch(c, l64(l64(backing) + 0x10ull));
        if (slab != 0ull) {
            s64(slab + 0x10ull, l64(slab + 0x10ull) - (uint64_t)size);
        }
    }

    c.rcx = l64(mgr + 0x338ull);
    push64(c, 0x006306CDull); ac_dispatch(c, l64(0x034925C8ull)); // LeaveCriticalSection

    c.rsp = addv(c, c.rsp, 0x38ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_0062C350(CPUContext& c) {
    // PE 0x0062C350..0x0062C47F (.pdata-split: 0x62C350 / 0x62C36B).
    uint64_t rsi = c.rdx;
    if (rsi == 0ull) {
        c.rsp += 8;
        return;
    }
    uint64_t saved_rbx = c.rbx;
    uint64_t saved_rbp = c.rbp;
    uint64_t saved_rsi = c.rsi;
    uint64_t saved_rdi = c.rdi;
    uint64_t rbx = c.rcx;
    uint8_t dil = (uint8_t)c.r8b;
    c.rcx = l64(rbx + 0x38ull);
    push64(c, 0x0062C381ull); ac_dispatch(c, l64(0x034925C0ull)); // EnterCriticalSection
    uint8_t bpl = l8(rbx + 0x19ull);
    if (dil != 0xFFu && dil != bpl) {
        s8(rbx + 0x19ull, dil);
    }
    uint64_t rdx = (l64(rbx + 0x78ull) & rsi) + l64(rbx + 0x80ull);
    s64(rsi, l64(rdx + 0x18ull));
    s64(rdx + 0x18ull, rsi);
    if (l32(rdx + 0x10ull) == 0u) {
        uint64_t prev = l64(rdx + 8ull);
        if (prev != 0ull) s64(prev, l64(rdx));
        else if (l64(rbx + 0xA0ull) == rdx) s64(rbx + 0xA0ull, l64(rdx));
        uint64_t nxt = l64(rdx);
        if (nxt != 0ull) s64(nxt + 8ull, l64(rdx + 8ull));
        else if (l64(rbx + 0xA8ull) == rdx) s64(rbx + 0xA8ull, l64(rdx + 8ull));
        s64(rdx, 0ull);
        s64(rdx + 8ull, 0ull);
        uint64_t tail = l64(rbx + 0x98ull);
        if (tail != 0ull) {
            s64(rdx + 8ull, tail);
            uint64_t tnxt = l64(tail);
            s64(rdx, tnxt);
            s64(tail, rdx);
            if (tnxt != 0ull) s64(tnxt + 8ull, rdx);
            else s64(rbx + 0x98ull, rdx);
        } else {
            s64(rbx + 0x90ull, rdx);
            s64(rbx + 0x98ull, rdx);
        }
    }
    uint32_t cnt = l32(rdx + 0x10ull) + 1u;
    s32(rdx + 0x10ull, cnt);
    if (cnt == l32(rbx + 0x70ull)) {
        c.rcx = rbx;
        c.rdx = rdx;
        push64(c, 0x0062C452ull); ac_dispatch(c, 0x0062C700ull);
    }
    if (dil != 0xFFu && dil != bpl) {
        s8(rbx + 0x19ull, bpl);
    }
    c.rcx = l64(rbx + 0x38ull);
    push64(c, 0x0062C46Bull); ac_dispatch(c, l64(0x034925C8ull)); // LeaveCriticalSection
    c.rbx = saved_rbx;
    c.rbp = saved_rbp;
    c.rsi = saved_rsi;
    c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_00638480(CPUContext& c) {
    // PE 0x00638480..0x00638597 (.pdata-split: 0x638480 / 0x63851D / 0x638575).
    uint64_t saved_rbx = c.rbx;
    uint64_t saved_rbp = c.rbp;
    uint64_t saved_rsi = c.rsi;
    uint64_t saved_rdi = c.rdi;
    uint64_t saved_r14 = c.r14;
    uint64_t req = l64(c.rsp + 0x28ull); // 5th arg at [orig_rsp + 0x28]
    uint64_t rdi = c.rcx;
    uint64_t rdx = c.rdx;
    uint64_t r14 = (c.r8 + 0xFull) & ~0xFull;
    uint64_t rbp = (c.r9 + 0xFull) & ~0xFull;
    uint64_t rbx = rbp - r14 - req;
    uint64_t rsi = r14 + req;
    s64(r14 + 8ull, req | 3ull);
    if (rbp == l64(rdx + 0x28ull)) {
        s64(rdx + 0x10ull, l64(rdx + 0x10ull) + rbx);
        s64(rdx + 0x28ull, rsi);
        s64(rsi + 8ull, l64(rdx + 0x10ull) | 1ull);
    } else if (rbp == l64(rdx + 0x20ull)) {
        s64(rdx + 8ull, l64(rdx + 8ull) + rbx);
        uint64_t bsz = l64(rdx + 8ull);
        s64(rdx + 0x20ull, rsi);
        s64(rsi + 8ull, bsz | 1ull);
        s64(bsz + rsi, bsz);
    } else {
        uint64_t r15 = l64(rbp + 8ull);
        if ((r15 & 2ull) == 0ull) {
            r15 &= ~3ull;
            c.rdx = rbp;
            c.r8 = r15;
            c.rcx = rdi;
            push64(c, 0x0063853Eull); ac_dispatch(c, 0x006397B0ull);
            rbp += r15;
            rbx += r15;
        }
        s64(rbp + 8ull, l64(rbp + 8ull) & ~1ull);
        s64(rsi + 8ull, rbx | 1ull);
        s64(rbx + rsi, rbx);
        uint64_t free_sz = rbx & ~7ull;
        c.r8 = rbx;
        c.rax = free_sz;
        c.rdx = rsi;
        c.rcx = rdi;
        push64(c, 0x00638581ull);
        ac_dispatch(c, (free_sz < 0x100ull) ? 0x00637670ull : 0x00637510ull);
    }
    c.rax = r14 + 0x10ull;
    c.rbx = saved_rbx;
    c.rbp = saved_rbp;
    c.rsi = saved_rsi;
    c.rdi = saved_rdi;
    c.r14 = saved_r14;
    c.rsp += 8;
}

static void override_006388B0(CPUContext& c) {
    // PE 0x006388B0..0x006389EE (.pdata-split: 0x6388B0 / 0x6388DC / 0x6389E2).
    uint64_t saved_rbx = c.rbx;
    uint64_t saved_rsi = c.rsi;
    uint64_t saved_rdi = c.rdi;
    uint64_t saved_r13 = c.r13;
    uint64_t saved_rbp = c.rbp;
    uint64_t saved_r12 = c.r12;
    uint64_t saved_r14 = c.r14;
    uint64_t saved_r15 = c.r15;
    uint64_t owner = c.rcx;
    uint64_t rdi = c.rdx;
    uint64_t rsi = 0ull;
    uint64_t r13 = rdi + 0x398ull;
    uint64_t rbx = l64(r13 + 0x10ull);
    while (rbx != 0ull) {
        uint8_t flags = l8(rbx + 0x18ull) & 9u;
        uint64_t rbp = l64(rbx);
        uint64_t r12 = l64(rbx + 8ull);
        uint64_t r14 = l64(rbx + 0x10ull);
        if (flags == 1u) {
            uint64_t blk = (rbp + 0xFull) & ~0xFull;
            uint64_t hdr = l64(blk + 8ull);
            uint64_t r15 = hdr & ~3ull;
            if ((hdr & 2ull) == 0ull && (r15 + blk) >= (rbp - 0x20ull + r12)) {
                if (blk == l64(rdi + 0x20ull)) {
                    s64(rdi + 0x20ull, 0ull);
                    s64(rdi + 8ull, 0ull);
                } else {
                    c.rdx = blk;
                    c.rcx = rdi;
                    push64(c, 0x00638965ull); ac_dispatch(c, 0x00639810ull);
                }
                c.rdx = rbp;
                c.r8 = r12;
                c.rcx = owner;
                push64(c, 0x00638978ull); ac_dispatch(c, 0x00628B80ull);
                if (c.rax == 0ull) {
                    s64(rdi + 0x350ull, l64(rdi + 0x350ull) - r12);
                    rsi += r12;
                    s64(r13 + 0x10ull, r14);
                    c.rdx = rbx;
                    c.r8b = 0xFFu;
                    c.rcx = l64(owner + 0x480ull);
                    rbx = r13;
                    push64(c, 0x006389AAull); ac_dispatch(c, 0x0062C350ull);
                } else {
                    c.r8 = r15;
                    c.rdx = blk;
                    c.rcx = rdi;
                    push64(c, 0x006389BAull); ac_dispatch(c, 0x00637510ull);
                }
            }
        }
        r13 = rbx;
        rbx = r14;
    }
    c.rax = rsi;
    c.rbx = saved_rbx;
    c.rsi = saved_rsi;
    c.rdi = saved_rdi;
    c.r13 = saved_r13;
    c.rbp = saved_rbp;
    c.r12 = saved_r12;
    c.r14 = saved_r14;
    c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_00638FC0(CPUContext& c) {
    // PE 0x00638FC0..0x006392AE (.pdata-split: 0x638FC0 / 0x638FF9 / 0x63929F).
    s64(c.rsp + 0x10ull, c.rbx);
    s64(c.rsp + 0x18ull, c.rbp);
    push64(c, c.rsi);
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    uint64_t rbp = c.r8;
    uint64_t rbx = c.rdx;
    uint64_t rsi = c.rcx;
    if ((l8(rbx + 0x360ull) & 1u) != 0u && rbp >= l64(rsi + 0x48ull)) {
        c.rcx = rsi;
        c.rdx = rbx;
        c.r8 = rbp;
        push64(c, 0x00638FECull); ac_dispatch(c, 0x006383C0ull);
        if (c.rax != 0ull) {
            c.rbx = l64(c.rsp + 0x48ull);
            c.rbp = l64(c.rsp + 0x50ull);
            c.rsp = addv(c, c.rsp, 0x30ull, 8);
            c.rsi = pop64(c);
            c.rsp += 8;
            return;
        }
    }
    uint64_t saved_rdi = c.rdi;
    uint64_t align = l64(rsi + 0x40ull);
    uint64_t rdi = (rbp + 0x21ull + align) & ~(align - 1ull);
    uint64_t ret_val = 0ull;
    if (rdi > rbp) {
        s64(c.rsp + 0x28ull, l64(rsi + 0x28ull));
        s64(c.rsp + 0x20ull, rsi);
        c.r9b = 3u;
        c.rcx = l64(0x047A6980ull);
        c.r8 = (uint32_t)rdi;
        c.rdx = 0ull;
        push64(c, 0x00639039ull); ac_dispatch(c, 0x00630330ull);
        uint64_t r10 = (c.rax != 0ull) ? c.rax : 0xFFFFFFFFFFFFFFFFull;
        if (r10 != 0xFFFFFFFFFFFFFFFFull) {
            uint64_t used = l64(rbx + 0x350ull) + rdi;
            s64(rbx + 0x350ull, used);
            if (used > l64(rbx + 0x358ull)) s64(rbx + 0x358ull, used);
            if (l64(rbx + 0x28ull) == 0ull) {
                s64(rbx + 0x18ull, r10);
                s64(rbx + 0x398ull, r10);
                s64(rbx + 0x3A0ull, rdi);
                s32(rbx + 0x3B0ull, 1u);
                s64(rbx + 0x38ull, l64(rsi + 0x30ull));
                for (uint32_t edx = 0u; edx < 0x20u; ++edx) {
                    uint64_t bin = rbx + ((uint64_t)(edx * 2u + 8u)) * 8ull;
                    s64(bin + 0x18ull, bin);
                    s64(bin + 0x10ull, bin);
                }
                if (rbx == rsi + 0x68ull) {
                    uint64_t avail = rdi - 0x20ull;
                    uint64_t pad = ((r10 & 0xFull) != 0ull) ? ((~r10 + 1ull) & 0xFull) : 0ull;
                    avail -= pad;
                    uint64_t top = r10 + pad;
                    s64(rbx + 0x28ull, top);
                    s64(rbx + 0x10ull, avail);
                    s64(top + 8ull, avail | 1ull);
                    s64(top + avail + 8ull, 0x20ull);
                    s64(rbx + 0x30ull, l64(rsi + 0x50ull));
                } else {
                    uint64_t hdr = l64(rbx - 8ull) & ~3ull;
                    uint64_t rcx_p = (rbx - 0x10ull) + hdr;
                    uint64_t avail = (rdi - 0x20ull) + (r10 - rcx_p);
                    uint64_t pad = ((rcx_p & 0xFull) != 0ull) ? ((~rcx_p + 1ull) & 0xFull) : 0ull;
                    avail -= pad;
                    rcx_p += pad;
                    s64(rbx + 0x28ull, rcx_p);
                    s64(rbx + 0x10ull, avail);
                    s64(rcx_p + 8ull, avail | 1ull);
                    s64(rcx_p + avail + 8ull, 0x20ull);
                    s64(rbx + 0x30ull, l64(rsi + 0x50ull));
                }
            } else {
                uint64_t rdx_seg = rbx + 0x398ull;
                uint64_t cur = rdx_seg;
                bool handled = false;
                while (cur != 0ull) {
                    if (r10 == l64(cur) + l64(cur + 8ull)) {
                        uint32_t fl = l32(cur + 0x18ull);
                        if ((fl & 8u) == 0u && (fl & 1u) != 0u) {
                            uint64_t sb = l64(cur);
                            uint64_t ss = l64(cur + 8ull);
                            if (l64(rbx + 0x28ull) >= sb && l64(rbx + 0x28ull) < sb + ss) {
                                s64(cur + 8ull, ss + rdi);
                                c.rcx = rsi;
                                c.rdx = rbx;
                                c.r8 = l64(rbx + 0x28ull);
                                c.r9 = l64(rbx + 0x10ull) + rdi;
                                push64(c, 0x00639261ull); ac_dispatch(c, 0x006374D0ull);
                                handled = true;
                            }
                        }
                        break;
                    }
                    cur = l64(cur + 0x10ull);
                }
                if (!handled) {
                    if (r10 < l64(rbx + 0x18ull)) s64(rbx + 0x18ull, r10);
                    cur = rdx_seg;
                    uint64_t target = r10 + rdi;
                    while (cur != 0ull) {
                        if (l64(cur) == target) {
                            uint32_t fl = l32(cur + 0x18ull);
                            if ((fl & 8u) == 0u && (fl & 1u) != 0u) {
                                c.r9 = l64(cur);
                                c.r8 = r10;
                                s64(cur + 8ull, l64(cur + 8ull) + rdi);
                                c.rcx = rsi;
                                s64(cur, r10);
                                c.rdx = rbx;
                                s64(c.rsp + 0x20ull, rbp);
                                push64(c, 0x00639296ull); ac_dispatch(c, 0x00638480ull);
                                handled = true;
                                ret_val = c.rax;
                                goto done_00638FC0;
                            }
                            break;
                        }
                        cur = l64(cur + 0x10ull);
                    }
                    if (!handled) {
                        c.r9 = rdi;
                        s32(c.rsp + 0x20ull, 1u);
                        c.r8 = r10;
                        c.rdx = rbx;
                        c.rcx = rsi;
                        push64(c, 0x006391DBull); ac_dispatch(c, 0x00636EE0ull);
                    }
                }
            }
            uint64_t avail = l64(rbx + 0x10ull);
            if (rbp <= avail) {
                uint64_t ptr = l64(rbx + 0x28ull);
                uint64_t rem = avail - rbp;
                s64(rbx + 0x10ull, rem);
                uint64_t nxt = ptr + rbp;
                s64(rbx + 0x28ull, nxt);
                s64(nxt + 8ull, rem | 1ull);
                s64(ptr + 8ull, rbp | 3ull);
                ret_val = ptr + 0x10ull;
            }
        }
    }
done_00638FC0:
    c.rax = ret_val;
    c.rdi = saved_rdi;
    c.rbx = l64(c.rsp + 0x48ull);
    c.rbp = l64(c.rsp + 0x50ull);
    c.rsp = addv(c, c.rsp, 0x30ull, 8);
    c.rsi = pop64(c);
    c.rsp += 8;
}

static void override_006392B0(CPUContext& c) {
    // PE 0x006392B0..0x006393D1 (.pdata-split: 0x6392B0 / 0x6392F8 / 0x6393AC).
    uint64_t saved_rbx = c.rbx;
    uint64_t saved_rbp = c.rbp;
    uint64_t saved_rsi = c.rsi;
    uint64_t saved_rdi = c.rdi;
    uint64_t saved_r14 = c.r14;
    uint64_t saved_r15 = c.r15;
    uint64_t rdi = c.rdx;
    uint64_t r15 = c.rcx;
    uint64_t r8 = c.r8;
    uint64_t r14 = 0ull;
    if (r8 < 0xFFFFFFFFFFFFFF80ull) {
        uint64_t r9 = l64(rdi + 0x28ull);
        if (r9 != 0ull) {
            uint64_t rax = l64(rdi + 0x10ull);
            uint64_t r8_adj = r8 + 0x20ull;
            if (rax > r8_adj) {
                uint64_t align = l64(r15 + 0x40ull);
                uint64_t rem_avail = rax - r8_adj;
                uint64_t seg_head = rdi + 0x398ull;
                uint64_t cur = seg_head;
                uint64_t tmp = (align - 1ull) + rem_avail;
                uint64_t rsi = (tmp - (tmp % align)) - align;
                while (cur != 0ull) {
                    uint64_t sb = l64(cur);
                    uint64_t ss = l64(cur + 8ull);
                    if (r9 >= sb && r9 < sb + ss) break;
                    cur = l64(cur + 0x10ull);
                }
                if (cur != 0ull) {
                    uint32_t fl = l32(cur + 0x18ull);
                    if ((fl & 8u) == 0u && (fl & 1u) != 0u) {
                        uint64_t seg_sz = l64(cur + 8ull);
                        if (seg_sz >= rsi) {
                            uint64_t seg_base = l64(cur);
                            if (seg_head < seg_base || seg_head >= seg_base + seg_sz) {
                                uint64_t shrink_off = seg_sz - rsi;
                                c.r8 = rsi;
                                c.rdx = seg_base + shrink_off;
                                c.rcx = r15;
                                push64(c, 0x00639374ull); ac_dispatch(c, 0x00628B80ull);
                                if (c.rax == 0ull) {
                                    r14 = rsi;
                                    if (rsi != 0ull) {
                                        s64(cur + 8ull, l64(cur + 8ull) - rsi);
                                        s64(rdi + 0x350ull, l64(rdi + 0x350ull) - rsi);
                                        c.rdx = rdi;
                                        c.r9 = l64(rdi + 0x10ull) - rsi;
                                        c.rcx = r15;
                                        c.r8 = l64(rdi + 0x28ull);
                                        push64(c, 0x006393A2ull); ac_dispatch(c, 0x006374D0ull);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            c.rdx = rdi;
            c.rcx = r15;
            push64(c, 0x006393B7ull); ac_dispatch(c, 0x006388B0ull);
            r14 += c.rax;
        }
    }
    c.rax = (r14 != 0ull) ? 1ull : 0ull;
    c.rbx = saved_rbx;
    c.rbp = saved_rbp;
    c.rsi = saved_rsi;
    c.rdi = saved_rdi;
    c.r14 = saved_r14;
    c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_007FF8E0(CPUContext& c) {
    // PE 0x007FF8E0..0x007FF996 (.pdata-split: 0x7FF8E0 / 0x7FF93E).
    s64(c.rsp + 0x10ull, c.rbx);
    s64(c.rsp + 0x18ull, c.rsi);
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    uint64_t rsi = c.rcx;
    uint64_t rdi = c.rdx;
    uint64_t old_str = l64(rsi);
    if (old_str != 0) {
        c.rcx = l64(0x047A6980ull);
        c.rdx = old_str;
        push64(c, 0x007FF90Cull); ac_dispatch(c, 0x0062D560ull);
        c.r8 = c.rax;
        c.rdx = old_str;
        uint64_t mgr = l64(l64(0x047A6990ull));
        c.rcx = mgr;
        push64(c, 0x007FF923ull); ac_dispatch(c, l64(l64(mgr) + 0x28ull));
    }
    s64(rsi, 0ull);
    if (rdi != 0) {
        uint64_t len = 0;
        while (l8(rdi + len) != 0) ++len;
        if (len != 0) {
            uint32_t ebp = (uint32_t)(len + 1ull);
            uint64_t buf = 0;
            if (ebp != 0u) {
                c.r8 = l64(0x047F3B80ull);
                c.rdx = 1ull;
                c.rcx = ebp;
                push64(c, 0x007FF95Dull); ac_dispatch(c, 0x00897A90ull);
                c.r8 = c.rax;
                c.rdx = 1ull;
                c.rcx = ebp;
                push64(c, 0x007FF96Cull); ac_dispatch(c, 0x0060BCE0ull);
                buf = c.rax;
            }
            s64(rsi, buf);
            c.rcx = buf;
            c.rdx = len + 1ull;
            c.r8 = rdi;
            c.r9 = 0xFFFFFFFFFFFFFFFFull;
            push64(c, 0x007FF982ull); ac_dispatch(c, 0x03252C14ull);
        }
    }
    c.rbx = l64(c.rsp + 0x38ull);
    c.rsi = l64(c.rsp + 0x40ull);
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_0080BC10(CPUContext& c) {
    // PE 0x0080BC10..0x0080BDBA (.pdata-split: 0x80BC10 / 0x80BC21 / 0x80BDB6).
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    if (l8(0x047A94C0ull) == 0) {
        s64(c.rsp + 0x30ull, c.rbx);
        s64(c.rsp + 0x20ull, c.rdi);
        uint64_t rbx = l64(0x047A94C8ull);
        if (rbx == 0) {
            c.r8 = l64(0x047F3B80ull);
            c.rdx = 8ull;
            c.rcx = 0x88ull;
            push64(c, 0x0080BC4Dull); ac_dispatch(c, 0x00897A90ull);
            c.r8 = c.rax;
            c.rdx = 8ull;
            c.rcx = 0x88ull;
            push64(c, 0x0080BC5Dull); ac_dispatch(c, 0x00840310ull);
            if (c.rax != 0) {
                c.rcx = c.rax;
                push64(c, 0x0080BC6Aull); ac_dispatch(c, 0x007FB040ull);
                rbx = c.rax;
            } else {
                rbx = 0;
            }
            s64(0x047A94C8ull, rbx);
        }
        uint8_t b0 = l8(0x047A94D4ull);
        s8(0x03BF0384ull, b0);
        s8(0x03BF0385ull, 0u);
        if (l8(0x0479F898ull) != 0 && rbx == 0) {
            uint64_t fn = l64(0x0479F8A0ull);
            if (fn != 0) { push64(c, 0x0080BCB0ull); ac_dispatch(c, fn); }
        }
        if (l64(0x0479F8C0ull) == 0) {
            push64(c, 0x0080BCBEull); ac_dispatch(c, 0x005FF080ull);
            if (l8(0x0479F898ull) != 0 && l64(0x03BEF240ull) == 0) {
                uint64_t fn = l64(0x0479F8A0ull);
                if (fn != 0) { push64(c, 0x0080BCDEull); ac_dispatch(c, fn); }
            }
            c.rcx = 0x640ull;
            c.rdx = 0x40F00000ull;
            c.r8 = 0x034EEB68ull;
            push64(c, 0x0080BCF5ull); ac_dispatch(c, l64(0x03BEF240ull));
            uint64_t rdi = 0;
            if (c.rax != 0) {
                c.rcx = c.rax;
                c.rdx = rbx;
                push64(c, 0x0080BD05ull); ac_dispatch(c, 0x005F8070ull);
                rdi = c.rax;
            }
            s64(0x0479F8C0ull, rdi);
            c.rcx = rdi;
            push64(c, 0x0080BD20ull); ac_dispatch(c, 0x00601160ull);
        }
        push64(c, 0x0080BD25ull); ac_dispatch(c, 0x005FF100ull);
        c.rcx = c.rax;
        c.rdx = l8(0x03C0B3ECull);
        push64(c, 0x0080BD34ull); ac_dispatch(c, 0x00604E00ull);
        s32(l64(0x0479F970ull) + 0xD64ull, l32(0x03C0B3E0ull));
        s32(l64(0x0479F970ull) + 0x9Cull, l32(0x03C0B3E4ull));
        s32(l64(0x0479F970ull) + 0xA4ull, l32(0x03C0B3E8ull));
        s32(l64(0x0479F988ull) + 0xA4ull, l32(0x03C0B3E8ull));
        push64(c, 0x0080BD85ull); ac_dispatch(c, 0x0080C9D0ull);
        s32(0x047A94D0ull, 0u);
        c.rcx = 0x047A95D0ull;
        c.rdx = 0xFFFFFFFFull;
        c.r8 = 0x20000ull;
        push64(c, 0x0080BDA5ull); ac_dispatch(c, 0x008A1740ull);
        c.rdi = l64(c.rsp + 0x20ull);
        c.rbx = l64(c.rsp + 0x30ull);
        s8(0x047A94C0ull, 1u);
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rsp += 8;
}

static void override_0080E060(CPUContext& c) {
    // PE 0x0080E060..0x0080E117 (.pdata-split: 0x80E060 / 0x80E0A5 / 0x80E0B7).
    s64(c.rsp + 0x18ull, c.rbx);
    s64(c.rsp + 0x20ull, c.rbp);
    push64(c, c.rsi);
    c.rsp = subv(c, c.rsp, 0x50ull, 8);
    uint64_t rbx = c.rcx;
    uint32_t esi = (uint32_t)c.edx;
    uint32_t ebp = (uint32_t)c.r9d;
    bool grow = (l8(c.rsp + 0x88ull) != 0) || ((l32(rbx + 0xCull) & 0x1FFFFFFFu) < esi);
    if (grow) {
        uint64_t r14_save = c.r14;
        uint64_t arg7 = l64(c.rsp + 0x90ull);
        uint32_t arg5 = l32(c.rsp + 0x80ull);
        s64(c.rsp + 0x28ull, arg7);
        s32(c.rsp + 0x20ull, arg5);
        push64(c, 0x0080E0AFull); ac_dispatch(c, 0x007FF320ull);
        uint64_t newbuf = c.rax;
        if (newbuf != 0) {
            uint32_t edi = l32(rbx + 8ull);
            if (edi != 0u) {
                c.rcx = newbuf;
                c.rdx = l64(rbx);
                c.r8 = (uint64_t)(edi * ebp);
                push64(c, 0x0080E0D5ull); ac_dispatch(c, 0x032484D0ull);
            }
            s8(c.rsp + 0x40ull, 1u);
            s8(c.rsp + 0x38ull, 1u);
            s8(c.rsp + 0x30ull, 1u);
            s8(c.rsp + 0x28ull, 1u);
            s32(c.rsp + 0x20ull, ebp);
            c.rcx = rbx;
            c.rdx = newbuf;
            c.r8 = edi;
            c.r9 = esi;
            push64(c, 0x0080E0FEull); ac_dispatch(c, 0x00805570ull);
        }
        c.r14 = r14_save;
    }
    c.rbx = l64(c.rsp + 0x70ull);
    c.rbp = l64(c.rsp + 0x78ull);
    c.rsp = addv(c, c.rsp, 0x50ull, 8);
    c.rsi = pop64(c);
    c.rsp += 8;
}

static void override_0080E120(CPUContext& c) {
    // PE 0x0080E120..0x0080E231 (.pdata-split: 5 chunks).
    s64(c.rsp + 0x18ull, c.rbx);
    s64(c.rsp + 0x20ull, c.rdi);
    push64(c, c.r14);
    c.rsp = subv(c, c.rsp, 0x40ull, 8);
    uint32_t r14d = (uint32_t)c.r9d;
    uint32_t ebx = (uint32_t)c.edx;
    uint64_t rdi = c.rcx;
    if (ebx > 0x7FFFu) s32(2ull, 0u);
    bool grow = (l8(c.rsp + 0x78ull) != 0) || ((l32(rdi + 8ull) & 0x7FFFu) < ebx);
    if (grow) {
        uint64_t arg7 = l64(c.rsp + 0x80ull);
        uint32_t arg5 = l32(c.rsp + 0x70ull);
        s64(c.rsp + 0x28ull, arg7);
        s32(c.rsp + 0x20ull, arg5);
        push64(c, 0x0080E181ull); ac_dispatch(c, 0x007FF320ull);
        uint64_t newbuf = c.rax;
        if (newbuf != 0) {
            uint64_t rsi_save = c.rsi;
            uint32_t esi = l32(rdi + 8ull) >> 17;
            if (esi != 0u) {
                c.rcx = newbuf;
                c.rdx = l64(rdi);
                c.r8 = (uint64_t)(esi * r14d);
                push64(c, 0x0080E1AEull); ac_dispatch(c, 0x032484D0ull);
            }
            uint64_t oldbuf = l64(rdi);
            if (oldbuf != 0 && ((uint8_t)(~l8(rdi + 0xAull)) & 1u) != 0u) {
                c.rcx = l64(0x047A6980ull);
                c.rdx = oldbuf;
                push64(c, 0x0080E1CFull); ac_dispatch(c, 0x0062D560ull);
                c.r8 = c.rax;
                c.rdx = oldbuf;
                uint64_t mgr = l64(l64(0x047A6990ull));
                c.rcx = mgr;
                push64(c, 0x0080E1E6ull); ac_dispatch(c, l64(l64(mgr) + 0x28ull));
            }
            s32(c.rsp + 0x38ull, 0u);
            s64(c.rsp + 0x30ull, newbuf);
            if (ebx > 0x7FFFu) s32(2ull, 0u);
            s64(rdi, newbuf);
            s32(rdi + 8ull, (esi << 17) | (ebx & 0x7FFFu));
            c.rsi = rsi_save;
        }
    }
    c.rbx = l64(c.rsp + 0x60ull);
    c.rdi = l64(c.rsp + 0x68ull);
    c.rsp = addv(c, c.rsp, 0x40ull, 8);
    c.r14 = pop64(c);
    c.rsp += 8;
}

static void override_0081B920(CPUContext& c) {
    // PE 0x0081B920..0x0081B9DC (.pdata-split: 0x81B920 / 0x81B926 / 0x81B976).
    uint64_t saved_rbp = c.rbp, saved_rdi = c.rdi, saved_rbx = c.rbx;
    push64(c, c.rsi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    uint64_t rsi = c.rcx;
    if (rsi != 0) {
        push64(c, 0x0081B93Dull); ac_dispatch(c, 0x005D2D70ull);
        uint32_t tid = (uint32_t)c.eax;
        if (l32(rsi + 4ull) != tid) {
            while (atomic_cmpxchg<uint32_t>(c, rsi, 0u, 1u, 4) != 0u) {}
            s32(rsi + 4ull, tid);
        }
        s32(rsi + 8ull, l32(rsi + 8ull) + 1u);
    }
    uint64_t rdi = rsi + 0x10ull;
    uint64_t rbp = rdi + 0x20ull;
    for (; rdi != rbp; rdi += 0x20ull) {
        uint64_t node = l64(rdi + 8ull);
        while (node != rdi) {
            uint64_t next_node = l64(node + 8ull);
            c.rcx = node;
            push64(c, 0x0081B99Dull); ac_dispatch(c, l64(l64(node) + 8ull));
            node = next_node;
        }
    }
    if (rsi != 0) {
        uint32_t rec = l32(rsi + 8ull) - 1u;
        s32(rsi + 8ull, rec);
        if (rec == 0u) {
            s32(rsi + 4ull, 0xFFFFFFFFu);
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            s32(rsi, 0u);
        }
    }
    c.rbx = saved_rbx;
    c.rdi = saved_rdi;
    c.rbp = saved_rbp;
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rsi = pop64(c);
    c.rsp += 8;
}

static void override_008915D0(CPUContext& c) {
    // PE 0x008915D0..0x008918BE (.pdata-split: 0x8915D0 / 0x891755).
    s64(c.rsp + 8ull, c.rcx);
    push64(c, c.rbx);
    push64(c, c.rbp);
    push64(c, c.rdi);
    push64(c, c.r13);
    push64(c, c.r14);
    push64(c, c.r15);
    c.rsp = subv(c, c.rsp, 0x48ull, 8);
    uint32_t ebp = (uint32_t)c.edx;
    uint64_t r15 = c.rcx;

    for (uint64_t off = 0; off < 0x48ull; off += 0x18ull) {
        uint64_t slot = r15 + off;
        push64(c, 0x008915ECull); ac_dispatch(c, 0x0089AA50ull);
        uint64_t v = (c.rax != 0) ? c.rax : l64(0x047F3E60ull);
        s64(slot, v);
        c.rcx = v;
        push64(c, 0x00891602ull); ac_dispatch(c, 0x0089C460ull);
        s64(slot + 8ull, c.rax);
        s16(slot + 0xEull, 0u);
        uint64_t ptr = c.rax & 0xFFFFFFFFFFFFull;
        s64(slot + 0x10ull, ptr);
        s16(slot + 0x16ull, 0u);
        s64(ptr, slot);
    }

    uint64_t r14 = r15 + 0x48ull;
    s64(r14, 0ull);
    s32(r14 + 8ull, 0u);
    s64(r15 + 0x58ull, 0ull);
    s64(r15 + 0x70ull, 0ull);
    s64(r15 + 0x60ull, 0ull);
    s64(r15 + 0x68ull, 0ull);
    s64(r15 + 0x78ull, 0ull);
    s64(r15 + 0x80ull, 0ull);
    s64(r15 + 0x98ull, 0ull);
    s64(r15 + 0x88ull, 0ull);
    s64(r15 + 0x90ull, 0ull);
    s64(r15 + 0xA0ull, 0ull);
    s32(r15 + 0xA8ull, 0u);
    s32(r15 + 0xACull, 0u);
    s32(r15 + 0xB0ull, 0u);

    if ((l32(r14 + 8ull) & 0x7FFFu) < ebp) {
        s64(c.rsp + 0x38ull, 0ull);
        s64(c.rsp + 0x30ull, l64(0x047F3B80ull));
        s8(c.rsp + 0x28ull, 0u);
        s32(c.rsp + 0x20ull, 0u);
        c.rcx = r14;
        c.rdx = ebp;
        c.r8 = 8ull;
        c.r9 = 8ull;
        push64(c, 0x0089174Aull); ac_dispatch(c, 0x0080E120ull);
    }

    if (ebp != 0u) {
        uint64_t saved_rsi = c.rsi;
        uint64_t saved_r12 = c.r12;
        uint64_t tbl_begin = 0x03C145A0ull;
        uint64_t tbl_end = 0x03C14690ull;
        for (uint32_t i = 0; i < ebp; ++i) {
            c.r8 = l64(0x047F3B80ull);
            c.rdx = 8ull;
            c.rcx = 0xD8ull;
            push64(c, 0x00891796ull); ac_dispatch(c, 0x00840310ull);
            uint64_t obj = c.rax;
            if (obj != 0) {
                c.rcx = obj;
                push64(c, 0x008917A6ull); ac_dispatch(c, 0x005CF5E0ull);
                s64(obj, 0x034EE520ull);
                s32(obj + 0xC0ull, 0xFFu);
                s32(obj + 0xC4ull, 0u);
                s64(obj, 0x034F8C28ull);
                c.rcx = obj + 0xC8ull;
                c.rdx = 0ull;
                c.r8 = 1ull;
                c.r9 = 0ull;
                push64(c, 0x008917D1ull); ac_dispatch(c, 0x005CF000ull);
                s8(obj + 0xD0ull, 0u);
            }
            c.rcx = 0x034F8C50ull;
            c.rdx = i;
            push64(c, 0x008917EBull); ac_dispatch(c, 0x008A19A0ull);
            uint64_t name = c.rax;
            uint64_t p1 = tbl_begin;
            while (p1 != tbl_end && l32(p1) != 6u) p1 += 0x10ull;
            uint32_t esi = l32(((p1 != tbl_end) ? p1 : 0ull) + 8ull);
            s32(obj + 0xC0ull, 6u);
            if (name != 0) {
                c.rcx = obj;
                c.rdx = name;
                push64(c, 0x00891820ull); ac_dispatch(c, 0x005D7150ull);
            }
            uint64_t p2 = tbl_begin;
            while (p2 != tbl_end && l32(p2) != 6u) p2 += 0x10ull;
            uint64_t rec = (p2 != tbl_end) ? p2 : 0ull;
            uint32_t edx = l32(rec + 4ull);
            uint32_t r9d = l32(rec + 0xCull);
            s32(c.rsp + 0x88ull, edx);
            c.rcx = obj;
            c.rdx = edx;
            c.r8 = esi;
            c.r9 = r9d;
            push64(c, 0x00891851ull); ac_dispatch(c, 0x005D74A0ull);
            while (l32(obj + 0xC4ull) == 0u) {}
            c.rcx = r14;
            c.rdx = obj;
            c.r8 = 0ull;
            push64(c, 0x0089187Aull); ac_dispatch(c, 0x019D4810ull);
        }
        c.rax = l64(c.rsp + 0x80ull);
        c.r12 = saved_r12;
        c.rsi = saved_rsi;
    } else {
        c.rax = r15;
    }

    c.rsp = addv(c, c.rsp, 0x48ull, 8);
    c.r15 = pop64(c);
    c.r14 = pop64(c);
    c.r13 = pop64(c);
    c.rdi = pop64(c);
    c.rbp = pop64(c);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_0089AA50(CPUContext& c) {
    // PE 0x0089AA50..0x0089ABC2 (.pdata-split: 0x89AA50 / 0x89AA72 / 0x89ABBE).
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    uint64_t rax = l64(0x047F3DC8ull);
    if (rax == 0) {
        uint64_t saved_rbx = c.rbx, saved_rdi = c.rdi;
        uint64_t alloc_a = l64(0x047F3B80ull);
        uint64_t r8_a = alloc_a;
        if (alloc_a != l64(0x047F3BA8ull) && alloc_a != l64(0x047F3B90ull) && alloc_a != l64(0x047F3BB0ull)) {
            uint64_t alt = l64(0x047F3C10ull);
            if (alt != 0) r8_a = alt;
        }
        c.rcx = 0x28ull;
        c.rdx = 8ull;
        c.r8 = r8_a;
        push64(c, 0x0089AAACull); ac_dispatch(c, 0x00840310ull);
        uint64_t lock_obj = 0;
        if (c.rax != 0) {
            c.rcx = c.rax;
            push64(c, 0x0089AABBull); ac_dispatch(c, 0x005CEE80ull);
            lock_obj = c.rax;
        }
        c.rcx = lock_obj;
        push64(c, 0x0089AACBull); ac_dispatch(c, 0x005D45B0ull);
        if (atomic_cmpxchg<uint64_t>(c, 0x047F3DC0ull, 0ull, lock_obj, 8) == 0ull) {
            uint64_t alloc_b = l64(0x047F3B80ull);
            uint64_t r8_b = alloc_b;
            if (alloc_b != l64(0x047F3BA8ull) && alloc_b != l64(0x047F3B90ull) && alloc_b != l64(0x047F3BB0ull)) {
                uint64_t alt = l64(0x047F3C00ull);
                if (alt != 0) r8_b = alt;
            }
            c.rcx = 0x20ull;
            c.rdx = 8ull;
            c.r8 = r8_b;
            push64(c, 0x0089AB16ull); ac_dispatch(c, 0x00840310ull);
            uint64_t obj = c.rax;
            if (obj != 0) {
                s64(obj, 0x03515478ull);
                s64(obj + 0x10ull, 0ull);
                s16(obj + 0x16ull, 0u);
                s64(obj + 0x18ull, 0ull);
                s64(obj, 0x034F8F88ull);
                s64(0x047F3E60ull, obj);
            }
            atomic_xchg<uint64_t>(0x047F3DC8ull, obj);
        } else {
            c.rcx = lock_obj;
            push64(c, 0x0089AB5Full); ac_dispatch(c, 0x005D7E80ull);
            if (lock_obj != 0) {
                c.rcx = l64(0x047A6980ull);
                c.rdx = lock_obj;
                push64(c, 0x0089AB73ull); ac_dispatch(c, 0x0062D560ull);
                uint64_t rbx_tag = c.rax;
                c.rcx = lock_obj;
                push64(c, 0x0089AB7Eull); ac_dispatch(c, 0x005CF6E0ull);
                c.r8 = rbx_tag;
                c.rdx = lock_obj;
                uint64_t mgr = l64(l64(0x047A6990ull));
                c.rcx = mgr;
                push64(c, 0x0089AB95ull); ac_dispatch(c, l64(l64(mgr) + 0x28ull));
            }
            c.rcx = l64(0x047F3DC0ull);
            push64(c, 0x0089ABA1ull); ac_dispatch(c, 0x005D45B0ull);
        }
        c.rcx = l64(0x047F3DC0ull);
        push64(c, 0x0089ABADull); ac_dispatch(c, 0x005D7E80ull);
        rax = l64(0x047F3DC8ull);
        c.rdi = saved_rdi;
        c.rbx = saved_rbx;
    }
    c.rax = rax;
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rsp += 8;
}

static void override_03248460(CPUContext& c) {
    // PE 0x03248460..0x03248496: cookie-based pointer encoding leaf.
    c.r8 = l64(0x477B810ull);
    c.r9 = c.rcx;
    c.rdx = (uint32_t)c.r8d;
    c.rcx = 0x40;
    c.rdx = (uint32_t)andv(c, c.edx, 0x3Fu, 4);
    c.rcx = subv(c, c.ecx, c.edx, 4);
    c.r9 = rorv(c, c.r9, (unsigned)c.cl, 8);
    c.r9 = xorv(c, c.r9, c.r8, 8);
    c.r9 = atomic_xchg<uint64_t>(0x52A6FF8ull, c.r9);
    c.rax = l64(0x477B810ull);
    c.rcx = (uint32_t)c.eax;
    c.rax = xorv(c, c.rax, c.r9, 8);
    c.rcx = (uint32_t)andv(c, c.ecx, 0x3Fu, 4);
    c.rax = rorv(c, c.rax, (unsigned)c.cl, 8);
    c.rsp += 8;
}

static void override_03255940(CPUContext& c) {
    // PE 0x03255940..0x03255973: security-cookie rotation/update leaf.
    c.r8 = l64(0x477B810ull);
    c.r9 = c.rcx;
    c.rdx = (uint32_t)c.r8d;
    c.rcx = 0x40;
    c.rdx = (uint32_t)andv(c, c.edx, 0x3Fu, 4);
    c.rax = c.r8;
    c.rax = xorv(c, c.rax, l64(0x52A7168ull), 8);
    c.rcx = subv(c, c.ecx, c.edx, 4);
    c.r9 = rorv(c, c.r9, (unsigned)c.cl, 8);
    c.rcx = (uint32_t)c.edx;
    c.r9 = xorv(c, c.r9, c.r8, 8);
    c.rax = rorv(c, c.rax, (unsigned)c.cl, 8);
    s64(0x52A7168ull, c.r9);
    c.rsp += 8;
}

static void override_03258DA8(CPUContext& c) {
    // PE 0x03258DA8..0x03258E3C. Use the C locale's single-byte
    // classification instead of dereferencing the CRT's invalid locale chain.
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rdx = c.rcx;
    c.r8 = (uint8_t)l8(c.rcx + 0x41ull);
    s8(c.rcx + 0x54ull, 0u);
    c.rcx = 0x8000;
    andv(c, 0ull, c.cx, 2);
    if (cond(c.flags, 4)) {
        c.al = 1;
    } else {
        c.rcx = l64(c.rdx + 0x468ull);
        c.rax = l64(c.rcx + 8ull);
        subv(c, l64(c.rcx + 0x10ull), c.rax, 8);
        if (!cond(c.flags, 5)) {
            subv(c, l8(c.rcx + 0x18ull), 0ull, 1);
            if (cond(c.flags, 4)) {
                s32(c.rdx + 0x28ull, orv(c, l32(c.rdx + 0x28ull), 0xFFFFFFFFu, 4));
            } else {
                s32(c.rdx + 0x28ull, incv(c, l32(c.rdx + 0x28ull), 4));
            }
        } else {
            s32(c.rdx + 0x28ull, incv(c, l32(c.rdx + 0x28ull), 4));
            s64(c.rcx + 0x10ull, incv(c, l64(c.rcx + 0x10ull), 8));
            c.rax = l64(c.rdx + 0x468ull);
            c.rcx = l64(c.rax);
            s8(c.rcx, c.r8b);
            c.rax = l64(c.rdx + 0x468ull);
            s64(c.rax, incv(c, l64(c.rax), 8));
        }
        c.rax = l64(c.rdx + 0x18ull);
        c.cl = l8(c.rax);
        c.rax = incv(c, c.rax, 8);
        s8(c.rdx + 0x41ull, c.cl);
        s64(c.rdx + 0x18ull, c.rax);
        andv(c, c.cl, c.cl, 1);
        if (!cond(c.flags, 5)) {
            push64(c, 0x03258E27ull); sub_0325EA1C(c);
            s32(c.rax, 0x16);
            push64(c, 0x03258E32ull); sub_032558A8(c);
            c.al = (uint8_t)xorv(c, c.al, c.al, 1);
        } else {
            c.al = 1;
        }
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rsp += 8;
}

static void override_005CD8C6(CPUContext& c) {
    // Shared PE 0x005CD8C6 failure epilogue for the 0x5CD804/0x5CD879
    // continuations; this mid-chunk target has no generated function entry.
    c.al = (uint8_t)xorv(c, c.al, c.al, 1);
    c.rbx = l64(c.rsp + 0x88ull);
    c.rsp = addv(c, c.rsp, 0x68ull, 8);
    c.rdi = pop64(c);
    c.rbp = pop64(c);
    c.rsp += 8;
}

static void override_005CD7E0(CPUContext& c) {
    // Complete PE 0x005CD7E0..0x005CD9AB by composing the existing
    // 0x5CD804 / 0x5CD879 / 0x5CD8D7 continuations and their epilogues.
    push64(c, c.rbp);
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x68ull, 8);
    subv(c, l8(c.rcx + 0x10ull), 0ull, 1);
    c.rdi = c.rdx;
    c.rbp = c.rcx;
    if (!cond(c.flags, 4)) {
        c.al = 1;
        c.rsp = addv(c, c.rsp, 0x68ull, 8);
        c.rdi = pop64(c);
        c.rbp = pop64(c);
        c.rsp += 8;
        return;
    }
    c.rdx = c.rsp + 0x80ull;
    sub_005CD804(c);
}

static void override_005D4680(CPUContext& c) {
    // PE 0x005D4680..0x005D46A1. Preserve the wrapper's nonvolatile rdi
    // across the variadic formatting chain as required by the x64 ABI.
    const uint64_t saved_rdi = c.rdi;
    c.rsp = subv(c, c.rsp, 0x38ull, 8);
    c.rax = c.rsp + 0x68ull;
    s64(c.rsp + 0x28ull, c.rax);
    c.rax = l64(c.rsp + 0x60ull);
    s64(c.rsp + 0x20ull, c.rax);
    push64(c, 0x005D469Dull); sub_0081FF70(c);
    c.rdi = saved_rdi;
    c.rsp = addv(c, c.rsp, 0x38ull, 8);
    c.rsp += 8;
}

static void override_005D2B10(CPUContext& c) {
    // Complete PE 0x005D2B10..0x005D2BBF, including the contended
    // initialization path at 0x5D2B95.
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rax = l64(0x479BDE0ull);
    subv(c, c.rax, 1ull, 8);
    if (!cond(c.flags, 7)) {
        c.rcx = 1;
        c.rax = (uint32_t)xorv(c, c.eax, c.eax, 4);
        const uint64_t old = atomic_cmpxchg<uint64_t>(c, 0x479BDE0ull, 0ull, 1ull, 8);
        if (old == 0) {
            c.r9 = 0x40100001ull;
            s64(c.rsp + 0x20ull, c.rbx);
            c.r8 = (uint32_t)xorv(c, c.r8d, c.r8d, 4);
            c.rdx = c.rcx;
            push64(c, 0x005D2B4Cull); sub_0081FFB0(c);
            c.rbx = c.rax;
            andv(c, c.rax, c.rax, 8);
            if (!cond(c.flags, 4)) {
                c.rcx = 0x3BEE100ull;
                s8(c.rax, 0u);
                push64(c, 0x005D2B63ull); sub_005D2E70(c);
            } else {
                c.rbx = 0;
            }
            { uint64_t _xv = c.rbx; uint64_t _xo = atomic_xchg<uint64_t>(0x479BDE0ull, _xv); c.rax = _xo; }
            c.rbx = l64(c.rsp + 0x20ull);
            c.rax = l64(0x479BDE0ull);
        } else {
            c.rax = l64(0x479BDE0ull);
            subv(c, c.rax, c.rcx, 8);
            if (cond(c.flags, 4)) {
                do {
                    push64(c, 0x005D2BA7ull); ac_dispatch(c, l64(0x3492620ull));
                    c.rax = l64(0x479BDE0ull);
                    subv(c, c.rax, 1ull, 8);
                } while (cond(c.flags, 4));
            }
            c.rax = l64(0x479BDE0ull);
        }
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rsp += 8;
}

static void override_0060ACB0(CPUContext& c) {
    // PE 0x0060ACB0: compose the nonempty 0x60ACC0 continuation; the
    // generated entry returned with its 0x28-byte frame and return address
    // still on the guest stack, corrupting every caller nonvolatile.
    push64(c, c.rbx);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    subv(c, l64(c.rcx + 0x20ull), 0ull, 8);
    c.rbx = c.rcx;
    if (cond(c.flags, 4)) {
        sub_0060AD20(c);
        return;
    }
    sub_0060ACC0(c);
}

static void override_0060AF40(CPUContext& c) {
    // Complete PE 0x0060AF40..0x0060B041 (.pdata-split: 0x60AF40 /
    // 0x60AF6D / 0x60B033). The generated reserve path leaked 0x48 bytes.
    s64(c.rsp + 0x18ull, c.rbx);
    push64(c, c.rsi);
    push64(c, c.r14);
    push64(c, c.r15);
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    c.rbx = c.rcx;
    c.r15 = c.r8;
    c.rcx = l64(c.rcx + 0x10ull);
    c.rsi = c.rdx;
    c.r14 = c.rdx;
    subv(c, c.rcx, c.rdx, 8);
    bool needs_work = cond(c.flags, 2);
    if (!needs_work) {
        subv(c, c.r8, l64(c.rbx + 0x18ull), 8);
        needs_work = !cond(c.flags, 4);
    }
    if (needs_work) {
        s64(c.rsp + 0x50ull, c.rbp);
        s64(c.rsp + 0x58ull, c.rdi);
        c.rdi = l64(c.rbx + 0x20ull);
        c.rbp = c.rdi;
        subv(c, c.rcx, c.rsi, 8);
        if (!cond(c.flags, 3)) {
            andv(c, c.r9b, c.r9b, 1);
            if (cond(c.flags, 4)) {
                c.rax = c.rcx;
                c.rax = shrv(c, c.rax, 1ull, 8);
                c.rcx = addv(c, c.rcx, c.rax, 8);
                subv(c, c.rsi, c.rcx, 8);
                if (cond(c.flags, 6)) c.r14 = c.rcx;
            }
            subv(c, l8(0x479F898ull), 0ull, 1);
            c.rbp = l64(c.rbx + 8ull);
            if (!cond(c.flags, 4)) {
                subv(c, l64(0x3BEF240ull), 0ull, 8);
                if (cond(c.flags, 4)) {
                    c.rax = l64(0x479F8A0ull);
                    andv(c, c.rax, c.rax, 8);
                    if (!cond(c.flags, 4)) {
                        push64(c, 0x0060AFBDull); ac_dispatch(c, c.rax);
                    }
                }
            }
            c.rcx = c.r14 + c.r14 * 8ull;
            c.r8 = c.rbp;
            c.rcx = shlv(c, c.rcx, 3ull, 8);
            c.rdx = 0x40F00000ull;
            push64(c, 0x0060AFD3ull); ac_dispatch(c, l64(0x3BEF240ull));
            c.rbp = c.rax;
            s64(c.rbx + 0x10ull, c.r14);
        }
        andv(c, c.rdi, c.rdi, 8);
        if (!cond(c.flags, 4)) {
            c.r8 = l64(c.rbx + 0x18ull);
            c.r9 = c.rsi;
            c.rdx = c.rdi;
            s64(c.rsp + 0x20ull, c.r15);
            c.rcx = c.rbp;
            push64(c, 0x0060AFF6ull); sub_0060AD30(c);
            subv(c, c.rbp, c.rdi, 8);
            if (!cond(c.flags, 4)) {
                subv(c, l8(0x479F898ull), 0ull, 1);
                if (!cond(c.flags, 4)) {
                    subv(c, l64(0x3BEF250ull), 0ull, 8);
                    if (cond(c.flags, 4)) {
                        c.rax = l64(0x479F8A0ull);
                        andv(c, c.rax, c.rax, 8);
                        if (!cond(c.flags, 4)) {
                            push64(c, 0x0060B01Cull); ac_dispatch(c, c.rax);
                        }
                    }
                }
                c.rcx = c.rdi;
                push64(c, 0x0060B025ull); ac_dispatch(c, l64(0x3BEF250ull));
            }
        }
        c.rdi = l64(c.rsp + 0x58ull);
        s64(c.rbx + 0x20ull, c.rbp);
        c.rbp = l64(c.rsp + 0x50ull);
    }
    c.rbx = l64(c.rsp + 0x60ull);
    c.rsp = addv(c, c.rsp, 0x30ull, 8);
    c.r15 = pop64(c);
    c.r14 = pop64(c);
    c.rsi = pop64(c);
    c.rsp += 8;
}

static void override_00605550(CPUContext& c) {
    // Complete PE 0x00605550..0x006055F0 (.pdata-split: 0x605550 /
    // 0x60556B / 0x6055E1), preserving the 0x28-byte frame.
    s64(c.rsp + 0x10ull, c.rbx);
    s64(c.rsp + 0x18ull, c.rbp);
    push64(c, c.rsi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    c.rsi = (uint16_t)c.dx;
    c.rbx = c.rcx;
    subv(c, c.dx, l16(c.rcx + 8ull), 2);
    if (!cond(c.flags, 2)) {
        s64(c.rsp + 0x30ull, c.rdi);
        c.rdi = l64(c.rcx);
        andv(c, c.rdi, c.rdi, 8);
        if (!cond(c.flags, 4)) {
            push64(c, 0x0060557Dull); sub_005FF080(c);
            c.rcx = c.rax;
            c.rdx = c.rdi;
            push64(c, 0x00605588ull); sub_005FDFD0(c);
        }
        push64(c, 0x0060558Dull); sub_005FF080(c);
        c.rcx = c.rax;
        c.r8 = c.rbx + 8ull;
        c.r9 = (uint32_t)xorv(c, c.r9d, c.r9d, 4);
        c.rdx = (uint16_t)c.si;
        push64(c, 0x0060559Full); sub_005FB180(c);
        s64(c.rbx, c.rax);
        c.rdi = c.rax;
        andv(c, c.rax, c.rax, 8);
        if (cond(c.flags, 4)) {
            c.r8 = 0x34D5A00ull;
            c.rdx = 0x34CEC70ull;
            c.rcx = 2;
            push64(c, 0x006055C0ull); sub_00602D30(c);
        }
        subv(c, l8(0x479F898ull), 0ull, 1);
        if (!cond(c.flags, 4)) {
            andv(c, c.rdi, c.rdi, 8);
            if (cond(c.flags, 4)) {
                c.rax = l64(0x479F8A0ull);
                andv(c, c.rax, c.rax, 8);
                if (!cond(c.flags, 4)) {
                    push64(c, 0x006055DCull); ac_dispatch(c, c.rax);
                }
            }
        }
        c.rdi = l64(c.rsp + 0x30ull);
    }
    c.rbx = l64(c.rsp + 0x38ull);
    c.rbp = l64(c.rsp + 0x40ull);
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rsi = pop64(c);
    c.rsp += 8;
}

static void override_00600430(CPUContext& c) {
    // Complete PE 0x00600430..0x00600525 (.pdata-split: 0x600430 /
    // 0x600496 / 0x600505 / 0x600519 / 0x600520).
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    c.rdi = c.rcx;
    s8(c.rcx + 0x458ull, 0u);
    push64(c, 0x00600445ull); sub_00606890(c);
    c.rax = l64(0x3BEF240ull);
    andv(c, c.rax, c.rax, 8);
    if (cond(c.flags, 4)) {
        s8(c.rdi + 0x308ull, 0u);
        c.rsp = addv(c, c.rsp, 0x20ull, 8);
        c.rdi = pop64(c);
        c.rsp += 8;
        return;
    }
    subv(c, l64(0x479F8E0ull), 0ull, 8);
    if (cond(c.flags, 4)) {
        c.rcx = (uint32_t)l32(0x3BF038Cull);
        c.r8 = 0x34D4220ull;
        c.rdx = 0x40F00000ull;
        push64(c, 0x00600473ull); ac_dispatch(c, c.rax);
        s64(0x479F8E0ull, c.rax);
        c.rax = l64(0x3BEF240ull);
    }
    subv(c, l64(c.rdi + 0x348ull), 0ull, 8);
    if (cond(c.flags, 4)) {
        s64(c.rsp + 0x30ull, c.rbx);
        subv(c, l8(0x479F898ull), 0ull, 1);
        if (!cond(c.flags, 4)) {
            andv(c, c.rax, c.rax, 8);
            if (cond(c.flags, 4)) {
                c.rcx = l64(0x479F8A0ull);
                andv(c, c.rcx, c.rcx, 8);
                if (!cond(c.flags, 4)) {
                    push64(c, 0x006004B0ull); ac_dispatch(c, c.rcx);
                    c.rax = l64(0x3BEF240ull);
                }
            }
        }
        c.r8 = 0x34D4250ull;
        c.rdx = 0x40F00000ull;
        c.rcx = 0x130;
        push64(c, 0x006004CAull); ac_dispatch(c, c.rax);
        c.rbx = c.rax;
        andv(c, c.rax, c.rax, 8);
        if (!cond(c.flags, 4)) {
            c.rcx = c.rax;
            push64(c, 0x006004DAull); sub_005CEE80(c);
            c.rcx = c.rbx + 0x30ull;
            s64(c.rbx + 0x28ull, 0xFFFFFFFFFFFFFFFFull);
            c.rdx = (uint32_t)xorv(c, c.edx, c.edx, 4);
            c.r8 = 0x100;
            push64(c, 0x006004F3ull); sub_03248C00(c);
        }
        s64(c.rdi + 0x348ull, c.rbx);
        c.rbx = l64(c.rsp + 0x30ull);
    }
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_0324966C(CPUContext& c) {
    // strrchr: the generated SSE4.2 lowering supplied stale rsi/rdi pointers
    // to pcmpistri instead of xmm0 and the current r9 string position.
    const uint8_t needle = c.dl;
    uint64_t p = c.rcx;
    uint64_t result = 0;
    while (true) {
        const uint8_t ch = l8(p);
        if (ch == needle) result = p;
        if (ch == 0) break;
        ++p;
    }
    c.rax = result;
    c.rsp += 8;
}

static void override_032497AC(CPUContext& c) {
    // strstr: generated SSE4.2 lowering passed stale rsi/rdi to pcmpistri.
    const uint64_t haystack = c.rcx;
    const uint64_t needle = c.rdx;
    if (l8(needle) == 0u) {
        c.rax = haystack;
        c.rsp += 8;
        return;
    }
    uint64_t result = 0;
    for (uint64_t h = haystack; l8(h) != 0u; ++h) {
        uint64_t i = 0;
        while (true) {
            const uint8_t nc = l8(needle + i);
            if (nc == 0u) { result = h; goto done; }
            const uint8_t hc = l8(h + i);
            if (hc != nc) break;
            ++i;
        }
    }
done:
    c.rax = result;
    c.rsp += 8;
}

static void override_03249A3C(CPUContext& c) {
    // wcsstr: generated SSE4.2 lowering passed stale rsi/rdi to pcmpistri.
    const uint64_t haystack = c.rcx;
    const uint64_t needle = c.rdx;
    if (l16(needle) == 0u) {
        c.rax = haystack;
        c.rsp += 8;
        return;
    }
    uint64_t result = 0;
    for (uint64_t h = haystack; l16(h) != 0u; h += 2u) {
        uint64_t i = 0;
        while (true) {
            const uint16_t nc = l16(needle + i);
            if (nc == 0u) { result = h; goto done; }
            const uint16_t hc = l16(h + i);
            if (hc != nc) break;
            i += 2u;
        }
    }
done:
    c.rax = result;
    c.rsp += 8;
}

static void override_03252CE8(CPUContext& c) {
    // PE 0x03252CE8..0x03252D76 (_LocaleUpdate): fix un-translated 0x477BB88 load
    // when [0x52A7194]==0 and diagnose/guard NULL locinfo on the PTD path.
    const uint64_t saved_rbx = c.rbx;
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    const uint64_t rdi = c.rcx;
    s8(rdi + 0x18ull, 0u);
    if (c.rdx != 0ull) {
        sdq(rdi + 0x8ull, ldq(c.rdx));
        if (l64(rdi + 0x8ull) == 0ull) s64(rdi + 0x8ull, 0x0477BA30ull);
        if (l64(rdi + 0x10ull) == 0ull) s64(rdi + 0x10ull, 0x0477BCF0ull);
    } else if (l32(0x052A7194ull) == 0u) {
        sdq(rdi + 0x8ull, ldq(0x0477BB88ull));
    } else {
        push64(c, 0x03252D1Full); ac_dispatch(c, 0x0326EE6Cull);
        const uint64_t ptd = c.rax;
        s64(rdi, ptd);
        s64(rdi + 0x8ull, l64(ptd + 0x90ull));
        s64(rdi + 0x10ull, l64(ptd + 0x88ull));
        c.rcx = ptd;
        c.rdx = rdi + 0x8ull;
        push64(c, 0x03252D43ull); ac_dispatch(c, 0x03275D3Cull);
        c.rcx = l64(rdi);
        c.rdx = rdi + 0x10ull;
        push64(c, 0x03252D4Full); ac_dispatch(c, 0x03275D70ull);
        if (l64(rdi + 0x8ull) == 0ull) {
            static bool s_logged = false;
            if (!s_logged) {
                s_logged = true;
                log_info("loc-null-a", l64(0x052A7568ull), l64(ptd + 0x90ull));
                log_info("loc-null-b", l32(ptd + 0x3A8ull), l32(0x052A7194ull));
                log_info("loc-null-c", l64(0x052A7B68ull), l64(ptd + 0x88ull));
            }
            s64(rdi + 0x8ull, 0x0477BA30ull);
        }
        if (l64(rdi + 0x10ull) == 0ull) {
            s64(rdi + 0x10ull, 0x0477BCF0ull);
        }
        const uint64_t cur_ptd = l64(rdi);
        const uint32_t fl = l32(cur_ptd + 0x3A8ull);
        if ((fl & 2u) == 0u) {
            s32(cur_ptd + 0x3A8ull, fl | 2u);
            s8(rdi + 0x18ull, 1u);
        }
    }
    c.rax = rdi;
    c.rbx = saved_rbx;
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}
static thread_local uint64_t g_crash603a_rsp = 0;
static void audit_603aa0_stack(CPUContext& c) {
    if (!g_crash603a_rsp) return;
    const uint64_t ret = l64(c.rsp);
    if (ret < 0x603ACBull || ret > 0x603D1Aull) return;
    const uint64_t expected = g_crash603a_rsp - 0x90ull;
    log_info("stk603a", ret, c.rsp - expected);
}

static void override_005FDFD0(CPUContext& c) {
    audit_603aa0_stack(c);
    // Complete PE 0x005FDFD0..0x005FE0B4 (.pdata-split entry, free path,
    // callback tail and epilogues). The generated entry leaked 0x28 bytes.
    andv(c, c.rdx, c.rdx, 8);
    if (cond(c.flags, 4)) { c.rsp += 8; return; }
    push64(c, c.rbx);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    subv(c, l16(c.rdx - 2ull), 2ull, 2);
    c.rbx = c.rcx;
    s64(c.rsp + 0x40ull, c.rdi);
    c.rdi = c.rdx - 6ull;
    if (!cond(c.flags, 2)) {
        c.r8 = 0x34D1780ull;
        c.rcx = 2;
        c.rdx = 0x34CEC70ull;
        push64(c, 0x005FE009ull); sub_00602D30(c);
        subv(c, l8(0x479F898ull), 0ull, 1);
        if (!cond(c.flags, 4)) {
            c.rax = l64(0x479F8A0ull);
            andv(c, c.rax, c.rax, 8);
            if (!cond(c.flags, 4)) {
                c.rdi = l64(c.rsp + 0x40ull);
                c.rsp = addv(c, c.rsp, 0x20ull, 8);
                c.rbx = pop64(c);
                ac_dispatch(c, c.rax);
                return;
            }
        }
    } else {
        s64(c.rsp + 0x30ull, c.rbp);
        c.rcx = addv(c, c.rcx, 0x50ull, 8);
        s64(c.rsp + 0x38ull, c.rsi);
        push64(c, 0x005FE046ull); ac_dispatch(c, 0x005D45B0ull);
        c.rsi = (uint16_t)l16(c.rdi + 4ull);
        c.rcx = c.rbx;
        c.rdx = (uint32_t)c.esi;
        push64(c, 0x005FE054ull); ac_dispatch(c, 0x005FC1A0ull);
        subv(c, l64(c.rbx + 0x38ull), 0ull, 8);
        if (cond(c.flags, 4)) {
            c.rax = 0xFFFF;
            s64(c.rbx + 0x38ull, c.rdi);
            s16(c.rdi + 4ull, c.ax);
        } else {
            c.rdx = c.rdi;
            c.rcx = c.rbx;
            push64(c, 0x005FE075ull); sub_00600AB0(c);
        }
        andv(c, c.esi, c.esi, 4);
        c.rsi = l64(c.rsp + 0x38ull);
        if (cond(c.flags, 4)) {
            c.rax = l64(c.rbx + 0x38ull);
            s64(c.rbx + 0x20ull, c.rax);
        } else {
            c.rcx = (uint16_t)l16(c.rbx + 2ull);
            c.rax = (uint32_t)(c.ecx + 1u);
            subv(c, c.ax, c.cx, 2);
            c.rax = l64(c.rbx + 0x38ull);
            if (cond(c.flags, 6)) s64(c.rbx + 0x20ull, c.rax);
            else s64(c.rbx + 0x28ull, c.rax);
        }
        c.rcx = c.rbx + 0x50ull;
        push64(c, 0x005FE0A5ull); ac_dispatch(c, 0x005D7E80ull);
        c.rbp = l64(c.rsp + 0x30ull);
    }
    c.rdi = l64(c.rsp + 0x40ull);
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_005D5B00(CPUContext& c) {
    // Complete PE 0x005D5B00..0x005D5BAA (.pdata-split: 0x5D5B00 / 0x5D5B18 / 0x5D5BA2).
    const uint64_t saved_rdi = c.rdi;
    const uint64_t saved_rsi = c.rsi;
    const uint64_t saved_rbx = c.rbx;
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x50ull, 8);
    const uint64_t rdi = c.rcx;
    if (l64(rdi + 0x10ull) != 0ull) {
        s64(c.rsp + 0x68ull, saved_rsi);
        uint64_t name_ptr = l64(rdi + 0x30ull);
        if (name_ptr != 0ull && l8(name_ptr) != 0u) {
            c.rcx = name_ptr;
            c.rdx = l32(rdi + 0x8ull);
            c.r8 = l64(rdi);
            push64(c, 0x005D5B2Dull); ac_dispatch(c, 0x005D71B0ull);
        }
        uint64_t rsi = 0ull;
        c.rcx = c.rsp + 0x20ull;
        c.rdx = c.rsp + 0x20ull;
        c.r8 = 0x30ull;
        push64(c, 0x005D5B43ull); ac_dispatch(c, l64(0x034926A0ull));
        if (c.rax != 0ull) {
            s64(c.rsp + 0x60ull, saved_rbx);
            uint64_t rbx = l64(c.rsp + 0x28ull);
            for (int iter = 0; iter < 64; ++iter) {
                c.rcx = rbx;
                c.rdx = c.rsp + 0x20ull;
                c.r8 = 0x30ull;
                push64(c, 0x005D5B66ull); ac_dispatch(c, l64(0x034926A0ull));
                if (c.rax == 0ull) break;
                rbx += l64(c.rsp + 0x38ull);
                uint32_t state = l32(c.rsp + 0x40ull);
                uint32_t prot = l32(c.rsp + 0x44ull);
                if ((state & 0x2000u) != 0u) continue;
                if ((state & 0x1000u) == 0u) continue;
                if ((prot & 0x100u) != 0u) continue;
                rsi = rbx;
                break;
            }
            c.rbx = l64(c.rsp + 0x60ull);
        }
        c.rcx = l64(rdi + 0x18ull);
        s64(rdi + 0x20ull, rsi);
        push64(c, 0x005D5B9Dull); ac_dispatch(c, l64(rdi + 0x10ull));
        c.rsi = l64(c.rsp + 0x68ull);
    }
    c.rax = 0ull;
    c.rsp = addv(c, c.rsp, 0x50ull, 8);
    c.rdi = pop64(c);
    (void)saved_rdi;
    c.rsp += 8;
}

static void override_005D79B0(CPUContext& c) {
    // Complete PE 0x005D79B0..0x005D7AE7 (.pdata-split: 5 chunks).
    push64(c, c.rbx);
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    const uint64_t rbx = c.rcx;
    const uint64_t entry = c.rdx;
    const uint64_t param = c.r8;
    const uint64_t stack_sz = c.r9;
    const uint64_t name_ptr = l64(c.rsp + 0x70ull);
    if (l64(rbx) != 0ull || entry == 0ull || stack_sz == 0ull || name_ptr == 0ull) {
        c.rax = 1ull;
        c.rsp = addv(c, c.rsp, 0x30ull, 8);
        c.rbx = pop64(c);
        c.rsp += 8;
        return;
    }
    const uint64_t saved_rdi = c.rdi;
    const int32_t affinity = (int32_t)l32(c.rsp + 0x60ull);
    const uint32_t priority = l32(c.rsp + 0x68ull);
    const uint8_t boost_off = l8(c.rsp + 0x78ull);
    s64(rbx + 0x30ull, name_ptr);
    s64(rbx + 0x28ull, stack_sz);
    s64(rbx + 0x10ull, entry);
    s64(rbx + 0x18ull, param);
    s32(rbx + 0x38ull, (uint32_t)affinity);
    s64(c.rsp + 0x40ull, saved_rdi);
    s64(c.rsp + 0x28ull, rbx + 0x8ull);
    s32(c.rsp + 0x20ull, 4u); // CREATE_SUSPENDED
    c.rcx = 0ull;
    c.rdx = (uint32_t)stack_sz;
    c.r8 = 0x005D5B00ull;
    c.r9 = rbx;
    push64(c, 0x005D7A27ull); ac_dispatch(c, 0x032531F8ull);
    const uint64_t th = c.rax;
    s64(rbx, th);
    if ((uint64_t)(th - 1ull) > (uint64_t)(-3ll)) {
        c.rcx = rbx;
        push64(c, 0x005D7ACCull); ac_dispatch(c, 0x005D51D0ull);
        c.rdi = l64(c.rsp + 0x40ull);
        c.rax = 2ull;
        c.rsp = addv(c, c.rsp, 0x30ull, 8);
        c.rbx = pop64(c);
        c.rsp += 8;
        return;
    }
    bool ok = false;
    c.rcx = th;
    c.rdx = (boost_off == 0u) ? 1ull : 0ull;
    push64(c, 0x005D7A4Aull); ac_dispatch(c, l64(0x03492648ull));
    if ((uint32_t)c.rax != 0u) {
        c.rcx = rbx;
        c.rdx = (uint32_t)affinity;
        push64(c, 0x005D7A58ull); ac_dispatch(c, 0x005D78C0ull);
        if ((uint32_t)c.rax == 0u) {
            c.rcx = rbx;
            c.rdx = priority;
            push64(c, 0x005D7A68ull); ac_dispatch(c, 0x005D7970ull);
            if ((uint32_t)c.rax == 0u) ok = true;
        }
    }
    if (!ok) {
        s64(rbx + 0x10ull, 0ull);
    }
    do {
        c.rcx = l64(rbx);
        push64(c, 0x005D7A89ull); ac_dispatch(c, l64(0x03492650ull));
    } while ((uint32_t)c.rax > 1u);
    if (!ok) {
        c.rcx = l64(rbx);
        c.rdx = 0xFFFFFFFFull;
        push64(c, 0x005D7A9Full); ac_dispatch(c, l64(0x03492600ull));
        c.rcx = rbx;
        push64(c, 0x005D7AA7ull); ac_dispatch(c, 0x005D51D0ull);
        c.rax = 1ull;
    } else {
        c.rax = 0ull;
    }
    c.rdi = l64(c.rsp + 0x40ull);
    c.rsp = addv(c, c.rsp, 0x30ull, 8);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_005E3140(CPUContext& c) {
    // Complete PE 0x005E3140..0x005E3263 (.pdata-split std::string::append).
    const uint64_t saved_rbx = c.rbx;
    const uint64_t saved_rbp = c.rbp;
    const uint64_t saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi;
    push64(c, c.r14);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    const uint64_t rbx = c.rcx;
    uint64_t r14 = c.rdx;
    const uint64_t rbp = c.r8;
    uint64_t rsi = c.r9;
    const uint64_t src_sz = l64(r14 + 0x10ull);
    if (src_sz < rbp) {
        c.rcx = 0x034CB810ull;
        push64(c, 0x005E3249ull); ac_dispatch(c, 0x032427FCull);
    } else {
        const uint64_t rem = src_sz - rbp;
        if (rsi > rem) rsi = rem;
        const uint64_t dst_sz = l64(rbx + 0x10ull);
        if (~dst_sz <= rsi) {
            c.rcx = 0x034CB800ull;
            push64(c, 0x005E3256ull); ac_dispatch(c, 0x032427D8ull);
        } else {
            const uint64_t new_sz = dst_sz + rsi;
            if (rsi != 0ull) {
                if (new_sz > 0xFFFFFFFFFFFFFFFEull) {
                    c.rcx = 0x034CB800ull;
                    push64(c, 0x005E3263ull); ac_dispatch(c, 0x032427D8ull);
                } else {
                    if (l64(rbx + 0x18ull) < new_sz) {
                        c.rcx = rbx;
                        c.rdx = new_sz;
                        c.r8 = dst_sz;
                        push64(c, 0x005E31B5ull); ac_dispatch(c, 0x005E2F00ull);
                    }
                    if (new_sz != 0ull) {
                        const uint64_t src_buf = (l64(r14 + 0x18ull) >= 0x10ull) ? l64(r14) : r14;
                        const uint64_t dst_buf = (l64(rbx + 0x18ull) >= 0x10ull) ? l64(rbx) : rbx;
                        c.rcx = dst_buf + l64(rbx + 0x10ull);
                        c.rdx = src_buf + rbp;
                        c.r8 = rsi;
                        push64(c, 0x005E3208ull); ac_dispatch(c, 0x032484D0ull);
                        s64(rbx + 0x10ull, new_sz);
                        const uint64_t out_buf = (l64(rbx + 0x18ull) >= 0x10ull) ? l64(rbx) : rbx;
                        s8(out_buf + new_sz, 0u);
                    } else {
                        s64(rbx + 0x10ull, 0ull);
                        const uint64_t out_buf = (l64(rbx + 0x18ull) >= 0x10ull) ? l64(rbx) : rbx;
                        s8(out_buf, 0u);
                    }
                }
            }
            c.rax = rbx;
        }
    }
    c.rbx = saved_rbx;
    c.rbp = saved_rbp;
    c.rsi = saved_rsi;
    c.rdi = saved_rdi;
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.r14 = pop64(c);
    c.rsp += 8;
}

static void override_005E3270(CPUContext& c) {
    // Complete PE 0x005E3270..0x005E33B3 (.pdata-split std::string::append(const char*, size_t)).
    const uint64_t saved_rbx = c.rbx;
    const uint64_t saved_rbp = c.rbp;
    const uint64_t saved_rdi = c.rdi;
    push64(c, c.rsi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    const uint64_t rbx = c.rcx;
    const uint64_t rbp = c.rdx;
    const uint64_t rsi = c.r8;
    if (rbp != 0ull) {
        const uint64_t cap = l64(rbx + 0x18ull);
        const uint64_t data = (cap >= 0x10ull) ? l64(rbx) : rbx;
        const uint64_t sz = l64(rbx + 0x10ull);
        if (rbp >= data && data + sz > rbp) {
            c.rcx = rbx;
            c.rdx = rbx;
            c.r8 = rbp - data;
            c.r9 = rsi;
            c.rbx = saved_rbx;
            c.rbp = saved_rbp;
            c.rdi = saved_rdi;
            c.rsp = addv(c, c.rsp, 0x20ull, 8);
            c.rsi = pop64(c);
            dispatch_direct(c, 0x005E3140ull);
            return;
        }
    }
    const uint64_t dst_sz = l64(rbx + 0x10ull);
    if (~dst_sz <= rsi) {
        c.rcx = 0x034CB800ull;
        push64(c, 0x005E33A6ull); ac_dispatch(c, 0x032427D8ull);
    } else {
        const uint64_t new_sz = dst_sz + rsi;
        if (rsi != 0ull) {
            if (new_sz > 0xFFFFFFFFFFFFFFFEull) {
                c.rcx = 0x034CB800ull;
                push64(c, 0x005E33B3ull); ac_dispatch(c, 0x032427D8ull);
            } else {
                if (l64(rbx + 0x18ull) < new_sz) {
                    c.rcx = rbx;
                    c.rdx = new_sz;
                    c.r8 = dst_sz;
                    push64(c, 0x005E3323ull); ac_dispatch(c, 0x005E2F00ull);
                }
                if (new_sz != 0ull) {
                    const uint64_t dst_buf = (l64(rbx + 0x18ull) >= 0x10ull) ? l64(rbx) : rbx;
                    c.rcx = dst_buf + l64(rbx + 0x10ull);
                    c.rdx = rbp;
                    c.r8 = rsi;
                    push64(c, 0x005E336Bull); ac_dispatch(c, 0x032484D0ull);
                    s64(rbx + 0x10ull, new_sz);
                    const uint64_t out_buf = (l64(rbx + 0x18ull) >= 0x10ull) ? l64(rbx) : rbx;
                    s8(out_buf + new_sz, 0u);
                } else {
                    s64(rbx + 0x10ull, 0ull);
                    const uint64_t out_buf = (l64(rbx + 0x18ull) >= 0x10ull) ? l64(rbx) : rbx;
                    s8(out_buf, 0u);
                }
            }
        }
        c.rax = rbx;
    }
    c.rbx = saved_rbx;
    c.rbp = saved_rbp;
    c.rdi = saved_rdi;
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rsi = pop64(c);
    c.rsp += 8;
}

static void override_005FBDF0(CPUContext& c) {
    // Complete PE 0x005FBDF0..0x005FC02A (.pdata-split: 0x5FBDF0 / 0x5FBF1F / 0x5FBF98 / 0x5FC026).
    const uint64_t saved_rbx = c.rbx;
    const uint64_t saved_rdi = c.rdi;
    push64(c, c.rsi);
    c.rsp = subv(c, c.rsp, 0x140ull, 8);
    const uint64_t rsi = c.rcx;
    const uint64_t buf = c.rsp + 0x30ull;
    c.rcx = buf;
    c.rdx = 0ull;
    c.r8 = 0x100ull;
    push64(c, 0x005FBE0Eull); ac_dispatch(c, 0x03248C00ull);
    auto try_key = [&](uint64_t subkey_rva) -> bool {
        s32(c.rsp + 0x158ull, 0x100u);
        s64(c.rsp + 0x168ull, 0xFFFFFFFF80000002ull);
        s64(c.rsp + 0x20ull, c.rsp + 0x168ull);
        c.rcx = 0xFFFFFFFF80000002ull;
        c.rdx = subkey_rva;
        c.r8 = 0ull;
        c.r9 = 0x20119ull;
        push64(c, 0x005FBE4Full); ac_dispatch(c, l64(0x03492060ull)); // RegOpenKeyExA
        if (c.eax != 0u) return false;
        s64(c.rsp + 0x20ull, buf);
        s64(c.rsp + 0x28ull, c.rsp + 0x158ull);
        c.rcx = l64(c.rsp + 0x168ull);
        c.rdx = 0x034D48F0ull; // "InstallDir"
        c.r8 = 0ull;
        c.r9 = c.rsp + 0x160ull;
        push64(c, 0x005FBE8Aull); ac_dispatch(c, l64(0x03492058ull)); // RegQueryValueExA
        return c.eax == 0u;
    };
    uint8_t ret_al = 0u;
    if (try_key(0x034D4900ull) || try_key(0x034D4928ull)) {
        uint32_t len = 0u;
        while (len < 0x100u && l8(buf + len) != 0u) ++len;
        if (len == 0u) {
            c.rcx = 3ull;
            c.rdx = 0x034D49C0ull;
            push64(c, 0x005FBF85ull); ac_dispatch(c, 0x00602D30ull);
        } else {
            c.rcx = rsi + 0x5A8ull;
            c.rdx = buf;
            push64(c, 0x005FBFB1ull); ac_dispatch(c, 0x005F9450ull);
            push64(c, 0x005FBFB6ull); ac_dispatch(c, 0x0081FE80ull);
            if (l8(buf + len - 1u) != (uint8_t)c.al) {
                c.rcx = rsi + 0x5A8ull;
                c.rdx = 0x034C83B4ull; // "\\"
                push64(c, 0x005FBFD2ull); ac_dispatch(c, 0x00600D30ull);
            }
            c.rcx = rsi + 0x5A8ull;
            c.rdx = 0x034D4A20ull; // "UplayCrashReporter.exe"
            push64(c, 0x005FBFE5ull); ac_dispatch(c, 0x00600D30ull);
            if (l16(rsi + 0x5B2ull) < 0x104u) {
                ret_al = 1u;
            } else {
                c.rcx = 3ull;
                c.rdx = 0x034D4A40ull;
                c.r8 = l64(rsi + 0x5A8ull);
                push64(c, 0x005FC00Bull); ac_dispatch(c, 0x00602D30ull);
            }
        }
    }
    c.rax = ret_al;
    c.rbx = saved_rbx;
    c.rdi = saved_rdi;
    c.rsp = addv(c, c.rsp, 0x140ull, 8);
    c.rsi = pop64(c);
    c.rsp += 8;
}

static void override_00603090(CPUContext& c) {
    // Complete PE 0x00603090..0x0060313B (.pdata-split: 0x603090 / 0x6030C0 / 0x6030DD).
    const uint64_t saved_rbx = c.rbx;
    const uint64_t saved_rdi = c.rdi;
    push64(c, c.rsi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    const uint64_t rsi = c.rcx;
    const uint64_t rbx = c.rdx;
    const uint64_t old_cnt = l64(rsi + 0x8ull);
    const uint64_t old_ptr = l64(rsi + 0x10ull);
    if (old_cnt == rbx) {
        s64(rsi + 0x10ull, old_ptr);
        s64(rsi + 0x8ull, rbx);
    } else {
        for (uint64_t i = 0; i < old_cnt; ++i) s8(old_ptr + i, 0u);
        c.rcx = old_ptr;
        if (old_cnt >= 0x10ull) {
            push64(c, 0x006030E2ull); ac_dispatch(c, 0x02BF8400ull);
        } else {
            push64(c, 0x006030E9ull); ac_dispatch(c, 0x02BF8490ull);
        }
        if (rbx == 0ull) {
            s64(rsi + 0x8ull, 0ull);
            s64(rsi + 0x10ull, 0ull);
        } else {
            c.rcx = rbx;
            if (rbx >= 0x10ull) {
                push64(c, 0x00603111ull); ac_dispatch(c, 0x02BF8370ull);
            } else {
                push64(c, 0x00603129ull); ac_dispatch(c, 0x02BF8410ull);
            }
            s64(rsi + 0x10ull, c.rax);
            s64(rsi + 0x8ull, rbx);
        }
    }
    c.rbx = saved_rbx;
    c.rdi = saved_rdi;
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rsi = pop64(c);
    c.rsp += 8;
}

static void override_00603140(CPUContext& c) {
    // Complete PE 0x00603140..0x006031BD (.pdata-split: 0x603140 / 0x603170 / 0x60318E).
    const uint64_t saved_rbx = c.rbx;
    const uint64_t saved_rdi = c.rdi;
    push64(c, c.rsi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    const uint64_t rbx = c.rcx;
    const uint64_t rsi = c.rdx;
    const uint64_t old_sz = l64(rbx + 0x8ull);
    const uint64_t old_ptr = l64(rbx + 0x10ull);
    if (old_sz == rsi) {
        s64(rbx + 0x10ull, old_ptr);
        s64(rbx + 0x8ull, rsi);
    } else {
        for (uint64_t i = 0; i < old_sz; ++i) s8(old_ptr + i, 0u);
        c.rcx = old_ptr;
        push64(c, 0x00603184ull); ac_dispatch(c, 0x02BF8490ull);
        if (rsi == 0ull) {
            s64(rbx + 0x8ull, 0ull);
            s64(rbx + 0x10ull, 0ull);
        } else {
            c.rcx = rsi;
            push64(c, 0x006031ABull); ac_dispatch(c, 0x02BF8410ull);
            s64(rbx + 0x10ull, c.rax);
            s64(rbx + 0x8ull, rsi);
        }
    }
    c.rbx = saved_rbx;
    c.rdi = saved_rdi;
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rsi = pop64(c);
    c.rsp += 8;
}

static void override_005F79A0(CPUContext& c) {
    // Complete PE 0x005F79A0..0x005F7A20.
    s64(c.rsp + 8ull, c.rbx);
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x130ull, 8);
    c.rax = (uint32_t)xorv(c, c.eax, c.eax, 4);
    c.rdx = c.rsp + 0x20ull;
    s64(c.rcx + 8ull, c.rax);
    c.rbx = c.rcx;
    s32(c.rcx + 0x10ull, c.eax);
    s8(c.rcx, 1u);
    c.rcx = 0x104;
    push64(c, 0x005F79CCull); ac_dispatch(c, l64(0x3492738ull));
    andv(c, c.eax, c.eax, 4);
    if (!cond(c.flags, 4)) {
        c.rdx = c.rsp + 0x20ull;
        c.rcx = c.rbx + 8ull;
        push64(c, 0x005F79DEull); sub_005F9450(c);
        c.rdx = 0x34D0EF8ull;
        c.rcx = c.rbx + 8ull;
        push64(c, 0x005F79EEull); sub_00600D30(c);
    } else {
        push64(c, 0x005F79F6ull); ac_dispatch(c, l64(0x3492568ull));
        c.rdx = 0x34D0F00ull;
        c.rcx = 2;
        c.r8 = (uint32_t)c.eax;
        push64(c, 0x005F7A0Aull); sub_00602D30(c);
        s8(c.rbx, 0u);
    }
    c.rax = c.rbx;
    c.rbx = l64(c.rsp + 0x140ull);
    c.rsp = addv(c, c.rsp, 0x130ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_005F9450(CPUContext& c) {
    audit_603aa0_stack(c);
    // Complete PE 0x005F9450..0x005F9537 (.pdata-split: 0x5F9450 /
    // 0x5F9469 / 0x5F952A). The generated nonempty path leaked 0x28 bytes.
    s64(c.rsp + 0x18ull, c.rsi);
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    c.rsi = c.rdx;
    c.rdi = c.rcx;
    andv(c, c.rdx, c.rdx, 8);
    if (!cond(c.flags, 4)) {
        s64(c.rsp + 0x30ull, c.rbx);
        c.rcx = c.rdx;
        s64(c.rsp + 0x38ull, c.rbp);
        push64(c, 0x005F947Bull); sub_00607530(c);
        c.rbx = (uint32_t)c.eax;
        c.bx = (uint16_t)incv(c, c.bx, 2);
        subv(c, l16(c.rdi + 8ull), c.bx, 2);
        if (!cond(c.flags, 2)) {
            c.rcx = l64(c.rdi);
            c.rdx = c.rsi;
            push64(c, 0x005F9491ull); sub_005F64D0(c);
            s16(c.rdi + 0xAull, c.bx);
        } else {
            c.rbx = l64(c.rdi);
            andv(c, c.rbx, c.rbx, 8);
            if (!cond(c.flags, 4)) {
                push64(c, 0x005F94A7ull); sub_005FF080(c);
                c.rcx = c.rax;
                c.rdx = c.rbx;
                push64(c, 0x005F94B2ull); sub_005FDFD0(c);
            }
            c.rcx = c.rsi;
            push64(c, 0x005F94BAull); sub_00607530(c);
            c.rbx = (uint32_t)(c.eax + 1u);
            s16(c.rdi + 0xAull, c.bx);
            push64(c, 0x005F94C6ull); sub_005FF080(c);
            c.rcx = c.rax;
            c.r8 = c.rdi + 8ull;
            c.r9 = (uint32_t)xorv(c, c.r9d, c.r9d, 4);
            c.rdx = (uint16_t)c.bx;
            push64(c, 0x005F94D8ull); sub_005FB180(c);
            s64(c.rdi, c.rax);
            c.rbx = c.rax;
            andv(c, c.rax, c.rax, 8);
            if (cond(c.flags, 4)) {
                c.r8 = 0x34D59B0ull;
                c.rdx = 0x34CEC70ull;
                c.rcx = 2;
                push64(c, 0x005F94F9ull); sub_00602D30(c);
            }
            subv(c, l8(0x479F898ull), 0ull, 1);
            if (!cond(c.flags, 4)) {
                andv(c, c.rbx, c.rbx, 8);
                if (cond(c.flags, 4)) {
                    c.rax = l64(0x479F8A0ull);
                    andv(c, c.rax, c.rax, 8);
                    if (!cond(c.flags, 4)) {
                        push64(c, 0x005F9515ull); ac_dispatch(c, c.rax);
                    }
                }
            }
            c.rcx = l64(c.rdi);
            c.rdx = c.rsi;
            push64(c, 0x005F9520ull); sub_005F64D0(c);
        }
        c.rbx = l64(c.rsp + 0x30ull);
        c.rbp = l64(c.rsp + 0x38ull);
    }
    c.rax = c.rdi;
    c.rsi = l64(c.rsp + 0x40ull);
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_0060A9F0(CPUContext& c) {
    // Complete PE 0x0060A9F0..0x0060AC26 (.pdata-split: 0x60A9F0 / 0x60AA7C / 0x60AC13).
    // Generated entry dropped fallthrough into 0x60AA7C, leaking 0x90 bytes per non-empty call.
    push64(c, c.rbx);
    push64(c, c.rdi);
    push64(c, c.r14);
    c.rsp = subv(c, c.rsp, 0x70ull, 8);
    uint64_t saved_rbp = c.rbp;
    uint64_t saved_rsi = c.rsi;
    uint64_t r14 = (c.rcx != 0ull) ? c.rcx : 0x034C83B6ull;
    uint64_t rdi = c.rdx;
    c.rcx = r14;
    push64(c, 0x0060AA12ull); ac_dispatch(c, 0x00607530ull);
    uint16_t len16 = (uint16_t)c.eax;
    c.rdx = 0x034C83B6ull;
    c.rcx = rdi;
    push64(c, 0x0060AA23ull); ac_dispatch(c, 0x005F9450ull);
    uint8_t ret_bl = 0u;
    if (len16 != 0u) {
        uint32_t esi = len16;
        if ((uint32_t)l16(rdi + 8ull) < esi + 0xAu) {
            c.rcx = rdi;
            c.rdx = (uint16_t)(len16 + 0xAu);
            push64(c, 0x0060AA58ull); ac_dispatch(c, 0x00605550ull);
            c.rdx = 0x034C83B6ull;
            c.rcx = rdi;
            push64(c, 0x0060AA67ull); ac_dispatch(c, 0x005F9450ull);
        }
        uint64_t esc_buf = c.rsp + 0x90ull;
        uint64_t tmp_buf = c.rsp + 0x20ull;
        s32(esc_buf, 0u);
        for (uint32_t idx = 0u; idx < esi; ++idx) {
            int8_t ch = (int8_t)l8(r14++);
            uint64_t entity = 0ull;
            switch (ch) {
                case '"':  entity = 0x034D1708ull; break; // &quot;
                case '&':  entity = 0x034D16E8ull; break; // &amp;
                case '\'': entity = 0x034D1700ull; break; // &apos;
                case '<':  entity = 0x034D16F0ull; break; // &lt;
                case '>':  entity = 0x034D16F8ull; break; // &gt;
                default:   break;
            }
            if (entity != 0ull) {
                c.rcx = rdi;
                c.rdx = entity;
                push64(c, 0x0060ABFCull); ac_dispatch(c, 0x00600D30ull);
            } else if ((uint8_t)(ch - 0x20) <= 0x5Fu) {
                s8(esc_buf, (uint8_t)ch);
                c.rcx = rdi;
                c.rdx = esc_buf;
                push64(c, 0x0060AAE1ull); ac_dispatch(c, 0x00600D30ull);
            } else {
                uint32_t v = (uint32_t)(uint8_t)ch;
                uint32_t n = 0u;
                do {
                    uint32_t q = v / 10u;
                    uint32_t r = v - q * 10u;
                    v = q;
                    s8(tmp_buf + n, (uint8_t)(r <= 9u ? (r + 0x30u) : (r + 0x57u)));
                    ++n;
                } while (v != 0u && n < 0x40u);
                s8(tmp_buf + n, 0u);
                for (uint32_t l = 0u, r = n; l + 1u < r; ++l, --r) {
                    uint8_t a = l8(tmp_buf + l);
                    uint8_t b = l8(tmp_buf + r - 1u);
                    s8(tmp_buf + l, b);
                    s8(tmp_buf + r - 1u, a);
                }
                uint32_t copy_n = (n < 4u) ? n : 3u;
                for (uint32_t k = 0u; k < copy_n; ++k) s8(esc_buf + k, l8(tmp_buf + k));
                s8(esc_buf + copy_n, 0u);
                c.rcx = rdi; c.rdx = 0x034D1710ull; // "&#"
                push64(c, 0x0060ABA1ull); ac_dispatch(c, 0x00600D30ull);
                c.rcx = rdi; c.rdx = esc_buf;
                push64(c, 0x0060ABB1ull); ac_dispatch(c, 0x00600D30ull);
                c.rcx = rdi; c.rdx = 0x034C9B20ull; // ";"
                push64(c, 0x0060ABC0ull); ac_dispatch(c, 0x00600D30ull);
                s32(esc_buf, 0u);
            }
            ret_bl = 1u;
        }
    }
    c.rax = ret_bl;
    c.rbp = saved_rbp;
    c.rsi = saved_rsi;
    c.rsp = addv(c, c.rsp, 0x70ull, 8);
    c.r14 = pop64(c);
    c.rdi = pop64(c);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_00601940(CPUContext& c) {
    // Complete PE 0x00601940..0x00601A25 (.pdata-split: 0x601940 / 0x60197F / 0x601A0D).
    // Generated entry dropped fallthrough into 0x60197F, leaking 0x240 bytes + clobbering rdi.
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x230ull, 8);
    uint64_t rdi = c.rcx;
    c.rcx = 0x034D58D8ull; // "win64 Release"
    c.rdx = rdi + 0x20ull;
    push64(c, 0x0060195Cull); ac_dispatch(c, 0x0060A9F0ull);
    c.r8 = 0x104ull;
    c.rdx = c.rsp + 0x120ull;
    c.rcx = 0ull;
    push64(c, 0x00601972ull); ac_dispatch(c, l64(0x034926B0ull)); // GetModuleFileNameA
    if (c.eax != 0u) {
        uint64_t saved_rbx = c.rbx;
        c.rdx = 0x5Cull; // '\\'
        c.rcx = c.rsp + 0x120ull;
        push64(c, 0x00601994ull); ac_dispatch(c, 0x0324966Cull); // strrchr
        uint64_t rbx = (c.rax != 0ull) ? (c.rax + 1ull) : (c.rsp + 0x120ull);
        if (l8(0x0479F898ull) != 0u && rbx == 0ull) {
            uint64_t fn = l64(0x0479F8A0ull);
            if (fn != 0ull) { push64(c, 0x006019C5ull); ac_dispatch(c, fn); }
        }
        c.rcx = rbx;
        push64(c, 0x006019CDull); ac_dispatch(c, 0x00607530ull);
        c.r8 = (uint32_t)c.eax;
        c.rcx = c.rsp + 0x20ull;
        c.r9 = 0x100ull;
        c.rdx = rbx;
        push64(c, 0x006019E3ull); ac_dispatch(c, 0x005F65E0ull);
        c.rdx = rdi + 0x10ull;
        c.rcx = c.rsp + 0x20ull;
        push64(c, 0x006019F1ull); ac_dispatch(c, 0x0060A9F0ull);
        c.rdx = 0x2Eull; // '.'
        c.rcx = c.rsp + 0x20ull;
        push64(c, 0x00601A00ull); ac_dispatch(c, 0x0324966Cull); // strrchr
        if (c.rax != 0ull) s8(c.rax, 0u);
        c.rdx = rdi;
        c.rcx = c.rsp + 0x20ull;
        push64(c, 0x00601A1Dull); ac_dispatch(c, 0x0060A9F0ull);
        c.rbx = saved_rbx;
    }
    c.rsp = addv(c, c.rsp, 0x230ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_005FA6A0(CPUContext& c) {
    // Complete PE 0x005FA6A0..0x005FA7D8 (.pdata-split: 0x5FA6A0 / 0x5FA6E2 / 0x5FA796).
    const uint64_t saved_rbx = c.rbx;
    const uint64_t saved_rbp = c.rbp;
    const uint64_t saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi;
    push64(c, c.r14);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    const uint64_t rbx = c.rcx;
    const uint32_t r14d = c.edx;
    const uint64_t rdi = c.r8;
    const uint64_t rbp = c.r9;
    const uint64_t arg5 = l64(c.rsp + 0x50ull);
    if (rdi == 0ull || l8(rdi) == 0u) {
        c.rdx = 0x034CEC80ull;
        c.rcx = 4ull;
        push64(c, 0x005FA7C3ull); ac_dispatch(c, 0x00602D30ull);
    } else {
        c.rcx = rbx; c.rdx = r14d; c.r8 = rdi; c.r9 = rbp;
        push64(c, 0x005FA6D9ull); ac_dispatch(c, 0x005FE5E0ull);
        if (c.rax != 0ull) {
            if (l16(c.rax + 0x2Aull) <= 1u && arg5 != 0ull) {
                c.rcx = c.rax + 0x20ull;
                c.rdx = arg5;
                push64(c, 0x005FA7B0ull); ac_dispatch(c, 0x005F9450ull);
            }
        } else {
            const uint32_t idx = l32(rbx + 0x90ull);
            if (idx >= 0x14u) {
                c.r8 = 0x034CED70ull;
                c.rdx = 0x034CEC70ull;
                c.rcx = 2ull;
                push64(c, 0x005FA708ull); ac_dispatch(c, 0x00602D30ull);
            }
            if (l8(0x0479F898ull) != 0u && idx >= 0x14u) {
                uint64_t fn = l64(0x0479F8A0ull);
                if (fn != 0ull) { push64(c, 0x005FA724ull); ac_dispatch(c, fn); }
            }
            uint32_t i0 = l32(rbx + 0x90ull);
            s32(rbx + (uint64_t)i0 * 0x38ull + 0xC8ull, r14d);
            uint32_t i1 = l32(rbx + 0x90ull);
            c.rcx = rbp; c.rdx = rbx + 0x98ull + (uint64_t)i1 * 0x38ull;
            push64(c, 0x005FA752ull); ac_dispatch(c, 0x0060A9F0ull);
            uint32_t i2 = l32(rbx + 0x90ull);
            c.rcx = rdi; c.rdx = rbx + ((uint64_t)i2 + 3ull) * 0x38ull;
            push64(c, 0x005FA76Bull); ac_dispatch(c, 0x0060A9F0ull);
            uint32_t i3 = l32(rbx + 0x90ull);
            c.rcx = arg5; c.rdx = rbx + 0xB8ull + (uint64_t)i3 * 0x38ull;
            push64(c, 0x005FA789ull); ac_dispatch(c, 0x0060A9F0ull);
            s32(rbx + 0x90ull, l32(rbx + 0x90ull) + 1u);
        }
    }
    c.rbx = saved_rbx;
    c.rbp = saved_rbp;
    c.rsi = saved_rsi;
    c.rdi = saved_rdi;
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.r14 = pop64(c);
    c.rsp += 8;
}

static void override_00608220(CPUContext& c) {
    // Complete PE 0x00608220..0x006082E9 (.pdata-split: 0x608220 / 0x60826B / 0x6082C9).
    const uint64_t saved_rbx = c.rbx;
    const uint64_t saved_rbp = c.rbp;
    const uint64_t saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi;
    push64(c, c.r14);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    const uint64_t rdi = c.rcx;
    const uint64_t rbp = rdi + 0x20ull;
    if (l8(0x0479F898ull) != 0u && rbp == 0ull) {
        uint64_t fn = l64(0x0479F8A0ull);
        if (fn != 0ull) { push64(c, 0x00608258ull); ac_dispatch(c, fn); }
    }
    c.rcx = rbp;
    push64(c, 0x00608260ull); ac_dispatch(c, 0x005D45B0ull);
    uint64_t r14 = 0ull;
    uint8_t bl = 0u;
    while ((uint64_t)bl < l64(rdi + 0x10ull)) {
        uint64_t arr = l64(rdi + 0x18ull);
        uint64_t obj = l64(arr + (uint64_t)bl * 8ull);
        uint64_t vt = l64(obj);
        c.rcx = obj;
        push64(c, 0x00608296ull); ac_dispatch(c, l64(vt + 0x28ull));
        if ((uint8_t)c.eax != 0u) {
            arr = l64(rdi + 0x18ull);
            obj = l64(arr + (uint64_t)bl * 8ull);
            vt = l64(obj);
            c.rcx = obj;
            push64(c, 0x006082A8ull); ac_dispatch(c, l64(vt + 0x20ull));
            if ((uint8_t)c.eax != 0u) {
                arr = l64(rdi + 0x18ull);
                r14 = l64(arr + (uint64_t)bl * 8ull);
                break;
            }
        }
        bl = (uint8_t)(bl + 1u);
    }
    c.rcx = rbp;
    push64(c, 0x006082D1ull); ac_dispatch(c, 0x005D7E80ull);
    c.rax = r14;
    c.rbx = saved_rbx;
    c.rbp = saved_rbp;
    c.rsi = saved_rsi;
    c.rdi = saved_rdi;
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.r14 = pop64(c);
    c.rsp += 8;
}

static void override_007FE910(CPUContext& c) {
    // Complete PE 0x007FE910..0x007FEA35 (.pdata-split: 0x7FE910 / 0x7FE9BD / 0x7FE9E9).
    const uint64_t saved_rbx = c.rbx;
    const uint64_t saved_rbp = c.rbp;
    const uint64_t saved_rsi = c.rsi;
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0xA0ull, 8);
    const uint64_t rbp = c.rcx;
    const uint32_t esi = c.edx;
    uint32_t v = c.r8d;
    const uint64_t rdi = c.r9;
    const uint64_t arg5 = l64(c.rsp + 0xD0ull);
    const uint64_t out_buf = c.rsp + 0x30ull;
    const uint64_t tmp_buf = c.rsp + 0x50ull;
    for (uint32_t i = 0; i < 0x20u; ++i) s8(out_buf + i, 0u);
    uint32_t n = 0u;
    do {
        uint32_t q = v / 10u;
        uint32_t rem = v - q * 10u;
        v = q;
        s8(tmp_buf + n, (uint8_t)(rem > 9u ? rem + 0x57u : rem + 0x30u));
        ++n;
    } while (v != 0u && n < 0x40u);
    s8(tmp_buf + n, 0u);
    for (uint32_t l = 0u, r = n; l + 1u < r; ++l, --r) {
        uint8_t a = l8(tmp_buf + l);
        uint8_t b = l8(tmp_buf + r - 1u);
        s8(tmp_buf + l, b);
        s8(tmp_buf + r - 1u, a);
    }
    const uint32_t copy_n = (n < 0x20u) ? n : 0x1Fu;
    for (uint32_t i = 0u; i < copy_n; ++i) s8(out_buf + i, l8(tmp_buf + i));
    s8(out_buf + copy_n, 0u);
    s64(c.rsp + 0x20ull, arg5);
    c.rcx = rbp;
    c.rdx = esi;
    c.r8 = out_buf;
    c.r9 = rdi;
    push64(c, 0x007FEA21ull); ac_dispatch(c, 0x005FA6A0ull);
    c.rbx = saved_rbx;
    c.rbp = saved_rbp;
    c.rsi = saved_rsi;
    c.rsp = addv(c, c.rsp, 0xA0ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_00812EA0(CPUContext& c) {
    // Complete PE 0x00812EA0..0x00812FE3 (.pdata-split: 3 chunks).
    push64(c, c.rbx);
    push64(c, c.rdi);
    push64(c, c.r15);
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    const uint64_t rbx = c.rcx;
    const uint32_t edi = c.edx;
    if ((l32(rbx + 0x8ull) & 0x7FFFu) < edi) {
        const uint64_t saved_rsi = c.rsi;
        const uint64_t saved_rbp = c.rbp;
        const uint64_t saved_r14 = c.r14;
        const uint32_t bytes = edi * 8u;
        if (bytes != 0u) {
            c.rcx = bytes;
            c.rdx = 0xFFFFFFFFull;
            push64(c, 0x00812F04ull); ac_dispatch(c, 0x00897A90ull);
            c.r8 = c.rax;
            c.rdx = 1ull;
            c.rcx = bytes;
            push64(c, 0x00812F13ull); ac_dispatch(c, 0x00840310ull);
            const uint64_t rbp = c.rax;
            if (rbp != 0ull) {
                const uint32_t old_cnt = l32(rbx + 0x8ull) >> 17;
                if (old_cnt != 0u) {
                    const uint64_t old_buf = l64(rbx);
                    for (uint64_t i = 0; i < (uint64_t)old_cnt * 8ull; ++i)
                        s8(rbp + i, l8(old_buf + i));
                }
                const uint64_t old_buf = l64(rbx);
                if (old_buf != 0ull && ((l8(rbx + 0xAull) ^ 0xFFu) & 1u) != 0u) {
                    c.rcx = l64(0x047A6980ull);
                    c.rdx = old_buf;
                    push64(c, 0x00812F62ull); ac_dispatch(c, 0x0062D560ull);
                    c.r8 = c.rax;
                    c.rdx = old_buf;
                    c.rcx = l64(l64(0x047A6990ull));
                    const uint64_t vt = l64(c.rcx);
                    push64(c, 0x00812F79ull); ac_dispatch(c, l64(vt + 0x28ull));
                }
                const uint32_t meta = (old_cnt << 17) | (edi & 0x7FFFu);
                s64(c.rsp + 0x20ull, rbp);
                s32(c.rsp + 0x28ull, meta);
                s64(rbx, rbp);
                s32(rbx + 0x8ull, meta);
            }
        }
        c.rsi = saved_rsi;
        c.rbp = saved_rbp;
        c.r14 = saved_r14;
    }
    s32(rbx + 0x8ull, (l32(rbx + 0x8ull) & 0x1FFFFu) | (edi << 17));
    c.rsp = addv(c, c.rsp, 0x30ull, 8);
    c.r15 = pop64(c);
    c.rdi = pop64(c);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_00817290(CPUContext& c) {
    // Complete PE 0x00817290..0x00817562 (.pdata-split: 5 chunks).
    const uint64_t saved_r15 = c.r15;
    const uint64_t saved_r14 = c.r14;
    const uint64_t saved_r12 = c.r12;
    const uint64_t saved_rbp = c.rbp;
    const uint64_t saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi;
    push64(c, c.rbx);
    c.rsp = subv(c, c.rsp, 0x250ull, 8);
    const uint64_t r15 = c.rcx;
    const uint64_t stack_buf = c.rsp + 0x40ull;
    s64(c.rsp + 0x30ull, stack_buf);
    s32(c.rsp + 0x38ull, 0x10040u);
    if (l8(r15 + 0x518ull) == 0u) {
        const uint64_t lock_ptr = r15 + 0xC8ull;
        do {
            if (lock_ptr != 0ull) {
                ac_rdtsc(c);
                const uint64_t t0 = (c.rax & 0xFFFFFFFFull) | (c.rdx << 32);
                c.rcx = lock_ptr;
                push64(c, 0x008172F9ull); ac_dispatch(c, 0x005D45B0ull);
                ac_rdtsc(c);
                const uint64_t t1 = (c.rax & 0xFFFFFFFFull) | (c.rdx << 32);
                c.rcx = 0x03BEF1A8ull; c.rdx = t0; c.r8 = t1;
                push64(c, 0x00817314ull); ac_dispatch(c, 0x00D59590ull);
            }
            const uint32_t pend_meta = l32(r15 + 0x310ull);
            if (pend_meta >= 0x20000u) {
                const uint32_t n_add = pend_meta >> 17;
                const uint32_t n_cur = l32(r15 + 0x100ull) >> 17;
                const uint64_t pend_buf = l64(r15 + 0x308ull);
                s32(c.rsp + 0x20ull, 8u);
                s64(c.rsp + 0x28ull, l64(0x047F3B80ull));
                c.rcx = r15 + 0xF8ull;
                c.rdx = n_cur;
                c.r8 = n_add;
                c.r9 = 8ull;
                push64(c, 0x0081736Eull); ac_dispatch(c, 0x00805170ull);
                const uint64_t dst_arr = l64(r15 + 0xF8ull);
                for (uint64_t i = 0; i < (uint64_t)n_add * 8ull; ++i)
                    s8(dst_arr + (uint64_t)n_cur * 8ull + i, l8(pend_buf + i));
                s32(r15 + 0x310ull, l32(r15 + 0x310ull) & 0x1FFFFu);
            }
            if (lock_ptr != 0ull) {
                c.rcx = lock_ptr;
                push64(c, 0x008173A0ull); ac_dispatch(c, 0x005D7E80ull);
            }
            const uint32_t n_cur = l32(r15 + 0x100ull) >> 17;
            const uint32_t esi = n_cur + 1u;
            c.rcx = c.rsp + 0x30ull;
            c.rdx = esi;
            c.r8 = l64(0x047F3B80ull);
            push64(c, 0x008173C0ull); ac_dispatch(c, 0x00812EA0ull);
            const uint64_t wbuf = l64(c.rsp + 0x30ull);
            s64(wbuf, l64(r15 + 0xF0ull));
            if (n_cur != 0u) {
                const uint64_t arr = l64(r15 + 0xF8ull);
                for (uint32_t i = 0; i < n_cur; ++i) {
                    const uint64_t item = l64(arr + (uint64_t)i * 8ull);
                    const uint64_t obj = l64(item + 0x8ull);
                    s64(wbuf + (uint64_t)(i + 1u) * 8ull, l64(obj + 0x18ull));
                }
            }
            c.rcx = esi;
            c.rdx = wbuf;
            c.r8 = 0ull;
            c.r9 = 0xFFFFFFFFull;
            push64(c, 0x0081744Bull); ac_dispatch(c, l64(0x03492968ull));
            const uint32_t res = (uint32_t)c.rax;
            if (res != 0u && res < esi) {
                const uint32_t idx = res - 1u;
                const uint64_t arr = l64(r15 + 0xF8ull);
                const uint64_t rbp = l64(arr + (uint64_t)idx * 8ull);
                const uint64_t rsi = l64(rbp + 0x8ull);
                push64(c, 0x00817472ull); ac_dispatch(c, 0x005D1E10ull);
                uint32_t r8d = l32(r15 + 0x100ull) >> 17;
                if (idx + 1u < r8d) {
                    const uint64_t a2 = l64(r15 + 0xF8ull);
                    s64(a2 + (uint64_t)idx * 8ull, l64(a2 + (uint64_t)(r8d - 1u) * 8ull));
                }
                --r8d;
                s32(r15 + 0x100ull, (l32(r15 + 0x100ull) & 0x1FFFFu) | (r8d << 17));
                s32(rsi + 0x48ull, l32(rsi));
                s16(rsi + 0x4Cull, 1u);
                c.rcx = rsi + 0x20ull;
                c.rdx = l64(rsi + 0x20ull);
                c.r8 = rbp;
                push64(c, 0x008174DFull); ac_dispatch(c, l64(rsi + 0x40ull));
            }
        } while (l8(r15 + 0x518ull) == 0u);
    }
    const uint32_t cap_meta = l32(c.rsp + 0x38ull);
    const uint64_t wbuf = l64(c.rsp + 0x30ull);
    if ((((cap_meta >> 16) ^ 0xFFu) & 1u) != 0u && wbuf != 0ull) {
        c.rcx = l64(0x047A6980ull);
        c.rdx = wbuf;
        push64(c, 0x00817542ull); ac_dispatch(c, 0x0062D560ull);
        c.r8 = c.rax;
        c.rdx = wbuf;
        c.rcx = l64(l64(0x047A6990ull));
        const uint64_t vt = l64(c.rcx);
        push64(c, 0x00817559ull); ac_dispatch(c, l64(vt + 0x28ull));
    }
    c.r15 = saved_r15;
    c.r14 = saved_r14;
    c.r12 = saved_r12;
    c.rbp = saved_rbp;
    c.rsi = saved_rsi;
    c.rdi = saved_rdi;
    c.rsp = addv(c, c.rsp, 0x250ull, 8);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_0089FB70(CPUContext& c) {
    // Complete PE 0x0089FB70..0x0089FC04 (.pdata-split: 3 chunks).
    push64(c, c.rbx);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    const uint64_t rbx = c.rcx;
    const uint64_t teb_tls = l64(c.gs_base + 0x58ull);
    const uint64_t tls_slot = l64(teb_tls + (uint64_t)l32(0x052A6934ull) * 8ull);
    s32(tls_slot + 0x84ull, l32(rbx + 0xC0ull));
    c.rcx = rbx;
    push64(c, 0x0089FBA1ull); ac_dispatch(c, 0x005D2DB0ull);
    c.rcx = c.rax;
    push64(c, 0x0089FBA9ull); ac_dispatch(c, 0x005D6010ull);
    c.rcx = rbx;
    push64(c, 0x0089FBB2ull); ac_dispatch(c, l64(l64(rbx) + 0x18ull));
    s32(rbx + 0xC4ull, 1u);
    c.rcx = rbx;
    push64(c, 0x0089FBC5ull); ac_dispatch(c, l64(l64(rbx) + 0x10ull));
    c.rcx = rbx;
    push64(c, 0x0089FBCEull); ac_dispatch(c, l64(l64(rbx) + 0x20ull));
    int32_t idx = (int32_t)l32(0x047B3AACull) - 1;
    if (idx >= 0) {
        const uint64_t saved_rdi = c.rdi;
        for (int32_t i = idx; i >= 0; --i) {
            push64(c, 0x0089FBF3ull);
            ac_dispatch(c, l64(0x047B2DB0ull + (uint64_t)i * 8ull));
        }
        c.rdi = saved_rdi;
    }
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_0084B920(CPUContext& c) {
    // Complete PE 0x0084B920..0x0084BCA0 (.pdata-split: 5 chunks).
    const uint64_t saved_rbx = c.rbx;
    const uint64_t saved_rbp = c.rbp;
    const uint64_t saved_rsi = c.rsi;
    push64(c, c.rdi);
    push64(c, c.r14);
    push64(c, c.r15);
    c.rsp = subv(c, c.rsp, 0x40ull, 8);
    const uint64_t rdi = c.rcx;
    c.rcx = rdi;
    push64(c, 0x0084B93Cull); ac_dispatch(c, 0x005CF5E0ull);
    s32(rdi + 0xC0ull, 0xFFu);
    s64(rdi, 0x034F56A0ull);
    s32(rdi + 0xC4ull, 0u);
    c.rcx = rdi + 0xC8ull;
    push64(c, 0x0084B970ull); ac_dispatch(c, 0x005CEE80ull);
    s64(rdi + 0xF0ull, 0ull);
    s32(rdi + 0xF8ull, 0u);
    const uint64_t rbx_base = rdi + 0x100ull;
    for (uint64_t i = 0; i < 0x12ull; ++i) {
        const uint64_t a = rbx_base + i * 0x20ull;
        s64(a, 0ull);
        s64(a + 0x8ull, 0ull);
        s64(a + 0x10ull, 0ull);
        s8(a + 0x18ull, 1u);
    }
    auto alloc_c000 = [&](uint64_t slot) {
        s64(slot, 0ull);
        s64(slot + 0x8ull, 0ull);
        s64(slot + 0x10ull, 0ull);
        c.rcx = 0xC000ull; c.rdx = 0xFFFFFFFFull; c.r8 = l64(0x047F3B80ull);
        push64(c, 0x0084B9D2ull); ac_dispatch(c, 0x00897A90ull);
        c.r8 = c.rax; c.rdx = 1ull; c.rcx = 0xC000ull;
        push64(c, 0x0084B9E4ull); ac_dispatch(c, 0x00840310ull);
        s64(slot, c.rax);
        if (c.rax != 0ull) {
            s8(slot + 0x18ull, 1u);
            s32(slot + 0x14ull, 0x1800u);
        } else {
            s32(slot + 0x14ull, 0u);
        }
    };
    alloc_c000(rdi + 0x340ull);
    alloc_c000(rdi + 0x360ull);
    s64(rdi + 0x380ull, 0ull);
    s64(rdi + 0x388ull, 0ull);
    c.rcx = rdi + 0x390ull;
    push64(c, 0x0084BA85ull); ac_dispatch(c, 0x005CEE80ull);
    s32(rdi + 0x3B8ull, 0u);
    c.rcx = rdi + 0x3C0ull; c.rdx = 0ull; c.r8 = 1ull; c.r9 = 0ull;
    push64(c, 0x0084BAA0ull); ac_dispatch(c, 0x005CF000ull);
    c.rcx = rdi + 0x3C8ull; c.rdx = 1ull; c.r8 = 0ull; c.r9 = 0ull;
    push64(c, 0x0084BAB4ull); ac_dispatch(c, 0x005CF000ull);
    s32(rdi + 0x3D0ull, 0u);
    s32(rdi + 0x3D4ull, 0u);
    s32(rdi + 0x3D8ull, 0u);
    c.rcx = rdi + 0x3E0ull;
    push64(c, 0x0084BAD5ull); ac_dispatch(c, 0x005CEE80ull);
    s64(rdi + 0x408ull, 0ull);
    s64(rdi + 0x410ull, 0ull);
    s64(rdi + 0x418ull, 0ull);
    s64(rdi + 0x420ull, 0ull);
    s8(rdi + 0x428ull, 1u);
    s32(rdi + 0x430ull, 0u);
    s32(rdi + 0x434ull, 0u);
    s64(rdi + 0x43Cull, 0ull);
    s32(rdi + 0x444ull, 0u);
    s16(rdi + 0x448ull, 0u);
    s8(rdi + 0x44Aull, 0u);
    c.rcx = rdi + 0x450ull;
    push64(c, 0x0084BB2Full); ac_dispatch(c, 0x005CEE80ull);
    s64(rdi + 0x478ull, 0ull);
    s32(rdi + 0x480ull, 0u);
    s32(rdi + 0x484ull, 0xC0000000u);
    c.rcx = rdi + 0x488ull;
    push64(c, 0x0084BB53ull); ac_dispatch(c, 0x005CEE80ull);
    s64(rdi + 0x4B0ull, 0ull);
    s64(rdi + 0x4B8ull, 0ull);
    s64(rdi + 0x4C0ull, 0ull);
    s32(rdi + 0x4C8ull, 0u);
    for (uint64_t i = 0; i < 0x12ull; ++i) {
        const uint64_t slot = rbx_base + i * 0x20ull;
        s64(slot + 0xCull, 0ull);
        s32(slot + 0x8ull, 0u);
        if (l32(slot + 0x14ull) == 0x1800u) continue;
        if (l8(slot + 0x18ull) != 0u) {
            const uint64_t old_ptr = l64(slot);
            if (old_ptr != 0ull) {
                c.rcx = l64(0x047A6980ull); c.rdx = old_ptr;
                push64(c, 0x0084BBC3ull); ac_dispatch(c, 0x0062D560ull);
                c.r8 = c.rax; c.rdx = old_ptr;
                c.rcx = l64(l64(0x047A6990ull));
                push64(c, 0x0084BBDAull); ac_dispatch(c, l64(l64(c.rcx) + 0x28ull));
            }
        }
        s8(slot + 0x18ull, 1u);
        s64(slot, 0ull);
        s32(slot + 0x14ull, 0u);
        c.rcx = 0xC000ull; c.rdx = 0xFFFFFFFFull; c.r8 = l64(0x047F3B80ull);
        push64(c, 0x0084BBFAull); ac_dispatch(c, 0x00897A90ull);
        c.r8 = c.rax; c.rdx = 1ull; c.rcx = 0xC000ull;
        push64(c, 0x0084BC0Cull); ac_dispatch(c, 0x00840310ull);
        s64(slot, c.rax);
        if (c.rax != 0ull) {
            s8(slot + 0x18ull, 1u);
            s32(slot + 0x14ull, 0x1800u);
        } else {
            s32(slot + 0x14ull, 0u);
        }
    }
    s32(rdi + 0x438ull, 0u);
    if ((l32(rdi + 0x484ull) & 0x1FFFFFFFu) < 0x400u) {
        s64(c.rsp + 0x38ull, 0ull);
        s64(c.rsp + 0x30ull, l64(0x047F3B80ull));
        s8(c.rsp + 0x28ull, 0u);
        s32(c.rsp + 0x20ull, 0u);
        c.rcx = rdi + 0x478ull;
        c.rdx = 0x400ull;
        c.r8 = 8ull;
        c.r9 = 8ull;
        push64(c, 0x0084BC94ull); ac_dispatch(c, 0x0080E060ull);
    }
    c.rax = rdi;
    c.rbx = saved_rbx;
    c.rbp = saved_rbp;
    c.rsi = saved_rsi;
    c.rsp = addv(c, c.rsp, 0x40ull, 8);
    c.r15 = pop64(c);
    c.r14 = pop64(c);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void aes_839440_block(uint64_t rk, int32_t rounds, const uint8_t in[16], uint8_t out[16]) {
    auto bswap32 = [](uint32_t v) -> uint32_t {
        return (v >> 24) | ((v >> 8) & 0x0000FF00u) | ((v << 8) & 0x00FF0000u) | (v << 24);
    };
    auto ld32_le = [](const uint8_t* p) -> uint32_t {
        uint32_t v; std::memcpy(&v, p, 4); return v;
    };
    auto st32_le = [](uint8_t* p, uint32_t v) {
        std::memcpy(p, &v, 4);
    };
    auto t0 = [](uint32_t i) -> uint32_t { return l32(0x034F1A30ull + (uint64_t)i * 4ull); };
    auto t1 = [](uint32_t i) -> uint32_t { return l32(0x034F1E30ull + (uint64_t)i * 4ull); };
    auto t2 = [](uint32_t i) -> uint32_t { return l32(0x034F2230ull + (uint64_t)i * 4ull); };
    auto t3 = [](uint32_t i) -> uint32_t { return l32(0x034F2630ull + (uint64_t)i * 4ull); };
    auto t4 = [](uint32_t i) -> uint32_t { return l32(0x034F2A30ull + (uint64_t)i * 4ull); };

    uint32_t s0 = bswap32(ld32_le(in + 0))  ^ l32(rk + 0x00ull);
    uint32_t s1 = bswap32(ld32_le(in + 4))  ^ l32(rk + 0x04ull);
    uint32_t s2 = bswap32(ld32_le(in + 8))  ^ l32(rk + 0x08ull);
    uint32_t s3 = bswap32(ld32_le(in + 12)) ^ l32(rk + 0x0Cull);

    uint32_t r0 = t0((s0 >> 24) & 0xFFu) ^ t1((s1 >> 16) & 0xFFu) ^ t2((s2 >> 8) & 0xFFu) ^ t3(s3 & 0xFFu) ^ l32(rk + 0x10ull);
    uint32_t r1 = t0((s1 >> 24) & 0xFFu) ^ t1((s2 >> 16) & 0xFFu) ^ t2((s3 >> 8) & 0xFFu) ^ t3(s0 & 0xFFu) ^ l32(rk + 0x14ull);
    uint32_t r2 = t0((s2 >> 24) & 0xFFu) ^ t1((s3 >> 16) & 0xFFu) ^ t2((s0 >> 8) & 0xFFu) ^ t3(s1 & 0xFFu) ^ l32(rk + 0x18ull);
    uint32_t r3 = t0((s3 >> 24) & 0xFFu) ^ t1((s0 >> 16) & 0xFFu) ^ t2((s1 >> 8) & 0xFFu) ^ t3(s2 & 0xFFu) ^ l32(rk + 0x1Cull);
    rk += 0x20ull;
    int32_t r = rounds >> 1;
    while (--r != 0) {
        s0 = t0((r0 >> 24) & 0xFFu) ^ t1((r1 >> 16) & 0xFFu) ^ t2((r2 >> 8) & 0xFFu) ^ t3(r3 & 0xFFu) ^ l32(rk + 0x00ull);
        s1 = t0((r1 >> 24) & 0xFFu) ^ t1((r2 >> 16) & 0xFFu) ^ t2((r3 >> 8) & 0xFFu) ^ t3(r0 & 0xFFu) ^ l32(rk + 0x04ull);
        s2 = t0((r2 >> 24) & 0xFFu) ^ t1((r3 >> 16) & 0xFFu) ^ t2((r0 >> 8) & 0xFFu) ^ t3(r1 & 0xFFu) ^ l32(rk + 0x08ull);
        s3 = t0((r3 >> 24) & 0xFFu) ^ t1((r0 >> 16) & 0xFFu) ^ t2((r1 >> 8) & 0xFFu) ^ t3(r2 & 0xFFu) ^ l32(rk + 0x0Cull);
        r0 = t0((s0 >> 24) & 0xFFu) ^ t1((s1 >> 16) & 0xFFu) ^ t2((s2 >> 8) & 0xFFu) ^ t3(s3 & 0xFFu) ^ l32(rk + 0x10ull);
        r1 = t0((s1 >> 24) & 0xFFu) ^ t1((s2 >> 16) & 0xFFu) ^ t2((s3 >> 8) & 0xFFu) ^ t3(s0 & 0xFFu) ^ l32(rk + 0x14ull);
        r2 = t0((s2 >> 24) & 0xFFu) ^ t1((s3 >> 16) & 0xFFu) ^ t2((s0 >> 8) & 0xFFu) ^ t3(s1 & 0xFFu) ^ l32(rk + 0x18ull);
        r3 = t0((s3 >> 24) & 0xFFu) ^ t1((s0 >> 16) & 0xFFu) ^ t2((s1 >> 8) & 0xFFu) ^ t3(s2 & 0xFFu) ^ l32(rk + 0x1Cull);
        rk += 0x20ull;
    }

    uint32_t w0 = (t4((r0 >> 24) & 0xFFu) & 0xFF000000u) ^ (t4((r1 >> 16) & 0xFFu) & 0x00FF0000u) ^ (t4((r2 >> 8) & 0xFFu) & 0x0000FF00u) ^ (t4(r3 & 0xFFu) & 0x000000FFu) ^ l32(rk + 0x00ull);
    uint32_t w1 = (t4((r1 >> 24) & 0xFFu) & 0xFF000000u) ^ (t4((r2 >> 16) & 0xFFu) & 0x00FF0000u) ^ (t4((r3 >> 8) & 0xFFu) & 0x0000FF00u) ^ (t4(r0 & 0xFFu) & 0x000000FFu) ^ l32(rk + 0x04ull);
    uint32_t w2 = (t4((r2 >> 24) & 0xFFu) & 0xFF000000u) ^ (t4((r3 >> 16) & 0xFFu) & 0x00FF0000u) ^ (t4((r0 >> 8) & 0xFFu) & 0x0000FF00u) ^ (t4(r1 & 0xFFu) & 0x000000FFu) ^ l32(rk + 0x08ull);
    uint32_t w3 = (t4((r3 >> 24) & 0xFFu) & 0xFF000000u) ^ (t4((r0 >> 16) & 0xFFu) & 0x00FF0000u) ^ (t4((r1 >> 8) & 0xFFu) & 0x0000FF00u) ^ (t4(r2 & 0xFFu) & 0x000000FFu) ^ l32(rk + 0x0Cull);
    st32_le(out + 0,  bswap32(w0));
    st32_le(out + 4,  bswap32(w1));
    st32_le(out + 8,  bswap32(w2));
    st32_le(out + 12, bswap32(w3));
}

static void override_00839440(CPUContext& c) {
    // Complete PE 0x00839440..0x00839A38 (.pdata-split: 3 chunks).
    // AES T-table block encrypt using Te0..Te4 at 0x34F1A30..0x34F2E30.
    const uint64_t rk = c.rcx;
    const int32_t rounds = (int32_t)c.edx;
    const uint64_t in_va = c.r8;
    const uint64_t out_va = c.r9;
    uint8_t in[16], out[16];
    for (int i = 0; i < 16; ++i) in[i] = l8(in_va + (uint64_t)i);
    aes_839440_block(rk, rounds, in, out);
    for (int i = 0; i < 16; ++i) s8(out_va + (uint64_t)i, out[i]);
    c.rsp += 8;
}

static void override_008383C0(CPUContext& c) {
    // Complete PE 0x008383C0..0x008384B6 (.pdata-split: 5 chunks).
    uint64_t out = c.rcx;
    const uint64_t rk = c.rdx;
    const uint32_t seed = (uint32_t)(uint8_t)c.r8b;
    int32_t rem = (int32_t)c.r9d;
    uint32_t k = 2u * seed + 1u;
    k = (k * k + seed) ^ 0x5Au;
    const uint32_t fill = (k << 24) | (k << 16) | (k << 8) | k;
    uint8_t blk[16];
    std::memcpy(blk + 0,  &fill, 4);
    std::memcpy(blk + 4,  &fill, 4);
    std::memcpy(blk + 8,  &fill, 4);
    std::memcpy(blk + 12, &fill, 4);
    blk[15] = 1u;
    uint32_t ctr = 2u;
    if (rem >= 16) {
        const uint32_t blocks = (uint32_t)rem >> 4;
        rem -= (int32_t)(blocks << 4);
        for (uint32_t i = 0; i < blocks; ++i) {
            aes_839440_block(rk, 10, blk, blk);
            for (int j = 0; j < 16; ++j) s8(out + (uint64_t)j, blk[j]);
            blk[15] = (uint8_t)ctr++;
            out += 16ull;
        }
    }
    if (rem > 0) {
        aes_839440_block(rk, 10, blk, blk);
        for (int32_t j = 0; j < rem; ++j) s8(out + (uint64_t)j, blk[j]);
    }
    c.rsp += 8;
}

static int32_t judy_search_leaf_n(uint64_t base, uint64_t count, uint64_t key, int n) {
    const uint64_t mask = (n == 8) ? ~0ull : ((1ull << (n * 8)) - 1ull);
    const uint64_t target = key & mask;
    for (uint64_t i = 0; i < count; ++i) {
        uint64_t v = 0ull;
        for (int b = 0; b < n; ++b) {
            v |= (uint64_t)l8(base + i * (uint64_t)n + (uint64_t)b) << (b * 8);
        }
        if (v == target) return (int32_t)i;
        if (v > target) return ~(int32_t)i;
    }
    return ~(int32_t)count;
}

static uint64_t judyl_get_impl(uint64_t root, uint64_t key, uint64_t err_ptr) {
    auto set_err = [&](uint32_t code, uint32_t line) {
        if (err_ptr != 0ull) {
            s32(err_ptr, code);
            s32(err_ptr + 4ull, line);
        }
    };
    const uint64_t tag = root & 7ull;
    if (tag == 0ull) {
        if (root != 0ull) {
            set_err(6u, 0xA7u);
            return 0xFFFFFFFFFFFFFFFFull;
        }
        return 0ull;
    }
    if (tag == 1ull) {
        const uint64_t node = root & ~7ull;
        const uint64_t last = l64(node);
        const uint64_t keys = node + 8ull;
        if (key > l64(keys + last * 8ull)) return 0ull;
        uint64_t i = 0ull;
        while (key > l64(keys + i * 8ull)) ++i;
        if (key != l64(keys + i * 8ull)) return 0ull;
        return node + ((uint64_t)l8(0x034E69F9ull + last) + i) * 8ull;
    }
    if (tag != 3ull) {
        set_err(6u, 0xA7u);
        return 0xFFFFFFFFFFFFFFFFull;
    }

    static const uint64_t kLevelMask[7] = {
        0x00FFFFFFFFFF0000ull, // level 2 (jptype 15, 22, 29)
        0x00FFFFFFFF000000ull, // level 3 (jptype 16, 23, 30)
        0x00FFFFFF00000000ull, // level 4 (jptype 17, 24, 31)
        0x00FFFF0000000000ull, // level 5 (jptype 18, 25, 32)
        0x00FF000000000000ull, // level 6 (jptype 19, 26, 33)
        0ull,                  // level 7 (no check)
        0ull                   // level 8 (no check)
    };

    uint64_t jp = (root & ~7ull) + 8ull;
    if (l8(jp + 0xFull) == 0x23u) {
        jp = (l64(jp) & ~7ull) + ((key >> 56) & 0xFFull) * 16ull;
    }
    for (;;) {
        const uint8_t t = l8(jp + 0xFull);
        if (t >= 8u && t <= 14u) return 0ull;
        if (t >= 15u && t <= 21u) {
            const int lv = t - 15;
            if (kLevelMask[lv] && ((l64(jp + 8ull) ^ key) & kLevelMask[lv]) != 0ull) return 0ull;
            const uint8_t digit = (uint8_t)(key >> ((lv + 1) * 8));
            const uint64_t sub = l64(jp) & ~7ull;
            const uint32_t cnt = l8(sub);
            uint32_t found = cnt;
            for (uint32_t i = 0; i < cnt; ++i) {
                if (l8(sub + 1ull + i) == digit) { found = i; break; }
            }
            if (found == cnt) return 0ull;
            jp = sub + 8ull + (uint64_t)found * 16ull;
            continue;
        }
        if (t >= 22u && t <= 28u) {
            const int lv = t - 22;
            if (kLevelMask[lv] && ((l64(jp + 8ull) ^ key) & kLevelMask[lv]) != 0ull) return 0ull;
            const uint8_t digit = (uint8_t)(key >> ((lv + 1) * 8));
            const uint64_t sub = l64(jp) & ~7ull;
            const uint64_t grp = sub + (uint64_t)(digit >> 5) * 16ull;
            const uint32_t bit = 1u << (digit & 31u);
            const uint32_t bm = l32(grp);
            if ((bm & bit) == 0u) return 0ull;
            const uint32_t idx = (uint32_t)__builtin_popcount(bm & (bit - 1u));
            jp = (l64(grp + 8ull) & ~7ull) + (uint64_t)idx * 16ull;
            continue;
        }
        if (t >= 29u && t <= 34u) {
            int cur_t = t;
            while (cur_t >= 29) {
                const int lv = cur_t - 29;
                if (kLevelMask[lv] && ((l64(jp + 8ull) ^ key) & kLevelMask[lv]) != 0ull) return 0ull;
                const uint8_t digit = (uint8_t)(key >> ((lv + 1) * 8));
                jp = (l64(jp) & ~7ull) + (uint64_t)digit * 16ull;
                if (cur_t == 29 || l8(jp + 0xFull) != (uint8_t)(cur_t - 1)) break;
                --cur_t;
            }
            continue;
        }
        if (t == 36u) {
            const uint64_t dcd = l64(jp + 8ull);
            if (((dcd ^ key) & 0x00FFFFFFFFFFFF00ull) != 0ull) return 0ull;
            const uint32_t pop0 = (uint8_t)dcd;
            const uint64_t leaf = l64(jp) & ~7ull;
            const uint8_t kb = (uint8_t)key;
            if (kb > l8(leaf + pop0)) return 0ull;
            uint32_t i = 0u;
            while (kb > l8(leaf + i)) ++i;
            if (kb != l8(leaf + i)) return 0ull;
            return leaf + ((uint64_t)l8(0x034E68D9ull + pop0) + i) * 8ull;
        }
        if (t >= 37u && t <= 42u) {
            static const uint64_t kLeafMask[6] = {
                0x00FFFFFFFFFF0000ull, 0x00FFFFFFFF000000ull, 0x00FFFFFF00000000ull,
                0x00FFFF0000000000ull, 0x00FF000000000000ull, 0ull
            };
            static const uint64_t kLeafOffTbl[6] = {
                0x034E68E9ull, 0x034E6921ull, 0x034E6951ull,
                0x034E6981ull, 0x034E69A9ull, 0x034E69D1ull
            };
            const int li = t - 37;
            const uint64_t dcd = l64(jp + 8ull);
            if (kLeafMask[li] && ((dcd ^ key) & kLeafMask[li]) != 0ull) return 0ull;
            const uint32_t pop0 = (uint8_t)dcd;
            const uint64_t leaf = l64(jp) & ~7ull;
            const int32_t idx = judy_search_leaf_n(leaf, (uint64_t)pop0 + 1ull, key, li + 2);
            if (idx < 0) return 0ull;
            return leaf + ((uint64_t)l8(kLeafOffTbl[li] + pop0) + (uint64_t)idx) * 8ull;
        }
        if (t == 43u) {
            if (((l64(jp + 8ull) ^ key) & 0x00FFFFFFFFFFFF00ull) != 0ull) return 0ull;
            const uint64_t sub = l64(jp) & ~7ull;
            const uint8_t d = (uint8_t)key;
            const uint64_t grp = sub + (uint64_t)(d >> 6) * 16ull;
            const uint64_t bit = 1ull << (d & 63u);
            const uint64_t bm = l64(grp);
            if ((bm & bit) == 0ull) return 0ull;
            const uint64_t idx = (uint64_t)__builtin_popcountll(bm & (bit - 1ull));
            return (l64(grp + 8ull) & ~7ull) + idx * 8ull;
        }
        if (t >= 44u && t <= 50u) {
            const int n = (int)(t - 43u);
            const uint64_t low_mask = (1ull << (n * 8)) - 1ull;
            if (((l64(jp + 8ull) ^ key) & low_mask) != 0ull) return 0ull;
            return jp;
        }
        if (t >= 51u && t <= 56u) {
            const uint32_t pop0 = (uint32_t)(t - 0x32u);
            const uint8_t kb = (uint8_t)key;
            if (kb > l8(jp + 8ull + pop0)) return 0ull;
            uint32_t i = 0u;
            while (kb > l8(jp + 8ull + i)) ++i;
            if (kb != l8(jp + 8ull + i)) return 0ull;
            return (l64(jp) & ~7ull) + (uint64_t)i * 8ull;
        }
        if (t >= 57u && t <= 58u) {
            const uint32_t pop0 = (uint32_t)(t - 0x38u);
            const uint16_t kw = (uint16_t)key;
            if (kw > l16(jp + 8ull + (uint64_t)pop0 * 2ull)) return 0ull;
            uint32_t i = 0u;
            while (kw > l16(jp + 8ull + (uint64_t)i * 2ull)) ++i;
            if (kw != l16(jp + 8ull + (uint64_t)i * 2ull)) return 0ull;
            return (l64(jp) & ~7ull) + (uint64_t)i * 8ull;
        }
        if (t == 59u) {
            const uint32_t count = (uint32_t)(t - 0x39u);
            const int32_t idx = judy_search_leaf_n(jp + 8ull, count, key, 3);
            if (idx < 0) return 0ull;
            return (l64(jp) & ~7ull) + (uint64_t)idx * 8ull;
        }
        set_err(9u, 0x305u);
        return 0xFFFFFFFFFFFFFFFFull;
    }
}

static void override_00770B10(CPUContext& c) {
    // Complete PE 0x00770B10..0x0077135C (.pdata-split: 4 chunks) — JudyLGet.
    c.rax = judyl_get_impl(c.rcx, c.rdx, c.r8);
    c.rsp += 8;
}

static uint64_t judyl_read_n(uint64_t addr, int n) {
    uint64_t v = 0ull;
    for (int b = 0; b < n; ++b) v |= (uint64_t)l8(addr + (uint64_t)b) << (b * 8);
    return v;
}

static uint64_t judyl_find_ge_jp(uint64_t jp, uint64_t key, uint64_t upper_prefix, bool unbounded, uint64_t* out_key) {
    static const uint64_t kLevelMask[7] = {
        0x00FFFFFFFFFF0000ull, 0x00FFFFFFFF000000ull, 0x00FFFFFF00000000ull,
        0x00FFFF0000000000ull, 0x00FF000000000000ull, 0ull, 0ull
    };
    static const uint64_t kLeafMask[6] = {
        0x00FFFFFFFFFF0000ull, 0x00FFFFFFFF000000ull, 0x00FFFFFF00000000ull,
        0x00FFFF0000000000ull, 0x00FF000000000000ull, 0ull
    };
    static const uint64_t kLeafOffTbl[6] = {
        0x034E68E9ull, 0x034E6921ull, 0x034E6951ull,
        0x034E6981ull, 0x034E69A9ull, 0x034E69D1ull
    };

    const uint8_t t = l8(jp + 0xFull);
    if (t >= 8u && t <= 14u) return 0ull;

    if (t >= 15u && t <= 21u) { // BranchL
        const int lv = t - 15;
        const int shift = (lv + 1) * 8;
        const uint64_t mask = kLevelMask[lv];
        const uint64_t pref = (upper_prefix & 0xFF00000000000000ull) | (l64(jp + 8ull) & mask);
        const uint64_t pmask = 0xFF00000000000000ull | mask;
        if (!unbounded) {
            if (pref < (key & pmask)) return 0ull;
            if (pref > (key & pmask)) unbounded = true;
        }
        const uint8_t min_d = unbounded ? 0u : (uint8_t)(key >> shift);
        const uint64_t sub = l64(jp) & ~7ull;
        const uint32_t cnt = l8(sub);
        for (uint32_t i = 0; i < cnt; ++i) {
            const uint8_t d = l8(sub + 1ull + i);
            if (!unbounded && d < min_d) continue;
            const bool child_unb = unbounded || (d > min_d);
            const uint64_t child_pref = pref | ((uint64_t)d << shift);
            const uint64_t r = judyl_find_ge_jp(sub + 8ull + (uint64_t)i * 16ull, key, child_pref, child_unb, out_key);
            if (r != 0ull) return r;
        }
        return 0ull;
    }

    if (t >= 22u && t <= 28u) { // BranchB
        const int lv = t - 22;
        const int shift = (lv + 1) * 8;
        const uint64_t mask = kLevelMask[lv];
        const uint64_t pref = (upper_prefix & 0xFF00000000000000ull) | (l64(jp + 8ull) & mask);
        const uint64_t pmask = 0xFF00000000000000ull | mask;
        if (!unbounded) {
            if (pref < (key & pmask)) return 0ull;
            if (pref > (key & pmask)) unbounded = true;
        }
        const uint32_t min_d = unbounded ? 0u : (uint32_t)((key >> shift) & 0xFFull);
        const uint64_t sub = l64(jp) & ~7ull;
        for (uint32_t d = min_d; d < 256u; ++d) {
            const uint64_t grp = sub + (uint64_t)(d >> 5) * 16ull;
            const uint32_t bm = l32(grp);
            const uint32_t bit = 1u << (d & 31u);
            if ((bm & bit) == 0u) continue;
            const uint32_t idx = (uint32_t)__builtin_popcount(bm & (bit - 1u));
            const bool child_unb = unbounded || (d > min_d);
            const uint64_t child_pref = pref | ((uint64_t)d << shift);
            const uint64_t r = judyl_find_ge_jp((l64(grp + 8ull) & ~7ull) + (uint64_t)idx * 16ull, key, child_pref, child_unb, out_key);
            if (r != 0ull) return r;
        }
        return 0ull;
    }

    if (t >= 29u && t <= 35u) { // BranchU
        const int lv = t - 29;
        const int shift = (lv + 1) * 8;
        const uint64_t mask = (t == 35u) ? 0ull : kLevelMask[lv];
        const uint64_t pref = (t == 35u) ? 0ull : ((upper_prefix & 0xFF00000000000000ull) | (l64(jp + 8ull) & mask));
        const uint64_t pmask = (t == 35u) ? 0ull : (0xFF00000000000000ull | mask);
        if (!unbounded && t != 35u) {
            if (pref < (key & pmask)) return 0ull;
            if (pref > (key & pmask)) unbounded = true;
        }
        const uint32_t min_d = unbounded ? 0u : (uint32_t)((key >> shift) & 0xFFull);
        const uint64_t sub = l64(jp) & ~7ull;
        for (uint32_t d = min_d; d < 256u; ++d) {
            const uint64_t child = sub + (uint64_t)d * 16ull;
            if (l8(child + 0xFull) == 0u || (l8(child + 0xFull) >= 8u && l8(child + 0xFull) <= 14u)) continue;
            const bool child_unb = unbounded || (d > min_d);
            const uint64_t child_pref = (t == 35u) ? ((uint64_t)d << 56) : (pref | ((uint64_t)d << shift));
            const uint64_t r = judyl_find_ge_jp(child, key, child_pref, child_unb, out_key);
            if (r != 0ull) return r;
        }
        return 0ull;
    }

    if (t == 36u) { // Leaf1
        const uint64_t dcd = l64(jp + 8ull);
        const uint64_t pmask = 0xFFFFFFFFFFFFFF00ull;
        const uint64_t pref = (upper_prefix & 0xFF00000000000000ull) | (dcd & 0x00FFFFFFFFFFFF00ull);
        if (!unbounded) {
            if (pref < (key & pmask)) return 0ull;
            if (pref > (key & pmask)) unbounded = true;
        }
        const uint32_t pop0 = (uint8_t)dcd;
        const uint64_t leaf = l64(jp) & ~7ull;
        const uint8_t target = unbounded ? 0u : (uint8_t)key;
        for (uint32_t i = 0; i <= pop0; ++i) {
            const uint8_t kb = l8(leaf + i);
            if (unbounded || kb >= target) {
                *out_key = pref | kb;
                return leaf + ((uint64_t)l8(0x034E68D9ull + pop0) + i) * 8ull;
            }
        }
        return 0ull;
    }

    if (t >= 37u && t <= 42u) { // Leaf2..Leaf7
        const int li = t - 37;
        const int n = li + 2;
        const uint64_t dcd = l64(jp + 8ull);
        const uint64_t low_mask = (1ull << (n * 8)) - 1ull;
        const uint64_t pmask = ~low_mask;
        const uint64_t pref = (upper_prefix & 0xFF00000000000000ull) | (dcd & kLeafMask[li]);
        if (!unbounded) {
            if (pref < (key & pmask)) return 0ull;
            if (pref > (key & pmask)) unbounded = true;
        }
        const uint32_t pop0 = (uint8_t)dcd;
        const uint64_t leaf = l64(jp) & ~7ull;
        const uint64_t target = unbounded ? 0ull : (key & low_mask);
        for (uint32_t i = 0; i <= pop0; ++i) {
            const uint64_t kv = judyl_read_n(leaf + (uint64_t)i * (uint64_t)n, n);
            if (unbounded || kv >= target) {
                *out_key = pref | kv;
                return leaf + ((uint64_t)l8(kLeafOffTbl[li] + pop0) + i) * 8ull;
            }
        }
        return 0ull;
    }

    if (t == 43u) { // LeafB1
        const uint64_t pmask = 0xFFFFFFFFFFFFFF00ull;
        const uint64_t pref = (upper_prefix & 0xFF00000000000000ull) | (l64(jp + 8ull) & 0x00FFFFFFFFFFFF00ull);
        if (!unbounded) {
            if (pref < (key & pmask)) return 0ull;
            if (pref > (key & pmask)) unbounded = true;
        }
        const uint32_t min_d = unbounded ? 0u : (uint32_t)(key & 0xFFu);
        const uint64_t sub = l64(jp) & ~7ull;
        for (uint32_t d = min_d; d < 256u; ++d) {
            const uint64_t grp = sub + (uint64_t)(d >> 6) * 16ull;
            const uint64_t bm = l64(grp);
            const uint64_t bit = 1ull << (d & 63u);
            if ((bm & bit) == 0ull) continue;
            const uint64_t idx = (uint64_t)__builtin_popcountll(bm & (bit - 1ull));
            *out_key = pref | d;
            return (l64(grp + 8ull) & ~7ull) + idx * 8ull;
        }
        return 0ull;
    }

    if (t >= 44u && t <= 50u) { // Immed1_01..07
        const int n = (int)(t - 43u);
        const uint64_t low_mask = (1ull << (n * 8)) - 1ull;
        const uint64_t full_k = (upper_prefix & ~low_mask) | (l64(jp + 8ull) & low_mask);
        if (unbounded || full_k >= key) {
            *out_key = full_k;
            return jp;
        }
        return 0ull;
    }

    if (t >= 51u && t <= 56u) { // Immed1_02..07
        const uint32_t cnt = (uint32_t)(t - 0x31u);
        const uint64_t pmask = 0xFFFFFFFFFFFFFF00ull;
        const uint64_t pref = upper_prefix & pmask;
        if (!unbounded) {
            if (pref < (key & pmask)) return 0ull;
            if (pref > (key & pmask)) unbounded = true;
        }
        const uint8_t target = unbounded ? 0u : (uint8_t)key;
        for (uint32_t i = 0; i < cnt; ++i) {
            const uint8_t kb = l8(jp + 8ull + i);
            if (unbounded || kb >= target) {
                *out_key = pref | kb;
                return (l64(jp) & ~7ull) + (uint64_t)i * 8ull;
            }
        }
        return 0ull;
    }

    if (t >= 57u && t <= 58u) { // Immed2_02..03
        const uint32_t cnt = (uint32_t)(t - 0x37u);
        const uint64_t pmask = 0xFFFFFFFFFFFF0000ull;
        const uint64_t pref = upper_prefix & pmask;
        if (!unbounded) {
            if (pref < (key & pmask)) return 0ull;
            if (pref > (key & pmask)) unbounded = true;
        }
        const uint16_t target = unbounded ? 0u : (uint16_t)key;
        for (uint32_t i = 0; i < cnt; ++i) {
            const uint16_t kw = l16(jp + 8ull + (uint64_t)i * 2ull);
            if (unbounded || kw >= target) {
                *out_key = pref | kw;
                return (l64(jp) & ~7ull) + (uint64_t)i * 8ull;
            }
        }
        return 0ull;
    }

    if (t == 59u) { // Immed3_02
        const uint32_t cnt = (uint32_t)(t - 0x39u);
        const uint64_t pmask = 0xFFFFFFFFFF000000ull;
        const uint64_t pref = upper_prefix & pmask;
        if (!unbounded) {
            if (pref < (key & pmask)) return 0ull;
            if (pref > (key & pmask)) unbounded = true;
        }
        const uint64_t target = unbounded ? 0ull : (key & 0xFFFFFFull);
        for (uint32_t i = 0; i < cnt; ++i) {
            const uint64_t kv = judyl_read_n(jp + 8ull + (uint64_t)i * 3ull, 3);
            if (unbounded || kv >= target) {
                *out_key = pref | kv;
                return (l64(jp) & ~7ull) + (uint64_t)i * 8ull;
            }
        }
        return 0ull;
    }

    return 0xFFFFFFFFFFFFFFFFull;
}

static void override_00771810(CPUContext& c) {
    // Complete PE 0x00771810..0x007736A0 (.pdata-split: 6 chunks) — JudyLNext.
    const uint64_t root = c.rcx;
    const uint64_t idx_ptr = c.rdx;
    const uint64_t err_ptr = c.r8;
    auto set_err = [&](uint32_t type, uint32_t id) {
        if (err_ptr) { s32(err_ptr, type); s32(err_ptr + 4ull, id); }
    };
    uint64_t ret = 0ull;
    if (idx_ptr == 0ull) {
        set_err(4u, 0x1A7u);
        ret = 0xFFFFFFFFFFFFFFFFull;
    } else if (root != 0ull) {
        const uint64_t cur = l64(idx_ptr);
        if (cur != 0xFFFFFFFFFFFFFFFFull) {
            const uint64_t target = cur + 1ull;
            const uint64_t tag = root & 7ull;
            if (tag == 1ull) {
                const uint64_t node = root & ~7ull;
                const uint64_t last = l64(node);
                const uint64_t keys = node + 8ull;
                for (uint64_t i = 0; i <= last; ++i) {
                    const uint64_t k = l64(keys + i * 8ull);
                    if (k >= target) {
                        s64(idx_ptr, k);
                        ret = node + ((uint64_t)l8(0x034E69F9ull + last) + i) * 8ull;
                        break;
                    }
                }
            } else if (tag == 3ull) {
                uint64_t found_key = 0ull;
                const uint64_t r = judyl_find_ge_jp((root & ~7ull) + 8ull, target, 0ull, false, &found_key);
                if (r == 0xFFFFFFFFFFFFFFFFull) {
                    set_err(9u, 0x305u);
                    ret = r;
                } else if (r != 0ull) {
                    s64(idx_ptr, found_key);
                    ret = r;
                }
            } else {
                set_err(6u, 0xA7u);
                ret = 0xFFFFFFFFFFFFFFFFull;
            }
        }
    }
    c.rax = ret;
    c.rsp += 8;
}

static void override_00838800(CPUContext& c) {
    // Complete PE 0x00838800..0x008388F5 (.pdata-split: 5 chunks).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t rsi = c.rcx;
    uint64_t r15 = c.rdx;
    uint32_t ebp = (uint32_t)c.r8d;
    uint32_t r14d = l32(rsi + 0x450ull);
    if ((uint32_t)(r14d + ebp) >= 0x40u) {
        if (r14d != 0u) {
            const uint32_t edi = 0x40u - r14d;
            if (edi != 0u) std::memmove((void*)xlate(rsi + 0x410ull + r14d), (const void*)xlate(r15), edi);
            c.rcx = rsi + (uint64_t)(int64_t)(int32_t)l32(rsi + 0x454ull);
            c.rdx = rsi + 0x410ull;
            c.r8  = rsi + 0x458ull;
            c.r9  = 0x40ull;
            push64(c, 0x00838879ull); ac_dispatch(c, 0x008384C0ull);
            ebp -= edi;
            r15 += edi;
            s32(rsi + 0x454ull, l32(rsi + 0x454ull) + 0x40u);
        }
        if (ebp >= 0x40u) {
            const uint32_t ebx = ebp & 0xFFFFFFC0u;
            c.rcx = rsi + (uint64_t)(int64_t)(int32_t)l32(rsi + 0x454ull);
            c.rdx = r15;
            c.r8  = rsi + 0x458ull;
            c.r9  = ebx;
            push64(c, 0x008388B0ull); ac_dispatch(c, 0x008384C0ull);
            ebp -= ebx;
            r15 += ebx;
            s32(rsi + 0x454ull, l32(rsi + 0x454ull) + ebx);
        }
        r14d = 0u;
    }
    if (ebp != 0u) std::memmove((void*)xlate(rsi + 0x410ull + r14d), (const void*)xlate(r15), ebp);
    s32(rsi + 0x450ull, r14d + ebp);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_0083B930(CPUContext& c) {
    // Complete PE 0x0083B930..0x0083BA59 (.pdata-split: 3 chunks).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r14 = c.r14;
    const uint64_t rdi = c.rcx;
    uint64_t rbp = c.rdx;
    uint32_t esi = (uint32_t)c.r8d;
    const uint32_t edx = l32(rdi + 0x4D0ull);
    c.rsp = subv(c, c.rsp, 0x38ull, 8);
    if ((uint32_t)(edx + esi) <= 0x400u) {
        c.rcx = rdi; c.rdx = rbp; c.r8 = esi;
        push64(c, 0x0083BA39ull); ac_dispatch(c, 0x00838800ull);
        s32(rdi + 0x4D0ull, l32(rdi + 0x4D0ull) + esi);
    } else {
        uint32_t ecx = (edx == 0x400u) ? 0x400u : (edx & 0x3FFu);
        if ((uint32_t)(ecx + esi) >= 0x400u) {
            if (ecx != 0u) {
                const uint32_t ebx = 0x400u - ecx;
                c.rcx = rdi; c.rdx = rbp; c.r8 = ebx;
                push64(c, 0x0083B99Full); ac_dispatch(c, 0x00838800ull);
                c.rcx = rdi; c.rdx = c.rsp + 0x20ull;
                push64(c, 0x0083B9ACull); ac_dispatch(c, 0x008386C0ull);
                s32(rdi + 0x4D0ull, l32(rdi + 0x4D0ull) + ebx);
                c.rcx = rdi; c.rdx = c.rsp + 0x20ull;
                push64(c, 0x0083B9BFull); ac_dispatch(c, 0x00838900ull);
                esi -= ebx;
                rbp += ebx;
            }
            if ((int32_t)esi >= 0x400) {
                const uint32_t blocks = esi >> 10;
                esi -= (blocks << 10);
                for (uint32_t b = 0; b < blocks; ++b) {
                    s64(c.rsp + 0x20ull, 0x2000ull);
                    s64(c.rsp + 0x28ull, 0x2000ull);
                    c.rcx = rdi; c.rdx = rbp; c.r8 = c.rsp + 0x20ull; c.r9 = 0x400ull;
                    push64(c, 0x0083BA05ull); ac_dispatch(c, 0x008384C0ull);
                    s32(rdi + 0x4D0ull, l32(rdi + 0x4D0ull) + 0x400u);
                    c.rcx = rdi; c.rdx = c.rsp + 0x20ull;
                    push64(c, 0x0083BA1Cull); ac_dispatch(c, 0x00838900ull);
                    rbp += 0x400ull;
                }
            }
        }
        if (esi != 0u) {
            c.rcx = rdi; c.rdx = rbp; c.r8 = esi;
            push64(c, 0x0083BA39ull); ac_dispatch(c, 0x00838800ull);
            s32(rdi + 0x4D0ull, l32(rdi + 0x4D0ull) + esi);
        }
    }
    c.rax = 1ull;
    c.rsp = addv(c, c.rsp, 0x38ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r14 = saved_r14;
    c.rsp += 8;
}

static void override_008371B0(CPUContext& c) {
    // Complete PE 0x008371B0..0x0083733F (.pdata-split: 0x8371B0 / 0x8371D9 / 0x837335).
    const uint64_t rsi = c.rcx;
    const uint32_t edi = (uint32_t)c.edx;
    const uint8_t bpl = (uint8_t)c.r8b;
    if (rsi == 0ull || edi == 0u) {
        c.rsp += 8;
        return;
    }
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    c.rsp = subv(c, c.rsp, 0x4A0ull, 8);
    push64(c, 0x008371E6ull); ac_dispatch(c, 0x00834890ull);
    const uint64_t hash_ctx = c.rax;
    if ((rsi & 0xFull) != 0ull) {
        if (edi < 0x400u) {
            if (bpl != 0u) {
                for (uint64_t o = 0; o < 0x430ull; o += 8ull) s64(c.rsp + 0x50ull + o, 0ull);
            }
            const uint64_t aligned = (c.rsp + 0x5Full) & ~0xFull;
            c.rcx = aligned; c.rdx = rsi; c.r8 = edi;
            push64(c, 0x0083722Eull); ac_dispatch(c, 0x032484D0ull);
            c.rcx = aligned; c.rdx = edi; c.r8 = bpl;
            push64(c, 0x0083723Cull); ac_dispatch(c, 0x008371B0ull);
        } else {
            c.rcx = edi; c.rdx = 0x10ull; c.r8 = l64(0x047F3B80ull);
            push64(c, 0x00837254ull); ac_dispatch(c, 0x00897A90ull);
            c.r8 = c.rax; c.rdx = 0x10ull; c.rcx = edi;
            push64(c, 0x00837263ull); ac_dispatch(c, 0x0060BCE0ull);
            const uint64_t buf = c.rax;
            c.rcx = buf; c.rdx = rsi; c.r8 = edi;
            push64(c, 0x00837274ull); ac_dispatch(c, 0x032484D0ull);
            c.rcx = buf; c.rdx = edi; c.r8 = bpl;
            push64(c, 0x00837282ull); ac_dispatch(c, 0x008371B0ull);
            if (buf != 0ull) {
                c.rcx = l64(0x047A6980ull); c.rdx = buf;
                push64(c, 0x0083729Aull); ac_dispatch(c, 0x0062D560ull);
                const uint64_t mgr = l64(l64(0x047A6990ull));
                c.r8 = c.rax; c.rdx = buf; c.rcx = mgr;
                push64(c, 0x008372B1ull); ac_dispatch(c, l64(l64(mgr) + 0x28ull));
            }
        }
    } else {
        const uint32_t aligned_len = edi & 0xFFFFFFE0u;
        if (aligned_len != 0u) {
            c.rcx = hash_ctx; c.rdx = rsi; c.r8 = aligned_len;
            push64(c, 0x008372C8ull); ac_dispatch(c, 0x0083B930ull);
        }
        const uint32_t rem = edi - aligned_len;
        if (rem != 0u) {
            if (bpl != 0u) {
                for (uint64_t o = 0; o < 0x30ull; o += 8ull) s64(c.rsp + 0x20ull + o, 0ull);
            }
            const uint64_t tmp = (c.rsp + 0x2Full) & ~0xFull;
            c.rcx = tmp; c.rdx = rsi + aligned_len; c.r8 = rem;
            push64(c, 0x0083730Aull); ac_dispatch(c, 0x032484D0ull);
            c.rcx = hash_ctx; c.rdx = tmp; c.r8 = (bpl != 0u) ? 0x20u : rem;
            push64(c, 0x0083732Dull); ac_dispatch(c, 0x0083B930ull);
        }
    }
    c.rsp = addv(c, c.rsp, 0x4A0ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_00849E20(CPUContext& c) {
    // Complete PE 0x00849E20..0x00849F32 + split helpers (0x845E70/0x8460D0/0x846E60/0x848590).
    // MSVC std::_Sort_unchecked on 32-byte elements ordered by unsigned u32 at +0x14.
    const uint64_t first = c.rcx;
    const uint64_t last  = c.rdx;
    if (last > first && (last - first) >= 64ull) {
        const size_t n = (size_t)((last - first) >> 5);
        struct Elem32 { uint8_t b[32]; };
        std::vector<Elem32> items(n);
        for (size_t i = 0; i < n; ++i) {
            std::memcpy(items[i].b, (const void*)xlate(first + (uint64_t)i * 32ull), 32);
        }
        std::sort(items.begin(), items.end(), [](const Elem32& a, const Elem32& b) {
            uint32_t ka = 0, kb = 0;
            std::memcpy(&ka, a.b + 0x14, 4);
            std::memcpy(&kb, b.b + 0x14, 4);
            return ka < kb;
        });
        for (size_t i = 0; i < n; ++i) {
            std::memcpy((void*)xlate(first + (uint64_t)i * 32ull), items[i].b, 32);
        }
    }
    c.rsp += 8;
}

static void override_00849940(CPUContext& c) {
    // Complete PE 0x00849940..0x00849A52 + split helpers (0x845AE0/0x846900/0x847140/0x849240).
    // MSVC std::_Sort_unchecked on TypeInfo* array ordered by (+0x20 u32, +0x54 u16, +0x24 u32).
    const uint64_t first = c.rcx;
    const uint64_t last  = c.rdx;
    if (last > first && (last - first) >= 16ull) {
        const size_t n = (size_t)((last - first) >> 3);
        std::vector<uint64_t> items(n);
        for (size_t i = 0; i < n; ++i) items[i] = l64(first + (uint64_t)i * 8ull);
        std::sort(items.begin(), items.end(), [](uint64_t a, uint64_t b) {
            const uint32_t a0 = l32(a + 0x20ull), b0 = l32(b + 0x20ull);
            if (a0 != b0) return a0 < b0;
            const uint16_t a1 = l16(a + 0x54ull), b1 = l16(b + 0x54ull);
            if (a1 != b1) return a1 < b1;
            return l32(a + 0x24ull) < l32(b + 0x24ull);
        });
        for (size_t i = 0; i < n; ++i) s64(first + (uint64_t)i * 8ull, items[i]);
    }
    c.rsp += 8;
}

static void dfs_008550f0(uint64_t node, uint64_t ctr_va, uint64_t vec_va, uint64_t idx_tbl_pp) {
    uint16_t ctr = (uint16_t)(l16(ctr_va) + 1u);
    s16(ctr_va, ctr);
    s16(node + 0x54ull, ctr);
    const uint32_t start_idx = l32(l64(idx_tbl_pp) + (uint64_t)l32(node + 0x50ull) * 4ull);
    if (start_idx != 0xFFFFFFFFu) {
        uint64_t pos = l64(vec_va) + (uint64_t)start_idx * 8ull;
        if (l64(pos) != 0ull) {
            for (;;) {
                const uint64_t end = l64(vec_va) + (uint64_t)(l32(vec_va + 8ull) >> 17) * 8ull;
                if (pos >= end) break;
                const uint64_t child = l64(pos);
                if (l64(child + 0x40ull) != node) break;
                dfs_008550f0(child, ctr_va, vec_va, idx_tbl_pp);
                pos += 8ull;
            }
        }
    }
    ctr = (uint16_t)(l16(ctr_va) + 1u);
    s16(ctr_va, ctr);
    s16(node + 0x56ull, ctr);
}

static void override_008550F0(CPUContext& c) {
    // Complete PE 0x008550F0..0x0085519D (.pdata-split: 3 chunks) — Euler tour DFS.
    dfs_008550f0(c.rcx, c.rdx, c.r8, c.r9);
    c.rsp += 8;
}

static void override_0086C620(CPUContext& c) {
    // Complete PE 0x0086C620..0x0086C74D (.pdata-split: 3 chunks) — inherit type flags from base.
    const uint64_t saved_rbx = c.rbx, saved_rdi = c.rdi;
    const uint64_t self = c.rcx;
    const uint32_t parent_id = l32(self + 0x20ull);
    if (parent_id >= 3u) {
        c.rcx = l64(0x047B0820ull);
        c.rdx = parent_id;
        c.r8  = 0ull;
        push64(c, 0x0086C64Dull); ac_dispatch(c, 0x00770B10ull);
        const uint64_t parent = (c.rax != 0ull) ? l64(c.rax) : 0ull;
        c.rcx = parent;
        push64(c, 0x0086C65Dull); ac_dispatch(c, 0x0086C620ull);
        s64(self + 0x40ull, parent);
        if (parent != 0ull) {
            const uint64_t pf = l64(parent + 0x30ull);
            uint64_t sf = l64(self + 0x30ull);
            if ((pf & 1ull) && !(sf & 0x100ull)) sf |= 1ull;
            if (pf & 0x40000000ull) sf |= 0x40000000ull;
            if (pf & 0x800ull) sf |= 0x800ull;
            if (pf & 2ull) { sf |= 2ull; s32(self + 0x38ull, l32(parent + 0x38ull)); }
            if (pf & 0x2000ull) sf |= 0x2000ull;
            if (pf & 0x8000ull) sf |= 0x8000ull;
            if (pf & 0x10000ull) sf |= 0x10000ull;
            if (pf & 0x40ull) sf |= 0x40ull;
            if (pf & 0x20000ull) sf |= 0x20000ull;
            if (pf & 0x400ull) sf |= 0x400ull;
            if (pf & 0x800000ull) sf |= 0x800000ull;
            if (pf & 0x2000000ull) sf |= 0x2000000ull;
            s64(self + 0x30ull, sf);
        }
    }
    c.rbx = saved_rbx; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_00851700(CPUContext& c) {
    // Complete PE 0x00851700..0x008519AE (.pdata-split: 3 chunks) — hash enum values.
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t key_ptr = c.rdx;
    const uint64_t hash_ctx = c.r8;
    c.rcx = l64(0x047B0840ull);
    c.rdx = l32(key_ptr);
    c.r8  = 0ull;
    push64(c, 0x00851729ull); ac_dispatch(c, 0x00770B10ull);
    const uint64_t info = (c.rax != 0ull) ? l64(c.rax) : 0ull;
    uint32_t count = l16(info + 0xCull);
    const uint32_t type_id = l32(info + 8ull);
    static const uint32_t kCntOvr[][2] = {
        {0x3C7A4F17u, 0x11Au}, {0x2C5119EBu, 0x1Du}, {0xEE5A68D6u, 0x11u},
        {0x4DD3AA0Bu, 0x3u},   {0x5C7710CCu, 0x53u}, {0x902940EDu, 0xAu},
        {0xC4FE73CDu, 0x10u},  {0xAAC846A9u, 0x4u},  {0xEEB72FF3u, 0x10u},
        {0x7EFE8953u, 0xF0u},
    };
    for (const auto& ov : kCntOvr) {
        if (ov[0] == type_id) { count = ov[1]; break; }
    }
    struct SkipSpec { uint32_t tid, start_val, pad, end_val; };
    static const SkipSpec kSkip[6] = {
        {0xE2270F6Cu, 0x62BA6E40u, 0x153u, 0x9C642FB4u},
        {0x6B459569u, 0x545D3918u, 0xBFu,  0x1075FDC6u},
        {0x27002F6Eu, 0x565BAB4Au, 0x3Eu,  0x824D0160u},
        {0x87934239u, 0xB5EFE41Eu, 0x3Eu,  0x44186B66u},
        {0xEDB19556u, 0x2E83F28Cu, 0x2u,   0x09E5AE7Cu},
        {0x9568965Eu, 0x3598CF65u, 0x3Du,  0x1683A86Eu},
    };
    int32_t spec_idx = -1;
    for (int i = 0; i < 6; ++i) {
        if (kSkip[i].tid == type_id) { spec_idx = i; break; }
    }
    bool remapping = false;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t val = l32(l64(info) + (uint64_t)i * 8ull + 4ull);
        if (remapping) {
            if (val == kSkip[spec_idx].end_val) {
                remapping = false;
            } else if (kSkip[spec_idx].tid == 0xE2270F6Cu) {
                if (i == 0x154u) val = 0x24A5E5D0u;
                else if (i == 0x155u) val = 0xBDACB46Au;
                else if (i == 0x156u) val = 0xCAAB84FCu;
                else if (i == 0x157u) val = 0x54CF115Fu;
                else if (i == 0x158u) val = 0x23C821C9u;
                else {
                    remapping = (val == kSkip[spec_idx].start_val);
                }
            }
        }
        c.rcx = hash_ctx; c.rdx = val; c.r8 = l64(0x047F3B80ull);
        push64(c, 0x00851962ull); ac_dispatch(c, 0x019D4810ull);
        if (spec_idx != -1 && val == kSkip[spec_idx].start_val) remapping = true;
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void free_heap_vec_buf(CPUContext& c, uint64_t vec_va) {
    const uint32_t meta = l32(vec_va + 8ull);
    const uint64_t buf = l64(vec_va);
    if (((~(meta >> 16)) & 1u) != 0u && buf != 0ull) {
        c.rcx = l64(0x047A6980ull); c.rdx = buf;
        push64(c, 0x00871E6Aull); ac_dispatch(c, 0x0062D560ull);
        const uint64_t mgr = l64(l64(0x047A6990ull));
        c.r8 = c.rax; c.rdx = buf; c.rcx = mgr;
        push64(c, 0x00871E81ull); ac_dispatch(c, l64(l64(mgr) + 0x28ull));
    }
}

static void override_0088D620(CPUContext& c) {
    // Complete PE 0x0088D620..0x0088D8E9 (.pdata-split: 6 chunks) — compute type schema hash.
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t self = c.rcx;
    if (l64(self + 0x48ull) == 0ull) {
        c.rsp = subv(c, c.rsp, 0x70ull, 8);
        const uint64_t v_enum = c.rsp + 0x50ull;
        const uint64_t v_hash = c.rsp + 0x60ull;
        s64(v_enum, 0ull); s32(v_enum + 8ull, 0u);
        s64(v_hash, 0ull); s32(v_hash + 8ull, 0u);
        // Reserve 0x200 u32s on stack? Use heap (force=1 via 0x805630 with alloc fallback via 0x80E120).
        const uint64_t alloc = l64(0x047F3B80ull);
        auto reserve_vec = [&](uint64_t v) {
            s32(c.rsp + 0x20ull, 0u);
            s8(c.rsp + 0x28ull, 0u);
            s64(c.rsp + 0x30ull, alloc);
            s64(c.rsp + 0x38ull, 0ull);
            c.rcx = v; c.rdx = 0x200ull; c.r8 = 8ull; c.r9 = 8ull;
            push64(c, 0x0088D684ull); ac_dispatch(c, 0x0080E120ull);
        };
        reserve_vec(v_enum);
        reserve_vec(v_hash);

        const uint64_t parent = l64(self + 0x40ull);
        if (parent != 0ull) {
            c.rcx = parent;
            push64(c, 0x0088D6D2ull); ac_dispatch(c, 0x0088D620ull);
            c.rcx = v_hash; c.rdx = l64(parent + 0x48ull); c.r8 = alloc;
            push64(c, 0x0088D6EBull); ac_dispatch(c, 0x019D4810ull);
        }
        c.rcx = v_hash; c.rdx = l32(self + 0x20ull); c.r8 = alloc;
        push64(c, 0x0088D707ull); ac_dispatch(c, 0x019D4810ull);
        c.rcx = v_hash; c.rdx = l32(self + 0x30ull) & 0x1150Au; c.r8 = alloc;
        push64(c, 0x0088D721ull); ac_dispatch(c, 0x019D4810ull);

        const uint32_t nf = l16(self + 0xA8ull);
        for (uint32_t i = 0; i < nf; ++i) {
            const uint64_t fld = l64(self) + (uint64_t)i * 0x38ull;
            const uint32_t fflags = l32(fld);
            const uint64_t fdesc = l64(fld + 8ull);
            uint32_t kind = (uint32_t)((fdesc >> 48) & 0x3Full);
            if (kind == 0x1Du || kind == 0x17u || kind == 0x18u) {
                kind = (uint32_t)((fdesc >> 55) & 0x3Full);
            }
            if (kind == 0x19u) {
                c.rcx = self; c.rdx = fld + 8ull; c.r8 = v_enum;
                push64(c, 0x0088D79Bull); ac_dispatch(c, 0x00851700ull);
            }
            if ((fflags & 0x3000000u) != 0u && (fflags & 0x20000u) == 0u) {
                c.rcx = v_hash; c.rdx = l32(fld + 4ull); c.r8 = alloc;
                push64(c, 0x0088D7CFull); ac_dispatch(c, 0x019D4810ull);
                c.rcx = v_hash; c.rdx = fflags & 0x0B034221u; c.r8 = alloc;
                push64(c, 0x0088D7EDull); ac_dispatch(c, 0x019D4810ull);
                c.rcx = v_hash; c.rdx = l64(fld + 8ull) & 0x9FFFFFFFFFFFFFFFull; c.r8 = alloc;
                push64(c, 0x0088D80Full); ac_dispatch(c, 0x019D4810ull);
                if (kind == 0x19u) {
                    c.rcx = self; c.rdx = fld + 8ull; c.r8 = v_hash;
                    push64(c, 0x0088D824ull); ac_dispatch(c, 0x00851700ull);
                }
            }
        }
        const uint32_t hcnt = l32(v_hash + 8ull) >> 17;
        c.rcx = l64(v_hash); c.rdx = (uint64_t)hcnt * 8ull;
        push64(c, 0x0088D851ull); ac_dispatch(c, 0x00897F10ull);
        s64(self + 0x48ull, (uint64_t)(uint32_t)c.eax);
        free_heap_vec_buf(c, v_hash);
        free_heap_vec_buf(c, v_enum);
        c.rsp = addv(c, c.rsp, 0x70ull, 8);
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static bool g_watch_after_8716 = false;
static std::atomic<uint32_t> g_watch_after_8716_n{0};

static void override_008716B0(CPUContext& c) {
    // Complete PE 0x008716B0..0x00871ECE (.pdata-split: 9 chunks) — finalize RTTI type registry.
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t reg = c.rcx;
    if (l8(0x03C0FF7Aull) != 0u) {
        s8(0x03C0FF7Aull, 0u);
        c.rsp = subv(c, c.rsp, 0xA0ull, 8);
        const uint64_t key_va = c.rsp + 0x48ull;
        const uint64_t v_all  = c.rsp + 0x50ull;
        const uint64_t v_net  = c.rsp + 0x60ull;
        const uint64_t v_tmp1 = c.rsp + 0x70ull;
        const uint64_t v_tmp2 = c.rsp + 0x80ull;
        const uint64_t sort_ctx = c.rsp + 0x90ull;
        const uint64_t alloc = l64(0x047F3BB0ull);

        auto grow_vec_u64 = [&](uint64_t v, uint32_t need) {
            uint32_t meta = l32(v + 8ull);
            uint32_t cap = meta & 0x7FFFu;
            if (need <= cap) return;
            uint32_t ncap = cap;
            while (ncap < need) {
                if (ncap < 0x18u) ncap += 4u;
                else {
                    uint32_t half = ((uint32_t)(((uint64_t)0xAAAAAAABull * ncap) >> 32)) >> 1;
                    uint32_t sum = half + ncap;
                    ncap = (sum <= 0x7FFFu) ? sum : 0x7FFFu;
                }
            }
            if (cap < ncap) {
                s32(c.rsp + 0x20ull, 0u);
                s8(c.rsp + 0x28ull, 0u);
                s64(c.rsp + 0x30ull, alloc);
                s64(c.rsp + 0x38ull, 0ull);
                c.rcx = v; c.rdx = ncap; c.r8 = 8ull; c.r9 = 8ull;
                push64(c, 0x00871AC2ull); ac_dispatch(c, 0x0080E120ull);
            }
        };
        auto push_vec_u64 = [&](uint64_t v, uint64_t val) {
            uint32_t meta = l32(v + 8ull);
            uint32_t cnt = meta >> 17;
            grow_vec_u64(v, cnt + 1u);
            meta = l32(v + 8ull);
            uint32_t ncnt = (meta >> 17) + 1u;
            if (ncnt > 0x7FFFu) { s32(2ull, 0u); meta = l32(v + 8ull); }
            s32(v + 8ull, (meta & 0x1FFFFu) | (ncnt << 17));
            s64(l64(v) + (uint64_t)ncnt * 8ull - 8ull, val);
        };

        // Pass 1: link parent pointers (+0x40).
        s64(key_va, 0ull);
        if (l64(reg) != 0ull) {
            c.rcx = l64(reg); c.rdx = key_va; c.r8 = 0ull;
            push64(c, 0x008716FFull); ac_dispatch(c, 0x00770930ull);
            uint64_t slot = c.rax;
            while (slot != 0ull) {
                const uint64_t ti = l64(slot);
                c.rcx = l64(reg); c.rdx = l32(ti + 0x20ull); c.r8 = 0ull;
                push64(c, 0x00871721ull); ac_dispatch(c, 0x00770B10ull);
                if (c.rax != 0ull) {
                    s64(ti + 0x40ull, l64(c.rax));
                }
                c.rcx = l64(reg); c.rdx = key_va; c.r8 = 0ull;
                push64(c, 0x0087173Cull); ac_dispatch(c, 0x00771810ull);
                slot = c.rax;
            }
        }

        c.rcx = reg;
        push64(c, 0x00871753ull); ac_dispatch(c, 0x008551A0ull);

        s64(v_all, 0ull); s32(v_all + 8ull, 0u);
        s64(v_net, 0ull); s32(v_net + 8ull, 0u);
        c.rcx = l64(reg); c.rdx = 0ull; c.r8 = 0xFFFFFFFFFFFFFFFFull; c.r9 = 0ull;
        push64(c, 0x00871773ull); ac_dispatch(c, 0x007700F0ull);
        const uint32_t total = (uint32_t)c.eax;
        grow_vec_u64(v_all, total);
        grow_vec_u64(v_net, total);

        // Pass 2: sort fields and flag types with bit 0x2000000.
        s64(key_va, 0ull);
        if (l64(reg) != 0ull) {
            c.rcx = l64(reg); c.rdx = key_va; c.r8 = 0ull;
            push64(c, 0x00871819ull); ac_dispatch(c, 0x00770930ull);
            uint64_t slot = c.rax;
            while (slot != 0ull) {
                const uint64_t ti = l64(slot);
                s64(v_tmp1, 0ull); s32(v_tmp1 + 8ull, 0u);
                const uint32_t fcnt = l16(ti + 0xA8ull);
                s32(c.rsp + 0x20ull, 0x38u);
                s8(c.rsp + 0x28ull, 0u); s8(c.rsp + 0x30ull, 0u);
                s8(c.rsp + 0x38ull, 0u); s8(c.rsp + 0x40ull, 0u);
                c.rcx = v_tmp1; c.rdx = l64(ti); c.r8 = fcnt; c.r9 = fcnt;
                push64(c, 0x0087186Eull); ac_dispatch(c, 0x00805630ull);
                const uint32_t c1 = l32(v_tmp1 + 8ull) >> 17;
                for (uint32_t i = 0; i < c1; ++i) {
                    if ((l8(l64(v_tmp1) + (uint64_t)i * 0x38ull) & 0x20u) != 0u) {
                        s64(ti + 0x30ull, l64(ti + 0x30ull) | 0x2000000ull);
                        break;
                    }
                }
                s64(v_tmp2, 0ull); s32(v_tmp2 + 8ull, 0u);
                const uint32_t mcnt = l16(ti + 0xACull);
                s32(c.rsp + 0x20ull, 0x20u);
                s8(c.rsp + 0x28ull, 0u); s8(c.rsp + 0x30ull, 0u);
                s8(c.rsp + 0x38ull, 0u); s8(c.rsp + 0x40ull, 0u);
                c.rcx = v_tmp2; c.rdx = l64(ti + 0x10ull); c.r8 = mcnt; c.r9 = mcnt;
                push64(c, 0x008718DEull); ac_dispatch(c, 0x00805630ull);
                const uint32_t c2 = l32(v_tmp2 + 8ull) >> 17;
                const uint64_t b2 = l64(v_tmp2);
                s8(sort_ctx, 0u); s8(sort_ctx + 8ull, 0u);
                c.rcx = b2; c.rdx = b2 + (uint64_t)c2 * 0x20ull; c.r8 = c2; c.r9 = sort_ctx;
                push64(c, 0x00871909ull); ac_dispatch(c, 0x00849E20ull);
                free_heap_vec_buf(c, v_tmp2);
                free_heap_vec_buf(c, v_tmp1);
                c.rcx = l64(reg); c.rdx = key_va; c.r8 = 0ull;
                push64(c, 0x0087198Eull); ac_dispatch(c, 0x00771810ull);
                slot = c.rax;
            }
        }

        // Pass 3: inherit flags, compute schema hash, collect hash arrays.
        s64(key_va, 0ull);
        if (l64(reg) != 0ull) {
            c.rcx = l64(reg); c.rdx = key_va; c.r8 = 0ull;
            push64(c, 0x008719CDull); ac_dispatch(c, 0x00770930ull);
            uint64_t slot = c.rax;
            while (slot != 0ull) {
                const uint64_t ti = l64(slot);
                c.rcx = ti; push64(c, 0x00871A1Bull); ac_dispatch(c, 0x0086C620ull);
                c.rcx = ti; push64(c, 0x00871A23ull); ac_dispatch(c, 0x0088D620ull);
                push_vec_u64(v_all, l64(ti + 0x48ull));
                if ((l64(ti + 0x30ull) & 0x100000ull) != 0ull) {
                    const uint32_t h = l32(ti + 0x24ull);
                    if (h != 0xF546AA9Du && h != 0x83E2927Fu) {
                        push_vec_u64(v_net, l64(ti + 0x48ull));
                    }
                }
                const uint32_t pid = l32(ti + 0x20ull);
                if (pid >= 3u) {
                    c.rcx = l64(reg); c.rdx = pid; c.r8 = 0ull;
                    push64(c, 0x00871C13ull); ac_dispatch(c, 0x00770B10ull);
                }
                c.rcx = l64(reg); c.rdx = key_va; c.r8 = 0ull;
                push64(c, 0x00871C5Cull); ac_dispatch(c, 0x00771810ull);
                slot = c.rax;
            }
        }

        // Pass 4: verify field type IDs exist in 0x47B0820.
        s64(key_va, 0ull);
        if (l64(reg) != 0ull) {
            c.rcx = l64(reg); c.rdx = key_va; c.r8 = 0ull;
            push64(c, 0x00871C9Bull); ac_dispatch(c, 0x00770930ull);
            uint64_t slot = c.rax;
            while (slot != 0ull) {
                const uint64_t ti = l64(slot);
                s64(v_tmp1, 0ull); s32(v_tmp1 + 8ull, 0u);
                const uint32_t fcnt = l16(ti + 0xA8ull);
                s32(c.rsp + 0x20ull, 0x38u);
                s8(c.rsp + 0x28ull, 0u); s8(c.rsp + 0x30ull, 0u);
                s8(c.rsp + 0x38ull, 0u); s8(c.rsp + 0x40ull, 0u);
                c.rcx = v_tmp1; c.rdx = l64(ti); c.r8 = fcnt; c.r9 = fcnt;
                push64(c, 0x00871CEEull); ac_dispatch(c, 0x00805630ull);
                const uint32_t c1 = l32(v_tmp1 + 8ull) >> 17;
                for (uint32_t i = 0; i < c1; ++i) {
                    c.rcx = l64(0x047B0820ull);
                    c.rdx = l32(l64(v_tmp1) + (uint64_t)i * 0x38ull + 8ull);
                    c.r8  = 0ull;
                    push64(c, 0x00871D19ull); ac_dispatch(c, 0x00770B10ull);
                }
                s64(v_tmp2, 0ull); s32(v_tmp2 + 8ull, 0u);
                const uint32_t ecnt = l8(ti + 0xAAull);
                s32(c.rsp + 0x20ull, 0x0Eu);
                s8(c.rsp + 0x28ull, 0u); s8(c.rsp + 0x30ull, 0u);
                s8(c.rsp + 0x38ull, 0u); s8(c.rsp + 0x40ull, 0u);
                c.rcx = v_tmp2; c.rdx = l64(ti + 8ull); c.r8 = ecnt; c.r9 = ecnt;
                push64(c, 0x00871D64ull); ac_dispatch(c, 0x00805630ull);
                free_heap_vec_buf(c, v_tmp2);
                free_heap_vec_buf(c, v_tmp1);
                c.rcx = l64(reg); c.rdx = key_va; c.r8 = 0ull;
                push64(c, 0x00871DEAull); ac_dispatch(c, 0x00771810ull);
                slot = c.rax;
            }
        }

        c.rcx = l64(v_all); c.rdx = (uint64_t)(l32(v_all + 8ull) >> 17) * 8ull;
        push64(c, 0x00871E0Full); ac_dispatch(c, 0x00822E90ull);
        s64(reg + 0x28ull, c.rax);
        c.rcx = l64(v_net); c.rdx = (uint64_t)(l32(v_net + 8ull) >> 17) * 8ull;
        push64(c, 0x00871E25ull); ac_dispatch(c, 0x00822E90ull);
        s64(reg + 0x30ull, c.rax);
        s8(reg + 0x38ull, 1u);
        free_heap_vec_buf(c, v_net);
        free_heap_vec_buf(c, v_all);
        c.rsp = addv(c, c.rsp, 0xA0ull, 8);
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    g_watch_after_8716 = true;
    g_watch_after_8716_n.store(0, std::memory_order_relaxed);
    c.rsp += 8;
}

static void override_00875280(CPUContext& c) {
    // Complete PE 0x00875280..0x008753EE (.pdata-split: 2 chunks) — recursive layout pass.
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t root_node = c.rcx;
    const uint64_t ctr_p = c.rdx;
    const uint32_t root_off = (uint32_t)c.r8d;
    const uint64_t max_sz_p = c.r9;
    const uint64_t max_cnt_p = l64(c.rsp + 0x28ull);
    auto layout = [&](auto& self, uint64_t node, uint32_t in_off, uint32_t& max_sz, uint32_t& max_cnt) -> void {
        uint32_t align = (uint32_t)l16(node + 0x5Cull);
        uint32_t off = ((in_off - 1u) + align) & ~(align - 1u);
        s16(node + 0x58ull, (uint16_t)off);
        off += (uint32_t)l16(node + 0x5Aull);
        if (max_sz < off) max_sz = off;
        max_cnt += 1u;
        uint16_t c1 = (uint16_t)(l16(ctr_p) + 1u);
        s16(ctr_p, c1);
        s16(node + 0x4Cull, c1);
        if (l16(node + 0x52ull) != 0xFFFFu) {
            s16(node + 0x54ull, c1);
            s16(ctr_p, (uint16_t)(c1 + (uint16_t)(l8(node + 0x5Eull) * 2u)));
        } else {
            uint32_t kind = l32(node + 0x40ull);
            uint32_t cnt = l32(node + 0x08ull) >> 17;
            uint64_t arr = l64(node);
            if (kind == 2u) {
                for (uint32_t i = 0; i < cnt; ++i) {
                    uint32_t child_cnt = max_cnt;
                    uint32_t child_sz = off;
                    self(self, l64(arr + (uint64_t)i * 8ull), off, child_sz, child_cnt);
                    if (max_sz < child_sz) max_sz = child_sz;
                    if (max_cnt < child_cnt) max_cnt = child_cnt;
                }
            } else if (kind == 1u) {
                for (uint32_t i = 0; i < cnt; ++i) {
                    self(self, l64(arr + (uint64_t)i * 8ull), off, max_sz, max_cnt);
                }
            }
        }
        uint16_t c2 = (uint16_t)(l16(ctr_p) + 1u);
        s16(ctr_p, c2);
        s16(node + 0x4Eull, c2);
    };
    uint32_t max_sz = l32(max_sz_p);
    uint32_t max_cnt = l32(max_cnt_p);
    layout(layout, root_node, root_off, max_sz, max_cnt);
    s32(max_sz_p, max_sz);
    s32(max_cnt_p, max_cnt);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_008513E0(CPUContext& c) {
    // Complete PE 0x008513E0..0x00851467 (.pdata-split: 5 chunks).
    // Generated sub_008513E0 dropped chunks 2-5, leaking 0x40 bytes inside sub_0084C550
    // and corrupting sub_008893E0's saved rbx/rsi (c.rsi=0x88947d, c.rbx=0x1032547698badcfe).
    const uint64_t saved_rbx = c.rbx, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t rsi = c.rcx;
    const uint64_t rbx = rsi + 0x48ull;
    const uint32_t arg_edx = (uint32_t)c.edx;
    const uint32_t arg_r8d = (uint32_t)c.r8d;
    c.rsp = subv(c, c.rsp, 0x38ull, 8);
    s32(c.rsp + 0x20ull, arg_edx);
    s32(c.rsp + 0x24ull, arg_r8d);
    s64(c.rsp + 0x28ull, 0ull);
    if (rbx != 0ull) {
        c.rcx = rbx;
        push64(c, 0x00851422ull); ac_dispatch(c, 0x005D45B0ull);
    }
    c.rcx = rsi + 0x20ull;
    c.rdx = c.rsp + 0x20ull;
    push64(c, 0x00851450ull); ac_dispatch(c, 0x0088F990ull);
    if (rbx != 0ull) {
        c.rcx = rbx;
        push64(c, 0x00851462ull); ac_dispatch(c, 0x005D7E80ull);
    }
    c.rsp = addv(c, c.rsp, 0x38ull, 8);
    c.rbx = saved_rbx; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_00876F60(CPUContext& c) {
    // Complete PE 0x00876F60..0x00876FEF (.pdata-split: 5 chunks).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t rsi = c.rcx;
    const uint64_t rbp = c.rdx;
    const uint64_t rbx = rsi + 0x278ull;
    if (rbx != 0ull) {
        c.rcx = rbx;
        push64(c, 0x00876F9Bull); ac_dispatch(c, 0x005D45B0ull);
    }
    c.rcx = rsi + 0x50ull;
    c.rdx = rbp;
    c.r8  = l64(0x047F3B80ull);
    push64(c, 0x00876FCEull); ac_dispatch(c, 0x019D4810ull);
    if (rbx != 0ull) {
        c.rcx = rbx;
        push64(c, 0x00876FEFull); ac_dispatch(c, 0x005D7E80ull);
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void md5_update_helper(CPUContext& c, uint64_t ctx, uint64_t data, uint32_t len, bool arith_shift) {
    uint32_t c0 = l32(ctx);
    uint32_t c1 = l32(ctx + 4ull);
    const uint32_t idx = (c0 >> 3) & 0x3Fu;
    const uint32_t bits = len << 3;
    c1 += arith_shift ? (uint32_t)((int32_t)len >> 29) : (len >> 29);
    c0 += bits;
    if (c0 < bits) c1 += 1u;
    s32(ctx, c0);
    s32(ctx + 4ull, c1);
    if (idx != 0u) {
        const uint32_t take = (idx + len > 64u) ? (64u - idx) : len;
        c.rcx = ctx + 0x18ull + idx; c.rdx = data; c.r8 = take;
        push64(c, 0x008A6312ull); ac_dispatch(c, 0x032484D0ull);
        if (idx + take < 64u) return;
        data += take;
        len -= take;
        c.rcx = ctx; c.rdx = ctx + 0x18ull;
        push64(c, 0x008A632Cull); ac_dispatch(c, 0x008A59B0ull);
    }
    while (len >= 64u) {
        c.rcx = ctx; c.rdx = data;
        push64(c, 0x008A634Bull); ac_dispatch(c, 0x008A59B0ull);
        data += 64ull;
        len -= 64u;
    }
    if (len != 0u) {
        c.rcx = ctx + 0x18ull; c.rdx = data; c.r8 = len;
        push64(c, 0x008A6368ull); ac_dispatch(c, 0x032484D0ull);
    }
}

static void override_00D72860(CPUContext& c) {
    // Complete PE 0x00D72860..0x00D729AF (replaces un-xlate'd _mm_load_ss in
    // batch_01_math_simd/part_001.cpp).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t rdi = c.rcx;
    const uint64_t need_cap = c.rdx;
    const uint8_t flag = l8(c.r8);
    s8(rdi + 0x00ull, flag);
    s64(rdi + 0x08ull, 0ull);
    s8(rdi + 0x10ull, 0u);
    s32(rdi + 0x18ull, 0u);
    s64(rdi + 0x20ull, 0ull);
    s32(rdi + 0x28ull, 0x3F4CCCCDu); // 0.8f
    s32(rdi + 0x2Cull, 0x3EA3D70Bu); // 0.32f
    uint64_t rbx = 0x20ull;
    while (rbx < need_cap || !(0.0f < (float)rbx * 0.8f)) {
        rbx <<= 1;
        if (rbx == 0ull) break;
    }
    const uint64_t buckets = (rbx == 0ull) ? 0ull : (((rbx - 1ull) / 48ull) + 1ull);
    c.rcx = rdi + 0x40ull;
    c.rdx = buckets;
    push64(c, 0x00D72916ull);
    ac_dispatch(c, 0x00D72D70ull);
    s64(rdi + 0x58ull, rbx);
    s64(rdi + 0x60ull, 0ull);
    const float fcap = (float)rbx;
    s64(rdi + 0x38ull, (uint64_t)(fcap * 0.800000011920929f));
    s64(rdi + 0x30ull, (uint64_t)(fcap * 0.320000022649765f));
    s8(rdi + 0x68ull, 0u);
    c.rax = rdi;
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void helper_00D96990(CPUContext& c) {
    // Complete PE 0x00D96990..0x00D96A1E (.pdata-split).
    if (l64(0x049E2E00ull) != 0ull) return;
    c.rcx = 0x150ull;
    c.rdx = 8ull;
    c.r8 = 0ull;
    c.r9 = l32(0x049E2CA0ull);
    push64(c, 0x00D969BBull);
    ac_dispatch(c, 0x0081FFB0ull);
    const uint64_t rbx = c.rax;
    if (rbx != 0ull) {
        c.rcx = rbx;
        push64(c, 0x00D969CBull);
        ac_dispatch(c, 0x005CEE80ull);
        s32(rbx + 0x128ull, 0u);
        s64(rbx + 0x130ull, 0ull);
        s32(rbx + 0x138ull, 0x60000000u);
        s32(rbx + 0x13Cull, 0xC0000000u);
        s64(rbx + 0x140ull, 0ull);
        s32(rbx + 0x148ull, 0x60000000u);
        s32(rbx + 0x14Cull, 0xC0000000u);
        push64(c, 0x00D969F2ull);
        ac_dispatch(c, 0x005D26A0ull);
        s64(0x049E2E00ull, rbx);
        s64(0x049E2E18ull, c.rax);
    } else {
        s64(0x049E2E00ull, 0ull);
    }
}

static void override_00D96990(CPUContext& c) {
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    helper_00D96990(c);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static uint64_t helper_00D9AA00(CPUContext& c) {
    // Complete PE 0x00D9AA00..0x00D9AAA9 (.pdata-split).
    c.rcx = l32(0x049E2DA0ull);
    push64(c, 0x00D9AA0Full);
    ac_dispatch(c, 0x005D1DF0ull);
    if (c.rax != 0ull) return c.rax;
    c.rcx = 0x28ull;
    c.rdx = 8ull;
    c.r8 = 0ull;
    c.r9 = l32(0x049E2CA0ull);
    push64(c, 0x00D9AA32ull);
    ac_dispatch(c, 0x0081FFB0ull);
    const uint64_t rbx = c.rax;
    if (rbx != 0ull) {
        s64(rbx + 0x00ull, 0x03544F90ull);
        s64(rbx + 0x08ull, 0ull);
        s32(rbx + 0x10ull, 0xFFFFFFFFu);
        s64(rbx + 0x18ull, 0ull);
        s32(rbx + 0x20ull, 0u);
    }
    const uint32_t tls_idx = l32(0x049E2DA0ull);
    c.rcx = tls_idx;
    c.rdx = rbx;
    push64(c, 0x00D9AA6Bull);
    ac_dispatch(c, 0x005D5F00ull);
    s32(rbx + 0x10ull, l32(0x049E2DA0ull));
    const uint32_t prev_idx = l32(0x049E2D58ull);
    c.rcx = prev_idx;
    push64(c, 0x00D9AA7Full);
    ac_dispatch(c, 0x005D1DF0ull);
    if (c.rax != rbx) {
        s64(rbx + 0x08ull, c.rax);
        c.rcx = l32(0x049E2D58ull);
        c.rdx = rbx;
        push64(c, 0x00D9AA96ull);
        ac_dispatch(c, 0x005D5F00ull);
    }
    s8(0x049E2DA4ull, 1u);
    return rbx;
}

static void override_00D9AA00(CPUContext& c) {
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    c.rax = helper_00D9AA00(c);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_00D9AD80(CPUContext& c) {
    // Complete PE 0x00D9AD80..0x00D9AEB3 (.pdata-split: dropped fallthrough skipped
    // sub_00D925C0, leaving hash table 0x412FDE8 all zeros with mlf == 0.0f).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t rbx = c.rcx;
    s32(0x049E2CA0ull, l32(rbx + 0x0Cull));
    const uint32_t ref = l32(0x049E2C9Cull) + 1u;
    s32(0x049E2C9Cull, ref);
    if (ref == 1u) {
        c.rcx = 0x191ull; push64(c, 0x00D9ADB8ull); ac_dispatch(c, 0x00820060ull);
        c.rcx = 0x190ull; push64(c, 0x00D9ADC2ull); ac_dispatch(c, 0x0081FF00ull);
        c.rcx = 0xD4ull;  push64(c, 0x00D9ADCCull); ac_dispatch(c, 0x006FDF50ull);
        for (uint64_t a = 0x049E2CB0ull; a <= 0x049E2CE8ull; a += 8ull) s64(a, 0ull);
        for (uint64_t a = 0x049E2CF8ull; a <= 0x049E2D10ull; a += 8ull) s64(a, 0xFFFFFFFFFFFFFFFFull);
        c.rcx = 0x30ull; c.rdx = 8ull; c.r8 = 0ull; c.r9 = l32(0x049E2CA0ull);
        push64(c, 0x00D9AE47ull); ac_dispatch(c, 0x0081FFB0ull);
        uint64_t inst = c.rax;
        if (inst != 0ull) {
            c.rcx = inst;
            c.rdx = rbx;
            push64(c, 0x00D9AE57ull);
            ac_dispatch(c, 0x00D925C0ull);
            inst = c.rax;
        }
        const uint64_t old_inst = l64(0x049E2DA8ull);
        s64(0x049E2DA8ull, inst);
        const bool inc_tls = ((int32_t)l32(0x049E2C9Cull) > 0);
        if (inc_tls) {
            const uint64_t t = helper_00D9AA00(c);
            s32(t + 0x1Cull, l32(t + 0x1Cull) + 1u);
        }
        if (old_inst != 0ull) {
            c.rcx = old_inst; c.rdx = 0ull;
            push64(c, 0x00D9AE8Bull); ac_dispatch(c, l64(l64(old_inst)));
            c.rcx = old_inst;
            push64(c, 0x00D9AE93ull); ac_dispatch(c, 0x00820020ull);
        }
        if (inc_tls) {
            const uint64_t t = helper_00D9AA00(c);
            s32(t + 0x1Cull, l32(t + 0x1Cull) - 1u);
        }
        helper_00D96990(c);
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_00D7F470(CPUContext& c) {
    // Complete PE 0x00D7F470..0x00D7F532 (.pdata-split at 0xD7F4B8/0xD7F4D1).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi, saved_r14 = c.r14;
    const uint64_t self = c.rcx;
    const uint32_t new_cap = (uint32_t)c.rdx;
    const uint32_t elem_size = (uint32_t)c.r8;
    const uint32_t cur_cap = l32(self + 0x0Cull) & 0x1FFFFFFFu;
    if (cur_cap < new_cap) {
        push64(c, 0x00D7F49Dull);
        ac_dispatch(c, 0x00D999D0ull);
        const uint32_t tag = (uint32_t)c.rax;
        const uint32_t bytes = new_cap * elem_size;
        if ((uint64_t)bytes - 1ull <= 0xFFFFFFFEull) {
            c.rcx = bytes;
            c.rdx = 1ull;
            c.r8  = 0ull;
            c.r9  = tag;
            push64(c, 0x00D7F4C9ull);
            ac_dispatch(c, 0x0081FFB0ull);
            const uint64_t buf = c.rax;
            if (buf != 0ull) {
                const uint32_t cnt = l32(self + 0x08ull) & 0x1FFFFFFFu;
                if (cnt != 0u) {
                    std::memcpy((void*)xlate(buf), (const void*)xlate(l64(self)),
                                (size_t)(uint32_t)(cnt * elem_size));
                }
                c.rsp -= 0x40ull;
                s8(c.rsp + 0x20ull, 1u);
                s8(c.rsp + 0x28ull, 1u);
                s8(c.rsp + 0x30ull, 1u);
                s8(c.rsp + 0x38ull, 1u);
                c.rcx = self;
                c.rdx = buf;
                c.r8  = cnt;
                c.r9  = new_cap;
                push64(c, 0x00D7F518ull);
                ac_dispatch(c, 0x00D7B2B0ull);
                c.rsp += 0x40ull;
            }
        }
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi;
    c.rdi = saved_rdi; c.r14 = saved_r14;
    c.rsp += 8;
}

static void override_00D73BD0(CPUContext& c) {
    // Complete PE 0x00D73BD0..0x00D73C7B (.pdata-split at 0xD73C10).
    const uint64_t saved_rbx = c.rbx, saved_rdi = c.rdi;
    const uint64_t self = c.rcx;
    s64(0x049E2C50ull, self);
    c.rsp -= 0xE0ull;
    const uint64_t sp = c.rsp;
    std::memcpy((void*)xlate(sp + 0x20ull), (const void*)xlate(0x034F2EE8ull), 16);
    push64(c, 0x00D73BF4ull);
    ac_dispatch(c, 0x00D999D0ull);
    c.r9  = (uint32_t)c.rax;
    c.rcx = 0x4E8ull;
    c.rdx = 1ull;
    c.r8  = 0ull;
    push64(c, 0x00D73C08ull);
    ac_dispatch(c, 0x0081FFB0ull);
    uint64_t ptr = c.rax;
    if (ptr != 0ull) {
        const uint8_t pad = (uint8_t)(0x10u - ((uint8_t)ptr & 0xFu));
        const uint64_t aligned = ptr + (uint64_t)(int64_t)(int8_t)pad;
        s8(aligned - 1ull, pad);
        c.rcx = sp + 0x30ull;
        c.rdx = sp + 0x20ull;
        c.r8  = 0x80ull;
        push64(c, 0x00D73C41ull);
        ac_dispatch(c, 0x00D8DDB0ull);
        c.rcx = aligned;
        c.rdx = sp + 0x30ull;
        push64(c, 0x00D73C4Eull);
        ac_dispatch(c, 0x00D8EE10ull);
        ptr = aligned;
    }
    s64(0x049E0BD0ull, ptr);
    c.rsp += 0xE0ull;
    c.rax = self;
    c.rbx = saved_rbx;
    c.rdi = saved_rdi;
    c.rsp += 8;
}

static inline uint32_t ac_bswap32(uint32_t v) {
    return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) |
           ((v & 0x00FF0000u) >> 8)  | ((v & 0xFF000000u) >> 24);
}

static void ac_aes_encrypt_00D8D7B0(uint64_t rk, int32_t nr, const uint8_t in[16], uint8_t out[16]) {
    const uint64_t te0 = 0x03542980ull, te1 = 0x03542D80ull;
    const uint64_t te2 = 0x03543180ull, te3 = 0x03543580ull, te4 = 0x03543980ull;
    uint32_t w0, w1, w2, w3;
    std::memcpy(&w0, in + 0, 4);
    std::memcpy(&w1, in + 4, 4);
    std::memcpy(&w2, in + 8, 4);
    std::memcpy(&w3, in + 12, 4);
    uint32_t s0 = ac_bswap32(w0) ^ l32(rk + 0x00ull);
    uint32_t s1 = ac_bswap32(w1) ^ l32(rk + 0x04ull);
    uint32_t s2 = ac_bswap32(w2) ^ l32(rk + 0x08ull);
    uint32_t s3 = ac_bswap32(w3) ^ l32(rk + 0x0Cull);
    uint64_t p = rk + 0x10ull;
    uint32_t t0, t1, t2, t3;
    int32_t pairs = nr >> 1;
    for (;;) {
        t0 = l32(te0 + ((uint64_t)(uint8_t)(s0 >> 24) << 2)) ^
             l32(te1 + ((uint64_t)(uint8_t)(s1 >> 16) << 2)) ^
             l32(te2 + ((uint64_t)(uint8_t)(s2 >>  8) << 2)) ^
             l32(te3 + ((uint64_t)(uint8_t)(s3      ) << 2)) ^ l32(p + 0x00ull);
        t1 = l32(te0 + ((uint64_t)(uint8_t)(s1 >> 24) << 2)) ^
             l32(te1 + ((uint64_t)(uint8_t)(s2 >> 16) << 2)) ^
             l32(te2 + ((uint64_t)(uint8_t)(s3 >>  8) << 2)) ^
             l32(te3 + ((uint64_t)(uint8_t)(s0      ) << 2)) ^ l32(p + 0x04ull);
        t2 = l32(te0 + ((uint64_t)(uint8_t)(s2 >> 24) << 2)) ^
             l32(te1 + ((uint64_t)(uint8_t)(s3 >> 16) << 2)) ^
             l32(te2 + ((uint64_t)(uint8_t)(s0 >>  8) << 2)) ^
             l32(te3 + ((uint64_t)(uint8_t)(s1      ) << 2)) ^ l32(p + 0x08ull);
        t3 = l32(te0 + ((uint64_t)(uint8_t)(s3 >> 24) << 2)) ^
             l32(te1 + ((uint64_t)(uint8_t)(s0 >> 16) << 2)) ^
             l32(te2 + ((uint64_t)(uint8_t)(s1 >>  8) << 2)) ^
             l32(te3 + ((uint64_t)(uint8_t)(s2      ) << 2)) ^ l32(p + 0x0Cull);
        p += 0x10ull;
        if (--pairs == 0) break;
        s0 = l32(te0 + ((uint64_t)(uint8_t)(t0 >> 24) << 2)) ^
             l32(te1 + ((uint64_t)(uint8_t)(t1 >> 16) << 2)) ^
             l32(te2 + ((uint64_t)(uint8_t)(t2 >>  8) << 2)) ^
             l32(te3 + ((uint64_t)(uint8_t)(t3      ) << 2)) ^ l32(p + 0x00ull);
        s1 = l32(te0 + ((uint64_t)(uint8_t)(t1 >> 24) << 2)) ^
             l32(te1 + ((uint64_t)(uint8_t)(t2 >> 16) << 2)) ^
             l32(te2 + ((uint64_t)(uint8_t)(t3 >>  8) << 2)) ^
             l32(te3 + ((uint64_t)(uint8_t)(t0      ) << 2)) ^ l32(p + 0x04ull);
        s2 = l32(te0 + ((uint64_t)(uint8_t)(t2 >> 24) << 2)) ^
             l32(te1 + ((uint64_t)(uint8_t)(t3 >> 16) << 2)) ^
             l32(te2 + ((uint64_t)(uint8_t)(t0 >>  8) << 2)) ^
             l32(te3 + ((uint64_t)(uint8_t)(t1      ) << 2)) ^ l32(p + 0x08ull);
        s3 = l32(te0 + ((uint64_t)(uint8_t)(t3 >> 24) << 2)) ^
             l32(te1 + ((uint64_t)(uint8_t)(t0 >> 16) << 2)) ^
             l32(te2 + ((uint64_t)(uint8_t)(t1 >>  8) << 2)) ^
             l32(te3 + ((uint64_t)(uint8_t)(t2      ) << 2)) ^ l32(p + 0x0Cull);
        p += 0x10ull;
    }
    uint32_t o0 = ac_bswap32((l32(te4 + ((uint64_t)(uint8_t)(t0 >> 24) << 2)) & 0xFF000000u) ^
                             (l32(te4 + ((uint64_t)(uint8_t)(t1 >> 16) << 2)) & 0x00FF0000u) ^
                             (l32(te4 + ((uint64_t)(uint8_t)(t2 >>  8) << 2)) & 0x0000FF00u) ^
                             (l32(te4 + ((uint64_t)(uint8_t)(t3      ) << 2)) & 0x000000FFu) ^ l32(p + 0x00ull));
    uint32_t o1 = ac_bswap32((l32(te4 + ((uint64_t)(uint8_t)(t1 >> 24) << 2)) & 0xFF000000u) ^
                             (l32(te4 + ((uint64_t)(uint8_t)(t2 >> 16) << 2)) & 0x00FF0000u) ^
                             (l32(te4 + ((uint64_t)(uint8_t)(t3 >>  8) << 2)) & 0x0000FF00u) ^
                             (l32(te4 + ((uint64_t)(uint8_t)(t0      ) << 2)) & 0x000000FFu) ^ l32(p + 0x04ull));
    uint32_t o2 = ac_bswap32((l32(te4 + ((uint64_t)(uint8_t)(t2 >> 24) << 2)) & 0xFF000000u) ^
                             (l32(te4 + ((uint64_t)(uint8_t)(t3 >> 16) << 2)) & 0x00FF0000u) ^
                             (l32(te4 + ((uint64_t)(uint8_t)(t0 >>  8) << 2)) & 0x0000FF00u) ^
                             (l32(te4 + ((uint64_t)(uint8_t)(t1      ) << 2)) & 0x000000FFu) ^ l32(p + 0x08ull));
    uint32_t o3 = ac_bswap32((l32(te4 + ((uint64_t)(uint8_t)(t3 >> 24) << 2)) & 0xFF000000u) ^
                             (l32(te4 + ((uint64_t)(uint8_t)(t0 >> 16) << 2)) & 0x00FF0000u) ^
                             (l32(te4 + ((uint64_t)(uint8_t)(t1 >>  8) << 2)) & 0x0000FF00u) ^
                             (l32(te4 + ((uint64_t)(uint8_t)(t2      ) << 2)) & 0x000000FFu) ^ l32(p + 0x0Cull));
    std::memcpy(out + 0, &o0, 4);
    std::memcpy(out + 4, &o1, 4);
    std::memcpy(out + 8, &o2, 4);
    std::memcpy(out + 12, &o3, 4);
}

static void override_00D8D7B0(CPUContext& c) {
    // Complete PE 0x00D8D7B0..0x00D8DDA7 (.pdata-split at 0xD8D968/0xD8DBE3): AES encrypt.
    uint8_t in[16], out[16];
    std::memcpy(in, (const void*)xlate(c.r8), 16);
    ac_aes_encrypt_00D8D7B0(c.rcx, (int32_t)c.rdx, in, out);
    std::memcpy((void*)xlate(c.r9), out, 16);
    c.rsp += 8;
}

static void override_00D8B3D0(CPUContext& c) {
    // Complete PE 0x00D8B3D0..0x00D8B4C5 (.pdata-split at 0xD8B3E7/0xD8B432/0xD8B485/0xD8B48E).
    uint64_t dst = c.rcx;
    const uint64_t rk = c.rdx;
    const uint32_t t = (uint8_t)c.r8;
    int32_t rem = (int32_t)c.r9;
    uint32_t ecx = 2u * t + 1u;
    ecx = (ecx * ecx + t) ^ 0x5Au;
    uint32_t word = ecx;
    word = (word << 8) | ecx;
    word = (word << 8) | ecx;
    word = (word << 8) | ecx;
    uint8_t blk[16];
    std::memcpy(blk + 0, &word, 4);
    std::memcpy(blk + 4, &word, 4);
    std::memcpy(blk + 8, &word, 4);
    std::memcpy(blk + 12, &word, 4);
    blk[15] = 1u;
    uint32_t ctr = 2u;
    if (rem >= 16) {
        for (uint32_t n = (uint32_t)rem >> 4; n != 0u; --n) {
            ac_aes_encrypt_00D8D7B0(rk, 10, blk, blk);
            blk[15] = (uint8_t)ctr;
            ++ctr;
            std::memcpy((void*)xlate(dst), blk, 16);
            dst += 16ull;
            rem -= 16;
        }
    }
    if (rem != 0) {
        ac_aes_encrypt_00D8D7B0(rk, 10, blk, blk);
        std::memcpy((void*)xlate(dst), blk, (size_t)(int64_t)rem);
    }
    c.rsp += 8;
}

static void helper_sparsehash_iter(CPUContext& c, uint32_t elem_shift) {
    // Complete PE 0x00D8A2E0 (shift=2), 0x00D8A410 (shift=3), 0x00D8A540/0x00D8A670 (shift=4)
    // — all 4 are identical 5-chunk .pdata-split sparsehash iterators.
    const uint64_t table = c.rcx;
    const uint64_t out = c.rdx;
    const uint64_t idx = c.r8;
    const uint64_t group_idx = (uint64_t)((((__uint128_t)0xAAAAAAAAAAAAAAABull * idx) >> 64) >> 5);
    uint16_t rem = (uint16_t)((uint16_t)idx - (uint16_t)((uint16_t)group_idx * 48u));
    const uint64_t grp_begin = l64(table);
    const uint64_t grp_end = l64(table + 0x08ull);
    uint64_t grp = grp_begin + (group_idx << 4);
    const uint64_t data = l64(grp);
    uint64_t bm = grp + 0x08ull;
    uint16_t pos = 0;
    if (rem > 8u) {
        uint16_t nbytes = (uint16_t)(((uint16_t)(rem - 9u) >> 3) + 1u);
        for (uint16_t k = 0; k < nbytes; ++k) {
            uint8_t b = l8(bm++);
            pos = (uint16_t)(pos + (int16_t)(int8_t)l8(0x035447F0ull + b));
            rem = (uint16_t)(rem - 8u);
        }
    }
    const uint32_t mask = (1u << (uint8_t)rem) - 1u;
    const uint8_t last_b = l8(bm);
    pos = (uint16_t)(pos + (int16_t)(int8_t)l8(0x035447F0ull + (last_b & mask)));
    uint64_t elem = data + ((uint64_t)pos << elem_shift);
    s64(out + 0x00ull, grp_begin);
    s64(out + 0x08ull, grp_end);
    s64(out + 0x10ull, grp);
    s64(out + 0x18ull, elem);
    while (elem == l64(grp) + ((uint64_t)l16(grp + 0x0Eull) << elem_shift)) {
        grp += 0x10ull;
        s64(out + 0x10ull, grp);
        if (grp == grp_end) break;
        elem = l64(grp);
        s64(out + 0x18ull, elem);
    }
    c.rax = out;
    c.rsp += 8;
}

static void override_00D8A2E0(CPUContext& c) { helper_sparsehash_iter(c, 2u); }
static void override_00D8A410(CPUContext& c) { helper_sparsehash_iter(c, 3u); }
static void override_00D8A540(CPUContext& c) { helper_sparsehash_iter(c, 4u); }
static void override_00D8A670(CPUContext& c) { helper_sparsehash_iter(c, 4u); }

static uint32_t ac_crc32_slice4(uint64_t tbl, uint32_t init, uint64_t buf, uint64_t len) {
    uint32_t crc = ~init;
    while (len != 0ull && (buf & 3ull) != 0ull) {
        crc = l32(tbl + ((uint64_t)(uint8_t)(crc ^ l8(buf++)) << 2)) ^ (crc >> 8);
        --len;
    }
    while (len >= 4ull) {
        const uint32_t d = crc ^ l32(buf);
        buf += 4ull;
        len -= 4ull;
        crc = l32(tbl + 0x000ull + ((uint64_t)(uint8_t)(d >> 24) << 2)) ^
              l32(tbl + 0x400ull + ((uint64_t)(uint8_t)(d >> 16) << 2)) ^
              l32(tbl + 0x800ull + ((uint64_t)(uint8_t)(d >>  8) << 2)) ^
              l32(tbl + 0xC00ull + ((uint64_t)(uint8_t)(d      ) << 2));
    }
    while (len != 0ull) {
        crc = l32(tbl + ((uint64_t)(uint8_t)(crc ^ l8(buf++)) << 2)) ^ (crc >> 8);
        --len;
    }
    return ~crc;
}

static void override_00D88040(CPUContext& c) {
    // Complete PE 0x00D88040..0x00D88345 (3-chunk .pdata-split slicing-by-4 CRC32).
    c.rax = ac_crc32_slice4(0x049E0BE0ull, (uint32_t)c.rcx, c.rdx, c.r8);
    c.rsp += 8;
}

static void override_0064D190(CPUContext& c) {
    // Complete PE 0x0064D190..0x0064D496 (3-chunk .pdata-split slicing-by-4 CRC32).
    c.rax = ac_crc32_slice4(0x047A6BE0ull, (uint32_t)c.rcx, c.rdx, c.r8);
    c.rsp += 8;
}

static void override_0066FF10(CPUContext& c) {
    // Complete PE 0x0066FF10..0x00670282 (3-chunk .pdata-split RW-lock/init).
    const uint64_t entry_rsp = c.rsp;
    c.rax = c.rsp;
    push64(c, c.rbp);
    push64(c, c.rdi);
    c.rbp = c.rax - 0x5Full;
    c.rsp = subv(c, c.rsp, 0xB8ull, 8);
    ac_dispatch(c, 0x0066FF20ull);
    if (c.rsp != entry_rsp + 8ull) {
        ac_dispatch(c, 0x00670262ull);
    }
}

static void override_00645E00(CPUContext& c) {
    // Complete PE 0x00645E00..0x00645F56 (3-chunk .pdata-split init).
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x40ull, 8);
    c.rdi = c.rcx;
    s32(0x047A8C4Cull, l32(c.rcx + 0x10ull));
    s32(0x047A8BE0ull, l32(c.rcx + 0x8ull));
    const uint32_t cnt = l32(0x047A8C48ull) + 1u;
    s32(0x047A8C48ull, cnt);
    const uint64_t frame_rsp = c.rsp;
    if (cnt == 1u) {
        ac_dispatch(c, 0x00645E32ull);
        if (c.rsp != frame_rsp) return;
    }
    c.rsp = addv(c, c.rsp, 0x40ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_00749CB0(CPUContext& c) {
    // Complete PE 0x00749CB0..0x00749E33 (3-chunk .pdata-split engine-global init).
    push64(c, c.rbx);
    c.rsp = subv(c, c.rsp, 0x60ull, 8);
    c.rbx = c.rcx;
    const uint64_t frame_rsp = c.rsp;
    push64(c, 0x00749CBEull);
    ac_dispatch(c, 0x00646750ull);
    if ((c.rax & 0xFFu) == 0u) {
        c.rax = l64(c.rbx + 0x30ull);
        c.rcx = c.rsp + 0x40ull;
        s64(0x047A8CD0ull, c.rax);
        ac_dispatch(c, 0x00749CD6ull);
        if (c.rsp != frame_rsp) return;
    }
    c.rsp = addv(c, c.rsp, 0x60ull, 8);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static uint32_t ac_type_align_tail_661939(CPUContext& c, uint64_t type_desc, uint8_t kind) {
    // Complete PE 0x00661939..0x00661A0F (fixes mid-chunk unknown-target 0x6619DF).
    const uint64_t saved_rbx = c.rbx, saved_rdi = c.rdi;
    uint32_t res = 0u;
    bool resolved_done = false;
    if (kind == 0x40u) {
        const uint32_t id = l32(type_desc + 4ull);
        if (id != 0u) {
            push64(c, 0x00661956ull);
            ac_dispatch(c, 0x005D2D70ull);
            const uint32_t tid = (uint32_t)c.rax;
            uint32_t* lockp = (uint32_t*)xlate(0x03BF1D30ull);
            if (l32(0x03BF1D34ull) == tid) {
                __atomic_add_fetch(lockp, 1u, __ATOMIC_SEQ_CST);
            } else {
                while (true) {
                    const uint32_t cur = __atomic_load_n(lockp, __ATOMIC_SEQ_CST);
                    if ((cur & 0x7FF00000u) == 0u) {
                        const uint32_t prev = __atomic_fetch_add(lockp, 1u, __ATOMIC_SEQ_CST);
                        if (((prev + 1u) & 0x7FF00000u) == 0u) break;
                        __atomic_sub_fetch(lockp, 1u, __ATOMIC_SEQ_CST);
                    }
                }
            }
            const uint64_t out_slot = c.rsp + 0x30ull;
            s64(out_slot, 0ull);
            c.r8 = out_slot;
            c.rdx = id;
            c.rcx = 0x03BF1BE8ull;
            push64(c, 0x00661978ull);
            ac_dispatch(c, 0x0066F7B0ull);
            if ((c.rax & 0xFFu) == 0u) {
                c.r8 = out_slot;
                c.rdx = id;
                c.rcx = 0x03BF1B80ull;
                push64(c, 0x0066198Full);
                ac_dispatch(c, 0x0066F7B0ull);
            }
            __atomic_sub_fetch(lockp, 1u, __ATOMIC_SEQ_CST);
            const uint64_t obj = l64(out_slot);
            if (obj != 0ull) {
                res = l32(obj + 0x90ull);
                resolved_done = true;
            }
        }
    } else if (kind == 0x50u) {
        res = l8(type_desc + 7ull);
        resolved_done = true;
    }
    if (!resolved_done) {
        const int64_t idx = (int64_t)(int8_t)kind;
        res = l32(0x03BF3CF8ull + (uint64_t)(idx * 0x38));
    }
    c.rbx = saved_rbx;
    c.rdi = saved_rdi;
    return res;
}

static void override_00661939(CPUContext& c) {
    // Entered with inlined 0x661910 prologue (push rdi; sub rsp, 0x20; rdi=rcx; al=[rcx+1]).
    const uint32_t res = ac_type_align_tail_661939(c, c.rcx, (uint8_t)c.rax);
    c.rax = res;
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static uint64_t ac_sparsetable_iter_64EA40(uint64_t container, uint64_t out_it, uint64_t key,
                                           uint64_t popcnt_tbl = 0x034D97C0ull) {
    // Complete PE 0x0064E910..0x0064EA3E (popcnt=0x034D96A0) and 0x0064EA40..0x0064EB6E (0x034D97C0).
    const uint64_t begin = l64(container);
    const uint64_t end = l64(container + 8ull);
    const uint64_t grp_idx = key / 48ull;
    uint32_t bit_idx = (uint32_t)(key - grp_idx * 48ull);
    uint64_t grp = begin + (grp_idx << 4);
    uint64_t bptr = grp + 8ull;
    uint16_t pos = 0u;
    while (bit_idx > 8u) {
        pos = (uint16_t)(pos + (int8_t)l8(popcnt_tbl + l8(bptr++)));
        bit_idx -= 8u;
    }
    const uint8_t mask = (uint8_t)((1u << bit_idx) - 1u);
    pos = (uint16_t)(pos + (int8_t)l8(popcnt_tbl + (l8(bptr) & mask)));
    uint64_t arr = l64(grp);
    uint64_t elem = arr + ((uint64_t)pos << 3);
    s64(out_it + 0x00ull, begin);
    s64(out_it + 0x08ull, end);
    s64(out_it + 0x10ull, grp);
    s64(out_it + 0x18ull, elem);
    if (elem == arr + ((uint64_t)l16(grp + 0xEull) << 3)) {
        while (true) {
            grp += 0x10ull;
            s64(out_it + 0x10ull, grp);
            if (grp == end) break;
            arr = l64(grp);
            s64(out_it + 0x18ull, arr);
            if (l16(grp + 0xEull) != 0u) break;
        }
    }
    return out_it;
}

static void override_0064E910(CPUContext& c) {
    c.rax = ac_sparsetable_iter_64EA40(c.rcx, c.rdx, c.r8, 0x034D96A0ull);
    c.rsp += 8;
}

static void override_0064EA40(CPUContext& c) {
    c.rax = ac_sparsetable_iter_64EA40(c.rcx, c.rdx, c.r8, 0x034D97C0ull);
    c.rsp += 8;
}

static void helper_sparsetable_find_it(CPUContext& c, bool is64) {
    // Complete PE 0x0064E020 (uint32 key) and 0x0064E0E0 (uint64 key).
    const uint64_t find_rva   = is64 ? 0x0064E590ull : 0x0064E2A0ull;
    const uint64_t empty_rva  = is64 ? 0x0064D8E0ull : 0x0064D860ull;
    const uint64_t skip_rva   = is64 ? 0x0064C660ull : 0x0064C5C0ull;
    const uint64_t popcnt_tbl = is64 ? 0x034D97C0ull : 0x034D96A0ull;
    const uint64_t ret_find   = is64 ? 0x0064E104ull : 0x0064E044ull;
    const uint64_t ret_empty  = is64 ? 0x0064E11Aull : 0x0064E05Aull;
    const uint64_t ret_skip   = is64 ? 0x0064E183ull : 0x0064E0C3ull;
    const uint64_t saved_rbx = c.rbx, saved_rdi = c.rdi;
    const uint64_t tbl = c.rcx;
    const uint64_t out_it = c.rdx;
    const uint64_t key_ptr = c.r8;
    c.rsp = subv(c, c.rsp, 0x68ull, 8);
    uint64_t found_idx = 0xFFFFFFFFFFFFFFFFull;
    if (l64(tbl + 0x20ull) != l64(tbl + 0x48ull)) {
        const uint64_t pair_slot = c.rsp + 0x20ull;
        c.rcx = tbl;
        c.rdx = pair_slot;
        c.r8 = key_ptr;
        push64(c, ret_find);
        ac_dispatch(c, find_rva);
        found_idx = l64(pair_slot);
    }
    if (found_idx == 0xFFFFFFFFFFFFFFFFull) {
        c.rcx = tbl;
        c.rdx = out_it;
        push64(c, ret_empty);
        ac_dispatch(c, empty_rva);
    } else {
        const uint64_t begin = l64(tbl);
        const uint64_t end = l64(tbl + 8ull);
        const uint64_t it_slot = c.rsp + 0x40ull;
        ac_sparsetable_iter_64EA40(tbl, it_slot, found_idx, popcnt_tbl);
        s64(out_it + 0x00ull, tbl);
        s64(out_it + 0x08ull, l64(it_slot + 0x00ull));
        s64(out_it + 0x10ull, l64(it_slot + 0x08ull));
        s64(out_it + 0x18ull, l64(it_slot + 0x10ull));
        s64(out_it + 0x20ull, l64(it_slot + 0x18ull));
        s64(out_it + 0x28ull, begin);
        s64(out_it + 0x30ull, end);
        s64(out_it + 0x38ull, end);
        s64(out_it + 0x40ull, 0ull);
        c.rcx = out_it;
        push64(c, ret_skip);
        ac_dispatch(c, skip_rva);
    }
    c.rax = out_it;
    c.rsp = addv(c, c.rsp, 0x68ull, 8);
    c.rbx = saved_rbx;
    c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_0064E020(CPUContext& c) { helper_sparsetable_find_it(c, false); }
static void override_0064E0E0(CPUContext& c) { helper_sparsetable_find_it(c, true); }

static void override_00645730(CPUContext& c) {
    // Complete PE 0x00645730..0x006457BC (bypasses clang-inlined broken sub_0064E910).
    const uint64_t saved_rbx = c.rbx, saved_rdi = c.rdi;
    const uint64_t out_ptr = c.rdx;
    const uint64_t tbl = l64(c.rcx + 0x78ull);
    c.rsp = subv(c, c.rsp, 0x48ull, 8);
    uint32_t result = 0u;
    if (tbl != 0ull && l64(tbl + 0x20ull) != l64(tbl + 0x48ull)) {
        const uint64_t key_slot = c.rsp + 0x40ull;
        s32(key_slot, l32(c.r8));
        const uint64_t pair_slot = c.rsp + 0x20ull;
        c.rcx = tbl;
        c.rdx = pair_slot;
        c.r8 = key_slot;
        push64(c, 0x0064577Bull);
        ac_dispatch(c, 0x0064E2A0ull);
        const uint64_t found_idx = l64(pair_slot);
        if (found_idx != 0xFFFFFFFFFFFFFFFFull) {
            ac_sparsetable_iter_64EA40(tbl, pair_slot, found_idx, 0x034D96A0ull);
            result = l32(l64(pair_slot + 0x18ull) + 4ull);
        }
    }
    s32(out_ptr, result);
    c.rax = out_ptr;
    c.rsp = addv(c, c.rsp, 0x48ull, 8);
    c.rbx = saved_rbx;
    c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_0063F1F0(CPUContext& c) {
    // Complete PE 0x0063F1F0..0x0063F2FC (3-chunk .pdata-split observer notify).
    const uint64_t saved_rbx = c.rbx, saved_rsi = c.rsi, saved_rdi = c.rdi, saved_r14 = c.r14;
    const uint64_t mgr = c.rcx;
    const uint64_t info = c.rdx;
    uint32_t* lockp = (uint32_t*)xlate(mgr);
    while (true) {
        const uint32_t cur = __atomic_load_n(lockp, __ATOMIC_SEQ_CST);
        if ((cur & 0x7FF00000u) == 0u) {
            const uint32_t prev = __atomic_fetch_add(lockp, 1u, __ATOMIC_SEQ_CST);
            if (((prev + 1u) & 0x7FF00000u) == 0u) break;
            __atomic_sub_fetch(lockp, 1u, __ATOMIC_SEQ_CST);
        }
    }
    c.rsp = subv(c, c.rsp, 0x70ull, 8);
    const uint64_t buf = c.rsp + 0x20ull;
    const uint64_t b_end = mgr + 0x28ull;
    for (uint64_t bucket = mgr + 8ull; bucket != b_end; bucket += 0x20ull) {
        for (uint64_t node = l64(bucket + 8ull); node != bucket; node = l64(node + 8ull)) {
            for (uint64_t off = 0ull; off < 0x40ull; off += 8ull) {
                s64(buf + off, l64(info + off));
            }
            s32(buf + 0x40ull, l32(info + 0x40ull));
            const uint64_t vt = l64(node);
            c.rcx = node;
            c.rdx = buf;
            push64(c, 0x0063F2C4ull);
            ac_dispatch(c, l64(vt + 8ull));
        }
    }
    __atomic_sub_fetch(lockp, 1u, __ATOMIC_SEQ_CST);
    c.rsp = addv(c, c.rsp, 0x70ull, 8);
    c.rbx = saved_rbx; c.rsi = saved_rsi; c.rdi = saved_rdi; c.r14 = saved_r14;
    c.rsp += 8;
}

static void override_006468E0(CPUContext& c) {
    // Complete PE 0x006468E0..0x00646971 (3-chunk .pdata-split memmove + notify).
    const uint32_t count = (uint32_t)c.r9;
    const uint64_t mgr = c.rcx;
    const uint64_t src = c.rdx;
    const uint64_t dst = c.r8;
    if (count == 0u || src == 0ull || dst == 0ull || src == dst) {
        c.rsp += 8;
        return;
    }
    const uint64_t type_desc = l64(c.rsp + 0x28ull);
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi, saved_r14 = c.r14;
    c.rcx = type_desc;
    push64(c, 0x0064692Bull);
    ac_dispatch(c, 0x00661A10ull);
    const uint32_t bytes = (uint32_t)c.rax * count;
    c.rcx = dst;
    c.rdx = src;
    c.r8 = bytes;
    push64(c, 0x0064693Cull);
    ac_dispatch(c, 0x032484D0ull);
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    s64(c.rsp + 0x20ull, type_desc);
    s8(c.rsp + 0x28ull, 0u);
    c.rcx = mgr;
    c.rdx = src;
    c.r8 = dst;
    c.r9 = count;
    push64(c, 0x00646957ull);
    ac_dispatch(c, 0x0064ADA0ull);
    c.rsp = addv(c, c.rsp, 0x30ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi; c.r14 = saved_r14;
    c.rsp += 8;
}

static void override_00646540(CPUContext& c) {
    // Complete PE 0x00646540..0x006466C8 (3-chunk .pdata-split AnvilArray::reserve).
    s64(c.rsp + 0x10ull, c.rbx);
    s64(c.rsp + 0x18ull, c.rbp);
    push64(c, c.rsi);
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    const uint32_t new_cap = (uint32_t)c.rdx;
    const uint32_t cur_cap = (uint32_t)((l64(c.rcx + 8ull) >> 29) & 0x1FFFFFFFull);
    c.rsi = c.r8;
    c.rbp = new_cap;
    c.rbx = c.rcx;
    const uint64_t frame_rsp = c.rsp;
    if (cur_cap < new_cap) {
        c.rcx = c.r8;
        ac_dispatch(c, 0x0064656Full);
        if (c.rsp != frame_rsp) return;
    }
    c.rbx = l64(c.rsp + 0x48ull);
    c.rbp = l64(c.rsp + 0x50ull);
    c.rsp = addv(c, c.rsp, 0x30ull, 8);
    c.rsi = pop64(c);
    c.rsp += 8;
}

static void override_0064ADA0(CPUContext& c) {
    // Complete PE 0x0064ADA0..0x0064AF53 (multi-chunk .pdata-split relocate/notify).
    const uint32_t count = (uint32_t)c.r9;
    const uint64_t src = c.rdx;
    const uint64_t dst = c.r8;
    if (count == 0u || src == 0ull || dst == 0ull || src == dst) {
        c.rsp += 8;
        return;
    }
    const uint64_t type_desc = l64(c.rsp + 0x28ull);
    const uint8_t flag = l8(c.rsp + 0x30ull);
    const uint8_t kind = l8(type_desc + 1ull);
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    if (kind == 0x40u) {
        c.rcx = type_desc;
        push64(c, 0x0064AE05ull);
        ac_dispatch(c, 0x00661A10ull);
        const uint32_t elem_sz = (uint32_t)c.rax;
        const uint32_t total = elem_sz * count;
        if (total != 0u) {
            uint64_t dst_cur = dst;
            uint64_t diff = src - dst;
            int64_t step = (int64_t)elem_sz;
            if ((int64_t)(dst - src) >= 0 && dst < src + (uint64_t)total) {
                const uint64_t last = (uint64_t)total - (uint64_t)elem_sz;
                dst_cur = dst + last;
                step = -(int64_t)elem_sz;
            }
            uint64_t rem = total;
            while (rem != 0ull) {
                const uint64_t vt = l64(dst_cur);
                c.rcx = dst_cur;
                c.rdx = dst_cur + diff;
                push64(c, 0x0064AE6Dull);
                ac_dispatch(c, l64(vt + 0x38ull));
                dst_cur = (uint64_t)((int64_t)dst_cur + step);
                rem -= (uint64_t)elem_sz;
            }
        }
    } else {
        const uint8_t ksub = (uint8_t)(kind - 0x1Fu);
        if (ksub <= 0x25u && ((0x3A00000001ull >> ksub) & 1ull) != 0ull) {
            const uint64_t t_field = l64(type_desc);
            c.rcx = type_desc;
            push64(c, 0x0064AEBFull);
            ac_dispatch(c, 0x00661A10ull);
            const uint32_t elem_sz = (uint32_t)c.rax;
            const uint32_t total = elem_sz * count;
            uint64_t src_start = src, dst_start = dst;
            int32_t step = (int32_t)elem_sz;
            if ((int64_t)(dst - src) >= 0 && dst < src + (uint64_t)total) {
                const uint64_t last = (uint64_t)total - (uint64_t)elem_sz;
                src_start = src + last;
                dst_start = dst + last;
                step = -(int32_t)elem_sz;
            }
            c.rsp = subv(c, c.rsp, 0x70ull, 8);
            const uint64_t info = c.rsp + 0x20ull;
            s64(info + 0x00ull, src);
            s64(info + 0x08ull, dst);
            s64(info + 0x10ull, t_field);
            s32(info + 0x18ull, count);
            s32(info + 0x1Cull, elem_sz);
            s8(info + 0x20ull, flag);
            s64(info + 0x28ull, src_start);
            s64(info + 0x30ull, dst_start);
            s64(info + 0x38ull, (uint64_t)total);
            s32(info + 0x40ull, (uint32_t)step);
            c.rcx = 0x03BF1180ull;
            c.rdx = info;
            push64(c, 0x0064AF3Cull);
            ac_dispatch(c, 0x0063F1F0ull);
            c.rsp = addv(c, c.rsp, 0x70ull, 8);
        }
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void helper_sparsetable_insert(CPUContext& c, bool key_is64,
                                      uint64_t find_rva, uint64_t dec_rva, uint64_t ins_rva,
                                      uint64_t popcnt_tbl,
                                      uint64_t ret_find, uint64_t ret_dec, uint64_t ret_ins) {
    // Complete PE 0x0064ED70 (uint32 key) and 0x0064EFE0 (uint64 key).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t tbl = c.rcx;
    const uint64_t out_pair = c.rdx;
    const uint64_t key_ptr = c.r8;
    c.rsp = subv(c, c.rsp, 0x68ull, 8);
    const uint64_t pair_slot = c.rsp + 0x20ull; // [0x20]=found_idx, [0x28]=pos_val
    const uint64_t it_slot = c.rsp + 0x30ull;   // 32B iterator
    c.rcx = tbl;
    c.rdx = pair_slot;
    c.r8 = key_ptr;
    push64(c, ret_find);
    ac_dispatch(c, find_rva);
    const uint64_t found_idx = l64(pair_slot);
    const uint64_t pos_val = l64(pair_slot + 8ull);
    uint8_t inserted = 0u;
    if (found_idx != 0xFFFFFFFFFFFFFFFFull) {
        ac_sparsetable_iter_64EA40(tbl, it_slot, found_idx, popcnt_tbl);
        inserted = 0u;
    } else {
        c.rcx = tbl;
        c.rdx = pos_val;
        push64(c, ret_dec);
        ac_dispatch(c, dec_rva);
        if ((c.rax & 0xFFu) != 0u) {
            s64(tbl + 0x48ull, l64(tbl + 0x48ull) - 1ull);
        }
        c.rcx = tbl;
        c.rdx = pos_val;
        c.r8 = key_ptr;
        push64(c, ret_ins);
        ac_dispatch(c, ins_rva);
        ac_sparsetable_iter_64EA40(tbl, it_slot, pos_val, popcnt_tbl);
        inserted = 1u;
    }
    const uint64_t begin = l64(tbl);
    const uint64_t end = l64(tbl + 8ull);
    const uint64_t it_begin = l64(it_slot + 0x00ull);
    const uint64_t it_end = l64(it_slot + 0x08ull);
    uint64_t grp = l64(it_slot + 0x10ull);
    uint64_t elem = l64(it_slot + 0x18ull);
    while (true) {
        const bool same_end = (it_begin == begin && it_end == end && grp == end && (grp == it_end || elem == 0ull));
        if (same_end) break;
        if (l8(tbl + 0x58ull) == 0u || (int64_t)l64(tbl + 0x48ull) <= 0) break;
        const bool is_del = key_is64 ? (l64(tbl + 0x28ull) == l64(elem)) : (l32(tbl + 0x28ull) == l32(elem));
        if (!is_del) break;
        elem += 8ull;
        const uint64_t grp_end = l64(grp) + ((uint64_t)l16(grp + 0xEull) << 3);
        if (elem == grp_end) {
            while (true) {
                grp += 0x10ull;
                if (grp == it_end) break;
                elem = l64(grp);
                if (elem != elem + ((uint64_t)l16(grp + 0xEull) << 3)) break;
            }
        }
    }
    s64(out_pair + 0x00ull, tbl);
    s64(out_pair + 0x08ull, it_begin);
    s64(out_pair + 0x10ull, it_end);
    s64(out_pair + 0x18ull, grp);
    s64(out_pair + 0x20ull, elem);
    s64(out_pair + 0x28ull, begin);
    s64(out_pair + 0x30ull, end);
    s64(out_pair + 0x38ull, end);
    s64(out_pair + 0x40ull, 0ull);
    s8(out_pair + 0x48ull, inserted);
    c.rsp = addv(c, c.rsp, 0x68ull, 8);
    c.rax = out_pair;
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_0064ED70(CPUContext& c) {
    helper_sparsetable_insert(c, false, 0x0064E2A0ull, 0x00651670ull, 0x006510E0ull, 0x034D96A0ull,
                              0x0064EDA7ull, 0x0064EE96ull, 0x0064EEADull);
}

static void override_0064EFE0(CPUContext& c) {
    helper_sparsetable_insert(c, true, 0x0064E590ull, 0x00651700ull, 0x00651150ull, 0x034D97C0ull,
                              0x0064F017ull, 0x0064F106ull, 0x0064F11Dull);
}

static void override_0066F7B0(CPUContext& c) {
    // Complete PE 0x0066F7B0..0x0066F8F9 (4-chunk .pdata-split hash lookup).
    const uint64_t tbl = c.rcx;
    const uint32_t key = (uint32_t)c.rdx;
    const uint64_t out_ptr = c.r8;
    const uint64_t num_elems = l64(tbl + 0x30ull);
    const uint64_t num_del = l64(tbl + 0x50ull);
    const uint64_t cap = l64(tbl + 0x48ull);
    const uint64_t buckets = l64(tbl + 0x28ull);
    if (num_del != num_elems && cap != 0ull && buckets != 0ull) {
        const uint64_t mask = cap - 1ull;
        const uint32_t h_in = (key ^ 0xDEADBEEFu) & 0x7FFFFFFFu;
        const uint32_t q = h_in / 0x1F31Du;
        const uint32_t r = h_in % 0x1F31Du;
        int32_t h = (int32_t)(r * 0x41A7u - q * 0xB14u);
        if (h <= 0) h += 0x7FFFFFFF;
        uint64_t idx = (uint64_t)(int64_t)h & mask;
        const uint32_t empty_key = l32(tbl + 0x10ull);
        const uint8_t use_del = l8(tbl + 0x60ull);
        const uint32_t del_key = l32(tbl);
        uint64_t probe = 0ull;
        for (uint64_t steps = 0ull; steps <= cap; ++steps) {
            const uint64_t slot = buckets + (idx << 4);
            const uint32_t slot_key = l32(slot);
            if (slot_key == empty_key) break;
            const bool is_del = (use_del != 0u && (int64_t)num_elems > 0 && slot_key == del_key);
            if (!is_del && slot_key == key) {
                s64(out_ptr, l64(slot + 8ull));
                c.rax = (c.rax & ~0xFFull) | 1ull;
                c.rsp += 8;
                return;
            }
            ++probe;
            idx = (idx + probe) & mask;
        }
    }
    s64(out_ptr, 0ull);
    c.rax &= ~0xFFull;
    c.rsp += 8;
}

static void override_00661910(CPUContext& c) {
    // Complete PE 0x00661910..0x00661A0F (type alignment helper).
    const uint64_t type_desc = c.rcx;
    const uint8_t kind = l8(type_desc + 1ull);
    if (kind == 0u) {
        c.rax = 0u;
    } else if ((int8_t)l8(type_desc) >= 1) {
        c.rax = 8u;
    } else {
        push64(c, c.rdi);
        c.rsp = subv(c, c.rsp, 0x20ull, 8);
        c.rax = ac_type_align_tail_661939(c, type_desc, kind);
        c.rsp = addv(c, c.rsp, 0x20ull, 8);
        c.rdi = pop64(c);
    }
    c.rsp += 8;
}

static void override_00645880(CPUContext& c) {
    // Complete PE 0x00645880..0x00645938 (3-chunk .pdata-split TLS ring buffer).
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rcx = l32(0x047A8C38ull);
    push64(c, 0x0064588Full);
    ac_dispatch(c, 0x005D1DF0ull);
    const uint64_t frame_rsp = c.rsp;
    if (c.rax == 0ull) {
        c.r9 = l32(0x047A8C4Cull);
        c.rdx = 0x8ull;
        c.rcx = 0xC020ull;
        ac_dispatch(c, 0x006458A7ull);
        if (c.rsp != frame_rsp) return;
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rsp += 8;
}

static void override_00646050(CPUContext& c) {
    // Complete PE 0x00646050..0x00646158 (3-chunk .pdata-split init).
    s64(c.rsp + 0x10ull, c.rbp);
    s64(c.rsp + 0x18ull, c.rsi);
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    const uint8_t init_flag = l8(c.rcx);
    c.rsi = c.r9;
    c.rbp = c.r8;
    c.rdi = c.rcx;
    const uint64_t frame_rsp = c.rsp;
    if (init_flag == 0u) {
        ac_dispatch(c, 0x00646071ull);
        if (c.rsp != frame_rsp) return;
    }
    c.rbp = l64(c.rsp + 0x38ull);
    c.rsi = l64(c.rsp + 0x40ull);
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_0065D680(CPUContext& c) {
    // Complete PE 0x0065D680..0x0065D708 (3-chunk .pdata-split singleton init).
    const uint64_t entry_rsp = c.rsp;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    if (l64(0x047A8CB0ull) == 0ull) {
        c.rcx = 0x2ull;
        ac_dispatch(c, 0x0065D693ull);
        if (c.rsp != entry_rsp + 8ull) {
            c.rsp = addv(c, c.rsp, 0x28ull, 8);
            c.rsp += 8;
        }
        return;
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rsp += 8;
}

static void override_005D8D80(CPUContext& c) {
    // Complete PE 0x005D8D80..0x005DA3F5 (multi-chunk .pdata-split vsnprintf, Win64 va_list).
    const uint64_t dst = c.rcx;
    const uint64_t cap = c.rdx;
    uint64_t fmt = c.r8;
    uint64_t ap = c.r9;
    size_t total = 0;
    auto emit_ch = [&](char ch) {
        if (dst != 0ull && cap != 0ull && total + 1u < cap) {
            s8(dst + total, (uint8_t)ch);
        }
        ++total;
    };
    auto emit_buf = [&](const char* s, size_t n) {
        for (size_t i = 0; i < n; ++i) emit_ch(s[i]);
    };
    if (fmt != 0ull) {
        while (true) {
            uint8_t ch = l8(fmt++);
            if (ch == 0u) break;
            if (ch != '%') { emit_ch((char)ch); continue; }
            std::string spec = "%";
            // flags
            while (true) {
                uint8_t f = l8(fmt);
                if (f == '-' || f == '+' || f == ' ' || f == '#' || f == '0') {
                    spec.push_back((char)f); ++fmt;
                } else break;
            }
            // width
            if (l8(fmt) == '*') {
                int w = (int)(uint32_t)l64(ap); ap += 8ull;
                spec += std::to_string(w); ++fmt;
            } else {
                while (l8(fmt) >= '0' && l8(fmt) <= '9') spec.push_back((char)l8(fmt++));
            }
            // precision
            if (l8(fmt) == '.') {
                spec.push_back('.'); ++fmt;
                if (l8(fmt) == '*') {
                    int p = (int)(uint32_t)l64(ap); ap += 8ull;
                    spec += std::to_string(p); ++fmt;
                } else {
                    while (l8(fmt) >= '0' && l8(fmt) <= '9') spec.push_back((char)l8(fmt++));
                }
            }
            // length modifier
            int len_mod = 0; // 0=int, -1=h, -2=hh, 1=l, 2=ll/64
            if (l8(fmt) == 'h') {
                ++fmt;
                if (l8(fmt) == 'h') { ++fmt; len_mod = -2; } else len_mod = -1;
            } else if (l8(fmt) == 'l') {
                ++fmt;
                if (l8(fmt) == 'l') { ++fmt; len_mod = 2; } else len_mod = 1;
            } else if (l8(fmt) == 'z' || l8(fmt) == 't' || l8(fmt) == 'j') {
                ++fmt; len_mod = 2;
            } else if (l8(fmt) == 'I') {
                ++fmt;
                if (l8(fmt) == '6' && l8(fmt + 1ull) == '4') { fmt += 2ull; len_mod = 2; }
                else if (l8(fmt) == '3' && l8(fmt + 1ull) == '2') { fmt += 2ull; len_mod = 0; }
                else { len_mod = 2; }
            }
            uint8_t conv = l8(fmt);
            if (conv == 0u) break;
            ++fmt;
            if (conv == '%') { emit_ch('%'); continue; }
            uint64_t raw = l64(ap);
            ap += 8ull;
            char tmp[256];
            switch (conv) {
                case 'd': case 'i': {
                    if (len_mod == 2) { spec += "ll"; spec.push_back((char)conv); }
                    else { spec.push_back((char)conv); }
                    int n = (len_mod == 2) ? snprintf(tmp, sizeof(tmp), spec.c_str(), (long long)raw)
                          : (len_mod == -2) ? snprintf(tmp, sizeof(tmp), spec.c_str(), (int)(int8_t)raw)
                          : (len_mod == -1) ? snprintf(tmp, sizeof(tmp), spec.c_str(), (int)(int16_t)raw)
                          : snprintf(tmp, sizeof(tmp), spec.c_str(), (int)(int32_t)raw);
                    if (n > 0) emit_buf(tmp, (size_t)std::min(n, (int)sizeof(tmp) - 1));
                    break;
                }
                case 'u': case 'x': case 'X': case 'o': {
                    if (len_mod == 2) { spec += "ll"; spec.push_back((char)conv); }
                    else { spec.push_back((char)conv); }
                    int n = (len_mod == 2) ? snprintf(tmp, sizeof(tmp), spec.c_str(), (unsigned long long)raw)
                          : (len_mod == -2) ? snprintf(tmp, sizeof(tmp), spec.c_str(), (unsigned)(uint8_t)raw)
                          : (len_mod == -1) ? snprintf(tmp, sizeof(tmp), spec.c_str(), (unsigned)(uint16_t)raw)
                          : snprintf(tmp, sizeof(tmp), spec.c_str(), (unsigned)(uint32_t)raw);
                    if (n > 0) emit_buf(tmp, (size_t)std::min(n, (int)sizeof(tmp) - 1));
                    break;
                }
                case 'p': {
                    spec.push_back('p');
                    int n = snprintf(tmp, sizeof(tmp), spec.c_str(), (void*)(uintptr_t)raw);
                    if (n > 0) emit_buf(tmp, (size_t)std::min(n, (int)sizeof(tmp) - 1));
                    break;
                }
                case 'c': {
                    spec.push_back('c');
                    int n = snprintf(tmp, sizeof(tmp), spec.c_str(), (int)(uint8_t)raw);
                    if (n > 0) emit_buf(tmp, (size_t)std::min(n, (int)sizeof(tmp) - 1));
                    break;
                }
                case 's': case 'S': {
                    spec.push_back('s');
                    std::string sbuf;
                    const char* sp = "(null)";
                    if (raw != 0ull) {
                        if (conv == 'S' || len_mod >= 1) {
                            for (size_t i = 0; i < 4096; ++i) {
                                uint16_t wc = l16(raw + i * 2ull);
                                if (wc == 0u) break;
                                sbuf.push_back(wc < 0x80u ? (char)wc : '?');
                            }
                            sp = sbuf.c_str();
                        } else {
                            sp = (const char*)xlate(raw);
                        }
                    }
                    int n = snprintf(nullptr, 0, spec.c_str(), sp);
                    if (n > 0) {
                        if (n < (int)sizeof(tmp)) {
                            snprintf(tmp, sizeof(tmp), spec.c_str(), sp);
                            emit_buf(tmp, (size_t)n);
                        } else {
                            std::string big((size_t)n + 1u, '\0');
                            snprintf(&big[0], big.size(), spec.c_str(), sp);
                            emit_buf(big.data(), (size_t)n);
                        }
                    }
                    break;
                }
                case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': case 'a': case 'A': {
                    double dv = 0.0;
                    memcpy(&dv, &raw, sizeof(dv));
                    spec.push_back((char)conv);
                    int n = snprintf(tmp, sizeof(tmp), spec.c_str(), dv);
                    if (n > 0) emit_buf(tmp, (size_t)std::min(n, (int)sizeof(tmp) - 1));
                    break;
                }
                case 'n': {
                    if (raw != 0ull) {
                        if (len_mod == 2) s64(raw, (uint64_t)total);
                        else s32(raw, (uint32_t)total);
                    }
                    break;
                }
                default:
                    emit_ch('%');
                    emit_ch((char)conv);
                    break;
            }
        }
    }
    if (dst != 0ull && cap != 0ull) {
        const uint64_t term = (total < cap - 1ull) ? total : (cap - 1ull);
        s8(dst + term, 0u);
    }
    c.rax = (uint32_t)total;
    c.rsp += 8;
}

static void helper_sparsehash_find_val(
    CPUContext& c, uint64_t tbl_off, uint64_t cnt_off, uint64_t del_off, uint32_t elem_shift,
    uint64_t val_off, bool key_is64, bool val_is64, bool has_out,
    uint64_t find_rva, uint64_t iter_rva, uint64_t ret_find, uint64_t ret_iter) {
    // Replaces .pdata-split sparsehash::find / contains functions in part_017.cpp
    // (0xD857B0, 0xD85BC0, 0xD85FA0, 0xD86350) whose broken 5-line D8A* stubs clang -O1 inlined.
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t tbl = c.rcx;
    const uint64_t key = key_is64 ? c.rdx : (uint64_t)(uint32_t)c.rdx;
    const uint64_t out = c.r8;
    bool found = false;
    uint64_t val = 0ull;
    if (l64(tbl + cnt_off) != l64(tbl + 0x08ull)) {
        // Reserve [sp+0x00..0x1F] as MS x64 shadow space; locals live at [sp+0x20+].
        const uint64_t saved_rsp = c.rsp;
        c.rsp -= 0x60ull;
        const uint64_t sp = c.rsp;
        if (key_is64) s64(sp + 0x20ull, key);
        else s32(sp + 0x20ull, (uint32_t)key);
        c.rcx = tbl;
        c.rdx = sp + 0x28ull; // uint64_t bucket_idx
        c.r8  = sp + 0x20ull; // &key
        push64(c, ret_find);
        ac_dispatch(c, find_rva);
        const uint64_t bidx = l64(sp + 0x28ull);
        if (bidx != 0xFFFFFFFFFFFFFFFFull) {
            c.rcx = tbl + tbl_off;
            c.rdx = sp + 0x30ull; // iter[4]
            c.r8  = bidx;
            push64(c, ret_iter);
            ac_dispatch(c, iter_rva);
            const uint64_t grp_end = l64(tbl + tbl_off + 0x08ull);
            uint64_t grp = l64(sp + 0x40ull);
            uint64_t elem = l64(sp + 0x48ull);
            const bool has_del = (l8(tbl + 0x10ull) != 0u && l64(tbl + 0x08ull) != 0ull);
            const uint64_t del_key = has_del ? (key_is64 ? l64(tbl + del_off) : (uint64_t)l32(tbl + del_off)) : 0ull;
            const uint64_t elem_size = 1ull << elem_shift;
            while (grp != grp_end && elem != 0ull && has_del &&
                   ((key_is64 ? l64(elem) : (uint64_t)l32(elem)) == del_key)) {
                elem += elem_size;
                uint64_t data_end = l64(grp) + ((uint64_t)l16(grp + 0x0Eull) << elem_shift);
                while (elem == data_end) {
                    grp += 0x10ull;
                    if (grp == grp_end) break;
                    elem = l64(grp);
                    data_end = elem + ((uint64_t)l16(grp + 0x0Eull) << elem_shift);
                }
            }
            if (grp != grp_end && elem != 0ull) {
                if (has_out) {
                    val = val_is64 ? l64(elem + val_off) : (uint64_t)l32(elem + val_off);
                }
                found = true;
            }
        }
        c.rsp = saved_rsp;
    }
    if (has_out) {
        if (val_is64) s64(out, val);
        else s32(out, (uint32_t)val);
    }
    c.rax = found ? 1ull : 0ull;
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_00D857B0(CPUContext& c) {
    helper_sparsehash_find_val(c, 0x30ull, 0x50ull, 0x14ull, 2u, 0ull, false, false, false,
        0x00D89550ull, 0x00D8A2E0ull, 0x00D85989ull, 0x00D85A60ull);
}
static void override_00D85BC0(CPUContext& c) {
    helper_sparsehash_find_val(c, 0x40ull, 0x60ull, 0x18ull, 4u, 8ull, true, true, true,
        0x00D89DE0ull, 0x00D8A670ull, 0x00D85CE5ull, 0x00D85DDFull);
}
static void override_00D85FA0(CPUContext& c) {
    helper_sparsehash_find_val(c, 0x40ull, 0x60ull, 0x18ull, 4u, 8ull, false, true, true,
        0x00D89AE0ull, 0x00D8A540ull, 0x00D860ACull, 0x00D86195ull);
}
static void override_00D86350(CPUContext& c) {
    helper_sparsehash_find_val(c, 0x38ull, 0x58ull, 0x14ull, 3u, 4ull, false, false, true,
        0x00D897E0ull, 0x00D8A410ull, 0x00D86469ull, 0x00D86556ull);
}

static void helper_sparsehash_find_it(
    CPUContext& c, uint64_t tbl_off, uint64_t cnt_off, uint64_t del_off, uint32_t elem_shift,
    bool key_is64, uint64_t find_rva, uint64_t end_rva, uint64_t iter_rva,
    uint64_t ret_find, uint64_t ret_end, uint64_t ret_iter) {
    // Replaces 0xD89310 / 0xD893D0 / 0xD89490 in part_017.cpp, into which clang -O1
    // inlined the broken 5-line sub_00D8A410 / sub_00D8A540 / sub_00D8A670 stubs.
    const uint64_t saved_rbx = c.rbx, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t tbl = c.rcx;
    const uint64_t out = c.rdx;
    const uint64_t key_ptr = c.r8;
    const uint64_t saved_rsp = c.rsp;
    c.rsp -= 0x60ull;
    const uint64_t sp = c.rsp;
    uint64_t bidx = 0xFFFFFFFFFFFFFFFFull;
    if (l64(tbl + cnt_off) != l64(tbl + 0x08ull)) {
        c.rcx = tbl;
        c.rdx = sp + 0x20ull;
        c.r8  = key_ptr;
        push64(c, ret_find);
        ac_dispatch(c, find_rva);
        bidx = l64(sp + 0x20ull);
    }
    if (bidx == 0xFFFFFFFFFFFFFFFFull) {
        c.rcx = tbl;
        c.rdx = out;
        push64(c, ret_end);
        ac_dispatch(c, end_rva);
    } else {
        const uint64_t tbl_begin = l64(tbl + tbl_off);
        const uint64_t tbl_end   = l64(tbl + tbl_off + 0x08ull);
        c.rcx = tbl + tbl_off;
        c.rdx = sp + 0x20ull;
        c.r8  = bidx;
        push64(c, ret_iter);
        ac_dispatch(c, iter_rva);
        const uint64_t it_ptr = c.rax;
        const uint64_t grp_b = l64(it_ptr + 0x00ull);
        const uint64_t grp_e = l64(it_ptr + 0x08ull);
        uint64_t grp  = l64(it_ptr + 0x10ull);
        uint64_t elem = l64(it_ptr + 0x18ull);
        const uint64_t elem_size = 1ull << elem_shift;
        while ((grp_b != tbl_begin || grp_e != tbl_end || grp != tbl_end || (grp != grp_e && elem != 0ull)) &&
               l8(tbl + 0x10ull) != 0u &&
               l64(tbl + 0x08ull) != 0ull &&
               (key_is64 ? (l64(tbl + del_off) == l64(elem)) : (l32(tbl + del_off) == l32(elem)))) {
            elem += elem_size;
            uint64_t data_end = l64(grp) + ((uint64_t)l16(grp + 0x0Eull) << elem_shift);
            while (elem == data_end) {
                grp += 0x10ull;
                if (grp == grp_e) break;
                elem = l64(grp);
                data_end = elem + ((uint64_t)l16(grp + 0x0Eull) << elem_shift);
            }
        }
        s64(out + 0x00ull, tbl);
        s64(out + 0x08ull, grp_b);
        s64(out + 0x10ull, grp_e);
        s64(out + 0x18ull, grp);
        s64(out + 0x20ull, elem);
        s64(out + 0x28ull, tbl_begin);
        s64(out + 0x30ull, tbl_end);
        s64(out + 0x38ull, tbl_end);
        s64(out + 0x40ull, 0ull);
    }
    c.rsp = saved_rsp;
    c.rax = out;
    c.rbx = saved_rbx; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_00D89310(CPUContext& c) {
    helper_sparsehash_find_it(c, 0x38ull, 0x58ull, 0x14ull, 3u, false,
        0x00D897E0ull, 0x00D88900ull, 0x00D8A410ull,
        0x00D89334ull, 0x00D89347ull, 0x00D8938Dull);
}
static void override_00D893D0(CPUContext& c) {
    helper_sparsehash_find_it(c, 0x40ull, 0x60ull, 0x18ull, 4u, false,
        0x00D89AE0ull, 0x00D88990ull, 0x00D8A540ull,
        0x00D893F4ull, 0x00D89407ull, 0x00D89448ull);
}
static void override_00D89490(CPUContext& c) {
    helper_sparsehash_find_it(c, 0x40ull, 0x60ull, 0x18ull, 4u, true,
        0x00D89DE0ull, 0x00D88A20ull, 0x00D8A670ull,
        0x00D894B4ull, 0x00D894C7ull, 0x00D89508ull);
}

static void override_00D754F0(CPUContext& c) {
    // Complete PE 0x00D754F0..0x00D756CD (multi-chunk .pdata-split).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t mgr = c.rcx;
    const uint64_t entry = c.rdx;
    const uint64_t lock = mgr + 0x248ull;
    c.rcx = lock; push64(c, 0x00D75529ull); ac_dispatch(c, 0x005D45B0ull);
    s8(mgr, 0u);
    s32(entry + 0x84ull, l32(mgr + 0x148ull) - l32(mgr + 0xF0ull));
    const uint32_t k0 = l32(entry + 0x4Cull);
    push64(c, 0x00D75549ull); ac_dispatch(c, 0x00D999D0ull);
    c.rsp -= 0x30ull;
    s32(c.rsp + 0x20ull, k0);
    c.rcx = mgr + 0xE8ull;
    c.rdx = c.rsp + 0x20ull;
    push64(c, 0x00D75564ull); ac_dispatch(c, 0x00D74A00ull);
    c.rsp += 0x30ull;
    s64(c.rax, entry);
    const uint32_t cnt = l8(entry + 0x18ull);
    uint64_t item = l64(entry + 0x10ull);
    for (uint32_t i = 0; i < cnt; ++i) {
        c.rcx = lock; push64(c, 0x00D75608ull); ac_dispatch(c, 0x005D45B0ull);
        s8(mgr, 0u);
        const uint32_t ki = l32(item + 0x10ull);
        push64(c, 0x00D75614ull); ac_dispatch(c, 0x00D999D0ull);
        c.rsp -= 0x30ull;
        s32(c.rsp + 0x20ull, ki);
        c.rcx = mgr + 0x168ull;
        c.rdx = c.rsp + 0x20ull;
        push64(c, 0x00D7562Full); ac_dispatch(c, 0x00D74A00ull);
        c.rsp += 0x30ull;
        s64(c.rax, item);
        c.rcx = lock; push64(c, 0x00D7563Full); ac_dispatch(c, 0x005D7E80ull);
        item += 0x20ull;
    }
    c.rcx = lock; push64(c, 0x00D756C4ull); ac_dispatch(c, 0x005D7E80ull);
    c.rax = entry;
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_00D756D0(CPUContext& c) {
    // Complete PE 0x00D756D0..0x00D757F1 (multi-chunk .pdata-split).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r14 = c.r14;
    const uint64_t mgr = c.rcx;
    const uint64_t item = c.rdx;
    const uint8_t push_vec = (uint8_t)c.r8;
    const uint64_t lock = mgr + 0x248ull;
    c.rcx = lock; push64(c, 0x00D756FAull); ac_dispatch(c, 0x005D45B0ull);
    s8(mgr, 0u);
    if (push_vec != 0u) {
        const uint64_t vec = mgr + 0x158ull;
        const uint32_t cnt = l32(vec + 0x08ull) & 0x1FFFFFFFu;
        const uint32_t cap = l32(vec + 0x0Cull) & 0x1FFFFFFFu;
        if (cnt + 1u > cap) {
            push64(c, 0x00D75732ull); ac_dispatch(c, 0x00D999D0ull);
            uint32_t tag = (uint32_t)c.rax;
            const uint32_t cur_cap = l32(vec + 0x0Cull) & 0x1FFFFFFFu;
            uint32_t new_cap;
            if (cur_cap < 16u) {
                new_cap = cur_cap + 4u;
            } else {
                const float f = (float)(double)cur_cap * lf32(0x034CA3B0ull);
                new_cap = (uint32_t)(int64_t)f;
            }
            if (cur_cap < new_cap) {
                if (tag == 0u) {
                    push64(c, 0x00D7576Dull); ac_dispatch(c, 0x00D999D0ull);
                    tag = (uint32_t)c.rax;
                }
                c.rsp -= 0x30ull;
                s64(c.rsp + 0x20ull, 0ull);
                c.rcx = vec;
                c.rdx = new_cap;
                c.r8  = 8ull;
                c.r9  = tag;
                push64(c, 0x00D75789ull); ac_dispatch(c, 0x00D7F470ull);
                c.rsp += 0x30ull;
            }
        }
        const uint32_t raw_cnt = l32(vec + 0x08ull);
        const uint32_t idx = raw_cnt & 0x1FFFFFFFu;
        s64(l64(vec) + ((uint64_t)idx << 3), item);
        s32(vec + 0x08ull, (((raw_cnt + 1u) ^ raw_cnt) & 0x1FFFFFFFu) ^ raw_cnt);
    }
    const uint32_t key = l32(item + 0x10ull);
    push64(c, 0x00D757B9ull); ac_dispatch(c, 0x00D999D0ull);
    c.rsp -= 0x30ull;
    s32(c.rsp + 0x20ull, key);
    c.rcx = mgr + 0x168ull;
    c.rdx = c.rsp + 0x20ull;
    push64(c, 0x00D757CEull); ac_dispatch(c, 0x00D74A00ull);
    c.rsp += 0x30ull;
    s64(c.rax, item);
    c.rcx = lock; push64(c, 0x00D757E8ull); ac_dispatch(c, 0x005D7E80ull);
    c.rax = item;
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r14 = saved_r14;
    c.rsp += 8;
}

static void override_00637AD0(CPUContext& c) {
    // Complete PE 0x00637AD0..0x00637B98 (3-chunk .pdata-split Scimitar pool realloc).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t pool = c.rcx;
    const uint64_t freelist = c.rdx;
    const uint64_t old_ptr = c.r8;
    const uint64_t align = c.r9;
    const uint64_t new_size = l64(c.rsp + 0x28ull);
    uint64_t result = 0ull;
    if (new_size < 0xFFFFFFFFFFFFFF80ull) {
        const uint64_t block_size = l64(old_ptr - 8ull) & 0xFFFFFFFFFFFFFFFCull;
        if (align != 0ull && (old_ptr % align) == 0ull) {
            c.rcx = pool;
            c.rdx = freelist;
            c.r8  = old_ptr;
            c.r9  = new_size;
            push64(c, 0x00637B26ull);
            ac_dispatch(c, 0x006376E0ull);
            result = c.rax;
        }
        if (result == 0ull) {
            c.rcx = pool;
            c.rdx = freelist;
            c.r8  = align;
            c.r9  = new_size;
            push64(c, 0x00637B3Cull);
            ac_dispatch(c, 0x00637830ull);
            result = c.rax;
            if (result != 0ull) {
                uint64_t hdr = 8ull;
                if ((l8(old_ptr - 8ull) & 1u) == 0u && (l8(old_ptr - 0x10ull) & 1u) != 0u) {
                    hdr = 0x10ull;
                }
                const uint64_t usable = block_size - hdr;
                const uint64_t copy_len = (usable < new_size) ? usable : new_size;
                std::memcpy((void*)xlate(result), (const void*)xlate(old_ptr), (size_t)copy_len);
                c.rcx = pool;
                c.rdx = old_ptr;
                push64(c, 0x00637B7Dull);
                ac_dispatch(c, 0x0062C110ull);
            }
        }
    }
    c.rax = result;
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi;
    c.rdi = saved_rdi; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static uint64_t ac_f32_to_u64_exact(float v) {
    const float two63 = lf32(0x034CB860ull);
    if (v >= two63) {
        float sub = v - two63;
        uint64_t base = (sub < two63) ? 0x8000000000000000ull : 0ull;
        return (uint64_t)(int64_t)sub + base;
    }
    return (uint64_t)(int64_t)v;
}

static void override_0152AC30(CPUContext& c) {
    // Complete PE 0x0152AC30..0x0152ADE2 (NO_PDATA sparsehash::swap).
    const uint64_t a = c.rcx;
    const uint64_t b = c.rdx;
    auto swap_u8  = [](uint64_t p, uint64_t q) { uint8_t  t = l8(p);  s8(p, l8(q));   s8(q, t); };
    auto swap_u32 = [](uint64_t p, uint64_t q) { uint32_t t = l32(p); s32(p, l32(q)); s32(q, t); };
    auto swap_u64 = [](uint64_t p, uint64_t q) { uint64_t t = l64(p); s64(p, l64(q)); s64(q, t); };
    swap_u8(a + 0x00ull, b + 0x00ull);
    swap_u64(a + 0x08ull, b + 0x08ull);
    swap_u8(a + 0x10ull, b + 0x10ull);
    swap_u32(a + 0x28ull, b + 0x28ull);
    swap_u32(a + 0x2Cull, b + 0x2Cull);
    swap_u64(a + 0x18ull, b + 0x18ull);
    swap_u64(a + 0x20ull, b + 0x20ull);
    if (a != b) {
        swap_u64(a + 0x40ull, b + 0x40ull);
        swap_u64(a + 0x48ull, b + 0x48ull);
        swap_u64(a + 0x50ull, b + 0x50ull);
    }
    swap_u64(a + 0x58ull, b + 0x58ull);
    swap_u64(a + 0x60ull, b + 0x60ull);
    auto reset_thresh = [](uint64_t t) {
        const uint64_t n = l64(t + 0x58ull);
        float f = (float)(int64_t)n;
        if ((int64_t)n < 0) f += lf32(0x034CA42Cull);
        s64(t + 0x38ull, ac_f32_to_u64_exact(f * lf32(t + 0x28ull)));
        s64(t + 0x30ull, ac_f32_to_u64_exact(f * lf32(t + 0x2Cull)));
        s8(t + 0x68ull, 0u);
    };
    reset_thresh(a);
    reset_thresh(b);
    c.rsp += 8;
}

static void override_00672EA0(CPUContext& c) {
    // Complete PE 0x00672EA0..0x00673058 (NO_PDATA sparsetable/sparsehash swap).
    const uint64_t a = c.rcx;
    const uint64_t b = c.rdx;
    auto swap_u8  = [](uint64_t p, uint64_t q) { uint8_t  t = l8(p);  s8(p, l8(q));   s8(q, t); };
    auto swap_u32 = [](uint64_t p, uint64_t q) { uint32_t t = l32(p); s32(p, l32(q)); s32(q, t); };
    auto swap_u64 = [](uint64_t p, uint64_t q) { uint64_t t = l64(p); s64(p, l64(q)); s64(q, t); };
    swap_u8(a + 0x20ull, b + 0x20ull);
    swap_u64(a + 0x30ull, b + 0x30ull);
    swap_u8(a + 0x60ull, b + 0x60ull);
    swap_u8(a + 0x61ull, b + 0x61ull);
    swap_u8(a + 0x63ull, b + 0x63ull);
    swap_u32(a + 0x58ull, b + 0x58ull);
    swap_u32(a + 0x5Cull, b + 0x5Cull);
    swap_u64(a + 0x00ull, b + 0x00ull);
    swap_u64(a + 0x08ull, b + 0x08ull);
    swap_u64(a + 0x10ull, b + 0x10ull);
    swap_u64(a + 0x18ull, b + 0x18ull);
    swap_u64(a + 0x28ull, b + 0x28ull);
    swap_u64(a + 0x48ull, b + 0x48ull);
    swap_u64(a + 0x50ull, b + 0x50ull);
    auto reset_thresh = [](uint64_t t) {
        const uint64_t n = l64(t + 0x48ull);
        float f = (float)(int64_t)n;
        if ((int64_t)n < 0) f += lf32(0x034CA42Cull);
        s64(t + 0x40ull, ac_f32_to_u64_exact(f * lf32(t + 0x58ull)));
        s64(t + 0x38ull, ac_f32_to_u64_exact(f * lf32(t + 0x5Cull)));
        s8(t + 0x62ull, 0u);
    };
    reset_thresh(a);
    reset_thresh(b);
    c.rsp += 8;
}

static void override_00667C70(CPUContext& c) {
    // Complete PE 0x00667C70..0x00667DB8 (3-chunk .pdata-split dense_hash_map::erase;
    // generated sub_00667C9F dropped fallthrough to sub_00667D80, leaking 0x38B + skipping erase).
    const uint64_t tbl = c.rcx;
    const uint32_t key = (uint32_t)c.rdx;
    const uint64_t num_elems = l64(tbl + 0x50ull);
    const uint64_t num_del = l64(tbl + 0x30ull);
    const uint64_t cap = l64(tbl + 0x48ull);
    const uint64_t buckets = l64(tbl + 0x28ull);
    uint8_t erased = 0u;
    if (num_elems != num_del) {
        if (cap == 0ull || buckets == 0ull) {
            c.rax &= ~0xFFull;
            c.rsp += 8;
            return;
        }
        const uint32_t h_in = (key ^ 0xDEADBEEFu) & 0x7FFFFFFFu;
        const uint32_t q = h_in / 0x1F31Du;
        const uint32_t r = h_in % 0x1F31Du;
        int32_t h = (int32_t)(r * 0x41A7u - q * 0xB14u);
        if (h < 0) h += 0x7FFFFFFF;
        const uint64_t mask = cap - 1ull;
        uint64_t idx = (uint64_t)(int64_t)h & mask;
        const uint32_t empty_key = l32(tbl + 0x10ull);
        const uint8_t use_del = l8(tbl + 0x60ull);
        const uint32_t del_key = l32(tbl);
        const uint64_t end_slot = buckets + (cap << 4);
        uint64_t found_slot = end_slot;
        uint64_t probe = 0ull;
        for (uint64_t steps = 0ull; steps <= cap; ++steps) {
            const uint64_t slot = buckets + (idx << 4);
            const uint32_t sk = l32(slot);
            if (sk == empty_key) break;
            if (sk == key && !(use_del != 0u && num_del > 0ull && sk == del_key)) {
                found_slot = slot;
                break;
            }
            ++probe;
            idx = (idx + probe) & mask;
        }
        if (found_slot != end_slot) {
            if (found_slot != 0ull) {
                s64(found_slot + 0ull, l64(tbl + 0ull));
                s64(found_slot + 8ull, l64(tbl + 8ull));
            }
            s64(tbl + 0x30ull, num_del + 1ull);
            s8(tbl + 0x62ull, 1u);
            erased = 1u;
        }
    }
    c.rax = (c.rax & ~0xFFull) | erased;
    c.rsp += 8;
}

static void override_00659C10(CPUContext& c) {
    // Complete PE 0x00659C10..0x00659CD1 (3-chunk .pdata-split dense_hash_map copy;
    // generated sub_00659C10 dropped fallthrough to sub_00659C3A/sub_00659CC7, leaking 0x68B).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t src_tbl = c.rcx;
    const uint64_t dst_tbl = c.rdx;
    c.rsp = subv(c, c.rsp, 0x78ull, 8);
    const uint64_t it_slot = c.rsp + 0x20ull;
    const uint64_t key_slot = c.rsp + 0x70ull;
    c.rcx = src_tbl;
    c.rdx = it_slot;
    push64(c, 0x00659C27ull);
    ac_dispatch(c, 0x0065F440ull);
    const uint64_t tbl_ptr = l64(it_slot + 0x00ull);
    uint64_t cur = l64(it_slot + 0x08ull);
    const uint64_t end_a = l64(it_slot + 0x10ull);
    const uint64_t end_b = l64(it_slot + 0x20ull);
    while (cur != end_b) {
        const uint32_t k = l32(cur);
        const uint64_t v = l64(cur + 8ull);
        s32(key_slot, k);
        c.rcx = dst_tbl;
        c.rdx = key_slot;
        push64(c, 0x00659C7Dull);
        ac_dispatch(c, 0x00658150ull);
        s64(c.rax, v);
        cur += 0x10ull;
        while (cur != end_a) {
            const uint32_t nk = l32(cur);
            const bool is_empty = (l32(tbl_ptr + 0x10ull) == nk);
            const bool is_del = (l8(tbl_ptr + 0x60ull) != 0u && l64(tbl_ptr + 0x30ull) > 0ull && l32(tbl_ptr) == nk);
            if (!is_empty && !is_del) break;
            cur += 0x10ull;
        }
    }
    c.rsp = addv(c, c.rsp, 0x78ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi;
    c.rdi = saved_rdi; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_00645C80(CPUContext& c) {
    // Complete PE 0x00645C80..0x00645D70 (3-chunk .pdata-split type-flag propagation).
    const uint64_t self = c.rcx;
    const uint32_t id = l32(self + 0x84ull);
    if (id != 0u) {
        const uint64_t saved_rbx = c.rbx, saved_rdi = c.rdi;
        c.rsp = subv(c, c.rsp, 0x28ull, 8);
        const uint64_t id_slot = c.rsp + 0x20ull;
        s32(id_slot, id);
        c.rcx = 0x03BF1B80ull;
        c.rdx = id_slot;
        push64(c, 0x00645CB1ull);
        ac_dispatch(c, 0x00660AD0ull);
        const uint64_t parent = c.rax;
        if (parent != 0ull) {
            c.rcx = parent;
            push64(c, 0x00645CBCull);
            ac_dispatch(c, 0x00645C80ull);
        }
        s64(self + 0x70ull, parent);
        if (parent != 0ull) {
            const uint32_t pf = l32(parent + 0x88ull);
            uint32_t sf = l32(self + 0x88ull);
            if ((pf & 0x1u) != 0u && ((sf >> 8) & 1u) == 0u) { sf |= 0x1u; s32(self + 0x88ull, sf); }
            if ((pf & 0x2u) != 0u) { sf |= 0x2u; s32(self + 0x88ull, sf); s32(self + 0x94ull, l32(parent + 0x94ull)); }
            if ((pf & 0x1000u) != 0u) { sf |= 0x1000u; s32(self + 0x88ull, sf); }
            if ((pf & 0x2000u) != 0u) { sf |= 0x2000u; s32(self + 0x88ull, sf); }
            if ((sf & 0x8800u) != 0u) { sf |= 0x8u; s32(self + 0x88ull, sf); }
            if ((pf & 0x80000u) != 0u) { sf |= 0x80000u; s32(self + 0x88ull, sf); }
        }
        c.rsp = addv(c, c.rsp, 0x28ull, 8);
        c.rbx = saved_rbx;
        c.rdi = saved_rdi;
    }
    c.rsp += 8;
}

static uint64_t ac_dense16_find(uint64_t tbl, uint64_t k0, uint64_t k1, uint64_t& out_end) {
    const uint64_t num_del = l64(tbl + 0x40ull);
    const uint64_t num_elems = l64(tbl + 0x60ull);
    const uint64_t cap = l64(tbl + 0x58ull);
    const uint64_t buckets = l64(tbl + 0x38ull);
    out_end = buckets + cap * 24ull;
    if (num_elems == num_del || cap == 0ull || buckets == 0ull) return out_end;
    uint64_t h = 0x811C9DC5ull;
    h = (h * 0x1000193ull) ^ k0;
    h = (h * 0x1000193ull) ^ k1;
    const uint32_t h_in = (uint32_t)h & 0x7FFFFFFFu;
    const uint32_t q = h_in / 0x1F31Du;
    const uint32_t r = h_in % 0x1F31Du;
    int32_t mh = (int32_t)(r * 0x41A7u - q * 0xB14u);
    if (mh < 0) mh += 0x7FFFFFFF;
    const uint64_t mask = cap - 1ull;
    uint64_t idx = (uint64_t)(int64_t)mh & mask;
    const uint64_t empty0 = l64(tbl + 0x18ull), empty1 = l64(tbl + 0x20ull);
    const uint64_t del0 = l64(tbl + 0x00ull), del1 = l64(tbl + 0x08ull);
    const uint8_t use_del = l8(tbl + 0x70ull);
    uint64_t probe = 0ull;
    for (uint64_t steps = 0ull; steps <= cap; ++steps) {
        const uint64_t s = buckets + idx * 24ull;
        const uint64_t s0 = l64(s), s1 = l64(s + 8ull);
        if (s0 == empty0 && s1 == empty1) return out_end;
        if (!(use_del != 0u && num_del > 0ull && s0 == del0 && s1 == del1) && s0 == k0 && s1 == k1) {
            return s;
        }
        ++probe;
        idx = (idx + probe) & mask;
    }
    return out_end;
}

static void helper_freelist_reset(CPUContext& c, uint64_t fl, uint64_t data, uint32_t stride) {
    if (data == 0ull) return;
    const uint64_t saved_rbx = c.rbx, saved_rsi = c.rsi, saved_rdi = c.rdi;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rcx = fl;
    c.rdx = 1u;
    push64(c, 0x0063CB03ull);
    ac_dispatch(c, 0x0071EBD0ull);
    s64(c.rax, data);
    s32(fl + 0x10ull, 0u);
    const uint32_t cap = l32(fl + 0x14ull);
    uint64_t p = data;
    uint32_t idx = 1u;
    while (idx != cap) {
        s32(p, idx);
        ++idx;
        p += stride;
    }
    s32(p, 0xFFFFFFFFu);
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = saved_rbx; c.rsi = saved_rsi; c.rdi = saved_rdi;
}

static void helper_freelist_init(CPUContext& c, uint64_t fl, uint32_t cap, uint64_t data, uint32_t stride) {
    s64(fl, 0ull);
    s64(fl + 0x8ull, 0x2C00000000000000ull);
    s32(fl + 0x10ull, 0xFFFFFFFFu);
    s32(fl + 0x14ull, cap);
    s8(fl + 0x18ull, data != 0ull ? 1u : 0u);
    if (data != 0ull) helper_freelist_reset(c, fl, data, stride);
}

static void override_0063CAB0(CPUContext& c) {
    const uint64_t fl = c.rcx;
    helper_freelist_init(c, fl, (uint32_t)c.rdx, c.r8, 0x10u);
    c.rax = fl;
    c.rsp += 8;
}

static void override_0063CB50(CPUContext& c) {
    const uint64_t fl = c.rcx;
    helper_freelist_init(c, fl, (uint32_t)c.rdx, c.r8, 0x40u);
    c.rax = fl;
    c.rsp += 8;
}

static void override_0064B760(CPUContext& c) {
    helper_freelist_reset(c, c.rcx, c.rdx, 0x100u);
    c.rsp += 8;
}

static void override_0064B7E0(CPUContext& c) {
    helper_freelist_reset(c, c.rcx, c.rdx, 0x400u);
    c.rsp += 8;
}

static void ac_641960_body(CPUContext& c, uint64_t vec, int32_t new_cap) {
    // Complete PE 0x00641960..0x00641A49 (3-chunk .pdata-split typed array resize).
    if (new_cap == 0) {
        s32(vec + 0x14ull, 0u);
        s64(vec, 0ull);
        return;
    }
    if (new_cap < 0) return;
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi, saved_r14 = c.r14, saved_r15 = c.r15;
    c.rsp = subv(c, c.rsp, 0x48ull, 8);
    const uint64_t tag = c.rsp + 0x38ull;
    const uint64_t old_ptr = l64(vec);
    const uint32_t old_cap = l32(vec + 0x14ull);
    s64(tag, 0ull);
    s8(tag + 1ull, 0x50u);
    s32(tag + 4ull, 0x08000008u);
    c.rcx = tag;
    push64(c, 0x006419BDull);
    ac_dispatch(c, 0x00661A10ull);
    const uint32_t bytes = (uint32_t)c.rax * (uint32_t)new_cap;
    uint64_t new_ptr = 0ull;
    if (old_ptr == 0ull) {
        c.rcx = bytes;
        c.rdx = 8u;
        c.r8 = 1u;
        c.r9 = l32(0x047A8C4Cull);
        push64(c, 0x006419DAull);
        ac_dispatch(c, 0x0081FFB0ull);
        new_ptr = c.rax;
    } else {
        c.rcx = old_ptr;
        c.rdx = bytes;
        c.r8 = 8u;
        push64(c, 0x006419EFull);
        ac_dispatch(c, 0x00820160ull);
        new_ptr = c.rax;
        if (old_ptr != new_ptr && l32(0x03BF1180ull) != 0x789ABCDEu) {
            s64(c.rsp + 0x20ull, tag);
            s8(c.rsp + 0x28ull, 0u);
            c.rcx = 0x03BF1180ull;
            c.rdx = old_ptr;
            c.r8 = new_ptr;
            c.r9 = old_cap;
            push64(c, 0x00641A27ull);
            ac_dispatch(c, 0x0064ADA0ull);
        }
    }
    s64(vec, new_ptr);
    s32(vec + 0x14ull, new_ptr != 0ull ? (uint32_t)new_cap : 0u);
    c.rsp = addv(c, c.rsp, 0x48ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi;
    c.rdi = saved_rdi; c.r14 = saved_r14; c.r15 = saved_r15;
}

static void override_00641960(CPUContext& c) {
    ac_641960_body(c, c.rcx, (int32_t)c.rdx);
    c.rsp += 8;
}

static void override_0063D7C0(CPUContext& c) {
    // Complete PE 0x0063D7C0..0x0063D8BA (fixes inlined 63CAB0/63CB50/64B760/64B7E0).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rdi = c.rdi;
    const uint64_t self = c.rcx;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    helper_freelist_init(c, self + 0x100ull, 0x10u, self, 0x10u);
    c.rcx = self + 0x120ull; push64(c, 0x0063D7F2ull); ac_dispatch(c, 0x005CEE80ull);
    helper_freelist_init(c, self + 0x550ull, 0x10u, self + 0x150ull, 0x40u);
    c.rcx = self + 0x570ull; push64(c, 0x0063D816ull); ac_dispatch(c, 0x005CEE80ull);
    helper_freelist_init(c, self + 0x5A0ull + 0x800ull, 8u, self + 0x5A0ull, 0x100u);
    c.rcx = self + 0x5A0ull + 0x820ull; push64(c, 0x0063D864ull); ac_dispatch(c, 0x005CEE80ull);
    helper_freelist_init(c, self + 0xDF0ull + 0x800ull, 2u, self + 0xDF0ull, 0x400u);
    c.rcx = self + 0xDF0ull + 0x820ull; push64(c, 0x0063D8A8ull); ac_dispatch(c, 0x005CEE80ull);
    c.rax = self;
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_0063D8E0(CPUContext& c) {
    // Complete PE 0x0063D8E0..0x0063DA94 (fixes inlined 641960).
    const uint64_t saved_rbx = c.rbx, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t self = c.rcx;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    s32(self, 0u);
    const uint64_t vtbl = 0x034D9000ull;
    uint64_t a = self + 8ull;
    s64(a, vtbl); s64(a + 8ull, a); s64(a + 0x10ull, a); s64(a + 0x18ull, 0ull);
    s32(self + 0x28ull, 0u);
    uint64_t b = self + 0x30ull;
    s64(b, vtbl); s64(b + 8ull, b); s64(b + 0x10ull, b); s64(b + 0x18ull, 0ull);
    s64(self + 0x50ull, 0x034D9068ull);
    for (uint64_t off = 0x58ull; off < 0x80ull; off += 8ull) s64(self + off, 0ull);
    s64(self + 0x80ull, 0x034D9078ull);
    for (uint64_t off = 0x88ull; off < 0xC8ull; off += 8ull) s64(self + off, 0ull);
    c.rcx = self + 0xC8ull; push64(c, 0x0063D9D2ull); ac_dispatch(c, 0x005CEE80ull);
    s64(self + 0xF0ull, 0ull);
    s32(self + 0xF8ull, 0u);
    const uint64_t arr = self + 0x100ull;
    s64(arr, 0ull); s64(arr + 8ull, 0ull); s64(arr + 0x10ull, 0ull);
    c.rcx = self + 0x118ull; push64(c, 0x0063D9FDull); ac_dispatch(c, 0x005CEE80ull);
    s64(self + 0x140ull, 0ull);
    s64(self + 0x148ull, 0x2C00000000000000ull);
    c.rcx = self + 0x150ull; push64(c, 0x0063DA21ull); ac_dispatch(c, 0x0063C8F0ull);
    s64(self + 0x1C8ull, 0x034D9068ull);
    for (uint64_t off = 0x1D0ull; off < 0x1F8ull; off += 8ull) s64(self + off, 0ull);
    s64(arr + 0xCull, 0ull);
    s32(arr + 0x8ull, 0u);
    if (l32(arr + 0x14ull) != 0x4000u) {
        const uint64_t oldp = l64(arr);
        if (oldp != 0ull) {
            c.rcx = oldp; push64(c, 0x0063DA6Full); ac_dispatch(c, 0x00820020ull);
        }
        s64(arr, 0ull);
        s32(arr + 0x14ull, 0u);
        ac_641960_body(c, arr, 0x4000);
    }
    c.rax = self;
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = saved_rbx; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_02E1B3A0(CPUContext& c) {
    // Complete PE 0x02E1B3A0..0x02E1B4E7 (5-chunk .pdata-split CPU TSC freq calibration).
    if (l64(0x0528DCD8ull) == 0ull) {
        const uint64_t saved_rbx = c.rbx, saved_rsi = c.rsi, saved_rdi = c.rdi;
        c.rsp = subv(c, c.rsp, 0x38ull, 8);
        c.rcx = c.rsp + 0x20ull;
        push64(c, 0x02E1B435ull);
        ac_dispatch(c, l64(0x03492580ull)); // QueryPerformanceFrequency
        const uint64_t qpf = l64(c.rsp + 0x20ull);
        s64(0x0528DCD8ull, qpf != 0ull ? qpf : 1000000000ull);
        c.rsp = addv(c, c.rsp, 0x38ull, 8);
        c.rbx = saved_rbx; c.rsi = saved_rsi; c.rdi = saved_rdi;
    }
    c.rsp += 8;
}

static void override_00F2E7C0(CPUContext& c) {
    // Complete PE 0x00F2E7C0..0x00F2E879 (lifter dropped fallthrough after setting rdi=0,
    // leaking 0x40B and making caller sub_00F2AF00 return rdi+8 == 8).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t rsi = c.rcx;
    const uint64_t rbx = c.rdx;
    const uint8_t flags = (uint8_t)(c.r9 & 0xFFu);
    c.rsp = subv(c, c.rsp, 0x38ull, 8);
    if ((flags & 1u) != 0u) {
        const uint64_t p80 = rsi + 0x80ull;
        s64(rbx + 0x50ull, 0ull);
        s64(rbx + 0x58ull, p80);
        s64(rbx + 0x60ull, p80);
        s64(rbx + 0x68ull, 0ull);
    }
    if ((flags & 2u) != 0u) {
        const uint64_t p80 = rsi + 0x80ull;
        s32(c.rsp + 0x20ull, 0x8000u);
        c.rcx = rbx; c.rdx = p80; c.r8 = p80; c.r9 = p80;
        push64(c, 0x00F2E81Cull);
        ac_dispatch(c, 0x02D773D0ull);
        const uint64_t rbp_val = l64(rbx + 0x70ull);
        c.rcx = 0x38u; c.rdx = 8u; c.r8 = l64(0x047F3B80ull);
        push64(c, 0x00F2E834ull);
        ac_dispatch(c, 0x00897A90ull);
        c.rcx = 0x38u; c.rdx = 8u; c.r8 = c.rax;
        push64(c, 0x00F2E844ull);
        ac_dispatch(c, 0x00840310ull);
        uint64_t created = 0ull;
        if (c.rax != 0ull) {
            c.rcx = c.rax; c.rdx = (uint32_t)rbp_val;
            push64(c, 0x00F2E853ull);
            ac_dispatch(c, 0x00EFC270ull);
            created = c.rax;
        }
        s64(rbx + 0x68ull, rsi + 0x90ull);
        s64(rbx + 0x50ull, created);
    }
    c.rsp = addv(c, c.rsp, 0x38ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_02D82A90(CPUContext& c) {
    // Complete PE 0x02D82A90..0x02D82C03 (5-chunk .pdata-split list filter/order callback;
    // lifted sub_02D82A90 returned after push r15; sub rsp, 0x40, leaking 0x50B).
    const uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi;
    const uint64_t sv_rdi = c.rdi, sv_r14 = c.r14, sv_r15 = c.r15;
    const uint64_t r15 = c.rcx;
    uint64_t r14 = c.rdx;
    c.rsp = subv(c, c.rsp, 0x48ull, 8);
    s64(c.rsp + 0x20ull, 0ull);
    s32(c.rsp + 0x28ull, 0u);
    s32(c.rsp + 0x2Cull, 0x80000000u);
    uint64_t rbx = l64(r14);
    while (rbx != 0ull) {
        const uint64_t expected_rsp = c.rsp;
        c.rdx = expected_rsp + 0x50ull;
        c.rcx = rbx;
        push64(c, 0x02D82ADDull); ac_dispatch(c, 0x02D829D0ull);
        if (l32(c.rax) != 1u) {
            r14 = rbx + 0x20ull;
            rbx = l64(rbx + 0x20ull);
        } else {
            uint32_t cap = l32(c.rsp + 0x2Cull) & 0x3FFFFFFFu;
            uint32_t cnt = l32(c.rsp + 0x28ull);
            if (cnt == cap) {
                c.r8 = 8u;
                c.rdx = c.rsp + 0x20ull;
                c.rcx = 0x046FA588ull;
                push64(c, 0x02D82B14ull); ac_dispatch(c, 0x02D789F0ull);
                cnt = l32(c.rsp + 0x28ull);
            }
            const uint64_t arr = l64(c.rsp + 0x20ull);
            s64(arr + (uint64_t)(int64_t)(int32_t)cnt * 8ull, rbx);
            s32(c.rsp + 0x28ull, cnt + 1u);
            const uint64_t cur = l64(r14);
            rbx = l64(rbx + 0x20ull);
            s64(cur + 0x20ull, 0ull);
            s64(r14, rbx);
        }
    }
    while (l32(c.rsp + 0x28ull) != 0u) {
        const int32_t start = (int32_t)l32(c.rsp + 0x28ull) - 1;
        for (int32_t i = start; i >= 0; --i) {
            const uint64_t arr = l64(c.rsp + 0x20ull);
            const uint64_t rsi_n = l64(arr + (uint64_t)(int64_t)i * 8ull);
            c.rdx = c.rsp + 0x50ull;
            c.rcx = rsi_n;
            push64(c, 0x02D82B76ull); ac_dispatch(c, 0x02D829D0ull);
            if (l32(c.rax) != 1u) {
                s64(r14, rsi_n);
                r14 = rsi_n + 0x20ull;
                const int32_t cnt = (int32_t)l32(c.rsp + 0x28ull) - 1;
                s32(c.rsp + 0x28ull, (uint32_t)cnt);
                if (cnt != i) {
                    const uint64_t arr2 = l64(c.rsp + 0x20ull);
                    s64(arr2 + (uint64_t)(int64_t)i * 8ull,
                        l64(arr2 + (uint64_t)(int64_t)cnt * 8ull));
                }
            }
        }
    }
    const uint32_t r8d = l32(c.rsp + 0x2Cull);
    s32(r15, 0u);
    s32(c.rsp + 0x28ull, 0u);
    if ((int32_t)r8d >= 0) {
        const uint64_t alloc_obj = 0x046FA588ull;
        const uint64_t vt = l64(alloc_obj);
        c.rcx = alloc_obj;
        c.rdx = l64(c.rsp + 0x20ull);
        c.r8 = (uint64_t)((r8d & 0x3FFFFFFFu) << 3);
        push64(c, 0x02D82BFAull); ac_dispatch(c, l64(vt + 0x20ull));
    }
    c.rax = r15;
    c.rsp = addv(c, c.rsp, 0x48ull, 8);
    c.rbx = sv_rbx; c.rbp = sv_rbp; c.rsi = sv_rsi;
    c.rdi = sv_rdi; c.r14 = sv_r14; c.r15 = sv_r15;
    c.rsp += 8;
}

static void override_02D789F0(CPUContext& c) {
    // Complete PE 0x02D789F0..0x02D78A7E (3-chunk .pdata-split vector grow).
    const uint64_t sv_rbx = c.rbx, sv_rsi = c.rsi, sv_rdi = c.rdi;
    const uint64_t alloc = c.rcx;
    const uint64_t vec = c.rdx;
    const uint32_t elem_sz = (uint32_t)c.r8d;
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    const uint32_t old_cnt = l32(vec + 0x8ull);
    const uint32_t new_cnt = (old_cnt != 0u) ? (old_cnt + old_cnt) : 1u;
    s32(c.rsp + 0x40ull, new_cnt * elem_sz);
    const uint32_t cap_field = l32(vec + 0xCull);
    const uint64_t vt = l64(alloc);
    if ((int32_t)cap_field >= 0) {
        c.rcx = alloc;
        c.rdx = l64(vec);
        c.r8 = (uint64_t)((cap_field & 0x3FFFFFFFu) * elem_sz);
        c.r9 = c.rsp + 0x40ull;
        push64(c, 0x02D78A39ull); ac_dispatch(c, l64(vt + 0x28ull));
        s64(vec, c.rax);
    } else {
        c.rcx = alloc;
        c.rdx = c.rsp + 0x40ull;
        push64(c, 0x02D78A4Bull); ac_dispatch(c, l64(vt + 0x18ull));
        const uint64_t nbuf = c.rax;
        c.rcx = nbuf;
        c.rdx = l64(vec);
        c.r8 = (uint64_t)(int64_t)(int32_t)(l32(vec + 0x8ull) * elem_sz);
        push64(c, 0x02D78A62ull); ac_dispatch(c, 0x032484D0ull);
        s64(vec, nbuf);
    }
    const int32_t final_cap = (int32_t)l32(c.rsp + 0x40ull) / (int32_t)elem_sz;
    s32(vec + 0xCull, (uint32_t)final_cap);
    c.rsp = addv(c, c.rsp, 0x30ull, 8);
    c.rbx = sv_rbx; c.rsi = sv_rsi; c.rdi = sv_rdi;
    c.rsp += 8;
}

static void ac_singleton_lazy_init(CPUContext& c, uint32_t sz, uint32_t ctor_rva,
                                   uint64_t ret_tls, uint64_t ret_alloc,
                                   uint64_t ret_ctor, uint64_t ret_rel) {
    // Shared PE template for 3-chunk .pdata-split singleton lazy-init callbacks.
    const uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi;
    const uint64_t sv_rdi = c.rdi, sv_r14 = c.r14;
    const uint64_t out_err = c.rcx;
    const uint64_t slot_ptr = c.rdx;
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    if (l64(slot_ptr) == 0ull) {
        c.rcx = l32(0x0528BC38ull);
        push64(c, ret_tls); ac_dispatch(c, l64(0x03492660ull));
        const uint64_t tls = (c.rax != 0ull) ? c.rax : l64(0x0528BC30ull);
        const uint64_t alloc = l64(tls + 0x58ull);
        c.rcx = alloc;
        c.rdx = sz;
        push64(c, ret_alloc); ac_dispatch(c, l64(l64(alloc) + 8ull));
        uint64_t obj = 0ull;
        if (c.rax != 0ull) {
            if (ctor_rva == 0u) {
                s64(c.rax + 0x8ull, 0ull);
                s64(c.rax + 0x10ull, 0ull);
                s64(c.rax, 0x0384E170ull);
                s32(c.rax + 0x10ull, 0x1FFFFu);
                s64(c.rax + 0x18ull, 0ull);
                obj = c.rax;
            } else {
                c.rcx = c.rax; c.rdx = 0ull; c.r8 = 0ull;
                push64(c, ret_ctor); ac_dispatch(c, ctor_rva);
                obj = c.rax;
            }
        }
        const uint64_t old = l64(slot_ptr);
        if (obj != old) {
            if (old != 0ull) {
                c.rcx = old;
                push64(c, ret_rel); ac_dispatch(c, 0x02D783E0ull);
            }
            s64(slot_ptr, obj);
        }
    }
    s32(out_err, 0u);
    c.rax = out_err;
    c.rsp = addv(c, c.rsp, 0x30ull, 8);
    c.rbx = sv_rbx; c.rbp = sv_rbp; c.rsi = sv_rsi;
    c.rdi = sv_rdi; c.r14 = sv_r14;
    c.rsp += 8;
}

static void override_02E1C1D0(CPUContext& c) {
    ac_singleton_lazy_init(c, 0x20u, 0u, 0x02E1C1FCull, 0x02E1C216ull, 0ull, 0x02E1C257ull);
}
static void override_02DB42D0(CPUContext& c) {
    ac_singleton_lazy_init(c, 0x78u, 0x02DB3BC0u, 0x02DB42F7ull, 0x02DB4311ull, 0x02DB4323ull, 0x02DB433Cull);
}
static void override_02F83430(CPUContext& c) {
    ac_singleton_lazy_init(c, 0x9C0u, 0x02F831C0u, 0x02F83458ull, 0x02F83472ull, 0x02F8347Full, 0x02F83498ull);
}
static void override_0300DC20(CPUContext& c) {
    ac_singleton_lazy_init(c, 0x30u, 0x0300B370u, 0x0300DC48ull, 0x0300DC62ull, 0x0300DC6Full, 0x0300DC88ull);
}
static void override_03011A40(CPUContext& c) {
    ac_singleton_lazy_init(c, 0x38u, 0x030114A0u, 0x03011A68ull, 0x03011A82ull, 0x03011A8Full, 0x03011AA8ull);
}
static void override_034572C0(CPUContext& c) {
    ac_singleton_lazy_init(c, 0x28u, 0x03457180u, 0x034572E8ull, 0x03457302ull, 0x0345730Full, 0x03457328ull);
}
static void override_02F833B0(CPUContext& c) { override_02F83430(c); }
static void override_0300DBA0(CPUContext& c) { override_0300DC20(c); }
static void override_030119C0(CPUContext& c) { override_03011A40(c); }
static void override_03457240(CPUContext& c) { override_034572C0(c); }
// split201 batch: 10 exact 3-chunk .pdata-split singleton lazy-init callbacks + wrappers
static void override_00F66460(CPUContext& c) {
    ac_singleton_lazy_init(c, 0xF8u, 0x02DAD570u, 0x00F66487ull, 0x00F664A1ull, 0x00F664B0ull, 0x00F664C9ull);
}
static void override_02D78820(CPUContext& c) {
    ac_singleton_lazy_init(c, 0x50u, 0x02D788C0u, 0x02D78848ull, 0x02D78862ull, 0x02D7886Full, 0x02D78888ull);
}
static void override_02DCD2B0(CPUContext& c) {
    ac_singleton_lazy_init(c, 0xC8u, 0x02DCD360u, 0x02DCD2D8ull, 0x02DCD2F2ull, 0x02DCD2FFull, 0x02DCD318ull);
}
static void override_02DD01C0(CPUContext& c) {
    ac_singleton_lazy_init(c, 0x40u, 0x02DCFD60u, 0x02DD01E8ull, 0x02DD0202ull, 0x02DD020Full, 0x02DD0228ull);
}
static void override_02DF58B0(CPUContext& c) {
    ac_singleton_lazy_init(c, 0x50u, 0x02DF56C0u, 0x02DF58D8ull, 0x02DF58F2ull, 0x02DF58FFull, 0x02DF5918ull);
}
static void override_02E10F70(CPUContext& c) {
    ac_singleton_lazy_init(c, 0xB0u, 0x02E0F1A0u, 0x02E10F98ull, 0x02E10FB2ull, 0x02E10FBFull, 0x02E10FD8ull);
}
static void override_02E188B0(CPUContext& c) {
    ac_singleton_lazy_init(c, 0xD0u, 0x02E18040u, 0x02E188D8ull, 0x02E188F2ull, 0x02E188FFull, 0x02E18918ull);
}
static void override_02E1CE40(CPUContext& c) {
    ac_singleton_lazy_init(c, 0x28u, 0x02E1C960u, 0x02E1CE68ull, 0x02E1CE82ull, 0x02E1CE8Full, 0x02E1CEA8ull);
}
static void override_02E35730(CPUContext& c) {
    ac_singleton_lazy_init(c, 0xF8u, 0x02E327D0u, 0x02E35758ull, 0x02E35772ull, 0x02E3577Full, 0x02E35798ull);
}
static void override_02E64A10(CPUContext& c) {
    ac_singleton_lazy_init(c, 0x58u, 0x02E64600u, 0x02E64A38ull, 0x02E64A52ull, 0x02E64A5Full, 0x02E64A78ull);
}
static void override_00F66440(CPUContext& c) { override_00F66460(c); }
static void override_02D78700(CPUContext& c) { override_02D78820(c); }
static void override_02DCD230(CPUContext& c) { override_02DCD2B0(c); }
static void override_02DD00A0(CPUContext& c) { override_02DD01C0(c); }
static void override_02DF5830(CPUContext& c) { override_02DF58B0(c); }
static void override_02E10EF0(CPUContext& c) { override_02E10F70(c); }
static void override_02E18830(CPUContext& c) { override_02E188B0(c); }
static void override_02E1CD80(CPUContext& c) { override_02E1CE40(c); }
static void override_02E35400(CPUContext& c) { override_02E35730(c); }
static void override_02E64990(CPUContext& c) { override_02E64A10(c); }

static void override_02F93150(CPUContext& c) {
    // Complete PE 0x02F93150..0x02F932A6 (3-chunk .pdata-split hash-table rehash).
    const uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi, sv_rdi = c.rdi;
    const uint64_t sv_r12 = c.r12, sv_r13 = c.r13, sv_r14 = c.r14, sv_r15 = c.r15;
    const uint64_t tbl = c.rcx;
    const uint64_t out_err = c.rdx;
    const uint64_t alloc = c.r8;
    const int32_t req_cap = (int32_t)c.r9d;
    const int32_t old_cnt_raw = (int32_t)l32(tbl + 0x8ull);
    const int32_t old_cap = (int32_t)l32(tbl + 0xCull) + 1;
    const uint64_t old_buf = l64(tbl);
    const int32_t new_cap = (req_cap > 8) ? req_cap : 8;
    c.rsp = subv(c, c.rsp, 0x68ull, 8);
    const uint64_t vt = l64(alloc);
    c.rcx = alloc;
    c.rdx = (uint32_t)(new_cap << 4);
    push64(c, 0x02F931A2ull); ac_dispatch(c, l64(vt + 0x8ull));
    const uint64_t new_buf = c.rax;
    if (new_buf == 0ull) {
        s32(out_err, 1u);
        c.rax = out_err;
    } else {
        s64(tbl, new_buf);
        for (int32_t i = 0; i < new_cap; ++i) {
            s64(new_buf + (uint64_t)i * 16ull, 0xFFFFFFFFFFFFFFFFull);
        }
        s32(tbl + 0x8ull, 0u);
        s32(tbl + 0xCull, (uint32_t)(new_cap - 1));
        for (int32_t i = 0; i < old_cap; ++i) {
            const uint64_t src = old_buf + (uint64_t)i * 16ull;
            if (l64(src) != 0xFFFFFFFFFFFFFFFFull) {
                c.rcx = tbl;
                c.rdx = alloc;
                c.r8 = src;
                c.r9 = c.rsp + 0x20ull;
                push64(c, 0x02F93235ull); ac_dispatch(c, 0x02F92F10ull);
                const uint64_t dst = l64(tbl) + ((uint64_t)(int64_t)(int32_t)c.eax << 4);
                s64(dst, l64(src));
                s64(dst + 8ull, l64(src + 8ull));
            }
        }
        if (old_cnt_raw >= 0) {
            const uint64_t vt2 = l64(alloc);
            c.rcx = alloc;
            c.rdx = old_buf;
            c.r8 = (uint32_t)(old_cap << 4);
            push64(c, 0x02F9328Eull); ac_dispatch(c, l64(vt2 + 0x10ull));
        }
        s32(out_err, 0u);
        c.rax = out_err;
    }
    c.rsp = addv(c, c.rsp, 0x68ull, 8);
    c.rbx = sv_rbx; c.rbp = sv_rbp; c.rsi = sv_rsi; c.rdi = sv_rdi;
    c.r12 = sv_r12; c.r13 = sv_r13; c.r14 = sv_r14; c.r15 = sv_r15;
    c.rsp += 8;
}

static void override_02DF7DE0(CPUContext& c) {
    // Complete PE 0x02DF7DE0..0x02DF7E74 (3-chunk .pdata-split singleton lazy-init gated by 0x02DCBD10).
    const uint64_t sv_rbx = c.rbx, sv_rsi = c.rsi, sv_rdi = c.rdi;
    const uint64_t out_err = c.rcx;
    const uint64_t slot_ptr = c.rdx;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    push64(c, 0x02DF7DF5ull); ac_dispatch(c, 0x02DCBD10ull);
    if (c.rax == 0ull) {
        s32(out_err, 1u);
        c.rax = out_err;
    } else {
        c.rcx = l32(0x0528BC38ull);
        push64(c, 0x02DF7E0Bull); ac_dispatch(c, l64(0x03492660ull));
        const uint64_t tls = (c.rax != 0ull) ? c.rax : l64(0x0528BC30ull);
        const uint64_t alloc = l64(tls + 0x58ull);
        c.rcx = alloc; c.rdx = 0x50u;
        push64(c, 0x02DF7E25ull); ac_dispatch(c, l64(l64(alloc) + 8ull));
        uint64_t obj = 0ull;
        if (c.rax != 0ull) {
            c.rcx = c.rax;
            push64(c, 0x02DF7E32ull); ac_dispatch(c, 0x02DF7470ull);
            obj = c.rax;
        }
        const uint64_t old = l64(slot_ptr);
        if (old != 0ull) {
            c.rcx = old;
            push64(c, 0x02DF7E46ull); ac_dispatch(c, 0x02D783E0ull);
        }
        s64(slot_ptr, obj);
        s32(out_err, 0u);
        c.rax = out_err;
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = sv_rbx; c.rsi = sv_rsi; c.rdi = sv_rdi;
    c.rsp += 8;
}

static void ac_split_factory_wrap(CPUContext& c, uint32_t sz, uint32_t ctor_rva,
                                  uint64_t ret_tls, uint64_t ret_alloc,
                                  uint64_t ret_ctor, uint64_t ret_rel) {
    // Shared PE template for 0x02E1C0D0 and 0x02E1C150 (2-chunk .pdata-split factory wrappers).
    const uint64_t sv_rbx = c.rbx, sv_rdi = c.rdi;
    const uint64_t in_obj = c.rdx;
    const uint8_t flag = (uint8_t)(c.r8 & 0xFFu);
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    if (in_obj == 0ull || (flag & 1u) == 0u) {
        c.rax = in_obj;
    } else {
        c.rcx = l32(0x0528BC38ull);
        push64(c, ret_tls); ac_dispatch(c, l64(0x03492660ull));
        const uint64_t tls = (c.rax != 0ull) ? c.rax : l64(0x0528BC30ull);
        const uint64_t alloc = l64(tls + 0x58ull);
        c.rcx = alloc; c.rdx = sz;
        push64(c, ret_alloc); ac_dispatch(c, l64(l64(alloc) + 8ull));
        uint64_t out_obj = 0ull;
        if (c.rax != 0ull) {
            c.rcx = c.rax; c.rdx = in_obj; c.r8 = 0xFFFFFFFFull;
            push64(c, ret_ctor); ac_dispatch(c, ctor_rva);
            out_obj = c.rax;
        }
        c.rcx = in_obj;
        push64(c, ret_rel); ac_dispatch(c, 0x02D783E0ull);
        c.rax = out_obj;
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = sv_rbx; c.rdi = sv_rdi;
    c.rsp += 8;
}

static void override_02E1C0D0(CPUContext& c) {
    ac_split_factory_wrap(c, 0x40u, 0x02E67240u, 0x02E1C0F5ull, 0x02E1C10Full, 0x02E1C123ull, 0x02E1C132ull);
}
static void override_02E1C150(CPUContext& c) {
    ac_split_factory_wrap(c, 0x38u, 0x02E4BD50u, 0x02E1C175ull, 0x02E1C18Full, 0x02E1C1A3ull, 0x02E1C1B2ull);
}

static void override_02DA9FF0(CPUContext& c) {
    // Complete PE 0x02DA9FF0..0x02DAA0A7 (3-chunk .pdata-split lazy field [rcx+0x2A0]).
    const uint64_t sv_rbx = c.rbx, sv_rdi = c.rdi;
    const uint64_t self = c.rcx;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    const uint64_t existing = l64(self + 0x2A0ull);
    if (existing != 0ull) {
        c.rax = existing;
    } else {
        c.rcx = l32(0x0528BC38ull);
        push64(c, 0x02DAA018ull); ac_dispatch(c, l64(0x03492660ull));
        const uint64_t tls = (c.rax != 0ull) ? c.rax : l64(0x0528BC30ull);
        const uint64_t alloc = l64(tls + 0x58ull);
        c.rcx = alloc; c.rdx = 0x88u;
        push64(c, 0x02DAA032ull); ac_dispatch(c, l64(l64(alloc) + 8ull));
        uint64_t obj = 0ull;
        if (c.rax != 0ull) {
            c.rcx = c.rax; c.rdx = self;
            push64(c, 0x02DAA042ull); ac_dispatch(c, 0x02DA45E0ull);
            obj = c.rax;
        }
        if (obj != 0ull) {
            c.rcx = obj;
            push64(c, 0x02DAA056ull); ac_dispatch(c, 0x02D78370ull);
        }
        const uint64_t old = l64(self + 0x2A0ull);
        if (old != 0ull) {
            c.rcx = old;
            push64(c, 0x02DAA067ull); ac_dispatch(c, 0x02D783E0ull);
        }
        s64(self + 0x2A0ull, obj);
        if (obj != 0ull) {
            c.rcx = obj;
            push64(c, 0x02DAA07Bull); ac_dispatch(c, 0x02D783E0ull);
            c.rax = l64(self + 0x2A0ull);
        } else {
            c.rax = 0ull;
        }
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = sv_rbx; c.rdi = sv_rdi;
    c.rsp += 8;
}

static void override_02DF7750(CPUContext& c) {
    // Complete PE 0x02DF7750..0x02DF7809 (3-chunk .pdata-split hash rebuild).
    const uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi, sv_rdi = c.rdi;
    const uint64_t self = c.rcx;
    c.rsp = subv(c, c.rsp, 0x38ull, 8);
    s32(self + 0x30ull, 0u);
    if ((int32_t)l32(l64(self + 0x38ull) + 4ull) != -2) {
        const int32_t cap = (int32_t)l32(self + 0x40ull) + 1;
        for (int32_t i = 0; i < cap; ++i) {
            s32(l64(self + 0x38ull) + (uint64_t)i * 8ull + 4ull, 0xFFFFFFFFu);
        }
    }
    const int32_t cnt = (int32_t)l32(self + 0x20ull);
    for (int32_t i = 0; i < cnt; ++i) {
        const uint64_t node = l64(l64(self + 0x18ull) + (uint64_t)i * 16ull);
        s64(c.rsp + 0x30ull, node);
        const uint64_t key_ptr = l64(node);
        if (key_ptr != 0ull) {
            s64(c.rsp + 0x20ull, l64(node + 8ull));
            c.rcx = key_ptr;
            push64(c, 0x02DF77D3ull); ac_dispatch(c, 0x02DF80F0ull);
            s32(c.rsp + 0x28ull, c.eax);
            c.rcx = self + 0x28ull;
            c.rdx = c.rsp + 0x20ull;
            c.r8 = c.rsp + 0x30ull;
            push64(c, 0x02DF77EAull); ac_dispatch(c, 0x02DF8210ull);
        }
    }
    c.rsp = addv(c, c.rsp, 0x38ull, 8);
    c.rbx = sv_rbx; c.rbp = sv_rbp; c.rsi = sv_rsi; c.rdi = sv_rdi;
    c.rsp += 8;
}

static void override_02DF79A0(CPUContext& c) {
    // Complete PE 0x02DF79A0..0x02DF7A55 (2-chunk .pdata-split list append + tail-call 0x02DF7750).
    const uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi, sv_rdi = c.rdi;
    const uint64_t self = c.rcx;
    uint64_t node = c.rdx;
    c.rsp = subv(c, c.rsp, 0x38ull, 8);
    push64(c, 0x02DF79BAull); ac_dispatch(c, 0x02DCBD10ull);
    const uint64_t mgr = c.rax;
    while (node != 0ull) {
        if ((int32_t)l32(node + 0x10ull) == -1) {
            c.rcx = mgr; c.rdx = l64(node);
            push64(c, 0x02DF79D9ull); ac_dispatch(c, l64(l64(mgr) + 0x20ull));
            if (c.rax != 0ull) {
                c.rcx = c.rax;
                push64(c, 0x02DF79E6ull); ac_dispatch(c, 0x02DF8120ull);
                s32(node + 0x10ull, c.eax);
            }
        }
        push64(c, 0x02DF79F8ull); ac_dispatch(c, 0x02D78100ull);
        const uint64_t alloc = c.rax;
        const uint32_t cap = l32(self + 0x24ull) & 0x3FFFFFFFu;
        if (l32(self + 0x20ull) == cap) {
            c.rcx = alloc; c.rdx = self + 0x18ull; c.r8 = 0x10u;
            push64(c, 0x02DF7A18ull); ac_dispatch(c, 0x02D789F0ull);
        }
        const int32_t idx = (int32_t)l32(self + 0x20ull);
        const uint64_t dst = l64(self + 0x18ull) + (uint64_t)(int64_t)idx * 16ull;
        if (dst != 0ull) {
            s64(dst, node);
            s64(dst + 8ull, 0ull);
        }
        s32(self + 0x20ull, (uint32_t)(idx + 1));
        node = l64(node + 0x18ull);
    }
    c.rsp = addv(c, c.rsp, 0x38ull, 8);
    c.rbx = sv_rbx; c.rbp = sv_rbp; c.rsi = sv_rsi; c.rdi = sv_rdi;
    c.rcx = self;
    override_02DF7750(c);
}

static void override_02DF7810(CPUContext& c) {
    // Complete PE 0x02DF7810..0x02DF788E (3-chunk .pdata-split entry id resolve).
    const uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi, sv_rdi = c.rdi, sv_r14 = c.r14;
    const uint64_t self = c.rcx;
    const uint64_t arg = c.rdx;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    const int32_t cnt = (int32_t)l32(self + 0x20ull);
    for (int32_t i = 0; i < cnt; ++i) {
        const uint64_t node = l64(l64(self + 0x18ull) + (uint64_t)i * 16ull);
        if ((int32_t)l32(node + 0x10ull) == -1) {
            c.rcx = arg; c.rdx = node;
            push64(c, 0x02DF7859ull); ac_dispatch(c, 0x02DF7F80ull);
            if ((int32_t)c.eax != -1) {
                c.rcx = l64(node);
                push64(c, 0x02DF7866ull); ac_dispatch(c, 0x02DF8120ull);
                s32(node + 0x10ull, c.eax);
            }
        }
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = sv_rbx; c.rbp = sv_rbp; c.rsi = sv_rsi; c.rdi = sv_rdi; c.r14 = sv_r14;
    c.rsp += 8;
}

static void override_02DF78A0(CPUContext& c) {
    // Complete PE 0x02DF78A0..0x02DF7915 (3-chunk .pdata-split entry clear).
    const uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi, sv_rdi = c.rdi;
    const uint64_t sv_r14 = c.r14, sv_r15 = c.r15;
    const uint64_t self = c.rcx;
    const uint64_t arg = c.rdx;
    c.rsp = subv(c, c.rsp, 0x38ull, 8);
    const int32_t cnt = (int32_t)l32(self + 0x20ull);
    for (int32_t i = 0; i < cnt; ++i) {
        const uint64_t arr = l64(self + 0x18ull);
        const uint64_t node = l64(arr + (uint64_t)i * 16ull);
        if (l8(arr + (uint64_t)i * 16ull + 8ull) != 0u) {
            c.rcx = arg; c.rdx = node;
            push64(c, 0x02DF78EAull); ac_dispatch(c, 0x02DF7F80ull);
            if ((int32_t)c.eax != -1) {
                s64(node, 0ull);
            }
        }
    }
    c.rsp = addv(c, c.rsp, 0x38ull, 8);
    c.rbx = sv_rbx; c.rbp = sv_rbp; c.rsi = sv_rsi; c.rdi = sv_rdi;
    c.r14 = sv_r14; c.r15 = sv_r15;
    c.rsp += 8;
}

static void override_02E447C0(CPUContext& c) {
    // Complete PE 0x02E447C0..0x02E44894 (3-chunk .pdata-split singleton lazy-init for node 0x528E550).
    const uint64_t sv_rbx = c.rbx, sv_rsi = c.rsi, sv_r14 = c.r14;
    const uint64_t out_err = c.rcx;
    const uint64_t slot_ptr = c.rdx;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    if (l64(slot_ptr) == 0ull) {
        c.rcx = l32(0x0528BC38ull);
        push64(c, 0x02E447ECull); ac_dispatch(c, l64(0x03492660ull));
        const uint64_t tls = (c.rax != 0ull) ? c.rax : l64(0x0528BC30ull);
        const uint64_t alloc = l64(tls + 0x58ull);
        c.rcx = alloc; c.rdx = 0x58u;
        push64(c, 0x02E44806ull); ac_dispatch(c, l64(l64(alloc) + 8ull));
        const uint64_t obj = c.rax;
        if (obj != 0ull) {
            for (uint64_t off = 0; off < 0x58ull; off += 8ull) s64(obj + off, 0ull);
            s64(obj, 0x0384FB98ull);
            s32(obj + 0x10ull, 0x1FFFFu);
            c.rcx = obj + 0x18ull; c.rdx = 0ull;
            push64(c, 0x02E44840ull); ac_dispatch(c, 0x02D974C0ull);
            c.rcx = obj + 0x40ull; c.rdx = 0ull;
            push64(c, 0x02E4484Eull); ac_dispatch(c, 0x02E36010ull);
        }
        const uint64_t old = l64(slot_ptr);
        if (obj != old) {
            if (old != 0ull) {
                c.rcx = old;
                push64(c, 0x02E44864ull); ac_dispatch(c, 0x02D783E0ull);
            }
            s64(slot_ptr, obj);
        }
    }
    s32(out_err, 0u);
    c.rax = out_err;
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = sv_rbx; c.rsi = sv_rsi; c.r14 = sv_r14;
    c.rsp += 8;
}
static void override_02E44740(CPUContext& c) { override_02E447C0(c); }

static void override_02E11EF0(CPUContext& c) {
    // Complete PE 0x02E11EF0..0x02E1206A (2-chunk .pdata-split type depth calc).
    uint64_t rdi = c.rcx;
    while (rdi != 0ull) {
        if ((l32(rdi) >> 23) & 1u) break;
        rdi = l64(rdi + 8ull);
    }
    if (rdi == 0ull) {
        c.rax = 1u;
        c.rsp += 8;
        return;
    }
    const uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi, sv_rdi = c.rdi;
    c.rsp = subv(c, c.rsp, 0x38ull, 8);
    uint64_t slot = 0ull;
    if ((l32(rdi) >> 23) & 1u) {
        c.rcx = rdi; c.rdx = 0x800000u;
        push64(c, 0x02E11F40ull); ac_dispatch(c, 0x02D8B560ull);
        slot = c.rax;
    }
    uint64_t rbx = (uint64_t)l32(slot);
    const uint32_t r8d = (uint32_t)(rbx >> 16);
    if ((r8d & 0xFFFu) == 0xFFFu) {
        c.rcx = l64(rdi + 8ull);
        push64(c, 0x02E11F75ull); ac_dispatch(c, 0x02E11EF0ull);
        int32_t ebp = (int32_t)c.eax;
        c.rcx = rdi; c.rdx = c.rsp + 0x20ull;
        push64(c, 0x02E11F84ull); ac_dispatch(c, 0x02D8B400ull);
        if ((l32(c.rax) >> 7) & 1u) {
            if (ebp < 8) ebp = 8;
        }
        c.rcx = rdi; c.rdx = 1u;
        push64(c, 0x02E11FA7ull); ac_dispatch(c, 0x02D8B480ull);
        const uint64_t v = (c.rax != 0ull) ? l64(c.rax) : 0ull;
        const uint64_t sub = ((v & 0xFull) == 7ull) ? rdi : 0ull;
        if (sub != 0ull) {
            c.rcx = sub;
            push64(c, 0x02E11FD1ull); ac_dispatch(c, 0x02D8B160ull);
            int32_t cnt = (int32_t)c.eax;
            for (int32_t si = 0; si < cnt; ++si) {
                c.rcx = sub; c.rdx = c.rsp + 0x20ull; c.r8 = (uint32_t)si;
                push64(c, 0x02E11FF0ull); ac_dispatch(c, 0x02D8B1D0ull);
                c.rcx = l64(c.rax);
                push64(c, 0x02E11FF8ull); ac_dispatch(c, 0x02D8A740ull);
                if ((int32_t)c.eax > ebp) ebp = (int32_t)c.eax;
                c.rcx = sub;
                push64(c, 0x02E12009ull); ac_dispatch(c, 0x02D8B160ull);
                cnt = (int32_t)c.eax;
            }
        }
        rbx ^= (((uint64_t)(int64_t)ebp << 16) ^ rbx) & 0xFFF0000ull;
        const uint32_t hi = (uint32_t)(((uint32_t)(rbx >> 28) << 12) | ((uint32_t)(rbx >> 16) & 0xFFFu));
        s64(slot, ((uint64_t)hi << 16) | (uint64_t)(uint16_t)rbx);
    }
    c.rax = r8d & 0xFFFu;
    c.rsp = addv(c, c.rsp, 0x38ull, 8);
    c.rbx = sv_rbx; c.rbp = sv_rbp; c.rsi = sv_rsi; c.rdi = sv_rdi;
    c.rsp += 8;
}

static void override_02E109F0(CPUContext& c) {
    // Complete PE 0x02E109F0..0x02E10DA0 (2-chunk .pdata-split type registry finalize).
    const uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi, sv_rdi = c.rdi;
    const uint64_t sv_r12 = c.r12, sv_r13 = c.r13, sv_r14 = c.r14, sv_r15 = c.r15;
    const uint64_t self = c.rcx;
    const uint64_t cs = self + 0x30ull;
    c.rsp = subv(c, c.rsp, 0xC0ull, 8);
    const uint64_t vec1 = c.rsp + 0x30ull;
    const uint64_t vec2 = c.rsp + 0x48ull;
    const uint64_t ht   = c.rsp + 0x60ull;
    const uint64_t tmp  = c.rsp + 0x78ull;
    const uint64_t sc0  = c.rsp + 0x90ull;
    const uint64_t sc1  = c.rsp + 0x98ull;

    c.rcx = cs;
    push64(c, 0x02E10A26ull); ac_dispatch(c, l64(0x034925C0ull));
    c.rcx = self + 0x88ull;
    push64(c, 0x02E10A33ull); ac_dispatch(c, 0x02E116A0ull);

    s64(vec1, 0ull); s32(vec1 + 8ull, 0u); s32(vec1 + 0xCull, 0x80000000u);
    const int32_t bucket_cnt = (int32_t)l32(self + 0x28ull);
    for (int32_t i = 0; i < bucket_cnt; ++i) {
        uint64_t node = l64(l64(self + 0x20ull) + (uint64_t)i * 8ull);
        while (node != 0ull) {
            uint64_t val = l64(node + 8ull);
            if (val != 0ull) {
                s64(tmp, node); s32(tmp + 8ull, (uint32_t)i);
                push64(c, 0x02E10A89ull); ac_dispatch(c, 0x02D78100ull);
                const uint64_t alloc = c.rax;
                const uint32_t cap = l32(vec1 + 0xCull) & 0x3FFFFFFFu;
                if (l32(vec1 + 8ull) == cap) {
                    c.rcx = alloc; c.rdx = vec1; c.r8 = 0x10u;
                    push64(c, 0x02E10AAAull); ac_dispatch(c, 0x02D789F0ull);
                }
                const int32_t idx = (int32_t)l32(vec1 + 8ull);
                const uint64_t dst = l64(vec1) + (uint64_t)(int64_t)idx * 16ull;
                if (dst != 0ull) {
                    s64(dst, l64(tmp));
                    s64(dst + 8ull, l64(tmp + 8ull));
                }
                s32(vec1 + 8ull, (uint32_t)(idx + 1));
                val = l64(node + 8ull);
                if (((l8(val) >> 3) & 1u) == 0u) log_fatal("2e10ad8", val, 0);
                if ((l32(val) >> 15) & 1u) {
                    c.rcx = val; c.rdx = 0x8000u;
                    push64(c, 0x02E10AEFull); ac_dispatch(c, 0x02D8B560ull);
                    if (c.rax != 0ull) s64(c.rax, 0ull);
                }
            }
            c.rcx = node;
            push64(c, 0x02E10B03ull); ac_dispatch(c, 0x02D78160ull);
            node = c.rax;
        }
    }
    int32_t v1_cnt = (int32_t)l32(vec1 + 8ull);
    if (v1_cnt > 1) {
        c.rcx = l64(vec1); c.rdx = 0ull; c.r8 = (uint32_t)(v1_cnt - 1); c.r9 = l8(sc0);
        push64(c, 0x02E10B3Cull); ac_dispatch(c, 0x02E11010ull);
        v1_cnt = (int32_t)l32(vec1 + 8ull);
    }
    s64(vec2, 0ull); s32(vec2 + 8ull, 0u); s32(vec2 + 0xCull, 0x80000000u);
    if (v1_cnt > 0) {
        s32(c.rsp + 0x20ull, 8u);
        c.rcx = sc0; c.rdx = 0x046FA588ull; c.r8 = vec2; c.r9 = (uint32_t)v1_cnt;
        push64(c, 0x02E10B75ull); ac_dispatch(c, 0x02D78930ull);
        v1_cnt = (int32_t)l32(vec1 + 8ull);
    }
    s64(ht, 0ull); s32(ht + 8ull, 0u); s32(ht + 0xCull, 0xFFFFFFFFu);
    c.rcx = ht; c.rdx = 0x046FA588ull; c.r8 = (uint32_t)(v1_cnt / 2);
    push64(c, 0x02E10B9Eull); ac_dispatch(c, 0x02D9DFD0ull);

    if (v1_cnt != 0) {
        const uint64_t n0 = l64(l64(vec1));
        uint64_t cur_t = l64(n0 + 8ull);
        if (l32(vec2 + 8ull) == (l32(vec2 + 0xCull) & 0x3FFFFFFFu)) {
            c.rcx = 0x046FA588ull; c.rdx = vec2; c.r8 = 8u;
            push64(c, 0x02E10BD8ull); ac_dispatch(c, 0x02D789F0ull);
        }
        const int32_t c0 = (int32_t)l32(vec2 + 8ull);
        s64(l64(vec2) + (uint64_t)(int64_t)c0 * 8ull, n0);
        s32(vec2 + 8ull, (uint32_t)(c0 + 1));

        for (int32_t si = 1; si < v1_cnt; ++si) {
            const uint64_t nd = l64(l64(vec1) + (uint64_t)si * 16ull);
            c.rcx = l64(nd + 8ull); c.rdx = cur_t;
            push64(c, 0x02E10C14ull); ac_dispatch(c, 0x02D8AB90ull);
            const uint8_t eq = (c.eax == 0u) ? 1u : 0u;
            c.rcx = nd; c.rdx = eq;
            push64(c, 0x02E10C24ull); ac_dispatch(c, 0x02D781C0ull);
            if (eq != 0u) {
                s64(sc0, l64(nd + 8ull));
                c.rcx = self + 0x88ull; c.rdx = cur_t; c.r8 = sc0;
                push64(c, 0x02E10C44ull); ac_dispatch(c, 0x02E11B90ull);
                s64(sc1, l64(nd + 8ull)); s64(sc0, cur_t);
                c.rcx = ht; c.rdx = 0x046FA588ull; c.r8 = sc1; c.r9 = sc0;
                push64(c, 0x02E10C68ull); ac_dispatch(c, 0x02F930D0ull);
            } else {
                if (l32(vec2 + 8ull) == (l32(vec2 + 0xCull) & 0x3FFFFFFFu)) {
                    c.rcx = 0x046FA588ull; c.rdx = vec2; c.r8 = 8u;
                    push64(c, 0x02E10C8Full); ac_dispatch(c, 0x02D789F0ull);
                }
                const int32_t ck = (int32_t)l32(vec2 + 8ull);
                s64(l64(vec2) + (uint64_t)(int64_t)ck * 8ull, nd);
                s32(vec2 + 8ull, (uint32_t)(ck + 1));
                cur_t = l64(nd + 8ull);
            }
        }
    }
    c.rcx = vec2; c.rdx = 0ull; c.r8 = (uint32_t)((int32_t)l32(vec2 + 8ull) - 1);
    push64(c, 0x02E10CCCull); ac_dispatch(c, 0x02E11C40ull);
    s64(self + 0x18ull, c.rax);
    c.rcx = vec2; c.rdx = ht;
    push64(c, 0x02E10CDEull); ac_dispatch(c, 0x02E11CD0ull);
    c.rcx = self;
    push64(c, 0x02E10CE8ull); ac_dispatch(c, l64(l64(self) + 0x40ull));
    c.rcx = ht; c.rdx = 0x046FA588ull;
    push64(c, 0x02E10CF8ull); ac_dispatch(c, 0x02D9C910ull);

    const uint32_t v2_cap = l32(vec2 + 0xCull);
    s32(vec2 + 8ull, 0u);
    if ((int32_t)v2_cap >= 0) {
        c.rcx = 0x046FA588ull; c.rdx = l64(vec2); c.r8 = (uint64_t)((v2_cap & 0x3FFFFFFFu) << 3);
        push64(c, 0x02E10D4Cull); ac_dispatch(c, l64(l64(0x046FA588ull) + 0x20ull));
    }
    s64(vec2, 0ull); s32(vec2 + 0xCull, 0x80000000u);
    push64(c, 0x02E10D5Cull); ac_dispatch(c, 0x02D78100ull);
    const uint64_t fa = c.rax;
    const uint32_t v1_cap = l32(vec1 + 0xCull);
    s32(vec1 + 8ull, 0u);
    if ((int32_t)v1_cap >= 0) {
        c.rcx = fa; c.rdx = l64(vec1); c.r8 = (uint64_t)((v1_cap & 0x3FFFFFFFu) << 4);
        push64(c, 0x02E10D81ull); ac_dispatch(c, l64(l64(fa) + 0x20ull));
    }
    s64(vec1, 0ull); s32(vec1 + 0xCull, 0x80000000u);
    c.rcx = cs;
    push64(c, 0x02E10D95ull); ac_dispatch(c, l64(0x034925C8ull));

    c.rsp = addv(c, c.rsp, 0xC0ull, 8);
    c.rbx = sv_rbx; c.rbp = sv_rbp; c.rsi = sv_rsi; c.rdi = sv_rdi;
    c.r12 = sv_r12; c.r13 = sv_r13; c.r14 = sv_r14; c.r15 = sv_r15;
    c.rsp += 8;
}

static void override_02DCE7D0(CPUContext& c) {
    // Complete PE 0x02DCE7D0..0x02DCE9E3 (2-chunk .pdata-split type field walk).
    const uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi, sv_rdi = c.rdi;
    const uint64_t rbp = c.rcx;
    const uint64_t rsi = c.rdx;
    c.rsp = subv(c, c.rsp, 0x58ull, 8);
    const uint64_t vec3 = c.rsp + 0x30ull;
    const uint64_t pair = c.rsp + 0x20ull;
    c.rcx = vec3; c.rdx = rbp;
    push64(c, 0x02DCE7EFull); ac_dispatch(c, 0x02DCD410ull);
    const uint64_t f2 = l64(vec3 + 0x10ull);
    if (l64(vec3) != 0ull || l64(vec3 + 8ull) != 0ull || f2 != 0ull) {
        const int32_t cnt = (int32_t)l32(rsi + 8ull);
        bool found = false;
        if (cnt > 0) {
            const uint64_t arr = l64(rsi);
            for (int32_t i = cnt - 1; i >= 0; --i) {
                if (l64(arr + (uint64_t)i * 8ull) == rbp) { found = true; break; }
            }
        }
        if (!found) {
            if ((uint32_t)cnt == (l32(rsi + 0xCull) & 0x3FFFFFFFu)) {
                c.rcx = 0x046FA588ull; c.rdx = rsi; c.r8 = 8u;
                push64(c, 0x02DCE864ull); ac_dispatch(c, 0x02D789F0ull);
            }
            const int32_t idx = (int32_t)l32(rsi + 8ull);
            s64(l64(rsi) + (uint64_t)(int64_t)idx * 8ull, rbp);
            s32(rsi + 8ull, (uint32_t)(idx + 1));
            c.rcx = rbp; c.rdx = 0x046E2470ull;
            push64(c, 0x02DCE886ull); ac_dispatch(c, 0x02D8AD40ull);
            const uint64_t fn = c.rax;
            if (fn != 0ull) {
                c.rcx = rbp;
                push64(c, 0x02DCE89Bull); ac_dispatch(c, 0x02D8AD80ull);
                const uint64_t meta = c.rax;
                const int32_t mcnt = (int32_t)l16(meta + 8ull);
                for (int32_t i = 0; i < mcnt; ++i) {
                    const uint64_t ent = meta + 0x10ull + (uint64_t)i * 0x10ull;
                    if (l8(l64(ent + 8ull)) == 0x74u) {
                        c.rcx = l64(ent); c.rdx = rsi;
                        push64(c, 0x02DCE8C4ull); ac_dispatch(c, 0x02DCE7D0ull);
                    }
                }
                c.rcx = rbp;
                push64(c, 0x02DCE8E4ull); ac_dispatch(c, l64(fn));
            } else {
                c.rcx = rbp; c.rdx = 1u;
                push64(c, 0x02DCE8FEull); ac_dispatch(c, 0x02D8B480ull);
                const uint64_t v = (c.rax != 0ull) ? l64(c.rax) : 0ull;
                const uint64_t sub = ((v & 0xFull) == 7ull) ? rbp : 0ull;
                if (sub != 0ull) {
                    const uint64_t child = l64(sub + 8ull);
                    if (child != 0ull) {
                        c.rcx = child; c.rdx = rsi;
                        push64(c, 0x02DCE93Full); ac_dispatch(c, 0x02DCE7D0ull);
                        c.rcx = vec3; c.rdx = child;
                        push64(c, 0x02DCE94Cull); ac_dispatch(c, 0x02DCE9F0ull);
                    }
                    c.rcx = sub; c.rdx = pair;
                    push64(c, 0x02DCE961ull); ac_dispatch(c, 0x02D8B0C0ull);
                    const uint64_t p0 = l64(pair), p1 = l64(pair + 8ull);
                    const int32_t ecnt = (int32_t)((int64_t)(p1 - p0) >> 3);
                    for (int32_t i = 0; i < ecnt; ++i) {
                        const uint64_t el = l64(p0 + (uint64_t)i * 8ull);
                        c.rcx = el; c.rdx = rsi;
                        push64(c, 0x02DCE98Cull); ac_dispatch(c, 0x02DCE7D0ull);
                        c.rcx = vec3; c.rdx = el;
                        push64(c, 0x02DCE99Aull); ac_dispatch(c, 0x02DCE9F0ull);
                    }
                } else {
                    if (l64(vec3) != 0ull) s64(l64(vec3), 0ull);
                    if (l64(vec3 + 8ull) != 0ull) s64(l64(vec3 + 8ull), 0ull);
                    if (f2 != 0ull) s64(f2, 0ull);
                }
            }
            s32(rsi + 8ull, l32(rsi + 8ull) - 1u);
        }
    }
    c.rsp = addv(c, c.rsp, 0x58ull, 8);
    c.rbx = sv_rbx; c.rbp = sv_rbp; c.rsi = sv_rsi; c.rdi = sv_rdi;
    c.rsp += 8;
}

static void override_02DCC890(CPUContext& c) {
    // Complete PE 0x02DCC890..0x02DCC9B5 (2-chunk .pdata-split type post-process).
    const uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi, sv_rdi = c.rdi;
    const uint64_t rbp = c.rcx;
    const uint8_t flag = (uint8_t)(c.rdx & 0xFFu);
    c.rsp = subv(c, c.rsp, 0x38ull, 8);
    const uint64_t vec = c.rsp + 0x20ull;
    s64(vec, 0ull); s32(vec + 8ull, 0u); s32(vec + 0xCull, 0x80000000u);
    c.rcx = rbp; c.rdx = vec;
    push64(c, 0x02DCC8C7ull); ac_dispatch(c, 0x02DCE7D0ull);
    if (flag != 0u) {
        uint8_t sil = 0u;
        const uint64_t child = l64(rbp + 8ull);
        if (child != 0ull) {
            c.rcx = child;
            push64(c, 0x02DCC8E5ull); ac_dispatch(c, 0x02DCC570ull);
            if (c.rax != 0ull) sil = 1u;
        }
        if (sil == 0u) {
            c.rcx = rbp; c.rdx = 0x4000000u;
            push64(c, 0x02DCC8FCull); ac_dispatch(c, 0x02D8B480ull);
            const uint64_t p = (c.rax != 0ull) ? l64(c.rax) : 0ull;
            if (p != 0ull) {
                const int16_t cnt = (int16_t)l16(p);
                for (int16_t i = 0; i < cnt; ++i) {
                    c.rcx = c.rsp + 0x30ull; c.rdx = l64(p + 8ull + (uint64_t)i * 8ull);
                    push64(c, 0x02DCC92Dull); ac_dispatch(c, 0x02D8B950ull);
                    c.rcx = l64(c.rsp + 0x30ull);
                    push64(c, 0x02DCC937ull); ac_dispatch(c, 0x02DCC570ull);
                    if (c.rax != 0ull) { sil = 1u; break; }
                }
            }
        }
        c.rcx = rbp; c.rdx = 0x200u;
        push64(c, 0x02DCC95Cull); ac_dispatch(c, 0x02D8B5B0ull);
        s64(c.rax, (sil != 0u) ? 0x02D66680ull : 0ull);
    }
    const uint32_t cap = l32(vec + 0xCull);
    s32(vec + 8ull, 0u);
    if ((int32_t)cap >= 0) {
        c.rcx = 0x046FA588ull; c.rdx = l64(vec); c.r8 = (uint64_t)((cap & 0x3FFFFFFFu) << 3);
        push64(c, 0x02DCC9B1ull); ac_dispatch(c, l64(l64(0x046FA588ull) + 0x20ull));
    }
    c.rsp = addv(c, c.rsp, 0x38ull, 8);
    c.rbx = sv_rbx; c.rbp = sv_rbp; c.rsi = sv_rsi; c.rdi = sv_rdi;
    c.rsp += 8;
}

static void override_02E108F0(CPUContext& c) {
    // Complete PE 0x02E108F0..0x02E109E2 (3-chunk .pdata-split vt+0x40 callback).
    const uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi, sv_rdi = c.rdi;
    const uint64_t rdi = c.rcx + 0x88ull;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rcx = rdi;
    push64(c, 0x02E10909ull); ac_dispatch(c, 0x02E11B10ull);
    uint64_t rbp = c.rax;
    c.rcx = rdi; c.rdx = c.rsp + 0x20ull; c.r8 = rbp;
    push64(c, 0x02E1091Cull); ac_dispatch(c, 0x02E11C30ull);
    while (l8(c.rax) != 0u) {
        c.rcx = rdi; c.rdx = rbp;
        push64(c, 0x02E1093Bull); ac_dispatch(c, 0x02E11B40ull);
        const uint64_t rbx = c.rax;
        uint64_t rsi = 0ull;
        if ((l32(rbx) >> 15) & 1u) {
            c.rcx = rbx; c.rdx = 0x8000u;
            push64(c, 0x02E10954ull); ac_dispatch(c, 0x02D8B560ull);
            rsi = c.rax;
        }
        c.rcx = rdi; c.rdx = rbx;
        push64(c, 0x02E10966ull); ac_dispatch(c, 0x02E35C60ull);
        int32_t idx = (int32_t)c.eax;
        while (idx != -1) {
            const uint64_t tbl = l64(rdi);
            const uint64_t node = l64(tbl + (uint64_t)(int64_t)idx * 16ull);
            if ((l32(node) >> 15) & 1u) {
                c.rcx = node; c.rdx = 0x8000u;
                push64(c, 0x02E10990ull); ac_dispatch(c, 0x02D8B560ull);
                if (c.rax != 0ull) s64(c.rax, l64(rsi));
            }
            idx = (int32_t)l32(l64(rdi) + (uint64_t)(int64_t)idx * 16ull + 8ull);
        }
        c.rcx = rdi; c.rdx = rbp;
        push64(c, 0x02E109B2ull); ac_dispatch(c, 0x02E11B50ull);
        rbp = c.rax;
        c.rcx = rdi; c.rdx = c.rsp + 0x20ull; c.r8 = rbp;
        push64(c, 0x02E109C5ull); ac_dispatch(c, 0x02E11C30ull);
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = sv_rbx; c.rbp = sv_rbp; c.rsi = sv_rsi; c.rdi = sv_rdi;
    c.rsp += 8;
}

static void override_02DE53B0(CPUContext& c) {
    // Complete PE 0x02DE53B0..0x02DE542C (3-chunk .pdata-split hkStringBuf(const char*)).
    const uint64_t sv_rbx = c.rbx, sv_rsi = c.rsi, sv_rdi = c.rdi;
    const uint64_t self = c.rcx;
    const uint64_t src = c.rdx;
    s32(self + 0x8ull, 0u);
    s64(self, self + 0x10ull);
    s32(self + 0xCull, 0x80000080u);
    if (src == 0ull) {
        s32(self + 0x8ull, 1u);
        s8(self + 0x10ull, 0u);
    } else {
        c.rsp = subv(c, c.rsp, 0x28ull, 8);
        c.rcx = src;
        push64(c, 0x02DE53E7ull); ac_dispatch(c, 0x02D7E8C0ull);
        const uint32_t len = (uint32_t)c.eax;
        c.rcx = self; c.rdx = (uint64_t)len;
        push64(c, 0x02DE53F3ull); ac_dispatch(c, 0x02D905D0ull);
        c.rcx = l64(self); c.rdx = src; c.r8 = (uint64_t)len;
        push64(c, 0x02DE5401ull); ac_dispatch(c, 0x02D7F4F0ull);
        c.rsp = addv(c, c.rsp, 0x28ull, 8);
    }
    c.rax = self;
    c.rbx = sv_rbx; c.rsi = sv_rsi; c.rdi = sv_rdi;
    c.rsp += 8;
}

static void override_02E6B220(CPUContext& c) {
    // Complete PE 0x02E6B220..0x02E6B2CD (3-chunk .pdata-split UTF-8 to UTF-16 string helper).
    const uint64_t sv_rbx = c.rbx, sv_rsi = c.rsi, sv_rdi = c.rdi;
    const uint64_t self = c.rcx;
    const uint64_t src = c.rdx;
    s64(self, self + 0x10ull);
    s32(self + 0xCull, 0x80000100u);
    s32(self + 0x8ull, 0u);
    if (src == 0ull) {
        s64(self, 0ull);
        s32(self + 0x8ull, 0u);
        s32(self + 0xCull, 0x80000000u);
    } else {
        c.rsp = subv(c, c.rsp, 0x38ull, 8);
        c.rcx = src; c.rdx = 0xFFFFFFFFull;
        push64(c, 0x02E6B258ull); ac_dispatch(c, 0x02E6B100ull);
        const int32_t len = (int32_t)c.eax;
        if (len > 0x100) {
            s32(c.rsp + 0x20ull, 2u);
            c.rcx = c.rsp + 0x40ull;
            c.rdx = 0x046FA588ull;
            c.r8 = self;
            c.r9 = (uint64_t)(uint32_t)((len < 0x200) ? 0x200 : len);
            push64(c, 0x02E6B28Bull); ac_dispatch(c, 0x02D78930ull);
        }
        s32(self + 0x8ull, (uint32_t)len);
        c.rcx = l64(self); c.rdx = (uint64_t)(uint32_t)len;
        c.r8 = src; c.r9 = 0xFFFFFFFFull;
        push64(c, 0x02E6B29Full); ac_dispatch(c, 0x02E6B0E0ull);
        c.rsp = addv(c, c.rsp, 0x38ull, 8);
    }
    c.rax = self;
    c.rbx = sv_rbx; c.rsi = sv_rsi; c.rdi = sv_rdi;
    c.rsp += 8;
}

static void override_02DD05A0(CPUContext& c) {
    // Complete PE 0x02DD05A0..0x02DD0719 (5-chunk .pdata-split hash-map erase).
    const uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi, sv_rdi = c.rdi, sv_r14 = c.r14;
    const uint64_t map = c.rcx;
    const uint64_t out_ret = c.rdx;
    const uint64_t key_ptr = c.r8;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rcx = map; c.rdx = key_ptr;
    push64(c, 0x02DD05BEull); ac_dispatch(c, 0x02E61AD0ull);
    const uint64_t ent = c.rax;
    if (ent == 0ull) {
        s32(out_ret, 1u);
    } else {
        const int32_t last = (int32_t)l32(map + 8ull) - 1;
        const int32_t idx = (int32_t)l32(ent + 4ull);
        if (idx != last) {
            const uint64_t arr = l64(map);
            c.rcx = map; c.rdx = arr + (uint64_t)((int64_t)last << 4);
            push64(c, 0x02DD05F6ull); ac_dispatch(c, 0x02E61AD0ull);
            s32(c.rax + 4ull, (uint32_t)idx);
        }
        const uint64_t arr = l64(map);
        const uint64_t elem_ptr = l64(arr + (uint64_t)((int64_t)idx << 4) + 8ull);
        if (elem_ptr != 0ull) {
            c.rcx = elem_ptr;
            push64(c, 0x02DD0611ull); ac_dispatch(c, 0x02D783E0ull);
        }
        const int32_t new_cnt = (int32_t)l32(map + 8ull) - 1;
        s32(map + 8ull, (uint32_t)new_cnt);
        if (new_cnt != idx) {
            const uint64_t arr2 = l64(map);
            const uint64_t dst = arr2 + (uint64_t)((int64_t)idx << 4);
            const uint64_t src = arr2 + (uint64_t)((int64_t)new_cnt << 4);
            s64(dst, l64(src));
            s64(dst + 8ull, l64(src + 8ull));
        }
        const uint64_t buckets = l64(map + 0x10ull);
        const int64_t mask = (int64_t)(int32_t)l32(map + 0x18ull);
        uint64_t hole = ent;
        int64_t slot = (((int64_t)(hole - buckets)) >> 3) + 1;
        slot &= mask;
        while ((int32_t)l32(buckets + (uint64_t)slot * 8ull + 4ull) >= 0) {
            const uint64_t cur = buckets + (uint64_t)slot * 8ull;
            const uint64_t home_p = buckets + ((uint64_t)(l32(cur) & (uint32_t)mask) * 8ull);
            const uint64_t cur_dist = (uint64_t)((((int64_t)(cur - home_p)) >> 3) & mask);
            const uint64_t hole_dist = (uint64_t)((((int64_t)(hole - home_p)) >> 3) & mask);
            if (hole_dist < cur_dist) {
                s64(hole, l64(cur));
                hole = cur;
            }
            slot = ((((int64_t)(cur - buckets)) >> 3) + 1) & mask;
        }
        s32(hole + 4ull, 0xFFFFFFFFu);
        s32(out_ret, 0u);
    }
    c.rax = out_ret;
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = sv_rbx; c.rbp = sv_rbp; c.rsi = sv_rsi; c.rdi = sv_rdi; c.r14 = sv_r14;
    c.rsp += 8;
}

static void override_02DCFFC0(CPUContext& c) {
    // Complete PE 0x02DCFFC0..0x02DD008D (4-chunk .pdata-split tracker unregister).
    const uint64_t mgr = c.rcx;
    const uint64_t obj = c.rdx;
    if (mgr == obj) {
        c.rsp += 8;
        return;
    }
    const uint64_t sv_rbx = c.rbx, sv_rsi = c.rsi, sv_rdi = c.rdi;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    s64(c.rsp + 0x38ull, obj);
    uint64_t rbx = l64(mgr + 0x38ull);
    c.rcx = rbx;
    push64(c, 0x02DCFFECull); ac_dispatch(c, 0x02E326C0ull);
    c.rcx = mgr + 0x18ull; c.rdx = c.rsp + 0x38ull;
    push64(c, 0x02DCFFFAull); ac_dispatch(c, 0x02E61AD0ull);
    if (c.rax == 0ull || (int32_t)l32(c.rax + 4ull) < 0) {
        c.rcx = rbx;
        push64(c, 0x02DD007Dull); ac_dispatch(c, 0x02E326F0ull);
        c.rsp = addv(c, c.rsp, 0x28ull, 8);
        c.rbx = sv_rbx; c.rsi = sv_rsi; c.rdi = sv_rdi;
        c.rsp += 8;
        return;
    }
    c.rcx = rbx;
    push64(c, 0x02DD000Dull); ac_dispatch(c, 0x02E326F0ull);
    rbx = l64(mgr + 0x38ull);
    c.rcx = rbx;
    push64(c, 0x02DD0019ull); ac_dispatch(c, 0x02E32750ull);
    c.rcx = mgr + 0x18ull; c.rdx = c.rsp + 0x38ull;
    push64(c, 0x02DD0027ull); ac_dispatch(c, 0x02E61AD0ull);
    const int32_t idx = (c.rax != 0ull) ? (int32_t)l32(c.rax + 4ull) : -1;
    const uint64_t tbl = l64(mgr + 0x18ull);
    const uint64_t entry = tbl + (uint64_t)((int64_t)idx << 4);
    s64(l64(entry + 8ull) + 0x18ull, 0ull);
    c.rcx = mgr + 0x18ull; c.rdx = c.rsp + 0x38ull; c.r8 = entry;
    push64(c, 0x02DD005Eull); ac_dispatch(c, 0x02DD05A0ull);
    c.rcx = rbx;
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = sv_rbx; c.rsi = sv_rsi; c.rdi = sv_rdi;
    ac_dispatch(c, 0x02E327C0ull);
}

static void override_02D73B90(CPUContext& c) {
    // Complete PE 0x02D73B90..0x02D73BFB (3-chunk .pdata-split hkArray clear/free).
    const uint64_t sv_rbx = c.rbx, sv_rsi = c.rsi, sv_rdi = c.rdi;
    const uint64_t self = c.rcx;
    const uint64_t data = l64(self);
    if ((int32_t)l32(data + 4ull) != -2) {
        const uint32_t cnt = l32(self + 8ull);
        c.rsp = subv(c, c.rsp, 0x28ull, 8);
        c.rcx = l32(0x0528BC38ull);
        push64(c, 0x02D73BBAull); ac_dispatch(c, l64(0x03492660ull));
        const uint64_t tls = (c.rax != 0ull) ? c.rax : l64(0x0528BC30ull);
        const uint64_t alloc = l64(tls + 0x58ull);
        c.rcx = alloc; c.rdx = data; c.r8 = (uint32_t)(cnt * 8u + 8u);
        push64(c, 0x02D73BDAull); ac_dispatch(c, l64(l64(alloc) + 0x10ull));
        c.rsp = addv(c, c.rsp, 0x28ull, 8);
        s64(self, 0x046FB788ull);
        s32(self + 8ull, 0u);
    }
    c.rbx = sv_rbx; c.rsi = sv_rsi; c.rdi = sv_rdi;
    c.rsp += 8;
}

static void override_02DE8640(CPUContext& c) {
    // Complete PE 0x02DE8640..0x02DE86B9 (3-chunk .pdata-split handle release).
    const uint64_t sv_rbx = c.rbx, sv_rdi = c.rdi;
    const uint64_t self = c.rcx;
    c.rsp = subv(c, c.rsp, 0x48ull, 8);
    if (l8(self + 8ull) == 0u) {
        s64(self, 0ull);
    } else {
        c.rcx = self;
        push64(c, 0x02DE865Bull); ac_dispatch(c, 0x02DE8C90ull);
        const uint32_t flag = (c.al != 0u) ? 3u : 1u;
        c.rcx = self; c.rdx = c.rsp + 0x20ull;
        push64(c, 0x02DE8675ull); ac_dispatch(c, 0x02DE85E0ull);
        c.rcx = c.rax; c.rdx = flag; c.r8 = 1u;
        push64(c, 0x02DE8683ull); ac_dispatch(c, 0x02D8DC00ull);
        const uint64_t p = l64(c.rsp + 0x30ull);
        if ((p & 1ull) != 0ull) {
            c.rcx = p & ~1ull;
            push64(c, 0x02DE869Bull); ac_dispatch(c, 0x02D89410ull);
        }
        s8(self + 8ull, 0u);
        s64(self, 0ull);
    }
    c.rsp = addv(c, c.rsp, 0x48ull, 8);
    c.rbx = sv_rbx; c.rdi = sv_rdi;
    c.rsp += 8;
}

static void override_02D73810(CPUContext& c) {
    // Complete PE 0x02D73810..0x02D738AD (3-chunk .pdata-split container dtor).
    const uint64_t sv_rbx = c.rbx, sv_rsi = c.rsi, sv_r14 = c.r14;
    const uint64_t self = c.rcx;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rcx = self + 0x10ull;
    push64(c, 0x02D7382Cull); ac_dispatch(c, 0x02D73B90ull);
    push64(c, 0x02D73831ull); ac_dispatch(c, 0x02D78100ull);
    const uint64_t alloc = c.rax;
    int32_t i = (int32_t)l32(self + 8ull) - 1;
    const uint64_t base = l64(self);
    for (; i >= 0; --i) {
        c.rcx = base + 0x10ull + (uint64_t)((int64_t)i * 0x30ll);
        push64(c, 0x02D7385Eull); ac_dispatch(c, 0x02DE8640ull);
    }
    const uint32_t cap = l32(self + 0xCull);
    s32(self + 8ull, 0u);
    if ((int32_t)cap >= 0) {
        c.rcx = alloc; c.rdx = l64(self);
        c.r8 = (uint32_t)((cap & 0x3FFFFFFFu) * 0x30u);
        push64(c, 0x02D73892ull); ac_dispatch(c, l64(l64(alloc) + 0x20ull));
    }
    s64(self, 0ull);
    s32(self + 0xCull, 0x80000000u);
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = sv_rbx; c.rsi = sv_rsi; c.r14 = sv_r14;
    c.rsp += 8;
}

static void override_02E13570(CPUContext& c) {
    // Complete PE 0x02E13570..0x02E135D2 (3-chunk .pdata-split ostream::write cstr).
    const uint64_t sv_rbx = c.rbx, sv_rsi = c.rsi, sv_rdi = c.rdi;
    const uint64_t self = c.rcx;
    const uint64_t str = c.rdx;
    if (str == 0ull) {
        const uint64_t fn = l64(l64(self) + 0x20ull);
        c.rcx = self; c.rdx = 0x034F7AA4ull; c.r8 = 6u;
        c.rbx = sv_rbx; c.rsi = sv_rsi; c.rdi = sv_rdi;
        ac_dispatch(c, fn);
        return;
    }
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rcx = str;
    push64(c, 0x02E13595ull); ac_dispatch(c, 0x02D7E8C0ull);
    const uint32_t len = (uint32_t)c.eax;
    const uint64_t fn = l64(l64(self) + 0x20ull);
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rcx = self; c.rdx = str; c.r8 = len;
    c.rbx = sv_rbx; c.rsi = sv_rsi; c.rdi = sv_rdi;
    ac_dispatch(c, fn);
}

static void override_02E0FD10(CPUContext& c) {
    // Complete PE 0x02E0FD10..0x02E0FDAC (overlapping .pdata split with cold body 0x02E0FD36..0x02E0FDA4).
    const uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi;
    const uint64_t sv_rdi = c.rdi, sv_r14 = c.r14, sv_r15 = c.r15;
    const uint64_t self = c.rcx;
    const uint64_t name = c.rdx;
    if (name == 0ull) {
        c.rax = 0ull;
        c.rsp += 8;
        return;
    }
    c.rsp = subv(c, c.rsp, 0x38ull, 8);
    c.rcx = self; c.rdx = name;
    push64(c, 0x02E0FD31ull); ac_dispatch(c, 0x02E10E80ull);
    uint64_t found = c.rax;
    if (found == 0ull) {
        c.rcx = self + 0x30ull;
        push64(c, 0x02E0FD54ull); ac_dispatch(c, l64(0x034925C0ull));
        const int32_t cnt = (int32_t)l32(self + 0x70ull);
        for (int32_t i = 0; i < cnt; ++i) {
            const uint64_t arr = l64(self + 0x68ull);
            const uint64_t cand = l64(arr + (uint64_t)i * 8ull);
            c.rcx = cand; c.rdx = name;
            push64(c, 0x02E0FD72ull); ac_dispatch(c, 0x02D8AB90ull);
            if ((int32_t)c.eax == 0) {
                found = cand;
                break;
            }
        }
        c.rcx = self + 0x30ull;
        push64(c, 0x02E0FD8Dull); ac_dispatch(c, l64(0x034925C8ull));
    }
    c.rax = found;
    c.rsp = addv(c, c.rsp, 0x38ull, 8);
    c.rbx = sv_rbx; c.rbp = sv_rbp; c.rsi = sv_rsi;
    c.rdi = sv_rdi; c.r14 = sv_r14; c.r15 = sv_r15;
    c.rsp += 8;
}

static void override_02DE3320(CPUContext& c) {
    // Complete PE 0x02DE3320..0x02DE33B2 (3-chunk .pdata-split string-slice compare).
    const uint64_t a_ptr = c.rcx, b_ptr = c.rdx;
    const uint64_t a_beg = l64(a_ptr), b_beg = l64(b_ptr);
    if (a_beg == b_beg) {
        const int64_t diff = (int64_t)l64(a_ptr + 8ull) - (int64_t)l64(b_ptr + 8ull);
        c.rax = (diff == 0) ? 0u : ((diff > 0) ? 1u : 0xFFFFFFFFu);
        c.rsp += 8;
        return;
    }
    const uint64_t sv_rbx = c.rbx, sv_rdi = c.rdi;
    const int32_t len_a = (int32_t)l32(a_ptr + 8ull) - (int32_t)a_beg;
    const int32_t len_b = (int32_t)l32(b_ptr + 8ull) - (int32_t)b_beg;
    const int32_t min_len = (len_a < len_b) ? len_a : len_b;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rcx = a_beg; c.rdx = b_beg; c.r8 = (uint64_t)(int64_t)min_len;
    push64(c, 0x02DE337Dull); ac_dispatch(c, 0x02D7DBB0ull);
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    uint32_t res = (uint32_t)c.eax;
    if (res == 0u && len_a != len_b) {
        res = (len_a < len_b) ? 0xFFFFFFFFu : 1u;
    }
    c.rax = res;
    c.rbx = sv_rbx; c.rdi = sv_rdi;
    c.rsp += 8;
}

static uint64_t reg49af780_get_cat(CPUContext& c, uint64_t cat_va) {
    const uint64_t reg = 0x1449AF780ull;
    if (l8(0x1449B2398ull) == 0) {
        c.rcx = reg;
        c.rsp -= 0x20ull;
        push64(c, 0x0006EBC4ull);
        ac_dispatch(c, 0x00B100C0ull);
        c.rsp += 0x20ull;
        s8(0x1449B2398ull, 1u);
    }
    c.rcx = reg + 0x28ull;
    c.rdx = cat_va;
    c.rsp -= 0x20ull;
    push64(c, 0x00B3612Dull);
    ac_dispatch(c, 0x00B34FE0ull);
    c.rsp += 0x20ull;
    return c.rax;
}

static uint64_t reg49af780_get_sub(CPUContext& c, uint64_t cat, uint64_t sub_va) {
    c.rcx = cat + 0x10ull;
    c.rdx = sub_va;
    c.rsp -= 0x20ull;
    push64(c, 0x00B3613Eull);
    ac_dispatch(c, 0x00B35060ull);
    c.rsp += 0x20ull;
    return c.rax;
}

static void override_0006EBA0(CPUContext& c) {
    // .CRT$XCU 0x3496590: bypasses emitter.py crc32v(w*8) bug (hashes "Default").
    uint64_t cat = reg49af780_get_cat(c, 0x1434C9F88ull); // "Default"
    s64(0x1449AF528ull, cat);
    c.rsp += 8;
}

static void override_0006EC70(CPUContext& c) {
    // .CRT$XCU 0x3496558: bypasses emitter.py crc32v(w*8) bug ("Default"/"DepthOnly").
    uint64_t cat = reg49af780_get_cat(c, 0x1434C9F88ull); // "Default"
    uint64_t sub = reg49af780_get_sub(c, cat, 0x143520488ull); // "DepthOnly"
    s64(0x1449AF720ull, sub);
    c.rsp += 8;
}

static void override_0006EE00(CPUContext& c) {
    // .CRT$XCU 0x3496550: bypasses emitter.py crc32v(w*8) bug ("Deferred"/"GBuffer").
    uint64_t cat = reg49af780_get_cat(c, 0x14351E8B0ull); // "Deferred"
    uint64_t sub = reg49af780_get_sub(c, cat, 0x14351ECC0ull); // "GBuffer"
    s64(0x1449AF500ull, sub);
    c.rsp += 8;
}

static void override_0006F950(CPUContext& c) {
    // .CRT$XCU 0x3496588: bypasses emitter.py crc32v(w*8) bug (binds "Default" -> 0x410BEE8).
    uint64_t cat = reg49af780_get_cat(c, 0x1434C9F88ull); // "Default"
    s64(cat, 0x14410BEE8ull);
    s8(0x1449AE47Dull, 1u);
    c.rsp += 8;
}

static void override_03268100(CPUContext& c) {
    // PE 0x03268100 (ucrtbase atof): avoids broken 32-bit bsrv() in ac_runtime.hpp:385
    // inside sub_032639D8's big_integer float parser.
    double val = 0.0;
    if (c.rcx) {
        const char* s = reinterpret_cast<const char*>(xlate(c.rcx));
        char* end = nullptr;
        errno = 0;
        val = std::strtod(s, &end);
    }
    std::memset(&c.xmm[0], 0, 16);
    std::memcpy(&c.xmm[0].u64[0], &val, 8);
    c.rsp += 8;
}

static void override_03268218(CPUContext& c) {
    // PE 0x03268218 (ucrtbase parse_floating_point<c_string_character_source<char>, double>).
    // rcx=locale, rdx=source ({ptr, endptr_out}), r8=double* out. Returns SLD_STATUS.
    uint64_t src_obj = c.rdx;
    uint64_t out_ptr = c.r8;
    if (!src_obj || !out_ptr) {
        if (src_obj) {
            uint64_t ep = l64(src_obj + 8ull);
            if (ep) s64(ep, l64(src_obj));
        }
        c.rax = 1u; // SLD_NODIGITS
        c.rsp += 8;
        return;
    }
    uint64_t cur_guest = l64(src_obj);
    const char* s = cur_guest ? reinterpret_cast<const char*>(xlate(cur_guest)) : "";
    char* end = const_cast<char*>(s);
    errno = 0;
    double val = std::strtod(s, &end);
    uint64_t new_guest = cur_guest + (uint64_t)(end - s);
    s64(src_obj, new_guest);
    uint64_t ep = l64(src_obj + 8ull);
    if (ep) s64(ep, new_guest);
    uint64_t bits = 0;
    std::memcpy(&bits, &val, 8);
    s64(out_ptr, bits);
    if (end == s) c.rax = 1u; // SLD_NODIGITS
    else if (errno == ERANGE) c.rax = (std::fabs(val) == HUGE_VAL) ? 3u : 2u; // OVERFLOW / UNDERFLOW
    else c.rax = 0u; // SLD_OK
    c.rsp += 8;
}

static void override_033824F0(CPUContext& c) {
    // libcurl dprintf_formatf(data=rcx, stream=rdx, fmt=r8, va_list=r9).
    // Bypasses quarantined sub_03381DA0 (dprintf_Pass1) and sub_03381CC0.
    const uint64_t data = c.rcx;
    const uint64_t stream = c.rdx;
    const uint64_t fmt = c.r8;
    const uint64_t ap = c.r9;
    const uint64_t saved_rsp = c.rsp;
    char buf[4096];
    std::memset(buf, 0, sizeof(buf));
    c.rcx = (uint64_t)(uintptr_t)buf;
    c.rdx = sizeof(buf);
    c.r8 = fmt;
    c.r9 = ap;
    override_005D8D80(c);
    c.rsp = saved_rsp;
    size_t len = (size_t)c.rax;
    if (len >= sizeof(buf)) len = sizeof(buf) - 1;
    uint64_t stream_rva = (stream >= kImageBase && stream - kImageBase < kSizeOfImage)
                        ? (stream - kImageBase) : stream;
    if (stream_rva == 0x03381940ull) {
        uint64_t cur = l64(data + 0x0ull);
        uint64_t cnt = l64(data + 0x8ull);
        uint64_t max = l64(data + 0x10ull);
        for (size_t i = 0; i < len && cnt < max; ++i) {
            s8(cur++, (uint8_t)buf[i]);
            ++cnt;
        }
        s64(data + 0x0ull, cur);
        s64(data + 0x8ull, cnt);
    } else if (stream != 0ull) {
        for (size_t i = 0; i < len; ++i) {
            c.rcx = (uint8_t)buf[i];
            c.rdx = data;
            push64(c, 0x03382E9Full);
            ac_dispatch(c, stream);
        }
    }
    c.rax = (uint32_t)len;
    c.rsp = saved_rsp + 8;
}

static void override_0317F2CF(CPUContext& c) {
    // Mid-chunk JSON string-escape loop inside [0x0317F2C0..0x0317F451)
    // (root 0x0317F1A0). Uses embedded switch tables at 0x317F3D8 / 0x317F3FC.
    uint64_t rdi = c.rdi;
    uint64_t rbx = c.rbx;
    const uint8_t end_ch = c.sil;
    if (l8(rdi) != end_ch) {
        while (true) {
            uint8_t ch = l8(rdi);
            if (ch <= 0x1Fu || ch == 0x22u || ch == 0x5Cu) {
                s8(rbx, '\\');
                ++rdi;
                switch (ch) {
                    case 0x08u: s8(rbx + 1ull, 'b');  rbx += 2ull; break;
                    case 0x09u: s8(rbx + 1ull, 't');  rbx += 2ull; break;
                    case 0x0Au: s8(rbx + 1ull, 'n');  rbx += 2ull; break;
                    case 0x0Cu: s8(rbx + 1ull, 'f');  rbx += 2ull; break;
                    case 0x0Du: s8(rbx + 1ull, 'r');  rbx += 2ull; break;
                    case 0x22u: s8(rbx + 1ull, '"');  rbx += 2ull; break;
                    case 0x27u: s8(rbx + 1ull, '\''); rbx += 2ull; break;
                    case 0x5Cu: s8(rbx + 1ull, '\\'); rbx += 2ull; break;
                    default: {
                        const uint64_t saved_rdi = rdi, saved_rbx = rbx;
                        c.rdi = rdi; c.rbx = rbx;
                        c.r9 = ch;
                        c.r8 = 0x038BDF7Cull;
                        c.rdx = 6ull;
                        c.rcx = rbx + 1ull;
                        push64(c, 0x0317F38Bull);
                        ac_dispatch(c, 0x0063BEC0ull);
                        rdi = saved_rdi;
                        rbx = saved_rbx + 6ull;
                        break;
                    }
                }
            } else {
                s8(rbx, ch);
                ++rbx;
                ++rdi;
            }
            if (l8(rdi) == 0u) break;
        }
    }
    c.rdi = rdi;
    c.rbx = rbx;
    c.rdx = c.r15;
    s64(c.rsp + 0x28ull, rbx);
    c.rcx = c.rsp + 0x20ull;
    push64(c, 0x0317F3AAull);
    ac_dispatch(c, 0x031B0170ull);
    if (l64(c.rsp + 0x50ull) >= 0x10ull) {
        c.rcx = l64(c.rsp + 0x38ull);
        push64(c, 0x0317F3BCull);
        ac_dispatch(c, 0x00820020ull);
    }
    c.rax = c.r15;
    c.rcx = l64(c.rsp + 0x58ull) ^ c.rsp;
    push64(c, 0x0317F3CCull);
    ac_dispatch(c, 0x03244F20ull);
    c.rsp = addv(c, c.rsp, 0x68ull, 8);
    c.r15 = pop64(c);
    c.rdi = pop64(c);
    c.rsi = pop64(c);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_031DDABA(CPUContext& c) {
    // Quarantined chained epilogue chunk starting at 0x031DDABA: `c3` (ret),
    // followed by alignment `90` and an embedded switch jump table.
    c.rsp += 8;
}

static void override_02D7B8F0(CPUContext& c) {
    // Frameless NO_PDATA Havok hkTransform::setMul(out=rcx, a=rdx, b=r8)
    // (leaf_step stops at 0x2D7B921 mulps). Copy inputs first to handle aliasing.
    float a[16], b[16], out[16];
    std::memcpy(a, (const void*)xlate(c.rdx), 64);
    std::memcpy(b, (const void*)xlate(c.r8), 64);
    for (int col = 3; col >= 0; --col) {
        const float* bc = &b[col * 4];
        for (int row = 0; row < 4; ++row) {
            out[col * 4 + row] = bc[1] * a[4 + row] + bc[0] * a[row] + bc[2] * a[8 + row];
        }
    }
    for (int row = 0; row < 4; ++row) {
        out[12 + row] += a[12 + row];
    }
    std::memcpy((void*)xlate(c.rcx), out, 64);
    c.rsp += 8;
}

static void override_02F60E30(CPUContext& c) {
    // Frameless NO_PDATA Havok flag updater (leaf_step stops at 0x2F60E69 comiss).
    const uint64_t obj = c.rcx;
    const float fmax = lf32(0x03560F8Cull);
    uint32_t r8 = ((l16(obj + 0x36ull) & 0x7FFFu) != 0u) ? 0x100000u : 0u;
    if (l8(obj + 0x30ull) != 0u) r8 |= (1u << 21);
    const float f40 = lf32(obj + 0x40ull);
    if (!std::isnan(fmax) && !std::isnan(f40) && fmax > f40) r8 |= (1u << 22);
    const uint32_t cur = l32(obj + 0x2Cull);
    if (l8(obj + 0x48ull) == 2u || (cur & 0x800000u) != 0u) r8 |= (1u << 23);
    const uint32_t raw_fx = (uint32_t)(int32_t)(int16_t)l16(obj + 0x4Cull) << 16;
    float fx = 0.0f;
    std::memcpy(&fx, &raw_fx, 4);
    if (!std::isnan(fx) && fx != 0.0f) r8 |= (1u << 24);
    if (l64(obj + 0x58ull) != 0ull) r8 |= (1u << 25);
    s32(obj + 0x2Cull, (cur & 0xFC0FFFFFu) | r8);
    c.rsp += 8;
}

static void override_010C6560(CPUContext& c) {
    // PE [0x010C6560..0x010C660C) overlaps chained tail [0x010C6452..0x010C660C)
    // of root 0x010C63C0; lift_to_cpp20.py unit_segments() sorted 0x010C6452 first.
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rdx = l64(0x4186350ull); c.rcx = 0x47B0820ull; push64(c, 0x10C6577ull); ac_dispatch(c, 0x8511B0ull);
    c.rdx = l64(0x4190200ull); c.rcx = 0x47B0820ull; push64(c, 0x10C658Aull); ac_dispatch(c, 0x8511B0ull);
    c.rdx = l64(0x41747D0ull); c.rcx = 0x47B0820ull; push64(c, 0x10C659Dull); ac_dispatch(c, 0x8511B0ull);
    c.rdx = l64(0x4170FB0ull); c.rcx = 0x47B0820ull; push64(c, 0x10C65B0ull); ac_dispatch(c, 0x8511B0ull);
    c.rdx = l64(0x416CD90ull); c.rcx = 0x47B0820ull; push64(c, 0x10C65C3ull); ac_dispatch(c, 0x8511B0ull);
    c.rdx = l64(0x41730C0ull); c.rcx = 0x47B0820ull; push64(c, 0x10C65D6ull); ac_dispatch(c, 0x8511B0ull);
    c.r9 = 0u; c.rdx = 0x4187BA0ull; c.r8b = 1u; c.rcx = 0x47B0820ull; push64(c, 0x10C65EFull); ac_dispatch(c, 0x8519B0ull);
    c.r9 = 0u; c.rdx = 0x4181A10ull; c.r8b = 1u; c.rcx = 0x47B0820ull;
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    ac_dispatch(c, 0x8519B0ull);
}

static void override_02E32A70(CPUContext& c) {
    // Complete PE 0x02E32A70..0x02E32AF5 (3-chunk .pdata-split: 2E32A70, 2E32A8C, 2E32AEA).
    const uint64_t sv_rbx = c.rbx, sv_rsi = c.rsi, sv_rdi = c.rdi;
    const uint64_t rdi = c.rcx;
    const uint64_t rsi = c.rdx;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rcx = rsi;
    push64(c, 0x02E32A88ull); ac_dispatch(c, 0x02E33F50ull);
    if (c.eax != 0u) {
        const uint64_t rbx = rdi + 0x88ull;
        push64(c, 0x02E32A9Dull); ac_dispatch(c, 0x02D78100ull);
        const uint64_t alloc = c.rax;
        const uint32_t cap = l32(rbx + 0xCull) & 0x3FFFFFFFu;
        if (l32(rbx + 0x8ull) == cap) {
            c.rcx = alloc; c.rdx = rbx; c.r8 = 8u;
            push64(c, 0x02E32ABFull); ac_dispatch(c, 0x02D789F0ull);
        }
        const int64_t idx = (int64_t)(int32_t)l32(rbx + 0x8ull);
        const uint64_t buf = l64(rbx);
        s64(buf + (uint64_t)idx * 8ull, rsi);
        s32(rbx + 0x8ull, (uint32_t)((int32_t)idx + 1));
        c.rcx = rdi + 0x98ull;
        push64(c, 0x02E32AD9ull); ac_dispatch(c, 0x02E11660ull);
        c.rcx = rdi + 0xB8ull;
        push64(c, 0x02E32AE5ull); ac_dispatch(c, 0x02E36090ull);
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = sv_rbx; c.rsi = sv_rsi; c.rdi = sv_rdi;
    c.rsp += 8;
}

static void override_02DE50C0(CPUContext& c) {
    // Complete PE 0x02DE50C0..0x02DE521E (2-chunk .pdata-split bucket table rehash).
    const uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi, sv_rdi = c.rdi, sv_r14 = c.r14;
    const uint64_t tbl = c.rcx;
    const int32_t req = ((int32_t)c.edx > 4) ? (int32_t)c.edx : 4;
    uint32_t d = (uint32_t)(req * 2 - 1);
    d |= d >> 16; d |= d >> 8; d |= d >> 4; d |= d >> 2; d |= d >> 1;
    const uint32_t new_mask = d;
    const uint32_t new_cap = d + 1u;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rcx = l32(0x0528BC38ull);
    push64(c, 0x02DE5119ull); ac_dispatch(c, l64(0x03492660ull));
    const uint64_t tls = (c.rax != 0ull) ? c.rax : l64(0x0528BC30ull);
    const uint64_t alloc = l64(tls + 0x58ull);
    c.rcx = alloc; c.rdx = new_cap * 8u;
    push64(c, 0x02DE5135ull); ac_dispatch(c, l64(l64(alloc) + 8ull));
    const uint64_t new_buf = c.rax;
    for (int32_t i = 0; i < (int32_t)new_cap; ++i) {
        s32(new_buf + (uint64_t)i * 8ull + 4ull, 0xFFFFFFFFu);
    }
    const uint64_t old_buf = l64(tbl);
    s64(tbl, new_buf);
    if ((int32_t)l32(old_buf + 4ull) == -2) {
        s32(tbl + 8ull, new_mask);
    } else {
        const int32_t old_mask = (int32_t)l32(tbl + 8ull);
        s32(tbl + 8ull, new_mask);
        const int32_t old_cap = old_mask + 1;
        for (int32_t i = 0; i < old_cap; ++i) {
            const int32_t val = (int32_t)l32(old_buf + (uint64_t)i * 8ull + 4ull);
            if (val >= 0) {
                const uint32_t h = l32(old_buf + (uint64_t)i * 8ull);
                uint32_t idx = h & new_mask;
                while ((int32_t)l32(new_buf + (uint64_t)idx * 8ull + 4ull) >= 0) {
                    idx = (idx + 1u) & new_mask;
                }
                s32(new_buf + (uint64_t)idx * 8ull, h);
                s32(new_buf + (uint64_t)idx * 8ull + 4ull, (uint32_t)val);
            }
        }
        c.rcx = l32(0x0528BC38ull);
        push64(c, 0x02DE51E5ull); ac_dispatch(c, l64(0x03492660ull));
        const uint64_t tls2 = (c.rax != 0ull) ? c.rax : l64(0x0528BC30ull);
        const uint64_t alloc2 = l64(tls2 + 0x58ull);
        c.rcx = alloc2; c.rdx = old_buf; c.r8 = (uint32_t)(old_mask * 8 + 8);
        push64(c, 0x02DE5205ull); ac_dispatch(c, l64(l64(alloc2) + 0x10ull));
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = sv_rbx; c.rbp = sv_rbp; c.rsi = sv_rsi; c.rdi = sv_rdi; c.r14 = sv_r14;
    c.rsp += 8;
}

static void override_0064A9F0(CPUContext& c) {
    // Complete PE 0x0064A9F0..0x0064AAD6 (5-chunk .pdata-split ring-buffer resize).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi, saved_r14 = c.r14;
    const uint64_t rb = c.rcx;
    const int32_t new_cap = (int32_t)c.rdx;
    const uint8_t keep = (uint8_t)(c.r8 & 0xFFu);
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    if ((int32_t)l32(rb + 0x14ull) == new_cap) {
        if (keep == 0u) {
            s64(rb + 0xCull, 0ull);
            s32(rb + 0x8ull, 0u);
        }
    } else {
        const int32_t old_cnt = (int32_t)l32(rb + 0x8ull);
        const int32_t keep_cnt = (old_cnt < new_cap) ? old_cnt : new_cap;
        if (keep != 0u && keep_cnt > 0) {
            c.rcx = (uint32_t)(new_cap * 8);
            c.rdx = 1u;
            c.r8 = 1u;
            c.r9 = l32(0x047A8C4Cull);
            push64(c, 0x0064AA62ull);
            ac_dispatch(c, 0x0081FFB0ull);
            const uint64_t new_buf = c.rax;
            c.rcx = rb;
            c.rdx = new_buf;
            c.r8 = (uint32_t)new_cap;
            push64(c, 0x0064AA73ull);
            ac_dispatch(c, 0x00644830ull);
            const uint64_t old_buf = l64(rb);
            s64(rb + 0xCull, 0ull);
            s32(rb + 0x8ull, 0u);
            if (old_buf != 0ull) {
                c.rcx = old_buf;
                push64(c, 0x0064AA89ull);
                ac_dispatch(c, 0x00820020ull);
            }
            s64(rb, new_buf);
            s32(rb + 0x14ull, (uint32_t)new_cap);
            s32(rb + 0x8ull, (uint32_t)keep_cnt);
            s32(rb + 0xCull, (uint32_t)keep_cnt);
        } else {
            s64(rb + 0xCull, 0ull);
            s32(rb + 0x8ull, 0u);
            const uint64_t old_buf = l64(rb);
            if (old_buf != 0ull) {
                c.rcx = old_buf;
                push64(c, 0x0064AAB2ull);
                ac_dispatch(c, 0x00820020ull);
            }
            s64(rb, 0ull);
            s32(rb + 0x14ull, 0u);
            c.rcx = rb;
            c.rdx = (uint32_t)new_cap;
            push64(c, 0x0064AAC2ull);
            ac_dispatch(c, 0x00641A50ull);
        }
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi;
    c.rdi = saved_rdi; c.r14 = saved_r14;
    c.rsp += 8;
}

static void override_00642480(CPUContext& c) {
    // Complete PE 0x00642480..0x0064259A (3-chunk .pdata-split locked ring-buffer enqueue).
    const uint64_t saved_rbx = c.rbx, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t self = c.rcx;
    const uint64_t vec = c.rdx;
    if ((l32(vec + 8ull) & 0x1FFFFFFFu) == 0u) {
        c.rsp += 8;
        return;
    }
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rcx = self;
    push64(c, 0x006424A7ull);
    ac_dispatch(c, 0x005D45B0ull);
    const int32_t avail = (int32_t)l32(self + 0x3Cull) - (int32_t)l32(self + 0x30ull);
    const int32_t req = (int32_t)(l32(vec + 8ull) & 0x1FFFFFFFu);
    if (avail < req) {
        c.rcx = self + 0x28ull;
        c.rdx = (uint32_t)((int32_t)l32(self + 0x3Cull) + 0x400);
        c.r8 = 1u;
        push64(c, 0x006424D1ull);
        ac_dispatch(c, 0x0064A9F0ull);
    }
    const uint64_t vh = l64(vec + 8ull);
    const uint64_t base = (((vh >> 62) & 1u) != 0u && ((vh >> 61) & 1u) == 0u)
                              ? (vec + l64(vec))
                              : l64(vec);
    const uint64_t n = (vh & 0x1FFFFFFFull);
    for (uint64_t i = 0ull; i < n; ++i) {
        const int32_t cap = (int32_t)l32(self + 0x3Cull);
        if (cap > (int32_t)l32(self + 0x30ull)) {
            const int32_t wi = (int32_t)l32(self + 0x34ull);
            s64(l64(self + 0x28ull) + ((int64_t)wi << 3), l64(base + i * 8ull));
            s32(self + 0x30ull, l32(self + 0x30ull) + 1u);
            s32(self + 0x34ull, (uint32_t)((wi + 1) % cap));
        }
    }
    const uint32_t add_cnt = l32(vec + 8ull) & 0x1FFFFFFFu;
    __atomic_fetch_add((uint32_t*)xlate(self + 0x40ull), add_cnt, __ATOMIC_SEQ_CST);
    if (self != 0ull) {
        c.rcx = self;
        push64(c, 0x00642590ull);
        ac_dispatch(c, 0x005D7E80ull);
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = saved_rbx; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_00649EE0(CPUContext& c) {
    // Complete PE 0x00649EE0..0x00649F8F (3-chunk .pdata-split locked entry release).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t self = c.rcx;
    const uint64_t entry = c.rdx;
    const uint64_t lock = self + 0x118ull;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rcx = lock;
    push64(c, 0x00649F09ull);
    ac_dispatch(c, 0x005D45B0ull);
    uint64_t ret_obj = 0ull;
    const uint32_t fl = l32(entry + 0xCull);
    bool handled = false;
    if ((fl & 0x0FFFFFFFu) != 0u || ((fl >> 28) & 1u) != 0u) {
        c.rcx = self;
        c.rdx = entry;
        push64(c, 0x00649F25ull);
        ac_dispatch(c, 0x0064ABD0ull);
        if ((c.rax & 0xFFu) != 0u) {
            ret_obj = 0ull;
            handled = true;
        }
    }
    if (!handled) {
        ret_obj = l64(entry);
        if (ret_obj != 0ull) {
            c.rcx = ret_obj;
            push64(c, 0x00649F3Eull);
            ac_dispatch(c, l64(l64(ret_obj) + 0x50ull));
        }
        __atomic_fetch_and((uint32_t*)xlate(entry + 0xCull), ~(1u << 29), __ATOMIC_SEQ_CST);
        c.rcx = self;
        c.rdx = entry;
        push64(c, 0x00649F6Bull);
        ac_dispatch(c, 0x006421A0ull);
    }
    if (lock != 0ull) {
        c.rcx = lock;
        push64(c, 0x00649F82ull);
        ac_dispatch(c, 0x005D7E80ull);
    }
    c.rax = ret_obj;
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_0063F300(CPUContext& c) {
    // Complete PE 0x0063F300..0x0063F3A1 (3-chunk .pdata-split observer notify under rwlock).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t self = c.rcx;
    const uint32_t arg1 = (uint32_t)c.rdx;
    const uint32_t arg2 = (uint32_t)c.r8;
    c.rsp = subv(c, c.rsp, 0x38ull, 8);
    uint32_t* lock_ptr = (uint32_t*)xlate(self);
    while (true) {
        if ((__atomic_load_n(lock_ptr, __ATOMIC_SEQ_CST) & 0x7FF00000u) == 0u) {
            uint32_t old = __atomic_fetch_add(lock_ptr, 1u, __ATOMIC_SEQ_CST);
            if (((old + 1u) & 0x7FF00000u) == 0u) break;
            __atomic_fetch_sub(lock_ptr, 1u, __ATOMIC_SEQ_CST);
        }
        __asm__ volatile("yield");
    }
    const uint64_t head = self + 8ull;
    uint64_t node = l64(head + 8ull);
    while (node != head) {
        const uint64_t next = l64(node + 8ull);
        const uint64_t vtbl = l64(node);
        c.rcx = node;
        c.rdx = arg1;
        c.r8 = arg2;
        push64(c, 0x0063F373ull);
        ac_dispatch(c, l64(vtbl + 8ull));
        node = next;
    }
    __atomic_fetch_sub(lock_ptr, 1u, __ATOMIC_SEQ_CST);
    c.rsp = addv(c, c.rsp, 0x38ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi;
    c.rdi = saved_rdi; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_00644830(CPUContext& c) {
    // Complete PE 0x00644830..0x006448CC (3-chunk .pdata-split ring-buffer pop).
    const uint64_t rb = c.rcx;
    const uint64_t dst = c.rdx;
    int32_t edi = (int32_t)l32(rb + 8ull);
    const int32_t req = (int32_t)c.r8d;
    if (req < edi) edi = req;
    const int32_t head = (int32_t)l32(rb + 0x10ull);
    const int32_t cap = (int32_t)l32(rb + 0x14ull);
    int32_t first = cap - head;
    if (edi < first) first = edi;
    const int32_t rem = edi - first;
    if (first > 0) {
        const uint64_t buf = l64(rb);
        const size_t n1 = (size_t)first * 8u;
        std::memcpy((void*)xlate(dst), (const void*)xlate(buf + (uint64_t)head * 8ull), n1);
        if (rem > 0) {
            std::memcpy((void*)xlate(dst + n1), (const void*)xlate(buf), (size_t)rem * 8u);
        }
        s32(rb + 8ull, (uint32_t)((int32_t)l32(rb + 8ull) - edi));
        s32(rb + 0x10ull, (uint32_t)((head + edi) % cap));
    }
    c.rax = (uint32_t)edi;
    c.rsp += 8;
}

static void override_00649F90(CPUContext& c) {
    // Complete PE 0x00649F90..0x0064A3FA (6-chunk .pdata-split batch release).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi, saved_r12 = c.r12, saved_r13 = c.r13;
    const uint64_t saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t self = c.rcx;
    const uint64_t in_vec = c.rdx;
    c.rsp = subv(c, c.rsp, 0x108ull, 8);
    const uint64_t vec = c.rsp + 0x20ull;
    const uint64_t tag = c.rsp + 0xD0ull;
    const uint64_t tmp_ptr = c.rsp + 0xD8ull;
    uint64_t r9 = 0ull;
    r9 &= 0xFC0000029FFFFFFFull;
    r9 |= 0x0000000280000000ull;
    r9 &= 0x03FFFFFFFFFFFFFFull;
    r9 &= 0xFBFFFFFFFFFFFFFFull;
    r9 |= 0x0400000000000000ull;
    r9 &= 0xF7FFFFFFFFFFFFFFull;
    r9 |= 0x0800000000000000ull;
    r9 &= 0xDFFFFFFFFFFFFFFFull;
    r9 &= 0xBFFFFFFFFFFFFFFFull;
    r9 |= 0x4000000000000000ull;
    const uint32_t cap = (uint32_t)((r9 >> 29) & 0x1FFFFFFFu);
    if (((r9 >> 62) & 1u) != 0u && ((r9 >> 61) & 1u) == 0u) {
        s64(vec, 0x10ull);
    } else {
        s64(vec, vec + 0x10ull);
    }
    uint64_t hdr = ((uint64_t)cap << 29) | (r9 & 0xFC0000001FFFFFFFull);
    hdr = (hdr & 0xF7FFFFFFFFFFFFFFull) | 0x0800000000000000ull;
    s64(vec + 8ull, hdr);

    const uint64_t in_hdr = l64(in_vec + 8ull);
    const uint64_t in_base = (((in_hdr >> 62) & 1u) != 0u && ((in_hdr >> 61) & 1u) == 0u)
                                 ? (in_vec + l64(in_vec))
                                 : l64(in_vec);
    const uint64_t in_cnt = (in_hdr & 0x1FFFFFFFull);
    for (uint64_t i = 0ull; i < in_cnt; ++i) {
        c.rcx = self;
        c.rdx = l64(in_base + i * 8ull);
        push64(c, 0x0064A11Bull);
        ac_dispatch(c, 0x00649EE0ull);
        const uint64_t obj = c.rax;
        if (obj != 0ull) {
            s64(tmp_ptr, obj);
            s64(tag, 0ull);
            s16(tag, 0x4100u);
            s32(tag + 4ull, 0xBB96607Du);
            const uint32_t cur_n = (uint32_t)(l64(vec + 8ull) & 0x1FFFFFFFull);
            c.rcx = vec;
            c.rdx = cur_n;
            c.r8 = 1u;
            c.r9 = tag;
            push64(c, 0x0064A153ull);
            ac_dispatch(c, 0x00643870ull);
            const uint64_t vh = l64(vec + 8ull);
            const uint64_t vdata = (((vh >> 62) & 1u) != 0u && ((vh >> 61) & 1u) == 0u)
                                       ? (vec + l64(vec))
                                       : l64(vec);
            const uint32_t new_n = (uint32_t)(vh & 0x1FFFFFFFull);
            s64(vdata + ((uint64_t)(new_n - 1u) << 3), l64(tmp_ptr));
        }
    }

    if (l32(0x03BF1A78ull) != 1u && l32(0x03BF3500ull) != 0x789ABCDEu) {
        c.rcx = 0x03BF3500ull;
        c.rdx = vec;
        push64(c, 0x0064A1D6ull);
        ac_dispatch(c, 0x00642480ull);
    } else {
        const uint64_t vh = l64(vec + 8ull);
        const uint64_t vdata = (((vh >> 62) & 1u) != 0u && ((vh >> 61) & 1u) == 0u)
                                   ? (vec + l64(vec))
                                   : l64(vec);
        const uint64_t n = (vh & 0x1FFFFFFFull);
        for (uint64_t i = 0ull; i < n; ++i) {
            const uint64_t obj = l64(vdata + i * 8ull);
            if (obj == 0ull) continue;
            uint8_t keep = 0u;
            c.rcx = obj;
            push64(c, 0x0064A278ull);
            ac_dispatch(c, l64(l64(obj) + 0x50ull));
            if (l32(0x047A8C6Cull) == 0u || (int32_t)l32(0x047A8C6Cull) < 0) {
                const uint64_t guard = 0x047A8C6Cull;
                c.rcx = guard;
                push64(c, 0x0064A365ull);
                ac_dispatch(c, 0x03244678ull);
                if (l32(guard) == 0xFFFFFFFFu) {
                    const uint64_t str = 0x034D8F98ull;
                    uint32_t len = 0u;
                    while (l8(str + len) != 0u) ++len;
                    if (l32(0x03BF3550ull) != 0u) {
                        push64(c, 0x0064A3D2ull);
                        ac_dispatch(c, 0x0064F250ull);
                    }
                    c.rcx = 0u;
                    c.rdx = str;
                    c.r8 = len;
                    push64(c, 0x0064A3DFull);
                    ac_dispatch(c, 0x0064D190ull);
                    s32(0x047A8C68ull, (uint32_t)c.rax);
                    c.rcx = guard;
                    push64(c, 0x0064A3F1ull);
                    ac_dispatch(c, 0x03244618ull);
                }
            }
            c.rcx = obj;
            c.rdx = 0x047A8C68ull;
            push64(c, 0x0064A29Dull);
            ac_dispatch(c, l64(l64(obj) + 0x30ull));
            if (c.rax != 0ull) {
                const uint64_t sub = c.rax;
                c.rcx = sub;
                push64(c, 0x0064A2ABull);
                ac_dispatch(c, l64(l64(sub) + 0x08ull));
                keep = (uint8_t)(c.rax & 0xFFu);
            }
            c.rcx = obj;
            c.rdx = 0u;
            push64(c, 0x0064A2BCull);
            ac_dispatch(c, l64(l64(obj) + 0x18ull));
            if (keep == 0u) {
                c.rcx = obj;
                push64(c, 0x0064A2C9ull);
                ac_dispatch(c, 0x00820020ull);
            }
        }
    }

    uint64_t vbuf = l64(vec);
    uint64_t vhdr = l64(vec + 8ull);
    if (((vhdr >> 58) & 1u) != 0u && (vhdr & 0x1FFFFFFFu) > 0u) {
        vhdr &= 0xFFFFFFFFE0000000ull;
    }
    vhdr &= 0xFFFFFFFFE0000000ull;
    s64(vec + 8ull, vhdr);
    if (((vhdr >> 61) & 1u) != 0u && vbuf != 0ull) {
        c.rcx = vbuf;
        push64(c, 0x0064A350ull);
        ac_dispatch(c, 0x00820020ull);
    }
    c.rsp = addv(c, c.rsp, 0x108ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi;
    c.rdi = saved_rdi; c.r12 = saved_r12; c.r13 = saved_r13;
    c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void ac_642DE0_body(CPUContext& c, uint64_t self) {
    // Complete PE 0x00642DE0..0x00642FD6 (3-chunk .pdata-split pending-destroy flush).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi, saved_r14 = c.r14;
    const uint64_t lock = self + 0x118ull;
    c.rsp = subv(c, c.rsp, 0x48ull, 8);
    const uint64_t guid = c.rsp + 0x20ull;
    c.rcx = lock;
    push64(c, 0x00642E02ull);
    ac_dispatch(c, 0x005D45B0ull);
    int32_t ebp = (int32_t)l32(self + 0xB8ull);
    c.rcx = 0x03BF1980ull;
    c.rdx = (uint32_t)ebp;
    c.r8 = (uint32_t)ebp;
    push64(c, 0x00642E19ull);
    ac_dispatch(c, 0x0063F300ull);
    while (ebp > 0) {
        s64(guid, 0ull);
        s64(guid + 8ull, 0ull);
        const int32_t r8 = (int32_t)l32(self + 0xB8ull);
        if (r8 > 0) {
            const int32_t ri = (int32_t)l32(self + 0xC0ull);
            const uint64_t slot = l64(self + 0xB0ull) + ((int64_t)ri << 4);
            const int32_t cap = (int32_t)l32(self + 0xC4ull);
            s32(self + 0xC0ull, (uint32_t)((ri + 1) % cap));
            s32(self + 0xB8ull, (uint32_t)(r8 - 1));
            s64(guid, l64(slot));
            s64(guid + 8ull, l64(slot + 8ull));
        }
        c.rcx = self + 0x150ull;
        c.rdx = guid;
        push64(c, 0x00642E98ull);
        ac_dispatch(c, 0x00644C10ull);
        const uint64_t entry = c.rax;
        if (entry != 0ull) {
            const uint64_t obj = l64(entry);
            if (obj != 0ull) {
                if (((l32(obj + 0x10ull) >> 26) & 1u) == 0u) {
                    __atomic_fetch_or((uint32_t*)xlate(entry + 0xCull), 0x80000000u, __ATOMIC_SEQ_CST);
                } else {
                    const int32_t wi = (int32_t)l32(self + 0xBCull);
                    const int32_t cnt = (int32_t)l32(self + 0xB8ull);
                    const int32_t cap = (int32_t)l32(self + 0xC4ull);
                    if (cap > cnt) {
                        const uint64_t dst = l64(self + 0xB0ull) + ((int64_t)wi << 4);
                        s64(dst, l64(guid));
                        s64(dst + 8ull, l64(guid + 8ull));
                        s32(self + 0xB8ull, (uint32_t)(cnt + 1));
                        s32(self + 0xBCull, (uint32_t)((wi + 1) % cap));
                    }
                }
            } else {
                const uint32_t fl = l32(entry + 0xCull);
                if ((fl & 0x0FFFFFFFu) == 0u && ((fl >> 28) & 1u) == 0u &&
                    ((fl >> 30) & 1u) != 0u && ((fl >> 29) & 1u) == 0u &&
                    l32(entry + 0x8ull) == 0u) {
                    __atomic_fetch_or((uint32_t*)xlate(entry + 0xCull), (1u << 29), __ATOMIC_SEQ_CST);
                    c.rcx = entry;
                    push64(c, 0x00642F78ull);
                    ac_dispatch(c, 0x00640FB0ull);
                    c.rcx = self + 0x150ull;
                    c.rdx = entry;
                    push64(c, 0x00642F87ull);
                    ac_dispatch(c, 0x00647310ull);
                    c.rcx = self + 0x140ull;
                    c.rdx = entry;
                    push64(c, 0x00642F96ull);
                    ac_dispatch(c, 0x00644B30ull);
                    c.rcx = c.rax;
                    c.rdx = entry;
                    push64(c, 0x00642FA1ull);
                    ac_dispatch(c, 0x006447F0ull);
                }
            }
        }
        --ebp;
    }
    if (lock != 0ull) {
        c.rcx = lock;
        push64(c, 0x00642FD1ull);
        ac_dispatch(c, 0x005D7E80ull);
    }
    c.rsp = addv(c, c.rsp, 0x48ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi;
    c.rdi = saved_rdi; c.r14 = saved_r14;
}

static void override_00642DE0(CPUContext& c) {
    ac_642DE0_body(c, c.rcx);
    c.rsp += 8;
}

static void ac_643050_body(CPUContext& c, uint64_t self) {
    // Complete PE 0x00643050..0x0064329B (3-chunk .pdata-split pending-batch flush).
    if (l32(self + 0xFCull) != 0u) return;
    const uint64_t saved_rbx = c.rbx, saved_rsi = c.rsi, saved_rdi = c.rdi;
    c.rsp = subv(c, c.rsp, 0x358ull, 8);
    const uint64_t vec = c.rsp + 0x20ull;
    const uint64_t tag = c.rsp + 0x360ull;
    s32(self + 0xFCull, 1u);
    uint64_t rdx = 0ull;
    rdx &= 0xFC00000C9FFFFFFFull;
    rdx |= 0x0000000C80000000ull;
    rdx &= 0x03FFFFFFFFFFFFFFull;
    rdx &= 0xFBFFFFFFFFFFFFFFull;
    rdx |= 0x0400000000000000ull;
    rdx &= 0xF7FFFFFFFFFFFFFFull;
    rdx |= 0x0800000000000000ull;
    rdx &= 0xDFFFFFFFFFFFFFFFull;
    rdx &= 0xBFFFFFFFFFFFFFFFull;
    rdx |= 0x4000000000000000ull;
    const uint32_t cap = (uint32_t)((rdx >> 29) & 0x1FFFFFFFu);
    if (((rdx >> 62) & 1u) != 0u && ((rdx >> 61) & 1u) == 0u) {
        s64(vec, 0x10ull);
    } else {
        s64(vec, vec + 0x10ull);
    }
    uint64_t hdr = ((uint64_t)cap << 29) | (rdx & 0xFC0000001FFFFFFFull);
    hdr = (hdr & 0xF7FFFFFFFFFFFFFFull) | 0x0800000000000000ull;
    s64(vec + 8ull, hdr);
    const uint64_t lock = self + 0x118ull;
    c.rcx = lock;
    push64(c, 0x00643173ull);
    ac_dispatch(c, 0x005D45B0ull);
    const int32_t avail = (int32_t)l32(self + 0x108ull);
    const int32_t n = (avail < 0x64) ? avail : 0x64;
    s64(tag, 0x0800000800005000ull);
    c.rcx = vec;
    c.rdx = (uint32_t)n;
    c.r8 = tag;
    push64(c, 0x006431B6ull);
    ac_dispatch(c, 0x00646540ull);
    uint64_t h = l64(vec + 8ull);
    h = (h & ~0x1FFFFFFFull) | ((uint64_t)(uint32_t)n & 0x1FFFFFFFull);
    s64(vec + 8ull, h);
    const uint32_t cnt = (uint32_t)(h & 0x1FFFFFFFu);
    c.rcx = 0x03BF19A8ull;
    c.rdx = cnt;
    c.r8 = (uint32_t)avail;
    push64(c, 0x006431E8ull);
    ac_dispatch(c, 0x0063F300ull);
    h = l64(vec + 8ull);
    const uint64_t data = (((h >> 62) & 1u) != 0u && ((h >> 61) & 1u) == 0u)
                              ? (vec + l64(vec))
                              : l64(vec);
    c.rcx = self + 0x100ull;
    c.rdx = data;
    c.r8 = (uint32_t)(h & 0x1FFFFFFFu);
    push64(c, 0x00643234ull);
    ac_dispatch(c, 0x00644830ull);
    if (lock != 0ull) {
        c.rcx = lock;
        push64(c, 0x00643241ull);
        ac_dispatch(c, 0x005D7E80ull);
    }
    c.rcx = self;
    c.rdx = vec;
    push64(c, 0x0064324Eull);
    ac_dispatch(c, 0x00649F90ull);
    s32(self + 0xFCull, 0u);
    h = l64(vec + 8ull);
    if (((h >> 58) & 1u) != 0u && (h & 0x1FFFFFFFu) > 0u) {
        s64(vec + 8ull, h & 0xFFFFFFFFE0000000ull);
    }
    c.rcx = vec;
    c.rdx = 2u;
    push64(c, 0x00643293ull);
    ac_dispatch(c, 0x00644590ull);
    c.rsp = addv(c, c.rsp, 0x358ull, 8);
    c.rbx = saved_rbx; c.rsi = saved_rsi; c.rdi = saved_rdi;
}

static void override_00643050(CPUContext& c) {
    ac_643050_body(c, c.rcx);
    c.rsp += 8;
}

static uint8_t ac_642FE0_body(CPUContext& c, uint64_t self) {
    // Complete PE 0x00642FE0..0x00643044 (inlined broken sub_00642DE0 & sub_00643050).
    if (l32(0x03BF1750ull) != 0x789ABCDEu && l32(0x03BF197Cull) != 0u) {
        return 0u;
    }
    const uint64_t saved_rbx = c.rbx, saved_rdi = c.rdi;
    const uint64_t lock = self + 0x118ull;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rcx = lock;
    push64(c, 0x0064301Bull);
    ac_dispatch(c, 0x005D45B0ull);
    ac_642DE0_body(c, self);
    ac_643050_body(c, self);
    if (lock != 0ull) {
        c.rcx = lock;
        push64(c, 0x00643038ull);
        ac_dispatch(c, 0x005D7E80ull);
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = saved_rbx; c.rdi = saved_rdi;
    return 1u;
}

static void override_00642FE0(CPUContext& c) {
    c.rax = ac_642FE0_body(c, c.rcx);
    c.rsp += 8;
}

static void ac_6432A0_body(CPUContext& c, uint64_t self) {
    // Complete PE 0x006432A0..0x006436B4 (4-chunk .pdata-split flush).
    s32(self + 0x44ull, 1u);
    const int32_t cnt = (int32_t)__atomic_exchange_n((uint32_t*)xlate(self + 0x40ull), 0u, __ATOMIC_SEQ_CST);
    if (cnt <= 0) {
        s32(self + 0x44ull, 0u);
        return;
    }
    log_fatal("6432a0-nz", (uint32_t)cnt, self);
    __builtin_trap();
}

static void override_006432A0(CPUContext& c) {
    ac_6432A0_body(c, c.rcx);
    c.rsp += 8;
}

static void override_0064B170(CPUContext& c) {
    // Complete PE 0x0064B170..0x0064B1AF (guards against inlining of 642FE0/6432A0).
    const uint64_t self = c.rcx;
    const uint32_t new_val = (uint32_t)c.rdx;
    const uint32_t old_val = l32(self + 0xF8ull);
    s32(self + 0xF8ull, new_val);
    if (new_val == 1u && old_val == 0u) {
        ac_642FE0_body(c, self);
        if (l32(0x03BF3500ull) != 0x789ABCDEu) {
            ac_6432A0_body(c, 0x03BF3500ull);
        }
    }
    c.rax = old_val;
    c.rsp += 8;
}

static void ac_node_pool_init_6F8D80(CPUContext& c, uint64_t np, uint32_t count) {
    // Complete PE 0x006F8D80..0x006F8E4F (3-chunk .pdata-split ABA-tagged freelist init).
    if (count == 0u) return;
    const uint64_t bytes = (uint64_t)count << 4;
    uint64_t arr = 0ull;
    if (bytes - 1ull <= 0xFFFFFFFEull) {
        const uint64_t saved_rbx = c.rbx, saved_rdi = c.rdi, saved_rsi = c.rsi;
        c.rsp = subv(c, c.rsp, 0x28ull, 8);
        c.rcx = (uint32_t)bytes;
        c.rdx = 8u;
        c.r8 = 0u;
        c.r9 = 0x42200000u;
        push64(c, 0x006F8DC4ull);
        ac_dispatch(c, 0x0081FFB0ull);
        arr = c.rax;
        c.rsp = addv(c, c.rsp, 0x28ull, 8);
        c.rbx = saved_rbx; c.rdi = saved_rdi; c.rsi = saved_rsi;
    }
    s64(np + 0x18ull, arr);
    if (arr != 0ull) std::memset((void*)xlate(arr), 0, (size_t)bytes);
    uint64_t head = 0ull;
    uint16_t tag = 0u;
    for (uint32_t i = count; i > 0u; --i) {
        const uint64_t node = arr + ((uint64_t)(i - 1u) << 4);
        s64(node, head & 0xFFFFFFFFFFFFull);
        tag = (uint16_t)(tag + 1u);
        head = (node & 0xFFFFFFFFFFFFull) | ((uint64_t)tag << 48);
    }
    __atomic_store_n((uint64_t*)xlate(np + 0x10ull), head, __ATOMIC_SEQ_CST);
}

static void override_006F8D80(CPUContext& c) {
    ac_node_pool_init_6F8D80(c, c.rcx, (uint32_t)c.rdx);
    c.rsp += 8;
}

static void helper_pool_init_6F9(CPUContext& c, uint32_t stride, uint32_t align,
                                 uint64_t vtbl2, uint64_t glob_rva, uint64_t dtor_rva) {
    // Complete PE 0x006F96F0..0x006FB0E8 (13 identical 3-chunk .pdata-split pool init templates).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi, saved_r12 = c.r12, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t pool = c.rcx;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    if (l64(pool) != 0ull) {
        c.rcx = pool;
        push64(c, 0x006F970Cull);
        ac_dispatch(c, dtor_rva);
    }
    const uint32_t count = l32(pool + 8ull);
    c.rcx = 1u;
    c.rdx = (uint32_t)(count * stride);
    c.r8 = align;
    push64(c, 0x006F9721ull);
    ac_dispatch(c, 0x00640130ull);
    const uint64_t data = c.rax;
    s64(pool, data);
    c.rcx = 2u;
    c.rdx = 0x20u;
    c.r8 = 8u;
    push64(c, 0x006F9735ull);
    ac_dispatch(c, 0x00640130ull);
    const uint64_t np = c.rax;
    if (np != 0ull) {
        s64(np + 0x00ull, 0x034E2FF8ull);
        s64(np + 0x10ull, 0ull);
        s16(np + 0x16ull, 0u);
        s64(np + 0x18ull, 0ull);
        ac_node_pool_init_6F8D80(c, np, count);
        s64(np + 0x00ull, vtbl2);
        s64(glob_rva, np);
    }
    s64(pool + 0x10ull, np);
    c.rcx = 2u;
    c.rdx = 0x10u;
    c.r8 = 8u;
    push64(c, 0x006F9793ull);
    ac_dispatch(c, 0x00640130ull);
    const uint64_t hdr = c.rax;
    if (hdr != 0ull) {
        s64(hdr + 0x00ull, 0ull);
        s16(hdr + 0x06ull, 0u);
        s64(hdr + 0x08ull, np != 0ull ? np : l64(glob_rva));
    }
    s64(pool + 0x18ull, hdr);
    const uint64_t mask48 = 0xFFFFFFFFFFFFull;
    for (uint32_t i = 0u; i < count; ++i) {
        const uint64_t h = l64(pool + 0x18ull);
        const uint64_t elem = l64(pool) + (uint64_t)i * (uint64_t)stride;
        const uint64_t npp = l64(h + 8ull);
        uint64_t* np_head = (uint64_t*)xlate(npp + 0x10ull);
        uint64_t node = 0ull;
        while (true) {
            uint64_t cur = __atomic_load_n(np_head, __ATOMIC_SEQ_CST);
            node = cur & mask48;
            if (node == 0ull) break;
            uint16_t tag = (uint16_t)((cur >> 48) + 1u);
            uint64_t next = (l64(node) & mask48) | ((uint64_t)tag << 48);
            if (__atomic_compare_exchange_n(np_head, &cur, next, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) break;
        }
        if (node == 0ull && l64(npp + 0x18ull) == 0ull) {
            c.rcx = 16u;
            c.rdx = 8u;
            c.r8 = 0u;
            c.r9 = 0x42200000u;
            push64(c, 0x006F9879ull);
            ac_dispatch(c, 0x0081FFB0ull);
            node = c.rax;
            if (node != 0ull) s64(node, 0ull);
        }
        s64(node + 8ull, elem);
        uint64_t* h_head = (uint64_t*)xlate(h);
        while (true) {
            uint64_t cur = __atomic_load_n(h_head, __ATOMIC_SEQ_CST);
            uint16_t tag = (uint16_t)((cur >> 48) + 1u);
            s64(node, cur & mask48);
            uint64_t next = (node & mask48) | ((uint64_t)tag << 48);
            if (__atomic_compare_exchange_n(h_head, &cur, next, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) break;
        }
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi;
    c.rdi = saved_rdi; c.r12 = saved_r12; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_006F96F0(CPUContext& c) { helper_pool_init_6F9(c, 0x1B80u, 16u, 0x034E2FF0ull, 0x047A8E70ull, 0x0070A200ull); }
static void override_006F98F0(CPUContext& c) { helper_pool_init_6F9(c, 0x0038u, 8u,  0x034E3018ull, 0x047A8E90ull, 0x0070A520ull); }
static void override_006F9AF0(CPUContext& c) { helper_pool_init_6F9(c, 0x0280u, 8u,  0x034E3020ull, 0x047A8E98ull, 0x0070A830ull); }
static void override_006F9CF0(CPUContext& c) { helper_pool_init_6F9(c, 0x01E0u, 16u, 0x034E2FE0ull, 0x047A8E60ull, 0x0070AB50ull); }
static void override_006F9EF0(CPUContext& c) { helper_pool_init_6F9(c, 0x0630u, 8u,  0x034E2FC0ull, 0x047A8E40ull, 0x0070AE70ull); }
static void override_006FA0F0(CPUContext& c) { helper_pool_init_6F9(c, 0x0920u, 16u, 0x034E2FE8ull, 0x047A8E68ull, 0x0070B1B0ull); }
static void override_006FA2F0(CPUContext& c) { helper_pool_init_6F9(c, 0x0018u, 8u,  0x034E2FD8ull, 0x047A8E58ull, 0x0070B4D0ull); }
static void override_006FA4F0(CPUContext& c) { helper_pool_init_6F9(c, 0x0190u, 8u,  0x034E2FB8ull, 0x047A8E38ull, 0x0070B7E0ull); }
static void override_006FA6F0(CPUContext& c) { helper_pool_init_6F9(c, 0x0050u, 8u,  0x034E2FD0ull, 0x047A8E50ull, 0x0070BB20ull); }
static void override_006FA8F0(CPUContext& c) { helper_pool_init_6F9(c, 0x00F0u, 16u, 0x034E3000ull, 0x047A8E78ull, 0x0070BE40ull); }
static void override_006FAAF0(CPUContext& c) { helper_pool_init_6F9(c, 0x0050u, 8u,  0x034E3010ull, 0x047A8E88ull, 0x0070C160ull); }
static void override_006FACF0(CPUContext& c) { helper_pool_init_6F9(c, 0x01C8u, 8u,  0x034E3008ull, 0x047A8E80ull, 0x0070C470ull); }
static void override_006FAEF0(CPUContext& c) { helper_pool_init_6F9(c, 0x0048u, 8u,  0x034E2FC8ull, 0x047A8E48ull, 0x0070C780ull); }

static void override_00644C10(CPUContext& c) {
    // Complete PE 0x00644C10..0x00644E0C (5-chunk .pdata-split 16B-key dense_hash_map lookup;
    // generated sub_00644C10 dropped fallthrough to sub_00644C3C, leaking 0x48B).
    const uint64_t tbl = c.rcx;
    const uint64_t key_ptr = c.rdx;
    const uint64_t k0 = l64(key_ptr);
    const uint64_t k1 = l64(key_ptr + 8ull);
    if (k0 == 0ull && k1 == 0ull) {
        c.rax = 0ull;
        c.rsp += 8;
        return;
    }
    uint64_t end_slot = 0ull;
    const uint64_t slot = ac_dense16_find(tbl, k0, k1, end_slot);
    if (slot != end_slot) {
        const uint64_t val = l64(slot + 0x10ull);
        if (val != 0ull) {
            c.rax = val;
            c.rsp += 8;
            return;
        }
    }
    const uint64_t saved_rbx = c.rbx, saved_r14 = c.r14, saved_r15 = c.r15;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rcx = 0x03BF11D0ull;
    c.rdx = key_ptr;
    push64(c, 0x00644DCDull);
    ac_dispatch(c, 0x0063C0A0ull);
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = saved_rbx; c.r14 = saved_r14; c.r15 = saved_r15;
    if (c.rax == 0ull) {
        c.rsp += 8;
        return;
    }
    const uint32_t id = l32(c.rax + 0x10ull) & 0x1FFFFFFu;
    if (id == 0u) {
        c.rax = 0ull;
        c.rsp += 8;
        return;
    }
    c.rcx = 0x03BF1AC0ull;
    c.rdx = (uint64_t)(id - 1u);
    dispatch_direct(c, 0x00644BB0ull);
}

static void override_00647310(CPUContext& c) {
    // Complete PE 0x00647310..0x006474B9 (5-chunk .pdata-split 16B-key dense_hash_map::erase).
    const uint64_t tbl = c.rcx;
    const uint64_t k0 = l64(c.rdx + 0x10ull);
    const uint64_t k1 = l64(c.rdx + 0x18ull);
    uint64_t end_slot = 0ull;
    const uint64_t slot = ac_dense16_find(tbl, k0, k1, end_slot);
    if (slot != end_slot) {
        if (slot != 0ull) {
            s64(slot + 0x00ull, l64(tbl + 0x00ull));
            s64(slot + 0x08ull, l64(tbl + 0x08ull));
            s64(slot + 0x10ull, l64(tbl + 0x10ull));
        }
        s64(tbl + 0x40ull, l64(tbl + 0x40ull) + 1ull);
        s8(tbl + 0x72ull, 1u);
    }
    c.rsp += 8;
}

static void override_0064AC40(CPUContext& c) {
    // Complete PE 0x0064AC40..0x0064AD08 (5-chunk .pdata-split ring-buffer push under spinlock).
    const uint64_t mgr = c.rcx;
    const uint64_t payload = c.rdx;
    if ((int32_t)l32(payload + 0xCull) < 0) {
        c.rsp += 8;
        return;
    }
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t lock_va = mgr + 0x118ull;
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rcx = lock_va;
    push64(c, 0x0064AC73ull);
    ac_dispatch(c, 0x005D45B0ull);
    const uint64_t vec = mgr + 0xB0ull;
    if ((int32_t)l32(vec + 0x14ull) <= (int32_t)l32(vec + 0x8ull)) {
        c.rcx = vec;
        c.rdx = (uint64_t)(l32(mgr + 0xC4ull) + 0x800u);
        c.r8 = 1u;
        push64(c, 0x0064ACB5ull);
        ac_dispatch(c, 0x0064AAE0ull);
    }
    const int32_t cap = (int32_t)l32(vec + 0x14ull);
    const int32_t cnt = (int32_t)l32(vec + 0x8ull);
    if (cap > cnt) {
        const int32_t tail = (int32_t)l32(vec + 0xCull);
        const uint64_t dst = l64(vec) + ((uint64_t)(int64_t)tail << 4);
        s64(dst + 0x00ull, l64(payload + 0x10ull));
        s64(dst + 0x08ull, l64(payload + 0x18ull));
        s32(vec + 0x8ull, (uint32_t)(cnt + 1));
        s32(vec + 0xCull, (uint32_t)((tail + 1) % cap));
    }
    c.rcx = lock_va;
    push64(c, 0x0064ACF8ull);
    ac_dispatch(c, 0x005D7E80ull);
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_00658C80(CPUContext& c) {
    // Complete PE 0x00658C80..0x00658D21 (3-chunk .pdata-split RW-lock observer notify;
    // generated sub_00658C80 dropped fallthrough to sub_00658CCF, leaking 0x28B + lock).
    const uint64_t mgr = c.rcx;
    const uint64_t payload = c.rdx;
    uint32_t* lockp = (uint32_t*)xlate(mgr);
    while (true) {
        if ((__atomic_load_n(lockp, __ATOMIC_SEQ_CST) & 0x7FF00000u) == 0u) {
            const uint32_t prev = __atomic_fetch_add(lockp, 1u, __ATOMIC_SEQ_CST);
            if (((prev + 1u) & 0x7FF00000u) == 0u) break;
            __atomic_sub_fetch(lockp, 1u, __ATOMIC_SEQ_CST);
        }
    }
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi, saved_r14 = c.r14;
    const uint64_t bucket_end = mgr + 0x28ull;
    for (uint64_t bucket = mgr + 8ull; bucket != bucket_end; bucket += 0x20ull) {
        for (uint64_t node = l64(bucket + 8ull); node != bucket; ) {
            const uint64_t next = l64(node + 8ull);
            c.rcx = node;
            c.rdx = payload;
            push64(c, 0x00658CF0ull);
            ac_dispatch(c, l64(l64(node) + 8ull));
            node = next;
        }
    }
    __atomic_sub_fetch(lockp, 1u, __ATOMIC_SEQ_CST);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi; c.r14 = saved_r14;
    c.rsp += 8;
}

static void override_0066FC80(CPUContext& c) {
    // Complete PE 0x0066FC80..0x0066FF09 (3-chunk .pdata-split insert;
    // generated sub_0066FC80 dropped fallthrough to sub_0066FCCB, leaking 0x68B).
    push64(c, c.rsi);
    push64(c, c.rdi);
    push64(c, c.r12);
    push64(c, c.r14);
    c.rsp = subv(c, c.rsp, 0x48ull, 8);
    c.r14 = c.r8;
    c.r12 = c.rdx;
    c.r8 = c.rdx;
    c.rsi = 0u;
    c.rdx = c.rsp + 0x20ull;
    s16(c.rsp + 0x70ull, 0u);
    c.r9 = 0u;
    c.rdi = c.rcx;
    push64(c, 0x0066FCABull);
    ac_dispatch(c, 0x00671DF0ull);
    c.rdx = l64(c.rsp + 0x20ull);
    c.rcx = c.rdi;
    if (c.rdx != 0xFFFFFFFFFFFFFFFFull) {
        ac_dispatch(c, 0x0066FE6Eull);
        return;
    }
    c.rdx = l64(c.rsp + 0x28ull);
    c.r8 = c.rsp + 0x70ull;
    s64(c.rdi + 0x20ull, l64(c.rdi + 0x20ull) + 1ull);
    ac_dispatch(c, 0x0066FCCBull);
}

static void override_005D3DB0(CPUContext& c) {
    // Complete PE 0x005D3DB0..0x005D3FAD (NO_PDATA RB-tree insert_fixup;
    // leaf loop bounced through thunk_dispatch's depth>=8 cap).
    const uint64_t tree = c.rcx;
    uint64_t z = c.rdx;
    auto rot_left = [tree](uint64_t x) {
        uint64_t y = l64(x + 8ull);
        uint64_t yl = l64(y);
        s64(x + 8ull, yl);
        if (yl != 0ull) s64(yl + 0x10ull, x);
        uint64_t xp = l64(x + 0x10ull);
        s64(y + 0x10ull, xp);
        if (x == l64(tree + 0x10ull)) s64(tree + 0x10ull, y);
        else if (x == l64(xp)) s64(xp, y);
        else s64(xp + 8ull, y);
        s64(y, x);
        s64(x + 0x10ull, y);
    };
    auto rot_right = [tree](uint64_t x) {
        uint64_t y = l64(x);
        uint64_t yr = l64(y + 8ull);
        s64(x, yr);
        if (yr != 0ull) s64(yr + 0x10ull, x);
        uint64_t xp = l64(x + 0x10ull);
        s64(y + 0x10ull, xp);
        if (x == l64(tree + 0x10ull)) s64(tree + 0x10ull, y);
        else if (x == l64(xp + 8ull)) s64(xp + 8ull, y);
        else s64(xp, y);
        s64(y + 8ull, x);
        s64(x + 0x10ull, y);
    };
    while (z != l64(tree + 0x10ull)) {
        uint64_t p = l64(z + 0x10ull);
        if (l32(p + 0x18ull) != 0u) break;
        uint64_t gp = l64(p + 0x10ull);
        if (p == l64(gp)) {
            uint64_t u = l64(gp + 8ull);
            if (u != 0ull && l32(u + 0x18ull) == 0u) {
                s32(p + 0x18ull, 1u);
                s32(u + 0x18ull, 1u);
                uint64_t p_gp = l64(p + 0x10ull);
                s32(p_gp + 0x18ull, 0u);
                z = p_gp;
            } else {
                if (z == l64(p + 8ull)) {
                    z = p;
                    rot_left(z);
                    p = l64(z + 0x10ull);
                }
                s32(p + 0x18ull, 1u);
                uint64_t p_gp = l64(p + 0x10ull);
                s32(p_gp + 0x18ull, 0u);
                rot_right(p_gp);
            }
        } else {
            uint64_t u = l64(gp);
            if (u != 0ull && l32(u + 0x18ull) == 0u) {
                s32(p + 0x18ull, 1u);
                s32(u + 0x18ull, 1u);
                uint64_t p_gp = l64(p + 0x10ull);
                s32(p_gp + 0x18ull, 0u);
                z = p_gp;
            } else {
                if (z == l64(p)) {
                    z = p;
                    rot_right(z);
                    p = l64(z + 0x10ull);
                }
                s32(p + 0x18ull, 1u);
                uint64_t p_gp = l64(p + 0x10ull);
                s32(p_gp + 0x18ull, 0u);
                rot_left(p_gp);
            }
        }
    }
    uint64_t root = l64(tree + 0x10ull);
    s32(root + 0x18ull, 1u);
    s32(tree + 0x20ull, l32(tree + 0x20ull) + 1u);
    c.rsp += 8;
}

static void override_00655820(CPUContext& c) {
    // Complete PE 0x00655820..0x00655932 (MSVC std::sort over uint64_t ptr array;
    // replaces all 4 broken .pdata-split helpers: 0x654F90, 0x655070, 0x655170, 0x655680).
    const uint64_t first = c.rcx;
    const uint64_t last = c.rdx;
    if (last > first) {
        const size_t n = (size_t)((last - first) >> 3);
        if (n > 1u) {
            std::vector<uint64_t> elems(n);
            for (size_t i = 0; i < n; ++i) elems[i] = l64(first + (uint64_t)i * 8ull);
            std::sort(elems.begin(), elems.end(), [](uint64_t a, uint64_t b) {
                const uint16_t ka = l16(a + 0xB4ull);
                const uint16_t kb = l16(b + 0xB4ull);
                if (ka != kb) return ka < kb;
                return l32(a + 0x80ull) < l32(b + 0x80ull);
            });
            for (size_t i = 0; i < n; ++i) s64(first + (uint64_t)i * 8ull, elems[i]);
        }
    }
    c.rsp += 8;
}

static void override_00D87680(CPUContext& c) {
    // Complete PE 0x00D87680..0x00D876FE (3-chunk .pdata-split sparsetable dtor).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t st = c.rcx;
    uint64_t grp = l64(st);
    if (grp != 0ull) {
        const uint64_t grp_end = l64(st + 0x08ull);
        while (grp != grp_end) {
            const uint64_t data = l64(grp);
            if (data != 0ull) {
                c.rcx = data;
                push64(c, 0x00D876BDull);
                ac_dispatch(c, 0x00820020ull);
            }
            s64(grp, 0ull);
            grp += 0x10ull;
        }
        const uint64_t base = l64(st);
        const int64_t count = (int64_t)(l64(st + 0x10ull) - base) >> 4;
        c.rcx = st;
        c.rdx = base;
        c.r8  = (uint64_t)count;
        push64(c, 0x00D876DFull);
        ac_dispatch(c, 0x00D88350ull);
        s64(st + 0x00ull, 0ull);
        s64(st + 0x08ull, 0ull);
        s64(st + 0x10ull, 0ull);
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void helper_sparsehash_insert_noresize(
    CPUContext& c, uint64_t tbl_off, uint64_t del_off, uint32_t elem_shift, bool is64,
    uint64_t find_rva, uint64_t test_del_rva, uint64_t set_at_rva, uint64_t iter_rva,
    uint64_t ret_find, uint64_t ret_test, uint64_t ret_set, uint64_t ret_iter) {
    // Complete PE 0x00D8A7A0 / 0x00D8AA20 / 0x00D8ACA0 / 0x00D8AF20:
    // all 4 are 3-chunk .pdata splits where chunk 2 dropped fallthrough into chunk 3.
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t tbl = c.rcx;
    const uint64_t out = c.rdx;
    const uint64_t kv  = c.r8;
    const uint64_t saved_rsp = c.rsp;
    c.rsp -= 0x60ull;
    const uint64_t sp = c.rsp;
    c.rcx = tbl;
    c.rdx = sp + 0x20ull;
    c.r8  = kv;
    push64(c, ret_find);
    ac_dispatch(c, find_rva);
    const uint64_t found_pos = l64(sp + 0x20ull);
    uint64_t target_pos = found_pos;
    uint8_t inserted = 0u;
    if (found_pos == 0xFFFFFFFFFFFFFFFFull) {
        inserted = 1u;
        target_pos = l64(sp + 0x28ull);
        c.rcx = tbl;
        c.rdx = target_pos;
        push64(c, ret_test);
        ac_dispatch(c, test_del_rva);
        if (c.al != 0u) {
            s64(tbl + 0x08ull, l64(tbl + 0x08ull) - 1ull);
        }
        c.rcx = tbl + tbl_off;
        c.rdx = target_pos;
        c.r8  = kv;
        push64(c, ret_set);
        ac_dispatch(c, set_at_rva);
    }
    const uint64_t grp_begin = l64(tbl + tbl_off);
    const uint64_t grp_end   = l64(tbl + tbl_off + 0x08ull);
    c.rcx = tbl + tbl_off;
    c.rdx = sp + 0x30ull;
    c.r8  = target_pos;
    push64(c, ret_iter);
    ac_dispatch(c, iter_rva);
    const uint64_t it_ptr = c.rax;
    const uint64_t grp_b = l64(it_ptr + 0x00ull);
    const uint64_t grp_e = l64(it_ptr + 0x08ull);
    uint64_t grp  = l64(it_ptr + 0x10ull);
    uint64_t elem = l64(it_ptr + 0x18ull);
    const uint64_t elem_size = 1ull << elem_shift;
    while ((grp_b != grp_begin || grp_e != grp_end || grp != grp_end || (grp != grp_e && elem != 0ull)) &&
           l8(tbl + 0x10ull) != 0u &&
           l64(tbl + 0x08ull) != 0ull &&
           (is64 ? (l64(tbl + del_off) == l64(elem)) : (l32(tbl + del_off) == l32(elem)))) {
        elem += elem_size;
        uint64_t data_end = l64(grp) + ((uint64_t)l16(grp + 0x0Eull) << elem_shift);
        while (elem == data_end) {
            grp += 0x10ull;
            if (grp == grp_e) break;
            elem = l64(grp);
            data_end = elem + ((uint64_t)l16(grp + 0x0Eull) << elem_shift);
        }
    }
    s64(out + 0x00ull, tbl);
    s64(out + 0x08ull, grp_b);
    s64(out + 0x10ull, grp_e);
    s64(out + 0x18ull, grp);
    s64(out + 0x20ull, elem);
    s64(out + 0x28ull, grp_begin);
    s64(out + 0x30ull, grp_end);
    s64(out + 0x38ull, grp_end);
    s64(out + 0x40ull, 0ull);
    s8(out + 0x48ull, inserted);
    c.rsp = saved_rsp;
    c.rax = out;
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_00D8A7A0(CPUContext& c) {
    helper_sparsehash_insert_noresize(c, 0x30ull, 0x14ull, 2u, false,
        0x00D89550ull, 0x00D8EBC0ull, 0x00D8E6A0ull, 0x00D8A2E0ull,
        0x00D8A7D0ull, 0x00D8A8D4ull, 0x00D8A8EBull, 0x00D8A919ull);
}
static void override_00D8AA20(CPUContext& c) {
    helper_sparsehash_insert_noresize(c, 0x38ull, 0x14ull, 3u, false,
        0x00D897E0ull, 0x00D8EC50ull, 0x00D8E710ull, 0x00D8A410ull,
        0x00D8AA50ull, 0x00D8AB54ull, 0x00D8AB6Bull, 0x00D8AB99ull);
}
static void override_00D8ACA0(CPUContext& c) {
    helper_sparsehash_insert_noresize(c, 0x40ull, 0x18ull, 4u, false,
        0x00D89AE0ull, 0x00D8ECE0ull, 0x00D8E780ull, 0x00D8A540ull,
        0x00D8ACD0ull, 0x00D8ADD7ull, 0x00D8ADEEull, 0x00D8AE1Cull);
}
static void override_00D8AF20(CPUContext& c) {
    helper_sparsehash_insert_noresize(c, 0x40ull, 0x18ull, 4u, true,
        0x00D89DE0ull, 0x00D8ED70ull, 0x00D8E7F0ull, 0x00D8A670ull,
        0x00D8AF50ull, 0x00D8B057ull, 0x00D8B06Eull, 0x00D8B09Cull);
}

static void override_00D71BE0(CPUContext& c) {
    // Complete PE 0x00D71BE0..0x00D71CF2 — std::sort over Entry* ascending by
    // (uint16_t[+0x88], uint32_t[+0x4C]). Avoids all 4 multi-chunk .pdata-split
    // helpers (0xD71340, 0xD71420, 0xD71500, 0xD71A40).
    const uint64_t beg = c.rcx, end = c.rdx;
    if (beg < end) {
        const size_t n = (size_t)((end - beg) >> 3);
        std::vector<uint64_t> v(n);
        for (size_t i = 0; i < n; ++i) v[i] = l64(beg + (uint64_t)i * 8ull);
        std::sort(v.begin(), v.end(), [](uint64_t a, uint64_t b) {
            const uint16_t da = l16(a + 0x88ull);
            const uint16_t db = l16(b + 0x88ull);
            if (da != db) return da < db;
            return l32(a + 0x4Cull) < l32(b + 0x4Cull);
        });
        for (size_t i = 0; i < n; ++i) s64(beg + (uint64_t)i * 8ull, v[i]);
    }
    c.rsp += 8;
}

static void override_00D86700(CPUContext& c) {
    // Complete PE 0x00D86700..0x00D868FA (5-chunk .pdata-split: leaked 0x158 bytes
    // on rsp, clobbering sub_00D86900's saved iterator slot).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t rdi = c.rcx;
    if (l64(rdi + 0x78ull) == 0ull) {
        std::vector<uint64_t> entries;
        for (uint64_t cur = rdi; cur != 0ull; cur = l64(cur + 0x68ull)) {
            if (l32(cur + 0x70ull) != 0u) {
                const uint64_t e = (uint64_t)l32(cur + 0x4Cull) | ((uint64_t)l16(cur + 0x70ull) << 32);
                entries.push_back(e);
            }
        }
        const uint32_t cnt = (uint32_t)entries.size();
        s32(rdi + 0x80ull, cnt);
        if (cnt == 0u) {
            s64(rdi + 0x78ull, 0ull);
        } else {
            // PE 0x893510 comparator: ascending by uint32_t key at offset 0.
            std::sort(entries.begin(), entries.end(), [](uint64_t a, uint64_t b) {
                return (uint32_t)a < (uint32_t)b;
            });
            push64(c, 0x00D86873ull);
            ac_dispatch(c, 0x00D999D0ull);
            const uint64_t bytes = (uint64_t)cnt << 3;
            uint64_t dst = 0ull;
            if (bytes - 1ull <= 0xFFFFFFFEull) {
                c.rcx = (uint32_t)bytes;
                c.rdx = 1ull;
                c.r8  = 0ull;
                c.r9  = (uint32_t)c.eax;
                push64(c, 0x00D86897ull);
                ac_dispatch(c, 0x0081FFB0ull);
                dst = c.rax;
            }
            s64(rdi + 0x78ull, dst);
            if (dst != 0ull) {
                std::memcpy((void*)xlate(dst), entries.data(), (size_t)bytes);
            }
        }
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_00D88AC0(CPUContext& c) {
    // Complete PE 0x00D88AC0..0x00D88C08 (sparsehash::erase) with bad-elem diag.
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t tbl = c.rcx;
    const uint64_t key_ptr = c.rdx;
    const uint64_t saved_rsp = c.rsp;
    c.rsp -= 0x70ull;
    const uint64_t out = c.rsp + 0x20ull;
    c.rcx = tbl;
    c.rdx = out;
    c.r8  = key_ptr;
    push64(c, 0x00D88AF1ull);
    ac_dispatch(c, 0x00D893D0ull);
    const uint64_t it = c.rax;
    const uint64_t grp_b = l64(it + 0x08ull);
    const uint64_t grp_e = l64(it + 0x10ull);
    const uint64_t grp   = l64(it + 0x18ull);
    const uint64_t elem  = l64(it + 0x20ull);
    const uint64_t tbl_begin = l64(tbl + 0x40ull);
    const uint64_t tbl_end   = l64(tbl + 0x48ull);
    uint64_t e_grp = tbl_end;
    uint64_t e_elem = 0ull;
    if ((tbl_begin != tbl_end) && l8(tbl + 0x10ull) != 0u && l64(tbl + 0x08ull) != 0ull) {
        // Advance end sentinel only if loop condition matches PE 0xD88B50.
        // Note: end_it always starts with grp == tbl_end, elem == 0, so loop terminates immediately.
    }
    const bool is_end = (grp_b == tbl_begin && grp_e == tbl_end && grp == e_grp && (grp == grp_e || elem == e_elem));
    uint64_t ret = 0ull;
    if (!is_end) {
        if (elem != 0ull) {
            std::memcpy((void*)xlate(elem), (const void*)xlate(tbl + 0x18ull), 16);
        }
        s64(tbl + 0x08ull, l64(tbl + 0x08ull) + 1ull);
        s8(tbl + 0x68ull, 1u);
        ret = 1ull;
    }
    c.rsp = saved_rsp;
    c.rax = ret;
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_00D8D570(CPUContext& c) {
    // Complete PE 0x00D8D570..0x00D8D687 — hash-table reserve (replaces un-xlate'd
    // _mm_load_ss in batch_01_math_simd/part_001.cpp:304711,304713).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t rbx = c.rcx;
    const uint64_t rsi = c.rdx;
    const uint64_t rdi = c.r8;
    if (l8(rbx + 0x68ull) != 0u) {
        c.rcx = rbx;
        push64(c, 0x00D8D596ull);
        ac_dispatch(c, 0x00D8B830ull);
    }
    const uint64_t r8 = l64(rbx + 0x58ull);
    const uint64_t rdx = l64(rbx + 0x60ull);
    if (!(r8 > rdi && (rdx + rsi) <= l64(rbx + 0x38ull))) {
        const uint32_t mlf_bits = l32(rbx + 0x28ull);
        float mlf = 0.0f;
        std::memcpy(&mlf, &mlf_bits, 4);
        const float need = (float)(rdx + rsi);
        uint64_t cap = 0x20ull;
        while (cap < rdi || !(need < (float)cap * mlf)) {
            cap <<= 1;
            if (cap == 0ull) {
                log_fatal("d8d570-mlf", mlf_bits, rbx);
                __builtin_trap();
            }
        }
        if (cap > r8) {
            const uint64_t used = rdx - l64(rbx + 0x08ull) + rsi;
            const float need_used = (float)used;
            uint64_t r9 = 0x20ull;
            while (r9 < rdi || !(need_used < (float)r9 * mlf)) {
                r9 <<= 1;
                if (r9 == 0ull) {
                    log_fatal("d8d570-mlf2", mlf_bits, rbx);
                    __builtin_trap();
                }
            }
            const uint64_t saved_rsp = c.rsp;
            c.rsp = subv(c, c.rsp, 0x90ull, 8);
            c.rcx = c.rsp + 0x20ull; c.rdx = 0ull; c.r8 = rbx; c.r9 = r9;
            push64(c, 0x00D8D65Cull); ac_dispatch(c, 0x00D72740ull);
            c.rcx = rbx; c.rdx = c.rsp + 0x20ull;
            push64(c, 0x00D8D669ull); ac_dispatch(c, 0x0152AC30ull);
            c.rcx = c.rsp + 0x60ull;
            push64(c, 0x00D8D673ull); ac_dispatch(c, 0x00D87680ull);
            c.rsp = saved_rsp;
        }
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void rwlock_write_enter(CPUContext& c, uint64_t lock_ptr) {
    push64(c, 0x00EBC7D6ull);
    ac_dispatch(c, 0x005D2D70ull);
    const uint32_t tid = (uint32_t)c.eax;
    if (l32(lock_ptr + 4ull) != tid) {
        for (;;) {
            if ((__atomic_load_n((uint32_t*)xlate(lock_ptr), __ATOMIC_SEQ_CST) & 0x7FF00000u) == 0u) {
                const uint32_t prev = __atomic_fetch_add((uint32_t*)xlate(lock_ptr), 0x100000u, __ATOMIC_SEQ_CST);
                if (((prev + 0x100000u) & 0x7FF00000u) == 0x100000u) break;
                (void)__atomic_fetch_add((uint32_t*)xlate(lock_ptr), 0xFFF00000u, __ATOMIC_SEQ_CST);
            }
            std::this_thread::yield();
        }
        while ((__atomic_load_n((uint32_t*)xlate(lock_ptr), __ATOMIC_SEQ_CST) & 0xFFFFFu) != 0u) {
            std::this_thread::yield();
        }
        s32(lock_ptr + 4ull, tid);
    }
    s32(lock_ptr + 8ull, l32(lock_ptr + 8ull) + 1u);
}

static void rwlock_write_leave(uint64_t lock_ptr) {
    const uint32_t cnt = l32(lock_ptr + 8ull) - 1u;
    s32(lock_ptr + 8ull, cnt);
    if (cnt == 0u) {
        s32(lock_ptr + 4ull, 0xFFFFFFFFu);
        (void)__atomic_fetch_add((uint32_t*)xlate(lock_ptr), 0xFFF00000u, __ATOMIC_SEQ_CST);
    }
}

static void helper_00F5BB50(CPUContext& c, uint64_t rbp, uint32_t r14d) {
    // Complete PE 0x00F5BB50..0x00F5BC3A (.pdata-split).
    if (r14d == l32(rbp + 0x48ull)) return;
    const uint64_t node = l64(rbp + 0x38ull);
    s32(rbp + 0x48ull, r14d);
    const uint32_t handle = l32(node + 0x40ull);
    if (handle == 0xFFFFFFu) return;
    const uint64_t owner = l64(rbp + 0x30ull);
    const uint64_t lock_ptr = l64(owner + 0x38ull);
    rwlock_write_enter(c, lock_ptr);
    c.rcx = l64(owner + 0x08ull);
    c.rdx = handle;
    c.r8 = r14d;
    c.r9 = 0ull;
    push64(c, 0x00F5BC0Bull);
    ac_dispatch(c, 0x02F374F0ull);
    rwlock_write_leave(l64(owner + 0x38ull));
}

static void override_00F5BB50(CPUContext& c) {
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi, saved_r14 = c.r14;
    helper_00F5BB50(c, c.rcx, (uint32_t)c.edx);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi;
    c.rdi = saved_rdi; c.r14 = saved_r14;
    c.rsp += 8;
}

static void override_00EBC7A0(CPUContext& c) {
    // Complete PE 0x00EBC7A0..0x00EBC86B (.pdata-split: leaked 0x28 bytes on rsp).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t rsi = c.rcx;
    const uint8_t take_lock = (uint8_t)c.r8b;
    bool locked = false;
    if (take_lock != 0u) {
        const uint64_t obj = l64(rsi + 0x70ull);
        if (obj != 0ull) {
            locked = true;
            rwlock_write_enter(c, l64(obj + 0x38ull));
        }
    }
    const uint32_t val = l32(rsi - 0x18ull);
    helper_00F5BB50(c, rsi + 0x40ull, val);
    if (locked) {
        const uint64_t obj = l64(rsi + 0x70ull);
        rwlock_write_leave(l64(obj + 0x38ull));
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_0127EE40(CPUContext& c) {
    // Complete PE 0x0127EE40..0x0127F06D (.pdata-split).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t rdi = c.rcx;
    s64(rdi + 0x00ull, 0x035A6240ull);
    s64(rdi + 0x10ull, 0ull);
    s64(rdi + 0x18ull, 0ull);
    s64(rdi + 0x20ull, 0ull);
    s64(rdi + 0x28ull, 0ull);
    s8(rdi + 0x30ull, 0u);
    s64(rdi + 0x38ull, 0ull);
    s64(rdi + 0x40ull, 0ull);
    s64(rdi + 0x48ull, 0ull);
    s64(rdi + 0x50ull, 0ull);
    s8(rdi + 0x58ull, 0u);
    s64(rdi + 0xF8ull, 0ull);
    s64(0x04B985D0ull, rdi);
    s32(rdi + 0x88ull, 0u);

    c.rcx = 0x58ull; c.rdx = 8ull; c.r8 = l64(0x047F3B80ull);
    push64(c, 0x0127EEACull); ac_dispatch(c, 0x00897A90ull);
    c.r8 = c.rax; c.rcx = 0x58ull; c.rdx = 8ull;
    push64(c, 0x0127EEBAull); ac_dispatch(c, 0x00840310ull);
    const uint64_t node = c.rax;
    if (node != 0ull) {
        s64(node + 0x00ull, 0ull);
        s64(node + 0x08ull, 0ull);
        s64(node + 0x10ull, 0ull);
        s64(node + 0x18ull, 0ull);
        s32(node + 0x20ull, 0u);
        s32(node + 0x24ull, 0x3F800000u);
        s64(node + 0x28ull, 0x3F800000ull);
        s64(node + 0x30ull, 0x64ull);
        s64(node + 0x38ull, 0ull);
        s32(node + 0x40ull, 0u);
        s16(node + 0x44ull, 0u);
        s8(node + 0x46ull, 0u);
        s64(node + 0x47ull, 0ull);
        s32(node + 0x4Full, 0u);
    }
    s64(rdi + 0x08ull, node);
    c.rcx = l64(0x047B3A28ull);
    c.rdx = node;
    push64(c, 0x0127EF16ull); ac_dispatch(c, 0x00893D30ull);
    const uint64_t n = l64(rdi + 0x08ull);
    s64(rdi + 0x50ull, n);
    const uint64_t np = l64(n);
    s64(rdi + 0x38ull, np);
    s64(rdi + 0x40ull, np);
    s64(rdi + 0x28ull, n);
    s64(rdi + 0x10ull, np);
    s64(rdi + 0x18ull, 0xFFFFFFFFFFFFFFFFull);
    s64(rdi + 0x20ull, 0ull);
    s8(rdi + 0x30ull, 1u);

    c.rcx = 0x2B0ull; c.rdx = 0x10ull; c.r8 = l64(0x047F3B80ull);
    push64(c, 0x0127EF69ull); ac_dispatch(c, 0x00897A90ull);
    c.r8 = c.rax; c.rcx = 0x2B0ull; c.rdx = 0x10ull;
    push64(c, 0x0127EF7Bull); ac_dispatch(c, 0x00840310ull);
    uint64_t obj = c.rax;
    if (obj != 0ull) {
        c.rcx = obj;
        push64(c, 0x0127EF88ull); ac_dispatch(c, 0x0127ED40ull);
        obj = c.rax;
    }
    const uint64_t old_obj = l64(rdi + 0xF8ull);
    s64(rdi + 0xF8ull, obj);
    if (old_obj != 0ull) {
        c.rcx = l64(0x047A6980ull); c.rdx = old_obj;
        push64(c, 0x0127EFB4ull); ac_dispatch(c, 0x0062D560ull);
        const uint64_t alloc_tag = c.rax;
        c.rcx = old_obj; c.rdx = 0ull;
        push64(c, 0x0127EFC2ull); ac_dispatch(c, l64(l64(old_obj)));
        const uint64_t mgr = l64(l64(0x047A6990ull));
        c.rcx = mgr; c.rdx = old_obj; c.r8 = alloc_tag;
        push64(c, 0x0127EFD9ull); ac_dispatch(c, l64(l64(mgr) + 0x28ull));
    }
    push64(c, 0x0127EFE3ull); ac_dispatch(c, 0x01231890ull);
    c.r8 = c.rax; c.rcx = 6ull; c.rdx = 0ull;
    push64(c, 0x0127EFF0ull); ac_dispatch(c, 0x00859660ull);
    s64(rdi + 0x78ull, c.rax);
    s8(rdi + 0x6Cull, 0u);
    s64(rdi + 0x70ull, 0ull);
    s64(rdi + 0x80ull, 0ull);
    s32(rdi + 0x64ull, 1u);
    s32(rdi + 0x68ull, 1u);
    s64(rdi + 0x90ull, 0ull); s64(rdi + 0x98ull, 0ull);
    s64(rdi + 0xA0ull, 0ull); s64(rdi + 0xA8ull, 0ull);
    std::memcpy((void*)xlate(rdi + 0xB0ull), (const void*)xlate(0x034CA590ull), 16);
    s32(rdi + 0xC0ull, 0u);
    s64(rdi + 0xC8ull, 0ull);
    s64(rdi + 0xD0ull, 0ull); s64(rdi + 0xD8ull, 0ull);
    std::memcpy((void*)xlate(rdi + 0xE0ull), (const void*)xlate(0x034CA590ull), 16);
    s32(rdi + 0xF0ull, 0u);
    s32(rdi + 0xF4ull, 0xFFFFFFFFu);

    c.rax = rdi;
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void helper_med3_u64(uint64_t a, uint64_t b, uint64_t c_ptr) {
    uint64_t va = l64(a), vb = l64(b), vc = l64(c_ptr);
    if (vb < va) { std::swap(va, vb); }
    if (vc < vb) {
        std::swap(vb, vc);
        if (vb < va) { std::swap(va, vb); }
    }
    s64(a, va); s64(b, vb); s64(c_ptr, vc);
}

static void override_00AAC410(CPUContext& c) {
    // Complete PE 0x00AAC410..0x00AAC565 (.pdata-split: dropped fallthrough for n > 40).
    // MSVC _Guess_median_unchecked for uint64_t unsigned ascending.
    const uint64_t first = c.rcx, mid = c.rdx, last = c.r8;
    const int64_t count = (int64_t)(last - first) >> 3;
    if (count > 0x28) {
        const uint64_t step = (uint64_t)(((count + 1) >> 3) * 8);
        const uint64_t step2 = step << 1;
        helper_med3_u64(first, first + step, first + step2);
        helper_med3_u64(mid - step, mid, mid + step);
        helper_med3_u64(last - step2, last - step, last);
        helper_med3_u64(first + step, mid, last - step);
    } else {
        helper_med3_u64(first, mid, last);
    }
    c.rsp += 8;
}

static void override_016544A0(CPUContext& c) {
    // Complete PE 0x016544A0..0x0165455C (.pdata-split: insertion sort uint64_t ascending).
    const uint64_t beg = c.rcx, end = c.rdx;
    if (beg != end) {
        const size_t n = (size_t)((end - beg) >> 3);
        std::vector<uint64_t> v(n);
        for (size_t i = 0; i < n; ++i) v[i] = l64(beg + (uint64_t)i * 8ull);
        std::stable_sort(v.begin(), v.end());
        for (size_t i = 0; i < n; ++i) s64(beg + (uint64_t)i * 8ull, v[i]);
    }
    c.rsp += 8;
}

static void override_00AAEE10(CPUContext& c) {
    // Complete PE 0x00AAEE10..0x00AAEFFE — MSVC std::sort uint64_t unsigned ascending
    // (avoids split 0xAAC410 and 0x16544A0).
    const uint64_t beg = c.rcx, end = c.rdx;
    if (beg < end) {
        const size_t n = (size_t)((end - beg) >> 3);
        std::vector<uint64_t> v(n);
        for (size_t i = 0; i < n; ++i) v[i] = l64(beg + (uint64_t)i * 8ull);
        std::sort(v.begin(), v.end());
        for (size_t i = 0; i < n; ++i) s64(beg + (uint64_t)i * 8ull, v[i]);
    }
    c.rsp += 8;
}

static void override_007FF420(CPUContext& c) {
    // Complete PE 0x007FF420..0x007FF636 (.pdata-split: leaked 0x1C8 bytes on rsp,
    // causing sub_008970A0 to read stale UTF-16LE 0x530055 "US" from [rsp+0x20]).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi, saved_r14 = c.r14;
    const uint64_t rsi = c.rcx;
    const uint64_t r14 = c.rdx;
    const uint64_t rbp = c.r8;
    if (rbp == 0ull) {
        c.al = 0u;
        c.rsp += 8;
        return;
    }
    const uint64_t saved_rsp = c.rsp;
    c.rsp = subv(c, c.rsp, 0x1C8ull, 8);
    const uint64_t buf_wstr = c.rsp + 0x20ull;
    const uint64_t buf_short = c.rsp + 0x40ull;
    const uint64_t buf_lower = c.rsp + 0xC0ull;

    uint64_t full = rbp;
    const uint64_t r14_str = l64(r14);
    if (r14_str != 0ull && l8(r14_str) != 0u) {
        c.rcx = 0x034CB738ull;
        c.rdx = r14_str;
        c.r8 = rbp;
        push64(c, 0x007FF471ull);
        ac_dispatch(c, 0x008A19A0ull);
        full = c.rax;
    }
    if (full != 0ull) {
        c.rcx = buf_lower;
        c.rdx = 0x100ull;
        c.r8 = full;
        c.r9 = 0xFFFFFFFFFFFFFFFFull;
        push64(c, 0x007FF494ull);
        ac_dispatch(c, 0x03252C14ull);
    } else {
        s8(buf_lower, 0u);
    }
    c.rcx = buf_lower;
    c.rdx = 0x100ull;
    push64(c, 0x007FF4B0ull);
    ac_dispatch(c, 0x0326CE30ull);

    const uint64_t rbx = rsi + 0xC8ull;
    if (rbx != 0ull) {
        ac_rdtsc(c);
        const uint64_t t0 = (c.rdx << 32) | (uint32_t)c.eax;
        c.rcx = rbx;
        push64(c, 0x007FF4D0ull);
        ac_dispatch(c, 0x005D45B0ull);
        ac_rdtsc(c);
        const uint64_t t1 = (c.rdx << 32) | (uint32_t)c.eax;
        c.rcx = 0x03BEF1A8ull;
        c.rdx = t0;
        c.r8 = t1;
        push64(c, 0x007FF4EBull);
        ac_dispatch(c, 0x00D59590ull);
    }

    uint8_t dil = 0u;
    const uint64_t r9_beg = l64(rsi + 0xBCull);
    const uint32_t cnt = l32(rsi + 0xC4ull) >> 17;
    const uint64_t r9_end = r9_beg + (uint64_t)(cnt * 8u);
    for (uint64_t p = r9_beg; p != r9_end; p += 8ull) {
        const uint64_t item = l64(p);
        const uint64_t s = l64(item);
        if (s == 0ull) {
            if (l8(buf_lower) == 0u) { dil = 1u; break; }
        } else {
            if (std::strcmp((const char*)xlate(s), (const char*)xlate(buf_lower)) == 0) {
                dil = 1u;
                break;
            }
        }
    }

    if (dil == 0u) {
        c.rcx = buf_short;
        c.rdx = 0x80ull;
        c.r8 = rbp;
        c.r9 = 0xFFFFFFFFFFFFFFFFull;
        push64(c, 0x007FF56Full);
        ac_dispatch(c, 0x03252C14ull);
        c.rcx = rbp;
        c.rdx = 0x034CCF10ull;
        push64(c, 0x007FF57Eull);
        ac_dispatch(c, 0x032497ACull);
        if (c.rax != 0ull) {
            const uint32_t off = (uint32_t)c.rax - (uint32_t)rbp;
            s8(buf_short + off, 0u);
        }
        c.rcx = 0x034EEEC0ull; // postlift143: PE 0x007FF596 -> "Data%s.forge" (was typo 0x034EEF20 = " J6B ")
        c.rdx = buf_short;
        push64(c, 0x007FF59Bull);
        ac_dispatch(c, 0x008A19A0ull);
        uint64_t path = c.rax;
        const uint64_t dir = l64(r14);
        if (dir != 0ull && l8(dir) != 0u) {
            c.rcx = 0x034CB738ull;
            c.rdx = dir;
            c.r8 = path;
            push64(c, 0x007FF5B7ull);
            ac_dispatch(c, 0x008A19A0ull);
            path = c.rax;
        }
        c.rcx = buf_wstr;
        c.rdx = path;
        push64(c, 0x007FF5C4ull);
        ac_dispatch(c, 0x008913D0ull);
        const uint64_t wcap = l64(buf_wstr + 0x18ull);
        const uint64_t wstr = (wcap >= 8ull) ? l64(buf_wstr) : buf_wstr;
        c.rcx = wstr;
        push64(c, 0x007FF5D7ull);
        ac_dispatch(c, l64(0x03492820ull)); // GetFileAttributesW
        dil = ((uint32_t)c.eax != 0xFFFFFFFFu) ? 1u : 0u;
        const uint64_t wcap2 = l64(buf_wstr + 0x18ull);
        if (wcap2 >= 8ull) {
            c.rcx = buf_wstr;
            c.rdx = l64(buf_wstr);
            c.r8 = wcap2 + 1ull;
            push64(c, 0x007FF5FBull);
            ac_dispatch(c, 0x02D76770ull);
        }
    }

    if (rbx != 0ull) {
        c.rcx = rbx;
        push64(c, 0x007FF608ull);
        ac_dispatch(c, 0x005D7E80ull);
    }

    c.rax = dil;
    c.rsp = saved_rsp + 8ull;
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi;
    c.rdi = saved_rdi; c.r14 = saved_r14;
}

static void override_007F87B0(CPUContext& c) {
    // Complete PE 0x007F87B0..0x007F8864 (.pdata-split: 2 chunks) — std::stable_sort
    // descending by uint32_t [elem + 0x3C] (avoiding split 0x7F8700 and 0x7F93F0).
    const uint64_t beg = c.rcx;
    const uint64_t end = c.rdx;
    if (beg != end) {
        const size_t n = (size_t)((end - beg) >> 3);
        std::vector<uint64_t> elems(n);
        for (size_t i = 0; i < n; ++i) elems[i] = l64(beg + (uint64_t)i * 8ull);
        std::stable_sort(elems.begin(), elems.end(), [](uint64_t a, uint64_t b) {
            return l32(a + 0x3Cull) > l32(b + 0x3Cull);
        });
        for (size_t i = 0; i < n; ++i) s64(beg + (uint64_t)i * 8ull, elems[i]);
    }
    c.rsp += 8;
}

static void override_00812770(CPUContext& c) {
    // Complete PE 0x00812770..0x0081289A (.pdata-split: 3 chunks).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi, saved_r14 = c.r14;
    const uint64_t rsi = c.rcx;
    const uint32_t ebx = (uint32_t)c.edx;
    if ((l32(rsi + 0x08ull) & 0x7FFFu) < ebx) {
        if (ebx > 0x7FFFu) s32(2ull, 0u);
        if ((l32(rsi + 0x08ull) & 0x7FFFu) < ebx) {
            const uint32_t bytes = ebx * 4u;
            if (bytes != 0u) {
                const uint64_t r8_hint = c.r8;
                c.rcx = bytes;
                c.rdx = 0xFFFFFFFFull;
                c.r8 = r8_hint;
                push64(c, 0x008127D5ull);
                ac_dispatch(c, 0x00897A90ull);
                c.r8 = c.rax;
                c.rcx = bytes;
                c.rdx = 1ull;
                push64(c, 0x008127E4ull);
                ac_dispatch(c, 0x00840310ull);
                const uint64_t rbp = c.rax;
                if (rbp != 0ull) {
                    const uint32_t edi = l32(rsi + 0x08ull) >> 17;
                    if (edi != 0u) {
                        std::memcpy((void*)xlate(rbp), (const void*)xlate(l64(rsi)), (size_t)edi * 4u);
                    }
                    const uint64_t r14 = l64(rsi);
                    if (r14 != 0ull && (l8(rsi + 0x0Aull) & 1u) == 0u) {
                        c.rcx = l64(0x047A6980ull);
                        c.rdx = r14;
                        push64(c, 0x00812833ull);
                        ac_dispatch(c, 0x0062D560ull);
                        const uint64_t mgr = l64(l64(0x047A6990ull));
                        c.rcx = mgr;
                        c.rdx = r14;
                        c.r8 = c.rax;
                        push64(c, 0x0081284Aull);
                        ac_dispatch(c, l64(l64(mgr) + 0x28ull));
                    }
                    if (ebx > 0x7FFFu) s32(2ull, 0u);
                    s64(rsi, rbp);
                    s32(rsi + 0x08ull, (edi << 17) | (ebx & 0x7FFFu));
                }
            }
        }
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi;
    c.rdi = saved_rdi; c.r14 = saved_r14;
    c.rsp += 8;
}

static void override_01686370(CPUContext& c) {
    // Complete PE 0x01686370..0x016863D8 (.pdata-split: 3 chunks).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t rbx = c.rcx;
    s64(rbx + 0x0Cull, 0ull);
    s32(rbx + 0x08ull, 0u);
    if (l8(rbx + 0x18ull) != 0u) {
        const uint64_t p = l64(rbx);
        if (p != 0ull) {
            c.rcx = l64(0x047A6980ull);
            c.rdx = p;
            push64(c, 0x016863A8ull);
            ac_dispatch(c, 0x0062D560ull);
            const uint64_t mgr = l64(l64(0x047A6990ull));
            c.rcx = mgr;
            c.rdx = p;
            c.r8 = c.rax;
            push64(c, 0x016863BFull);
            ac_dispatch(c, l64(l64(mgr) + 0x28ull));
        }
    }
    s8(rbx + 0x18ull, 1u);
    s64(rbx, 0ull);
    s32(rbx + 0x14ull, 0u);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_013AB490(CPUContext& c) {
    // Complete PE 0x013AB490..0x013AB512 (.pdata-split: 3 chunks).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t rdi = c.rcx;
    const int32_t esi = (int32_t)c.edx;
    if (esi == 0) {
        s32(rdi + 0x14ull, 0u);
        s64(rdi, 0ull);
    } else if (esi > 0) {
        const uint32_t bytes = (uint32_t)(esi * 8);
        c.rcx = bytes;
        c.rdx = 0xFFFFFFFFull;
        c.r8 = l64(0x047F3B80ull);
        push64(c, 0x013AB4D7ull);
        ac_dispatch(c, 0x00897A90ull);
        c.r8 = c.rax;
        c.rcx = bytes;
        c.rdx = 1ull;
        push64(c, 0x013AB4E6ull);
        ac_dispatch(c, 0x00840310ull);
        s64(rdi, c.rax);
        if (c.rax == 0ull) {
            s32(rdi + 0x14ull, 0u);
        } else {
            s8(rdi + 0x18ull, 1u);
            s32(rdi + 0x14ull, (uint32_t)esi);
        }
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void helper_007FC820(CPUContext& c, uint64_t rsi) {
    // Complete PE 0x007FC820..0x007FC8F0 (.pdata-split: 6 chunks).
    const uint64_t rdi = l64(rsi);
    if (rdi != 0ull) {
        c.rcx = l64(0x047A6980ull);
        c.rdx = rdi;
        push64(c, 0x007FC856ull);
        ac_dispatch(c, 0x0062D560ull);
        const uint64_t r14 = c.rax;
        const uint64_t rbp = l64(rdi + 0x08ull);
        if (rbp != 0ull) {
            c.rcx = l64(0x047A6980ull);
            c.rdx = rbp;
            push64(c, 0x007FC876ull);
            ac_dispatch(c, 0x0062D560ull);
            const uint64_t rbx = c.rax;
            c.rcx = l64(rbp + 0x18ull);
            push64(c, 0x007FC883ull);
            ac_dispatch(c, l64(0x03492558ull));
            const uint64_t mgr = l64(l64(0x047A6990ull));
            c.rcx = mgr;
            c.rdx = rbp;
            c.r8 = rbx;
            push64(c, 0x007FC89Aull);
            ac_dispatch(c, l64(l64(mgr) + 0x28ull));
        }
        const uint64_t mgr = l64(l64(0x047A6990ull));
        c.rcx = mgr;
        c.rdx = rdi;
        c.r8 = r14;
        push64(c, 0x007FC8B5ull);
        ac_dispatch(c, l64(l64(mgr) + 0x28ull));
    }
    const uint64_t ctrl = atomic_xchg<uint64_t>(rsi + 0x18ull, 0ull);
    if (ctrl != 0ull) {
        const uint32_t old = atomic_add<uint32_t>(c, ctrl + 0x08ull, 0xFFFFFFFFu, 4);
        if (old == 1u) {
            c.rcx = ctrl;
            const uint64_t vtbl = l64(ctrl);
            push64(c, 0x007FC8ECull);
            ac_dispatch(c, l64(vtbl + 0x08ull));
        }
    }
}

static void override_007FC820(CPUContext& c) {
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    helper_007FC820(c, c.rcx);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void helper_0080C040(CPUContext& c, uint64_t dst_begin, uint64_t src_begin, uint64_t src_end) {
    // Complete PE 0x0080C040..0x0080C12B (.pdata-split: 3 chunks).
    if (src_begin == src_end) return;
    uint64_t r10 = src_begin + 0x18ull;
    uint64_t r11 = dst_begin + 0x18ull;
    const uint64_t diff = (src_begin - dst_begin) - 0x18ull;
    do {
        const uint64_t rcx_elem = r11 - 0x18ull;
        if (rcx_elem != 0ull) {
            s64(rcx_elem, l64(r11 + diff));
            s64(r11 - 0x10ull, l64(r10 - 0x10ull));
            s64(r11 - 0x08ull, l64(r10 - 0x08ull));
            s64(r11, 0ull);
            uint64_t ctrl = 0ull;
            for (;;) {
                ctrl = l64(r10);
                if (ctrl == 0ull) break;
                const uint64_t check = l64(r10);
                const uint32_t rc = l32(ctrl + 0x08ull);
                if (ctrl != check) continue;
                const uint32_t prev = atomic_cmpxchg<uint32_t>(c, ctrl + 0x08ull, rc, rc + 1u, 4);
                if (prev == rc) break;
            }
            (void)atomic_xchg<uint64_t>(r11, ctrl);
            s64(r11 + 0x08ull, l64(r10 + 0x08ull));
            s64(r11 + 0x10ull, l64(r10 + 0x10ull));
            s32(r11 + 0x18ull, l32(r10 + 0x18ull));
            s64(r11 + 0x20ull, l64(r10 + 0x20ull));
            s32(r11 + 0x28ull, l32(r10 + 0x28ull));
            s32(r11 + 0x2Cull, l32(r10 + 0x2Cull));
            s32(r11 + 0x30ull, l32(r10 + 0x30ull));
            s32(r11 + 0x34ull, l32(r10 + 0x34ull));
        }
        r11 += 0x50ull;
        r10 += 0x50ull;
    } while ((r11 + diff) != src_end);
}

static void override_0080C040(CPUContext& c) {
    const uint64_t saved_rbx = c.rbx, saved_rdi = c.rdi;
    helper_0080C040(c, c.rdx, c.r8, c.r9);
    c.rbx = saved_rbx; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void helper_0080C130(CPUContext& c, uint64_t begin, uint64_t end) {
    // Complete PE 0x0080C130..0x0080C277 (.pdata-split: 3 chunks).
    if (begin == end) return;
    for (uint64_t r14 = begin; r14 != end; r14 += 0x50ull) {
        if (r14 != 0ull) {
            const uint64_t rbx = r14 + 0x20ull;
            s64(rbx - 0x08ull, 0ull);
            s64(rbx, 0xFFFFFFFFFFFFFFFFull);
            s64(rbx + 0x08ull, 0ull);
            s32(rbx + 0x10ull, 0u);
            s64(rbx + 0x18ull, 0ull);
            s32(rbx + 0x20ull, 0u);
            s32(rbx + 0x28ull, 0u);
            c.rcx = 0x10ull;
            c.rdx = 8ull;
            c.r8 = l64(0x047F3B80ull);
            push64(c, 0x0080C1A1ull);
            ac_dispatch(c, 0x00897A90ull);
            c.r8 = c.rax;
            c.rcx = 0x10ull;
            c.rdx = 8ull;
            push64(c, 0x0080C1B1ull);
            ac_dispatch(c, 0x00840310ull);
            const uint64_t rsi = c.rax;
            if (rsi != 0ull) {
                s64(rsi, 0ull);
                c.rcx = 0x50ull;
                c.rdx = 8ull;
                c.r8 = l64(0x047F3B80ull);
                push64(c, 0x0080C1D4ull);
                ac_dispatch(c, 0x00897A90ull);
                c.r8 = c.rax;
                c.rcx = 0x50ull;
                c.rdx = 8ull;
                push64(c, 0x0080C1E4ull);
                ac_dispatch(c, 0x00840310ull);
                const uint64_t rdi = c.rax;
                if (rdi != 0ull) {
                    s64(rdi + 0x00ull, 0ull);
                    s64(rdi + 0x08ull, 0ull);
                    s64(rdi + 0x10ull, 0ull);
                    s64(rdi + 0x18ull, 0ull);
                    s64(rdi + 0x20ull, 0ull);
                    s64(rdi + 0x28ull, 0ull);
                    s64(rdi + 0x30ull, 0ull);
                    s64(rdi + 0x38ull, 0ull);
                    s64(rdi + 0x40ull, 0ull);
                    s32(rdi + 0x48ull, 0u);
                    s16(rdi + 0x4Cull, 1u);
                    c.rcx = 0ull;
                    c.rdx = 1ull;
                    c.r8 = 0ull;
                    c.r9 = 0ull;
                    push64(c, 0x0080C22Cull);
                    ac_dispatch(c, l64(0x03492608ull)); // CreateEventA
                    s64(rdi + 0x18ull, c.rax);
                }
                s64(rsi + 0x08ull, rdi);
            }
            s64(r14, rsi);
            s64(rsi, r14);
        }
    }
}

static void override_0080C130(CPUContext& c) {
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    helper_0080C130(c, c.rdx, c.r8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void helper_0080D6F0(CPUContext& c, uint64_t r14, uint32_t edi, uint32_t esi, uint8_t force, uint64_t alloc_hint) {
    // Complete PE 0x0080D6F0..0x0080D84A (.pdata-split: 3 chunks).
    if (force == 0u && (l32(r14 + 0x08ull) & 0x7FFFu) >= edi) return;
    const uint32_t bytes = (uint32_t)(edi * 80u);
    uint64_t rbp = 0ull;
    if (bytes != 0u) {
        if (esi <= 0x10u) {
            c.rcx = bytes;
            c.rdx = 0xFFFFFFFFull;
            c.r8 = alloc_hint;
            push64(c, 0x0080D745ull);
            ac_dispatch(c, 0x00897A90ull);
            c.r8 = c.rax;
            c.rcx = bytes;
            c.rdx = 1ull;
            push64(c, 0x0080D754ull);
            ac_dispatch(c, 0x00840310ull);
            rbp = c.rax;
        } else {
            c.rcx = bytes;
            c.rdx = esi;
            c.r8 = alloc_hint;
            push64(c, 0x0080D76Bull);
            ac_dispatch(c, 0x00897A90ull);
            c.r8 = c.rax;
            c.rcx = bytes;
            c.rdx = esi;
            push64(c, 0x0080D777ull);
            ac_dispatch(c, 0x0060BCE0ull);
            rbp = c.rax;
        }
    }
    const uint64_t old_buf = l64(r14);
    const uint32_t old_cnt = l32(r14 + 0x08ull) >> 17;
    const uint64_t end = old_buf + (uint64_t)(old_cnt * 80u);
    helper_0080C040(c, rbp, old_buf, end);
    for (uint64_t p = old_buf; p != end; p += 0x50ull) {
        helper_007FC820(c, p);
    }
    const uint64_t cur_buf = l64(r14);
    const uint32_t flags = l32(r14 + 0x08ull);
    if (cur_buf != 0ull && ((flags >> 16) & 1u) == 0u) {
        c.rcx = l64(0x047A6980ull);
        c.rdx = cur_buf;
        push64(c, 0x0080D7DEull);
        ac_dispatch(c, 0x0062D560ull);
        const uint64_t mgr = l64(l64(0x047A6990ull));
        c.rcx = mgr;
        c.rdx = cur_buf;
        c.r8 = c.rax;
        push64(c, 0x0080D7F5ull);
        ac_dispatch(c, l64(l64(mgr) + 0x28ull));
    }
    if (edi > 0x7FFFu) {
        s32(2ull, 0u);
    }
    s64(r14, rbp);
    s32(r14 + 0x08ull, (flags & 0xFFFE0000u) | (edi & 0x7FFFu));
}

static void override_0080D6F0(CPUContext& c) {
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t alloc_hint = l64(c.rsp + 0x28ull);
    helper_0080D6F0(c, c.rcx, (uint32_t)c.edx, (uint32_t)c.r8d, (uint8_t)c.r9b, alloc_hint);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_00812FF0(CPUContext& c) {
    // Complete PE 0x00812FF0..0x008130D5 (.pdata-split: 3 chunks).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t rsi = c.rcx;
    const uint32_t edi = (uint32_t)c.edx;
    const uint64_t alloc_hint = c.r8;
    helper_0080D6F0(c, rsi, edi, 8u, 0u, alloc_hint);
    const uint32_t old_cnt = l32(rsi + 0x08ull) >> 17;
    if (old_cnt < edi) {
        if (edi > 0x7FFFu) s32(2ull, 0u);
        s32(rsi + 0x08ull, (l32(rsi + 0x08ull) & 0x1FFFFu) | (edi << 17));
        const uint32_t new_cnt = l32(rsi + 0x08ull) >> 17;
        const uint64_t base = l64(rsi);
        helper_0080C130(c, base + (uint64_t)(old_cnt * 80u), base + (uint64_t)(new_cnt * 80u));
    } else {
        const uint64_t base = l64(rsi);
        const uint64_t end = base + (uint64_t)(old_cnt * 80u);
        for (uint64_t p = base + (uint64_t)(edi * 80u); p != end; p += 0x50ull) {
            helper_007FC820(c, p);
        }
        if (edi > 0x7FFFu) s32(2ull, 0u);
        s32(rsi + 0x08ull, (l32(rsi + 0x08ull) & 0x1FFFFu) | (edi << 17));
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_008A6290(CPUContext& c) {
    // Complete PE 0x008A6290..0x008A6380 (.pdata-split: 3 chunks) — MD5Update.
    if ((int32_t)c.r8d > 0) {
        const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
        const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
        md5_update_helper(c, c.rcx, c.rdx, (uint32_t)c.r8d, true);
        c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
        c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    }
    c.rsp += 8;
}

static void override_008A6390(CPUContext& c) {
    // Complete PE 0x008A6390..0x008A65DE (.pdata-split: 5 chunks) — MD5Final.
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t ctx = c.rcx;
    const uint64_t digest = c.rdx;
    const uint32_t c0 = l32(ctx);
    const uint32_t c1 = l32(ctx + 4ull);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    const uint64_t len_buf = c.rsp + 0x10ull;
    s32(len_buf, c0);
    s32(len_buf + 4ull, c1);
    const uint32_t idx = (c0 >> 3) & 0x3Fu;
    const uint32_t pad_len = ((0xFFFFFFF7u - idx) & 0x3Fu) + 1u;
    md5_update_helper(c, ctx, 0x034F8FD0ull, pad_len, false);
    md5_update_helper(c, ctx, len_buf, 8u, false);
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    for (uint32_t i = 0; i < 16u; ++i) {
        const uint32_t w = l32(ctx + 8ull + (uint64_t)(i >> 2) * 4ull);
        s8(digest + i, (uint8_t)(w >> ((i & 3u) * 8u)));
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_0088F810(CPUContext& c) {
    // Complete PE 0x0088F810..0x0088F933 (.pdata-split: 6 chunks) — ring-buffer reserve.
    // Generated sub_0088F810 dropped chunks 2-6, leaking 0x40 bytes inside sub_0088F990
    // (called by override_008513E0 -> sub_0084C550 -> sub_008893E0 -> sub_02BF16F0+4352).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t rbx = c.rcx;
    const uint64_t need = c.rdx + 1ull;
    const uint64_t head = l64(rbx + 0x08ull);
    const uint64_t tail = l64(rbx + 0x10ull);
    const uint64_t cap  = l64(rbx + 0x20ull);
    const uint64_t count = (head <= tail) ? (tail - head) : (tail + (cap - head));
    if (cap < need) {
        const uint64_t new_cap = need + (need >> 1);
        const uint64_t byte_sz = new_cap << 4;
        c.rcx = (uint32_t)byte_sz; c.rdx = 8ull; c.r8 = l64(0x047F3B80ull);
        push64(c, 0x0088F872ull); ac_dispatch(c, 0x00897A90ull);
        c.r8 = c.rax; c.rcx = (uint32_t)byte_sz; c.rdx = 8ull;
        push64(c, 0x0088F881ull); ac_dispatch(c, 0x0060BCE0ull);
        const uint64_t new_buf = c.rax;
        const uint64_t old_buf = l64(rbx + 0x18ull);
        if (old_buf != 0ull) {
            for (uint64_t i = 0; i < count; ++i) {
                const uint64_t dst = new_buf + i * 0x10ull;
                if (dst != 0ull) {
                    const uint64_t idx = (head + i) % cap;
                    const uint64_t src = old_buf + idx * 0x10ull;
                    s64(dst, l64(src));
                    s64(dst + 8ull, l64(src + 8ull));
                }
            }
            c.rcx = l64(0x047A6980ull); c.rdx = old_buf;
            push64(c, 0x0088F8E4ull); ac_dispatch(c, 0x0062D560ull);
            const uint64_t mgr = l64(l64(0x047A6990ull));
            c.rcx = mgr; c.rdx = old_buf; c.r8 = c.rax;
            push64(c, 0x0088F8FBull); ac_dispatch(c, l64(l64(mgr) + 0x28ull));
        }
        s64(rbx + 0x18ull, new_buf);
        s64(rbx + 0x20ull, new_cap);
        s64(rbx + 0x08ull, 0ull);
        s64(rbx + 0x10ull, (new_cap != 0ull) ? ((count + new_cap) % new_cap) : 0ull);
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi;
    c.rdi = saved_rdi; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_0087BC60(CPUContext& c) {
    // Complete PE 0x0087BC60..0x0087C2EC (.pdata-split: 4 chunks).
    // Generated sub_0087BC60 dropped the fallthrough into 0x87BD9F, leaking 0x7D8 bytes
    // and corrupting caller sub_008893E0's saved rbx/rsi/rdi (fault 0x1032547698badcfe).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t r13 = c.rcx;
    const uint64_t rbp = c.rsp - 0x6D8ull;
    c.rsp = subv(c, c.rsp, 0x7D8ull, 8);
    const uint64_t vec_buf_p = c.rsp + 0x50ull;
    const uint64_t vec_hdr_p = c.rsp + 0x58ull;
    const uint64_t list_p    = c.rsp + 0x60ull;
    const uint64_t endp_p    = c.rsp + 0x68ull;
    const uint64_t info_p    = c.rsp + 0x70ull;
    const uint64_t entry_p   = rbp - 0x70ull;
    const uint64_t info2_p   = rbp - 0x80ull;
    s64(list_p, 0ull);
    auto lock_api = [&]() {
        while (atomic_cmpxchg<uint32_t>(c, 0x047B0AE0ull, 0u, 1u, 4) == 1u) {
            c.rcx = 5ull;
            push64(c, 0x0087BC9Full); ac_dispatch(c, l64(0x03492610ull));
        }
    };
    auto unlock_api = [&]() {
        (void)atomic_xchg<uint32_t>(0x047B0AE0ull, 0u);
    };
    auto log_err_buf = [&](uint64_t buf) {
        c.rcx = buf; c.rdx = 0ull; c.r8 = 0x200ull;
        push64(c, 0x0087BCDDull); ac_dispatch(c, 0x03248C00ull);
        c.rcx = buf;
        push64(c, 0x0087BCE9ull); ac_dispatch(c, 0x03242440ull);
    };
    auto finish = [&](uint8_t ok) {
        c.rax = (uint32_t)ok;
        c.rsp = addv(c, c.rsp, 0x7D8ull, 8);
        c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
        c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
        c.rsp += 8;
    };

    lock_api();
    c.rcx = list_p; c.rdx = info_p;
    push64(c, 0x0087BCBCull); ac_dispatch(c, 0x032423FEull);
    uint32_t ok_api = (uint32_t)c.eax;
    unlock_api();
    if (ok_api == 0u) { log_err_buf(rbp + 0xA0ull); finish(0u); return; }

    c.rcx = info_p;
    push64(c, 0x0087BD03ull); ac_dispatch(c, 0x0088E670ull);
    if (c.al == 0u) { finish(0u); return; }

    lock_api();
    c.rcx = info_p; c.rdx = rbp + 0x6F0ull;
    push64(c, 0x0087BD3Full); ac_dispatch(c, 0x03242344ull);
    ok_api = (uint32_t)c.eax;
    unlock_api();
    if (ok_api == 0u) { log_err_buf(rbp + 0x2A0ull); finish(0u); return; }
    if (l32(rbp + 0x6F0ull) != 0u) {
        push64(c, 0x0087BD8Aull); ac_dispatch(c, 0x00874B40ull);
        finish(0u); return;
    }

    s64(vec_buf_p, 0ull);
    s32(vec_hdr_p, 0u);
    const uint64_t list_obj = l64(list_p);
    const uint32_t list_cnt = (list_obj != 0ull) ? l32(list_obj) : 0u;
    for (uint32_t i = 0; i < list_cnt; ++i) {
        const uint64_t arr = l64(list_obj + 8ull);
        const uint64_t item = l64(arr + (uint64_t)i * 8ull);
        if (item == 0ull) continue;
        c.rcx = l64(item + 8ull); c.rdx = 0x034F7940ull;
        push64(c, 0x0087BE08ull); ac_dispatch(c, 0x032497ACull);
        if (c.rax == 0ull) continue;
        const uint64_t match = c.rax;
        c.rcx = entry_p; c.rdx = 0ull; c.r8 = 0x100ull;
        push64(c, 0x0087BE33ull); ac_dispatch(c, 0x03248C00ull);
        s32(rbp + 0x90ull, l32(item));
        s32(rbp + 0x94ull, 0xFFFFFFFFu);
        c.rcx = entry_p; c.rdx = 0x100ull; c.r8 = match; c.r9 = 0xFFFFFFFFFFFFFFFFull;
        push64(c, 0x0087BE48ull); ac_dispatch(c, 0x03252C14ull);
        c.rcx = entry_p; c.rdx = 0x5Bull;
        push64(c, 0x0087BE5Eull); ac_dispatch(c, 0x032495E0ull);
        uint32_t parsed = 0xFFFFFFFEu;
        if (c.rax != 0ull) {
            const uint64_t num_p = c.rax + 1ull;
            s64(endp_p, 0ull);
            c.rcx = num_p; c.rdx = endp_p; c.r8 = 10ull;
            push64(c, 0x0087BE86ull); ac_dispatch(c, 0x0326D438ull);
            if (l64(endp_p) != num_p) parsed = (uint32_t)c.eax;
        }
        s32(rbp + 0x94ull, parsed);
        uint32_t hdr = l32(vec_hdr_p);
        uint32_t cnt = hdr >> 17;
        uint32_t cap = hdr & 0x7FFFu;
        if (cnt + 1u > cap) {
            uint32_t new_cap = cap;
            while (new_cap < cnt + 1u) {
                if (new_cap < 0x18u) new_cap += 4u;
                else {
                    uint32_t grown = new_cap + (new_cap / 3u);
                    new_cap = (grown <= 0x7FFFu) ? grown : 0x7FFFu;
                }
            }
            if (new_cap > cap) {
                s32(c.rsp + 0x20ull, 0u);
                s64(c.rsp + 0x28ull, l64(0x047F3B80ull));
                c.rcx = vec_buf_p; c.rdx = new_cap; c.r8 = 4ull; c.r9 = 0x108ull;
                push64(c, 0x0087BF2Eull); ac_dispatch(c, 0x007FF320ull);
                const uint64_t new_buf = c.rax;
                const uint64_t old_buf = l64(vec_buf_p);
                hdr = l32(vec_hdr_p);
                cnt = hdr >> 17;
                if (new_buf != 0ull && cnt != 0u) {
                    c.rcx = new_buf; c.rdx = old_buf; c.r8 = (uint64_t)cnt * 0x108ull;
                    push64(c, 0x0087BFD1ull); ac_dispatch(c, 0x032484D0ull);
                }
                s32(c.rsp + 0x20ull, 0x108u);
                s8(c.rsp + 0x28ull, 1u); s8(c.rsp + 0x30ull, 1u);
                s8(c.rsp + 0x38ull, 1u); s8(c.rsp + 0x40ull, 1u);
                c.rcx = vec_buf_p; c.rdx = new_buf; c.r8 = cnt; c.r9 = new_cap;
                push64(c, 0x0087C007ull); ac_dispatch(c, 0x00805630ull);
            }
        }
        hdr = l32(vec_hdr_p);
        cnt = (hdr >> 17) + 1u;
        hdr = (hdr & 0x1FFFFu) | (cnt << 17);
        s32(vec_hdr_p, hdr);
        const uint64_t dst = l64(vec_buf_p) + (uint64_t)(cnt - 1u) * 0x108ull;
        if (dst != 0ull) {
            c.rcx = dst; c.rdx = entry_p; c.r8 = 0x108ull;
            push64(c, 0x0087C0B9ull); ac_dispatch(c, 0x032484D0ull);
        }
    }

    const uint64_t buf0 = l64(vec_buf_p);
    const uint32_t cnt0 = l32(vec_hdr_p) >> 17;
    c.rcx = buf0; c.rdx = buf0 + (uint64_t)cnt0 * 0x108ull; c.r8 = cnt0; c.r9 = rbp + 0x6E8ull;
    push64(c, 0x0087C11Bull); ac_dispatch(c, 0x00849CA0ull);

    uint8_t dil = 1u;
    const uint32_t total = l32(vec_hdr_p) >> 17;
    uint32_t prev_key = 0xFFFFFFFFu;
    for (uint32_t b = 0; b < total; ++b) {
        const uint64_t elem = l64(vec_buf_p) + (uint64_t)b * 0x108ull;
        const uint32_t val = l32(elem + 0x100ull);
        const uint32_t key = l32(elem + 0x104ull);
        if (b != 0u && key == prev_key) {
            lock_api();
            c.rcx = val; c.rdx = info2_p;
            push64(c, 0x0087C196ull); ac_dispatch(c, 0x03242422ull);
            uint32_t r1 = (uint32_t)c.eax;
            unlock_api();
            if (r1 == 0u) { log_err_buf(rbp + 0x4A0ull); dil = 0u; break; }
            c.rcx = info2_p;
            push64(c, 0x0087C1AFull); ac_dispatch(c, 0x0088E670ull);
            if (c.al == 0u) { dil = 0u; break; }
            lock_api();
            c.rcx = info2_p; c.rdx = rbp + 0x6F8ull;
            push64(c, 0x0087C1FBull); ac_dispatch(c, 0x03242344ull);
            uint32_t r2 = (uint32_t)c.eax;
            unlock_api();
            if (r2 == 0u || l32(rbp + 0x6F8ull) != 0u) {
                push64(c, 0x0087C215ull); ac_dispatch(c, 0x00874B40ull);
                dil = 0u; break;
            }
        } else {
            c.rcx = l64(0x047F3B80ull);
            push64(c, 0x0087C226ull); ac_dispatch(c, 0x00814D40ull);
            c.rcx = r13 + 0x60ull; c.rdx = key; c.r8 = 0ull;
            push64(c, 0x0087C235ull); ac_dispatch(c, 0x00771360ull);
            s32(c.rax, val);
            c.rcx = 0ull;
            push64(c, 0x0087C23Eull); ac_dispatch(c, 0x00814D40ull);
        }
        prev_key = key;
    }

    if (((l32(vec_hdr_p) >> 16) & 1u) == 0u) {
        const uint64_t fb = l64(vec_buf_p);
        if (fb != 0ull) {
            c.rcx = l64(0x047A6980ull); c.rdx = fb;
            push64(c, 0x0087C294ull); ac_dispatch(c, 0x0062D560ull);
            const uint64_t mgr = l64(l64(0x047A6990ull));
            c.rcx = mgr; c.rdx = fb; c.r8 = c.rax;
            push64(c, 0x0087C2ABull); ac_dispatch(c, l64(l64(mgr) + 0x28ull));
        }
    }
    finish(dil);
}

static void run_split_reg_init(CPUContext& c, uint64_t frame_sz, bool set_rax_rsp,
                               std::initializer_list<uint32_t> pre_calls,
                               uint64_t flag_rva, void (*chunk2)(CPUContext&)) {
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    if (set_rax_rsp) c.rax = c.rsp;
    c.rsp = subv(c, c.rsp, frame_sz, 8);
    for (uint32_t fn : pre_calls) {
        push64(c, 0x015AEB90ull);
        ac_dispatch(c, fn);
    }
    const uint64_t frame_rsp = c.rsp;
    if (l64(flag_rva) == 0ull) {
        chunk2(c);
        if (c.rsp != frame_rsp) return;
    }
    c.rsp = addv(c, c.rsp, frame_sz, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_0110E9A0(CPUContext& c) { run_split_reg_init(c, 0xE8ull,  false, {0x15C1380u,0x15C1F20u,0x15C1310u,0x15C12B0u,0x114A520u}, 0x4B8E7E8ull, &sub_0110E9CE); }
static void override_01139240(CPUContext& c) { run_split_reg_init(c, 0x138ull, false, {0x15C2D90u,0x15C53F0u},                                    0x4B91CE0ull, &sub_0113925F); }
static void override_0113A210(CPUContext& c) { run_split_reg_init(c, 0x58ull,  false, {0x15C1380u,0x1149CD0u},                                    0x4B91E70ull, &sub_0113A22C); }
static void override_0110FF80(CPUContext& c) { run_split_reg_init(c, 0x68ull,  false, {0x15C15D0u,0x111C550u},                                    0x4B8E750ull, &sub_0110FF9C); }
static void override_01144140(CPUContext& c) { run_split_reg_init(c, 0x68ull,  false, {0x15C2D90u,0x1149F70u},                                    0x4B91EA8ull, &sub_0114415C); }
static void override_01144650(CPUContext& c) { run_split_reg_init(c, 0x58ull,  false, {0x15C6450u,0x15C1380u,0x15C2D90u,0x114A110u,0x1149F70u}, 0x4B8FED8ull, &sub_0114467B); }
static void override_01143860(CPUContext& c) { run_split_reg_init(c, 0x58ull,  false, {0x15C3540u,0x15C2D90u,0x1149F70u},                         0x4B91A40ull, &sub_01143881); }
static void override_01143D20(CPUContext& c) { run_split_reg_init(c, 0x58ull,  false, {0x15C1380u,0x15C2D90u,0x114A000u,0x1149F70u},              0x4B919E0ull, &sub_01143D46); }
static void override_01144AC0(CPUContext& c) { run_split_reg_init(c, 0x58ull,  false, {0x15C2D90u,0x15C53F0u,0x114A1B0u,0x1149F70u},              0x4B91E00ull, &sub_01144AE6); }
static void override_01144F00(CPUContext& c) { run_split_reg_init(c, 0x58ull,  false, {0x15C2D90u,0x114A280u,0x1149F70u},                         0x4B91828ull, &sub_01144F21); }
static void override_01145310(CPUContext& c) { run_split_reg_init(c, 0x58ull,  false, {0x15C2D90u,0x15C6450u,0x114A320u,0x1149F70u},              0x4B918C0ull, &sub_01145336); }
static void override_01145750(CPUContext& c) { run_split_reg_init(c, 0x58ull,  false, {0x15C2D90u,0x15C53F0u,0x1149F70u},                         0x4B8FF18ull, &sub_01145771); }
static void override_01145B40(CPUContext& c) { run_split_reg_init(c, 0x58ull,  false, {0x15C3BD0u,0x15C1380u,0x15C2D90u,0x1149F70u},              0x4B90088ull, &sub_01145B66); }
static void override_01145F10(CPUContext& c) { run_split_reg_init(c, 0xA8ull,  true,  {},                                                         0x4B90030ull, &sub_01145F28); }
static void override_014751F0(CPUContext& c) { run_split_reg_init(c, 0x78ull,  true,  {},                                                         0x4BA3FF0ull, &sub_01475205); }
static void override_014759C0(CPUContext& c) { run_split_reg_init(c, 0xD8ull,  false, {0x1471F90u},                                               0x4BA4398ull, &sub_014759DA); }
static void override_01475650(CPUContext& c) { run_split_reg_init(c, 0x68ull,  true,  {},                                                         0x4BA43B0ull, &sub_01475665); }
static void override_0120EF00(CPUContext& c) { run_split_reg_init(c, 0x68ull,  true,  {},                                                         0x4B95500ull, &sub_0120EF15); }
static void override_0138EA50(CPUContext& c) { run_split_reg_init(c, 0xE8ull,  true,  {},                                                         0x4B9DFA0ull, &sub_0138EA68); }
static void override_013DCA90(CPUContext& c) { run_split_reg_init(c, 0xB8ull,  true,  {},                                                         0x4B9F288ull, &sub_013DCAA8); }

static void override_007700F0(CPUContext& c) {
    // Complete PE 0x007700F0..0x00770300 (.pdata-split: 4 chunks) — JudyLCount.
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t root = c.rcx;
    const uint64_t idx1 = c.rdx;
    const uint64_t idx2 = c.r8;
    const uint64_t err_ptr = c.r9;
    c.rsp = subv(c, c.rsp, 0xA8ull, 8);
    uint64_t ret = 0ull;

    auto set_err = [&](uint32_t code, uint32_t line) {
        if (err_ptr != 0ull) {
            s32(err_ptr, code);
            s32(err_ptr + 4ull, line);
        }
    };

    if (root == 0ull || idx1 > idx2) {
        set_err(0u, 0x92u);
    } else if (idx1 == idx2) {
        const uint64_t g = judyl_get_impl(root, idx1, err_ptr);
        if (g == 0xFFFFFFFFFFFFFFFFull) {
            ret = 0ull;
        } else if (g == 0ull) {
            set_err(0u, 0xADu);
            ret = 0ull;
        } else {
            ret = 1ull;
        }
    } else {
        const uint64_t tag = root & 7ull;
        uint64_t bt = 0ull, sub_jp = 0ull, total = 0ull;
        bool valid = true;
        if (tag == 3ull) {
            bt = root & ~7ull;
            total = l64(bt);
            sub_jp = bt + 8ull;
        } else if (tag == 1ull) {
            const uint64_t node = root & ~7ull;
            sub_jp = c.rsp + 0x20ull;
            bt = c.rsp + 0x30ull;
            total = l64(node);
            s64(sub_jp, node);
            s8(c.rsp + 0x2Full, 1u);
            s64(bt, total);
        } else {
            set_err(6u, 0xF7u);
            valid = false;
        }

        if (valid) {
            uint64_t cnt1 = 0ull;
            bool ok = true;
            if (idx1 == 0ull) {
                cnt1 = total + 1ull;
            } else {
                const uint64_t slot1 = c.rsp + 0xB8ull;
                s64(slot1, idx1);
                c.rcx = root; c.rdx = slot1; c.r8 = err_ptr;
                push64(c, 0x007701D8ull); ac_dispatch(c, 0x00770930ull);
                if (c.rax == 0xFFFFFFFFFFFFFFFFull) {
                    ok = false;
                } else if (c.rax == 0ull) {
                    set_err(0u, 0x114u);
                    ok = false;
                } else {
                    c.rcx = sub_jp; c.rdx = l64(slot1); c.r8 = bt;
                    push64(c, 0x0077022Aull); ac_dispatch(c, 0x00775660ull);
                    cnt1 = c.rax;
                    if (cnt1 == 0ull) {
                        set_err((uint32_t)(int32_t)(int8_t)l8(bt + 0x3Aull), l32(bt + 0x3Cull));
                        ok = false;
                    }
                }
            }
            if (ok) {
                if (idx2 == 0xFFFFFFFFFFFFFFFFull) {
                    ret = cnt1;
                } else {
                    const uint64_t slot2 = c.rsp + 0xC0ull;
                    s64(slot2, idx2 + 1ull);
                    c.rcx = root; c.rdx = slot2; c.r8 = err_ptr;
                    push64(c, 0x00770259ull); ac_dispatch(c, 0x00770930ull);
                    if (c.rax == 0xFFFFFFFFFFFFFFFFull) {
                        ret = 0ull;
                    } else if (c.rax == 0ull) {
                        ret = cnt1;
                    } else {
                        c.rcx = sub_jp; c.rdx = l64(slot2); c.r8 = bt;
                        push64(c, 0x00770277ull); ac_dispatch(c, 0x00775660ull);
                        if (c.rax == 0ull) {
                            set_err((uint32_t)(int32_t)(int8_t)l8(bt + 0x3Aull), l32(bt + 0x3Cull));
                        } else if (cnt1 == c.rax) {
                            set_err(0u, 0x155u);
                        } else {
                            ret = cnt1 - c.rax;
                        }
                    }
                }
            }
        }
    }

    c.rax = ret;
    c.rsp = addv(c, c.rsp, 0xA8ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void judyl_cascade_leaf(CPUContext& c, int leaf_n, uint32_t max_pop,
                               uint64_t parent_off_rva, uint64_t sub_alloc_fn,
                               uint64_t sub_sz_tbl, uint64_t sub_off_tbl, uint64_t sub_off_full,
                               uint8_t sub_jptype, uint8_t immed1_jp, uint32_t immed_max,
                               uint8_t branch_l_jp) {
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t pjp = c.rcx;
    const uint64_t pjpm = c.rdx;
    const int sub_n = leaf_n - 1;
    const int digit_shift = sub_n * 8;
    const uint64_t sub_mask = (1ull << (sub_n * 8)) - 1ull;
    const uint64_t leaf_mask = (1ull << (leaf_n * 8)) - 1ull;
    const uint64_t upper_mask56 = 0x00FFFFFFFFFFFFFFull;
    const uint64_t pjp_dcd = l64(pjp + 8ull);

    const uint64_t leaf = l64(pjp) & ~7ull;
    uint64_t keys[48];
    uint64_t vals[48];
    const uint64_t vals_base = leaf + (uint64_t)l8(parent_off_rva) * 8ull;
    for (uint32_t i = 0; i < max_pop; ++i) {
        uint64_t k = 0ull;
        for (int b = 0; b < leaf_n; ++b) {
            k |= (uint64_t)l8(leaf + (uint64_t)i * (uint64_t)leaf_n + (uint64_t)b) << (b * 8);
        }
        keys[i] = k;
        vals[i] = l64(vals_base + (uint64_t)i * 8ull);
    }

    auto write_packed = [](uint64_t dst, uint32_t count, const uint64_t* src, int n) {
        for (uint32_t i = 0; i < count; ++i) {
            uint64_t v = src[i];
            for (int b = 0; b < n; ++b) {
                s8(dst + (uint64_t)i * (uint64_t)n + (uint64_t)b, (uint8_t)(v >> (b * 8)));
            }
        }
    };

    c.rsp = subv(c, c.rsp, 0x400ull, 8);
    int32_t ret = -1;
    const uint8_t d_first = (uint8_t)(keys[0] >> digit_shift);
    const uint8_t d_last  = (uint8_t)(keys[max_pop - 1u] >> digit_shift);

    if (d_first == d_last) {
        c.rcx = max_pop;
        c.rdx = pjpm;
        push64(c, 0x00780106ull); ac_dispatch(c, sub_alloc_fn);
        const uint64_t new_raw = c.rax;
        if (new_raw != 0ull) {
            const uint64_t new_leaf = new_raw & ~7ull;
            write_packed(new_leaf, max_pop, keys, sub_n);
            const uint64_t new_vals = new_leaf + (uint64_t)l8(sub_off_full) * 8ull;
            for (uint32_t i = 0; i < max_pop; ++i) s64(new_vals + (uint64_t)i * 8ull, vals[i]);
            s64(pjp, new_raw);
            s64(pjp + 8ull, pjp_dcd | (keys[0] & (leaf_mask & ~sub_mask)));
            s8(pjp + 0xFull, sub_jptype);
            ret = 1;
        }
    } else {
        const uint64_t bm_va     = c.rsp + 0x40ull;  // 8 * 16 = 0x80 bytes
        const uint64_t counts_va = c.rsp + 0xC0ull;  // 8 bytes
        const uint64_t jps_va    = c.rsp + 0xD0ull;  // up to 46 * 16 = 0x2E0 bytes
        for (uint64_t o = 0; o < 0x80ull; o += 8ull) s64(bm_va + o, 0ull);
        s64(counts_va, 0ull);

        uint8_t digits[48];
        uint32_t nb = 0u;
        uint32_t start = 0u;
        bool ok = true;

        auto cleanup_jps = [&]() {
            for (int32_t j = (int32_t)nb - 1; j >= 0; --j) {
                c.rcx = jps_va + (uint64_t)j * 16ull;
                c.rdx = pjpm;
                push64(c, 0x007805AFull); ac_dispatch(c, 0x00781200ull);
            }
        };

        while (start < max_pop) {
            const uint8_t d = (uint8_t)(keys[start] >> digit_shift);
            uint32_t end = start + 1u;
            while (end < max_pop && (uint8_t)(keys[end] >> digit_shift) == d) ++end;
            const uint32_t run_len = end - start;

            digits[nb] = d;
            const uint32_t grp = d >> 5;
            s32(bm_va + (uint64_t)grp * 16ull, l32(bm_va + (uint64_t)grp * 16ull) | (1u << (d & 31u)));
            s8(counts_va + grp, (uint8_t)(l8(counts_va + grp) + 1u));

            const uint64_t jp = jps_va + (uint64_t)nb * 16ull;
            if (run_len == 1u) {
                s64(jp, vals[start]);
                const uint64_t dcd = ((pjp_dcd & ~leaf_mask) | (keys[start] & leaf_mask)) & upper_mask56;
                s64(jp + 8ull, dcd);
                s8(jp + 0xFull, immed1_jp);
            } else if (run_len <= immed_max) {
                const uint64_t sz = l8(0x034E6890ull + run_len);
                uint64_t raw = 0ull;
                if (l64(pjpm + 0x40ull) <= l64(0x03C09C80ull)) {
                    c.rcx = sz;
                    push64(c, 0x0077E868ull); ac_dispatch(c, 0x00818640ull);
                    raw = c.rax;
                }
                if (raw <= 8ull) {
                    s32(pjpm + 0x3Cull, 0x1FAu);
                    s8(pjpm + 0x3Aull, raw ? 8u : 2u);
                    ok = false;
                    break;
                }
                s64(pjpm + 0x40ull, l64(pjpm + 0x40ull) + sz);
                const uint64_t val_arr = raw & ~7ull;
                for (uint32_t i = 0; i < run_len; ++i) s64(val_arr + (uint64_t)i * 8ull, vals[start + i]);
                s64(jp, raw);
                s64(jp + 8ull, 0ull);
                write_packed(jp + 8ull, run_len, keys + start, sub_n);
                const uint8_t im_base = (sub_n == 2) ? 0x37u : 0x39u;
                s8(jp + 0xFull, (uint8_t)(im_base + run_len));
            } else {
                const uint64_t sz = l8(sub_sz_tbl + run_len);
                uint64_t raw = 0ull;
                if (l64(pjpm + 0x40ull) <= l64(0x03C09C80ull)) {
                    c.rcx = sz;
                    push64(c, 0x0078035Bull); ac_dispatch(c, 0x00818640ull);
                    raw = c.rax;
                }
                if (raw <= 8ull) {
                    s32(pjpm + 0x3Cull, 0x1A0u);
                    s8(pjpm + 0x3Aull, raw ? 8u : 2u);
                    ok = false;
                    break;
                }
                s64(pjpm + 0x40ull, l64(pjpm + 0x40ull) + sz);
                const uint64_t new_leaf = raw & ~7ull;
                write_packed(new_leaf, run_len, keys + start, sub_n);
                const uint64_t new_vals = new_leaf + (uint64_t)l8(sub_off_tbl + run_len) * 8ull;
                for (uint32_t i = 0; i < run_len; ++i) s64(new_vals + (uint64_t)i * 8ull, vals[start + i]);
                s64(jp, raw);
                const uint64_t dcd = ((pjp_dcd & ~leaf_mask) | (keys[start] & (leaf_mask & ~sub_mask)) | (run_len - 1u)) & upper_mask56;
                s64(jp + 8ull, dcd);
                s8(jp + 0xFull, sub_jptype);
            }
            ++nb;
            start = end;
        }

        if (!ok) {
            cleanup_jps();
        } else if (nb <= 7u) {
            uint64_t raw = 0ull;
            if (l64(pjpm + 0x40ull) <= l64(0x03C09C80ull)) {
                c.rcx = 0xFull;
                push64(c, 0x007804C4ull); ac_dispatch(c, 0x008186B0ull);
                raw = c.rax;
            }
            if (raw <= 8ull) {
                s32(pjpm + 0x3Cull, 0xDAu);
                s8(pjpm + 0x3Aull, raw ? 8u : 2u);
                cleanup_jps();
            } else {
                const uint64_t bl = raw & ~7ull;
                for (uint64_t o = 0; o < 0x78ull; o += 8ull) s64(bl + o, 0ull);
                s64(pjpm + 0x40ull, l64(pjpm + 0x40ull) + 0xFull);
                s8(bl, (uint8_t)nb);
                for (uint32_t i = 0; i < nb; ++i) s8(bl + 1ull + i, digits[i]);
                for (uint32_t i = 0; i < nb; ++i) {
                    s64(bl + 8ull + (uint64_t)i * 16ull, l64(jps_va + (uint64_t)i * 16ull));
                    s64(bl + 16ull + (uint64_t)i * 16ull, l64(jps_va + (uint64_t)i * 16ull + 8ull));
                }
                s64(pjp, raw);
                s8(pjp + 0xFull, branch_l_jp);
                ret = 1;
            }
        } else {
            s64(c.rsp + 0x20ull, pjpm);
            c.rcx = pjp;
            c.rdx = bm_va;
            c.r8 = jps_va;
            c.r9 = counts_va;
            push64(c, 0x007805DAull); ac_dispatch(c, 0x00782680ull);
            if ((int32_t)c.eax == -1) {
                cleanup_jps();
            } else {
                ret = 1;
            }
        }
    }

    c.rax = (uint64_t)(int64_t)ret;
    c.rsp = addv(c, c.rsp, 0x400ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_0077E5D0(CPUContext& c) {
    judyl_cascade_leaf(c, 3, 0x2Eu, 0x034E694Eull, 0x0077D790ull, 0x034E6760ull, 0x034E68E8ull, 0x034E6916ull, 0x25u, 0x2Du, 3u, 0x10u);
}
static void override_0077EC60(CPUContext& c) {
    judyl_cascade_leaf(c, 4, 0x2Au, 0x034E697Aull, 0x0077D800ull, 0x034E6798ull, 0x034E6920ull, 0x034E694Aull, 0x26u, 0x2Eu, 2u, 0x11u);
}
static void override_0077F380(CPUContext& c) {
    judyl_cascade_leaf(c, 5, 0x27u, 0x034E69A7ull, 0x0077D870ull, 0x034E67C8ull, 0x034E6950ull, 0x034E6977ull, 0x27u, 0x2Fu, 0u, 0x12u);
}
static void override_0077F980(CPUContext& c) {
    judyl_cascade_leaf(c, 6, 0x24u, 0x034E69CCull, 0x0077D8E0ull, 0x034E67F8ull, 0x034E6980ull, 0x034E69A4ull, 0x28u, 0x30u, 0u, 0x13u);
}
static void override_00780020(CPUContext& c) {
    judyl_cascade_leaf(c, 7, 0x22u, 0x034E69F2ull, 0x0077D950ull, 0x034E6820ull, 0x034E69A8ull, 0x034E69CAull, 0x29u, 0x31u, 0u, 0x14u);
}

static void judyl_free_jp_impl(CPUContext& c, uint64_t pjp, uint64_t pjpm) {
    // Complete PE 0x00781200..0x007815E1 (.pdata-split: 16 chunks) — JudyLFreeJP.
    const uint8_t t = l8(pjp + 0xFull);
    if (t < 0x0Fu || t > 0x3Bu) return;
    if (t <= 0x15u) { // BranchL
        const uint64_t raw = l64(pjp);
        const uint64_t node = raw & ~7ull;
        const uint32_t cnt = l8(node);
        for (uint32_t i = 0; i < cnt; ++i) {
            judyl_free_jp_impl(c, node + 8ull + (uint64_t)i * 16ull, pjpm);
        }
        c.rcx = l64(pjp);
        c.rdx = 0xFull;
        push64(c, 0x0078128Cull); ac_dispatch(c, 0x00820020ull);
        s64(pjpm + 0x40ull, l64(pjpm + 0x40ull) - 0xFull);
        return;
    }
    if (t <= 0x1Cu) { // BranchB
        const uint64_t node = l64(pjp) & ~7ull;
        for (uint32_t grp = 0; grp < 8u; ++grp) {
            const uint32_t cnt = (uint32_t)__builtin_popcount(l32(node + (uint64_t)grp * 16ull));
            if (cnt == 0u) continue;
            const uint64_t sub_ptr = node + (uint64_t)grp * 16ull + 8ull;
            for (uint32_t i = 0; i < cnt; ++i) {
                const uint64_t sub = l64(sub_ptr) & ~7ull;
                judyl_free_jp_impl(c, sub + (uint64_t)i * 16ull, pjpm);
            }
            const uint64_t sz = l8(0x034E6728ull + cnt);
            c.rcx = l64(sub_ptr);
            c.rdx = sz;
            push64(c, 0x00781321ull); ac_dispatch(c, 0x00820020ull);
            s64(pjpm + 0x40ull, l64(pjpm + 0x40ull) - sz);
        }
        c.rcx = l64(pjp);
        c.rdx = 0x10ull;
        push64(c, 0x0078134Full); ac_dispatch(c, 0x00820020ull);
        s64(pjpm + 0x40ull, l64(pjpm + 0x40ull) - 0x10ull);
        return;
    }
    if (t <= 0x23u) { // BranchU
        const uint64_t node = l64(pjp) & ~7ull;
        for (uint32_t i = 0; i < 256u; ++i) {
            judyl_free_jp_impl(c, node + (uint64_t)i * 16ull, pjpm);
        }
        c.rcx = l64(pjp);
        c.rdx = 0x200ull;
        push64(c, 0x00781393ull); ac_dispatch(c, 0x00820020ull);
        s64(pjpm + 0x40ull, l64(pjpm + 0x40ull) - 0x200ull);
        return;
    }
    if (t <= 0x2Au) { // Leaf1..Leaf7
        static const uint64_t kFreeLeaf[7] = {
            0x00781080ull, 0x007810B0ull, 0x007810E0ull, 0x00781110ull,
            0x00781140ull, 0x00781170ull, 0x007811A0ull
        };
        c.rcx = l64(pjp);
        c.rdx = (uint64_t)l8(pjp + 8ull) + 1ull;
        c.r8  = pjpm;
        push64(c, 0x00781574ull); ac_dispatch(c, kFreeLeaf[t - 0x24u]);
        return;
    }
    if (t == 0x2Bu) { // LeafB1
        const uint64_t node = l64(pjp) & ~7ull;
        for (uint32_t i = 0; i < 4u; ++i) {
            const uint32_t cnt = (uint32_t)__builtin_popcountll(l64(node + (uint64_t)i * 16ull));
            if (cnt == 0u) continue;
            const uint64_t sz = l8(0x034E6890ull + cnt);
            c.rcx = l64(node + (uint64_t)i * 16ull + 8ull);
            c.rdx = sz;
            push64(c, 0x007814CBull); ac_dispatch(c, 0x00820020ull);
            s64(pjpm + 0x40ull, l64(pjpm + 0x40ull) - sz);
        }
        c.rcx = l64(pjp);
        c.rdx = 8ull;
        push64(c, 0x007814F7ull); ac_dispatch(c, 0x00820020ull);
        s64(pjpm + 0x40ull, l64(pjpm + 0x40ull) - 8ull);
        return;
    }
    if (t >= 0x33u && t <= 0x38u) { // Immed1_02..07
        c.rcx = l64(pjp);
        c.rdx = (uint64_t)(t - 0x31u);
        c.r8  = pjpm;
        push64(c, 0x00781574ull); ac_dispatch(c, 0x007811D0ull);
        return;
    }
    if (t >= 0x39u && t <= 0x3Au) { // Immed2_02..03
        c.rcx = l64(pjp);
        c.rdx = (uint64_t)(t - 0x37u);
        c.r8  = pjpm;
        push64(c, 0x00781574ull); ac_dispatch(c, 0x007811D0ull);
        return;
    }
    if (t == 0x3Bu) { // Immed3_02
        const uint64_t sz = l8(0x034E6892ull);
        c.rcx = l64(pjp);
        c.rdx = sz;
        push64(c, 0x00781560ull); ac_dispatch(c, 0x00820020ull);
        s64(pjpm + 0x40ull, l64(pjpm + 0x40ull) - sz);
        return;
    }
}

static void override_00781200(CPUContext& c) {
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    judyl_free_jp_impl(c, c.rcx, c.rdx);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_00782680(CPUContext& c) {
    // Complete PE 0x00782680..0x00782865 (.pdata-split: 3 chunks) — JudyL BranchB builder.
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t pjp = c.rcx;
    const uint64_t bm_va = c.rdx;
    const uint64_t jps_va = c.r8;
    const uint64_t counts_va = c.r9;
    const uint64_t pjpm = l64(c.rsp + 0x28ull);

    c.rcx = pjpm;
    push64(c, 0x007826A9ull); ac_dispatch(c, 0x0077D4C0ull);
    const uint64_t bb_raw = c.rax;
    if (bb_raw == 0ull) {
        c.rax = 0xFFFFFFFFull;
        c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
        c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
        c.rsp += 8;
        return;
    }

    const uint64_t bb = bb_raw & ~7ull;
    for (uint64_t o = 0; o < 0x80ull; o += 8ull) s64(bb + o, l64(bm_va + o));

    uint64_t cur_jp = jps_va;
    uint32_t done_grp = 0u;
    bool ok = true;
    for (uint32_t grp = 0; grp < 8u; ++grp) {
        const uint64_t cnt = l8(counts_va + grp);
        if (cnt == 0ull) continue;
        const uint64_t sz = l8(0x034E6728ull + cnt);
        uint64_t sub_raw = 0ull;
        if (l64(pjpm + 0x40ull) <= l64(0x03C09C80ull)) {
            c.rcx = sz;
            push64(c, 0x0078274Cull); ac_dispatch(c, 0x00818640ull);
            sub_raw = c.rax;
        }
        if (sub_raw <= 8ull) {
            s32(pjpm + 0x3Cull, 0x106u);
            s8(pjpm + 0x3Aull, sub_raw ? 8u : 2u);
            done_grp = grp;
            ok = false;
            break;
        }
        s64(pjpm + 0x40ull, l64(pjpm + 0x40ull) + sz);
        s64(bb + 8ull + (uint64_t)grp * 16ull, sub_raw);
        const uint64_t dst = sub_raw & ~7ull;
        for (uint64_t i = 0; i < cnt; ++i) {
            s64(dst + i * 16ull, l64(cur_jp + i * 16ull));
            s64(dst + i * 16ull + 8ull, l64(cur_jp + i * 16ull + 8ull));
        }
        cur_jp += cnt * 16ull;
    }

    if (ok) {
        s64(pjp, bb_raw);
        s8(pjp + 0xFull, (uint8_t)(l8(pjp + 0xFull) + 0xF1u));
        c.rax = 1ull;
    } else {
        for (int32_t g = (int32_t)done_grp - 1; g >= 0; --g) {
            const uint64_t cnt = l8(counts_va + (uint32_t)g);
            if (cnt == 0ull) continue;
            const uint64_t sz = l8(0x034E6728ull + cnt);
            c.rcx = l64(bb + 8ull + (uint64_t)g * 16ull);
            c.rdx = sz;
            push64(c, 0x00782840ull); ac_dispatch(c, 0x00820020ull);
            s64(pjpm + 0x40ull, l64(pjpm + 0x40ull) - sz);
        }
        c.rcx = bb_raw;
        c.rdx = 0x10ull;
        push64(c, 0x00782858ull); ac_dispatch(c, 0x00820020ull);
        s64(pjpm + 0x40ull, l64(pjpm + 0x40ull) - 0x10ull);
        c.rax = 0xFFFFFFFFull;
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_009F2330(CPUContext& c) {
    // Complete PE 0x009F2330..0x009F23F4 (.pdata-split: 3 chunks) — lock-free freelist pool init.
    const uint64_t saved_rbx = c.rbx, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t self = c.rcx;
    uint32_t count = (uint32_t)c.edx;
    if (count != 0u) {
        const uint64_t byte_sz = (uint64_t)count << 4;
        c.rcx = (uint32_t)byte_sz;
        c.rdx = 8ull;
        c.r8  = l64(0x047F3B80ull);
        push64(c, 0x009F2365ull); ac_dispatch(c, 0x00897A90ull);
        c.r8  = c.rax;
        c.rcx = (uint32_t)byte_sz;
        c.rdx = 8ull;
        push64(c, 0x009F2374ull); ac_dispatch(c, 0x0060BCE0ull);
        const uint64_t buf = c.rax;
        s64(self + 0x18ull, buf);
        c.rcx = buf;
        c.rdx = 0ull;
        c.r8  = byte_sz;
        push64(c, 0x009F2385ull); ac_dispatch(c, 0x03248C00ull);
        uint64_t off = byte_sz;
        while (count != 0u) {
            --count;
            off -= 0x10ull;
            const uint64_t node = l64(self + 0x18ull) + off;
            for (;;) {
                const uint64_t head = l64(self + 0x10ull);
                const uint16_t next_tag = (uint16_t)((head >> 48) + 1u);
                const uint64_t new_head = (node & 0x0000FFFFFFFFFFFFull) | ((uint64_t)next_tag << 48);
                s64(node, head & 0x0000FFFFFFFFFFFFull);
                if (atomic_cmpxchg<uint64_t>(c, self + 0x10ull, head, new_head, 8) == head) break;
            }
        }
    }
    c.rbx = saved_rbx; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_009F4470(CPUContext& c) {
    // Complete PE 0x009F4470..0x009F4510 (.pdata-split: 3 chunks) — Vector<24B> copy/move elements.
    uint64_t dst = c.rdx;
    uint64_t src = c.r8;
    const uint64_t end = c.r9;
    while (src != end) {
        if (dst != 0ull) {
            s64(dst, l64(src));
            s64(dst + 8ull, 0ull);
            uint64_t rc_obj = 0ull;
            for (;;) {
                rc_obj = l64(src + 8ull);
                if (rc_obj == 0ull) break;
                if (l64(src + 8ull) != rc_obj) continue;
                const uint32_t old_rc = l32(rc_obj + 8ull);
                if (atomic_cmpxchg<uint32_t>(c, rc_obj + 8ull, old_rc, old_rc + 1u, 4) == old_rc) break;
            }
            (void)atomic_xchg<uint64_t>(dst + 8ull, rc_obj);
            s32(dst + 0x10ull, l32(src + 0x10ull));
            s32(dst + 0x14ull, l32(src + 0x14ull));
        }
        dst += 0x18ull;
        src += 0x18ull;
    }
    c.rsp += 8;
}

static void override_009F5660(CPUContext& c) {
    // Complete PE 0x009F5660..0x009F5735 (.pdata-split: 3 chunks) — Vector<24B>::reserve.
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t vec = c.rcx;
    const uint32_t new_cap = (uint32_t)c.edx;
    const uint32_t align = (uint32_t)c.r8d;
    const uint8_t force = c.r9b;
    const uint64_t alloc_arg = l64(c.rsp + 0x28ull);
    if (force != 0u || (l32(vec + 8ull) & 0x7FFFu) < new_cap) {
        c.rsp = subv(c, c.rsp, 0x50ull, 8);
        c.rcx = vec;
        c.rdx = new_cap;
        c.r8  = align;
        c.r9  = 0x18ull;
        s32(c.rsp + 0x20ull, 0u);
        s64(c.rsp + 0x28ull, alloc_arg);
        push64(c, 0x009F56B4ull); ac_dispatch(c, 0x007FF320ull);
        const uint64_t new_buf = c.rax;
        const uint32_t old_cnt = l32(vec + 8ull) >> 17;
        const uint64_t old_buf = l64(vec);
        const uint64_t old_end = old_buf + (uint64_t)old_cnt * 0x18ull;
        c.rcx = vec; c.rdx = new_buf; c.r8 = old_buf; c.r9 = old_end;
        push64(c, 0x009F56DBull); ac_dispatch(c, 0x009F4470ull);
        c.rcx = vec; c.rdx = old_buf; c.r8 = old_end;
        push64(c, 0x009F56E9ull); ac_dispatch(c, 0x009E0520ull);
        c.rcx = vec; c.rdx = new_buf; c.r8 = old_cnt; c.r9 = new_cap;
        s32(c.rsp + 0x20ull, 0x18u);
        s8(c.rsp + 0x28ull, 1u);
        s8(c.rsp + 0x30ull, 1u);
        s8(c.rsp + 0x38ull, 1u);
        s8(c.rsp + 0x40ull, 1u);
        push64(c, 0x009F571Bull); ac_dispatch(c, 0x00805630ull);
        c.rsp = addv(c, c.rsp, 0x50ull, 8);
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_00771360(CPUContext& c) {
    // Complete PE 0x00771360..0x00771787 (.pdata-split: 6 chunks) — JudyLIns.
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t map_ptr = c.rcx;
    const uint64_t key = c.rdx;
    const uint64_t err_ptr = c.r8;
    uint64_t ret = 0xFFFFFFFFFFFFFFFFull;
    c.rsp = subv(c, c.rsp, 0x48ull, 8);

    auto set_err = [&](uint32_t code, uint32_t line) {
        if (err_ptr != 0ull) {
            s32(err_ptr, code);
            s32(err_ptr + 4ull, line);
        }
    };
    auto btree_ins = [&](uint64_t bt) -> uint64_t {
        c.rcx = bt + 8ull;
        c.rdx = key;
        c.r8 = bt;
        push64(c, 0x007716C3ull); ac_dispatch(c, 0x0077A3A0ull);
        int32_t rc = (int32_t)c.eax;
        if (rc == -1) {
            set_err((uint32_t)(int32_t)(int8_t)l8(bt + 0x3Aull), l32(bt + 0x3Cull));
            return 0xFFFFFFFFFFFFFFFFull;
        }
        if (rc == 1) s64(bt, l64(bt) + 1ull);
        return l64(bt + 0x30ull);
    };

    if (map_ptr == 0ull) {
        set_err(3u, 0x6A8u);
    } else {
        const uint64_t raw = l64(map_ptr);
        const uint64_t tag = raw & 7ull;
        if (tag == 0ull) {
            if ((raw & ~7ull) != 0ull) {
                set_err(6u, 0x7E8u);
            } else {
                const uint64_t sz = l8(0x034E6871ull);
                uint64_t node = 0ull;
                if (sz <= l64(0x03C09C80ull)) {
                    c.rcx = sz;
                    push64(c, 0x00771732ull); ac_dispatch(c, 0x00818640ull);
                    node = c.rax;
                }
                if (node < 8ull) {
                    set_err(node ? 8u : 2u, 0x6C3u);
                } else {
                    s64(node, 0ull);
                    s64(node + 8ull, key);
                    s64(map_ptr, node | 1ull);
                    s64(node + 0x10ull, 0ull);
                    ret = node + 0x10ull;
                }
            }
        } else if (tag == 3ull) {
            ret = btree_ins(raw & ~7ull);
        } else if (tag != 1ull) {
            set_err(6u, 0x7E8u);
        } else {
            const uint64_t node = raw & ~7ull;
            const uint64_t count = l64(node) + 1ull;
            const uint64_t vals = node + (uint64_t)l8(0x034E69F8ull + count) * 8ull;
            const uint64_t keys = node + 8ull;
            int32_t idx;
            if (key > l64(keys + count * 8ull - 8ull)) {
                idx = ~(int32_t)count;
            } else {
                uint64_t i = 0ull;
                while (key > l64(keys + i * 8ull)) ++i;
                idx = (key == l64(keys + i * 8ull)) ? (int32_t)i : ~(int32_t)i;
            }
            if (idx >= 0) {
                ret = vals + (uint64_t)(int64_t)idx * 8ull;
            } else {
                const uint64_t pos = (uint64_t)(uint32_t)(~idx);
                if (count == 0x1Full) {
                    push64(c, 0x00771649ull); ac_dispatch(c, 0x0077DA30ull);
                    const uint64_t bt = c.rax;
                    if (bt < 8ull) {
                        set_err(bt ? 8u : 2u, 0x7A6u);
                    } else {
                        s64(bt, 0x1Eull);
                        s64(bt + 8ull, node);
                        s8(bt + 0x17ull, 1u);
                        c.rcx = bt + 8ull;
                        c.rdx = bt;
                        push64(c, 0x00771695ull); ac_dispatch(c, 0x00780690ull);
                        if ((int32_t)c.eax == -1) {
                            set_err((uint32_t)(int32_t)(int8_t)l8(bt + 0x3Aull), l32(bt + 0x3Cull));
                        } else {
                            s64(map_ptr, bt | 3ull);
                            c.rcx = node;
                            c.rdx = l8(0x034E688Full);
                            push64(c, 0x007716A9ull); ac_dispatch(c, 0x00820020ull);
                            ret = btree_ins(bt);
                        }
                    }
                } else if (l8(0x034E6870ull + count) == l8(0x034E6871ull + count)) {
                    s64(node, count);
                    for (uint64_t j = count; j > pos; --j) {
                        s64(keys + j * 8ull, l64(keys + (j - 1ull) * 8ull));
                    }
                    s64(keys + pos * 8ull, key);
                    for (uint64_t j = count; j > pos; --j) {
                        s64(vals + j * 8ull, l64(vals + (j - 1ull) * 8ull));
                    }
                    s64(vals + pos * 8ull, 0ull);
                    ret = vals + pos * 8ull;
                } else {
                    const uint64_t sz = l8(0x034E6871ull + count);
                    uint64_t new_node = 0ull;
                    if (sz <= l64(0x03C09C80ull)) {
                        c.rcx = sz;
                        push64(c, 0x007714F9ull); ac_dispatch(c, 0x00818640ull);
                        new_node = c.rax;
                    }
                    if (new_node < 8ull) {
                        set_err(new_node ? 8u : 2u, 0x789u);
                    } else {
                        s64(new_node, count);
                        const uint64_t new_keys = new_node + 8ull;
                        for (uint64_t j = 0ull; j < pos; ++j) s64(new_keys + j * 8ull, l64(keys + j * 8ull));
                        s64(new_keys + pos * 8ull, key);
                        for (uint64_t j = pos; j < count; ++j) s64(new_keys + (j + 1ull) * 8ull, l64(keys + j * 8ull));
                        const uint64_t new_vals = new_node + (uint64_t)l8(0x034E69F9ull + count) * 8ull;
                        for (uint64_t j = 0ull; j < pos; ++j) s64(new_vals + j * 8ull, l64(vals + j * 8ull));
                        s64(new_vals + pos * 8ull, 0ull);
                        for (uint64_t j = pos; j < count; ++j) s64(new_vals + (j + 1ull) * 8ull, l64(vals + j * 8ull));
                        s64(map_ptr, new_node | 1ull);
                        c.rcx = node;
                        c.rdx = l8(0x034E6870ull + count);
                        push64(c, 0x00771633ull); ac_dispatch(c, 0x00820020ull);
                        ret = new_vals + pos * 8ull;
                    }
                }
            }
        }
    }

    c.rax = ret;
    c.rsp = addv(c, c.rsp, 0x48ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_009F5A00(CPUContext& c) {
    // Complete PE 0x009F5A00..0x009F5B16 (.pdata-split: 3 chunks) — Vector<8B refptr>::reserve.
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t vec = c.rcx;
    const uint32_t new_cap = (uint32_t)c.edx;
    const uint32_t align = (uint32_t)c.r8d;
    const uint8_t force = c.r9b;
    const uint64_t alloc_arg = l64(c.rsp + 0x28ull);
    if (force != 0u || (l32(vec + 8ull) & 0x7FFFu) < new_cap) {
        c.rsp = subv(c, c.rsp, 0x50ull, 8);
        c.rcx = vec;
        c.rdx = new_cap;
        c.r8  = align;
        c.r9  = 8ull;
        s32(c.rsp + 0x20ull, 0u);
        s64(c.rsp + 0x28ull, alloc_arg);
        push64(c, 0x009F5A56ull); ac_dispatch(c, 0x007FF320ull);
        const uint64_t new_buf = c.rax;
        const uint64_t old_buf = l64(vec);
        const uint32_t old_cnt = l32(vec + 8ull) >> 17;
        for (uint32_t i = 0; i < old_cnt; ++i) {
            const uint64_t dst = new_buf + (uint64_t)i * 8ull;
            const uint64_t src = old_buf + (uint64_t)i * 8ull;
            if (dst != 0ull) {
                s64(dst, l64(src));
                s64(src, 0ull);
            }
        }
        for (uint32_t i = 0; i < old_cnt; ++i) {
            const uint64_t obj = atomic_xchg<uint64_t>(old_buf + (uint64_t)i * 8ull, 0ull);
            if (obj != 0ull) {
                const uint32_t prev = atomic_add<uint32_t>(c, obj + 8ull, 0xFFFFFFFFu, 4);
                if (prev == 1u) {
                    c.rcx = obj;
                    push64(c, 0x009F5ABEull); ac_dispatch(c, l64(l64(obj) + 8ull));
                }
            }
        }
        c.rcx = vec; c.rdx = new_buf; c.r8 = old_cnt; c.r9 = new_cap;
        s32(c.rsp + 0x20ull, 8u);
        s8(c.rsp + 0x28ull, 1u);
        s8(c.rsp + 0x30ull, 1u);
        s8(c.rsp + 0x38ull, 1u);
        s8(c.rsp + 0x40ull, 1u);
        push64(c, 0x009F5AF9ull); ac_dispatch(c, 0x00805630ull);
        c.rsp = addv(c, c.rsp, 0x50ull, 8);
    }
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_008511B0(CPUContext& c) {
    // Complete PE 0x008511B0..0x008513D8 (.pdata-split: 5 chunks).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t self = c.rcx;
    const uint64_t item = c.rdx;
    c.rsp = subv(c, c.rsp, 0x88ull, 8);
    s8(0x03C0FF7Aull, 1u);

    c.rcx = l64(self);
    c.rdx = l32(item + 0x24ull);
    c.r8 = 0ull;
    push64(c, 0x008511E1ull); ac_dispatch(c, 0x00770B10ull);
    uint64_t found_val = 0ull;
    uint32_t ver = 0u;
    if (c.rax != 0ull && (found_val = l64(c.rax)) != 0ull) {
        ver = l32(found_val + 0x50ull);
    } else {
        c.rcx = l64(self);
        c.rdx = 0ull;
        c.r8 = 0xFFFFFFFFFFFFFFFFull;
        c.r9 = 0ull;
        push64(c, 0x00851204ull); ac_dispatch(c, 0x007700F0ull);
        ver = c.eax;
    }
    const uint32_t item_key = l32(item + 0x24ull);
    s32(item + 0x50ull, ver);
    c.rcx = l64(0x047F3B80ull);
    push64(c, 0x00851218ull); ac_dispatch(c, 0x00814D40ull);
    c.rcx = self;
    c.rdx = item_key;
    c.r8 = 0ull;
    push64(c, 0x00851225ull); ac_dispatch(c, 0x00771360ull);
    s64(c.rax, item);
    c.rcx = 0ull;
    push64(c, 0x0085122Full); ac_dispatch(c, 0x00814D40ull);

    const uint64_t vec1 = c.rsp + 0x50ull;
    const uint64_t vec2 = c.rsp + 0x60ull;
    s64(vec1, 0ull); s32(vec1 + 8ull, 0u);
    s8(c.rsp + 0x40ull, 0u); s8(c.rsp + 0x38ull, 0u); s8(c.rsp + 0x30ull, 0u); s8(c.rsp + 0x28ull, 0u);
    s32(c.rsp + 0x20ull, 0x38u);
    const uint32_t n1 = l16(item + 0xA8ull);
    c.rcx = vec1; c.rdx = l64(item); c.r8 = n1; c.r9 = n1;
    push64(c, 0x0085126Eull); ac_dispatch(c, 0x00805630ull);
    for (uint32_t i = 0; i < (l32(vec1 + 8ull) >> 17); ++i) {
        c.rcx = l64(vec1) + (uint64_t)i * 0x38ull;
        push64(c, 0x0085128Cull); ac_dispatch(c, 0x0086CEC0ull);
    }

    s64(vec2, 0ull); s32(vec2 + 8ull, 0u);
    s8(c.rsp + 0x40ull, 0u); s8(c.rsp + 0x38ull, 0u); s8(c.rsp + 0x30ull, 0u); s8(c.rsp + 0x28ull, 0u);
    s32(c.rsp + 0x20ull, 0xEu);
    const uint32_t n2 = l8(item + 0xAAull);
    c.rcx = vec2; c.rdx = l64(item + 8ull); c.r8 = n2; c.r9 = n2;
    push64(c, 0x008512DAull); ac_dispatch(c, 0x00805630ull);
    for (uint32_t i = 0; i < (l32(vec2 + 8ull) >> 17); ++i) {
        const uint64_t elem = l64(vec2) + (uint64_t)i * 0xEull;
        const uint32_t ek = l32(elem + 8ull);
        c.rcx = l64(0x047F3B80ull);
        push64(c, 0x00851306ull); ac_dispatch(c, 0x00814D40ull);
        c.rcx = self + 0x20ull; c.rdx = ek; c.r8 = 0ull;
        push64(c, 0x00851314ull); ac_dispatch(c, 0x00771360ull);
        s64(c.rax, elem);
        c.rcx = 0ull;
        push64(c, 0x0085131Eull); ac_dispatch(c, 0x00814D40ull);
    }

    auto free_vec = [&](uint64_t vec) {
        if (((~(l32(vec + 8ull) >> 16)) & 1u) != 0u) {
            const uint64_t buf = l64(vec);
            if (buf != 0ull) {
                c.rcx = l64(0x047A6980ull); c.rdx = buf;
                push64(c, 0x00851378ull); ac_dispatch(c, 0x0062D560ull);
                c.r8 = c.rax; c.rdx = buf;
                const uint64_t mgr = l64(l64(0x047A6990ull));
                c.rcx = mgr;
                push64(c, 0x0085138Eull); ac_dispatch(c, l64(l64(mgr) + 0x28ull));
            }
        }
    };
    free_vec(vec2);
    free_vec(vec1);

    c.rax = item;
    c.rsp = addv(c, c.rsp, 0x88ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_008A6860(CPUContext& c) {
    // Complete PE 0x008A6860..0x008A695E (.pdata-split: 4 chunks).
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r14 = c.r14;
    const uint64_t self = c.rcx;
    c.rsp = subv(c, c.rsp, 0x58ull, 8);
    c.rcx = 0x18ull;
    push64(c, 0x008A6877ull); ac_dispatch(c, 0x03244464ull);
    const uint64_t obj = c.rax;
    if (obj == 0ull) {
        c.rcx = 0x8007000Eull;
        push64(c, 0x008A695Dull); ac_dispatch(c, 0x02D19C50ull);
    }
    s32(obj + 0x10ull, 1u);
    s64(obj + 8ull, 0ull);
    c.rcx = 0x034F9018ull;
    push64(c, 0x008A68A2ull); ac_dispatch(c, l64(0x034929C0ull));
    const uint64_t bstr = c.rax;
    s64(obj, bstr);
    if (bstr == 0ull) {
        c.rcx = 0x8007000Eull;
        push64(c, 0x008A6952ull); ac_dispatch(c, 0x02D19C50ull);
    }
    const uint64_t reader = l64(self + 8ull);
    const uint64_t out_ptr = self + 0x10ull;
    s64(c.rsp + 0x40ull, out_ptr);
    s64(c.rsp + 0x38ull, 0ull);
    s64(c.rsp + 0x30ull, 0ull);
    s32(c.rsp + 0x28ull, 0x80u);
    s64(c.rsp + 0x20ull, 0ull);
    c.rcx = reader;
    c.rdx = bstr;
    c.r8 = 0ull;
    c.r9 = 0ull;
    push64(c, 0x008A68EBull); ac_dispatch(c, l64(l64(reader) + 0x18ull));
    const int32_t hr = (int32_t)c.eax;
    c.rcx = obj;
    push64(c, 0x008A68F5ull); ac_dispatch(c, 0x00634300ull);
    if (hr < 0) {
        const uint64_t p1 = l64(out_ptr);
        if (p1 != 0ull) {
            c.rcx = p1;
            push64(c, 0x008A6907ull); ac_dispatch(c, l64(l64(p1) + 0x10ull));
            s64(out_ptr, 0ull);
        }
        const uint64_t p2 = l64(self + 8ull);
        if (p2 != 0ull) {
            c.rcx = p2;
            push64(c, 0x008A6919ull); ac_dispatch(c, l64(l64(p2) + 0x10ull));
            s64(self + 8ull, 0ull);
        }
        if (l8(self) == 0u) {
            push64(c, 0x008A6927ull); ac_dispatch(c, l64(0x03493040ull));
            s8(self, 0u);
        }
    }
    c.rax = (hr >= 0) ? 1ull : 0ull;
    c.rsp = addv(c, c.rsp, 0x58ull, 8);
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r14 = saved_r14;
    c.rsp += 8;
}

static void override_006FEB50(CPUContext& c) {
    // NO_PDATA PE 0x006FEB50..0x006FEBBB: lock-free 48-bit tagged-pointer freelist pop.
    uint64_t* head_ptr = (uint64_t*)xlate(c.rcx);
    for (;;) {
        uint64_t old_val = __atomic_load_n(head_ptr, __ATOMIC_ACQUIRE);
        uint64_t node = old_val & 0xFFFFFFFFFFFFull;
        if (node == 0ull) {
            c.rax = 0ull;
            break;
        }
        uint64_t next = l64(node);
        uint16_t tag = (uint16_t)((old_val >> 48) + 1u);
        uint64_t new_val = (next & 0xFFFFFFFFFFFFull) | ((uint64_t)tag << 48);
        if (__atomic_compare_exchange_n(head_ptr, &old_val, new_val, false,
                                        __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            c.rax = node;
            break;
        }
    }
    c.rsp += 8;
}

static void override_008992D0(CPUContext& c) {
    // Complete PE 0x008992D0..0x00899378 (.pdata-split: 0x8992D0 / 0x8992EA / 0x89936A).
    c.rsp = subv(c, c.rsp, 0x828ull, 8);
    if (l8(0x047F3E20ull) == 0u) {
        const uint64_t saved_rbx = c.rbx;
        const uint64_t buf = c.rsp + 0x20ull;
        c.rcx = 0ull;
        c.rdx = buf;
        c.r8 = 0x800ull;
        push64(c, 0x008992FFull); ac_dispatch(c, l64(0x034926B0ull)); // GetModuleFileNameA
        c.rcx = buf;
        c.rdx = 0x5Cull; // '\\'
        push64(c, 0x0089930Eull); ac_dispatch(c, 0x0324966Cull); // strrchr
        uint64_t r8 = 0x034EE410ull; // "Scimitar"
        uint64_t r9 = ~0ull;
        if (c.rax != 0ull) {
            const uint64_t base = c.rax + 1ull;
            c.rcx = base;
            c.rdx = 0x5Full; // '_'
            push64(c, 0x00899333ull); ac_dispatch(c, 0x032495E0ull); // strchr
            if (c.rax == 0ull) {
                c.rcx = base;
                c.rdx = 0x2Eull; // '.'
                push64(c, 0x00899343ull); ac_dispatch(c, 0x032495E0ull); // strchr
            }
            if (c.rax != 0ull) {
                r8 = base;
                r9 = c.rax - base;
            }
        }
        c.rcx = 0x047F3E20ull;
        c.rdx = 0x40ull;
        c.r8 = r8;
        c.r9 = r9;
        push64(c, 0x00899362ull); ac_dispatch(c, 0x03252C14ull);
        c.rbx = saved_rbx;
    }
    c.rax = 0x047F3E20ull;
    c.rsp = addv(c, c.rsp, 0x828ull, 8);
    c.rsp += 8;
}

static void override_00601F30(CPUContext& c) {
    // Complete PE 0x00601F30..0x00601FA2 (.pdata-split: 0x601F30 /
    // 0x601F36 / 0x601F8E), preserving rdi and the 0x28-byte frame.
    push64(c, c.rbx);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    s64(c.rsp + 0x30ull, c.rdi);
    c.rbx = c.rdx;
    andv(c, c.rdx, c.rdx, 8);
    if (!cond(c.flags, 4)) {
        subv(c, l8(c.rdx), 0ull, 1);
        if (!cond(c.flags, 4)) {
            c.dil = 1;
            goto validated;
        }
    }
    c.dil = (uint8_t)xorv(c, c.dil, c.dil, 1);
    c.r8 = 0x34D14A0ull;
    c.rdx = 0x34CEC70ull;
    c.rcx = 2;
    push64(c, 0x00601F68ull); sub_00602D30(c);
validated:
    subv(c, l8(0x479F898ull), 0ull, 1);
    if (!cond(c.flags, 4)) {
        andv(c, c.dil, c.dil, 1);
        if (!cond(c.flags, 5)) {
            c.rax = l64(0x479F8A0ull);
            andv(c, c.rax, c.rax, 8);
            if (!cond(c.flags, 4)) {
                push64(c, 0x00601F84ull); ac_dispatch(c, c.rax);
            }
        }
    }
    c.rdi = l64(c.rsp + 0x30ull);
    andv(c, c.rbx, c.rbx, 8);
    if (!cond(c.flags, 4)) {
        subv(c, l8(c.rbx), 0ull, 1);
        c.al = cond(c.flags, 4) ? 0 : 1;
    } else {
        c.al = (uint8_t)xorv(c, c.al, c.al, 1);
    }
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_0060B550(CPUContext& c) {
    // Complete PE 0x0060B550..0x0060B615 (.pdata-split: 0x60B550 /
    // 0x60B570 / 0x60B589 / 0x60B5D6 / 0x60B60D).
    push64(c, c.rbx);
    push64(c, c.rbp);
    push64(c, c.r15);
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    c.r15 = l64(c.rcx + 0x10ull);
    c.rbx = c.rcx;
    c.rcx = l64(c.rcx + 8ull);
    c.rbp = c.rdx;
    subv(c, c.rcx, c.rdx, 8);
    if (!cond(c.flags, 3)) {
        s64(c.rsp + 0x50ull, c.rsi);
        s64(c.rsp + 0x58ull, c.rdi);
        c.rdi = l64(c.rbx + 0x18ull);
        c.rsi = c.rdi;
        subv(c, c.rcx, c.rdx, 8);
        if (!cond(c.flags, 3)) {
            c.rax = c.rcx;
            s64(c.rsp + 0x60ull, c.r14);
            c.rax = shrv(c, c.rax, 1ull, 8);
            c.r14 = c.rdx;
            c.rcx = addv(c, c.rcx, c.rax, 8);
            subv(c, c.rdx, c.rcx, 8);
            c.rdx = 0xFFFFFFFEu;
            if (cond(c.flags, 6)) c.r14 = c.rcx;
            c.rcx = c.r14 * 8ull;
            c.rax = c.rcx - 1ull;
            subv(c, c.rax, c.rdx, 8);
            if (cond(c.flags, 7)) {
                c.rsi = (uint32_t)xorv(c, c.esi, c.esi, 4);
            } else {
                c.r8 = (uint32_t)xorv(c, c.r8d, c.r8d, 4);
                c.r9 = 0x40F00000ull;
                c.rdx = 8;
                push64(c, 0x0060B5C6ull); sub_0081FFB0(c);
                c.rsi = c.rax;
            }
            s64(c.rbx + 8ull, c.r14);
            c.r14 = l64(c.rsp + 0x60ull);
        }
        andv(c, c.rdi, c.rdi, 8);
        if (!cond(c.flags, 4)) {
            c.r8 = l64(c.rbx + 0x10ull);
            c.r9 = c.rbp;
            c.rdx = c.rdi;
            s64(c.rsp + 0x20ull, c.r15);
            c.rcx = c.rsi;
            push64(c, 0x0060B5F2ull); sub_005E3A00(c);
            subv(c, c.rsi, c.rdi, 8);
            if (!cond(c.flags, 4)) {
                c.rcx = c.rdi;
                push64(c, 0x0060B5FFull); sub_00820020(c);
            }
        }
        c.rdi = l64(c.rsp + 0x58ull);
        s64(c.rbx + 0x18ull, c.rsi);
        c.rsi = l64(c.rsp + 0x50ull);
    }
    c.rsp = addv(c, c.rsp, 0x30ull, 8);
    c.r15 = pop64(c);
    c.rbp = pop64(c);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_005F9540(CPUContext& c) {
    // Complete PE 0x005F9540..0x005F95FE (.pdata-split: 3 chunks) — Vector<8B>::assign/copy.
    const uint64_t saved_rbx = c.rbx, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t dst = c.rcx;
    const uint64_t src = c.rdx;
    if (dst != src) {
        if (l64(dst + 0x08ull) < l64(src + 0x10ull)) {
            const uint64_t bytes = l64(src + 0x08ull) << 3;
            uint64_t new_buf = 0ull;
            if ((bytes - 1ull) <= 0xFFFFFFFEull) {
                c.rcx = bytes; c.rdx = 8ull; c.r8 = 0ull; c.r9 = 0x40F00000ull;
                push64(c, 0x005F9590ull); ac_dispatch(c, 0x0081FFB0ull);
                new_buf = c.rax;
            }
            const uint64_t copy_bytes = (uint64_t)l32(src + 0x10ull) << 3;
            c.rcx = new_buf; c.rdx = l64(src + 0x18ull); c.r8 = copy_bytes;
            push64(c, 0x005F95ABull); ac_dispatch(c, 0x032484D0ull);
            const uint64_t old_buf = l64(dst + 0x18ull);
            s64(dst + 0x10ull, 0ull);
            if (old_buf != 0ull) {
                c.rcx = old_buf;
                push64(c, 0x005F95C1ull); ac_dispatch(c, 0x00820020ull);
            }
            s64(dst + 0x18ull, new_buf);
            s64(dst + 0x08ull, l64(src + 0x08ull));
        } else {
            const uint64_t copy_bytes = (uint64_t)l32(src + 0x10ull) << 3;
            c.rcx = l64(dst + 0x18ull); c.rdx = l64(src + 0x18ull); c.r8 = copy_bytes;
            push64(c, 0x005F95E9ull); ac_dispatch(c, 0x032484D0ull);
        }
        s64(dst + 0x10ull, l64(src + 0x10ull));
    }
    c.rax = dst;
    c.rbx = saved_rbx; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.rsp += 8;
}

static void override_005FC6F0(CPUContext& c) {
    // Complete PE 0x005FC6F0..0x005FC820. The generated success path stops
    // before 0x5FC7A2 and leaves its 0x38-byte frame live.
    push64(c, c.rsi);
    push64(c, c.r14);
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.r14 = c.rdx;
    c.rsi = c.rcx;
    push64(c, 0x005FC703ull); sub_00601F30(c);
    andv(c, c.al, c.al, 1);
    if (!cond(c.flags, 5)) {
        c.rdx = 0x34D1320ull;
        c.rcx = 2;
        push64(c, 0x005FC718ull); sub_00602D30(c);
        c.rax = (uint32_t)xorv(c, c.eax, c.eax, 4);
        c.rsp = addv(c, c.rsp, 0x28ull, 8);
        c.r14 = pop64(c);
        c.rsi = pop64(c);
        c.rsp += 8;
        return;
    }
    s64(c.rsp + 0x40ull, c.rbx);
    s64(c.rsp + 0x48ull, c.rbp);
    s64(c.rsp + 0x20ull, c.rdi);
    c.rdx = c.r14;
    c.rcx = c.rsi;
    push64(c, 0x005FC73Cull); sub_00601F30(c);
    andv(c, c.al, c.al, 1);
    c.rax = 0;
    if (!cond(c.flags, 4)) {
        c.rbp = l64(c.rsi + 0x10ull);
        c.rdi = (uint32_t)xorv(c, c.edi, c.edi, 4);
        andv(c, c.rbp, c.rbp, 8);
        if (!cond(c.flags, 4)) {
            c.rbx = (uint8_t)l8(c.rsp + 0x50ull);
            c.rcx = (uint32_t)xorv(c, c.ecx, c.ecx, 4);
            while (true) {
                c.rax = l64(c.rsi + 0x18ull);
                c.r8 = (uint8_t)c.bl;
                c.rdx = c.r14;
                c.rcx = l64(c.rax + c.rcx * 8ull);
                c.rax = l64(c.rcx);
                c.rcx = l64(c.rax);
                push64(c, 0x005FC77Aull); sub_005F6430(c);
                andv(c, c.eax, c.eax, 4);
                if (cond(c.flags, 4)) {
                    subv(c, c.edi, 0xFFFFFFFFu, 4);
                    if (!cond(c.flags, 4)) {
                        c.rax = l64(c.rsi + 0x18ull);
                        c.rax = l64(c.rax + c.rdi * 8ull);
                        goto have_result;
                    }
                    break;
                }
                c.rdi = (uint32_t)incv(c, c.edi, 4);
                c.rcx = (uint32_t)c.edi;
                subv(c, c.rcx, c.rbp, 8);
                if (!cond(c.flags, 5)) break;
            }
        }
    }
    c.rax = (uint32_t)xorv(c, c.eax, c.eax, 4);
have_result:
    c.rdi = l64(c.rsp + 0x20ull);
    c.rbp = l64(c.rsp + 0x48ull);
    c.rbx = l64(c.rsp + 0x40ull);
    s64(c.rsp + 0x50ull, c.rax);
    andv(c, c.rax, c.rax, 8);
    if (!cond(c.flags, 5)) {
        subv(c, l8(0x479F898ull), c.al, 1);
        if (!cond(c.flags, 4)) {
            subv(c, l64(0x3BEF240ull), c.rax, 8);
            if (!cond(c.flags, 5)) {
                c.rax = l64(0x479F8A0ull);
                andv(c, c.rax, c.rax, 8);
                if (!cond(c.flags, 4)) {
                    push64(c, 0x005FC7C1ull); ac_dispatch(c, c.rax);
                }
            }
        }
        c.r8 = 0x34D13A0ull;
        c.rdx = 0x40F00000ull;
        c.rcx = 8;
        push64(c, 0x005FC7D8ull); ac_dispatch(c, l64(0x3BEF240ull));
        andv(c, c.rax, c.rax, 8);
        if (cond(c.flags, 4)) {
            s64(c.rsp + 0x50ull, 0);
        } else {
            c.rdx = c.r14;
            c.rcx = c.rax;
            push64(c, 0x005FC7E8ull); sub_005F8210(c);
            s64(c.rsp + 0x50ull, c.rax);
        }
    }
    c.rdx = c.rsp + 0x50ull;
    c.rcx = c.rsi;
    push64(c, 0x005FC814ull); sub_0060B220(c);
    c.rax = l64(c.rsp + 0x50ull);
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.r14 = pop64(c);
    c.rsi = pop64(c);
    c.rsp += 8;
}

static void override_00602EC0(CPUContext& c) {
    c.rsp = addv(c, c.rsp, 0x878ull, 8);
    c.rdi = pop64(c);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void body_00602D71(CPUContext& c) {
    // PE 0x602D71..0x602EA1, followed by the 0x602EA2 callback tail.
    s64(c.rsp + 0x870ull, c.rsi);
    c.rsi = c.rsp + 0x8A0ull;
    push64(c, 0x00602D86ull); ac_dispatch(c, 0x005E44D0ull);
    s64(c.rsp + 0x30ull, c.rsi);
    c.rdx = c.rsp + 0x470ull;
    s64(c.rsp + 0x28ull, 0);
    c.r9 = orv(c, c.r9, 0xFFFFFFFFFFFFFFFFull, 8);
    c.r8 = 0x400;
    s64(c.rsp + 0x20ull, c.rdi);
    c.rcx = l64(c.rax);
    push64(c, 0x00602DB3ull); sub_0325AD0C(c);
    c.rcx = c.rsp + 0x60ull;
    push64(c, 0x00602DBEull); ac_dispatch(c, l64(0x3492690ull));
    push64(c, 0x00602DC4ull); ac_dispatch(c, l64(0x3492630ull));
    c.rcx = l64(0x479F890ull);
    c.rsi = (uint32_t)c.eax;
    andv(c, c.rcx, c.rcx, 8);
    if (!cond(c.flags, 4)) {
        push64(c, 0x00602DD4ull); ac_dispatch(c, c.rcx);
        c.rdi = (uint32_t)c.eax;
        andv(c, c.eax, c.eax, 4);
        if (!cond(c.flags, 4)) {
            c.rcx = (uint32_t)c.ebx;
            push64(c, 0x00602DE1ull); sub_00602710(c);
            c.rcx = (uint16_t)l16(c.rsp + 0x6Eull);
            c.r11 = c.rsp + 0x470ull;
            c.r8 = (uint16_t)l16(c.rsp + 0x6Cull);
            c.rdx = 0x400;
            c.r10 = (uint16_t)l16(c.rsp + 0x6Aull);
            c.r9 = (uint16_t)l16(c.rsp + 0x68ull);
            s64(c.rsp + 0x50ull, c.r11);
            s32(c.rsp + 0x48ull, c.esi);
            s32(c.rsp + 0x40ull, c.edi);
            s64(c.rsp + 0x38ull, c.rax);
            s32(c.rsp + 0x30ull, c.ecx);
            c.rcx = c.rsp + 0x70ull;
            s32(c.rsp + 0x28ull, c.r8d);
            c.r8 = 0x34D1520ull;
            s32(c.rsp + 0x20ull, c.r10d);
            push64(c, 0x00602E36ull); sub_006075B0(c);
            goto callbacks;
        }
    }
    c.rcx = (uint32_t)c.ebx;
    push64(c, 0x00602E3Full); sub_00602710(c);
    c.rcx = (uint16_t)l16(c.rsp + 0x6Eull);
    c.r10 = c.rsp + 0x470ull;
    c.rdx = (uint16_t)l16(c.rsp + 0x6Cull);
    c.r8 = (uint16_t)l16(c.rsp + 0x6Aull);
    c.r9 = (uint16_t)l16(c.rsp + 0x68ull);
    s64(c.rsp + 0x48ull, c.r10);
    s32(c.rsp + 0x40ull, c.esi);
    s64(c.rsp + 0x38ull, c.rax);
    s32(c.rsp + 0x30ull, c.ecx);
    c.rcx = c.rsp + 0x70ull;
    s32(c.rsp + 0x28ull, c.edx);
    c.rdx = 0x400;
    s32(c.rsp + 0x20ull, c.r8d);
    c.r8 = 0x34D1568ull;
    push64(c, 0x00602E8Eull); sub_006075B0(c);
callbacks:
    c.rax = l64(0x479F880ull);
    c.rsi = l64(c.rsp + 0x870ull);
    andv(c, c.rax, c.rax, 8);
    if (!cond(c.flags, 4)) {
        c.rdx = c.rsp + 0x70ull;
        c.rcx = (uint32_t)c.ebx;
        push64(c, 0x00602EABull); ac_dispatch(c, c.rax);
    }
    c.rax = l64(0x479F888ull);
    andv(c, c.rax, c.rax, 8);
    if (!cond(c.flags, 4)) {
        c.rdx = c.rsp + 0x70ull;
        c.rcx = (uint32_t)c.ebx;
        push64(c, 0x00602EC0ull); ac_dispatch(c, c.rax);
    }
    override_00602EC0(c);
}

static void override_005FFD50(CPUContext& c) {
    // Complete PE 0x005FFD50..0x005FFDFF (.pdata-split: 0x5FFD50 / 0x5FFD7A / 0x5FFDFC).
    // Also bypasses part_002.cpp same-TU inlining of the broken sub_00601F30 stub.
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t self = c.rcx;
    const uint64_t name = c.rdx;
    const uint8_t warn = c.r8b;
    const uint8_t flag4 = l8(c.rsp + 0x20ull);
    push64(c, 0x005FFD69ull); override_00601F30(c);
    uint32_t ret = 0xFFFFFFFFu;
    if (c.al != 0u) {
        const uint64_t cnt = l64(self + 0x10ull);
        const uint64_t arr = l64(self + 0x18ull);
        bool found = false;
        for (uint32_t i = 0; (uint64_t)i < cnt; ++i) {
            const uint64_t slot = l64(arr + (uint64_t)i * 8ull);
            const uint64_t obj = l64(slot);
            c.rcx = l64(obj);
            c.rdx = name;
            c.r8  = (uint64_t)flag4;
            push64(c, 0x005FFDBAull); ac_dispatch(c, 0x005F6430ull);
            if (c.eax == 0u) {
                ret = i;
                found = true;
                break;
            }
        }
        if (!found && warn != 0u) {
            c.r8 = name;
            c.rdx = 0x34D13C0ull;
            c.rcx = 2ull;
            push64(c, 0x005FFDE0ull); sub_00602D30(c);
        }
    }
    c.rax = (uint32_t)ret;
    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp += 8;
}

static void override_00602D30(CPUContext& c) {
    audit_603aa0_stack(c);
    // Complete PE 0x602D30..0x602EC9, including the missing 0x602D71 body.
    s64(c.rsp + 0x10ull, c.rdx);
    s64(c.rsp + 0x18ull, c.r8);
    s64(c.rsp + 0x20ull, c.r9);
    push64(c, c.rbx);
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x878ull, 8);
    subv(c, l64(0x479F888ull), 0ull, 8);
    c.rdi = c.rdx;
    c.rbx = (uint32_t)c.ecx;
    if (!cond(c.flags, 5)) {
        subv(c, l64(0x479F880ull), 0ull, 8);
        if (cond(c.flags, 4)) { override_00602EC0(c); return; }
    }
    subv(c, l32(0x3BF0380ull), c.ebx, 4);
    if (cond(c.flags, 12)) { override_00602EC0(c); return; }
    body_00602D71(c);
}

static void override_00600FD0(CPUContext& c) {
    // PE 0x00600FD0..0x00601088: compose the 0x600FE6 body and the
    // 0x601088 ret. The generated nonempty entry leaked a 0x38-byte frame,
    // corrupting the string heap caller's stack and nonvolatile registers.
    andv(c, c.rdx, c.rdx, 8);
    if (cond(c.flags, 4)) {
        sub_00601088(c);
        return;
    }
    const uint64_t entry_rsp = c.rsp;
    s64(c.rsp + 0x20ull, c.rbx);
    push64(c, c.rsi);
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    const uint64_t frame_rsp = c.rsp;
    c.rbx = c.rdx;
    sub_00600FE6(c);
    if (c.rsp == frame_rsp || c.rsp == entry_rsp) c.rsp += 8;
}

static void override_00600D30(CPUContext& c) {
    audit_603aa0_stack(c);
    // Complete PE 0x00600D30..0x00600EF7 (.pdata-split: 0x600D30 /
    // 0x600D46 / 0x600DD0 / 0x600EE3 / 0x600EF7). The generated entry
    // returned after mov rdi,rcx, leaking the frame and violating the ABI.
    andv(c, c.rdx, c.rdx, 8);
    if (cond(c.flags, 4)) { c.rsp += 8; return; }
    const uint64_t entry_rsp = c.rsp;
    s64(c.rsp + 0x20ull, c.rbp);
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    const uint64_t frame_rsp = c.rsp;
    c.rdi = c.rcx;
    sub_00600D46(c);
    if (c.rsp != frame_rsp) {
        if (c.rsp == entry_rsp) c.rsp += 8;
        return;
    }
    sub_00600EE3(c);
    if (c.rsp == frame_rsp || c.rsp == entry_rsp) c.rsp += 8;
}

static void override_0064FEBD(CPUContext& c) {
    c.rax = c.rdi;
    c.rsp = addv(c, c.rsp, 0x30ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_0064FEC6(CPUContext& c) {
    c.rax = (uint32_t)xorv(c, c.eax, c.eax, 4);
    c.rsp = addv(c, c.rsp, 0x30ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_0064FE30(CPUContext& c) {
    // Complete PE 0x0064FE30..0x0064FECD (.pdata-split: 0x64FE30 /
    // 0x64FE61 / 0x64FEAF, plus the two mid-chunk epilogues).
    const uint64_t entry_rsp = c.rsp;
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    subv(c, l64(c.rcx + 0x80ull), 0ull, 8);
    c.rax = (uint32_t)c.r8d;
    c.r10 = c.rdx;
    c.rdi = c.rcx;
    if (cond(c.flags, 5)) { override_0064FEC6(c); return; }
    c.r8 = (uint32_t)c.r9d;
    c.rdx = (uint32_t)c.eax;
    c.rcx = c.r10;
    push64(c, 0x0064FE56ull); ac_dispatch(c, 0x032435F0ull);
    andv(c, c.rax, c.rax, 8);
    if (cond(c.flags, 4)) { override_0064FEC6(c); return; }
    c.r8 = 1;
    sub_0064FE61(c);
    if (c.rsp == entry_rsp + 8ull) return;
    sub_0064FEAF(c);
}

static void override_00672290(CPUContext& c) {
    // Complete PE 0x00672290..0x0067240A (.pdata-split: 0x672290 /
    // 0x672324 / 0x6723F5). The generated entry returns ~length instead of
    // the string object whenever insertion takes the non-aliasing path.
    const uint64_t entry_rsp = c.rsp;
    s64(c.rsp + 0x10ull, c.rbx);
    s64(c.rsp + 0x18ull, c.rbp);
    s64(c.rsp + 0x20ull, c.rsi);
    push64(c, c.r14);
    c.rsp = subv(c, c.rsp, 0x30ull, 8);
    c.rsi = c.r9;
    c.rbp = c.r8;
    c.r14 = c.rdx;
    c.rbx = c.rcx;
    andv(c, c.r8, c.r8, 8);
    if (!cond(c.flags, 4)) {
        c.r10 = l64(c.rcx + 0x18ull);
        subv(c, c.r10, 0x10ull, 8);
        c.rax = cond(c.flags, 2) ? c.rbx : l64(c.rcx);
        subv(c, c.rbp, c.rax, 8);
        if (!cond(c.flags, 2)) {
            subv(c, c.r10, 0x10ull, 8);
            if (!cond(c.flags, 2)) c.rcx = l64(c.rcx);
            c.rcx = addv(c, c.rcx, l64(c.rbx + 0x10ull), 8);
            subv(c, c.rcx, c.rbp, 8);
            if (!cond(c.flags, 6)) {
                subv(c, c.r10, 0x10ull, 8);
                c.rax = cond(c.flags, 2) ? c.rbx : l64(c.rbx);
                c.rbp = subv(c, c.rbp, c.rax, 8);
                s64(c.rsp + 0x20ull, c.rsi);
                c.r9 = c.rbp;
                c.r8 = c.rbx;
                c.rcx = c.rbx;
                push64(c, 0x00672303ull);
                sub_0060B050(c);
                sub_006723F5(c);
                return;
            }
        }
    }
    c.r8 = l64(c.rbx + 0x10ull);
    subv(c, c.r8, c.r14, 8);
    if (cond(c.flags, 2)) { ac_dispatch(c, 0x0067240Bull); return; }
    c.rax = notv(c.r8, 8);
    subv(c, c.rax, c.rsi, 8);
    if (cond(c.flags, 6)) { ac_dispatch(c, 0x00672418ull); return; }
    sub_00672324(c);
    if (c.rsp == entry_rsp + 8ull) return;
    sub_006723F5(c);
}

static void tail_0089D7EF(CPUContext& c, bool replace) {
    // Shared PE 0x89D7EF tail; replace selects the optional 0x89D7DB prefix.
    if (replace) {
        c.r9 = orv(c, c.r9, 0xFFFFFFFFFFFFFFFFull, 8);
        c.rcx = c.rsp + 0x30ull;
        c.r8 = (uint32_t)xorv(c, c.r8d, c.r8d, 4);
        c.rdx = c.rax;
        push64(c, 0x0089D7EFull);
        sub_005E33C0(c);
    }
    subv(c, l64(c.rsp + 0x48ull), 0x10ull, 8);
    c.rbx = c.rsp + 0x30ull;
    c.rdx = 1;
    c.rcx = c.rsp + 0x50ull;
    if (cond(c.flags, 3)) c.rbx = l64(c.rsp + 0x30ull);
    push64(c, 0x0089D80Full); sub_0063CD00(c);
    c.r9 = 0x40;
    c.rcx = c.rsp + 0x68ull;
    c.rdx = c.rbx;
    c.r8 = 1;
    push64(c, 0x0089D826ull); sub_0064FE30(c);
    andv(c, c.rax, c.rax, 8);
    c.rax = l64(c.rsp + 0x50ull);
    c.rcx = (uint64_t)(int64_t)(int32_t)l32(c.rax + 4ull);
    if (cond(c.flags, 5)) {
        c.rax = c.rsp + 0x50ull;
        c.rdx = 4;
        c.rcx = addv(c, c.rcx, c.rax, 8);
        subv(c, l64(c.rcx + 0x48ull), c.r13, 8);
        if (cond(c.flags, 5)) c.rdx = (uint32_t)c.r13d;
    } else {
        c.r9 = c.rsp + 0x50ull;
        c.rcx = addv(c, c.rcx, c.r9, 8);
        c.rax = (uint32_t)l32(c.rcx + 0x10ull);
        c.rax = (uint32_t)orv(c, c.eax, 2ull, 4);
        c.rdx = (uint32_t)c.eax;
        c.rdx = (uint32_t)orv(c, c.edx, 4ull, 4);
        subv(c, l64(c.rcx + 0x48ull), c.r13, 8);
        if (cond(c.flags, 5)) c.rdx = (uint32_t)c.eax;
    }
    c.r8 = (uint32_t)xorv(c, c.r8d, c.r8d, 4);
    push64(c, 0x0089D86Dull); sub_005E3620(c);
    c.rax = l64(c.rsp + 0x50ull);
    c.r13 = l64(c.rsp + 0x280ull);
    c.rcx = (uint64_t)(int64_t)(int32_t)l32(c.rax + 4ull);
    andv(c, l8(c.rsp + c.rcx + 0x60ull), 6ull, 1);
    if (cond(c.flags, 4)) {
        c.bl = 0;
    } else {
        c.rdx = c.rsp + 0x50ull;
        c.rcx = c.r12;
        push64(c, 0x0089D896ull); sub_0089D980(c);
        c.rcx = c.rsp + 0x68ull;
        c.rbx = (uint8_t)c.al;
        push64(c, 0x0089D8A3ull); sub_0064CD70(c);
        andv(c, c.rax, c.rax, 8);
        if (!cond(c.flags, 5)) {
            c.rax = l64(c.rsp + 0x50ull);
            c.r9 = c.rsp + 0x50ull;
            c.rcx = (uint64_t)(int64_t)(int32_t)l32(c.rax + 4ull);
            c.rcx = addv(c, c.rcx, c.r9, 8);
            c.rax = (uint32_t)l32(c.rcx + 0x10ull);
            c.rax = (uint32_t)orv(c, c.eax, 2ull, 4);
            c.rdx = (uint32_t)c.eax;
            c.rdx = (uint32_t)orv(c, c.edx, 4ull, 4);
            subv(c, l64(c.rcx + 0x48ull), 0ull, 8);
            if (cond(c.flags, 5)) c.rdx = (uint32_t)c.eax;
            c.r8 = (uint32_t)xorv(c, c.r8d, c.r8d, 4);
            push64(c, 0x0089D8D4ull); sub_005E3620(c);
        }
    }
    c.rcx = c.rbp + 8ull;
    push64(c, 0x0089D8DDull); sub_0063E2E0(c);
    c.rax = 0x38CDA98ull;
    c.rcx = c.rbp + 8ull;
    s64(c.rbp + 8ull, c.rax);
    push64(c, 0x0089D8F1ull); sub_03243414(c);
    c.rax = l64(c.rsp + 0x48ull);
    c.r12 = l64(c.rsp + 0x2B0ull);
    subv(c, c.rax, 0x10ull, 8);
    if (!cond(c.flags, 2)) { sub_0089D904(c); return; }
    c.rax = (uint8_t)c.bl;
    c.rsp = addv(c, c.rsp, 0x288ull, 8);
    c.rbx = pop64(c);
    c.rbp = pop64(c);
    c.rsp += 8;
}

static void override_0089D7EF(CPUContext& c) {
    tail_0089D7EF(c, false);
}

static void override_0327BFFC(CPUContext& c) {
    // Complete frameless PE 0x0327BFFC..0x0327C03D. The leaf interpreter
    // rejects the final xchg, which is an atomic reset of the locale field.
    s64(c.rsp + 8ull, c.rcx);
    const uint64_t p = c.rcx;
    c.rdx = (uint32_t)xorv(c, c.edx, c.edx, 4);
    s64(p, 0);
    s64(p + 8ull, 0);
    s32(p + 0x10ull, 0);
    s32(p + 0x18ull, 0xFFFFFFFFu);
    s32(p + 0x1Cull, 0);
    s32(p + 0x20ull, 0);
    s64(p + 0x28ull, 0);
    const uint32_t old = __atomic_exchange_n((uint32_t*)xlate(p + 0x14ull), 0u, __ATOMIC_SEQ_CST);
    c.rdx = old;
    c.rsp += 8;
}

static void override_0089D620(CPUContext& c) {
    // Complete PE 0x0089D620..0x0089D945 (.pdata-split: 0x89D620 /
    // 0x89D633 / 0x89D63D / 0x89D6C0 / 0x89D7DB / 0x89D885 / 0x89D904).
    // The generated entry used to return with its 0x298-byte frame still live.
    const uint64_t entry_rsp = c.rsp;
    c.rax = c.rsp;
    push64(c, c.rbp);
    push64(c, c.rbx);
    c.rbp = c.rax - 0x198ull;
    c.rsp = subv(c, c.rsp, 0x288ull, 8);
    const uint64_t frame_rsp = c.rsp;
    sub_0089D633(c);
    if (c.rsp == entry_rsp + 8ull || c.rsp != frame_rsp) return;
    sub_0089D63D(c);
    if (c.rsp == entry_rsp + 8ull || c.rsp != frame_rsp) return;
    sub_0089D6C0(c);
    if (c.rsp == entry_rsp + 8ull || c.rsp != frame_rsp) return;
    tail_0089D7EF(c, true);
}

static void override_007F8870(CPUContext& c) {
    // Complete PE 0x007F8870..0x007F8908 (.pdata-split: 0x7F8870 /
    // 0x7F887E / 0x7F8908). The generated entry leaks 0x28 bytes and skips
    // destruction for every nonempty range.
    subv(c, c.rcx, c.rdx, 8);
    if (cond(c.flags, 4)) { c.rsp += 8; return; }
    const uint64_t entry_rsp = c.rsp;
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    const uint64_t frame_rsp = c.rsp;
    sub_007F887E(c);
    if (c.rsp == entry_rsp) {
        c.rsp += 8;
    } else if (c.rsp == frame_rsp) {
        c.rsp = addv(c, c.rsp, 0x20ull, 8);
        c.rdi = pop64(c);
        c.rsp += 8;
    }
}

static void override_008182E0(CPUContext& c) {
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rax = 0x7FFFFFFFFFFFFFFull;
    subv(c, c.r8, c.rax, 8);
    if (cond(c.flags, 7)) goto fail_81832c;
    c.r8 = shlv(c, c.r8, 5ull, 8);
    subv(c, c.r8, 0x1000ull, 8);
    if (cond(c.flags, 2)) goto release;
    andv(c, c.dl, 0x1Full, 1);
    if (cond(c.flags, 5)) goto fail_818332;
    c.rax = l64(c.rdx - 8ull);
    subv(c, c.rax, c.rdx, 8);
    if (cond(c.flags, 3)) goto fail_818338;
    c.rdx = subv(c, c.rdx, c.rax, 8);
    subv(c, c.rdx, 8ull, 8);
    if (cond(c.flags, 2)) goto fail_81833e;
    subv(c, c.rdx, 0x27ull, 8);
    if (cond(c.flags, 7)) goto fail_818344;
    c.rdx = c.rax;
release:
    c.rcx = c.rdx;
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    ac_dispatch(c, 0x02BF8490ull);
    return;
fail_81832c:
    push64(c, 0x00818331ull); sub_032558C8(c);
    c.rip = 0x00818331ull; unsupported_insn(c, 0x00818331ull, "int3"); return;
fail_818332:
    push64(c, 0x00818337ull); sub_032558C8(c);
    c.rip = 0x00818337ull; unsupported_insn(c, 0x00818337ull, "int3"); return;
fail_818338:
    push64(c, 0x0081833Dull); sub_032558C8(c);
    c.rip = 0x0081833Dull; unsupported_insn(c, 0x0081833Dull, "int3"); return;
fail_81833e:
    push64(c, 0x00818343ull); sub_032558C8(c);
    c.rip = 0x00818343ull; unsupported_insn(c, 0x00818343ull, "int3"); return;
fail_818344:
    push64(c, 0x00818349ull); sub_032558C8(c);
    c.rip = 0x00818349ull; unsupported_insn(c, 0x00818349ull, "int3");
}

static void override_008A13A0(CPUContext& c) {
    // PE 0x008A13A0..0x008A157D (.pdata-split: 5 chunks).
    if (c.rcx != 0) {
        uint64_t saved_rbx = c.rbx, saved_rdi = c.rdi, saved_r12 = c.r12, saved_r14 = c.r14;
        push64(c, c.rbp);
        push64(c, c.rsi);
        push64(c, c.r15);
        c.rsp = subv(c, c.rsp, 0x40ull, 8);
        uint64_t r15 = c.r8;
        uint8_t sep = (uint8_t)c.dl;
        uint64_t rsi = c.rcx;
        uint64_t len = 0;
        while (l8(rsi + len) != 0) ++len;
        if (len != 0) {
            while (true) {
                uint32_t edi = 0;
                uint8_t ch = l8(rsi);
                if (ch != 0) {
                    while (ch != sep) {
                        ++edi;
                        ch = l8(rsi + edi);
                        if (ch == 0) break;
                    }
                }
                uint32_t r14d = edi;
                uint64_t rbx_str = 0;
                if (edi != 0u) {
                    uint32_t need = r14d + 1u;
                    if (need != 0u) {
                        c.r8 = l64(0x047F3B80ull);
                        c.rdx = 1ull;
                        c.rcx = need;
                        push64(c, 0x008A1436ull); ac_dispatch(c, 0x00897A90ull);
                        c.r8 = c.rax;
                        c.rdx = 1ull;
                        c.rcx = need;
                        push64(c, 0x008A1445ull); ac_dispatch(c, 0x0060BCE0ull);
                        rbx_str = c.rax;
                    }
                    c.rcx = rbx_str;
                    c.rdx = rsi;
                    c.r8 = r14d;
                    push64(c, 0x008A145Bull); ac_dispatch(c, 0x032484D0ull);
                    s8(rbx_str + r14d, 0u);
                }
                uint32_t count = l32(r15 + 8ull);
                uint32_t cap = l32(r15 + 0xCull) & 0x1FFFFFFFu;
                if (count + 1u > cap) {
                    uint64_t alloc = l64(0x047F3B80ull);
                    uint32_t edx = cap;
                    uint32_t target = count + 1u;
                    do {
                        edx += (edx < 0x10u) ? 4u : (edx >> 1);
                    } while (edx < target);
                    if (cap < edx) {
                        s64(c.rsp + 0x38ull, 0ull);
                        s64(c.rsp + 0x30ull, alloc);
                        s8(c.rsp + 0x28ull, 0u);
                        s32(c.rsp + 0x20ull, 0u);
                        c.rcx = r15;
                        c.rdx = edx;
                        c.r8 = 8ull;
                        c.r9 = 8ull;
                        push64(c, 0x008A14C2ull); ac_dispatch(c, 0x0080E060ull);
                    }
                }
                uint32_t new_cnt = l32(r15 + 8ull) + 1u;
                s32(r15 + 8ull, new_cnt);
                uint64_t slot = (l64(r15) - 8ull) + (uint64_t)new_cnt * 8ull;
                if (slot != 0) {
                    s64(slot, 0ull);
                    c.rcx = slot;
                    c.rdx = (rbx_str != 0) ? rbx_str : 0x034C83B6ull;
                    push64(c, 0x008A14F4ull); ac_dispatch(c, 0x007FF8E0ull);
                }
                bool done = (l8(rsi + r14d) == 0);
                if (!done) {
                    rsi += (uint64_t)(edi + 1u);
                }
                if (rbx_str != 0) {
                    c.rcx = l64(0x047A6980ull);
                    c.rdx = rbx_str;
                    push64(c, 0x008A151Aull); ac_dispatch(c, 0x0062D560ull);
                    c.r8 = c.rax;
                    c.rdx = rbx_str;
                    uint64_t mgr = l64(0x047A6990ull);
                    uint64_t interface = l64(mgr);
                    uint64_t vtable = l64(interface);
                    c.rcx = interface;
                    push64(c, 0x008A1531ull); ac_dispatch(c, l64(vtable + 0x28ull));
                }
                if (done) break;
            }
        }
        c.r14 = saved_r14;
        c.r12 = saved_r12;
        c.rdi = saved_rdi;
        c.rbx = saved_rbx;
        c.rsp = addv(c, c.rsp, 0x40ull, 8);
        c.r15 = pop64(c);
        c.rsi = pop64(c);
        c.rbp = pop64(c);
    }
    c.rsp += 8;
}

static void override_008A3D20(CPUContext& c) {
    // PE 0x008A3D20..0x008A3D9A (.pdata-split: 0x8A3D20 / 0x8A3D45 / 0x8A3D90).
    s64(c.rsp + 0x10ull, c.rbx);
    push64(c, c.rdi);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    uint64_t rbx = l64(c.rcx + 0x6A8ull);
    uint64_t rdi = rbx + (uint64_t)((l32(c.rcx + 0x6B0ull) >> 17) << 3);
    if (rbx != rdi) {
        uint64_t saved_rsi = c.rsi;
        for (; rbx != rdi; rbx += 8ull) {
            uint64_t obj = l64(rbx);
            int32_t oldv = (int32_t)l32(obj + 0x788ull);
            while (true) {
                int32_t nextv = (oldv >= 1) ? 1 : (oldv + 1);
                uint32_t seen = atomic_cmpxchg<uint32_t>(c, obj + 0x788ull, (uint32_t)oldv, (uint32_t)nextv, 4);
                if ((int32_t)seen == oldv) break;
                oldv = (int32_t)seen;
            }
            if (oldv < 0) {
                c.rcx = obj + 0x790ull;
                push64(c, 0x008A3D82ull); ac_dispatch(c, 0x00635E20ull);
            }
        }
        c.rsi = saved_rsi;
    }
    c.rbx = l64(c.rsp + 0x38ull);
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rdi = pop64(c);
    c.rsp += 8;
}

static void override_008A6960(CPUContext& c) {
    // PE 0x008A6960..0x008A6AA2 (.pdata-split: 0x8A6960 / 0x8A698B / 0x8A6A68).
    push64(c, c.rbx);
    push64(c, c.rbp);
    push64(c, c.rdi);
    push64(c, c.r14);
    c.rsp = subv(c, c.rsp, 0x38ull, 8);
    uint8_t bpl = (uint8_t)c.r9b;
    uint64_t r14_in = c.r8;
    uint64_t rdi = c.rdx;
    uint64_t rbx = c.rcx;
    if (l8(rbx) != 0u && l64(rbx + 0x10ull) != 0) {
        uint64_t saved_rsi = c.rsi, saved_r12 = c.r12, saved_r15 = c.r15;
        s64(c.rsp + 0x60ull, 0ull);
        c.rcx = 0x18ull;
        push64(c, 0x008A69A7ull); ac_dispatch(c, 0x03244464ull);
        uint64_t node1 = c.rax;
        if (node1 == 0) {
            c.rcx = 0x8007000Eull;
            push64(c, 0x008A6AA2ull); ac_dispatch(c, 0x02D19C50ull);
            return;
        }
        s64(node1 + 8ull, 0ull);
        s32(node1 + 0x10ull, 1u);
        c.rcx = r14_in;
        push64(c, 0x008A69CBull); ac_dispatch(c, 0x02D19C80ull);
        uint64_t r15 = c.rax;
        s64(node1, r15);
        c.rcx = 0x18ull;
        push64(c, 0x008A69DBull); ac_dispatch(c, 0x03244464ull);
        uint64_t node2 = c.rax;
        if (node2 == 0) {
            c.rcx = 0x8007000Eull;
            push64(c, 0x008A6A97ull); ac_dispatch(c, 0x02D19C50ull);
            return;
        }
        s64(node2 + 8ull, 0ull);
        s32(node2 + 0x10ull, 1u);
        c.rcx = 0x034F9010ull;
        push64(c, 0x008A69FEull); ac_dispatch(c, 0x02D19C80ull);
        s64(node2, c.rax);
        c.rcx = l64(rbx + 0x10ull);
        c.rdx = c.rax;
        c.r8 = r15;
        c.r9 = 0x30ull;
        s64(c.rsp + 0x28ull, c.rsp + 0x60ull);
        s64(c.rsp + 0x20ull, 0ull);
        push64(c, 0x008A6A29ull); ac_dispatch(c, l64(l64(c.rcx) + 0xA0ull));
        int32_t res = (int32_t)c.eax;
        c.rcx = node2;
        push64(c, 0x008A6A33ull); ac_dispatch(c, 0x00634300ull);
        c.rcx = node1;
        push64(c, 0x008A6A3Bull); ac_dispatch(c, 0x00634300ull);
        c.rcx = rdi;
        if (res >= 0) {
            c.rdx = l64(c.rsp + 0x60ull);
            c.r8 = bpl;
        } else {
            c.rdx = 0ull;
            c.r8 = 0ull;
        }
        push64(c, 0x008A6A4Cull); ac_dispatch(c, 0x008A6B40ull);
        c.rsi = saved_rsi;
        c.r12 = saved_r12;
        c.r15 = saved_r15;
    } else {
        c.rcx = rdi;
        c.rdx = 0ull;
        c.r8 = 0ull;
        push64(c, 0x008A6A80ull); ac_dispatch(c, 0x008A6B40ull);
    }
    c.rax = rdi;
    c.rsp = addv(c, c.rsp, 0x38ull, 8);
    c.r14 = pop64(c);
    c.rdi = pop64(c);
    c.rbp = pop64(c);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_00899F00(CPUContext& c) {
    // PE 0x00899F00..0x0089A645 (.pdata-split: 7 chunks).
    uint64_t r11 = c.rsp;
    push64(c, c.rbp);
    push64(c, c.rdi);
    uint64_t rbp = r11 - 0x138ull;
    c.rsp = subv(c, c.rsp, 0x228ull, 8);
    uint32_t init_seq = l32(0x047B3A0Cull) + 1u;
    s32(0x047B3A0Cull, init_seq);
    if (init_seq == 1u) {
        uint64_t rdi = c.rcx;
        uint64_t saved_rbx = c.rbx, saved_rsi = c.rsi, saved_r14 = c.r14, saved_r15 = c.r15;
        s64(r11 + 8ull, saved_rbx);
        s64(r11 + 0x10ull, saved_rsi);
        s64(r11 + 0x18ull, saved_r14);
        s64(r11 - 0x18ull, saved_r15);

        s64(0x03C15938ull, l64(rdi + 0x00ull));
        s64(0x03C15940ull, l64(rdi + 0x08ull));
        s64(0x03C15948ull, l64(rdi + 0x10ull));
        s64(0x03C15950ull, l64(rdi + 0x18ull));
        s64(0x03C15958ull, l64(rdi + 0x20ull));
        s64(0x03C15960ull, l64(rdi + 0x28ull));
        s64(0x03C15968ull, l64(rdi + 0x30ull));
        s32(0x03C15970ull, l32(rdi + 0x38ull));
        if ((l8(rdi + 0x35ull) & 1u) != 0u && l32(rdi + 0x28ull) == 4u) {
            s32(rdi + 0x28ull, 0u);
        }
        if (l8(0x047B3A20ull) == 0u) {
            c.rcx = 0ull;
            push64(c, 0x00899F96ull); ac_dispatch(c, 0x006208D0ull);
            uint64_t rbx_tmp = l64(0x0479FBC8ull);
            c.rcx = rbp + 0x20ull;
            c.rdx = 0ull;
            c.r8 = 0xFFull;
            push64(c, 0x00899FAEull); ac_dispatch(c, 0x03248C00ull);
            c.rcx = 0xFFull;
            c.rdx = rbp + 0x20ull;
            push64(c, 0x00899FBDull); ac_dispatch(c, l64(0x03492548ull));
            c.rcx = rbx_tmp;
            c.rdx = rbp + 0x20ull;
            push64(c, 0x00899FC9ull); ac_dispatch(c, 0x00620500ull);
        }
        push64(c, 0x00899FCEull); ac_dispatch(c, 0x005D1E10ull);
        s64(0x047B3A18ull, c.rax);
        if (l8(0x047B3A20ull) == 0u) {
            c.rcx = l32(rdi + 0x28ull);
            c.rdx = (l8(rdi + 0x35ull) >> 1) & 1u;
            push64(c, 0x00899FEFull); ac_dispatch(c, 0x00899C40ull);
            s8(0x047A57D8ull, (l8(rdi + 0x37ull) >> 1) & 1u);
        }
        s8(0x047B3A20ull, 1u);
        push64(c, 0x0089A009ull); ac_dispatch(c, 0x005D38E0ull);
        push64(c, 0x0089A00Eull); ac_dispatch(c, 0x005D38E0ull);
        push64(c, 0x0089A013ull); ac_dispatch(c, 0x005D38E0ull);
        push64(c, 0x0089A018ull); ac_dispatch(c, 0x005D3940ull);
        push64(c, 0x0089A01Dull); ac_dispatch(c, 0x005D3840ull);
        push64(c, 0x0089A022ull); ac_dispatch(c, 0x005D36D0ull);
        push64(c, 0x0089A027ull); ac_dispatch(c, 0x005D3840ull);
        push64(c, 0x0089A02Cull); ac_dispatch(c, 0x005D39A0ull);
        push64(c, 0x0089A031ull); ac_dispatch(c, 0x005D3A70ull);
        if ((l8(rdi + 0x37ull) & 0x10u) != 0u) {
            push64(c, 0x0089A03Cull); ac_dispatch(c, 0x0089A850ull);
        }
        s32(0x047B0D78ull, 0u);
        s64(0x047B0D58ull, 0ull);
        s64(0x047B0D60ull, 0ull);
        s64(0x047B0D68ull, 0ull);
        s64(0x047B0D70ull, 0ull);
        uint32_t old0 = __atomic_fetch_add((uint32_t*)xlate(0x047B3AACull), 1u, __ATOMIC_SEQ_CST);
        s64(0x047B2DB0ull + (uint64_t)(int64_t)(int32_t)old0 * 8ull, 0x008A1A00ull);
        push64(c, 0x0089A08Aull); ac_dispatch(c, 0x0080C930ull);

        s32(rbp - 0x68ull, 0u);
        s64(rbp - 0x70ull, rbp - 0x60ull);
        s32(rbp - 0x64ull, 0x80000010u);
        c.rcx = 0x03C146C0ull;
        c.rdx = 0x3Bull;
        c.r8 = rbp - 0x70ull;
        push64(c, 0x0089A0AFull); ac_dispatch(c, 0x008A13A0ull);

        uint32_t v2c = l32(rdi + 0x2Cull);
        if (v2c == 0u || v2c == 1u || v2c == 2u) {
            c.rcx = (v2c == 0u) ? 0ull : 1ull;
            push64(c, 0x0089A0D9ull); ac_dispatch(c, 0x0061FB40ull);
            c.rcx = 0x0085DAE0ull;
            c.rdx = 0ull;
            push64(c, 0x0089A0E7ull); ac_dispatch(c, 0x0061DD40ull);
        }
        uint32_t v30 = l32(rdi + 0x30ull);
        if (v30 == 0u || v30 == 1u || v30 == 2u) {
            c.rcx = (v30 == 0u) ? 0ull : 1ull;
            push64(c, 0x0089A111ull); ac_dispatch(c, 0x0061FF20ull);
            c.rcx = 0x0085DAE0ull;
            c.rdx = 0ull;
            push64(c, 0x0089A11Full); ac_dispatch(c, 0x0061DD70ull);
        }

        push64(c, 0x0089A124ull); ac_dispatch(c, 0x0086D6D0ull);
        push64(c, 0x0089A129ull); ac_dispatch(c, 0x02364A10ull);
        push64(c, 0x0089A12Eull); ac_dispatch(c, 0x005D1E30ull);
        uint64_t r8_freq = c.rax;
        s64(0x047B3A78ull, r8_freq);
        s64(0x047B3A90ull, r8_freq);
        uint64_t hi1 = (uint64_t)(((__uint128_t)0x0624DD2F1A9FBE77ull * (__uint128_t)r8_freq) >> 64);
        uint64_t q1 = (((r8_freq - hi1) >> 1) + hi1) >> 9;
        uint64_t hi2 = (uint64_t)(((__uint128_t)0x431BDE82D7B634DBull * (__uint128_t)r8_freq) >> 64);
        uint64_t q2 = hi2 >> 18;
        s64(0x047B3A80ull, q1);
        s64(0x047B3A98ull, q1);
        s64(0x047B3A88ull, q2);

        c.rcx = 0x02364A10ull;
        push64(c, 0x0089A18Eull); ac_dispatch(c, 0x0061FB50ull);
        push64(c, 0x0089A193ull); ac_dispatch(c, 0x0089A9C0ull);

        c.r8 = l64(0x047F3B80ull);
        c.rdx = 8ull;
        c.rcx = 0x58ull;
        push64(c, 0x0089A1A7ull); ac_dispatch(c, 0x00840310ull);
        if (c.rax != 0) {
            uint64_t p = c.rax;
            s64(p + 0x00ull, 0ull);
            s64(p + 0x08ull, 0ull);
            s64(p + 0x10ull, 0ull);
            s64(p + 0x18ull, 0ull);
            s32(p + 0x20ull, 0u);
            s32(p + 0x24ull, 0x3F800000u);
            s64(p + 0x28ull, 0x3F800000ull);
            s64(p + 0x30ull, 0x64ull);
            s64(p + 0x38ull, 0ull);
            s32(p + 0x40ull, 0u);
            s16(p + 0x44ull, 0u);
            s8(p + 0x46ull, 0u);
            s64(p + 0x47ull, 0ull);
            s32(p + 0x4Full, 0u);
            s64(0x047B3A28ull, p);
        } else {
            s64(0x047B3A28ull, 0ull);
        }

        push64(c, 0x0089A204ull); ac_dispatch(c, 0x0086DDD0ull);
        push64(c, 0x0089A209ull); ac_dispatch(c, 0x0080BC10ull);
        c.rcx = 0x047B2E50ull;
        c.rdx = 0ull;
        c.r8 = 0ull;
        push64(c, 0x0089A21Aull); ac_dispatch(c, 0x019D4810ull);
        c.rcx = (l32(rdi + 0x24ull) > 1u) ? 1ull : 0ull;
        push64(c, 0x0089A225ull); ac_dispatch(c, 0x0080CAF0ull);
        c.rcx = 0x047B0820ull;
        push64(c, 0x0089A231ull); ac_dispatch(c, 0x02364A10ull);
        c.rcx = 0x047B06B0ull;
        push64(c, 0x0089A23Dull); ac_dispatch(c, 0x0086CD00ull);

        c.r8 = l64(0x047F3B80ull);
        c.rdx = 0x10ull;
        c.rcx = 0x2710ull;
        push64(c, 0x0089A253ull); ac_dispatch(c, 0x00840310ull);
        uint64_t rbx_obj = c.rax;
        if (rbx_obj != 0) {
            s64(rbx_obj, 0x034F8EA8ull);
            c.rcx = rbx_obj + 8ull;
            push64(c, 0x0089A26Eull); ac_dispatch(c, 0x0084BD30ull);
            c.rcx = rbx_obj + 0x20ull;
            push64(c, 0x0089A277ull); ac_dispatch(c, 0x0082F600ull);
            push64(c, 0x0089A27Cull); ac_dispatch(c, 0x0081F120ull);
            c.rcx = rbx_obj + 0xC0ull;
            push64(c, 0x0089A288ull); ac_dispatch(c, 0x007FAD10ull);
        }
        uint64_t old_obj = l64(0x047B2E00ull);
        s64(0x047B2E00ull, rbx_obj);
        if (old_obj != 0) {
            c.rcx = l64(0x047A6980ull);
            c.rdx = old_obj;
            push64(c, 0x0089A2AFull); ac_dispatch(c, 0x0062D560ull);
            uint64_t rbx_tag = c.rax;
            c.rcx = old_obj;
            c.rdx = 0ull;
            push64(c, 0x0089A2BDull); ac_dispatch(c, l64(l64(old_obj)));
            c.r8 = rbx_tag;
            c.rdx = old_obj;
            uint64_t mgr = l64(l64(0x047A6990ull));
            c.rcx = mgr;
            push64(c, 0x0089A2D4ull); ac_dispatch(c, l64(l64(mgr) + 0x28ull));
        }

        c.rcx = 0x03C109E0ull;
        push64(c, 0x0089A2E0ull); ac_dispatch(c, 0x0086CE40ull);
        push64(c, 0x0089A2E5ull); ac_dispatch(c, 0x0086DAD0ull);
        uint32_t old1 = __atomic_fetch_add((uint32_t*)xlate(0x047B3AACull), 1u, __ATOMIC_SEQ_CST);
        s64(0x047B2DB0ull + (uint64_t)(int64_t)(int32_t)old1 * 8ull, 0x0089B350ull);
        c.rcx = 0x047B0668ull;
        push64(c, 0x0089A307ull); ac_dispatch(c, 0x0086D400ull);
        push64(c, 0x0089A30Cull); ac_dispatch(c, 0x0080C960ull);
        push64(c, 0x0089A311ull); ac_dispatch(c, 0x0086D8F0ull);

        c.r8 = l64(0x047F3B80ull);
        c.rdx = 8ull;
        c.rcx = 0xB8ull;
        push64(c, 0x0089A327ull); ac_dispatch(c, 0x00840310ull);
        if (c.rax != 0) {
            c.rcx = c.rax;
            c.rdx = 2ull;
            push64(c, 0x0089A346ull); ac_dispatch(c, 0x008915D0ull);
            s64(0x047B2D98ull, c.rax);
        } else {
            s64(0x047B2D98ull, 0ull);
        }

        push64(c, 0x0089A352ull); ac_dispatch(c, 0x00853B80ull);
        push64(c, 0x0089A357ull); ac_dispatch(c, 0x0086D7E0ull);
        push64(c, 0x0089A35Cull); ac_dispatch(c, 0x008A52F0ull);
        push64(c, 0x0089A361ull); ac_dispatch(c, 0x00824F40ull);
        push64(c, 0x0089A366ull); ac_dispatch(c, 0x00824F20ull);
        push64(c, 0x0089A36Bull); ac_dispatch(c, 0x02364A10ull);
        push64(c, 0x0089A370ull); ac_dispatch(c, 0x0086DCE0ull);
        c.rcx = 0x03C11D30ull;
        push64(c, 0x0089A37Cull); ac_dispatch(c, 0x0086DB40ull);

        c.r8 = l64(0x047F3B80ull);
        c.rdx = 8ull;
        c.rcx = 0xA0ull;
        push64(c, 0x0089A392ull); ac_dispatch(c, 0x00840310ull);
        if (c.rax != 0) {
            c.rcx = c.rax;
            push64(c, 0x0089A39Full); ac_dispatch(c, 0x00891E40ull);
            s64(0x047B3AA0ull, c.rax);
        } else {
            s64(0x047B3AA0ull, 0ull);
        }

        push64(c, 0x0089A3B4ull); ac_dispatch(c, 0x02364A10ull);
        push64(c, 0x0089A3B9ull); ac_dispatch(c, 0x0089E6D0ull);
        push64(c, 0x0089A3BEull); ac_dispatch(c, 0x00757590ull);
        push64(c, 0x0089A3C3ull); ac_dispatch(c, 0x02364A10ull);

        uint64_t str_buf = 0x047B3A50ull;
        c.rcx = str_buf;
        c.rdx = 0x20ull;
        c.r8 = 0x034CB868ull;
        c.r9 = 0xFFFFFFFFFFFFFFFFull;
        push64(c, 0x0089A3E1ull); ac_dispatch(c, 0x03252C14ull);

        c.rcx = c.rsp + 0x78ull;
        push64(c, 0x0089A3EBull); ac_dispatch(c, 0x008A6610ull);
        c.rcx = c.rsp + 0x78ull;
        c.rdx = c.rsp + 0x68ull;
        c.r8 = 0x034F8EC0ull;
        c.r9 = 0ull;
        push64(c, 0x0089A404ull); ac_dispatch(c, 0x008A6960ull);

        s16(c.rsp + 0x50ull, 0u);
        s64(c.rsp + 0x52ull, 0ull);
        s64(c.rsp + 0x5Aull, 0ull);
        s32(c.rsp + 0x62ull, 0u);
        s16(c.rsp + 0x66ull, 0u);
        c.rcx = c.rsp + 0x68ull;
        c.rdx = c.rsp + 0x50ull;
        c.r8 = 0x034F8F00ull;
        push64(c, 0x0089A435ull); ac_dispatch(c, 0x008A6BB0ull);

        if ((uint8_t)c.al != 0u) {
            c.rcx = 0xFDE9ull;
            c.rdx = 0ull;
            c.r8 = l64(c.rsp + 0x58ull);
            c.r9 = 0xFFFFFFFFull;
            s64(c.rsp + 0x38ull, 0ull);
            s64(c.rsp + 0x30ull, 0ull);
            s32(c.rsp + 0x28ull, 0u);
            s64(c.rsp + 0x20ull, 0ull);
            push64(c, 0x0089A467ull); ac_dispatch(c, l64(0x034926F8ull));
            if ((uint32_t)c.eax != 0u) {
                s64(0x047B3A50ull, 0ull);
                s64(0x047B3A58ull, 0ull);
                s64(0x047B3A60ull, 0ull);
                s64(0x047B3A68ull, 0ull);
                c.rcx = 0xFDE9ull;
                c.rdx = 0ull;
                c.r8 = l64(c.rsp + 0x58ull);
                c.r9 = 0xFFFFFFFFull;
                s64(c.rsp + 0x38ull, 0ull);
                s64(c.rsp + 0x30ull, 0ull);
                s32(c.rsp + 0x28ull, 0x20u);
                s64(c.rsp + 0x20ull, str_buf);
                push64(c, 0x0089A4BAull); ac_dispatch(c, l64(0x034926F8ull));
                s32(c.rsp + 0x40ull, 0u);
                s64(c.rsp + 0x44ull, 0ull);
                s32(c.rsp + 0x4Cull, 0u);
                c.rcx = str_buf;
                c.rdx = 0x034D9658ull;
                c.r8 = c.rsp + 0x40ull;
                c.r9 = c.rsp + 0x44ull;
                s64(c.rsp + 0x28ull, c.rsp + 0x4Cull);
                s64(c.rsp + 0x20ull, c.rsp + 0x48ull);
                push64(c, 0x0089A4F7ull); ac_dispatch(c, 0x00651D60ull);
                uint32_t r10d = l32(c.rsp + 0x4Cull);
                uint32_t r9d = l32(c.rsp + 0x48ull);
                s64(0x047B3A50ull, 0ull);
                s64(0x047B3A58ull, 0ull);
                s64(0x047B3A60ull, 0ull);
                s64(0x047B3A68ull, 0ull);
                uint32_t q100 = (uint32_t)(((uint64_t)0x51EB851Full * r10d) >> 32) >> 5;
                uint32_t rem100 = r10d - q100 * 100u;
                uint32_t q10 = (uint32_t)(((uint64_t)0xCCCCCCCDull * r9d) >> 32) >> 3;
                uint32_t rem10 = r9d - q10 * 10u;
                s32(c.rsp + 0x28ull, rem100);
                s32(c.rsp + 0x20ull, q100);
                c.rcx = str_buf;
                c.rdx = 0x20ull;
                c.r8 = 0x034F8F20ull;
                c.r9 = rem10;
                push64(c, 0x0089A566ull); ac_dispatch(c, 0x0063C330ull);
            }
            c.rcx = c.rsp + 0x50ull;
            push64(c, 0x0089A571ull); ac_dispatch(c, l64(0x034929B8ull));
        }

        s8(0x047B3A10ull, 1u);
        c.rcx = c.rsp + 0x68ull;
        push64(c, 0x0089A582ull); ac_dispatch(c, 0x008A6B70ull);
        c.rcx = c.rsp + 0x78ull;
        push64(c, 0x0089A58Cull); ac_dispatch(c, 0x008A6670ull);

        uint32_t vec_flags = l32(rbp - 0x64ull);
        uint64_t vec_base = l64(rbp - 0x70ull);
        if (((vec_flags >> 31) & 1u) != 0u) {
            uint64_t vec_end = vec_base + (uint64_t)(l32(rbp - 0x68ull) * 8u);
            for (uint64_t it = vec_base; it != vec_end; it += 8ull) {
                uint64_t sptr = l64(it);
                if (sptr != 0) {
                    c.rcx = l64(0x047A6980ull);
                    c.rdx = sptr;
                    push64(c, 0x0089A5C7ull); ac_dispatch(c, 0x0062D560ull);
                    c.r8 = c.rax;
                    c.rdx = sptr;
                    uint64_t mgr = l64(l64(0x047A6990ull));
                    c.rcx = mgr;
                    push64(c, 0x0089A5DEull); ac_dispatch(c, l64(l64(mgr) + 0x28ull));
                }
                s64(it, 0ull);
            }
            vec_flags = l32(rbp - 0x64ull);
            vec_base = l64(rbp - 0x70ull);
        }
        if (((vec_flags >> 30) & 1u) != 0u && vec_base != 0) {
            c.rcx = l64(0x047A6980ull);
            c.rdx = vec_base;
            push64(c, 0x0089A61Dull); ac_dispatch(c, 0x0062D560ull);
            c.r8 = c.rax;
            c.rdx = vec_base;
            uint64_t mgr = l64(l64(0x047A6990ull));
            c.rcx = mgr;
            push64(c, 0x0089A634ull); ac_dispatch(c, l64(l64(mgr) + 0x28ull));
        }

        c.r15 = saved_r15;
        c.r14 = saved_r14;
        c.rsi = saved_rsi;
        c.rbx = saved_rbx;
    }
    c.rsp = addv(c, c.rsp, 0x228ull, 8);
    c.rdi = pop64(c);
    c.rbp = pop64(c);
    c.rsp += 8;
}

static void override_008AEEE0(CPUContext& c) {
    // PE 0x008AEEE0..0x008AF10B (.pdata-split: 0x8AEEE0 / 0x8AEF5C / 0x8AF0DC).
    g_watch_after_8716 = false;
    s64(c.rsp + 0x20ull, c.rbp);
    push64(c, c.rsi);
    push64(c, c.rdi);
    push64(c, c.r14);
    c.rsp = subv(c, c.rsp, 0x40ull, 8);
    uint32_t edi = (uint32_t)c.ecx;
    c.rcx = 0x047B2E60ull;
    push64(c, 0x008AEEFBull); ac_dispatch(c, 0x02364A10ull);
    s8(c.rsp + 0x60ull, 0u);
    uint32_t cpu_cnt = l32(0x0479BE54ull);
    if (cpu_cnt >= 4u) --cpu_cnt;
    uint32_t ecx = (cpu_cnt < 8u) ? cpu_cnt : 8u;
    uint32_t max_w = (edi == 0xFFFFFFFFu)
        ? ((ecx < 0xAu) ? ecx : 0xAu)
        : ((edi < 0x17u) ? edi : 0x17u);
    if (edi < 1u) edi = 1u;
    if (max_w < edi) edi = max_w;
    s32(0x047B0D40ull, edi);
    s32(0x03C14690ull, edi);

    if (edi != 0u) {
        uint64_t saved_rbx = c.rbx, saved_r15 = c.r15;
        uint32_t esi = 1u;
        for (uint32_t ebp = 0; ebp < edi; ++ebp) {
            c.r8 = l64(0x047F3B80ull);
            c.rdx = 8ull;
            c.rcx = 0x7F0ull;
            push64(c, 0x008AEF86ull); ac_dispatch(c, 0x00897A90ull);
            c.r8 = c.rax;
            c.rdx = 8ull;
            c.rcx = 0x7F0ull;
            push64(c, 0x008AEF98ull); ac_dispatch(c, 0x00840310ull);
            uint64_t thr = c.rax;
            if (thr != 0) {
                c.rcx = thr;
                push64(c, 0x008AEFA8ull); ac_dispatch(c, 0x00892020ull);
                s64(thr, 0x034F9938ull);
                s32(thr + 0x7E8ull, ebp);
                s8(thr + 0x7ECull, 0u);
            }
            s32(thr + 0x7C4ull, esi);

            uint32_t r8d = l32(0x047F3F28ull);
            uint32_t cur = r8d >> 17;
            uint32_t cap = r8d & 0x7FFFu;
            if (cur + 1u > cap) {
                uint64_t alloc = l64(0x047F3B80ull);
                if (cap == 0x7FFFu) {
                    s32(2ull, 0u);
                    r8d = l32(0x047F3F28ull);
                }
                uint32_t r10d = r8d & 0x7FFFu;
                uint32_t r9d = cur + 1u;
                uint32_t new_cap = r10d;
                do {
                    if (new_cap < 0x18u) {
                        new_cap += 4u;
                    } else {
                        uint32_t half = ((uint32_t)(((uint64_t)0xAAAAAAABull * new_cap) >> 32)) >> 1;
                        uint32_t sum = half + new_cap;
                        new_cap = (sum <= 0x7FFFu) ? sum : 0x7FFFu;
                    }
                } while (new_cap < r9d);
                if (r10d < new_cap) {
                    s64(c.rsp + 0x38ull, 0ull);
                    s64(c.rsp + 0x30ull, alloc);
                    s8(c.rsp + 0x28ull, 0u);
                    s32(c.rsp + 0x20ull, 0u);
                    c.rcx = 0x047F3F20ull;
                    c.rdx = new_cap;
                    c.r8 = 8ull;
                    c.r9 = 8ull;
                    push64(c, 0x008AF067ull); ac_dispatch(c, 0x0080E120ull);
                    r8d = l32(0x047F3F28ull);
                }
            }
            uint32_t next_cnt = (r8d >> 17) + 1u;
            if (next_cnt > 0x7FFFu) {
                s32(2ull, 0u);
                r8d = l32(0x047F3F28ull);
            }
            uint32_t packed = (r8d & 0x1FFFFu) | (next_cnt << 17);
            s32(0x047F3F28ull, packed);
            uint64_t vec_ptr = l64(0x047F3F20ull);
            s64(vec_ptr + (uint64_t)next_cnt * 8ull - 8ull, thr);
            s8(c.rsp + 0x20ull, 0u);
            c.rcx = thr;
            c.rdx = ebp;
            c.r8 = 0xFFFFFFFFFFFFFFFFull;
            c.r9 = 0xFFFFFFFFull;
            push64(c, 0x008AF0C6ull); ac_dispatch(c, 0x008A16A0ull);
            esi = (esi << 1) | (esi >> 31);
        }
        c.r15 = saved_r15;
        c.rbx = saved_rbx;
    }

    uint32_t final_cnt = l32(0x047F3F28ull) >> 17;
    s32(0x03C15970ull, final_cnt);
    c.rcx = 0x047B2E60ull;
    push64(c, 0x008AF0F7ull); ac_dispatch(c, 0x008A3D20ull);
    s8(0x047F41A0ull, 1u);
    c.rbp = l64(c.rsp + 0x78ull);
    c.rsp = addv(c, c.rsp, 0x40ull, 8);
    c.r14 = pop64(c);
    c.rdi = pop64(c);
    c.rsi = pop64(c);
    c.rsp += 8;
}

static void override_0159CD10(CPUContext& c) {
    // PE 0x0159CD10..0x0159CDCC (.pdata-split: 0x159CD10 / 0x159CD25 / 0x159CDA7 / 0x159CDB8).
    push64(c, c.rbx);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    uint32_t ebx = l32(0x04BAF2CCull);
    if (ebx < 0x64u) {
        uint64_t saved_rdi = c.rdi;
        for (; ebx < 0x64u; ++ebx) {
            c.rcx = 0x036015D8ull;
            c.rdx = ebx;
            push64(c, 0x0159CD3Eull); ac_dispatch(c, 0x008A19A0ull);
            uint64_t rdi_name = c.rax;
            push64(c, 0x0159CD46ull); ac_dispatch(c, 0x00898330ull);
            c.rdx = c.rax;
            c.rcx = 0x034CB738ull;
            c.r8 = rdi_name;
            push64(c, 0x0159CD58ull); ac_dispatch(c, 0x008A19A0ull);
            uint64_t path_str = c.rax;
            uint64_t fs = l64(0x047A94B0ull);
            c.rcx = fs;
            c.rdx = path_str;
            push64(c, 0x0159CD6Full); ac_dispatch(c, l64(l64(fs) + 0x90ull));
            if ((uint8_t)c.al == 0u) {
                s32(0x04BAF2CCull, 0x64u);
                break;
            }
            fs = l64(0x047A94B0ull);
            c.rcx = fs;
            c.rdx = path_str;
            push64(c, 0x0159CD87ull); ac_dispatch(c, l64(l64(fs) + 0xA8ull));
            if ((uint8_t)c.al == 0u) {
                s32(0x04BAF2CCull, ebx);
                break;
            }
            c.rcx = path_str;
            c.rdx = 0ull;
            push64(c, 0x0159CD95ull); ac_dispatch(c, 0x008970A0ull);
        }
        c.rdi = saved_rdi;
    }
    c.rsp = addv(c, c.rsp, 0x20ull, 8);
    c.rbx = pop64(c);
    c.rsp += 8;
}

static void override_0159CE70(CPUContext& c) {
    // PE 0x0159CE70..0x0159CFE4 (.pdata-split: 0x159CE70 / 0x159CE9F / 0x159CFDB).
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.rcx = l64(0x04BA3FB8ull);
    push64(c, 0x0159CE80ull); ac_dispatch(c, 0x014728C0ull);
    if (l8(0x047B0AF0ull) == 0u) {
        push64(c, 0x0159CE92ull); ac_dispatch(c, 0x008AF450ull);
        if (l8(0x047B0AF0ull) == 0u) {
            uint64_t saved_rbx = c.rbx;
            push64(c, 0x0159CEA9ull); ac_dispatch(c, 0x0136D3B0ull);
            c.rcx = 0xBE0ull;
            c.rdx = 0x8DDA228Dull;
            push64(c, 0x0159CEB8ull); ac_dispatch(c, 0x008AE060ull);
            c.rcx = c.rax;
            push64(c, 0x0159CEC0ull); ac_dispatch(c, 0x014F88A0ull);
            push64(c, 0x0159CEC5ull); ac_dispatch(c, 0x014EA090ull);
            c.rcx = c.rax;
            push64(c, 0x0159CECDull); ac_dispatch(c, 0x014EFA90ull);
            push64(c, 0x0159CED2ull); ac_dispatch(c, 0x02364A10ull);
            push64(c, 0x0159CED7ull); ac_dispatch(c, 0x0136BCA0ull);
            push64(c, 0x0159CEDCull); ac_dispatch(c, 0x015193E0ull);
            c.rcx = l64(0x047F3E88ull);
            push64(c, 0x0159CEE9ull); ac_dispatch(c, l64(l64(c.rcx) + 0x18ull));
            push64(c, 0x0159CEEEull); ac_dispatch(c, 0x0159BCC0ull);
            uint64_t p_b9a590 = l64(0x04B9A590ull);
            if (p_b9a590 != 0) {
                c.rcx = p_b9a590;
                push64(c, 0x0159CEFFull); ac_dispatch(c, 0x02364A10ull);
            }
            c.rcx = 0x816ull;
            c.rdx = 0x52534498ull;
            push64(c, 0x0159CF0Eull); ac_dispatch(c, 0x008AE060ull);
            s64(0x04BAF258ull, c.rax);
            c.rcx = l64(0x047F4180ull);
            push64(c, 0x0159CF22ull); ac_dispatch(c, l64(l64(c.rcx) + 0x20ull));
            push64(c, 0x0159CF27ull); ac_dispatch(c, 0x0129ED80ull);
            push64(c, 0x0159CF2Cull); ac_dispatch(c, 0x014EA090ull);
            if (c.rax != 0) {
                push64(c, 0x0159CF36ull); ac_dispatch(c, 0x014EA090ull);
                c.rcx = c.rax;
                push64(c, 0x0159CF3Eull); ac_dispatch(c, 0x014F1FC0ull);
            }
            push64(c, 0x0159CF43ull); ac_dispatch(c, 0x0111CF00ull);
            c.rcx = l64(0x04B995E8ull);
            push64(c, 0x0159CF50ull); ac_dispatch(c, l64(l64(c.rcx) + 0x30ull));
            c.rcx = l64(0x04BAF298ull);
            push64(c, 0x0159CF5Cull); ac_dispatch(c, 0x0081B920ull);
            uint64_t p_b9f538 = l64(0x04B9F538ull);
            if (p_b9f538 != 0) {
                c.rcx = p_b9f538;
                push64(c, 0x0159CF6Dull); ac_dispatch(c, 0x01412320ull);
                c.rcx = l64(0x04B9F560ull);
                push64(c, 0x0159CF7Dull); ac_dispatch(c, l64(l64(c.rcx) + 0xC8ull));
            }
            push64(c, 0x0159CF82ull); ac_dispatch(c, 0x00898320ull);
            uint64_t rbx_lang = c.rax;
            push64(c, 0x0159CF8Aull); ac_dispatch(c, 0x00898330ull);
            c.rdx = c.rax;
            c.rcx = 0x034CB738ull;
            c.r8 = rbx_lang;
            push64(c, 0x0159CF9Cull); ac_dispatch(c, 0x008A19A0ull);
            uint64_t path_str = c.rax;
            uint64_t fs = l64(0x047A94B0ull);
            c.rcx = fs;
            c.rdx = path_str;
            push64(c, 0x0159CFB3ull); ac_dispatch(c, l64(l64(fs) + 0x90ull));
            if ((uint8_t)c.al != 0u) {
                c.rcx = path_str;
                c.rdx = 0ull;
                push64(c, 0x0159CFC1ull); ac_dispatch(c, 0x008970A0ull);
            }
            push64(c, 0x0159CFC6ull); ac_dispatch(c, 0x0159CD10ull);
            c.rcx = l64(0x049E7A90ull);
            c.rbx = saved_rbx;
            c.rsp = addv(c, c.rsp, 0x28ull, 8);
            ac_dispatch(c, 0x00E996D0ull);
            return;
        }
    }
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rsp += 8;
}

static void override_0325B0C0(CPUContext& c) {
    float x = 0.0f, y = 0.0f;
    std::memcpy(&x, &c.xmm[0].u32[0], 4);
    std::memcpy(&y, &c.xmm[1].u32[0], 4);
    float r = std::pow(x, y);
    std::memcpy(&c.xmm[0].u32[0], &r, 4);
    c.rsp += 8;
}

static void powf_store_u32_mask(CPUContext& c, uint64_t base_rva, uint64_t exp_rva, uint64_t dst_rva) {
    float x = 0.0f, y = 0.0f, two63 = 9223372036854775808.0f;
    uint32_t xb = l32(base_rva), yb = l32(exp_rva), tb = l32(0x34CB860ull);
    std::memcpy(&x, &xb, 4);
    std::memcpy(&y, &yb, 4);
    std::memcpy(&two63, &tb, 4);
    float p = std::pow(x, y);
    uint64_t rcx = 0;
    if (p >= two63) {
        p -= two63;
        if (p < two63) rcx = 0x8000000000000000ull;
    }
    uint32_t eax = (uint32_t)((uint64_t)(int64_t)p + rcx) - 1u;
    c.rax = eax;
    s32(dst_rva, eax);
    c.rsp += 8;
}

static void override_0000B2D0(CPUContext& c) { powf_store_u32_mask(c, 0x34CA3C8ull, 0x34CB844ull, 0x479C7A0ull); }
static void override_0000B330(CPUContext& c) { powf_store_u32_mask(c, 0x34CA3C8ull, 0x34CB854ull, 0x479C420ull); }
static void override_0000CE90(CPUContext& c) { powf_store_u32_mask(c, 0x34CA3C8ull, 0x34CDEB8ull, 0x479E8B8ull); }

static void override_00250E70(CPUContext& c) {
    c.rsp = subv(c, c.rsp, 0x28ull, 8);
    c.xmm[1].f = _mm_load_ss((const float*)xlate(0x350455Cull));
    c.xmm[0].f = _mm_load_ss((const float*)xlate(0x34CB844ull));
    push64(c, 0x250E89ull);
    override_0325B0C0(c);
    c.xmm[0].f = _mm_sub_ss(c.xmm[0].f, lps(0x34CA39Cull));
    c.rax = 0xAAAAAAABull;
    c.rcx = (uint64_t)_mm_cvttss_si64(c.xmm[0].f);
    mul1(c, c.ecx, 4);
    c.rdx = (uint32_t)xorv(c, c.edx, c.ecx, 4);
    push64(c, 0x250EABull);
    ac_dispatch(c, 0x250F46ull);
    c.rsp = addv(c, c.rsp, 0x28ull, 8);
    c.rsp += 8;
}

static void ov5df_ACA(CPUContext& c) {
    c.rax = (uint64_t)(uint32_t)c.r11d + 1ull;
    c.rax += c.rax;
    s32(c.r9 + c.rax * 8ull, (uint32_t)c.edx);
    s64(c.r9 + c.rax * 8ull + 8ull, 0ull);
    s64(c.r9, c.r10);
    c.rsp = addv(c, c.rsp, 8ull, 8);
    c.rsp += 8;
}

static void ov5df_AC7(CPUContext& c) {
    c.rdx = 0xFFFFFFFFull;
    ov5df_ACA(c);
}

static void ov5df_A8E(CPUContext& c) {
    s64(c.rsp, c.rbx);
    uint32_t edx = 0xFFFFFFFFu;
    uint64_t r8 = c.r10;
    uint8_t al = (uint8_t)c.al;
    do {
        uint32_t tbl_idx = ((uint32_t)al) ^ (edx & 0xFFu);
        r8 += 1;
        edx = l32(0x34CB010ull + (uint64_t)tbl_idx * 4ull) ^ (edx >> 8);
        al = l8(r8);
    } while (al != 0);
    c.r8 = r8;
    c.rax = 0;
    c.rdx = (uint32_t)(~edx);
    setf(c, flags_logic(0, 1));
    ov5df_ACA(c);
}

static void ov5df_AE8(CPUContext& c) {
    s64(c.rcx, c.r10);
    c.rsp = addv(c, c.rsp, 8ull, 8);
    c.rsp += 8;
}

static void override_005DFA30(CPUContext& c) {
    c.rsp = subv(c, c.rsp, 8ull, 8);
    subv(c, l64(c.rcx), 0ull, 8);
    c.r10 = c.rdx;
    c.r9 = c.rcx;
    if (!cond(c.flags, 4)) {
        ov5df_AE8(c);
        return;
    }
    c.r11 = 0;
    if (c.r8 != 0) {
        c.r11 = l32(c.r8 + 8ull);
        if (c.r11d != 0) {
            uint64_t rax = c.rcx + 0x18ull;
            uint64_t diff = c.r8 - c.rcx;
            uint64_t cnt = (uint32_t)c.r11d;
            do {
                s32(rax - 8ull, l32(diff + rax - 8ull));
                s64(rax, l64(diff + rax));
                rax += 0x10ull;
                --cnt;
            } while (cnt != 0);
            c.rax = rax;
            c.r8 = diff;
            c.rdx = 0;
        }
    }
    c.rax = (uint32_t)(c.r11d + 1u);
    s32(c.r9 + 8ull, (uint32_t)c.rax);
    if (c.r10 == 0) { ov5df_AC7(c); return; }
    uint8_t first = l8(c.r10);
    c.rax = first;
    if (first == 0) { ov5df_AC7(c); return; }
    ov5df_A8E(c);
}

// Complete PE 0x008103B0..0x008109B4 (.pdata-split: 8 chunks). Chunk
// 0x008107EF..0x008109B4 (cases 11-14,18,20-23,29-33 + 0x3E7, containing
// the 34-entry switch table at 0x0081092C) was dropped during lifting, so
// sub_008103B0 dispatched 0x00810804 into ac_dispatch.
static void override_008103B0(CPUContext& c) {
    const uint64_t orig_rsp = c.rsp;
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp;
    const uint64_t saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13;
    const uint64_t saved_r14 = c.r14, saved_r15 = c.r15;

    const uint64_t rbp = orig_rsp - 0x5Full;
    const uint64_t r14 = c.rcx;
    c.rbp = rbp;
    c.r14 = r14;
    c.rsp = orig_rsp - 0xC8ull;

    auto free_block = [&](uint64_t ptr) {
        c.rcx = l64(0x047A6980ull);
        c.rdx = ptr;
        push64(c, 0x00810456ull);
        ac_dispatch(c, 0x0062D560ull);
        const uint64_t tbl = l64(l64(0x047A6990ull));
        c.r8 = c.rax;
        c.rdx = ptr;
        c.rcx = tbl;
        c.r9 = l64(tbl);
        push64(c, 0x0081046Dull);
        ac_dispatch(c, l64(c.r9 + 0x28ull));
    };
    auto read_tag = [&]() -> uint32_t {
        c.rcx = rbp + 0x0Full;
        push64(c, 0x008104CAull);
        ac_dispatch(c, 0x0089E3F0ull);
        return (uint32_t)c.rax;
    };
    auto read_val = [&](uint64_t out_ptr) {
        c.rcx = rbp + 0x0Full;
        c.rdx = out_ptr;
        push64(c, 0x0081050Dull);
        ac_dispatch(c, 0x0089E2B0ull);
    };
    auto read_field = [&](uint64_t off) {
        c.rcx = r14 + off;
        c.rdx = rbp - 0x21ull;
        push64(c, 0x00810543ull);
        ac_dispatch(c, 0x007FD870ull);
    };

    const uint64_t pkg = l64(r14);
    const uint64_t key = l64(pkg + 0x30ull);
    const uint64_t info = l64(pkg + 0x40ull);
    uint32_t entry_idx = l32(0x03C0B628ull);
    if (key != 0) {
        c.rcx = l64(info + 0x60ull);
        c.rdx = key;
        c.r8 = 0;
        push64(c, 0x008103EDull);
        ac_dispatch(c, 0x00770B10ull);
        if (c.rax != 0) entry_idx = l32(c.rax);
    }

    s64(c.rsp + 0x20ull, 0x047A9520ull);
    s64(rbp - 0x39ull, 0);
    s32(rbp - 0x31ull, 0);
    s32(rbp - 0x2Dull, 0xC0000000u);
    c.rcx = l64(r14);
    c.rdx = entry_idx;
    c.r8 = rbp - 0x39ull;
    c.r9 = 0;
    push64(c, 0x00810429ull);
    ac_dispatch(c, 0x008118D0ull);

    uint32_t data_len = 0;
    uint64_t data_ptr = 0;
    if ((uint8_t)c.rax != 0) {
        data_len = l32(rbp - 0x31ull);
        data_ptr = l64(rbp - 0x39ull);
    } else {
        if ((l32(rbp - 0x2Dull) >> 30) & 1u) {
            const uint64_t tmp = l64(rbp - 0x39ull);
            if (tmp != 0) free_block(tmp);
        }
        data_len = l32(rbp + 0x67ull);
        data_ptr = 0;
    }

    c.rcx = rbp + 0x0Full;
    c.rdx = data_ptr;
    c.r8 = data_len;
    push64(c, 0x008104BAull);
    ac_dispatch(c, 0x008910A0ull);
    s32(rbp - 0x1Dull, 0xFFFFFFFFu);

    uint32_t tag = read_tag();
    while (tag != 0) {
        read_val(rbp - 0x21ull);
        if (tag == 0x3E7u) {
            read_field(0x1D8ull);
        } else if (tag >= 1u && tag <= 34u) {
            switch (tag - 1u) {
                case 0:  read_field(0x058ull); break;
                case 1:  read_field(0x0A0ull); break;
                case 2:  read_field(0x040ull); break;
                case 3:  read_field(0x010ull); break;
                case 4:  read_field(0x028ull); break;
                case 6:  read_field(0x070ull); break;
                case 7: {
                    const uint32_t count = l32(rbp - 0x19ull);
                    s64(rbp - 0x39ull, 0);
                    s32(rbp - 0x31ull, 0);
                    s32(rbp - 0x2Dull, 0xC0000000u);
                    c.rcx = rbp - 0x39ull;
                    c.rdx = count;
                    c.r8 = l64(0x047F3B80ull);
                    push64(c, 0x00810610ull);
                    ac_dispatch(c, 0x008126B0ull);
                    s32(rbp - 0x05ull, 0xFFFFFFFFu);
                    for (uint32_t i = 0; i < count; ++i) {
                        (void)read_tag();
                        read_val(rbp - 0x09ull);
                        const uint32_t elem = l32(rbp - 0x01ull);
                        const uint32_t cur = l32(rbp - 0x31ull);
                        uint32_t cap = l32(rbp - 0x2Dull) & 0x1FFFFFFFu;
                        if (cur + 1u > cap) {
                            do {
                                cap += (cap < 16u) ? 4u : (cap >> 1);
                            } while (cap < cur + 1u);
                            c.rcx = rbp - 0x39ull;
                            c.rdx = cap;
                            c.r8 = l64(0x047F3B80ull);
                            push64(c, 0x00810686ull);
                            ac_dispatch(c, 0x008126B0ull);
                        }
                        const uint64_t buf = l64(rbp - 0x39ull);
                        s32(buf + (uint64_t)cur * 4ull, elem);
                        s32(rbp - 0x31ull, cur + 1u);
                    }
                    const uint32_t final_cnt = l32(rbp - 0x31ull);
                    const uint64_t final_buf = l64(rbp - 0x39ull);
                    c.rcx = r14 + 0x1A8ull;
                    c.rdx = final_buf;
                    c.r8 = (uint64_t)final_cnt * 4ull;
                    push64(c, 0x008106C3ull);
                    ac_dispatch(c, 0x00814B60ull);
                    const uint32_t elem_tag = l32(rbp - 0x05ull);
                    if (elem_tag <= 6u && ((0x56u >> elem_tag) & 1u)) {
                        const uint64_t p = l64(rbp - 0x01ull);
                        if (p != 0) free_block(p);
                    }
                    if ((l32(rbp - 0x2Dull) >> 30) & 1u) {
                        if (final_buf != 0) free_block(final_buf);
                    }
                    break;
                }
                case 9:  read_field(0x0B8ull); break;
                case 10: read_field(0x0D0ull); break;
                case 11: read_field(0x0E8ull); break;
                case 12: read_field(0x130ull); break;
                case 13: read_field(0x100ull); break;
                case 14: read_field(0x178ull); break;
                case 15: read_field(0x088ull); break;
                case 18: read_field(0x208ull); break;
                case 20: read_field(0x148ull); break;
                case 21: read_field(0x190ull); break;
                case 22: read_field(0x1A8ull); break;
                case 23: read_field(0x1C0ull); break;
                case 29: read_field(0x1F0ull); break;
                case 30: read_field(0x220ull); break;
                case 31: read_field(0x118ull); break;
                case 32: read_field(0x238ull); break;
                case 33: read_field(0x160ull); break;
                default: break;
            }
        }
        tag = read_tag();
    }

    if (data_ptr != 0) free_block(data_ptr);
    s8(r14 + 8ull, 1);
    const uint32_t last_tag = l32(rbp - 0x1Dull);
    if (last_tag <= 6u && ((0x56u >> last_tag) & 1u)) {
        const uint64_t p = l64(rbp - 0x19ull);
        if (p != 0) free_block(p);
    }

    c.rbx = saved_rbx; c.rbp = saved_rbp;
    c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13;
    c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp = orig_rsp + 8ull;
}

// Complete PE 0x008136C0..0x00813876 (.pdata-split: 4 chunks); includes a
// targeted diagnostic when returning a package whose +0x328 pointer is invalid
// (tracing postlift32 SEGV 0xae720000146e0c in sub_00808270+2072).
static void override_008136C0(CPUContext& c) {
    const uint64_t orig_rsp = c.rsp;
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp;
    const uint64_t saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r12 = c.r12, saved_r13 = c.r13;
    const uint64_t saved_r14 = c.r14, saved_r15 = c.r15;

    const uint64_t mgr = c.rcx;
    const uint64_t key = c.rdx;
    const uint64_t out_idx = c.r8;
    const uint64_t out_pkg = c.r9;
    const uint64_t arg5 = l64(orig_rsp + 0x28ull);
    const uint64_t arg6 = l64(orig_rsp + 0x30ull);
    const uint64_t arg7 = l64(orig_rsp + 0x38ull);
    const uint64_t lock = mgr + 0xC8ull;

    c.rsp = orig_rsp - 0x48ull;
    c.rcx = lock;
    push64(c, 0x00813710ull);
    ac_dispatch(c, 0x005D45B0ull);

    c.rcx = mgr;
    push64(c, 0x00813733ull);
    ac_dispatch(c, 0x0080F4D0ull);

    const uint32_t cnt = l32(mgr + 0xC4ull) >> 17;
    const uint64_t vec = l64(mgr + 0xBCull);
    bool found = false;
    for (uint32_t i = 0; i < cnt; ++i) {
        const uint64_t node = l64(vec + (uint64_t)i * 8ull);
        const uint64_t pkg = l64(node + 0x10ull);
        const uint64_t info = l64(pkg + 0x40ull);
        uint32_t ebx = l32(0x03C0B628ull);
        if (key != 0) {
            c.rcx = l64(info + 0x60ull);
            c.rdx = key;
            c.r8 = 0;
            push64(c, 0x0081377Full);
            ac_dispatch(c, 0x00770B10ull);
            if (c.rax != 0) ebx = l32(c.rax);
        }
        if (ebx != 0xFFFFFFFFu) {
            const uint32_t node_id = l32(node + 8ull);
            c.rcx = arg7;
            c.rdx = node_id;
            push64(c, 0x00813810ull);
            ac_dispatch(c, 0x008049F0ull);
            if ((uint8_t)c.rax == 0) {
                c.rcx = arg7;
                c.rdx = node_id;
                c.r8 = 0;
                push64(c, 0x00813822ull);
                ac_dispatch(c, 0x007FE2F0ull);
                s32(node + 0x2Cull, l32(node + 0x2Cull) + 1u);
            }
            s32(out_idx, node_id);
            s64(out_pkg, pkg);
            const uint64_t entry = l64(l64(pkg + 0x40ull) + 0x50ull) + (uint64_t)(ebx * 24u);
            s64(arg5, l64(entry));
            if (arg6 != 0) s32(arg6, l32(entry + 0x10ull));
            found = true;
            break;
        }
    }
    if (!found) {
        static std::atomic<uint32_t> s_8136_miss{0};
        if (s_8136_miss.fetch_add(1, std::memory_order_relaxed) < 8u) {
            log_info("8136-miss", key, cnt);
        }
        s32(out_idx, 0xFFFFFFFFu);
        s64(out_pkg, 0);
        s64(arg5, ~0ull);
        if (arg6 != 0) s32(arg6, 0);
    }

    c.rcx = lock;
    push64(c, 0x008137F7ull);
    ac_dispatch(c, 0x005D7E80ull);

    c.rbx = saved_rbx; c.rbp = saved_rbp;
    c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r12 = saved_r12; c.r13 = saved_r13;
    c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp = orig_rsp + 8ull;
}

// Shared epilogue of 0x0089E2B0 (0x0089E3C9..0x0089E3D3); quarantined only
// because Phase 1 decoded past `ret` into the jump table at 0x0089E3D4.
static void override_0089E3C9(CPUContext& c) {
    c.rbx = l64(c.rsp + 0x38ull);
    c.rsp += 0x20ull;
    c.rsi = pop64(c);
    c.rsp += 8ull;
}

struct AcRvaOverride { uint32_t rva; void (*fn)(CPUContext&); };
// postlift54: faithful override of PE 0x00B75F30..0x00B76113 with capped diagnostic
// tracing sub_00B6E1A0+5940 0xFFFFFFFF<<4 alloca (SEGV 0x6b64680090).
static void override_00B75F30(CPUContext& c) {
    const uint64_t orig_rsp = c.rsp;
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp;
    const uint64_t saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_r13 = c.r13, saved_r14 = c.r14, saved_r15 = c.r15;

    const uint64_t rsi = c.rcx;
    uint32_t ebx = (uint32_t)c.rdx;
    uint32_t edi = (uint32_t)c.r8;
    const uint32_t depth = (uint32_t)c.r9;
    const uint32_t arg5 = l32(orig_rsp + 0x28ull);
    const uint64_t fmt_ptr = l64(orig_rsp + 0x30ull);
    const uint32_t ebp = l32(orig_rsp + 0x38ull);
    const uint64_t r13 = l64(orig_rsp + 0x40ull);

    c.rsp = orig_rsp - 0x48ull;
    c.rcx = fmt_ptr;
    push64(c, 0x00B75F5Dull);
    ac_dispatch(c, 0x00A489E0ull);
    const uint8_t is_bc = (uint8_t)c.rax;

    const uint32_t r10d = is_bc ? 4u : 1u;
    const uint32_t r15d = (ebp & 1u) ? 6u : 1u;
    const uint32_t raw_w8 = l32(r13 + 8ull);
    const uint32_t raw_wc = l32(r13 + 0xCull);
    const uint32_t ecx_skip = (raw_w8 >> 10) & 0x1FFu;
    const uint32_t total_mips = raw_w8 & 0x3FFu;
    const uint32_t r8d_mips = total_mips - ecx_skip;

    ebx >>= (ecx_skip & 31u);
    edi >>= (ecx_skip & 31u);
    uint32_t w = (ebx >= r10d) ? ebx : r10d;
    w = (w + r10d - 1u) - ((w + r10d - 1u) % r10d);
    s32(rsi + 0x00ull, w);
    uint32_t h = (edi >= r10d) ? edi : r10d;
    h = (h + r10d - 1u) - ((h + r10d - 1u) % r10d);
    s32(rsi + 0x04ull, h);
    const uint32_t out_mips = (r8d_mips >= 1u) ? r8d_mips : 1u;
    s32(rsi + 0x08ull, out_mips);

    c.rcx = fmt_ptr;
    push64(c, 0x00B75FF7ull);
    ac_dispatch(c, 0x00A45220ull);
    uint32_t fmt_val = (uint32_t)c.rax;
    if ((ebp >> 12) & 1u) {
        c.rcx = fmt_ptr;
        c.rdx = orig_rsp + 0x38ull;
        push64(c, 0x00B76016ull);
        ac_dispatch(c, 0x00A45F80ull);
        c.rcx = c.rax;
        push64(c, 0x00B7601Eull);
        ac_dispatch(c, 0x00A45220ull);
        fmt_val = (uint32_t)c.rax;
    }
    s32(rsi + 0x10ull, fmt_val);
    const uint32_t arr_sz = r15d * depth;
    s32(rsi + 0x0Cull, arr_sz);

    uint32_t usage = 0;
    if ((ebp & 0x10001u) == 0x10000u) usage = 2u;
    else if ((ebp & 0x140F0u) != 0u) usage = 0u;
    else if ((ebp >> 15) & 1u) usage = 3u;
    else usage = (l64(r13) != 0ull) ? 1u : 0u;
    s32(rsi + 0x1Cull, usage);

    uint32_t bind = (((ebp >> 6) & 1u) << 3) | (((ebp >> 5) & 1u) << 2) |
                    (((ebp >> 4) & 1u) << 1) | ((ebp >> 3) & 1u);
    uint32_t r9d = bind << 3;
    s32(rsi + 0x20ull, r9d);

    uint32_t cpu_acc = (usage == 2u) ? 0x10000u : ((usage == 3u) ? 0x20000u : 0u);
    s32(rsi + 0x24ull, cpu_acc);
    s32(rsi + 0x14ull, arg5);
    s32(rsi + 0x18ull, ((int32_t)arg5 <= 2) ? 0u : 0xFFFFFFFFu);

    uint32_t misc = (((ebp >> 7) & 1u) && out_mips > 1u) ? 1u : 0u;
    s32(rsi + 0x28ull, misc);
    if (misc == 1u) { r9d |= 0x20u; s32(rsi + 0x20ull, r9d); }

    static std::atomic<uint32_t> s_b75_n{0};
    static std::atomic<uint32_t> s_b75_bad{0};
    const uint32_t n = s_b75_n.fetch_add(1, std::memory_order_relaxed);
    const bool bad = (out_mips > 32u || arr_sz > 256u || ecx_skip > total_mips);
    if (n < 8u || (bad && s_b75_bad.fetch_add(1, std::memory_order_relaxed) < 8u)) {
        log_info("b75f30-w8", ((uint64_t)n << 32) | raw_w8, ((uint64_t)raw_wc << 32) | ebp);
        log_info("b75f30-dim", ((uint64_t)w << 32) | h, ((uint64_t)arr_sz << 32) | out_mips);
        log_info("b75f30-fmt", ((uint64_t)total_mips << 32) | ecx_skip, ((uint64_t)fmt_val << 32) | usage);
    }

    c.rbx = saved_rbx; c.rbp = saved_rbp;
    c.rsi = saved_rsi; c.rdi = saved_rdi;
    c.r13 = saved_r13; c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp = orig_rsp + 8ull;
}

static inline bool is_empty_mip_sentinel(uint64_t v) {
    return v == 0x047B05A0ull || v == kImageBase + 0x047B05A0ull;
}

// postlift55: faithful override of PE 0x009C3BE0..0x009C3C26 matching both
// bare RVA 0x047B05A0 and kImageBase-prefixed 0x1447B05A0.
static void override_009C3BE0(CPUContext& c) {
    const uint64_t rcx = c.rcx;
    uint32_t cc = l32(rcx + 0xCCull);
    if (cc == 0x7Fu) {
        uint32_t r8d = 1u;
        uint64_t rdx = rcx + 0x78ull;
        bool hit = false;
        for (int i = 1; i >= 0; --i) {
            if (!is_empty_mip_sentinel(l64(rdx))) { hit = true; break; }
            r8d -= 1u;
            rdx -= 0x18ull;
        }
        if (!hit) r8d = 0x7Fu;
        cc = r8d;
        s32(rcx + 0xCCull, cc);
    }
    c.rax = (cc != 0x7Fu) ? 1ull : 0ull;
    c.rsp += 8ull;
}

// postlift56: override NO_PDATA leaf PE 0x009B8250..0x009B827B so it matches
// bare RVA 0x047B05A0 (leaf_step's lea [rip+d] returned kImageBase+RVA).
static void override_009B8250(CPUContext& c) {
    const uint64_t rcx = c.rcx;
    uint32_t edx = 1u;
    uint64_t p = rcx + 0x78ull;
    bool hit = false;
    for (int i = 1; i >= 0; --i) {
        if (!is_empty_mip_sentinel(l64(p))) { hit = true; break; }
        edx -= 1u;
        p -= 0x18ull;
    }
    c.rax = hit ? (uint64_t)edx : 0x7Full;
    c.rsp += 8ull;
}

// postlift56: faithful clean-room LZO1X-1 decompressor overriding PE 0x007EF850
// (lifted 114 KB switch function left spill slot [sp+8] uninitialized -> SEGV 0x0).
static void override_007EF850(CPUContext& c) {
    const uint64_t src_g = c.rcx;
    const size_t src_len = (size_t)(uint32_t)c.rdx;
    const uint64_t dst_g = c.r8;
    const uint64_t out_len_g = c.r9;

    const uint8_t* ip = (const uint8_t*)xlate(src_g);
    const uint8_t* const ip_end = ip + src_len;
    uint8_t* const out = (uint8_t*)xlate(dst_g);
    size_t out_cap = l64(out_len_g);
    if (out_cap == 0) out_cap = 0x1000000u; // caller passed 0? wait 0x895a35 sets [rsp+0x40]=r8d
    uint8_t* op = out;
    uint8_t* const op_end = out + out_cap;
    s64(out_len_g, 0);

    int rc = 0; // 0 = LZO_E_OK
    size_t t = 0;
    bool need_first_lit = false;
    const uint8_t* m_pos = nullptr;

    auto copy_bytes = [&](size_t n) -> bool {
        if ((size_t)(ip_end - ip) < n || (size_t)(op_end - op) < n) { rc = -4; return false; }
        std::memcpy(op, ip, n);
        op += n;
        ip += n;
        return true;
    };
    auto copy_match = [&](size_t dist, size_t n) -> bool {
        if (dist == 0 || dist > (size_t)(op - out)) { rc = -7; return false; }
        if ((size_t)(op_end - op) < n) { rc = -5; return false; }
        m_pos = op - dist;
        for (size_t i = 0; i < n; ++i) op[i] = m_pos[i];
        op += n;
        return true;
    };

    if (ip >= ip_end) { rc = -4; goto done; }
    if (*ip > 17) {
        t = (size_t)(*ip++) - 17u;
        if (t < 4) {
            if (!copy_bytes(t)) goto done;
            goto match_next;
        }
        if (!copy_bytes(t)) goto done;
        goto first_literal_run;
    }

    for (;;) {
        if (ip >= ip_end) { rc = -4; goto done; }
        t = *ip++;
        if (t >= 16) goto match;
        if (t == 0) {
            while (ip < ip_end && *ip == 0) { t += 255u; ip++; }
            if (ip >= ip_end) { rc = -4; goto done; }
            t += 15u + *ip++;
        }
        if (!copy_bytes(t + 3u)) goto done;

    first_literal_run:
        if (ip >= ip_end) { rc = -4; goto done; }
        t = *ip++;
        if (t >= 16) goto match;
        if (ip >= ip_end) { rc = -4; goto done; }
        {
            const size_t dist = 1u + 0x0800u + (t >> 2) + ((size_t)(*ip++) << 2);
            if (!copy_match(dist, 3u)) goto done;
        }
        goto match_done;

    match:
        for (;;) {
            if (t >= 64) {
                if (ip >= ip_end) { rc = -4; goto done; }
                const size_t dist = 1u + ((t >> 2) & 7u) + ((size_t)(*ip++) << 3);
                const size_t len = (t >> 5) - 1u + 2u;
                if (!copy_match(dist, len)) goto done;
            } else if (t >= 32) {
                t &= 31u;
                if (t == 0) {
                    while (ip < ip_end && *ip == 0) { t += 255u; ip++; }
                    if (ip >= ip_end) { rc = -4; goto done; }
                    t += 31u + *ip++;
                }
                if (ip_end - ip < 2) { rc = -4; goto done; }
                const uint32_t u = (uint32_t)ip[0] | ((uint32_t)ip[1] << 8);
                ip += 2;
                const size_t dist = 1u + (u >> 2);
                if (!copy_match(dist, t + 2u)) goto done;
            } else if (t >= 16) {
                size_t dist = (t & 8u) << 11;
                t &= 7u;
                if (t == 0) {
                    while (ip < ip_end && *ip == 0) { t += 255u; ip++; }
                    if (ip >= ip_end) { rc = -4; goto done; }
                    t += 7u + *ip++;
                }
                if (ip_end - ip < 2) { rc = -4; goto done; }
                const uint32_t u = (uint32_t)ip[0] | ((uint32_t)ip[1] << 8);
                ip += 2;
                dist += (u >> 2);
                if (dist == 0) {
                    if (t != 1u) rc = -1;
                    goto done;
                }
                dist += 0x4000u;
                if (!copy_match(dist, t + 2u)) goto done;
            } else {
                if (ip >= ip_end) { rc = -4; goto done; }
                const size_t dist = 1u + (t >> 2) + ((size_t)(*ip++) << 2);
                if (!copy_match(dist, 2u)) goto done;
            }

        match_done:
            if (ip < ip_end + 0 && ip >= ip_end - 1) { /* handled below */ }
            t = (size_t)ip[-2] & 3u;
            if (t == 0) break;
        match_next:
            if (!copy_bytes(t)) goto done;
            if (ip >= ip_end) { rc = -4; goto done; }
            t = *ip++;
        }
    }

done:
    (void)need_first_lit;
    const size_t produced = (size_t)(op - out);
    s64(out_len_g, produced);
    if (rc == 0 && ip != ip_end) rc = (ip < ip_end) ? -8 : -4;
    static std::atomic<uint32_t> s_lzo_ok{0}, s_lzo_fail{0};
    if (rc == 0) {
        uint32_t n = s_lzo_ok.fetch_add(1, std::memory_order_relaxed);
        if (n < 4u) log_info("lzo-ok", ((uint64_t)n << 32) | src_len, ((uint64_t)out_cap << 32) | produced);
    } else {
        uint32_t n = s_lzo_fail.fetch_add(1, std::memory_order_relaxed);
        if (n < 8u) log_info("lzo-fail", ((uint64_t)(uint32_t)rc << 32) | src_len, ((uint64_t)out_cap << 32) | produced);
    }
    c.rax = (uint64_t)(int64_t)rc;
    c.rsp += 8ull;
}

// postlift57: complete chained Judy1Test fragment PE 0x00763329..0x007633C9
// (parent 0x00762D00 jumped here after push rbx; sub rsp, 0x30).
static void override_00763329(CPUContext& c) {
    uint64_t rcx = c.rcx;
    const uint64_t r9 = c.r9;
    if ((uint8_t)c.rax == 6u) {
        rcx &= ~7ull;
        uint64_t rdx = l64(rcx) + 1ull;
        const uint64_t r8 = rcx + 8ull;
        if (r9 > l64(r8 + rdx * 8ull - 8ull)) {
            const uint32_t nd = ~((uint32_t)rdx);
            c.rdx = (uint64_t)nd;
            c.rax = ((int32_t)nd >= 0) ? 1ull : 0ull;
        } else {
            uint64_t p = r8;
            while (r9 > l64(p)) p += 8ull;
            int32_t idx = (int32_t)((int64_t)(p - r8) >> 3);
            if (r9 != l64(p)) idx = ~idx;
            c.rdx = (uint64_t)(uint32_t)idx;
            c.rax = (idx >= 0) ? 1ull : 0ull;
        }
    } else if (rcx == 0ull) {
        c.rax = 0ull;
    } else {
        if (c.r11 != 0ull) {
            s32(c.r8, 5u);
            s32(c.r8 + 4ull, 0xA6u);
        }
        c.rax = 0xFFFFFFFFull;
    }
    c.rsp += 0x30ull;
    c.rbx = pop64(c);
    c.rsp += 8ull;
}

// postlift58: complete chained switch body & epilogue of 0x00882830
// (PE [0x0088287B..0x008829AC), table 0x00882994 -> 5 targets + ja 0x00882982).
static void exec_00882830_case(CPUContext& c, int which) {
    const uint64_t saved_rsi = c.rsi;
    switch (which) {
    case 0:
    case 4: {
        const uint64_t saved_field = l64(c.rbx + 0x10ull);
        if (!saved_field || (l32(c.rbp) & 0x30000u)) s64(c.rbx + 0x10ull, 0ull);
        c.r8 = (which == 4) ? 1ull : 0ull;
        c.rdx = c.rdi;
        c.rcx = c.rbx;
        push64(c, (which == 4) ? 0x008828E5ull : 0x008828B4ull);
        ac_dispatch(c, 0x00881E90ull);
        s64(c.rbx + 0x10ull, saved_field);
        break;
    }
    case 1:
    case 5: {
        if (l64(c.rbx + 0x28ull) + 8ull > l64(c.rbx + 0x30ull)) {
            c.rcx = c.rbx;
            push64(c, (which == 1) ? 0x00882900ull : 0x00882944ull);
            ac_dispatch(c, 0x008760C0ull);
        }
        const uint64_t rax = l64(c.rbx + 0x28ull);
        c.rdx = c.rdi;
        c.rcx = l64(c.rbx + 0x08ull);
        s8(c.rsp + 0x28ull, 0u);
        c.r8 = l64(rax);
        s64(c.rbx + 0x28ull, rax + 8ull);
        if (which == 1) {
            c.r9 = c.rcx + 0x20ull;
            s64(c.rsp + 0x20ull, kImageBase + 0x03C109E0ull);
            push64(c, 0x00882930ull);
            ac_dispatch(c, 0x0083C100ull);
        } else {
            c.r9 = c.rcx + 0x30ull;
            s64(c.rsp + 0x20ull, kImageBase + 0x047B0818ull);
            push64(c, 0x00882974ull);
            ac_dispatch(c, 0x0083BE70ull);
        }
        break;
    }
    case 3:
        s64(c.rdi, 0ull);
        break;
    default:
        break;
    }
    c.rsi = saved_rsi;
    c.rbx = l64(c.rsp + 0x48ull);
    c.rbp = l64(c.rsp + 0x50ull);
    c.rsp += 0x30ull;
    c.rdi = pop64(c);
    c.rsp += 8ull;
}

static void override_0088288C(CPUContext& c) { exec_00882830_case(c, 0); }
static void override_008828BD(CPUContext& c) { exec_00882830_case(c, 4); }
static void override_008828EE(CPUContext& c) { exec_00882830_case(c, 1); }
static void override_00882932(CPUContext& c) { exec_00882830_case(c, 5); }
static void override_00882976(CPUContext& c) { exec_00882830_case(c, 3); }
static void override_00882982(CPUContext& c) {
    c.rbx = l64(c.rsp + 0x48ull);
    c.rbp = l64(c.rsp + 0x50ull);
    c.rsp += 0x30ull;
    c.rdi = pop64(c);
    c.rsp += 8ull;
}

// postlift59: NO_PDATA tail-jump thunk PE 0x00B9BB20..0x00B9BB30
// (jumps to 0x00B9C8D0 when edx == 0 && byte [0x047F4178] != 0).
static void override_00B9BB20(CPUContext& c) {
    if ((uint32_t)c.rdx == 0u && l8(kImageBase + 0x047F4178ull) != 0u) {
        ac_dispatch(c, 0x00B9C8D0ull);
        return;
    }
    c.rsp += 8ull;
}

// postlift60: complete switch body of TypeDesc::Construct PE 0x008570D0..0x008573F8
// (tables 0x00857384 and 0x008573C4; handles all 15 unique targets cleanly).
static void exec_008570D0_case(CPUContext& c, uint32_t rva) {
    auto epilogue = [&]() {
        c.rbx = l64(c.rsp + 0x40ull);
        c.rsi = l64(c.rsp + 0x48ull);
        c.rsp += 0x20ull;
        c.rdi = pop64(c);
    };
    auto case_857230 = [&]() {
        if (c.rbx != 0ull) {
            s32(c.rbx + 0x08ull, 0u);
            s64(c.rbx, kImageBase + 0x034F4D78ull);
            s32(c.rbx + 0x20ull, 0u);
            s64(c.rbx + 0x28ull, 0ull);
            s64(c.rbx + 0x30ull, 0ull);
            s64(c.rbx + 0x38ull, 0ull);
            s32(c.rbx + 0x40ull, (l32(c.rbx + 0x40ull) & 0x40000000u) | 0x28u);
            s64(c.rbx + 0x10ull, 0ull);
            s64(c.rbx + 0x18ull, 0ull);
            s8(c.rbx + 0x24ull, 0x10u);
            s64(c.rbx + 0x48ull, 0ull);
            s64(c.rbx + 0x50ull, 0ull);
        }
    };
    switch (rva) {
    case 0x0085712Bu: s8(c.rbx, 0u); break;
    case 0x0085713Eu: s16(c.rbx, 0u); break;
    case 0x00857153u: s32(c.rbx, 0u); break;
    case 0x00857167u: s64(c.rbx, 0ull); s64(c.rbx + 8ull, 0ull); break;
    case 0x00857180u:
        c.r8 = c.rdx;
        c.rcx = c.rbx;
        c.rdx = 0ull;
        epilogue();
        ac_dispatch(c, 0x03248C00ull);
        return;
    case 0x008571BBu:
        if ((c.rdx >> 47) & 1ull) case_857230();
        else if (c.rbx != 0ull) s64(c.rbx, kImageBase + 0x047B05A0ull);
        break;
    case 0x008571E7u: {
        if ((c.rdx >> 47) & 1ull) {
            case_857230();
            break;
        }
        c.rdx = (uint64_t)l32(c.rsi);
        c.r8 = 0ull;
        c.rcx = l64(kImageBase + 0x047B0820ull);
        c.rdi = 0ull;
        push64(c, 0x00857203ull);
        ac_dispatch(c, 0x00770B10ull);
        if (c.rax != 0ull) c.rdi = l64(c.rax);
        c.r8 = c.rdi;
        c.rdx = c.rbx;
        c.rcx = 0ull;
        epilogue();
        ac_dispatch(c, 0x00859660ull);
        return;
    }
    case 0x00857227u:
        if ((c.rdx >> 47) & 1ull) case_857230();
        else s64(c.rbx, 0ull);
        break;
    case 0x00857230u:
        case_857230();
        break;
    case 0x00857286u:
        if (c.rbx != 0ull) s64(c.rbx, 0ull);
        break;
    case 0x0085728Fu:
        s64(c.rbx, 0ull);
        break;
    case 0x008572A4u:
        if (c.rbx != 0ull) { s64(c.rbx, 0ull); s32(c.rbx + 8ull, 0u); }
        break;
    case 0x008572ADu:
        s64(c.rbx, 0ull);
        s32(c.rbx + 8ull, 0u);
        break;
    case 0x008572C5u:
        if (c.rbx != 0ull) {
            s32(c.rbx + 0x0Cull, 0xC0000000u);
            s64(c.rbx, 0ull);
            s32(c.rbx + 8ull, 0u);
        }
        break;
    case 0x008572EDu: {
        const uint64_t saved_rbp = c.rbp;
        const uint64_t arr_base = c.rbx;
        const uint64_t type_ptr = c.rsi;
        const uint64_t slot30 = c.rsp + 0x30ull;
        c.rdx = arr_base;
        c.rcx = type_ptr;
        push64(c, 0x008572FDull);
        ac_dispatch(c, 0x008650A0ull);
        const uint32_t count = (uint32_t)c.rax;
        for (uint32_t i = 0u; i < count; ++i) {
            const uint64_t raw = l64(type_ptr);
            const uint64_t elem_type = ((raw >> 7) & 0x003F000000000000ull) | (raw & 0xE0408000FFFFFFFFull);
            s64(slot30, elem_type);
            c.r8 = arr_base;
            c.rcx = type_ptr;
            c.rdx = (uint64_t)i;
            push64(c, 0x00857345ull);
            ac_dispatch(c, 0x00864FA0ull);
            c.rdx = c.rax;
            c.rcx = slot30;
            push64(c, 0x00857352ull);
            ac_dispatch(c, 0x008570D0ull);
        }
        c.rbp = saved_rbp;
        break;
    }
    case 0x00857371u:
    default:
        break;
    }
    epilogue();
    c.rsp += 8ull;
}

static void override_0085712B(CPUContext& c) { exec_008570D0_case(c, 0x0085712Bu); }
static void override_0085713E(CPUContext& c) { exec_008570D0_case(c, 0x0085713Eu); }
static void override_00857153(CPUContext& c) { exec_008570D0_case(c, 0x00857153u); }
static void override_00857167(CPUContext& c) { exec_008570D0_case(c, 0x00857167u); }
static void override_00857180(CPUContext& c) { exec_008570D0_case(c, 0x00857180u); }
static void override_008571BB(CPUContext& c) { exec_008570D0_case(c, 0x008571BBu); }
static void override_008571E7(CPUContext& c) { exec_008570D0_case(c, 0x008571E7u); }
static void override_00857227(CPUContext& c) { exec_008570D0_case(c, 0x00857227u); }
static void override_00857230(CPUContext& c) { exec_008570D0_case(c, 0x00857230u); }
static void override_00857286(CPUContext& c) { exec_008570D0_case(c, 0x00857286u); }
static void override_0085728F(CPUContext& c) { exec_008570D0_case(c, 0x0085728Fu); }
static void override_008572A4(CPUContext& c) { exec_008570D0_case(c, 0x008572A4u); }
static void override_008572AD(CPUContext& c) { exec_008570D0_case(c, 0x008572ADu); }
static void override_008572C5(CPUContext& c) { exec_008570D0_case(c, 0x008572C5u); }
static void override_008572ED(CPUContext& c) { exec_008570D0_case(c, 0x008572EDu); }
static void override_00857371(CPUContext& c) { exec_008570D0_case(c, 0x00857371u); }

// postlift61: complete chained factory switch body PE 0x00AC60B2..0x00AC646E
// (parent 0x00AC5FB0, table 0x00AC6470 -> 12 targets).
static void exec_00AC5FB0_alloc(CPUContext& c, uint32_t sz, uint32_t ctor_rva) {
    c.r8 = l64(kImageBase + 0x047F3B80ull);
    c.rdx = 8ull;
    c.rcx = (uint64_t)sz;
    push64(c, 0x00AC60DCull);
    ac_dispatch(c, 0x00897A90ull);
    c.r8 = c.rax;
    c.rdx = 8ull;
    c.rcx = (uint64_t)sz;
    push64(c, 0x00AC60EEull);
    ac_dispatch(c, 0x00840310ull);
    if (c.rax != 0ull) {
        c.rdx = c.rsi;
        c.rcx = c.rax;
        push64(c, 0x00AC60FEull);
        ac_dispatch(c, (uint64_t)ctor_rva);
        c.rdi = c.rax;
    }
    c.rax = c.rdi;
    c.rbp = l64(c.rsp + 0x38ull);
    c.rsi = l64(c.rsp + 0x40ull);
    c.rsp += 0x20ull;
    c.rdi = pop64(c);
    c.rsp += 8ull;
}

static void override_00AC60B2(CPUContext& c) {
    if (c.rbp != 0ull && ((l16(c.rbp + 0x184ull) >> 11) & 1u))
        exec_00AC5FB0_alloc(c, 0x168u, 0x00AAFE70u);
    else
        exec_00AC5FB0_alloc(c, 0x160u, 0x00AAFC10u);
}
static void override_00AC615F(CPUContext& c) { exec_00AC5FB0_alloc(c, 0x1F0u, 0x00AAF910u); }
static void override_00AC61AE(CPUContext& c) { exec_00AC5FB0_alloc(c, 0x0D8u, 0x00AB3D60u); }
static void override_00AC61FD(CPUContext& c) { exec_00AC5FB0_alloc(c, 0x020u, 0x00AB4D10u); }
static void override_00AC6248(CPUContext& c) { exec_00AC5FB0_alloc(c, 0x048u, 0x00AB4120u); }
static void override_00AC6293(CPUContext& c) { exec_00AC5FB0_alloc(c, 0x068u, 0x00B0F760u); }
static void override_00AC62DE(CPUContext& c) { exec_00AC5FB0_alloc(c, 0x2A8u, 0x00B11A80u); }
static void override_00AC632D(CPUContext& c) { exec_00AC5FB0_alloc(c, 0x040u, 0x00B11580u); }
static void override_00AC6378(CPUContext& c) { exec_00AC5FB0_alloc(c, 0x068u, 0x00AB4090u); }
static void override_00AC63C3(CPUContext& c) { exec_00AC5FB0_alloc(c, 0x110u, 0x00B0EBE0u); }
static void override_00AC6412(CPUContext& c) { exec_00AC5FB0_alloc(c, 0x080u, 0x00AB29B0u); }
static void override_00AC645D(CPUContext& c) {
    c.rbp = l64(c.rsp + 0x38ull);
    c.rax = 0ull;
    c.rsi = l64(c.rsp + 0x40ull);
    c.rsp += 0x20ull;
    c.rdi = pop64(c);
    c.rsp += 8ull;
}

// postlift84: chained switch continuation PE 0x00AC6082..0x00AC60B1
// (parent 0x00AC5FB0, reuses override_00AC60B2..override_00AC645D & table 0x00AC6470).
static void override_00AC6082(CPUContext& c) {
    const uint32_t tag = (uint32_t)c.rax;
    uint64_t obj = 0ull;
    if (tag == 0xB8B08A89u || tag == 0xC15B678Fu || tag == 0xC3457872u) {
        obj = l64(c.rsi + 0xA0ull);
    } else if (tag == 0xD737325Au) {
        obj = l64(c.rsi + 0xC0ull);
    } else {
        override_00AC645D(c);
        return;
    }
    if (obj == 0ull) {
        override_00AC645D(c);
        return;
    }
    c.rcx = obj;
    const uint64_t vtbl = l64(obj);
    c.rax = vtbl;
    push64(c, 0x00AC6029ull);
    ac_dispatch(c, l64(vtbl + 0xF8ull));
    const uint32_t idx = (uint32_t)c.rax;
    static constexpr uint32_t kJt[13] = {
        0x00AC60B2u, 0x00AC615Fu, 0x00AC61AEu, 0x00AC61FDu,
        0x00AC6248u, 0x00AC645Du, 0x00AC6293u, 0x00AC645Du,
        0x00AC632Du, 0x00AC6378u, 0x00AC62DEu, 0x00AC63C3u,
        0x00AC6412u
    };
    if (idx > 12u) {
        override_00AC645D(c);
        return;
    }
    ac_dispatch(c, (uint64_t)kJt[idx]);
}

// postlift64: NO_PDATA lock-free 48-bit tagged freelist push PE 0x01036DD0..0x01036E21.
static void override_01036DD0(CPUContext& c) {
    auto* head = reinterpret_cast<uint64_t*>(xlate(c.rcx));
    const uint64_t node_va = c.rdx;
    uint64_t expected = __atomic_load_n(head, __ATOMIC_ACQUIRE);
    for (;;) {
        const uint16_t ver = (uint16_t)((expected >> 48) + 1u);
        s64(node_va, expected & 0x0000FFFFFFFFFFFFull);
        const uint64_t desired = ((uint64_t)ver << 48) | (node_va & 0x0000FFFFFFFFFFFFull);
        if (__atomic_compare_exchange_n(head, &expected, desired, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            break;
        }
    }
    c.rax = expected;
    c.rsp += 8ull;
}

// postlift67: faithful NO_PDATA dlmalloc insert_small_chunk PE 0x00637670..0x006376D6
// (avoids thunk_dispatch depth-8 cap when nested inside JudyLIns -> free -> dlmalloc).
static void override_00637670(CPUContext& c) {
    const uint64_t mstate = c.rcx;
    const uint64_t p = c.rdx;
    const uint64_t idx = c.r8 >> 3;
    const uint32_t smallmap = l32(mstate);
    const uint64_t b = mstate + (idx * 2ull + 8ull) * 8ull;
    const uint32_t bit = 1u << (idx & 31ull);
    uint64_t f = b;
    if ((smallmap & bit) == 0u) {
        s32(mstate, smallmap | bit);
    } else {
        f = l64(b + 0x10ull);
        if (f < l64(mstate + 0x18ull)) {
            log_info("637670-corrupt", f, l64(mstate + 0x18ull));
            __builtin_trap();
        }
    }
    s64(b + 0x10ull, p);
    s64(f + 0x18ull, p);
    s64(p + 0x10ull, f);
    s64(p + 0x18ull, b);
    c.rax = b;
    c.r9 = f;
    c.rsp += 8ull;
}

// postlift68: faithful NO_PDATA dlmalloc unlink_large_chunk, unlink_chunk, insert_large_chunk
// (PE 0x00639810, 0x006397B0, 0x00637510) to avoid thunk-depth 8 inside nested allocator calls.
static void override_00639810(CPUContext& c) {
    const uint64_t mstate = c.rcx;
    const uint64_t x = c.rdx;
    const uint64_t xp = l64(x + 0x30ull);
    const uint64_t least = l64(mstate + 0x18ull);
    uint64_t r = l64(x + 0x18ull);
    if (r != x) {
        const uint64_t f = l64(x + 0x10ull);
        if (f < least) { log_info("639810-corrupt-f", f, least); __builtin_trap(); }
        s64(f + 0x18ull, r);
        s64(r + 0x10ull, f);
    } else {
        uint64_t rp = x + 0x28ull;
        r = l64(rp);
        if (r == 0ull) { rp = x + 0x20ull; r = l64(rp); }
        if (r != 0ull) {
            for (;;) {
                uint64_t cp = r + 0x28ull;
                uint64_t ch = l64(cp);
                if (ch == 0ull) { cp = r + 0x20ull; ch = l64(cp); }
                if (ch == 0ull) break;
                rp = cp;
                r = ch;
            }
            if (rp < least) { log_info("639810-corrupt-rp", rp, least); __builtin_trap(); }
            s64(rp, 0ull);
        }
    }
    if (xp != 0ull) {
        const uint32_t idx = l32(x + 0x38ull);
        const uint64_t h = mstate + 0x250ull + (uint64_t)idx * 8ull;
        if (x == l64(h)) {
            s64(h, r);
            if (r == 0ull) {
                s32(mstate + 4ull, l32(mstate + 4ull) & ~(1u << (idx & 31u)));
                c.rsp += 8ull;
                return;
            }
        } else {
            if (xp < least) { log_info("639810-corrupt-xp", xp, least); __builtin_trap(); }
            if (l64(xp + 0x20ull) == x) s64(xp + 0x20ull, r);
            else s64(xp + 0x28ull, r);
            if (r == 0ull) { c.rsp += 8ull; return; }
        }
        if (r < least) { log_info("639810-corrupt-r", r, least); __builtin_trap(); }
        s64(r + 0x30ull, xp);
        const uint64_t c0 = l64(x + 0x20ull);
        if (c0 != 0ull) {
            if (c0 < least) { log_info("639810-corrupt-c0", c0, least); __builtin_trap(); }
            s64(r + 0x20ull, c0);
            s64(c0 + 0x30ull, r);
        }
        const uint64_t c1 = l64(x + 0x28ull);
        if (c1 != 0ull) {
            if (c1 < least) { log_info("639810-corrupt-c1", c1, least); __builtin_trap(); }
            s64(r + 0x28ull, c1);
            s64(c1 + 0x30ull, r);
        }
    }
    c.rsp += 8ull;
}

static void override_006397B0(CPUContext& c) {
    const uint64_t idx = c.r8 >> 3;
    if (idx >= 0x20ull) {
        override_00639810(c);
        return;
    }
    const uint64_t mstate = c.rcx;
    const uint64_t p = c.rdx;
    const uint64_t f = l64(p + 0x10ull);
    const uint64_t b = l64(p + 0x18ull);
    if (f == b) {
        s32(mstate, l32(mstate) & ~(1u << (idx & 31u)));
    } else {
        const uint64_t head = mstate + (idx * 2ull + 8ull) * 8ull;
        const uint64_t least = l64(mstate + 0x18ull);
        if ((f != head && f < least) || (b != head && b < least)) {
            log_info("6397b0-corrupt", f, b);
            __builtin_trap();
        }
        s64(f + 0x18ull, b);
        s64(b + 0x10ull, f);
    }
    c.rsp += 8ull;
}

static void override_00637510(CPUContext& c) {
    const uint64_t mstate = c.rcx;
    const uint64_t x = c.rdx;
    const uint64_t s = c.r8;
    const uint64_t tshift_in = s >> 8;
    uint32_t idx = 0u;
    if (tshift_in != 0ull) {
        if (tshift_in > 0xFFFFull) {
            idx = 31u;
        } else {
            const uint32_t k = 31u - (uint32_t)__builtin_clz((uint32_t)tshift_in);
            idx = (k << 1) + (uint32_t)((s >> (k + 7u)) & 1ull);
        }
    }
    s32(x + 0x38ull, idx);
    s64(x + 0x28ull, 0ull);
    s64(x + 0x20ull, 0ull);
    const uint64_t h = mstate + ((uint64_t)idx + 0x4Aull) * 8ull;
    const uint32_t treemap = l32(mstate + 4ull);
    const uint32_t bit = 1u << (idx & 31u);
    if ((treemap & bit) == 0u) {
        s32(mstate + 4ull, treemap | bit);
        s64(h, x);
        s64(x + 0x30ull, h);
        s64(x + 0x18ull, x);
        s64(x + 0x10ull, x);
        c.rsp += 8ull;
        return;
    }
    uint64_t t = l64(h);
    const uint32_t sh = (idx == 31u) ? 0u : (63u - ((idx >> 1) + 6u));
    uint64_t k = s << sh;
    const uint64_t least = l64(mstate + 0x18ull);
    for (;;) {
        if ((l64(t + 8ull) & ~3ull) == s) {
            const uint64_t f = l64(t + 0x10ull);
            if (t < least || f < least) { log_info("637510-corrupt-eq", t, f); __builtin_trap(); }
            s64(f + 0x18ull, x);
            s64(t + 0x10ull, x);
            s64(x + 0x10ull, f);
            s64(x + 0x18ull, t);
            s64(x + 0x30ull, 0ull);
            c.rsp += 8ull;
            return;
        }
        const uint64_t off = (4ull + (k >> 63)) * 8ull;
        k <<= 1;
        const uint64_t cp = t + off;
        const uint64_t ch = l64(cp);
        if (ch == 0ull) {
            if (cp < least) { log_info("637510-corrupt-cp", cp, least); __builtin_trap(); }
            s64(cp, x);
            s64(x + 0x30ull, t);
            s64(x + 0x18ull, x);
            s64(x + 0x10ull, x);
            c.rsp += 8ull;
            return;
        }
        t = ch;
    }
}

static void hk_finish_array_helper(CPUContext& c, uint64_t stride,
                                   uint64_t callee, uint64_t ret_rva) {
    const int32_t count = (int32_t)(c.r8 & 0xFFFFFFFFull);
    if (count <= 0) {
        c.rsp += 8ull;
        return;
    }
    const uint64_t sv_rbx = c.rbx, sv_rsi = c.rsi, sv_rdi = c.rdi;
    const uint64_t orig_rsp = c.rsp;
    uint64_t ptr = c.rcx;
    const uint8_t flag =
        *reinterpret_cast<const uint8_t*>(xlate(orig_rsp + 0x18ull));
    c.rsp -= 0x28ull;
    for (int32_t i = 0; i < count; ++i) {
        if (ptr != 0ull) {
            c.rcx = ptr;
            c.rdx = flag;
            push64(c, ret_rva);
            ac_dispatch(c, callee);
        }
        ptr += stride;
    }
    c.rsp += 0x28ull;
    c.rbx = sv_rbx;
    c.rsi = sv_rsi;
    c.rdi = sv_rdi;
    c.rsp += 8ull;
}

// postlift72: shrink-wrapped NO_PDATA prefixes (test r8d, r8d; jle ret) sitting
// 5 bytes before their chained .pdata entries (0x02F50895, 0x02D715F5, 0x02F31F05).
static void override_02F50890(CPUContext& c) {
    hk_finish_array_helper(c, 0x70ull, 0x02F493A0ull, 0x02F508BFull);
}
static void override_02D715F0(CPUContext& c) {
    hk_finish_array_helper(c, 0x28ull, 0x02D685A0ull, 0x02D7161Full);
}
static void override_02F31F00(CPUContext& c) {
    hk_finish_array_helper(c, 0x80ull, 0x02F32320ull, 0x02F31F2Full);
}

// postlift73: chained switch-table targets of PE 0x0065A550 (table at 0x0065AA28,
// byte map at 0x0065AA44, shared epilogue at 0x0065A9F8..0x0065AA25).
static uint64_t resolve_0065A550_ptr(uint64_t rdi) {
    if (l8(rdi + 9ull) == 0u) return 0ull;
    return ((l8(rdi + 0xAull) & 0x10u) != 0u) ? rdi : l64(rdi);
}

static void tail_0065AA18(CPUContext& c) {
    c.rax = (c.rax & ~0xFFull) | 1ull;
    c.rsp += 0xE0ull;
    c.r12 = pop64(c);
    c.rdi = pop64(c);
    c.rbp = pop64(c);
    c.rsp += 8ull;
}

static void epilogue_0065A9F8(CPUContext& c) {
    c.r14 = l64(c.rsp + 0xD8ull);
    c.rbx = l64(c.rsp + 0x108ull);
    c.r15 = l64(c.rsp + 0xD0ull);
    c.rsi = l64(c.rsp + 0x110ull);
    tail_0065AA18(c);
}

// postlift74: quarantined tail epilogue 0x0065AA18 (+ embedded switch table 0x0065AA28)
// and sibling 0x0065AA10 (restores rsi only before falling through to 0x0065AA18).
// postlift83: the 4 identical 13-byte NO_PDATA shrink-wrapped listener guards
// (test edx, 0xFFFFFFFD; je rel32; ret) sitting outside .pdata before valid targets.
static void guard_edx_mask_tail(CPUContext& c, uint32_t mask, uint64_t target) {
    if (((uint32_t)(c.rdx & 0xFFFFFFFFull) & mask) == 0u) {
        ac_dispatch(c, target);
        return;
    }
    c.rsp += 8ull;
}
static void override_00DB88E0(CPUContext& c) { guard_edx_mask_tail(c, 0xFFFFFFFDu, 0x00DBD750ull); }
static void override_00DD0F90(CPUContext& c) { guard_edx_mask_tail(c, 0xFFFFFFFDu, 0x00DD25B0ull); }
static void override_013BF6B0(CPUContext& c) { guard_edx_mask_tail(c, 0xFFFFFFFDu, 0x013C89B0ull); }
static void override_020BF000(CPUContext& c) { guard_edx_mask_tail(c, 0xFFFFFFFDu, 0x020C2F60ull); }

// postlift82: the 3 identical 9-byte NO_PDATA shrink-wrapped guards
// (test edx, edx; je rel32; ret) sitting outside .pdata before valid targets.
static void guard_edx_zero_tail(CPUContext& c, uint64_t target) {
    if ((c.rdx & 0xFFFFFFFFull) == 0ull) {
        ac_dispatch(c, target);
        return;
    }
    c.rsp += 8ull;
}
static void override_009C43C0(CPUContext& c) { guard_edx_zero_tail(c, 0x01388CB0ull); }
static void override_01025720(CPUContext& c) { guard_edx_zero_tail(c, 0x01024FD0ull); }
static void override_025002F0(CPUContext& c) { guard_edx_zero_tail(c, 0x02500300ull); }

// postlift81: quarantined epilogues in PE 0x00E10000..0x00E75000
// (each sits immediately before an embedded switch table).
static void override_00E1B0C5(CPUContext& c) {
    c.rsp += 0xE0ull;
    c.rbx = pop64(c);
    c.rsp += 8ull;
}

static void override_00E32EF7(CPUContext& c) {
    const uint32_t v = l32(c.rdi + 8ull);
    c.rax = (c.rax & ~0xFFull) | (uint64_t)(v >= 0x20000u ? 1u : 0u);
    c.rsp += 0x50ull;
    c.r15 = pop64(c);
    c.rdi = pop64(c);
    c.rsi = pop64(c);
    c.rbp = pop64(c);
    c.rbx = pop64(c);
    c.rsp += 8ull;
}

static void override_00E45E83(CPUContext& c) {
    c.rsp += 0xE0ull;
    c.r15 = pop64(c);
    c.r14 = pop64(c);
    c.r12 = pop64(c);
    c.rdi = pop64(c);
    c.rsi = pop64(c);
    c.rbx = pop64(c);
    c.rbp = pop64(c);
    c.rsp += 8ull;
}

// postlift85: quarantined pure epilogues preceding embedded jump tables
// PE 0x02CA62EF (parent 0x02CA61C0) and sibling 0x02C705C0.
static void override_02CA62EF(CPUContext& c) {
    c.rsp += 0x20ull;
    c.rbx = pop64(c);
    c.rsp += 8ull;
}

static void override_02C705C0(CPUContext& c) {
    c.rsp += 0x30ull;
    c.rbx = pop64(c);
    c.rsp += 8ull;
}

// postlift86: quarantined epilogue preceding jump table PE 0x005D1052..0x005D106D.
static void override_005D1052(CPUContext& c) {
    s64(l64(c.rsp + 0x40ull), c.r11);
    s64(l64(c.rsp + 0x50ull), c.r10);
    c.rax = (uint64_t)(uint32_t)c.rbx;
    c.rsp += 0x20ull;
    c.r13 = pop64(c);
    c.r12 = pop64(c);
    c.rbx = pop64(c);
    c.rsp += 8ull;
}

// postlift88: quarantined pure epilogue preceding jump table PE 0x00DB0655..0x00DB0660.
static void override_00DB0655(CPUContext& c) {
    c.rax = 0ull;
    s64(c.rbx + 8ull, 0ull);
    c.rsp += 0x20ull;
    c.rbx = pop64(c);
    c.rsp += 8ull;
}

// postlift104: mid-chunk switch cases 3 & 8 of sub_01594F50 (table 0x01595F64,
// chained chunk [0x01595129, 0x01595F90)).
static void epilogue_01594F50(CPUContext& c, uint64_t entry_rsp) {
    c.rsp = entry_rsp;
    c.rdi = l64(c.rsp + 0x248ull);
    c.rsp += 0x250ull;
    c.rsi = pop64(c);
    c.rbx = pop64(c);
    c.rbp = pop64(c);
    c.rsp += 8ull;
}

static void override_0159516A(CPUContext& c) {
    const uint64_t entry_rsp = c.rsp;
    const uint64_t rsi = c.rsi;
    const uint64_t rbp = c.rbp;
    const uint64_t rbx = l64(c.rbx + 8ull);
    const uint64_t sentinel = kImageBase + 0x047B05A0ull;
    s64(rbp - 0x10ull, rbx);
    if (rbx != sentinel) {
        __atomic_fetch_add(reinterpret_cast<uint64_t*>(xlate(rbx + 8ull)),
                           0x100000000ull, __ATOMIC_SEQ_CST);
    }
    c.rcx = rsi + 0xACull;
    c.rdx = rbp - 0x10ull;
    push64(c, 0x0159519Eull); ac_dispatch(c, 0x027068B0ull);
    c.rcx = rbx;
    push64(c, 0x015951A6ull); ac_dispatch(c, 0x0081F430ull);
    epilogue_01594F50(c, entry_rsp);
}

static void override_01595746(CPUContext& c) {
    const uint64_t entry_rsp = c.rsp;
    const uint64_t rbx = c.rbx;
    const uint64_t rsi = c.rsi;
    const uint64_t rbp = c.rbp;
    const uint64_t sentinel = kImageBase + 0x047B05A0ull;
    if (l64(rbx + 8ull) == sentinel) {
        c.rcx = rbx + 8ull;
        c.rdx = rbx + 0x10ull;
        push64(c, 0x01595760ull); ac_dispatch(c, 0x0084ED50ull);
    }
    uint8_t flag = 0u;
    if (l64(0x04B9C670ull) != 0ull) {
        push64(c, 0x0159576Full); ac_dispatch(c, 0x01366360ull);
        if (l8(c.rax + 0x220ull) != 0u) flag = 1u;
    }
    s8(rbp + 0x170ull, flag);
    c.rcx = l64(0x04BA7748ull);
    c.rdx = l64(l64(rbx + 8ull) + 0x10ull);
    push64(c, 0x0159579Dull); ac_dispatch(c, 0x014EF560ull);
    const uint8_t in_audio = (uint8_t)c.rax;
    if (in_audio == 0u && flag == 0u) {
        if (l8(rbx + 0x33ull) == 0u) {
            s8(rbx + 0x33ull, 1u);
            uint64_t o = l64(0x047AA770ull);
            c.rcx = o; c.rdx = 2ull;
            push64(c, 0x015957C7ull); ac_dispatch(c, l64(l64(o) + 0x60ull));
            c.rcx = l64(0x04BA7748ull);
            c.rdx = l64(l64(rbx + 8ull) + 0x10ull);
            push64(c, 0x015957DBull); ac_dispatch(c, 0x014F3710ull);
            c.rcx = l64(0x04BA7748ull);
            c.rdx = l64(l64(rbx + 8ull) + 0x10ull);
            push64(c, 0x015957EFull); ac_dispatch(c, 0x014FB040ull);
            c.rcx = l64(0x047AA770ull); c.rdx = 1ull;
            push64(c, 0x015957FDull); ac_dispatch(c, 0x00836970ull);
            c.rcx = l64(0x04BA7720ull);
            push64(c, 0x01595809ull); ac_dispatch(c, 0x014F1100ull);
        }
        c.rcx = rsi; c.rdx = rbx;
        push64(c, 0x01595814ull); ac_dispatch(c, 0x0158F240ull);
        epilogue_01594F50(c, entry_rsp);
        return;
    }
    if (l8(rbx + 0x33ull) != 0u) s8(rbx + 0x33ull, 0u);
    if (flag != 0u) {
        uint64_t o = l64(0x04BA7720ull);
        c.rcx = o;
        push64(c, 0x01595837ull); ac_dispatch(c, l64(l64(o) + 0xF0ull));
        s8(0x04BAF241ull, 0u);
        epilogue_01594F50(c, entry_rsp);
        return;
    }
    {
        uint64_t o = l64(0x047AA770ull);
        c.rcx = o; c.rdx = 0ull;
        push64(c, 0x01595852ull); ac_dispatch(c, l64(l64(o) + 0x60ull));
    }
    if (l8(rbx + 0x34ull) != 0u && (int32_t)l32(0x0481277Cull) > 0) {
        c.rcx = rsi; c.rdx = rbx;
        push64(c, 0x01595814ull); ac_dispatch(c, 0x0158F240ull);
        epilogue_01594F50(c, entry_rsp);
        return;
    }
    push64(c, 0x01595867ull); ac_dispatch(c, 0x014EA090ull);
    c.rcx = c.rax;
    push64(c, 0x0159586Full); ac_dispatch(c, 0x014F0280ull);
    push64(c, 0x01595874ull); ac_dispatch(c, 0x0159CD10ull);
    c.rcx = l64(l64(rbx + 8ull) + 0x10ull);
    push64(c, 0x01595881ull); ac_dispatch(c, 0x01386A60ull);
    const uint32_t id = (uint32_t)c.rax;
    c.rcx = 0x28ull; c.rdx = 8ull; c.r8 = l64(0x047F3B80ull);
    push64(c, 0x0159589Bull); ac_dispatch(c, 0x00897A90ull);
    c.rcx = 0x28ull; c.rdx = 8ull; c.r8 = c.rax;
    push64(c, 0x015958ABull); ac_dispatch(c, 0x00840310ull);
    const uint64_t node = c.rax;
    if (node != 0ull) {
        s64(node + 8ull, sentinel);
        s64(node + 0x20ull, sentinel);
    }
    s32(node, id);
    push64(c, 0x015958CCull); ac_dispatch(c, 0x00898B00ull);
    s32(node + 4ull, (uint32_t)c.rax);
    c.rcx = node + 8ull; c.rdx = rbx + 0x18ull;
    push64(c, 0x015958DCull); ac_dispatch(c, 0x00915AB0ull);
    s64(node + 0x10ull, l64(rbx + 0x28ull));
    s8(node + 0x18ull, 1u);
    s8(node + 0x19ull, l8(rbx + 0x31ull));
    s8(node + 0x1Aull, l8(rbx + 0x32ull));
    c.rcx = node + 0x20ull; c.rdx = rbx + 8ull;
    push64(c, 0x01595903ull); ac_dispatch(c, 0x0084ED50ull);
    c.rcx = kImageBase + 0x015929A0ull; c.rdx = node; c.r8 = 9ull;
    push64(c, 0x01595918ull); ac_dispatch(c, 0x00851470ull);
    epilogue_01594F50(c, entry_rsp);
}

// postlift153: mid-chunk switch case 5 of sub_01594F50 (table 0x01595F64).
static void override_01595A1E(CPUContext& c) {
    const uint64_t entry_rsp = c.rsp;
    const uint64_t orig_rbx = c.rbx;
    const uint64_t rsi = c.rsi;
    const uint64_t rbp = c.rbp;
    const uint64_t sentinel = kImageBase + 0x047B05A0ull;
    const uint64_t rbx_p8 = orig_rbx + 8ull;
    const uint64_t slot_b8 = rsi + 0xB8ull;
    if (l64(slot_b8) == l64(rbx_p8)) {
        epilogue_01594F50(c, entry_rsp);
        return;
    }
    c.rcx = rsi + 0x128ull;
    push64(c, 0x01595A4Aull); ac_dispatch(c, 0x0081B920ull);
    const uint64_t old_b8 = l64(slot_b8);
    if (old_b8 != sentinel) {
        __atomic_fetch_add(reinterpret_cast<uint64_t*>(xlate(old_b8 + 8ull)), 1ull, __ATOMIC_SEQ_CST);
    }
    c.rcx = slot_b8; c.rdx = rbx_p8;
    push64(c, 0x01595A79ull); ac_dispatch(c, 0x0084ED50ull);
    const uint64_t new_b8 = l64(slot_b8);
    const int64_t nm = (int64_t)(l64(new_b8 + 8ull) << 32) >> 63;
    s64(rsi + 0xC0ull, (uint64_t)nm & l64(new_b8));
    if (l8(orig_rbx + 0x30ull) != 0u) {
        const uint32_t acnt = l32(rsi + 0xA8ull) >> 17;
        for (uint32_t i = 0; i < acnt; ++i) {
            const uint64_t item = l64(l64(rsi + 0xA0ull) + (uint64_t)i * 8ull);
            s64(rbp + 0x188ull, item);
            if (item != sentinel) {
                __atomic_fetch_add(reinterpret_cast<uint64_t*>(xlate(item + 8ull)), 1ull, __ATOMIC_SEQ_CST);
            }
            const uint64_t it2 = l64(l64(rsi + 0xA0ull) + (uint64_t)i * 8ull);
            const int64_t im = (int64_t)(l64(it2 + 8ull) << 32) >> 63;
            const uint64_t ptr = (uint64_t)im & l64(it2);
            bool skip = (ptr == 0ull || l64(rbx_p8) == item);
            if (!skip) {
                const uint32_t bcnt = l32(rsi + 0xB4ull) >> 17;
                const uint64_t bvec = l64(rsi + 0xACull);
                for (uint32_t j = 0; j < bcnt; ++j) {
                    if (l64(bvec + (uint64_t)j * 8ull) == item) { skip = true; break; }
                }
            }
            if (!skip) {
                c.rcx = rsi; c.rdx = rbp + 0x188ull;
                push64(c, 0x01595B81ull); ac_dispatch(c, 0x015B7DC0ull);
                c.rcx = ptr;
                push64(c, 0x01595B8Aull); ac_dispatch(c, 0x01376FC0ull);
                s32(rbp + 0xC8ull, 0xAu);
                s64(rbp + 0xD0ull, item);
                if (item != sentinel) {
                    __atomic_fetch_add(reinterpret_cast<uint64_t*>(xlate(item + 8ull)), 1ull, __ATOMIC_SEQ_CST);
                }
                s64(rbp + 0xD8ull, sentinel);
                s64(rbp + 0xE0ull, sentinel);
                s8(rsi + 0x2349ull, (uint8_t)(l8(rsi + 0x2349ull) + 1u));
                s32(rbp + 0xE8ull, 0u);
                s32(rbp + 0xECull, 4u);
                s64(rbp + 0xF0ull, 0ull);
                s32(rbp + 0xF8ull, 1u);
                s8(rbp + 0xFCull, 0u);
                ac_rdtsc(c); const uint64_t t0 = (c.rdx << 32) | (uint32_t)c.eax;
                c.rcx = rsi;
                push64(c, 0x01595BFCull); ac_dispatch(c, 0x005D45B0ull);
                ac_rdtsc(c); const uint64_t t1 = (c.rdx << 32) | (uint32_t)c.eax;
                c.rcx = 0x03BEF1A8ull; c.rdx = t0; c.r8 = t1;
                push64(c, 0x01595C17ull); ac_dispatch(c, 0x00D59590ull);
                const int32_t cnt = (int32_t)l32(rsi + 0x30ull);
                const int32_t cap = (int32_t)l32(rsi + 0x3Cull);
                if (cap > cnt) {
                    const int64_t idx = (int64_t)(int32_t)l32(rsi + 0x34ull);
                    const uint64_t dst = l64(rsi + 0x28ull) + (uint64_t)(idx * 0x38);
                    if (dst != 0ull) {
                        c.rcx = dst; c.rdx = rbp + 0xC8ull;
                        push64(c, 0x01595C39ull); ac_dispatch(c, 0x01589DE0ull);
                    }
                    const int32_t widx = (int32_t)l32(rsi + 0x34ull) + 1;
                    s32(rsi + 0x30ull, (uint32_t)(cnt + 1));
                    s32(rsi + 0x34ull, (uint32_t)(widx % cap));
                }
                __atomic_fetch_add(reinterpret_cast<uint32_t*>(xlate(rsi + 0x4Cull)), 1u, __ATOMIC_SEQ_CST);
                c.rcx = rsi;
                push64(c, 0x01595C54ull); ac_dispatch(c, 0x005D7E80ull);
                c.rcx = sentinel;
                push64(c, 0x01595C5Cull); ac_dispatch(c, 0x0081F430ull);
                c.rcx = sentinel;
                push64(c, 0x01595C64ull); ac_dispatch(c, 0x0081F430ull);
                c.rcx = l64(rbp + 0x188ull);
                push64(c, 0x01595C73ull); ac_dispatch(c, 0x00801F60ull);
            }
            c.rcx = l64(rbp + 0x188ull);
            push64(c, 0x01595C7Bull); ac_dispatch(c, 0x00801F60ull);
        }
    }
    if (l64(rsi + 0xC0ull) != 0ull) {
        const uint32_t acnt = l32(rsi + 0xA8ull) >> 17;
        const uint64_t avec = l64(rsi + 0xA0ull);
        const uint64_t cur = l64(slot_b8);
        bool present = false;
        for (uint32_t i = 0; i < acnt; ++i) {
            if (l64(avec + (uint64_t)i * 8ull) == cur) { present = true; break; }
        }
        if (!present) {
            c.rcx = rsi; c.rdx = slot_b8;
            push64(c, 0x01595D14ull); ac_dispatch(c, 0x015AED40ull);
            c.rcx = l64(rsi + 0xC0ull);
            push64(c, 0x01595D20ull); ac_dispatch(c, 0x01373A90ull);
        }
    }
    const uint64_t r9 = l64(kImageBase + 0x048F6C80ull);
    if (r9 != 0ull) {
        const uint32_t n = l32(r9 + 0x20ull) >> 17;
        for (uint32_t i = 0; i < n; ++i) {
            const uint64_t obj = l64(l64(r9 + 0x18ull) + (uint64_t)i * 8ull);
            const uint64_t f258 = l64(obj + 0x258ull);
            if (f258 == sentinel || old_b8 == f258) {
                const uint64_t d = l64(slot_b8);
                s64(entry_rsp + 0x38ull, d);
                if (d != sentinel) {
                    __atomic_fetch_add(reinterpret_cast<uint64_t*>(xlate(d + 8ull)), 0x100000000ull, __ATOMIC_SEQ_CST);
                }
                c.rcx = l64(l64(r9 + 0x18ull) + (uint64_t)i * 8ull);
                c.rdx = entry_rsp + 0x38ull;
                push64(c, 0x01595DA8ull); ac_dispatch(c, 0x00A50A10ull);
                c.rcx = l64(entry_rsp + 0x38ull);
                push64(c, 0x01595DB2ull); ac_dispatch(c, 0x0081F430ull);
            }
        }
    }
    c.rcx = old_b8;
    push64(c, 0x01595DEBull); ac_dispatch(c, 0x00801F60ull);
    const uint64_t d2 = l64(rbx_p8);
    const int64_t m2 = (int64_t)(l64(d2 + 8ull) << 32) >> 63;
    const uint64_t p2 = (uint64_t)m2 & l64(d2);
    if (p2 != 0ull) {
        c.rcx = p2;
        push64(c, 0x01595E18ull); ac_dispatch(c, 0x01372E20ull);
    }
    c.rcx = rsi + 0xC8ull;
    push64(c, 0x01595E24ull); ac_dispatch(c, 0x0081B920ull);
    s8(0x04BAF241ull, 0u);
    epilogue_01594F50(c, entry_rsp);
}

// postlift148: mid-chunk switch cases 0, 1, 10 of sub_01594F50 (table 0x01595F64).
static void override_01594FB7(CPUContext& c) {
    const uint64_t entry_rsp = c.rsp;
    const uint64_t rbx = c.rbx;
    const uint64_t rsi = c.rsi;
    const uint64_t rax = l64(rbx + 8ull);
    const int64_t mask = (int64_t)(l64(rax + 8ull) << 32) >> 63;
    c.rcx = (uint64_t)mask & l64(rax);
    push64(c, 0x01594FCFull); ac_dispatch(c, 0x01373A90ull);
    c.rcx = rsi; c.rdx = rbx + 8ull;
    push64(c, 0x01594FDBull); ac_dispatch(c, 0x015AED40ull);
    epilogue_01594F50(c, entry_rsp);
}

static void override_01594FE0(CPUContext& c) {
    const uint64_t entry_rsp = c.rsp;
    const uint64_t rsi = c.rsi;
    const uint64_t rbp = c.rbp;
    const uint64_t rbx_slot = c.rbx + 8ull;
    const uint64_t sentinel = kImageBase + 0x047B05A0ull;
    s64(rbp + 0x170ull, rbx_slot);
    const uint64_t p = l64(rbx_slot);
    s8(rsi + 0x2349ull, (uint8_t)(l8(rsi + 0x2349ull) + 1u));
    const int64_t mask = (int64_t)(l64(p + 8ull) << 32) >> 63;
    c.rcx = (uint64_t)mask & l64(p);
    push64(c, 0x0159500Cull); ac_dispatch(c, 0x01376FC0ull);
    const uint64_t obj = l64(rbx_slot);
    s32(rbp + 0x20ull, 0xAu);
    s64(rbp + 0x28ull, obj);
    if (obj != sentinel) {
        __atomic_fetch_add(reinterpret_cast<uint64_t*>(xlate(obj + 8ull)), 1ull, __ATOMIC_SEQ_CST);
    }
    s64(rbp + 0x30ull, sentinel);
    s64(rbp + 0x38ull, sentinel);
    s32(rbp + 0x40ull, 0u);
    s32(rbp + 0x44ull, 4u);
    s64(rbp + 0x48ull, 0ull);
    s32(rbp + 0x50ull, 1u);
    s8(rbp + 0x54ull, 0u);
    ac_rdtsc(c); const uint64_t t0 = (c.rdx << 32) | (uint32_t)c.eax;
    c.rcx = rsi;
    push64(c, 0x01595067ull); ac_dispatch(c, 0x005D45B0ull);
    ac_rdtsc(c); const uint64_t t1 = (c.rdx << 32) | (uint32_t)c.eax;
    c.rcx = 0x03BEF1A8ull; c.rdx = t0; c.r8 = t1;
    push64(c, 0x01595082ull); ac_dispatch(c, 0x00D59590ull);
    const int32_t cnt = (int32_t)l32(rsi + 0x30ull);
    const int32_t cap = (int32_t)l32(rsi + 0x3Cull);
    if (cap > cnt) {
        const int64_t idx = (int64_t)(int32_t)l32(rsi + 0x34ull);
        const uint64_t dst = l64(rsi + 0x28ull) + (uint64_t)(idx * 0x38);
        if (dst != 0ull) {
            c.rcx = dst; c.rdx = rbp + 0x20ull;
            push64(c, 0x015950A1ull); ac_dispatch(c, 0x01589DE0ull);
        }
        const int32_t widx = (int32_t)l32(rsi + 0x34ull) + 1;
        s32(rsi + 0x30ull, (uint32_t)(cnt + 1));
        s32(rsi + 0x34ull, (uint32_t)(widx % cap));
    }
    __atomic_fetch_add(reinterpret_cast<uint32_t*>(xlate(rsi + 0x4Cull)), 1u, __ATOMIC_SEQ_CST);
    c.rcx = rsi;
    push64(c, 0x015950BCull); ac_dispatch(c, 0x005D7E80ull);
    c.rcx = rsi; c.rdx = rbx_slot;
    push64(c, 0x015950CEull); ac_dispatch(c, 0x015B7DC0ull);
    c.rcx = l64(rbx_slot);
    push64(c, 0x015950D6ull); ac_dispatch(c, 0x00801F60ull);
    s64(rbx_slot, sentinel);
    c.rcx = l64(0x04BAF220ull);
    push64(c, 0x015950E5ull); ac_dispatch(c, 0x015A16D0ull);
    c.rcx = 0x047B06B0ull;
    push64(c, 0x015950F1ull); ac_dispatch(c, 0x0085FB50ull);
    c.rcx = l64(0x04BAF220ull);
    push64(c, 0x015950FDull); ac_dispatch(c, 0x01596430ull);
    c.rcx = sentinel;
    push64(c, 0x01595105ull); ac_dispatch(c, 0x0081F430ull);
    c.rcx = sentinel;
    push64(c, 0x0159510Dull); ac_dispatch(c, 0x0081F430ull);
    c.rcx = l64(rbp + 0x28ull);
    push64(c, 0x01595116ull); ac_dispatch(c, 0x00801F60ull);
    epilogue_01594F50(c, entry_rsp);
}

static void override_01595E30(CPUContext& c) {
    const uint64_t entry_rsp = c.rsp;
    const uint64_t rbx = c.rbx;
    const uint64_t rsi = c.rsi;
    const uint64_t rbp = c.rbp;
    const uint64_t sentinel = kImageBase + 0x047B05A0ull;
    if (l32(rbx + 0x24ull) == 0u) {
        const uint64_t g = l64(0x04BAF220ull);
        if ((l32(g + 0xE0ull) & 0xFFFE0000u) != 0u || (int32_t)l32(g + 0xF0ull) > 0) {
            s32(rbx + 0x24ull, 1u);
        }
    }
    const uint32_t rem = l32(rbx + 0x24ull);
    if (rem < 1u) {
        const uint64_t rax = l64(rbx + 8ull);
        const int64_t mask = (int64_t)(l64(rax + 8ull) << 32) >> 63;
        const uint64_t obj = (uint64_t)mask & l64(rax);
        s32(obj + 0x1Cull, 3u);
        s8(rsi + 0x2349ull, (uint8_t)(l8(rsi + 0x2349ull) - 1u));
        epilogue_01594F50(c, entry_rsp);
        return;
    }
    const uint64_t obj = l64(rbx + 8ull);
    s32(rbp + 0x58ull, 0xAu);
    s64(rbp + 0x60ull, obj);
    if (obj != sentinel) {
        __atomic_fetch_add(reinterpret_cast<uint64_t*>(xlate(obj + 8ull)), 1ull, __ATOMIC_SEQ_CST);
    }
    s64(rbp + 0x68ull, sentinel);
    s64(rbp + 0x70ull, sentinel);
    s32(rbp + 0x78ull, 0u);
    s32(rbp + 0x7Cull, rem - 1u);
    s64(rbp + 0x80ull, 0ull);
    s32(rbp + 0x88ull, 1u);
    s8(rbp + 0x8Cull, 0u);
    if (rsi != 0ull) {
        ac_rdtsc(c); const uint64_t t0 = (c.rdx << 32) | (uint32_t)c.eax;
        c.rcx = rsi;
        push64(c, 0x01595EC9ull); ac_dispatch(c, 0x005D45B0ull);
        ac_rdtsc(c); const uint64_t t1 = (c.rdx << 32) | (uint32_t)c.eax;
        c.rcx = 0x03BEF1A8ull; c.rdx = t0; c.r8 = t1;
        push64(c, 0x01595EE4ull); ac_dispatch(c, 0x00D59590ull);
    }
    const int32_t cnt = (int32_t)l32(rsi + 0x30ull);
    const int32_t cap = (int32_t)l32(rsi + 0x3Cull);
    if (cap > cnt) {
        const int64_t idx = (int64_t)(int32_t)l32(rsi + 0x34ull);
        const uint64_t dst = l64(rsi + 0x28ull) + (uint64_t)(idx * 0x38);
        if (dst != 0ull) {
            c.rcx = dst; c.rdx = rbp + 0x58ull;
            push64(c, 0x01595F03ull); ac_dispatch(c, 0x01589DE0ull);
        }
        const int32_t widx = (int32_t)l32(rsi + 0x34ull) + 1;
        s32(rsi + 0x30ull, (uint32_t)(cnt + 1));
        s32(rsi + 0x34ull, (uint32_t)(widx % cap));
    }
    __atomic_fetch_add(reinterpret_cast<uint32_t*>(xlate(rsi + 0x4Cull)), 1u, __ATOMIC_SEQ_CST);
    if (rsi != 0ull) {
        c.rcx = rsi;
        push64(c, 0x01595F23ull); ac_dispatch(c, 0x005D7E80ull);
    }
    c.rcx = sentinel;
    push64(c, 0x01595F2Bull); ac_dispatch(c, 0x0081F430ull);
    c.rcx = sentinel;
    push64(c, 0x01595F33ull); ac_dispatch(c, 0x0081F430ull);
    c.rcx = l64(rbp + 0x60ull);
    push64(c, 0x01595116ull); ac_dispatch(c, 0x00801F60ull);
    epilogue_01594F50(c, entry_rsp);
}

// postlift147: mid-chunk switch case 9 of sub_01594F50 (table 0x01595F64).
static void override_0159591D(CPUContext& c) {
    const uint64_t entry_rsp = c.rsp;
    const uint64_t rbx = c.rbx;
    const uint64_t rsi = c.rsi;
    const uint64_t rbp = c.rbp;
    const uint64_t rax = l64(rbx + 8ull);
    const int64_t mask = (int64_t)(l64(rax + 8ull) << 32) >> 63;
    uint64_t rdi = (uint64_t)mask & l64(rax);
    s64(rbp + 0x170ull, rdi);
    if (l8(rbx + 0x31ull) != 0u) {
        c.rcx = rsi; c.rdx = rbx + 8ull; c.r8 = 1ull; c.r9 = 0ull;
        push64(c, 0x0159594Full); ac_dispatch(c, 0x015B0AF0ull);
    }
    const uint64_t rcx = l64(rdi + 0x13E0ull);
    if ((l8(rcx + 0x25Cull) & 2u) != 0u) {
        const uint64_t p = l64(l64(rdi + 0x10ull));
        const int64_t m2 = (int64_t)(l64(p + 8ull) << 32) >> 63;
        if ((l64(p) & (uint64_t)m2) == 0ull) {
            c.rcx = rcx; c.rdx = 0ull;
            push64(c, 0x0159597Eull); ac_dispatch(c, 0x0147C220ull);
        }
    }
    if (l8(rbx + 0x31ull) == 0u) {
        const uint64_t rdx = l64(rbx + 8ull);
        const uint64_t sentinel = kImageBase + 0x047B05A0ull;
        s64(rbp - 0x48ull, rdx);
        s32(rbp - 0x50ull, 0u);
        if (rdx != sentinel) {
            __atomic_fetch_add(reinterpret_cast<uint64_t*>(xlate(rdx + 8ull)), 1ull, __ATOMIC_SEQ_CST);
        }
        s64(rbp - 0x40ull, sentinel);
        s64(rbp - 0x38ull, sentinel);
        s64(rbp - 0x30ull, 0ull);
        s64(rbp - 0x28ull, 0ull);
        s32(rbp - 0x20ull, 1u);
        s8(rbp - 0x1Cull, 0u);
        c.rcx = rbp - 0x50ull;
        push64(c, 0x015959CBull); ac_dispatch(c, 0x01594F50ull);
        c.rcx = l64(rbp - 0x38ull);
        push64(c, 0x015959D4ull); ac_dispatch(c, 0x0081F430ull);
        s64(rbp - 0x38ull, 0ull);
        c.rcx = l64(rbp - 0x40ull);
        push64(c, 0x015959E3ull); ac_dispatch(c, 0x0081F430ull);
        s64(rbp - 0x40ull, 0ull);
        c.rcx = l64(rbp - 0x48ull);
        push64(c, 0x015959F0ull); ac_dispatch(c, 0x00801F60ull);
        rdi = l64(rbp + 0x170ull);
    }
    c.rcx = rsi + 0xF8ull; c.rdx = rdi;
    push64(c, 0x01595A06ull); ac_dispatch(c, 0x020CCA80ull);
    const uint64_t cb = l64(rbx + 0x28ull);
    if (cb != 0ull) {
        c.rcx = rbx + 8ull;
        push64(c, 0x01595A19ull); ac_dispatch(c, cb);
    }
    epilogue_01594F50(c, entry_rsp);
}

// postlift103: 68 strictly proven pure-epilogue overrides from quarantine.json (verified vs E:\ACOrigins.exe + UNW_FLAG_CHAININFO).
static void override_006B167D(CPUContext& c) { c.rbx = l64(c.rsp + 0x48ull); c.rsi = l64(c.rsp + 0x50ull); c.rsp += 0x30ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_006C6E2C(CPUContext& c) { c.rsp += 0x20ull; c.r15 = pop64(c); c.r14 = pop64(c); c.rdi = pop64(c); c.rsp += 8ull; }
static void override_006C8637(CPUContext& c) { c.rbx = l64(c.rsp + 0x68ull); c.rsi = l64(c.rsp + 0x70ull); c.rsp += 0x50ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_00740C00(CPUContext& c) { c.rsp += 0x50ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_0078156E(CPUContext& c) { c.rsp += 0x28ull; c.rdi = pop64(c); c.rsi = pop64(c); c.rsp += 8ull; }
static void override_0078C8F4(CPUContext& c) { c.rsp += 0x130ull; c.r14 = pop64(c); c.rdi = pop64(c); c.rsi = pop64(c); c.rbx = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_007ACA29(CPUContext& c) { c.rsp += 0x68ull; c.r14 = pop64(c); c.r13 = pop64(c); c.rdi = pop64(c); c.rbx = pop64(c); c.rsp += 8ull; }
static void override_007D565E(CPUContext& c) { c.rsp += 0x268ull; c.r15 = pop64(c); c.r14 = pop64(c); c.r12 = pop64(c); c.rdi = pop64(c); c.rbx = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_007D6120(CPUContext& c) { c.rsp += 0x20ull; c.rsi = pop64(c); c.rsp += 8ull; }
static void override_00A4B280(CPUContext& c) { c.rbx = l64(c.rsp + 0x38ull); c.rsp += 0x20ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_00A4C82F(CPUContext& c) { c.rsp += 0x30ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_00B25C2D(CPUContext& c) { c.rsp += 0x288ull; c.r14 = pop64(c); c.r12 = pop64(c); c.rdi = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_00B88381(CPUContext& c) { c.rsp += 0x148ull; c.r12 = pop64(c); c.rsi = pop64(c); c.rsp += 8ull; }
static void override_00D962BF(CPUContext& c) { c.rsp += 0xD0ull; c.rsi = pop64(c); c.rbx = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_00D9FD73(CPUContext& c) { c.rsp += 0xB0ull; c.rbp = pop64(c); c.rsp += 8ull; }
static void override_00E98CDE(CPUContext& c) { c.rsp += 0x60ull; c.rsi = pop64(c); c.rbx = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_00EE47A1(CPUContext& c) { c.rsp += 0x28ull; c.rdi = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_011C2FE9(CPUContext& c) { c.rsp += 8ull; }
static void override_0126D514(CPUContext& c) { c.rbx = l64(c.rsp + 0x40ull); c.rsp += 0x20ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_015787E5(CPUContext& c) { c.rbx = l64(c.rsp + 0x38ull); c.rsp += 0x20ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_01585D86(CPUContext& c) { c.rsp += 0x80ull; c.rbx = pop64(c); c.rsp += 8ull; }
static void override_017CC7DE(CPUContext& c) { c.rbx = l64(c.rsp + 0x50ull); c.rsp += 0x30ull; c.rsi = pop64(c); c.rsp += 8ull; }
static void override_017F7BB8(CPUContext& c) { c.rsp += 0x20ull; c.rdi = pop64(c); c.rbp = pop64(c); c.rbx = pop64(c); c.rsp += 8ull; }
static void override_019E2093(CPUContext& c) { c.rsp += 0x70ull; c.rbx = pop64(c); c.rsp += 8ull; }
static void override_01A19D94(CPUContext& c) { c.rsp += 0x20ull; c.rdi = pop64(c); c.rsi = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_01BF7F82(CPUContext& c) { c.rsp += 8ull; }
static void override_01C9991C(CPUContext& c) { c.rsp += 0x20ull; c.rbx = pop64(c); c.rsp += 8ull; }
static void override_01D29F9D(CPUContext& c) { c.rbx = l64(c.rsp + 0x58ull); c.rbp = l64(c.rsp + 0x60ull); c.rsp += 0x30ull; c.r14 = pop64(c); c.rdi = pop64(c); c.rsi = pop64(c); c.rsp += 8ull; }
static void override_01F792B6(CPUContext& c) { c.rsp += 0x40ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_01FEE93B(CPUContext& c) { c.rbx = l64(c.rsp + 0x40ull); c.rbp = l64(c.rsp + 0x48ull); c.rsp += 0x20ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_0209C419(CPUContext& c) { c.rbx = l64(c.rsp + 0x70ull); c.rdi = l64(c.rsp + 0x78ull); c.rsp += 0x50ull; c.rbp = pop64(c); c.rsp += 8ull; }
static void override_020A25C0(CPUContext& c) { c.rbx = l64(c.rsp + 0x40ull); c.rsp += 0x20ull; c.rsi = pop64(c); c.rsp += 8ull; }
static void override_02153059(CPUContext& c) { c.rsp += 0x28ull; c.rsp += 8ull; }
static void override_0215E68C(CPUContext& c) { c.rbx = l64(c.rsp + 0xA8ull); c.rsp += 0x90ull; c.rbp = pop64(c); c.rsp += 8ull; }
static void override_023835B7(CPUContext& c) { c.rsp += 0x20ull; c.rbx = pop64(c); c.rsp += 8ull; }
static void override_023A4BEE(CPUContext& c) { c.rsp += 0xA0ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_02580748(CPUContext& c) { c.rbx = l64(c.rsp + 0x38ull); c.rsp += 0x20ull; c.rsi = pop64(c); c.rsp += 8ull; }
static void override_026CC875(CPUContext& c) { c.rsi = l64(c.rsp + 0x270ull); c.rsp += 0x250ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_027DB2C9(CPUContext& c) { c.rsi = l64(c.rsp + 0x68ull); c.rdi = l64(c.rsp + 0x70ull); c.rsp += 0x50ull; c.rbp = pop64(c); c.rsp += 8ull; }
static void override_027FE5EC(CPUContext& c) { c.rsp += 0x98ull; c.rdi = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_0280D50D(CPUContext& c) { c.rbx = l64(c.rsp + 0x78ull); c.rsp += 0x50ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_028AB8F5(CPUContext& c) { c.rsp += 0x178ull; c.rbx = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_029E852D(CPUContext& c) { c.rbx = l64(c.rsp + 0x80ull); c.rsp += 0x70ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_02D6043B(CPUContext& c) { c.rsi = l64(c.rsp + 0x40ull); c.rsp += 0x20ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_02D8666D(CPUContext& c) { c.rsp += 0x128ull; c.r14 = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_02DB7E7C(CPUContext& c) { c.rsp += 0x98ull; c.r15 = pop64(c); c.r14 = pop64(c); c.r13 = pop64(c); c.r12 = pop64(c); c.rsi = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_02E04357(CPUContext& c) { c.rsp += 0x58ull; c.r14 = pop64(c); c.rsi = pop64(c); c.rbx = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_02EEE1A5(CPUContext& c) { c.rsp += 0x88ull; c.rsp += 8ull; }
static void override_02F2E269(CPUContext& c) { c.rsp += 0x868ull; c.r14 = pop64(c); c.r13 = pop64(c); c.r12 = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_02F9D2C0(CPUContext& c) { c.rsp += 0x40ull; c.r14 = pop64(c); c.rsp += 8ull; }
static void override_02F9E426(CPUContext& c) { c.rsp += 0x20ull; c.rsi = pop64(c); c.rsp += 8ull; }
static void override_02FFEFD5(CPUContext& c) { c.rbx = l64(c.rsp + 0x38ull); c.rsi = l64(c.rsp + 0x40ull); c.rsp += 0x20ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_02FFF14B(CPUContext& c) { c.rbx = l64(c.rsp + 0x38ull); c.rsi = l64(c.rsp + 0x40ull); c.rsp += 0x20ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_0300DE29(CPUContext& c) { c.rsp += 0x20ull; c.rsi = pop64(c); c.rsp += 8ull; }
static void override_03051C11(CPUContext& c) { c.rbx = l64(c.rsp + 0x40ull); c.rsp += 0x20ull; c.rsi = pop64(c); c.rsp += 8ull; }
static void override_0306CEA9(CPUContext& c) { c.rbx = l64(c.rsp + 0x38ull); c.rsp += 0x20ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_0306D0B5(CPUContext& c) { c.rbx = l64(c.rsp + 0x38ull); c.rsp += 0x20ull; c.rdi = pop64(c); c.rsp += 8ull; }
static void override_0306D175(CPUContext& c) { c.rsp += 0x8ull; c.rsp += 8ull; }
static void override_030FB1AC(CPUContext& c) { c.rsp += 0x28ull; c.rsp += 8ull; }
static void override_03306418(CPUContext& c) { c.rsi = l64(c.rsp + 0x700ull); c.rsp += 0x6D0ull; c.r14 = pop64(c); c.rdi = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_03307730(CPUContext& c) { c.rsi = l64(c.rsp + 0x740ull); c.rsp += 0x710ull; c.r14 = pop64(c); c.rdi = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_0330B531(CPUContext& c) { c.rsp += 0x250ull; c.r13 = pop64(c); c.rbx = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_033AF9F8(CPUContext& c) { c.rbp = l64(c.rsp + 0x50ull); c.rsi = l64(c.rsp + 0x58ull); c.rsp += 0x20ull; c.r14 = pop64(c); c.r12 = pop64(c); c.rdi = pop64(c); c.rsp += 8ull; }
static void override_033C5854(CPUContext& c) { c.rsp += 0x20ull; c.r12 = pop64(c); c.rdi = pop64(c); c.rsi = pop64(c); c.rsp += 8ull; }
static void override_033C62C0(CPUContext& c) { c.rsp += 0xA0ull; c.r15 = pop64(c); c.r13 = pop64(c); c.r12 = pop64(c); c.rdi = pop64(c); c.rsi = pop64(c); c.rbx = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }
static void override_033C79EA(CPUContext& c) { c.rbx = l64(c.rsp + 0x88ull); c.rsp += 0x40ull; c.r15 = pop64(c); c.r14 = pop64(c); c.r13 = pop64(c); c.rdi = pop64(c); c.rsi = pop64(c); c.rsp += 8ull; }
static void override_033F5047(CPUContext& c) { c.rbp = l64(c.rsp + 0x48ull); c.rsi = l64(c.rsp + 0x50ull); c.rdi = l64(c.rsp + 0x58ull); c.rsp += 0x30ull; c.r14 = pop64(c); c.rsp += 8ull; }
static void override_033F713B(CPUContext& c) { c.rbx = l64(c.rsp + 0x68ull); c.rsi = l64(c.rsp + 0x70ull); c.rsp += 0x30ull; c.r15 = pop64(c); c.r14 = pop64(c); c.r12 = pop64(c); c.rdi = pop64(c); c.rbp = pop64(c); c.rsp += 8ull; }

// postlift99: full override for sub_00A13E10 (graphics quality setter, all 23 cases
// + sub-switches t3/t10/t16 inside chained chunk 0x00A13FA7..0x00A149DC).
static void override_00A13E10(CPUContext& c) {
    const uint64_t r9 = c.rcx;
    const uint64_t rdi = c.rdx;
    const uint32_t sel = (uint32_t)c.r8;
    const uint32_t val = (uint32_t)c.r9;
    const uint8_t dl = l8(c.rsp + 0x28ull);
    auto b9b090 = [&](uint32_t r8d) -> uint64_t {
        return l64(l64(rdi + 0x990ull) + (uint64_t)(uint32_t)(r8d * 8u));
    };
    if (dl != 0u) {
        const uint64_t idx = (uint64_t)sel;
        if (l8(kImageBase + 0x048F47D8ull + idx * 0x2Cull) == 0u) {
            s32(kImageBase + 0x047B0420ull + idx * 4ull, val);
        }
    }
    switch (sel) {
    case 0u: {
        const uint64_t a = b9b090(l32(kImageBase + 0x048F31BCull));
        if (val == 0u) { s16(a + 0xB8ull, 1u); s32(a + 0x20ull, 0x3F800000u); }
        else if (val == 1u) { s16(a + 0xB8ull, 0x0100u); s32(a + 0x54ull, 0x41F00000u); }
        else if (val == 2u) { s16(a + 0xB8ull, 0x0100u); s32(a + 0x54ull, 0x42340000u); }
        else if (val == 3u) { s16(a + 0xB8ull, 0x0100u); s32(a + 0x54ull, 0x42700000u); }
        break;
    }
    case 1u: {
        const uint64_t s = b9b090(l32(kImageBase + 0x048F31BCull));
        if (val == 0u) { s32(rdi + 8ull, 0u); s8(s + 0xBDull, 0u); }
        else if (val == 1u) { s32(rdi + 8ull, 2u); s32(s + 0x20ull, 0x3F333333u); s8(s + 0xBDull, 1u); }
        else if (val == 2u) { s32(rdi + 8ull, 2u); s32(s + 0x20ull, 0x3F59999Au); s8(s + 0xBDull, 1u); }
        else if (val == 3u) { s32(rdi + 8ull, 2u); s32(s + 0x20ull, 0x3F800000u); s8(s + 0xBDull, 1u); }
        break;
    }
    case 2u:
        s8(rdi + 0xDCull, (val != 0u) ? 1u : 0u);
        break;
    case 3u:
        if (val <= 3u) { s32(r9 + 0xC8ull, 0x3F800000u); s8(r9 + 0xF1ull, 0u); }
        else if (val == 4u) { s32(r9 + 0xC8ull, 0x3F400000u); s8(r9 + 0xF1ull, 0u); }
        else if (val == 5u) { s32(r9 + 0xC8ull, 0x3F000000u); s8(r9 + 0xF1ull, 0u); }
        break;
    case 4u:
        if (dl != 0u && val <= 5u) {
            const uint32_t mapped = (val == 0u) ? 3u : (val == 1u) ? 2u : (val == 2u) ? 1u : 0u;
            s32(kImageBase + 0x03C5BCF0ull, mapped);
        }
        break;
    case 5u:
        s8(rdi + 0x56ull, (val != 0u) ? 1u : 0u);
        break;
    case 6u:
        s8(rdi + 0x4Dull, (val != 0u) ? 1u : 0u);
        break;
    case 9u:
        s8(rdi + 0xDDull, (val != 0u) ? 1u : 0u);
        break;
    case 10u:
        switch (val) {
        case 0u:
            s32(r9 + 0xE0ull, 0u); s32(r9 + 0xE4ull, 0x3Cu); s32(r9 + 0xE8ull, 0x3Cu);
            s32(r9 + 0xCCull, 0u); s32(r9 + 0xECull, 0x3Cu);
            s32(rdi + 0x154ull, 0x42480000u); s32(rdi + 0x15Cull, 0x428C0000u); s8(rdi + 0x10ull, 0u);
            break;
        case 1u:
            s32(r9 + 0xE0ull, 0x43C80000u); s32(r9 + 0xE4ull, 0x14u); s32(r9 + 0xE8ull, 0x14u);
            s32(r9 + 0xCCull, 0u); s32(r9 + 0xECull, 0x3Cu);
            s32(rdi + 0x154ull, 0x42480000u); s32(rdi + 0x15Cull, 0x428C0000u); s8(rdi + 0x10ull, 0u);
            break;
        case 2u:
            s32(r9 + 0xCCull, 0x42C80000u); s32(r9 + 0xE0ull, 0x44610000u); s32(r9 + 0xE4ull, 2u);
            s32(r9 + 0xE8ull, 0x14u); s32(r9 + 0xECull, 0x28u);
            s32(rdi + 0x154ull, 0x42480000u); s32(rdi + 0x15Cull, 0x428C0000u); s8(rdi + 0x10ull, 1u);
            break;
        case 3u:
            s32(r9 + 0xCCull, 0x44610000u); s32(r9 + 0xE0ull, 0x451C4000u); s32(r9 + 0xE4ull, 1u);
            s32(r9 + 0xE8ull, 0x0Au); s32(r9 + 0xECull, 0x1Eu);
            s32(rdi + 0x154ull, 0x42480000u); s32(rdi + 0x15Cull, 0x428C0000u); s8(rdi + 0x10ull, 1u);
            break;
        case 4u:
            s32(r9 + 0xCCull, 0x44C80000u); s32(r9 + 0xE0ull, 0x45610000u); s32(r9 + 0xE4ull, 1u);
            s32(r9 + 0xE8ull, 5u); s32(r9 + 0xECull, 0x0Fu);
            s32(rdi + 0x154ull, 0x428C0000u); s32(rdi + 0x15Cull, 0x42B40000u); s8(rdi + 0x10ull, 1u);
            break;
        case 5u:
            s32(r9 + 0xCCull, 0x44C80000u); s32(r9 + 0xE0ull, 0x45610000u); s32(r9 + 0xE4ull, 1u);
            s32(r9 + 0xE8ull, 1u); s32(r9 + 0xECull, 0x0Au);
            s32(rdi + 0x154ull, 0x428C0000u); s32(rdi + 0x15Cull, 0x42DC0000u); s8(rdi + 0x10ull, 1u);
            break;
        default: break;
        }
        break;
    case 11u: {
        if (val <= 2u) {
            const uint32_t k = l32(kImageBase + 0x047FD2DCull);
            s32(b9b090(k) + 0x14ull, 0x10u);
            s32(b9b090(k) + 0x18ull, (val == 0u) ? 0x30u : (val == 1u) ? 0x40u : 0x80u);
            s32(b9b090(k) + 0x1Cull, (val == 0u) ? 0x60u : (val == 1u) ? 0x80u : 0x100u);
        }
        break;
    }
    case 12u:
        if (val <= 2u) s32(rdi + 0x14ull, 1u);
        break;
    case 13u:
        if (val == 0u) s32(r9 + 0xB8ull, 0x3F800000u);
        break;
    case 15u:
        if (val <= 2u) {
            const uint32_t k = l32(kImageBase + 0x04812A40ull);
            s8(rdi + 0x39ull, (val == 2u) ? 0u : 1u);
            s8(b9b090(k) + 0x12ull, (val == 2u) ? 1u : 0u);
            s8(b9b090(k) + 0x17ull, (val == 0u) ? 0u : 1u);
        }
        break;
    case 16u:
        switch (val) {
        case 0u: s32(rdi + 0x158ull, 0x41200000u); s32(rdi + 0x160ull, 0x41700000u); s32(r9 + 0xC4ull, 0x3F000000u); break;
        case 1u: s32(rdi + 0x158ull, 0x41200000u); s32(rdi + 0x160ull, 0x41A00000u); s32(r9 + 0xC4ull, 0x3F000000u); break;
        case 2u: s32(rdi + 0x158ull, 0x41200000u); s32(rdi + 0x160ull, 0x41C80000u); s32(r9 + 0xC4ull, 0x3F800000u); break;
        case 3u: s32(rdi + 0x158ull, 0x41700000u); s32(rdi + 0x160ull, 0x41F00000u); s32(r9 + 0xC4ull, 0x3F800000u); break;
        case 4u: s32(rdi + 0x158ull, 0x41A00000u); s32(rdi + 0x160ull, 0x42200000u); s32(r9 + 0xC4ull, 0x40000000u); break;
        case 5u: s32(rdi + 0x158ull, 0x41F00000u); s32(rdi + 0x160ull, 0x42480000u); s32(r9 + 0xC4ull, 0x40000000u); break;
        default: break;
        }
        break;
    case 17u:
        if (val == 0u) { s32(rdi + 0xD8ull, 0u); }
        else if (val == 1u) { s32(rdi + 0xD8ull, 1u); s8(r9 + 0x200ull, 1u); }
        else if (val == 2u) { s32(rdi + 0xD8ull, 1u); s8(r9 + 0x200ull, 0u); }
        break;
    case 18u:
        if (val <= 2u) {
            const uint32_t k = l32(kImageBase + 0x048118BCull);
            s32(b9b090(k) + 0x18ull, (val == 0u) ? 0x3F000000u : 0x3F800000u);
        }
        break;
    case 19u:
        if (val <= 3u) {
            const uint32_t k = l32(kImageBase + 0x048118BCull);
            const uint8_t on = (val != 0u) ? 1u : 0u;
            s8(rdi + 0xDEull, on);
            s8(b9b090(k) + 0x40ull, on);
            if (val != 0u) {
                const uint32_t f = (val == 1u) ? 0x3F000000u : (val == 2u) ? 0x3F800000u : 0x40000000u;
                s32(b9b090(k) + 0x28ull, f);
            }
        }
        break;
    case 20u:
        if (dl != 0u && val <= 5u) {
            const uint32_t mapped = (val == 0u) ? 3u : (val == 1u) ? 2u : (val == 2u) ? 1u : 0u;
            s32(kImageBase + 0x04812778ull, mapped);
        }
        break;
    case 21u:
        if (val == 0u) s16(rdi + 0x78ull, 0x0401u);
        else if (val == 1u) s16(rdi + 0x78ull, 0x0801u);
        else if (val == 2u) s16(rdi + 0x78ull, 0x1001u);
        break;
    case 22u:
        if (val == 0u) { s32(r9 + 0xD0ull, 3u); s32(r9 + 0xD4ull, 3u); s8(r9 + 0xF6ull, 1u); s8(r9 + 0xF3ull, 0u); }
        else if (val == 1u) { s32(r9 + 0xD0ull, 2u); s32(r9 + 0xD4ull, 2u); s8(r9 + 0xF6ull, 1u); s8(r9 + 0xF3ull, 1u); }
        else if (val == 2u) { s32(r9 + 0xD0ull, 1u); s32(r9 + 0xD4ull, 1u); s8(r9 + 0xF6ull, 1u); s8(r9 + 0xF3ull, 1u); }
        else if (val == 3u) { s64(r9 + 0xD0ull, 0ull); s8(r9 + 0xF6ull, 1u); s8(r9 + 0xF3ull, 1u); }
        break;
    default: break;
    }
    c.rsp += 8ull;
}

// postlift98: quarantined epilogue PE 0x00A13FA7..0x00A13FBC.
static void override_00A13FA7(CPUContext& c) {
    const uint8_t nz = ((uint32_t)c.rbx != 0u) ? 1u : 0u;
    c.rax = (c.rax & ~0xFFull) | (uint64_t)nz;
    s8(c.rdi + 0xDCull, nz);
    c.rbx = l64(c.rsp + 0x38ull);
    c.rsp += 0x20ull;
    c.rdi = pop64(c);
    c.rsp += 8ull;
}

// postlift97: pure epilogues PE 0x020A4BF4..0x020A4BFE & 0x00A1C8F6..0x00A1C910.
static void override_020A4BF4(CPUContext& c) {
    c.rbx = l64(c.rsp + 0x60ull);
    c.rsp += 0x40ull;
    c.rdi = pop64(c);
    c.rsp += 8ull;
}

static void override_00A1C8F6(CPUContext& c) {
    c.rbx = l64(c.rsp + 0x70ull);
    c.rax = (uint64_t)(uint8_t)c.r13;
    c.rbp = l64(c.rsp + 0x78ull);
    c.rsp += 0x30ull;
    c.r15 = pop64(c);
    c.r14 = pop64(c);
    c.r13 = pop64(c);
    c.rdi = pop64(c);
    c.rsi = pop64(c);
    c.rsp += 8ull;
}

// postlift96: pure epilogues PE 0x0173DA89 & 0x0085B4F9 + NO_PDATA guard 0x00B799F0.
static void override_0173DA89(CPUContext& c) {
    c.rsp += 0x30ull;
    c.rbp = pop64(c);
    c.rsp += 8ull;
}

static void override_0085B4F9(CPUContext& c) {
    c.rbx = l64(c.rsp + 0x78ull);
    c.rsp += 0x50ull;
    c.rsi = pop64(c);
    c.rsp += 8ull;
}

static void override_00B799F0(CPUContext& c) {
    c.rcx = l64(kImageBase + 0x049C85E0ull);
    if (c.rcx != 0ull) {
        ac_dispatch(c, 0x00B79A10ull);
        return;
    }
    c.rsp += 8ull;
}

// postlift95: 5 mid-chunk switch cases of table 0x00A1A2D8 (parent 0x00A1A0F0, chunk 0x00A1A272..0x00A1A2D7).
static void exec_00A1A272_case(CPUContext& c, uint32_t callee_rva) {
    c.rcx = l64(kImageBase + 0x048F4C28ull);
    c.rdx = c.rbx;
    push64(c, 0x00A1A25Dull);
    ac_dispatch(c, (uint64_t)callee_rva);
    c.rbp = l64(c.rsp + 0x30ull);
    c.rbx = l64(c.rsp + 0x40ull);
    c.rsi = l64(c.rsp + 0x48ull);
    c.rsp += 0x20ull;
    c.rdi = pop64(c);
    c.rsp += 8ull;
}
static void override_00A1A283(CPUContext& c) { exec_00A1A272_case(c, 0x00B23080u); }
static void override_00A1A294(CPUContext& c) { exec_00A1A272_case(c, 0x00B230E0u); }
static void override_00A1A2A5(CPUContext& c) { exec_00A1A272_case(c, 0x00B23080u); }
static void override_00A1A2B6(CPUContext& c) { exec_00A1A272_case(c, 0x00B230F0u); }
static void override_00A1A2C7(CPUContext& c) { exec_00A1A272_case(c, 0x00B23080u); }

// postlift94: NO_PDATA atomic handle-unregister leaf PE 0x0085AA90..0x0085AB22.
static void override_0085AA90(CPUContext& c) {
    uint32_t idx = (l32(c.rdx + 8ull) & 0x1FFFFFu) - 1u;
    if (idx != 0xFFFFFFFFu) {
        const uint64_t tbl = l64(c.rcx + 0xD0ull);
        const uint64_t blk = l64(tbl + (uint64_t)((idx >> 14) << 4));
        const uint64_t slot = blk + (uint64_t)(idx & 0x3FFFu) * 24ull;
        const uint64_t obj = l64(slot);
        if (obj != 0ull) {
            auto* f1 = reinterpret_cast<uint32_t*>(xlate(obj + 8ull));
            uint32_t old = __atomic_load_n(f1, __ATOMIC_RELAXED);
            while (!__atomic_compare_exchange_n(f1, &old, old & 0xFFE00000u,
                                                false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED)) {}
            s64(slot, 0ull);
            __atomic_fetch_and(reinterpret_cast<uint64_t*>(xlate(slot + 8ull)),
                               0xFFFFFFFF7FFFFFFFull, __ATOMIC_SEQ_CST);
            old = __atomic_load_n(f1, __ATOMIC_RELAXED);
            while (!__atomic_compare_exchange_n(f1, &old, old & 0xFFE00000u,
                                                false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED)) {}
        }
    }
    c.rsp += 8ull;
}

// postlift93: NO_PDATA leaf PE 0x0091A620..0x0091A69E (bitwise NOT over [rcx+8], len [rcx+0x10]).
static void override_0091A620(CPUContext& c) {
    const uint64_t base = l64(c.rcx + 8ull);
    const uint32_t len = l32(c.rcx + 0x10ull);
    const uint64_t end = base + (uint64_t)len;
    const uint64_t n = (base <= end) ? (end - base) : 0ull;
    if (n != 0ull) {
        uint8_t* p = reinterpret_cast<uint8_t*>(xlate(base));
        for (uint64_t i = 0; i < n; ++i) p[i] = (uint8_t)~p[i];
    }
    c.rax = base + n;
    c.r8 = n;
    c.r9 = n;
    c.rsp += 8ull;
}

// postlift90: remaining mid-chunk switch cases of jump table 0x00DB0664 (parent 0x00DB0542..0x00DB0660).
static void override_00DB0542(CPUContext& c) {
    if (l64(c.rbx + 8ull) != 0ull) {
        c.rcx = c.rsp + 0x30ull;
        c.rdx = 1ull;
        push64(c, 0x00DB0559ull);
        ac_dispatch(c, 0x00D92430ull);
        uint64_t p = l64(c.rbx + 8ull);
        if (p != 0ull) {
            c.rcx = p;
            push64(c, 0x00DB056Bull);
            ac_dispatch(c, 0x00820020ull);
        }
        c.rcx = c.rsp + 0x30ull;
        push64(c, 0x00DB0650ull);
        ac_dispatch(c, 0x00D93020ull);
    }
    c.rdi = l64(c.rsp + 0x38ull);
    override_00DB0655(c);
}

static void override_00DB0570(CPUContext& c) {
    if (l64(c.rbx + 8ull) != 0ull) {
        c.rcx = c.rsp + 0x30ull;
        c.rdx = 1ull;
        push64(c, 0x00DB0587ull);
        ac_dispatch(c, 0x00D92430ull);
        c.rdi = l64(c.rbx + 8ull);
        if (c.rdi != 0ull) {
            c.rcx = c.rdi;
            push64(c, 0x00DB059Cull);
            ac_dispatch(c, 0x005DC830ull);
            c.rcx = c.rdi;
            push64(c, 0x00DB05A4ull);
            ac_dispatch(c, 0x00820020ull);
        }
        c.rcx = c.rsp + 0x30ull;
        push64(c, 0x00DB0650ull);
        ac_dispatch(c, 0x00D93020ull);
    }
    c.rdi = l64(c.rsp + 0x38ull);
    override_00DB0655(c);
}

static void override_00DB05A9(CPUContext& c) {
    uint64_t p = l64(c.rbx + 8ull);
    if (p != 0ull) {
        uint64_t child = l64(p + 8ull);
        if (child != 0ull) {
            c.rcx = child;
            push64(c, 0x00DB05C8ull);
            ac_dispatch(c, 0x00820020ull);
            s64(l64(c.rbx + 8ull) + 8ull, 0ull);
            uint64_t p2 = l64(c.rbx + 8ull);
            if (p2 != 0ull) {
                c.rcx = p2;
                push64(c, 0x00DB05E0ull);
                ac_dispatch(c, 0x00820020ull);
            }
            s64(c.rbx + 8ull, 0ull);
        }
    }
    c.rdi = l64(c.rsp + 0x38ull);
    override_00DB0655(c);
}

// postlift89: mid-chunk switch target PE 0x00DB0625..0x00DB0660 (falls into 0x00DB0655)
// and pure epilogue PE 0x0201F6F2..0x0201F706.
static void override_00DB0625(CPUContext& c) {
    if (l64(c.rbx + 8ull) != 0ull) {
        c.rcx = c.rsp + 0x30ull;
        c.rdx = 1ull;
        push64(c, 0x00DB0638ull);
        ac_dispatch(c, 0x00D92430ull);
        c.rcx = l64(c.rbx + 8ull);
        c.rdx = 0ull;
        c.r8 = 0ull;
        push64(c, 0x00DB0646ull);
        ac_dispatch(c, 0x00DA6340ull);
        c.rcx = c.rsp + 0x30ull;
        push64(c, 0x00DB0650ull);
        ac_dispatch(c, 0x00D93020ull);
    }
    c.rdi = l64(c.rsp + 0x38ull);
    override_00DB0655(c);
}

static void override_0201F6F2(CPUContext& c) {
    c.rbx = l64(c.rsp + 0xF0ull);
    c.rsp += 0xC8ull;
    c.r12 = pop64(c);
    c.rdi = pop64(c);
    c.rsi = pop64(c);
    c.rbp = pop64(c);
    c.rsp += 8ull;
}

// postlift126: PE 0x014D96D0..0x014D980E (CAkDefaultIOHookBlocking::Close, NO_PDATA).
// Sibling of override_014E82F0 in vtbl 0x35EB720; closes underlying file via 0x610CD0
// and swap-removes from self+0x835 array under lock self+0x848.
static void override_014D96D0(CPUContext& c) {
    const uint64_t self = c.rcx;
    const uint64_t fdesc = c.rdx;
    if (l32(fdesc + 0xCull) > 0u) {
        c.rax = 1ull;
        c.rsp += 8ull;
        return;
    }
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi, saved_rdi = c.rdi;
    const uint64_t saved_rsp = c.rsp;
    const uint64_t lock = self + 0x848ull;
    c.rsp = saved_rsp - 0x28ull;
    c.rcx = lock;
    push64(c, 0x014D971Aull);
    ac_dispatch(c, 0x005D45B0ull);
    c.rsp = saved_rsp - 0x28ull;

    const uint32_t meta = l32(self + 0x83Dull);
    const uint32_t cnt = meta >> 17;
    const uint64_t arr = l64(self + 0x835ull);
    const uint64_t hfile = l64(fdesc + 0x18ull);
    uint32_t found = cnt;
    for (uint32_t i = 0; i < cnt; ++i) {
        if (l64(arr + (uint64_t)i * 16ull) == hfile) {
            found = i;
            break;
        }
    }
    uint32_t res = 2u;
    if (found < cnt) {
        const uint64_t fobj = l64(arr + (uint64_t)found * 16ull + 8ull);
        c.rcx = l64(kImageBase + 0x0479FB58ull);
        c.rdx = fobj;
        push64(c, 0x014D9799ull);
        ac_dispatch(c, 0x00610CD0ull);
        c.rsp = saved_rsp - 0x28ull;
        const uint64_t arr2 = l64(self + 0x835ull);
        const uint32_t meta2 = l32(self + 0x83Dull);
        const uint32_t cnt2 = meta2 >> 17;
        if (found + 1u != cnt2 && cnt2 > 0u) {
            const uint64_t src_e = arr2 + (uint64_t)(cnt2 - 1u) * 16ull;
            const uint64_t dst_e = arr2 + (uint64_t)found * 16ull;
            s64(dst_e, l64(src_e));
            s64(dst_e + 8ull, l64(src_e + 8ull));
        }
        const uint32_t new_cnt = cnt2 - 1u;
        s32(self + 0x83Dull, (meta2 & 0x1FFFFu) | (new_cnt << 17));
        res = 1u;
    }
    c.rcx = lock;
    push64(c, res == 1u ? 0x014D9805ull : 0x014D976Full);
    ac_dispatch(c, 0x005D7E80ull);
    c.rsp = saved_rsp;
    c.rbx = saved_rbx;
    c.rbp = saved_rbp;
    c.rsi = saved_rsi;
    c.rdi = saved_rdi;
    c.rax = res;
    c.rsp += 8ull;
}

// postlift121: PE 0x014E82F0..0x014E8404 (CAkDefaultIOHookBlocking::GetBlockSize, NO_PDATA).
static void override_014E82F0(CPUContext& c) {
    const uint64_t self = c.rcx;
    const uint64_t fdesc = c.rdx;
    const uint32_t dev_custom = l32(fdesc + 0xCull);
    if (dev_custom != 0u) {
        c.rax = dev_custom;
        c.rsp += 8ull;
        return;
    }
    const uint64_t lock = self + 0x848ull;
    const uint64_t saved_rbx = c.rbx;
    c.rcx = lock;
    push64(c, 0x014E836Aull);
    ac_dispatch(c, 0x005D45B0ull);
    uint32_t blk = 0x800u;
    const uint32_t cnt = l32(self + 0x83Dull) >> 17;
    const uint64_t arr = l64(self + 0x835ull);
    const uint64_t hfile = l64(fdesc + 0x18ull);
    for (uint32_t i = 0; i < cnt; ++i) {
        const uint64_t entry = arr + (uint64_t)i * 16ull;
        if (l64(entry) == hfile) {
            const uint64_t fobj = l64(entry + 8ull);
            if (fobj) {
                c.rcx = fobj;
                push64(c, 0x014E83E9ull);
                ac_dispatch(c, 0x00617470ull);
                blk = (uint32_t)c.rax;
            }
            break;
        }
    }
    c.rcx = lock;
    push64(c, 0x014E83F8ull);
    ac_dispatch(c, 0x005D7E80ull);
    c.rbx = saved_rbx;
    c.rax = blk;
    c.rsp += 8ull;
}

// postlift121: PE 0x014E8C40..0x014E8C4C (NO_PDATA sibling in vtbl 0x35EB720).
static void override_014E8C40(CPUContext& c) {
    c.rax = (l8(c.rcx + 0x834ull) != 0u) ? 1ull : 0ull;
    c.rsp += 8ull;
}

// postlift122: PE 0x02CE0D00..0x02CE0D14 (CAkSinkWasapi::Start).
// Raw PE bytes at 0x02CE0D04 omit the COM vptr deref (mov rax, [rcx+0x38]; call [rax+0x50]
// instead of loading rcx=client, rax=[client], call [rax+0x50]). Call IAudioClient::Start properly
// so our WASAPI->AAudio stream starts and signals event_handle, then return AK_Success (1).
static void override_02CE0D00(CPUContext& c) {
    const uint64_t client = c.rcx ? l64(c.rcx + 0x38ull) : 0ull;
    if (client) {
        const uint64_t vtbl = l64(client);
        const uint64_t fn = vtbl ? l64(vtbl + 0x50ull) : 0ull;
        if (fn) {
            const uint64_t saved_rcx = c.rcx;
            const uint64_t saved_rsp = c.rsp;
            c.rcx = client;
            c.rsp -= 0x28ull;
            push64(c, 0x02CE0D0Bull);
            ac_dispatch(c, fn);
            c.rsp = saved_rsp;
            c.rcx = saved_rcx;
        }
    }
    c.rax = 1ull;
    c.rsp += 8ull;
}

// postlift123: PE 0x02C92840..0x02C9285B (NO_PDATA tail-jump into sub_02C92B70).
static void override_02C92840(CPUContext& c) {
    const uint64_t g = l64(kImageBase + 0x05283210ull);
    const uint32_t v = l32(g + 0x40ull) - 1u;
    s32(g + 0x40ull, v);
    if (v == 0u) {
        c.rcx = g;
        ac_dispatch(c, 0x02C92B70ull);
        return;
    }
    c.rsp += 8ull;
}

// postlift124: PE 0x02C2F6E0..0x02C2F735 (CAkCompressorFXParams::SetParamsBlock, NO_PDATA).
// leaf_step rejects `sub rsp, 0x20`; faithful bitwise copy of all fields, returns AK_Success (1).
static void override_02C2F6E0(CPUContext& c) {
    const uint64_t dst = c.rcx, src = c.rdx;
    s32(dst + 0x08ull, l32(src + 0x00ull));
    s32(dst + 0x0Cull, l32(src + 0x04ull));
    s32(dst + 0x10ull, l32(src + 0x08ull));
    s32(dst + 0x14ull, l32(src + 0x0Cull));
    s32(dst + 0x18ull, l32(src + 0x10ull));
    s8(dst + 0x1Cull, l8(src + 0x14ull));
    s8(dst + 0x20ull, l8(src + 0x15ull));
    s32(dst + 0x24ull, l32(src + 0x16ull));
    c.rax = 1ull;
    c.rsp += 8ull;
}

// postlift124: PE 0x02C46FB0..0x02C47055 (CAkParametricEQFXParams::SetParamsBlock, NO_PDATA).
static void override_02C46FB0(CPUContext& c) {
    const uint64_t dst = c.rcx, src = c.rdx;
    s32(dst + 0x08ull, l32(src + 0x00ull));
    s32(dst + 0x0Cull, l32(src + 0x04ull));
    s32(dst + 0x10ull, l32(src + 0x08ull));
    s32(dst + 0x14ull, l32(src + 0x0Cull));
    s8(dst + 0x18ull, l8(src + 0x10ull));
    s32(dst + 0x1Cull, l32(src + 0x11ull));
    s32(dst + 0x20ull, l32(src + 0x15ull));
    s32(dst + 0x24ull, l32(src + 0x19ull));
    s32(dst + 0x28ull, l32(src + 0x1Dull));
    s8(dst + 0x2Cull, l8(src + 0x21ull));
    s32(dst + 0x30ull, l32(src + 0x22ull));
    s32(dst + 0x34ull, l32(src + 0x26ull));
    s32(dst + 0x38ull, l32(src + 0x2Aull));
    s32(dst + 0x3Cull, l32(src + 0x2Eull));
    s8(dst + 0x40ull, l8(src + 0x32ull));
    s32(dst + 0x44ull, l32(src + 0x33ull));
    s8(dst + 0x48ull, l8(src + 0x37ull));
    s16(dst + 0x4Cull, 0x0101u);
    s8(dst + 0x4Eull, 1u);
    c.rax = 1ull;
    c.rsp += 8ull;
}

// postlift140: PE 0x0076FFDC..0x00770033 (quarantined JudyL chained chunk -> epilogue 0x0076F98F).
static void override_0076FFDC(CPUContext& c) {
    if (c.rax == 1ull) {
        c.r10 &= ~7ull;
        if (c.r12 > l64(c.r10)) {
            c.rax = 0ull;
        } else {
            const uint64_t val = l64(c.r10 + c.rdx * 8ull);
            s64(c.r8, val);
            const uint64_t pop_cnt = l64(c.r10);
            const uint64_t rcx = (uint64_t)l8(kImageBase + 0x034E69F9ull + pop_cnt) + c.r12;
            c.rcx = rcx;
            c.rax = c.r10 + rcx * 8ull;
        }
    } else {
        if (c.r9) {
            s32(c.r9, 6u);
            s32(c.r9 + 4ull, 0xC7u);
        }
        c.rax = ~0ull;
    }
    // Shared epilogue 0x0076F98F
    c.r12 = l64(c.rsp + 0x48ull);
    c.rbx = l64(c.rsp + 0x78ull);
    c.r14 = l64(c.rsp + 0x38ull);
    c.rsp += 0x60ull;
    c.rbp = pop64(c);
    c.rsp += 8ull;
}

// postlift136: PE 0x0209DAC0..0x0209DAD1 (NO_PDATA tail-jmp to sub_020A3860).
static void override_0209DAC0(CPUContext& c) {
    c.rcx += 0x98ull;
    if (l8(c.rcx + 0x74ull) != 0u) {
        ac_dispatch(c, 0x020A3860ull);
        return;
    }
    c.rsp += 8ull;
}

// postlift156: PE 0x00B3EC80..0x00B3F06C (3D float->u8 normalizer + mip generator).
// Works around emitter.py bug emitting 16-byte ldr q3 for scalar `mulss xmm0, dword [rdx+rax]`,
// which faults at page boundaries (far=0x7999e40000, x11=0x7999e3fff4).
static void override_00B3EC80(CPUContext& c) {
    const uint64_t orig_rsp = c.rsp;
    const uint64_t saved_rbx = c.rbx, saved_rbp = c.rbp, saved_rsi = c.rsi;
    const uint64_t saved_rdi = c.rdi, saved_r12 = c.r12, saved_r13 = c.r13;
    const uint64_t saved_r14 = c.r14, saved_r15 = c.r15;
    const uint64_t src_vec = c.rcx;
    const uint32_t dim = (uint32_t)c.rdx;
    const uint32_t mips = (uint32_t)c.r8;
    const uint64_t dst_vec = c.r9;

    const uint64_t src_ptr = l64(src_vec);
    const uint32_t cnt = l32(src_vec + 8ull);
    float mn = 3.4028234663852886e+38f;
    float mx = -3.4028234663852886e+38f;
    float sum = 0.0f;
    for (uint32_t i = 0; i < cnt; ++i) {
        const uint32_t bits = l32(src_ptr + (uint64_t)i * 4ull);
        float v = 0.0f; std::memcpy(&v, &bits, 4);
        sum += v;
        if (mn > v) mn = v;
        if (mx < v) mx = v;
    }
    constexpr float kEps = 9.999999747378752e-06f;
    float range = mx - mn;
    if (!(range > kEps)) range = kEps;
    const float scale = 1.0f / range;
    const float bias = -(scale * mn);
    const float mean = (cnt != 0u) ? (sum / (float)cnt) : 0.0f;
    const float shift = (0.5f - (mean * scale + bias)) + bias;

    uint32_t total = 0u;
    for (uint32_t m = 0; m < mips; ++m) {
        const uint32_t d = dim >> m;
        total += d * d * d;
    }
    if ((l32(dst_vec + 0xCull) & 0x1FFFFFFFu) < total) {
        c.rsp = orig_rsp - 0x48ull;
        s32(c.rsp + 0x20ull, 0u);
        s8(c.rsp + 0x28ull, 0u);
        s64(c.rsp + 0x30ull, l64(kImageBase + 0x047F3B80ull));
        s64(c.rsp + 0x38ull, 0ull);
        c.rcx = dst_vec;
        c.rdx = total;
        c.r8 = 1ull;
        c.r9 = 1ull;
        push64(c, 0x00B3EE0Cull); ac_dispatch(c, 0x0080E060ull);
        c.rsp = orig_rsp;
    }

    const uint64_t dst_ptr = l64(dst_vec);
    s32(dst_vec + 8ull, total);
    uint64_t cur = dst_ptr;
    for (uint32_t i = 0; i < cnt; ++i) {
        const uint32_t bits = l32(src_ptr + (uint64_t)i * 4ull);
        float v = 0.0f; std::memcpy(&v, &bits, 4);
        float t = v * scale + shift;
        if (!(t > 0.0f)) t = 0.0f;
        if (!(t < 1.0f)) t = 1.0f;
        s8(cur++, (uint8_t)(int64_t)(t * 255.0f));
    }

    const uint32_t last_mip = (mips > 0u) ? (mips - 1u) : 0u;
    uint64_t prev = dst_ptr;
    for (uint32_t m = 1u; m < last_mip; ++m) {
        const uint32_t d = dim >> m;
        const uint64_t mip_start = cur;
        const uint32_t pd = d * 2u;
        const uint32_t pslice = pd * pd;
        for (uint32_t z = 0; z < d; ++z) {
            for (uint32_t y = 0; y < d; ++y) {
                for (uint32_t x = 0; x < d; ++x) {
                    const uint32_t base = (z * 2u) * pslice + (y * 2u) * pd + (x * 2u);
                    uint32_t acc = 0u;
                    for (uint32_t dz = 0; dz < 2u; ++dz) {
                        for (uint32_t dy = 0; dy < 2u; ++dy) {
                            const uint32_t idx = base + dz * pslice + dy * pd;
                            acc += (uint32_t)l8(prev + idx) + (uint32_t)l8(prev + idx + 1u);
                        }
                    }
                    acc >>= 3;
                    s8(cur++, (uint8_t)(acc >= 255u ? 255u : acc));
                }
            }
        }
        prev = mip_start;
    }
    const uint32_t dlast = dim >> last_mip;
    const uint32_t nlast = dlast * dlast * dlast;
    if (nlast != 0u) {
        std::memset(reinterpret_cast<void*>(xlate(cur)), 0x80, nlast);
    }

    c.rbx = saved_rbx; c.rbp = saved_rbp; c.rsi = saved_rsi;
    c.rdi = saved_rdi; c.r12 = saved_r12; c.r13 = saved_r13;
    c.r14 = saved_r14; c.r15 = saved_r15;
    c.rsp = orig_rsp + 8ull;
}

// postlift160: PE 0x025E8326..0x025E8338 (quarantined epilogue of sub_025E8210).
static void override_025E8326(CPUContext& c) {
    s32(c.rsi + 0x2b8ull, l32(c.rsi + 0x2b8ull) & 0x1ffffu);
    c.rsp += 0x20ull;
    c.r14 = pop64(c);
    c.rsi = pop64(c);
    c.rbp = pop64(c);
    c.rsp += 8ull;
}

// postlift159: PE 0x00A465D0..0x00A4667D (NO_PDATA spinlocked per-frame 0xB0 entry allocator).
static void override_00A465D0(CPUContext& c) {
    const uint64_t obj = c.rcx;
    uint32_t* lock_p = (uint32_t*)xlate(obj + 0x1bcull);
    for (;;) {
        uint32_t expected = 0u;
        if (__atomic_load_n(lock_p, __ATOMIC_RELAXED) == 0u &&
            __atomic_compare_exchange_n(lock_p, &expected, 1u, false,
                                        __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            break;
        }
        __asm__ __volatile__("yield");
    }
    const uint64_t frame_id_addr = kImageBase + 0x047FF990ull;
    const uint64_t base_addr     = kImageBase + 0x047FF998ull;
    const uint64_t next_idx_addr = kImageBase + 0x047FF9A0ull;
    const uint32_t frame_id = l32(frame_id_addr);
    uint64_t entry = 0;
    if (l32(obj + 0x1b0ull) != frame_id) {
        const uint32_t idx = __atomic_fetch_add((uint32_t*)xlate(next_idx_addr), 1u, __ATOMIC_SEQ_CST);
        s32(obj + 0x1b8ull, l32(obj + 0x1b4ull));
        s32(obj + 0x1b4ull, idx);
        s32(obj + 0x1b0ull, l32(frame_id_addr));
        entry = l64(base_addr) + (uint64_t)(int64_t)(int32_t)idx * 0xb0ull;
        s64(entry + 0xa8ull, 0ull);
        s64(entry + 0x60ull, l64(obj + 0x1a8ull));
        s64(entry + 0x68ull, obj);
    } else {
        const int32_t idx = (int32_t)l32(obj + 0x1b4ull);
        entry = l64(base_addr) + (uint64_t)(int64_t)idx * 0xb0ull;
    }
    __atomic_store_n(lock_p, 0u, __ATOMIC_SEQ_CST);
    c.r9 = obj;
    c.rdx = obj + 0x1bcull;
    c.rax = entry;
    c.rsp += 8ull;
}

// postlift157: PE 0x02F9FC40..0x02F9FD01 (NO_PDATA lock-free 64-slot tagged freelist pop; stride 0x750).
static void override_02F9FC40(CPUContext& c) {
    const uint64_t pool = c.rcx;
    uint32_t* head_p = (uint32_t*)xlate(pool + 0xea10ull);
    uint32_t* slots = (uint32_t*)xlate(pool + 0xea14ull);
    uint32_t head = __atomic_load_n(head_p, __ATOMIC_SEQ_CST);
    uint32_t shift = 0u;
    for (;;) {
        const uint32_t idx = head & 0x3fu;
        const uint32_t next = __atomic_load_n(&slots[idx], __ATOMIC_RELAXED);
        const uint32_t desired = ((head & 0xffffffc0u) + 0x40u) | next;
        if (__atomic_compare_exchange_n(head_p, &head, desired, false,
                                        __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            __atomic_store_n(&slots[idx], 0x3fu, __ATOMIC_SEQ_CST);
            c.r10 = pool;
            c.r9 = head;
            c.rax = pool + 0x10ull + (uint64_t)idx * 0x750ull;
            c.rsp += 8ull;
            return;
        }
        const uint32_t n = 1u << shift;
        for (uint32_t s = 0; s < n; ++s) __asm__ __volatile__("yield");
        if (shift < 8u) ++shift;
    }
}

// postlift157: PE 0x02F9FD10..0x02F9FD88 (NO_PDATA sister lock-free freelist push).
static void override_02F9FD10(CPUContext& c) {
    const uint64_t pool = c.rcx;
    const int64_t idx = (int64_t)(int32_t)l32(c.rdx);
    uint32_t* head_p = (uint32_t*)xlate(pool + 0xea10ull);
    uint32_t* slot_p = (uint32_t*)xlate(pool + 0xea14ull + (uint64_t)(idx * 4));
    uint32_t head = __atomic_load_n(head_p, __ATOMIC_SEQ_CST);
    uint32_t shift = 0u;
    for (;;) {
        __atomic_store_n(slot_p, head & 0x3fu, __ATOMIC_SEQ_CST);
        const uint32_t desired = (head & 0xffffffc0u) | (uint32_t)idx;
        if (__atomic_compare_exchange_n(head_p, &head, desired, false,
                                        __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            c.rsp += 8ull;
            return;
        }
        const uint32_t n = 1u << shift;
        for (uint32_t s = 0; s < n; ++s) __asm__ __volatile__("yield");
        if (shift < 8u) ++shift;
    }
}

// postlift156: PE 0x01E97CAD..0x01E97CBE (quarantined pure epilogue; jump table at 0x01E97CC0).
static void override_01E97CAD(CPUContext& c) {
    const uint64_t r11 = c.rsp + 0x70ull;
    c.r11 = r11;
    c.rbx = l64(r11 + 0x10ull);
    c.rsi = l64(r11 + 0x18ull);
    c.rsp = r11;
    c.rdi = pop64(c);
    c.rsp += 8ull;
}

// postlift155: remaining switch cases of sub_00857AC0 (0x14/0x15/0x1A/0x1B).
static void epilogue_00857AC0(CPUContext& c, uint64_t entry_rsp);
static void override_00857C85(CPUContext& c) {
    const uint64_t entry_rsp = c.rsp;
    const uint64_t rbx = c.rbx, rsi = c.rsi;
    const uint64_t arg5 = l64(entry_rsp + 0xD0ull);
    if ((c.r9 & 0xFFu) == 0u) {
        if (arg5 != 0ull) {
            c.rcx = rbx; c.rdx = l64(rsi); c.r8 = 0ull;
            push64(c, 0x00857E39ull); ac_dispatch(c, 0x00873F40ull);
        } else {
            s64(rbx, l64(rsi));
        }
        epilogue_00857AC0(c, entry_rsp);
        return;
    }
    const uint64_t obj = l64(rsi);
    if (obj == 0ull) {
        s64(rbx, 0ull);
        epilogue_00857AC0(c, entry_rsp);
        return;
    }
    if (arg5 != 0ull) {
        c.rcx = obj; c.rdx = l64(rbx); c.r8 = l32(arg5);
        push64(c, 0x00857CAFull); ac_dispatch(c, l64(l64(obj) + 0x18ull));
        s64(rbx, c.rax);
    } else {
        c.rcx = 0ull; c.rdx = 1ull;
        push64(c, 0x00857CCEull); ac_dispatch(c, 0x00854F00ull);
        const uint64_t o2 = l64(rsi);
        c.rcx = o2; c.rdx = l64(rbx); c.r8 = 0ull;
        push64(c, 0x00857CDDull); ac_dispatch(c, l64(l64(o2) + 0x18ull));
        s64(rbx, c.rax);
        push64(c, 0x00857CE5ull); ac_dispatch(c, 0x0085EEB0ull);
    }
    epilogue_00857AC0(c, entry_rsp);
}

static void override_00857CEE(CPUContext& c) {
    const uint64_t entry_rsp = c.rsp;
    const uint64_t rbx = c.rbx, rsi = c.rsi;
    const uint64_t arg5 = l64(entry_rsp + 0xD0ull);
    if ((c.r9 & 0xFFu) == 0u) {
        if (arg5 != 0ull) {
            c.rcx = rbx; c.rdx = l64(rsi); c.r8 = 0ull;
            push64(c, 0x00857E39ull); ac_dispatch(c, 0x00873F40ull);
        } else {
            s64(rbx, l64(rsi));
        }
        epilogue_00857AC0(c, entry_rsp);
        return;
    }
    const uint64_t rcx_arg = l64(entry_rsp + 0xB0ull);
    c.rcx = l64(kImageBase + 0x047B0820ull);
    c.rdx = l32(rcx_arg);
    c.r8 = 0ull;
    push64(c, 0x00857D19ull); ac_dispatch(c, 0x00770B10ull);
    const uint64_t rdi_tbl = c.rax ? l64(c.rax) : 0ull;
    if (l64(rsi) == 0ull || rdi_tbl == 0ull || l64(rdi_tbl + 0x68ull) == 0ull) {
        s64(rbx, 0ull);
        epilogue_00857AC0(c, entry_rsp);
        return;
    }
    if (arg5 == 0ull) {
        c.rcx = 0ull; c.rdx = 1ull;
        push64(c, 0x00857DB4ull); ac_dispatch(c, 0x00854F00ull);
    }
    if (l64(rbx) == 0ull) {
        const uint32_t sz = l32(rdi_tbl + 0x28ull);
        const uint32_t al = (uint32_t)(l8(rdi_tbl + 0xAEull) & 0x7Fu);
        c.rcx = sz; c.rdx = al; c.r8 = l64(kImageBase + 0x047F3B80ull);
        push64(c, arg5 ? 0x00857D64ull : 0x00857DD5ull); ac_dispatch(c, 0x00897A90ull);
        c.rcx = sz; c.rdx = 1ull; c.r8 = c.rax;
        push64(c, arg5 ? 0x00857D73ull : 0x00857DE4ull); ac_dispatch(c, 0x00840310ull);
        const uint64_t obj = c.rax;
        c.rcx = obj;
        push64(c, arg5 ? 0x00857D81ull : 0x00857DF2ull); ac_dispatch(c, l64(rdi_tbl + 0x58ull));
        const uint64_t mgr = l64(l64(kImageBase + 0x047A6990ull));
        c.rcx = mgr;
        push64(c, arg5 ? 0x00857D91ull : 0x00857E02ull); ac_dispatch(c, l64(l64(mgr) + 0x60ull));
        s64(rbx, obj);
    }
    c.rcx = l64(rsi); c.rdx = l64(rbx); c.r8 = arg5 ? (uint64_t)l32(arg5) : 0ull;
    push64(c, arg5 ? 0x00857DA6ull : 0x00857E16ull); ac_dispatch(c, l64(rdi_tbl + 0x68ull));
    if (arg5 == 0ull) {
        push64(c, 0x00857E1Bull); ac_dispatch(c, 0x0085EEB0ull);
    }
    epilogue_00857AC0(c, entry_rsp);
}

static void override_00857E46(CPUContext& c) {
    const uint64_t entry_rsp = c.rsp;
    if (c.rsi != c.rbx) {
        const uint64_t s = l64(c.rsi);
        c.rcx = c.rbx;
        c.rdx = s ? s : (kImageBase + 0x034C83B6ull);
        push64(c, 0x00857E68ull); ac_dispatch(c, 0x007FF8E0ull);
    }
    epilogue_00857AC0(c, entry_rsp);
}

static void override_00857E6D(CPUContext& c) {
    const uint64_t entry_rsp = c.rsp;
    if (c.rsi != c.rbx) {
        const uint64_t s = l64(c.rsi);
        c.rcx = c.rbx;
        c.rdx = s ? s : (kImageBase + 0x034C97C0ull);
        push64(c, 0x00857E8Full); ac_dispatch(c, 0x007FF9A0ull);
    }
    epilogue_00857AC0(c, entry_rsp);
}

// postlift152: mid-chunk switch cases of sub_00857AC0 (table 0x008582AC):
// 0x00857B35 (0x12/0x1E), 0x00857B5D (0x1C), 0x00857BCF (0x13), 0x00857C12 (0x16).
static void epilogue_00857AC0(CPUContext& c, uint64_t entry_rsp) {
    c.rsp = entry_rsp;
    c.rbp = l64(c.rsp + 0xB8ull);
    c.rsp += 0x90ull;
    c.rdi = pop64(c);
    c.rsi = pop64(c);
    c.rbx = pop64(c);
    c.rsp += 8ull;
}

static void override_00857B35(CPUContext& c) {
    const uint64_t entry_rsp = c.rsp;
    const uint64_t arg5 = l64(entry_rsp + 0xD0ull);
    c.rcx = c.rbx;
    c.rdx = c.rsi;
    if (arg5 != 0ull) {
        c.r8 = 0ull;
        push64(c, 0x00857B4Eull); ac_dispatch(c, 0x0086AEF0ull);
    } else {
        push64(c, 0x00857B58ull); ac_dispatch(c, 0x00915AB0ull);
    }
    epilogue_00857AC0(c, entry_rsp);
}

static void override_00857B5D(CPUContext& c) {
    const uint64_t entry_rsp = c.rsp;
    const uint64_t arg5 = l64(entry_rsp + 0xD0ull);
    const uint8_t arg6 = l8(entry_rsp + 0xD8ull);
    const uint64_t rbx = c.rbx, rsi = c.rsi;
    if (arg5 != 0ull) {
        if (arg6 != 0u) {
            c.rcx = rbx; c.rdx = rsi; c.r8 = l32(arg5);
            push64(c, 0x00857B82ull); ac_dispatch(c, 0x00840480ull);
        } else {
            c.rcx = rbx; c.rdx = rsi; c.r8 = 0ull;
            push64(c, 0x00857B8Full); ac_dispatch(c, 0x00876630ull);
        }
    } else if (arg6 != 0u) {
        c.rcx = 0ull; c.rdx = 1ull;
        push64(c, 0x00857BA7ull); ac_dispatch(c, 0x00854F00ull);
        c.rcx = rbx; c.rdx = rsi; c.r8 = 0ull;
        push64(c, 0x00857BB5ull); ac_dispatch(c, 0x00840480ull);
        push64(c, 0x00857BBAull); ac_dispatch(c, 0x0085EEB0ull);
    } else {
        c.rcx = rbx; c.rdx = rsi;
        push64(c, 0x00857BCAull); ac_dispatch(c, 0x0084ED50ull);
    }
    epilogue_00857AC0(c, entry_rsp);
}

static void override_00857BCF(CPUContext& c) {
    const uint64_t entry_rsp = c.rsp;
    const uint64_t arg5 = l64(entry_rsp + 0xD0ull);
    const uint64_t rbx = c.rbx, rsi = c.rsi;
    if (arg5 != 0ull) {
        c.rcx = rsi; c.rdx = rbx; c.r8 = l32(arg5);
        push64(c, 0x00857BEBull); ac_dispatch(c, l64(l64(rsi) + 0x18ull));
    } else {
        c.rcx = 0ull; c.rdx = 1ull;
        push64(c, 0x00857BF9ull); ac_dispatch(c, 0x00854F00ull);
        c.rcx = rsi; c.rdx = rbx; c.r8 = 0ull;
        push64(c, 0x00857C08ull); ac_dispatch(c, l64(l64(rsi) + 0x18ull));
        push64(c, 0x00857C0Dull); ac_dispatch(c, 0x0085EEB0ull);
    }
    epilogue_00857AC0(c, entry_rsp);
}

static void override_00857C12(CPUContext& c) {
    const uint64_t entry_rsp = c.rsp;
    const uint64_t arg5 = l64(entry_rsp + 0xD0ull);
    const uint64_t rbx = c.rbx, rsi = c.rsi, rdi = c.rdi;
    uint64_t rdx_key = (uint64_t)(uint32_t)c.rdx;
    if (arg5 == 0ull) {
        c.rcx = 0ull; c.rdx = 1ull;
        push64(c, 0x00857C57ull); ac_dispatch(c, 0x00854F00ull);
        rdx_key = (uint64_t)l32(rdi);
    }
    c.rcx = l64(kImageBase + 0x047B0820ull);
    c.rdx = rdx_key;
    c.r8 = 0ull;
    push64(c, arg5 ? 0x00857C30ull : 0x00857C6Aull);
    ac_dispatch(c, 0x00770B10ull);
    const uint64_t tbl = c.rax ? l64(c.rax) : 0ull;
    c.rcx = rsi; c.rdx = rbx;
    c.r8 = arg5 ? (uint64_t)l32(arg5) : 0ull;
    push64(c, arg5 ? 0x00857C4Cull : 0x00857C7Eull);
    ac_dispatch(c, l64(tbl + 0x68ull));
    if (arg5 == 0ull) {
        push64(c, 0x00857C83ull); ac_dispatch(c, 0x0085EEB0ull);
    }
    epilogue_00857AC0(c, entry_rsp);
}

// postlift151: PE 0x008580C2..0x008582AA (quarantined type-sized copy + epilogue).
static void override_008580C2(CPUContext& c) {
    const uint64_t r8 = c.r8;
    size_t n = 0;
    if (r8 == 0xDull || r8 == 0xEull) {
        n = 16;
    } else if (r8 == 0x10ull) {
        n = 64;
    } else {
        n = (size_t)l16(kImageBase + 0x03C10038ull + r8 * 2ull);
    }
    if (n != 0) std::memmove(reinterpret_cast<void*>(xlate(c.rbx)),
                             reinterpret_cast<const void*>(xlate(c.rsi)), n);
    c.rdx = n;
    c.rax = c.rbx;
    c.rsp += 0x90ull;
    c.rdi = pop64(c);
    c.rsi = pop64(c);
    c.rbx = pop64(c);
    c.rsp += 8ull;
}

// postlift149: PE 0x00A49F00..0x00A49F0D (NO_PDATA tail-jmp to sub_00A4FBC0).
static void override_00A49F00(CPUContext& c) {
    if ((l8(c.rcx + 0x1ABull) & 2u) == 0u) {
        ac_dispatch(c, 0x00A4FBC0ull);
        return;
    }
    c.rsp += 8ull;
}

// postlift146: PE 0x020E63A0..0x020E63BC (NO_PDATA weak-ptr tail-jmp to sub_020E6460).
static void override_020E63A0(CPUContext& c) {
    const uint64_t rax = l64(c.rcx + 0x438ull);
    const int64_t mask = (int64_t)(l64(rax + 8ull) << 32) >> 63;
    const uint64_t target = (uint64_t)mask & l64(rax);
    if (target != 0ull) {
        c.rcx = target;
        ac_dispatch(c, 0x020E6460ull);
        return;
    }
    c.rcx = 0ull;
    c.rsp += 8ull;
}

// postlift135: PE 0x020E7540..0x020E755C (NO_PDATA tail-jmp to sub_020F0A80).
static void override_020E7540(CPUContext& c) {
    const uint64_t rax = l64(c.rcx + 0x438ull);
    const int64_t mask = (int64_t)(l64(rax + 8ull) << 32) >> 63;
    const uint64_t target = (uint64_t)mask & l64(rax);
    if (target != 0ull) {
        c.rcx = target;
        ac_dispatch(c, 0x020F0A80ull);
        return;
    }
    c.rcx = 0ull;
    c.rsp += 8ull;
}

// postlift134: PE 0x014F5330..0x014F5438 (sparsehash::erase(iterator) returning next iterator).
// Bypasses systemic emitter.py:841 bug (movq [mem], xmm emits s64(..., u32[0]) instead of u64[0]).
static void override_014F5330(CPUContext& c) {
    const uint64_t self = c.rcx;
    const uint64_t out_it = c.rdx;
    const uint64_t in_it = c.r8;
    const uint64_t saved_rsp = c.rsp;
    uint8_t copy[0x48];
    std::memcpy(copy, reinterpret_cast<const void*>(xlate(in_it)), 0x48);
    std::memcpy(reinterpret_cast<void*>(xlate(out_it)), copy, 0x48);
    c.rsp = saved_rsp - 0x88ull; // keeps callee entry rsp % 16 == 8 after push64
    c.rcx = out_it;
    push64(c, 0x014F538Aull);
    ac_dispatch(c, 0x014D5690ull);
    const uint64_t tmp = saved_rsp - 0x68ull; // c.rsp + 0x20 (above shadow space)
    std::memcpy(reinterpret_cast<void*>(xlate(tmp)), copy, 0x48);
    c.rcx = self;
    c.rdx = tmp;
    push64(c, 0x014F541Dull);
    ac_dispatch(c, 0x01501E90ull);
    c.rax = out_it;
    c.rsp = saved_rsp + 8ull;
}

// postlift134: PE 0x02C85F80..0x02C85FD8 (NO_PDATA Wwise refcount decrement -> tail-jmp 0x02C861A0).
static void override_02C85F80(CPUContext& c) {
    const uint64_t p = l64(c.rcx + 0x60ull);
    if (p != 0ull) {
        s16(p + 0x9Cull, (uint16_t)(l16(p + 0x9Cull) - 1u));
        if ((c.rdx & 0xFFu) != 0u) {
            s16(p + 0x9Eull, (uint16_t)(l16(p + 0x9Eull) - 1u));
        }
        const uint64_t p2 = l64(c.rcx + 0x60ull);
        if ((int16_t)l16(p2 + 0x98ull) <= 0 &&
            (int16_t)l16(p2 + 0x9Cull) <= 0 &&
            l16(p2 + 0x90ull) == 0u &&
            l16(p2 + 0x92ull) == 0u &&
            l64(p2 + 0x18ull) == 0ull &&
            l32(p2 + 0x08ull) == 0u) {
            ac_dispatch(c, 0x02C861A0ull);
            return;
        }
    }
    c.rsp += 8ull;
}

// postlift129: PE 0x02CD8CE0..0x02CD8CF5 (NO_PDATA tail-jump to sub_02CD8D00).
static void override_02CD8CE0(CPUContext& c) {
    if (c.rdx && l64(c.rdx) != 0ull) {
        const uint64_t p = l64(c.rcx + 0x10ull);
        if (p && l64(p + 0x68ull) != 0ull) {
            ac_dispatch(c, 0x02CD8D00ull);
            return;
        }
    }
    c.rsp += 8ull;
}

// postlift129: PE 0x00760170..0x007601D8 (quarantined JudyL chained chunk -> epilogue 0x0075E5A4).
static void override_00760170(CPUContext& c) {
    if (c.rax == 6ull) {
        c.rbx &= ~7ull;
        const uint64_t r9 = l64(c.rbx) + 1ull;
        c.r8 = c.rsi;
        c.rcx = c.rbx + 8ull;
        c.rdx = r9;
        c.r9 = r9;
        push64(c, 0x0076018Full);
        ac_dispatch(c, 0x0076F050ull);
        const int32_t eax = (int32_t)(uint32_t)c.rax;
        if (eax >= 0) {
            c.rax = 1ull;
        } else {
            const uint32_t ecx = ~(uint32_t)eax;
            if ((uint64_t)(int64_t)(int32_t)ecx >= r9) {
                c.rax = 0ull;
            } else {
                const uint32_t idx = ecx + 1u;
                s64(c.rdi, l64(c.rbx + (uint64_t)(int64_t)(int32_t)idx * 8ull));
                c.rax = 1ull;
            }
        }
    } else {
        if (c.r8) {
            s32(c.r8, 5u);
            s32(c.r8 + 4ull, 0x236u);
        }
        c.rax = 0xFFFFFFFFull;
    }
    // Shared epilogue 0x0075E5A4
    c.rsi = l64(c.rsp + 0xC0ull);
    c.rsp += 0x90ull;
    c.r13 = pop64(c);
    c.r12 = pop64(c);
    c.rdi = pop64(c);
    c.rbx = pop64(c);
    c.rbp = pop64(c);
    c.rsp += 8ull;
}

// postlift128: PE 0x02CEAC80..0x02CEAC9F & 0x02CEAEA0..0x02CEAEBF (Wwise FX/bank bool readers).
// Raw PE contains `ff c0` (inc eax) instead of `48 ff c0` (inc rax), zeroing bits [63:32] of >4 GiB
// bank cursor pointers (e.g., 0x7b1b5a84b0 -> 0x1b5a84b1). Perform full 64-bit pointer increment.
static void override_02CEAC80(CPUContext& c) {
    const uint64_t p = l64(c.rdx);
    const uint8_t b = l8(p);
    s64(c.rdx, p + 1ull);
    s8(c.rcx + 0x50ull, b ? 1u : 0u);
    c.rax = 1ull;
    c.rsp += 8ull;
}

static void override_02CEAEA0(CPUContext& c) {
    const uint64_t p = l64(c.rdx);
    const uint8_t b = l8(p);
    s64(c.rdx, p + 1ull);
    s8(c.rcx + 0x30ull, b ? 1u : 0u);
    c.rax = 1ull;
    c.rsp += 8ull;
}

// postlift125: PE 0x02C48DD0..0x02C48E53 (CAkPeakLimiterFXParams::SetParamsBlock).
// Quarantined (poisoned_unwind_info); exact bitwise copy + powf(10.0f, dB * 0.05f).
// Note: pure Wwise epilogues 0x02C705C0 and 0x02CA62EF are already overridden (postlift103).
static void override_02C48DD0(CPUContext& c) {
    const uint64_t dst = c.rcx, src = c.rdx;
    s32(dst + 0x08ull, l32(src + 0x00ull));
    s32(dst + 0x0Cull, l32(src + 0x04ull));
    s32(dst + 0x1Cull, l32(src + 0x08ull));
    s32(dst + 0x10ull, l32(src + 0x0Cull));
    const uint32_t db_bits = l32(src + 0x10ull);
    float db = 0.0f;
    std::memcpy(&db, &db_bits, 4);
    const float lin = std::pow(10.0f, db * 0.05000000074505806f);
    uint32_t lin_bits = 0;
    std::memcpy(&lin_bits, &lin, 4);
    s32(dst + 0x14ull, lin_bits);
    s8(dst + 0x20ull, l8(src + 0x14ull));
    s8(dst + 0x21ull, l8(src + 0x15ull));
    s8(dst + 0x18ull, 1u);
    s8(dst + 0x22ull, 1u);
    c.rax = 1ull;
    c.rsp += 8ull;
}

// postlift87: PE 0x014EFAA0..0x014EFB1C (SoundSystem startup bank load).
// When Init.bnk is missing, original tears down Wwise ([0x05283240]=0, [0x04279980]=0)
// while leaving static [0x04278FF0]=1, causing 0x014F1FC0->0x014ECDD0->0x02CA6800(NULL).
// Clear [0x04278FF0]=0 strictly on the Init.bnk-failed teardown path so staged audio
// continues working untouched when sounddata/PC is present.
static void override_014EFAA0(CPUContext& c) {
    const uint64_t mgr = c.rcx;
    if (l8(mgr + 0x17Full) == 0u) {
        c.rsp += 8ull;
        return;
    }
    const uint64_t saved_rdi = c.rdi;
    const uint64_t saved_rbx = c.rbx;
    c.rdi = mgr;
    push64(c, saved_rdi);
    c.rsp -= 0x20ull;
    c.rcx = c.rdi;
    push64(c, 0x014EFABCull);
    ac_dispatch(c, 0x014DDB00ull);
    // postlift120: VFS device [0x0479FBC8]+0x328 only matches "\\" or "C:\";
    // Wwise sets m_szBasePath (io+0x20) to "sounddata/PC/" without a drive prefix.
    {
        const uint64_t io = l64(c.rdi + 0x38ull);
        if (io) {
            uint16_t w[260]{};
            size_t len = 0;
            bool has_colon = false;
            for (; len < 259; ++len) {
                w[len] = l16(io + 0x20ull + len * 2ull);
                if (w[len] == 0) break;
                if (w[len] == (uint16_t)':') has_colon = true;
            }
            const bool is_sounddata =
                len >= 10 &&
                (w[0] == 's' || w[0] == 'S') && w[1] == 'o' && w[2] == 'u' &&
                w[3] == 'n' && w[4] == 'd' && w[5] == 'd' && w[6] == 'a' &&
                w[7] == 't' && w[8] == 'a' && (w[9] == '/' || w[9] == '\\');
            if (is_sounddata && !has_colon && len + 3 < 260) {
                s16(io + 0x20ull, (uint16_t)'C');
                s16(io + 0x22ull, (uint16_t)':');
                s16(io + 0x24ull, (uint16_t)'/');
                for (size_t k = 0; k <= len; ++k) {
                    s16(io + 0x26ull + k * 2ull, w[k]);
                }
                char orig[128]{};
                for (size_t k = 0; k < len && k < 127; ++k) orig[k] = (w[k] < 128) ? (char)w[k] : '?';
                __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                                    "audio-p120: base20 '%s' -> 'C:/%s'", orig, orig);
            }
        }
    }
    for (uint32_t i = 0; i < 2u; ++i) {
        c.rcx = c.rdi;
        c.rdx = (uint64_t)i;
        push64(c, 0x014EFACAull);
        ac_dispatch(c, 0x014F0FC0ull);
    }
    uint32_t pck_total = l32(c.rdi + 0x120ull) >> 17;
    uint32_t pck_ok = 0;
    const uint64_t pck_arr = l64(c.rdi + 0x118ull);
    if (pck_arr) {
        for (uint32_t i = 0; i < pck_total && i < 256u; ++i) {
            if (l32(pck_arr + (uint64_t)i * 0x18ull + 8ull) != 0xFFFFFFFFu) ++pck_ok;
        }
    }
    c.rbx = saved_rbx;
    if (l8(c.rdi + 0x30ull) == 0u) {
        c.rcx = c.rdi;
        c.rdx = kImageBase + 0x035EB610ull; // L"Init.bnk"
        push64(c, 0x014EFAEBull);
        ac_dispatch(c, 0x014F0800ull);
        const uint8_t init_ok = (uint8_t)c.rax;
        if (init_ok == 0u) {
            c.rcx = c.rdi;
            push64(c, 0x014EFB10ull);
            ac_dispatch(c, 0x014FA680ull);
            s8(kImageBase + 0x04279980ull, 0u);
            s8(kImageBase + 0x04278FF0ull, 0u);
            __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                                "[STUB:headless-audio] Init.bnk missing (pck_mounted=%u/%u) -> [0x04278FF0]=0",
                                pck_ok, pck_total);
            c.rsp += 0x20ull;
            c.rdi = pop64(c);
            c.rsp += 8ull;
            return;
        }
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                            "audio-p120: [REAL] Init.bnk loaded! pck_mounted=%u/%u flag_4278FF0=%u",
                            pck_ok, pck_total, (unsigned)l8(kImageBase + 0x04278FF0ull));
        s8(c.rdi + 0x30ull, 1u);
    }
    c.rcx = c.rdi;
    c.rdx = 1ull;
    c.rsp += 0x20ull;
    c.rdi = pop64(c);
    ac_dispatch(c, 0x014F09E0ull);
}

// postlift80: the only 3 quarantined epilogues in PE 0x00D40000..0x00D70000
// (each sits immediately before an embedded switch table).
static void override_00D55E9A(CPUContext& c) {
    c.rsp += 0xB8ull;
    c.rsi = pop64(c);
    c.rbp = pop64(c);
    c.rsp += 8ull;
}

static void override_00D567BE(CPUContext& c) {
    c.rsp += 0x50ull;
    c.rsi = pop64(c);
    c.rsp += 8ull;
}

static void override_00D56E6C(CPUContext& c) {
    c.rsp += 0x20ull;
    c.rbx = pop64(c);
    c.rsp += 8ull;
}

// postlift79: the only 2 quarantined epilogues in PE 0x006F0000..0x00705000
// (0x006FBA3D tail of 0x006FB910 before switch table 0x006FBA60; 0x006FFB96 sibling).
static void override_006FBA3D(CPUContext& c) {
    const uint32_t eax = l32(c.r15 + 0x10ull) & 0x1FFFFFFFu;
    const uint32_t ebx = (uint32_t)(c.rbx & 0xFFFFFFFFull);
    s32(c.r15 + 0x2Cull, ebx);
    const uint32_t sum = eax + ebx;
    s32(c.r15 + 0x28ull, sum);
    c.rax = sum;
    c.rsp += 0x20ull;
    c.r15 = pop64(c);
    c.r14 = pop64(c);
    c.r12 = pop64(c);
    c.rsi = pop64(c);
    c.rbx = pop64(c);
    c.rsp += 8ull;
}

static void override_006FFB96(CPUContext& c) {
    c.rbx = l64(c.rsp + 0x150ull);
    c.rsp += 0x110ull;
    c.r15 = pop64(c);
    c.r13 = pop64(c);
    c.rdi = pop64(c);
    c.rsi = pop64(c);
    c.rbp = pop64(c);
    c.rsp += 8ull;
}

// postlift78: NO_PDATA conditional tail-jump thunk PE 0x0111EDD0..0x0111EDF5
// -> 0x01125E50 or 0x01126B50 (or ret if [rcx+0x148] == 0).
static void override_0111EDD0(CPUContext& c) {
    const uint64_t rdx = l64(c.rcx + 0x148ull);
    c.rdx = rdx;
    if (rdx == 0ull) {
        c.rsp += 8ull;
        return;
    }
    const uint32_t eax = l32(rdx + 8ull) >> 28;
    c.rax = eax;
    const uint64_t target =
        (((eax & 1u) != 0u) && l8(rdx + 0x2Aull) != 0u) ? 0x01125E50ull : 0x01126B50ull;
    ac_dispatch(c, target);
}

// postlift77: quarantined epilogues PE 0x00663739 (tail of 0x00663280) and
// PE 0x00660A0B (both immediately precede embedded switch tables).
static void override_00663739(CPUContext& c) {
    c.rsp += 0x50ull;
    c.rsi = pop64(c);
    c.rbx = pop64(c);
    c.rbp = pop64(c);
    c.rsp += 8ull;
}

static void override_00660A0B(CPUContext& c) {
    c.rdi = l64(c.rsp + 0x140ull);
    c.rsp += 0x120ull;
    c.rbp = pop64(c);
    c.rsp += 8ull;
}

// postlift76: quarantined Variant::Convert PE 0x00663AF0..0x00664298
// (embedded jump table 0x00664210 + byte map 0x00664254).
static uint64_t variant_meta_key_663af0(uint64_t q) {
    return (q & 0xFFFFFFFF00000000ull) | (q & 0xFFFFull);
}

static uint64_t variant_ptr_663af0(uint64_t v) {
    return (l8(v + 9ull) == 0u)
               ? 0ull
               : (((l8(v + 0xAull) & 0x10u) != 0u) ? v : l64(v));
}

static uint64_t variant_dec_dim_663af0(uint64_t m) {
    uint64_t k = variant_meta_key_663af0(m);
    const int8_t dim = (int8_t)(k & 0xFFull);
    if (dim > 0) k = (k & ~0xFFull) | (uint64_t)(uint8_t)(dim - 1);
    return k;
}

static void override_00663AF0(CPUContext& c) {
    const uint64_t sv_rbx = c.rbx, sv_rbp = c.rbp, sv_rsi = c.rsi, sv_rdi = c.rdi;
    uint64_t src = c.rcx;
    uint64_t dst = c.rdx;
    const uint32_t mode = (uint32_t)(c.r8 & 0xFFFFFFFFull);
    uint64_t arg4 = c.r9;

    const uint64_t frame_rsp = c.rsp - 0x20ull; // push rbp,rbx,rsi,rdi
    c.rsp = frame_rsp - 0x68ull;
    const uint64_t loc_v1 = frame_rsp - 0x38ull;
    const uint64_t loc_v2 = frame_rsp - 0x28ull;
    const uint64_t loc_v3 = frame_rsp - 0x18ull;
    const uint64_t loc_meta = frame_rsp + 0x30ull;
    const uint64_t loc_u32 = frame_rsp + 0x28ull;

    auto finish = [&](uint32_t ret_val) {
        c.rax = ret_val;
        c.rsp = frame_rsp + 0x20ull;
        c.rbx = sv_rbx;
        c.rbp = sv_rbp;
        c.rsi = sv_rsi;
        c.rdi = sv_rdi;
        c.rsp += 8ull;
    };

    auto tail_call = [&](uint64_t target) {
        c.rcx = src;
        c.rdx = dst;
        c.r8 = mode;
        c.rsp = frame_rsp + 0x20ull;
        c.rbx = sv_rbx;
        c.rbp = sv_rbp;
        c.rsi = sv_rsi;
        c.rdi = sv_rdi;
        ac_dispatch(c, target);
    };

    auto call_dtor = [&](uint64_t v) {
        c.rcx = v;
        push64(c, 0x00663E65ull);
        ac_dispatch(c, 0x0065A3F0ull);
    };

    auto call_recurse = [&](uint64_t s, uint64_t d, uint32_t m, uint64_t a4) -> int32_t {
        c.rcx = s;
        c.rdx = d;
        c.r8 = m;
        c.r9 = a4;
        push64(c, 0x00663D40ull);
        ac_dispatch(c, 0x00663AF0ull);
        return (int32_t)(c.rax & 0xFFFFFFFFull);
    };

    auto assign_meta = [&](uint64_t target_obj, uint64_t src_var, uint64_t meta_ptr) {
        const uint64_t sp_ptr = variant_ptr_663af0(src_var);
        const uint16_t flags_src = l16(src_var + 0xAull);
        c.rcx = target_obj;
        c.rdx = meta_ptr;
        c.r8 = sp_ptr;
        c.r9 = (uint64_t)(flags_src & 0x00FFu);
        push64(c, 0x00664054ull);
        ac_dispatch(c, 0x00662020ull);
        const uint16_t dst_fl = (uint16_t)((l16(target_obj + 0xAull) & 0x00FFu) |
                                           (flags_src & 0xFF00u));
        s16(target_obj + 0xAull, dst_fl);
    };

    if (variant_meta_key_663af0(l64(src + 8ull)) ==
        variant_meta_key_663af0(l64(dst + 8ull))) {
        if (mode == 2u) {
            c.rcx = src;
            c.rdx = dst;
            push64(c, 0x00663C6Aull);
            ac_dispatch(c, 0x00663280ull);
        }
        finish(3u);
        return;
    }

    for (int unwrap_guard = 0; unwrap_guard < 32; ++unwrap_guard) {
        const uint64_t src_m = l64(src + 8ull);
        const uint64_t dst_m = l64(dst + 8ull);
        const uint8_t src_tag = (uint8_t)((src_m >> 8) & 0xFFu);
        const uint8_t dst_tag = (uint8_t)((dst_m >> 8) & 0xFFu);
        if (src_tag == 0u || dst_tag == 0u) { finish(0u); return; }

        const bool src_arr = ((int8_t)(src_m & 0xFFu) >= 1);
        const bool dst_arr = ((int8_t)(dst_m & 0xFFu) >= 1);
        if (src_arr != dst_arr) {
            if (src_arr) { finish(0u); return; }
            s64(loc_v1, 0ull);
            s64(loc_v1 + 8ull, 0ull);
            if (mode == 0u) {
                s64(loc_meta, variant_dec_dim_663af0(dst_m));
                s64(loc_v2, 0ull);
                s64(loc_v2 + 8ull, 0ull);
                c.rcx = loc_v2;
                c.rdx = loc_meta;
                c.r8 = 0ull;
                c.r9 = 4ull;
                push64(c, 0x006640D8ull);
                ac_dispatch(c, 0x00662020ull);
                call_dtor(loc_v1);
                s64(loc_v1, l64(loc_v2));
                s64(loc_v1 + 8ull, l64(loc_v2 + 8ull));
                s64(loc_v2, 0ull);
                s64(loc_v2 + 8ull, 0ull);
                call_dtor(loc_v2);
            } else if (mode == 1u) {
                s32(loc_u32, 0u);
                s64(c.rsp + 0x20ull, loc_u32);
                c.rcx = dst;
                c.rdx = 1ull;
                c.r8 = 1ull;
                c.r9 = 1ull;
                push64(c, 0x0066411Full);
                ac_dispatch(c, 0x006689C0ull);
                c.rcx = dst;
                c.rdx = loc_v3;
                c.r8 = 0ull;
                push64(c, 0x0066412Eull);
                ac_dispatch(c, 0x00660180ull);
                const uint64_t elem = c.rax;
                call_dtor(loc_v1);
                s64(loc_v1, l64(elem));
                s64(loc_v1 + 8ull, l64(elem + 8ull));
                s64(elem, 0ull);
                s64(elem + 8ull, 0ull);
                call_dtor(loc_v3);
            }
            const int32_t rc = call_recurse(src, loc_v1, mode, 0ull);
            if (rc == 3) {
                if (mode == 1u) {
                    assign_meta(arg4, loc_v1, loc_v1 + 8ull);
                    call_dtor(loc_v1);
                    finish(4u);
                    return;
                }
                call_dtor(loc_v1);
                finish(2u);
                return;
            }
            call_dtor(loc_v1);
            finish((uint32_t)rc);
            return;
        }

        if (dst_tag == 0x1Fu) {
            if (mode == 2u) {
                assign_meta(variant_ptr_663af0(dst), src, src + 8ull);
            }
            finish(3u);
            return;
        }

        if (src_arr && dst_arr) {
            if (mode != 2u &&
                (variant_ptr_663af0(src) == 0ull || variant_ptr_663af0(dst) == 0ull)) {
                if (mode != 0u) { finish(0u); return; }
                s64(loc_meta, variant_dec_dim_663af0(dst_m));
                s64(loc_v3, 0ull);
                s64(loc_v3 + 8ull, 0ull);
                c.rcx = loc_v3;
                c.rdx = loc_meta;
                c.r8 = 0ull;
                c.r9 = 0ull;
                push64(c, 0x00663CF3ull);
                ac_dispatch(c, 0x00662020ull);
                s64(loc_v1, variant_dec_dim_663af0(src_m));
                s64(loc_v2, 0ull);
                s64(loc_v2 + 8ull, 0ull);
                c.rcx = loc_v2;
                c.rdx = loc_v1;
                c.r8 = 0ull;
                c.r9 = 0ull;
                push64(c, 0x00663D2Dull);
                ac_dispatch(c, 0x00662020ull);
                const int32_t rc = call_recurse(loc_v2, loc_v3, 0u, 0ull);
                call_dtor(loc_v2);
                call_dtor(loc_v3);
                finish((uint32_t)rc);
                return;
            }
            const uint64_t sp = variant_ptr_663af0(src);
            const uint32_t src_cnt = sp ? (l32(sp + 8ull) & 0x1FFFFFFFu) : 0u;
            if (mode == 2u) {
                const uint64_t dp = variant_ptr_663af0(dst);
                const uint32_t dst_cnt = dp ? (l32(dp + 8ull) & 0x1FFFFFFFu) : 0u;
                if (dst_cnt != src_cnt) {
                    s32(loc_meta, 0u);
                    s64(c.rsp + 0x20ull, loc_meta);
                    c.rcx = dst;
                    c.rdx = src_cnt;
                    c.r8 = 1ull;
                    c.r9 = 1ull;
                    push64(c, 0x00663DD2ull);
                    ac_dispatch(c, 0x006689C0ull);
                }
            }
            int32_t min_rc = 3;
            for (uint32_t i = 0u; i < src_cnt; ++i) {
                c.rcx = src; c.rdx = loc_v2; c.r8 = i;
                push64(c, 0x00663DFFull);
                ac_dispatch(c, 0x00660180ull);
                c.rcx = dst; c.rdx = loc_v3; c.r8 = i;
                push64(c, 0x00663E0Eull);
                ac_dispatch(c, 0x00660180ull);
                const int32_t rc = call_recurse(loc_v2, loc_v3, mode, 0ull);
                if (rc < min_rc) {
                    min_rc = rc;
                    if (rc == 0) {
                        call_dtor(loc_v3);
                        call_dtor(loc_v2);
                        finish(0u);
                        return;
                    }
                }
                call_dtor(loc_v3);
                call_dtor(loc_v2);
            }
            finish((uint32_t)min_rc);
            return;
        }

        switch (src_tag) {
        case 0x01: tail_call(0x006534F0ull); return;
        case 0x02: case 0x03: tail_call(0x00651F90ull); return;
        case 0x04: tail_call(0x006521A0ull); return;
        case 0x05: tail_call(0x006523B0ull); return;
        case 0x06: tail_call(0x006525C0ull); return;
        case 0x07: tail_call(0x006527D0ull); return;
        case 0x08: case 0x0B: tail_call(0x00652A40ull); return;
        case 0x09: tail_call(0x006530D0ull); return;
        case 0x0A: tail_call(0x006532E0ull); return;
        case 0x10: tail_call(0x00652CB0ull); return;
        case 0x11: case 0x12: case 0x13: case 0x14: tail_call(0x00660010ull); return;
        case 0x17:
            if (dst_tag != 0x17u) { finish(0u); return; }
            if (mode == 2u) {
                c.rcx = variant_ptr_663af0(dst);
                c.rdx = variant_ptr_663af0(src);
                push64(c, 0x00663FCFull);
                ac_dispatch(c, 0x005DCB00ull);
            }
            finish(2u);
            return;
        case 0x19: tail_call(0x0065FC10ull); return;
        case 0x1F: {
            const uint64_t inner = variant_ptr_663af0(src);
            if (mode == 0u && inner == 0ull) { finish(1u); return; }
            src = inner;
            arg4 = 0ull;
            if (variant_meta_key_663af0(l64(src + 8ull)) ==
                variant_meta_key_663af0(l64(dst + 8ull))) {
                if (mode == 2u) {
                    c.rcx = src;
                    c.rdx = dst;
                    push64(c, 0x00663C6Aull);
                    ac_dispatch(c, 0x00663280ull);
                }
                finish(3u);
                return;
            }
            continue;
        }
        case 0x20: tail_call(0x00652EC0ull); return;
        case 0x40: case 0x41: case 0x42: case 0x43: case 0x44:
            tail_call(0x0065F860ull);
            return;
        default:
            finish(0u);
            return;
        }
    }
    finish(0u);
}

// postlift75: quarantined reflection property-setter dispatcher PE 0x0066CCF0..0x0066D004
// (embedded jump table 0x0066CF84 + byte map 0x0066CFC0).
static void override_0066CCF0(CPUContext& c) {
    const uint64_t prop = c.rcx;
    const uint64_t obj = c.rdx;
    const uint64_t fn = c.r8;
    const uint64_t meta = l64(prop + 8ull);
    c.rsp -= 0x28ull;
    s64(c.rsp + 0x30ull, meta);
    const uint8_t tag = (uint8_t)((meta >> 8) & 0xFFu);
    const uint64_t ptr = (l8(prop + 9ull) == 0u)
                             ? 0ull
                             : (((l8(prop + 0xAull) & 0x10u) != 0u) ? prop : l64(prop));
    bool do_call = true;
    uint64_t ret_rva = 0x0066CD47ull;
    switch (tag) {
    case 0x01: case 0x02: case 0x03: case 0x04:
        c.rdx = l8(ptr);
        break;
    case 0x05: case 0x06:
        c.rdx = l16(ptr);
        break;
    case 0x07: case 0x08: case 0x0B:
        c.rdx = l32(ptr);
        break;
    case 0x09: case 0x0A: case 0x41: case 0x42:
        c.rdx = l64(ptr);
        break;
    case 0x10:
        c.xmm[1].u64[0] = 0ull;
        c.xmm[1].u64[1] = 0ull;
        c.xmm[1].u32[0] = l32(ptr);
        ret_rva = 0x0066CEDDull;
        break;
    case 0x20:
        c.xmm[1].u64[0] = l64(ptr);
        c.xmm[1].u64[1] = 0ull;
        ret_rva = 0x0066CF0Cull;
        break;
    case 0x11: case 0x1E:
    case 0x12: case 0x13: case 0x14: case 0x15: case 0x16: case 0x17:
    case 0x19: case 0x1F: case 0x40: case 0x43: case 0x44:
        c.rdx = ptr;
        ret_rva = 0x0066CF7Cull;
        break;
    default:
        do_call = false;
        break;
    }
    if (do_call) {
        c.rcx = obj;
        push64(c, ret_rva);
        ac_dispatch(c, fn);
    }
    c.rsp += 0x28ull;
    c.rsp += 8ull;
}

static void override_0065AA10(CPUContext& c) {
    c.rsi = l64(c.rsp + 0x110ull);
    tail_0065AA18(c);
}
static void override_0065AA18(CPUContext& c) {
    tail_0065AA18(c);
}

static void exec_0065A550_case(CPUContext& c, int which) {
    switch (which) {
    case 0: { // 0x0065A9A8: clear [ptr+8]
        const uint64_t p = resolve_0065A550_ptr(c.rdi);
        if (p) s64(p + 8ull, 0ull);
        break;
    }
    case 1: { // 0x0065A9C0: clear [ptr]
        const uint64_t p = resolve_0065A550_ptr(c.rdi);
        if (p) s64(p, 0ull);
        break;
    }
    case 2: { // 0x0065A9DB: clear [ptr] and [ptr+8]
        const uint64_t p = resolve_0065A550_ptr(c.rdi);
        if (p) { s64(p, 0ull); s64(p + 8ull, 0ull); }
        break;
    }
    case 3: { // 0x0065A6E7
        const uint64_t rdi = c.rdi;
        const uint64_t rbp = c.rbp;
        const uint64_t r12_in = c.r12;
        const uint32_t dx16 = (uint32_t)(c.rdx & 0xFFFFull);
        s64(rbp - 0x51ull, c.rdx);
        s32(rbp - 0x51ull, dx16);
        c.rcx = rbp - 0x51ull;
        push64(c, 0x0065A6FAull);
        ac_dispatch(c, 0x00660AE0ull);
        const uint64_t r15 = c.rax;
        const uint64_t r14 = resolve_0065A550_ptr(rdi);
        const uint32_t ebx = l32(r15 + 0x80ull);
        s64(rbp - 9ull, 0ull);
        s64(rbp - 1ull, 0ull);
        s64(rbp + 0x17ull, 0ull);
        s64(rbp + 0x1Full, 0ull);
        uint64_t found_rdx = 0ull;
        if (ebx != 0u) {
            push64(c, 0x0065A73Eull);
            ac_dispatch(c, 0x005D2D70ull);
            const uint32_t tid = (uint32_t)(c.rax & 0xFFFFFFFFull);
            auto* rwlock = reinterpret_cast<uint32_t*>(xlate(0x03BF1D30ull));
            if (l32(0x03BF1D34ull) == tid) {
                __atomic_fetch_add(rwlock, 1u, __ATOMIC_SEQ_CST);
            } else {
                for (;;) {
                    const uint32_t cur = __atomic_load_n(rwlock, __ATOMIC_ACQUIRE);
                    if ((cur & 0x7FF00000u) == 0u) {
                        const uint32_t old = __atomic_fetch_add(rwlock, 1u, __ATOMIC_SEQ_CST);
                        if (((old + 1u) & 0x7FF00000u) == 0u) break;
                        __atomic_fetch_sub(rwlock, 1u, __ATOMIC_SEQ_CST);
                    }
                    __asm__ volatile("yield");
                }
            }
            c.r8 = rbp - 0x21ull;
            c.rdx = ebx;
            c.rcx = kImageBase + 0x03BF1BE8ull;
            push64(c, 0x0065A763ull);
            ac_dispatch(c, 0x0066F7B0ull);
            if ((c.rax & 0xFFull) == 0ull) {
                c.r8 = rbp - 0x21ull;
                c.rdx = ebx;
                c.rcx = kImageBase + 0x03BF1B80ull;
                push64(c, 0x0065A779ull);
                ac_dispatch(c, 0x0066F7B0ull);
            }
            __atomic_fetch_sub(rwlock, 1u, __ATOMIC_SEQ_CST);
            found_rdx = l64(rbp - 0x21ull);
        }
        s32(c.rsp + 0x20ull, (uint32_t)(r12_in & 1ull));
        c.rcx = kImageBase + 0x03BF11D0ull;
        c.rdx = found_rdx;
        c.r8 = rbp + 0x17ull;
        c.r9 = r14;
        push64(c, 0x0065A7A0ull);
        ac_dispatch(c, 0x0065D4C0ull);
        if (c.rax == 0ull) {
            c.rcx = resolve_0065A550_ptr(rdi);
            c.rdx = 0ull;
            c.r8 = l32(r15 + 0x8Cull);
            push64(c, 0x0065A7CCull);
            ac_dispatch(c, 0x03248C00ull);
        }
        break;
    }
    case 4: { // 0x0065A803: unconditional clear [ptr]
        const uint64_t p = resolve_0065A550_ptr(c.rdi);
        s64(p, 0ull);
        break;
    }
    case 5: { // 0x0065A826
        const uint64_t rdi = c.rdi;
        const uint64_t rbp = c.rbp;
        uint32_t r12d = (uint32_t)(c.r12 & 0xFFFFFFFFull);
        uint64_t rbx = 0ull;
        if ((r12d & 2u) != 0u) {
            const uint32_t tag = l32(c.r8);
            uint64_t arg_rdx = 0ull;
            if (tag != 0u) {
                s32(rbp - 0x69ull, tag);
                arg_rdx = rbp - 0x69ull;
            } else {
                s32(rbp - 0x65ull, (uint32_t)(c.rdx >> 32));
                arg_rdx = rbp - 0x65ull;
            }
            s64(rbp + 0x07ull, 0ull);
            s64(rbp + 0x0Full, 0ull);
            s64(rbp - 0x19ull, 0ull);
            s64(rbp - 0x11ull, 0ull);
            c.rcx = kImageBase + 0x03BF1B80ull;
            c.rdx = arg_rdx;
            push64(c, 0x0065A86Cull);
            ac_dispatch(c, 0x00660BA0ull);
            r12d &= 1u;
            const uint64_t r14 = c.rax;
            if (r14 != 0ull) {
                const uint32_t fl = l32(r14 + 0x88ull);
                if ((fl & 0x8800u) != 0u) {
                    s64(rbp - 0x19ull, 0ull);
                    s64(rbp - 0x11ull, 0ull);
                    r12d = 1u;
                }
                if (l32(r14 + 0x90ull) != 0u && ((fl >> 2) & 1u) == 0u) {
                    const uint64_t v0 = l64(l64(r14));
                    if (((fl >> 9) & 1u) != 0u) {
                        c.rcx = r14;
                        c.rdx = rbp - 0x19ull;
                        c.r8 = 0ull;
                        c.r9 = r12d;
                        push64(c, 0x0065A96Full);
                    } else {
                        c.rcx = rbp - 0x19ull;
                        c.rdx = 0ull;
                        c.r8 = r12d;
                        push64(c, 0x0065A97Full);
                    }
                    ac_dispatch(c, v0);
                    rbx = c.rax;
                }
            }
        }
        const uint64_t p = resolve_0065A550_ptr(rdi);
        if (p) {
            s64(p, 0ull);
            if (rbx) s64(p, rbx);
        }
        break;
    }
    case 6: // 0x0065A9F8: epilogue only
    default:
        break;
    }
    epilogue_0065A9F8(c);
}

static void override_0065A9A8(CPUContext& c) { exec_0065A550_case(c, 0); }
static void override_0065A9C0(CPUContext& c) { exec_0065A550_case(c, 1); }
static void override_0065A9DB(CPUContext& c) { exec_0065A550_case(c, 2); }
static void override_0065A6E7(CPUContext& c) { exec_0065A550_case(c, 3); }
static void override_0065A803(CPUContext& c) { exec_0065A550_case(c, 4); }
static void override_0065A826(CPUContext& c) { exec_0065A550_case(c, 5); }
static void override_0065A9F8(CPUContext& c) { exec_0065A550_case(c, 6); }

static const AcRvaOverride kRvaOverrides[] = {
    {0x0065A6E7u, &override_0065A6E7},
    {0x0065A803u, &override_0065A803},
    {0x0065A826u, &override_0065A826},
    {0x0065A9A8u, &override_0065A9A8},
    {0x0065A9C0u, &override_0065A9C0},
    {0x0065A9DBu, &override_0065A9DB},
    {0x0065A9F8u, &override_0065A9F8},
    {0x0065AA10u, &override_0065AA10},
    {0x0065AA18u, &override_0065AA18},
    {0x00660A0Bu, &override_00660A0B},
    {0x00663739u, &override_00663739},
    {0x00663AF0u, &override_00663AF0},
    {0x0066CCF0u, &override_0066CCF0},
    {0x006FBA3Du, &override_006FBA3D},
    {0x006FFB96u, &override_006FFB96},
    {0x009C43C0u, &override_009C43C0},
    {0x00D55E9Au, &override_00D55E9A},
    {0x00D567BEu, &override_00D567BE},
    {0x00D56E6Cu, &override_00D56E6C},
    {0x00DB88E0u, &override_00DB88E0},
    {0x00DD0F90u, &override_00DD0F90},
    {0x00E1B0C5u, &override_00E1B0C5},
    {0x00E32EF7u, &override_00E32EF7},
    {0x00E45E83u, &override_00E45E83},
    {0x005D1052u, &override_005D1052},
    {0x02C705C0u, &override_02C705C0},
    {0x02CA62EFu, &override_02CA62EF},
    {0x02D715F0u, &override_02D715F0},
    {0x02F31F00u, &override_02F31F00},
    {0x02F50890u, &override_02F50890},
    {0x00637510u, &override_00637510},
    {0x00637670u, &override_00637670},
    {0x006397B0u, &override_006397B0},
    {0x00639810u, &override_00639810},
    {0x00763329u, &override_00763329},
    {0x01036DD0u, &override_01036DD0},
    {0x01025720u, &override_01025720},
    {0x0111EDD0u, &override_0111EDD0},
    {0x013BF6B0u, &override_013BF6B0},
    {0x020BF000u, &override_020BF000},
    {0x025002F0u, &override_025002F0},
    {0x00AC6082u, &override_00AC6082},
    {0x00AC60B2u, &override_00AC60B2},
    {0x00AC615Fu, &override_00AC615F},
    {0x00AC61AEu, &override_00AC61AE},
    {0x00AC61FDu, &override_00AC61FD},
    {0x00AC6248u, &override_00AC6248},
    {0x00AC6293u, &override_00AC6293},
    {0x00AC62DEu, &override_00AC62DE},
    {0x00AC632Du, &override_00AC632D},
    {0x00AC6378u, &override_00AC6378},
    {0x00AC63C3u, &override_00AC63C3},
    {0x00AC6412u, &override_00AC6412},
    {0x00AC645Du, &override_00AC645D},
    {0x0085712Bu, &override_0085712B},
    {0x0085713Eu, &override_0085713E},
    {0x00857153u, &override_00857153},
    {0x00857167u, &override_00857167},
    {0x00857180u, &override_00857180},
    {0x008571BBu, &override_008571BB},
    {0x008571E7u, &override_008571E7},
    {0x00857227u, &override_00857227},
    {0x00857230u, &override_00857230},
    {0x00857286u, &override_00857286},
    {0x0085728Fu, &override_0085728F},
    {0x008572A4u, &override_008572A4},
    {0x008572ADu, &override_008572AD},
    {0x008572C5u, &override_008572C5},
    {0x008572EDu, &override_008572ED},
    {0x00857371u, &override_00857371},
    {0x0088288Cu, &override_0088288C},
    {0x008828BDu, &override_008828BD},
    {0x008828EEu, &override_008828EE},
    {0x00882932u, &override_00882932},
    {0x00882976u, &override_00882976},
    {0x00882982u, &override_00882982},
    {0x00B9BB20u, &override_00B9BB20},
    {0x007EF850u, &override_007EF850},
    {0x009B8250u, &override_009B8250},
    {0x009C3BE0u, &override_009C3BE0},
    {0x00B75F30u, &override_00B75F30},
    {0x0000B2D0u, &override_0000B2D0},
    {0x0000B330u, &override_0000B330},
    {0x0000CE90u, &override_0000CE90},
    {0x00250E70u, &override_00250E70},
    {0x005CF960u, &override_005CF960},
    {0x005CD7E0u, &override_005CD7E0},
    {0x005CD8C6u, &override_005CD8C6},
    {0x005D2B10u, &override_005D2B10},
    {0x005D4680u, &override_005D4680},
    {0x005D5230u, &override_005D5230},
    {0x005D52C0u, &override_005D52C0},
    {0x005D5540u, &override_005D5540},
    {0x005D8B80u, &override_005D8B80},
    {0x005DFA30u, &override_005DFA30},
    {0x005DFA8Eu, &ov5df_A8E},
    {0x005DFAC7u, &ov5df_AC7},
    {0x005DFAE8u, &ov5df_AE8},
    {0x03242BB4u, &override_03242BB4},
    {0x03248460u, &override_03248460},
    {0x032484D0u, &override_032484D0_memcpy},
    {0x03248C00u, &shim_03248C00_memset},
    {0x0324966Cu, &override_0324966C},
    {0x032497ACu, &override_032497AC},
    {0x03249A3Cu, &override_03249A3C},
    {0x03252CE8u, &override_03252CE8},
    {0x03258DA8u, &override_03258DA8},
    {0x03255940u, &override_03255940},
    {0x0325B0C0u, &override_0325B0C0},
    {0x0325F350u, &override_0325F350},
    {0x03267000u, &override_03267000},
    {0x0327E710u, &override_0327E710},
    {0x0064BCB0u, &override_0064BCB0},
    {0x0064BCE6u, &override_0064BCE6},
    {0x0064BD65u, &override_0064BD65},
    {0x0064BD6Fu, &override_0064BD6F},
    {0x005D4540u, &override_005D4540},
    {0x005D5B00u, &override_005D5B00},
    {0x005D79B0u, &override_005D79B0},
    {0x005D457Cu, &ov5d_457C},
    {0x005D45A2u, &ov5d_45A2},
    {0x00A88BA0u, &override_00A88BA0},
    {0x00805570u, &override_00805570},
    {0x008A4D20u, &override_008A4D20},
    {0x00850CB0u, &override_00850CB0},
    {0x00874B70u, &override_00874B70},
    {0x00875BF0u, &override_00875BF0},
    {0x0088F430u, &override_0088F430},
    {0x008A4970u, &override_008A4970},
    {0x00866350u, &override_00866350},
    {0x00898E00u, &override_00898E00},
    {0x01366290u, &override_01366290},
    {0x01480E80u, &override_01480E80},
    {0x01480D30u, &override_01480D30},
    {0x00866800u, &override_00866800},
    {0x01470FA0u, &override_01470FA0},
    {0x0147BCF0u, &override_0147BCF0},
    {0x015203D0u, &override_015203D0},
    {0x01478420u, &override_01478420},
    {0x01478760u, &override_01478760},
    {0x02BF2AA0u, &override_02BF2AA0},
    {0x02BFBE80u, &override_02BFBE80},
    {0x02BFC400u, &override_02BFC400},
    {0x02BFC5E0u, &override_02BFC5E0},
    {0x02BFC6E0u, &override_02BFC6E0},
    {0x02BFCCA0u, &override_02BFCCA0},
    {0x02BFD9B8u, &override_02BFD9B8},
    {0x02C00290u, &override_02C00290},
    {0x02C01010u, &override_02C01010},
    {0x02C01810u, &override_02C01810},
    {0x02C04570u, &override_02C04570},
    {0x02C04600u, &override_02C04600},
    {0x02E1CC50u, &override_02E1CC50},
    {0x00600430u, &override_00600430},
    {0x0060ACB0u, &override_0060ACB0},
    {0x0060AF40u, &override_0060AF40},
    {0x00605550u, &override_00605550},
    {0x0060BC70u, &override_0060BC70},
    {0x0060C080u, &override_0060C080},
    {0x0060E630u, &override_0060E630},
    {0x0060E8E0u, &override_0060E8E0},
    {0x0060EAA0u, &override_0060EAA0},
    {0x0060F460u, &override_0060F460},
    {0x0060FB80u, &override_0060FB80},
    {0x00610420u, &override_00610420},
    {0x006104C0u, &override_006104C0},
    {0x00610950u, &override_00610950},
    {0x00615780u, &override_00615780},
    {0x00617BF0u, &override_00617BF0},
    {0x00617C1Bu, &override_00617C1B},
    {0x0061A670u, &override_0061A670},
    {0x0061B3C0u, &override_0061B3C0},
    {0x0061DDA0u, &override_0061DDA0},
    {0x0061DFC0u, &override_0061DFC0},
    {0x0061E4E0u, &override_0061E4E0},
    {0x0061F740u, &override_0061F740},
    {0x0061E890u, &override_0061E890},
    {0x0061EBB0u, &override_0061EBB0},
    {0x00620500u, &override_00620500},
    {0x00628860u, &override_00628860},
    {0x00628910u, &override_00628910},
    {0x006289C0u, &override_006289C0},
    {0x00628A70u, &override_00628A70},
    {0x0062A290u, &override_0062A290},
    {0x0062C110u, &override_0062C110},
    {0x0062EA70u, &override_0062EA70},
    {0x0062C350u, &override_0062C350},
    {0x0062D560u, &override_0062D560},
    {0x006305B0u, &override_006305B0},
    {0x0062E5F0u, &override_0062E5F0},
    {0x0062FFD0u, &override_0062FFD0},
    {0x006305F8u, &override_006305F8},
    {0x00633F10u, &override_00633F10},
    {0x00638480u, &override_00638480},
    {0x006388B0u, &override_006388B0},
    {0x00638FC0u, &override_00638FC0},
    {0x006392B0u, &override_006392B0},
    {0x005E3140u, &override_005E3140},
    {0x005E3270u, &override_005E3270},
    {0x005F79A0u, &override_005F79A0},
    {0x005FBDF0u, &override_005FBDF0},
    {0x00603090u, &override_00603090},
    {0x00603140u, &override_00603140},
    {0x005FDFD0u, &override_005FDFD0},
    {0x005F9450u, &override_005F9450},
    {0x005F9540u, &override_005F9540},
    {0x005FC6F0u, &override_005FC6F0},
    {0x005FFD50u, &override_005FFD50},
    {0x00600D30u, &override_00600D30},
    {0x00600FD0u, &override_00600FD0},
    {0x00601940u, &override_00601940},
    {0x00601F30u, &override_00601F30},
    {0x00602D30u, &override_00602D30},
    {0x00602EC0u, &override_00602EC0},
    {0x005FA6A0u, &override_005FA6A0},
    {0x00608220u, &override_00608220},
    {0x0060A9F0u, &override_0060A9F0},
    {0x0060B550u, &override_0060B550},
    {0x0064FE30u, &override_0064FE30},
    {0x0064FEBDu, &override_0064FEBD},
    {0x0064FEC6u, &override_0064FEC6},
    {0x00672290u, &override_00672290},
    {0x007F8870u, &override_007F8870},
    {0x007FE910u, &override_007FE910},
    {0x007FF8E0u, &override_007FF8E0},
    {0x006FEB50u, &override_006FEB50},
    {0x008992D0u, &override_008992D0},
    {0x0089FB70u, &override_0089FB70},
    {0x0080BC10u, &override_0080BC10},
    {0x00812EA0u, &override_00812EA0},
    {0x00817290u, &override_00817290},
    {0x007700F0u, &override_007700F0},
    {0x00770B10u, &override_00770B10},
    {0x00771810u, &override_00771810},
    {0x008371B0u, &override_008371B0},
    {0x00838800u, &override_00838800},
    {0x0083B930u, &override_0083B930},
    {0x00849940u, &override_00849940},
    {0x00849E20u, &override_00849E20},
    {0x00851700u, &override_00851700},
    {0x008550F0u, &override_008550F0},
    {0x0086C620u, &override_0086C620},
    {0x008716B0u, &override_008716B0},
    {0x00875280u, &override_00875280},
    {0x008513E0u, &override_008513E0},
    {0x00876F60u, &override_00876F60},
    {0x0087BC60u, &override_0087BC60},
    {0x0088F810u, &override_0088F810},
    {0x008A6290u, &override_008A6290},
    {0x008A6390u, &override_008A6390},
    {0x01686370u, &override_01686370},
    {0x013AB490u, &override_013AB490},
    {0x007FC820u, &override_007FC820},
    {0x0080C040u, &override_0080C040},
    {0x0080C130u, &override_0080C130},
    {0x0080D6F0u, &override_0080D6F0},
    {0x00812FF0u, &override_00812FF0},
    {0x007F87B0u, &override_007F87B0},
    {0x00812770u, &override_00812770},
    {0x007FF420u, &override_007FF420},
    {0x00AAC410u, &override_00AAC410},
    {0x00AAEE10u, &override_00AAEE10},
    {0x016544A0u, &override_016544A0},
    {0x00F5BB50u, &override_00F5BB50},
    {0x00EBC7A0u, &override_00EBC7A0},
    {0x0127EE40u, &override_0127EE40},
    {0x00D8D570u, &override_00D8D570},
    {0x00D72860u, &override_00D72860},
    {0x00D96990u, &override_00D96990},
    {0x00D9AA00u, &override_00D9AA00},
    {0x00D9AD80u, &override_00D9AD80},
    {0x00D7F470u, &override_00D7F470},
    {0x00D73BD0u, &override_00D73BD0},
    {0x00D8D7B0u, &override_00D8D7B0},
    {0x00D8B3D0u, &override_00D8B3D0},
    {0x00D8A2E0u, &override_00D8A2E0},
    {0x00D8A410u, &override_00D8A410},
    {0x00D8A540u, &override_00D8A540},
    {0x00D8A670u, &override_00D8A670},
    {0x00D8A7A0u, &override_00D8A7A0},
    {0x00D8AA20u, &override_00D8AA20},
    {0x00D88040u, &override_00D88040},
    {0x0064D190u, &override_0064D190},
    {0x0066FF10u, &override_0066FF10},
    {0x00645E00u, &override_00645E00},
    {0x00749CB0u, &override_00749CB0},
    {0x00645880u, &override_00645880},
    {0x00661910u, &override_00661910},
    {0x00661939u, &override_00661939},
    {0x0066F7B0u, &override_0066F7B0},
    {0x00645730u, &override_00645730},
    {0x0064E020u, &override_0064E020},
    {0x0064E0E0u, &override_0064E0E0},
    {0x0064E910u, &override_0064E910},
    {0x0064EA40u, &override_0064EA40},
    {0x0064ED70u, &override_0064ED70},
    {0x0064EFE0u, &override_0064EFE0},
    {0x0063F1F0u, &override_0063F1F0},
    {0x0064ADA0u, &override_0064ADA0},
    {0x00646540u, &override_00646540},
    {0x006468E0u, &override_006468E0},
    {0x00646050u, &override_00646050},
    {0x0065D680u, &override_0065D680},
    {0x005D8D80u, &override_005D8D80},
    {0x00D857B0u, &override_00D857B0},
    {0x00D85BC0u, &override_00D85BC0},
    {0x00D85FA0u, &override_00D85FA0},
    {0x00D86350u, &override_00D86350},
    {0x00D89310u, &override_00D89310},
    {0x00D893D0u, &override_00D893D0},
    {0x00D89490u, &override_00D89490},
    {0x00D754F0u, &override_00D754F0},
    {0x00D756D0u, &override_00D756D0},
    {0x00637AD0u, &override_00637AD0},
    {0x0152AC30u, &override_0152AC30},
    {0x00672EA0u, &override_00672EA0},
    {0x00667C70u, &override_00667C70},
    {0x00659C10u, &override_00659C10},
    {0x00645C80u, &override_00645C80},
    {0x00655820u, &override_00655820},
    {0x005D3DB0u, &override_005D3DB0},
    {0x00658C80u, &override_00658C80},
    {0x0066FC80u, &override_0066FC80},
    {0x00644C10u, &override_00644C10},
    {0x00647310u, &override_00647310},
    {0x0064AC40u, &override_0064AC40},
    {0x00642DE0u, &override_00642DE0},
    {0x00643050u, &override_00643050},
    {0x00642FE0u, &override_00642FE0},
    {0x006432A0u, &override_006432A0},
    {0x0064B170u, &override_0064B170},
    {0x0063CAB0u, &override_0063CAB0},
    {0x0063CB50u, &override_0063CB50},
    {0x0064B760u, &override_0064B760},
    {0x0064B7E0u, &override_0064B7E0},
    {0x00641960u, &override_00641960},
    {0x0063D7C0u, &override_0063D7C0},
    {0x0063D8E0u, &override_0063D8E0},
    {0x02E1B3A0u, &override_02E1B3A0},
    {0x00F2E7C0u, &override_00F2E7C0},
    {0x02D82A90u, &override_02D82A90},
    {0x02D789F0u, &override_02D789F0},
    {0x02E1C1D0u, &override_02E1C1D0},
    {0x02DB42D0u, &override_02DB42D0},
    {0x02F83430u, &override_02F83430},
    {0x0300DC20u, &override_0300DC20},
    {0x03011A40u, &override_03011A40},
    {0x034572C0u, &override_034572C0},
    {0x02F833B0u, &override_02F833B0},
    {0x0300DBA0u, &override_0300DBA0},
    {0x030119C0u, &override_030119C0},
    {0x03457240u, &override_03457240},
    {0x00F66460u, &override_00F66460},
    {0x02D78820u, &override_02D78820},
    {0x02DCD2B0u, &override_02DCD2B0},
    {0x02DD01C0u, &override_02DD01C0},
    {0x02DF58B0u, &override_02DF58B0},
    {0x02E10F70u, &override_02E10F70},
    {0x02E188B0u, &override_02E188B0},
    {0x02E1CE40u, &override_02E1CE40},
    {0x02E35730u, &override_02E35730},
    {0x02E64A10u, &override_02E64A10},
    {0x00F66440u, &override_00F66440},
    {0x02D78700u, &override_02D78700},
    {0x02DCD230u, &override_02DCD230},
    {0x02DD00A0u, &override_02DD00A0},
    {0x02DF5830u, &override_02DF5830},
    {0x02E10EF0u, &override_02E10EF0},
    {0x02E18830u, &override_02E18830},
    {0x02E1CD80u, &override_02E1CD80},
    {0x02E35400u, &override_02E35400},
    {0x02E64990u, &override_02E64990},
    {0x02F93150u, &override_02F93150},
    {0x02DF7DE0u, &override_02DF7DE0},
    {0x02E1C0D0u, &override_02E1C0D0},
    {0x02E1C150u, &override_02E1C150},
    {0x02DA9FF0u, &override_02DA9FF0},
    {0x02DF7750u, &override_02DF7750},
    {0x02DF79A0u, &override_02DF79A0},
    {0x02DF7810u, &override_02DF7810},
    {0x02DF78A0u, &override_02DF78A0},
    {0x02DE50C0u, &override_02DE50C0},
    {0x02E447C0u, &override_02E447C0},
    {0x02E44740u, &override_02E44740},
    {0x02E11EF0u, &override_02E11EF0},
    {0x02E109F0u, &override_02E109F0},
    {0x02DCE7D0u, &override_02DCE7D0},
    {0x02DCC890u, &override_02DCC890},
    {0x02E108F0u, &override_02E108F0},
    {0x02DE53B0u, &override_02DE53B0},
    {0x02E6B220u, &override_02E6B220},
    {0x02DD05A0u, &override_02DD05A0},
    {0x02DCFFC0u, &override_02DCFFC0},
    {0x02D73B90u, &override_02D73B90},
    {0x02DE8640u, &override_02DE8640},
    {0x02D73810u, &override_02D73810},
    {0x02E13570u, &override_02E13570},
    {0x02E0FD10u, &override_02E0FD10},
    {0x02DE3320u, &override_02DE3320},
    {0x03268100u, &override_03268100},
    {0x03268218u, &override_03268218},
    {0x033824F0u, &override_033824F0},
    {0x0317F2CFu, &override_0317F2CF},
    {0x031DDABAu, &override_031DDABA},
    {0x02D7B8F0u, &override_02D7B8F0},
    {0x02F60E30u, &override_02F60E30},
    {0x010C6560u, &override_010C6560},
    {0x02E32A70u, &override_02E32A70},
    {0x0064A9F0u, &override_0064A9F0},
    {0x00642480u, &override_00642480},
    {0x00649EE0u, &override_00649EE0},
    {0x0063F300u, &override_0063F300},
    {0x00644830u, &override_00644830},
    {0x00649F90u, &override_00649F90},
    {0x006F8D80u, &override_006F8D80},
    {0x006F96F0u, &override_006F96F0},
    {0x006F98F0u, &override_006F98F0},
    {0x006F9AF0u, &override_006F9AF0},
    {0x006F9CF0u, &override_006F9CF0},
    {0x006F9EF0u, &override_006F9EF0},
    {0x006FA0F0u, &override_006FA0F0},
    {0x006FA2F0u, &override_006FA2F0},
    {0x006FA4F0u, &override_006FA4F0},
    {0x006FA6F0u, &override_006FA6F0},
    {0x006FA8F0u, &override_006FA8F0},
    {0x006FAAF0u, &override_006FAAF0},
    {0x006FACF0u, &override_006FACF0},
    {0x006FAEF0u, &override_006FAEF0},
    {0x00D87680u, &override_00D87680},
    {0x00D8ACA0u, &override_00D8ACA0},
    {0x00D8AF20u, &override_00D8AF20},
    {0x00D71BE0u, &override_00D71BE0},
    {0x00D86700u, &override_00D86700},
    {0x00D88AC0u, &override_00D88AC0},
    {0x0110E9A0u, &override_0110E9A0},
    {0x01139240u, &override_01139240},
    {0x0113A210u, &override_0113A210},
    {0x0110FF80u, &override_0110FF80},
    {0x01144140u, &override_01144140},
    {0x01144650u, &override_01144650},
    {0x01143860u, &override_01143860},
    {0x01143D20u, &override_01143D20},
    {0x01144AC0u, &override_01144AC0},
    {0x01144F00u, &override_01144F00},
    {0x01145310u, &override_01145310},
    {0x01145750u, &override_01145750},
    {0x01145B40u, &override_01145B40},
    {0x01145F10u, &override_01145F10},
    {0x014751F0u, &override_014751F0},
    {0x014759C0u, &override_014759C0},
    {0x01475650u, &override_01475650},
    {0x0120EF00u, &override_0120EF00},
    {0x0138EA50u, &override_0138EA50},
    {0x013DCA90u, &override_013DCA90},
    {0x0088D620u, &override_0088D620},
    {0x00771360u, &override_00771360},
    {0x0077E5D0u, &override_0077E5D0},
    {0x0077EC60u, &override_0077EC60},
    {0x0077F380u, &override_0077F380},
    {0x0077F980u, &override_0077F980},
    {0x00780020u, &override_00780020},
    {0x00781200u, &override_00781200},
    {0x00782680u, &override_00782680},
    {0x008511B0u, &override_008511B0},
    {0x008A6860u, &override_008A6860},
    {0x008383C0u, &override_008383C0},
    {0x00839440u, &override_00839440},
    {0x0084B920u, &override_0084B920},
    {0x0080E060u, &override_0080E060},
    {0x0080E120u, &override_0080E120},
    {0x008103B0u, &override_008103B0},
    {0x008136C0u, &override_008136C0},
    {0x0081B920u, &override_0081B920},
    {0x008182E0u, &override_008182E0},
    {0x008915D0u, &override_008915D0},
    {0x00899F00u, &override_00899F00},
    {0x0089AA50u, &override_0089AA50},
    {0x0089D620u, &override_0089D620},
    {0x0089D7EFu, &override_0089D7EF},
    {0x0089E3C9u, &override_0089E3C9},
    {0x008A13A0u, &override_008A13A0},
    {0x008A3D20u, &override_008A3D20},
    {0x008A6960u, &override_008A6960},
    {0x008AEEE0u, &override_008AEEE0},
    {0x009F2330u, &override_009F2330},
    {0x009F4470u, &override_009F4470},
    {0x009F5660u, &override_009F5660},
    {0x009F5A00u, &override_009F5A00},
    {0x0159CD10u, &override_0159CD10},
    {0x0085AA90u, &override_0085AA90},
    {0x0085B4F9u, &override_0085B4F9},
    {0x0091A620u, &override_0091A620},
    {0x01594FB7u, &override_01594FB7},
    {0x01594FE0u, &override_01594FE0},
    {0x0159516Au, &override_0159516A},
    {0x01595746u, &override_01595746},
    {0x0159591Du, &override_0159591D},
    {0x01595A1Eu, &override_01595A1E},
    {0x01595E30u, &override_01595E30},
    {0x006B167Du, &override_006B167D},
    {0x006C6E2Cu, &override_006C6E2C},
    {0x006C8637u, &override_006C8637},
    {0x00740C00u, &override_00740C00},
    {0x0078156Eu, &override_0078156E},
    {0x0078C8F4u, &override_0078C8F4},
    {0x007ACA29u, &override_007ACA29},
    {0x007D565Eu, &override_007D565E},
    {0x007D6120u, &override_007D6120},
    {0x00A4B280u, &override_00A4B280},
    {0x00A4C82Fu, &override_00A4C82F},
    {0x00B25C2Du, &override_00B25C2D},
    {0x00B88381u, &override_00B88381},
    {0x00D962BFu, &override_00D962BF},
    {0x00D9FD73u, &override_00D9FD73},
    {0x00E98CDEu, &override_00E98CDE},
    {0x00EE47A1u, &override_00EE47A1},
    {0x011C2FE9u, &override_011C2FE9},
    {0x0126D514u, &override_0126D514},
    {0x015787E5u, &override_015787E5},
    {0x01585D86u, &override_01585D86},
    {0x017CC7DEu, &override_017CC7DE},
    {0x017F7BB8u, &override_017F7BB8},
    {0x019E2093u, &override_019E2093},
    {0x01A19D94u, &override_01A19D94},
    {0x01BF7F82u, &override_01BF7F82},
    {0x01C9991Cu, &override_01C9991C},
    {0x01D29F9Du, &override_01D29F9D},
    {0x01F792B6u, &override_01F792B6},
    {0x01FEE93Bu, &override_01FEE93B},
    {0x0209C419u, &override_0209C419},
    {0x020A25C0u, &override_020A25C0},
    {0x02153059u, &override_02153059},
    {0x0215E68Cu, &override_0215E68C},
    {0x023835B7u, &override_023835B7},
    {0x023A4BEEu, &override_023A4BEE},
    {0x02580748u, &override_02580748},
    {0x026CC875u, &override_026CC875},
    {0x027DB2C9u, &override_027DB2C9},
    {0x027FE5ECu, &override_027FE5EC},
    {0x0280D50Du, &override_0280D50D},
    {0x028AB8F5u, &override_028AB8F5},
    {0x029E852Du, &override_029E852D},
    {0x02D6043Bu, &override_02D6043B},
    {0x02D8666Du, &override_02D8666D},
    {0x02DB7E7Cu, &override_02DB7E7C},
    {0x02E04357u, &override_02E04357},
    {0x02EEE1A5u, &override_02EEE1A5},
    {0x02F2E269u, &override_02F2E269},
    {0x02F9D2C0u, &override_02F9D2C0},
    {0x02F9E426u, &override_02F9E426},
    {0x02FFEFD5u, &override_02FFEFD5},
    {0x02FFF14Bu, &override_02FFF14B},
    {0x0300DE29u, &override_0300DE29},
    {0x03051C11u, &override_03051C11},
    {0x0306CEA9u, &override_0306CEA9},
    {0x0306D0B5u, &override_0306D0B5},
    {0x0306D175u, &override_0306D175},
    {0x030FB1ACu, &override_030FB1AC},
    {0x03306418u, &override_03306418},
    {0x03307730u, &override_03307730},
    {0x0330B531u, &override_0330B531},
    {0x033AF9F8u, &override_033AF9F8},
    {0x033C5854u, &override_033C5854},
    {0x033C62C0u, &override_033C62C0},
    {0x033C79EAu, &override_033C79EA},
    {0x033F5047u, &override_033F5047},
    {0x033F713Bu, &override_033F713B},
    {0x00A13E10u, &override_00A13E10},
    {0x00A13FA7u, &override_00A13FA7},
    {0x00A1A283u, &override_00A1A283},
    {0x00A1A294u, &override_00A1A294},
    {0x00A1A2A5u, &override_00A1A2A5},
    {0x00A1A2B6u, &override_00A1A2B6},
    {0x00A1A2C7u, &override_00A1A2C7},
    {0x00A1C8F6u, &override_00A1C8F6},
    {0x00B799F0u, &override_00B799F0},
    {0x00DB0542u, &override_00DB0542},
    {0x00DB0570u, &override_00DB0570},
    {0x00DB05A9u, &override_00DB05A9},
    {0x00DB0625u, &override_00DB0625},
    {0x00DB0655u, &override_00DB0655},
    {0x014D96D0u, &override_014D96D0},
    {0x014E82F0u, &override_014E82F0},
    {0x014E8C40u, &override_014E8C40},
    {0x014EFAA0u, &override_014EFAA0},
    {0x0173DA89u, &override_0173DA89},
    {0x0201F6F2u, &override_0201F6F2},
    {0x020A4BF4u, &override_020A4BF4},
    {0x02C2F6E0u, &override_02C2F6E0},
    {0x02C46FB0u, &override_02C46FB0},
    {0x02C48DD0u, &override_02C48DD0},
    {0x00760170u, &override_00760170},
    {0x0076FFDCu, &override_0076FFDC},
    {0x014F5330u, &override_014F5330},
    {0x0209DAC0u, &override_0209DAC0},
    {0x00857B35u, &override_00857B35},
    {0x00857B5Du, &override_00857B5D},
    {0x00857BCFu, &override_00857BCF},
    {0x00857C12u, &override_00857C12},
    {0x00857C85u, &override_00857C85},
    {0x00857CEEu, &override_00857CEE},
    {0x00857E46u, &override_00857E46},
    {0x00857E6Du, &override_00857E6D},
    {0x008580C2u, &override_008580C2},
    {0x00A465D0u, &override_00A465D0},
    {0x00A49F00u, &override_00A49F00},
    {0x00B3EC80u, &override_00B3EC80},
    {0x01E97CADu, &override_01E97CAD},
    {0x025E8326u, &override_025E8326},
    {0x02F9FC40u, &override_02F9FC40},
    {0x02F9FD10u, &override_02F9FD10},
    {0x020E63A0u, &override_020E63A0},
    {0x020E7540u, &override_020E7540},
    {0x02C85F80u, &override_02C85F80},
    {0x02C92840u, &override_02C92840},
    {0x02CD8CE0u, &override_02CD8CE0},
    {0x02CEAC80u, &override_02CEAC80},
    {0x02CEAEA0u, &override_02CEAEA0},
    {0x02CE0D00u, &override_02CE0D00},
    {0x0159CE70u, &override_0159CE70},
    {0x0006EBA0u, &override_0006EBA0},
    {0x0006EC70u, &override_0006EC70},
    {0x0006EE00u, &override_0006EE00},
    {0x0006F950u, &override_0006F950},
    {0x0327BFFCu, &override_0327BFFC},
};

// ---------------------------------------------------------------- leaf initializers
// Two-pass interpreter for frameless (.pdata-less) leaf functions and C++
// dynamic initializers (.CRT$XCU). Pass 1 validates all instructions and local
// branch targets before Pass 2 executes; any unsupported opcode fails cleanly
// without side effects so unknown_target still reports it.
static uint64_t leaf_gpr_rd(const CPUContext& c, uint32_t reg, int w, bool has_rex) {
    const uint64_t* const g[16] = {&c.rax, &c.rcx, &c.rdx, &c.rbx,
                                   &c.rsp, &c.rbp, &c.rsi, &c.rdi,
                                   &c.r8,  &c.r9,  &c.r10, &c.r11,
                                   &c.r12, &c.r13, &c.r14, &c.r15};
    if (w == 1 && !has_rex && reg >= 4 && reg <= 7) return (*g[reg - 4] >> 8) & 0xFFull;
    return *g[reg & 15] & mask_for(w);
}

static void leaf_gpr_wr(CPUContext& c, uint32_t reg, uint64_t v, int w, bool has_rex) {
    uint64_t* const g[16] = {&c.rax, &c.rcx, &c.rdx, &c.rbx,
                             &c.rsp, &c.rbp, &c.rsi, &c.rdi,
                             &c.r8,  &c.r9,  &c.r10, &c.r11,
                             &c.r12, &c.r13, &c.r14, &c.r15};
    if (w == 1 && !has_rex && reg >= 4 && reg <= 7) {
        uint64_t& r = *g[reg - 4];
        r = (r & ~0xFF00ull) | ((v & 0xFFull) << 8);
    } else if (w == 1) {
        uint64_t& r = *g[reg & 15];
        r = (r & ~0xFFull) | (v & 0xFFull);
    } else if (w == 2) {
        uint64_t& r = *g[reg & 15];
        r = (r & ~0xFFFFull) | (v & 0xFFFFull);
    } else if (w == 4) {
        *g[reg & 15] = (uint32_t)v;
    } else {
        *g[reg & 15] = v;
    }
}

static uint64_t leaf_mem_rd(uint64_t ea, int w) {
    return w == 1 ? l8(ea) : w == 2 ? l16(ea) : w == 4 ? l32(ea) : l64(ea);
}

static void leaf_mem_wr(uint64_t ea, uint64_t v, int w) {
    if (w == 1) s8(ea, (uint8_t)v);
    else if (w == 2) s16(ea, (uint16_t)v);
    else if (w == 4) s32(ea, (uint32_t)v);
    else s64(ea, v);
}

struct LeafModRM {
    uint32_t reg;
    uint32_t rm;
    uint32_t len;
    bool is_reg;
    bool is_rip;
    int32_t disp;
    uint64_t ea;
};

static bool leaf_decode_modrm(const CPUContext& c, const uint8_t* m, uint32_t avail,
                              uint8_t rex, bool commit, LeafModRM& out) {
    if (avail < 1) return false;
    uint8_t modrm = m[0];
    uint8_t mod = modrm >> 6;
    uint8_t rm_low = modrm & 7;
    out.reg = ((modrm >> 3) & 7) + ((rex & 4) ? 8u : 0u);
    out.rm  = rm_low + ((rex & 1) ? 8u : 0u);
    out.is_rip = false;
    out.disp = 0;
    out.ea = 0;
    if (mod == 3) {
        out.is_reg = true;
        out.len = 1;
        return true;
    }
    out.is_reg = false;
    if (mod == 0 && rm_low == 5) {
        if (avail < 5) return false;
        std::memcpy(&out.disp, m + 1, 4);
        out.is_rip = true;
        out.len = 5;
        return true;
    }
    uint32_t pos = 1;
    uint64_t addr = 0;
    if (rm_low == 4) {
        if (avail < 2) return false;
        uint8_t sib = m[1];
        pos = 2;
        uint32_t scale = 1u << (sib >> 6);
        uint32_t idx = ((sib >> 3) & 7) + ((rex & 2) ? 8u : 0u);
        uint32_t base = (sib & 7) + ((rex & 1) ? 8u : 0u);
        bool has_base = !(mod == 0 && (sib & 7) == 5);
        bool has_idx = !(((sib >> 3) & 7) == 4 && !(rex & 2));
        if (commit) {
            if (has_base) addr += leaf_gpr_rd(c, base, 8, true);
            if (has_idx)  addr += leaf_gpr_rd(c, idx, 8, true) * scale;
        }
        if (!has_base) {
            if (avail < pos + 4) return false;
            std::memcpy(&out.disp, m + pos, 4);
            pos += 4;
        }
    } else if (commit) {
        addr = leaf_gpr_rd(c, out.rm, 8, true);
    }
    if (mod == 1) {
        if (avail < pos + 1) return false;
        out.disp = (int8_t)m[pos];
        pos += 1;
    } else if (mod == 2) {
        if (avail < pos + 4) return false;
        std::memcpy(&out.disp, m + pos, 4);
        pos += 4;
    }
    if (commit) out.ea = addr + (uint64_t)(int64_t)out.disp;
    out.len = pos;
    return true;
}

static uint64_t leaf_alu(CPUContext& c, int op, uint64_t a, uint64_t b, int w) {
    switch (op) {
        case 0: return addv(c, a, b, w);
        case 1: return orv(c, a, b, w);
        case 2: return adcv(c, a, b, w);
        case 3: return sbbv(c, a, b, w);
        case 4: return andv(c, a, b, w);
        case 5: return subv(c, a, b, w);
        case 6: return xorv(c, a, b, w);
        default: subv(c, a, b, w); return a;
    }
}

static uint32_t leaf_crc32(uint32_t crc, uint64_t val, int w) {
    for (int i = 0; i < w; ++i) {
        crc ^= (uint32_t)((val >> (i * 8)) & 0xFFu);
        for (int b = 0; b < 8; ++b)
            crc = (crc & 1u) ? ((crc >> 1) ^ 0x82F63B78u) : (crc >> 1);
    }
    return crc;
}

static bool leaf_step(CPUContext& c, uint32_t cur_rva, bool commit,
                      uint32_t& len, uint32_t& next_rva, bool& is_term,
                      bool& has_jcc, uint32_t& jcc_tgt, uint64_t& tail_target) {
    const uint8_t* p = g_image + cur_rva;
    uint32_t avail = kSizeOfImage - cur_rva;
    uint32_t i = 0;
    bool p66 = false, pf2 = false, pf3 = false, lock = false, pgs = false;
    uint8_t rex = 0;
    bool has_rex = false;
    while (i < avail && i < 10) {
        uint8_t b = p[i];
        if (b == 0x66) { p66 = true; ++i; }
        else if (b == 0x65) { pgs = true; ++i; }
        else if (b == 0x2E || b == 0x3E || b == 0x26 || b == 0x36) { ++i; }
        else if (b == 0xF2) { pf2 = true; ++i; }
        else if (b == 0xF3) { pf3 = true; ++i; }
        else if (b == 0xF0) { lock = true; ++i; }
        else if (b >= 0x40 && b <= 0x4F) { rex = b; has_rex = true; ++i; break; }
        else break;
    }
    if (i >= avail) return false;
    uint8_t op = p[i++];
    int w = (rex & 8) ? 8 : (p66 ? 2 : 4);
    is_term = false;
    has_jcc = false;
    jcc_tgt = 0;
    tail_target = 0;
    auto fin = [&](uint32_t total, uint32_t imm) -> bool {
        len = total;
        next_rva = cur_rva + total;
        (void)imm;
        return true;
    };
    auto resolve_ea = [&](LeafModRM& m, uint32_t mod_off, uint32_t total) -> uint64_t {
        if (!commit) return 0;
        if (m.is_rip) return kImageBase + cur_rva + total + (uint64_t)(int64_t)m.disp;
        return m.ea + (pgs ? c.gs_base : 0ull);
    };
    auto reject_rsp_wr = [&](uint32_t reg, int ww) -> bool {
        return ww >= 4 && reg == 4;
    };

    // xchg r/m, r (0x86 byte, 0x87 word/dword/qword). Memory forms are
    // implicitly locked, even without an F0 prefix.
    if (op == 0x86 || op == 0x87) {
        int mw = (op == 0x86) ? 1 : w;
        LeafModRM m{};
        if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
        if (lock && m.is_reg) return false;
        uint32_t total = i + m.len;
        if (m.is_reg) {
            if (reject_rsp_wr(m.reg, mw) || reject_rsp_wr(m.rm, mw)) return false;
            if (commit) {
                uint64_t a = leaf_gpr_rd(c, m.reg, mw, has_rex);
                uint64_t b = leaf_gpr_rd(c, m.rm, mw, has_rex);
                leaf_gpr_wr(c, m.reg, b, mw, has_rex);
                leaf_gpr_wr(c, m.rm, a, mw, has_rex);
            }
        } else {
            if (reject_rsp_wr(m.reg, mw)) return false;
            if (commit) {
                uint64_t ea = resolve_ea(m, i, total);
                uint64_t val = leaf_gpr_rd(c, m.reg, mw, has_rex);
                uint64_t old = 0;
                if (mw == 1) old = __atomic_exchange_n((uint8_t*)xlate(ea), (uint8_t)val, __ATOMIC_SEQ_CST);
                else if (mw == 2) old = __atomic_exchange_n((uint16_t*)xlate(ea), (uint16_t)val, __ATOMIC_SEQ_CST);
                else if (mw == 4) old = __atomic_exchange_n((uint32_t*)xlate(ea), (uint32_t)val, __ATOMIC_SEQ_CST);
                else old = __atomic_exchange_n((uint64_t*)xlate(ea), val, __ATOMIC_SEQ_CST);
                leaf_gpr_wr(c, m.reg, old, mw, has_rex);
            }
        }
        return fin(total, 0);
    }

    if (lock) {
        if (op == 0x80 || op == 0x81 || op == 0x83) { // postlift154: lock add/or/and/sub/xor [mem], imm
            int mw = (op == 0x80) ? 1 : w;
            uint32_t imm_sz = (op == 0x80 || op == 0x83) ? 1u : (p66 ? 2u : 4u);
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m) || m.is_reg) return false;
            uint32_t sub = m.reg & 7;
            if (sub != 0 && sub != 1 && sub != 4 && sub != 5 && sub != 6) return false;
            if (avail - i - m.len < imm_sz) return false;
            uint32_t total = i + m.len + imm_sz;
            if (commit) {
                uint64_t imm = 0;
                if (imm_sz == 1) imm = (uint64_t)(int64_t)(int8_t)p[i + m.len];
                else if (imm_sz == 2) { int16_t s; std::memcpy(&s, p + i + m.len, 2); imm = (uint64_t)(int64_t)s; }
                else { int32_t s; std::memcpy(&s, p + i + m.len, 4); imm = (uint64_t)(int64_t)s; }
                uint64_t ea = resolve_ea(m, i, total);
                uint64_t old = 0;
                auto do_atomic = [&](auto* ptr, auto val) -> uint64_t {
                    switch (sub) {
                        case 0: return (uint64_t)__atomic_fetch_add(ptr, val, __ATOMIC_SEQ_CST);
                        case 1: return (uint64_t)__atomic_fetch_or (ptr, val, __ATOMIC_SEQ_CST);
                        case 4: return (uint64_t)__atomic_fetch_and(ptr, val, __ATOMIC_SEQ_CST);
                        case 5: return (uint64_t)__atomic_fetch_sub(ptr, val, __ATOMIC_SEQ_CST);
                        default:return (uint64_t)__atomic_fetch_xor(ptr, val, __ATOMIC_SEQ_CST);
                    }
                };
                if (mw == 1)      old = do_atomic((uint8_t*)xlate(ea),  (uint8_t)imm);
                else if (mw == 2) old = do_atomic((uint16_t*)xlate(ea), (uint16_t)imm);
                else if (mw == 4) old = do_atomic((uint32_t*)xlate(ea), (uint32_t)imm);
                else if (mw == 8) old = do_atomic((uint64_t*)xlate(ea), imm);
                else return false;
                (void)leaf_alu(c, sub, old, imm, mw);
            }
            return fin(total, imm_sz);
        }
        if (op == 0xFF) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m) || m.is_reg) return false;
            uint32_t sub = m.reg & 7;
            if (sub != 0 && sub != 1) return false;
            uint32_t total = i + m.len;
            if (commit) {
                uint64_t ea = resolve_ea(m, i, total);
                uint64_t old = 0;
                if (w == 4) {
                    old = sub == 0 ? __atomic_fetch_add((uint32_t*)xlate(ea), 1u, __ATOMIC_SEQ_CST)
                                   : __atomic_fetch_sub((uint32_t*)xlate(ea), 1u, __ATOMIC_SEQ_CST);
                } else if (w == 8) {
                    old = sub == 0 ? __atomic_fetch_add((uint64_t*)xlate(ea), 1ull, __ATOMIC_SEQ_CST)
                                   : __atomic_fetch_sub((uint64_t*)xlate(ea), 1ull, __ATOMIC_SEQ_CST);
                } else return false;
                if (sub == 0) incv(c, old, w); else decv(c, old, w);
            }
            return fin(total, 0);
        }
        if (op == 0x0F && i < avail && p[i] == 0xC1) {
            ++i;
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m) || m.is_reg) return false;
            uint32_t total = i + m.len;
            if (commit) {
                uint64_t ea = resolve_ea(m, i, total);
                uint64_t v = leaf_gpr_rd(c, m.reg, w, has_rex);
                uint64_t old = 0;
                if (w == 4) old = __atomic_fetch_add((uint32_t*)xlate(ea), (uint32_t)v, __ATOMIC_SEQ_CST);
                else if (w == 8) old = __atomic_fetch_add((uint64_t*)xlate(ea), v, __ATOMIC_SEQ_CST);
                else return false;
                addv(c, old, v, w);
                leaf_gpr_wr(c, m.reg, old, w, has_rex);
            }
            return fin(total, 0);
        }
        if (op == 0x0F && i < avail && (p[i] == 0xB0 || p[i] == 0xB1)) {
            int mw = (p[i] == 0xB0) ? 1 : w;
            ++i;
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m) || m.is_reg) return false;
            uint32_t total = i + m.len;
            if (commit) {
                uint64_t ea = resolve_ea(m, i, total);
                uint64_t src = leaf_gpr_rd(c, m.reg, mw, has_rex);
                uint64_t acc = leaf_gpr_rd(c, 0, mw, has_rex);
                uint64_t old = acc;
                bool ok = false;
                if (mw == 1) {
                    uint8_t exp = (uint8_t)acc;
                    ok = __atomic_compare_exchange_n((uint8_t*)xlate(ea), &exp, (uint8_t)src, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
                    old = exp;
                } else if (mw == 2) {
                    uint16_t exp = (uint16_t)acc;
                    ok = __atomic_compare_exchange_n((uint16_t*)xlate(ea), &exp, (uint16_t)src, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
                    old = exp;
                } else if (mw == 4) {
                    uint32_t exp = (uint32_t)acc;
                    ok = __atomic_compare_exchange_n((uint32_t*)xlate(ea), &exp, (uint32_t)src, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
                    old = exp;
                } else if (mw == 8) {
                    uint64_t exp = acc;
                    ok = __atomic_compare_exchange_n((uint64_t*)xlate(ea), &exp, src, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
                    old = exp;
                } else return false;
                subv(c, acc, old, mw);
                if (!ok) leaf_gpr_wr(c, 0, old, mw, has_rex);
            }
            return fin(total, 0);
        }
        return false;
    }

    // Single-byte opcodes
    if (op == 0x90) return fin(i, 0);
    if (op == 0xC3) { is_term = true; return fin(i, 0); }
    if (op == 0xC2) {
        if (avail - i < 2) return false;
        uint16_t imm16 = 0;
        std::memcpy(&imm16, p + i, 2);
        is_term = true;
        if (commit) c.rsp += imm16;
        return fin(i + 2, imm16);
    }
    // int3 (CC) / ud2 (0F 0B): assertion-guard terminators (e.g. the safe
    // list-insert consistency check at 0x6376C5). Pass 1 accepts them as block
    // terminators so NO_PDATA functions ending in a trap still validate;
    // actually reaching one during Pass 2 execution is fatal.
    if (op == 0xCC || (op == 0x0F && i < avail && p[i] == 0x0B)) {
        if (op == 0x0F) ++i;
        if (commit) {
            if (cur_rva == 0x639881u) {
                log_info("t639881-a", c.rcx, c.rdx);
                log_info("t639881-b", c.rax, c.r8);
                log_info("t639881-c", c.r9, c.r10);
                log_info("t639881-d", c.rdx ? l64(c.rdx + 0x10ull) : 0ull, c.rcx ? l64(c.rcx + 0x18ull) : 0ull);
                log_info("t639881-e", c.rdx ? l64(c.rdx + 0x18ull) : 0ull, c.r10 ? l64(c.r10 + 0x18ull) : 0ull);
                log_info("t639881-f", c.rdi, c.rsi);
                log_info("t639881-g", c.rdx ? l64(c.rdx + 0x08ull) : 0ull, c.rdx ? l64(c.rdx + 0x20ull) : 0ull);
                log_info("t639881-h", c.rdx ? l64(c.rdx + 0x28ull) : 0ull, c.rdx ? l64(c.rdx + 0x30ull) : 0ull);
            }
            log_fatal(op == 0xCC ? "leaf-int3" : "leaf-ud2", cur_rva, c.rip);
            __builtin_trap();
        }
        is_term = true;
        return fin(i, 0);
    }
    if (op == 0x98) {
        if (commit) {
            if (w == 8) c.rax = (uint64_t)(int64_t)(int32_t)c.eax;
            else if (w == 4) c.rax = (uint64_t)(uint32_t)(int32_t)(int16_t)c.ax;
            else c.ax = (uint16_t)(int16_t)(int8_t)(uint8_t)c.rax;
        }
        return fin(i, 0);
    }
    if (op == 0x99) {
        if (commit) {
            if (w == 8) c.rdx = ((int64_t)c.rax < 0) ? ~0ull : 0ull;
            else if (w == 4) c.rdx = ((int32_t)c.eax < 0) ? 0xFFFFFFFFull : 0ull;
            else c.dx = ((int16_t)c.ax < 0) ? 0xFFFFu : 0u;
        }
        return fin(i, 0);
    }
    if (op == 0x69 || op == 0x6B) {
        uint32_t imm_sz = (op == 0x6B) ? 1u : (p66 ? 2u : 4u);
        LeafModRM m{};
        if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
        if (reject_rsp_wr(m.reg, w)) return false;
        if (avail - i - m.len < imm_sz) return false;
        uint32_t total = i + m.len + imm_sz;
        if (commit) {
            uint64_t imm = 0;
            if (imm_sz == 1) imm = (uint64_t)(int64_t)(int8_t)p[i + m.len];
            else if (imm_sz == 2) { int16_t s; std::memcpy(&s, p + i + m.len, 2); imm = (uint64_t)(int64_t)s; }
            else { int32_t s; std::memcpy(&s, p + i + m.len, 4); imm = (uint64_t)(int64_t)s; }
            uint64_t a = m.is_reg ? leaf_gpr_rd(c, m.rm, w, has_rex) : leaf_mem_rd(resolve_ea(m, i, total), w);
            leaf_gpr_wr(c, m.reg, imul3(c, a, imm, w), w, has_rex);
        }
        return fin(total, imm_sz);
    }
    if (op == 0xE9) {
        if (avail - i < 4) return false;
        int32_t rel; std::memcpy(&rel, p + i, 4);
        uint32_t total = i + 4;
        is_term = true;
        tail_target = kImageBase + cur_rva + total + (uint64_t)(int64_t)rel;
        return fin(total, 0);
    }
    if (op == 0xEB) {
        if (avail - i < 1) return false;
        int8_t rel = (int8_t)p[i];
        uint32_t total = i + 1;
        len = total;
        next_rva = cur_rva + total + (int32_t)rel;
        return true;
    }
    if ((op >= 0x70 && op <= 0x7F)) {
        if (avail - i < 1) return false;
        int8_t rel = (int8_t)p[i];
        uint32_t total = i + 1;
        has_jcc = true;
        jcc_tgt = cur_rva + total + (int32_t)rel;
        len = total;
        next_rva = (commit && cond(c.flags, op & 0xF)) ? jcc_tgt : (cur_rva + total);
        return true;
    }
    if (op >= 0xB0 && op <= 0xB7) {
        if (avail - i < 1) return false;
        uint32_t reg = (op - 0xB0) + ((rex & 1) ? 8u : 0u);
        if (commit) leaf_gpr_wr(c, reg, p[i], 1, has_rex);
        return fin(i + 1, 0);
    }
    if (op >= 0xB8 && op <= 0xBF) {
        uint32_t reg = (op - 0xB8) + ((rex & 1) ? 8u : 0u);
        if (reject_rsp_wr(reg, w)) return false;
        if (avail - i < (uint32_t)w) return false;
        if (commit) {
            uint64_t v = 0; std::memcpy(&v, p + i, (size_t)w);
            leaf_gpr_wr(c, reg, v, w, has_rex);
        }
        return fin(i + (uint32_t)w, 0);
    }
    if (op == 0xC6 || op == 0xC7) {
        int mw = (op == 0xC6) ? 1 : w;
        uint32_t imm_sz = (op == 0xC6) ? 1u : (p66 ? 2u : 4u);
        LeafModRM m{};
        if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
        if ((m.reg & 7) != 0) return false;
        if (m.is_reg && reject_rsp_wr(m.rm, mw)) return false;
        if (avail - i - m.len < imm_sz) return false;
        uint32_t total = i + m.len + imm_sz;
        if (commit) {
            uint64_t v = 0;
            if (imm_sz == 1) v = p[i + m.len];
            else if (imm_sz == 2) { uint16_t u; std::memcpy(&u, p + i + m.len, 2); v = u; }
            else { int32_t s; std::memcpy(&s, p + i + m.len, 4); v = (rex & 8) ? (uint64_t)(int64_t)s : (uint64_t)(uint32_t)s; }
            if (m.is_reg) leaf_gpr_wr(c, m.rm, v, mw, has_rex);
            else leaf_mem_wr(resolve_ea(m, i, total), v, mw);
        }
        return fin(total, imm_sz);
    }
    if (op == 0x88 || op == 0x89 || op == 0x8A || op == 0x8B) {
        int mw = (op == 0x88 || op == 0x8A) ? 1 : w;
        bool dir_reg = (op == 0x8A || op == 0x8B);
        LeafModRM m{};
        if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
        if (dir_reg && reject_rsp_wr(m.reg, mw)) return false;
        if (!dir_reg && m.is_reg && reject_rsp_wr(m.rm, mw)) return false;
        uint32_t total = i + m.len;
        if (commit) {
            if (dir_reg) {
                uint64_t v = m.is_reg ? leaf_gpr_rd(c, m.rm, mw, has_rex)
                                      : leaf_mem_rd(resolve_ea(m, i, total), mw);
                leaf_gpr_wr(c, m.reg, v, mw, has_rex);
            } else {
                uint64_t v = leaf_gpr_rd(c, m.reg, mw, has_rex);
                if (m.is_reg) leaf_gpr_wr(c, m.rm, v, mw, has_rex);
                else leaf_mem_wr(resolve_ea(m, i, total), v, mw);
            }
        }
        return fin(total, 0);
    }
    if (op == 0x8D) {
        LeafModRM m{};
        if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m) || m.is_reg) return false;
        if (reject_rsp_wr(m.reg, w)) return false;
        uint32_t total = i + m.len;
        if (commit) leaf_gpr_wr(c, m.reg, resolve_ea(m, i, total), w, has_rex);
        return fin(total, 0);
    }
    if (op == 0x63 && (rex & 8)) {
        LeafModRM m{};
        if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
        if (reject_rsp_wr(m.reg, 8)) return false;
        uint32_t total = i + m.len;
        if (commit) {
            uint32_t v = m.is_reg ? (uint32_t)leaf_gpr_rd(c, m.rm, 4, has_rex)
                                  : l32(resolve_ea(m, i, total));
            leaf_gpr_wr(c, m.reg, (uint64_t)(int64_t)(int32_t)v, 8, true);
        }
        return fin(total, 0);
    }
    if ((op & 0xC6) == 0x04 && (op >> 3) <= 7) {
        uint8_t grp = op >> 3;
        if (grp == 0 || grp == 1 || grp == 2 || grp == 3 || grp == 4 || grp == 5 || grp == 6 || grp == 7) {
            int mw = (op & 1) ? w : 1;
            uint32_t imm_sz = (mw == 1) ? 1u : (mw == 2 ? 2u : 4u);
            if (avail - i < imm_sz) return false;
            if (commit) {
                uint64_t imm = 0;
                if (imm_sz == 1) imm = p[i];
                else if (imm_sz == 2) { uint16_t u; std::memcpy(&u, p + i, 2); imm = u; }
                else { int32_t s; std::memcpy(&s, p + i, 4); imm = (uint64_t)(int64_t)s; }
                uint64_t a = leaf_gpr_rd(c, 0, mw, false);
                uint64_t r = leaf_alu(c, grp, a, imm, mw);
                if (grp != 7) leaf_gpr_wr(c, 0, r, mw, false);
            }
            return fin(i + imm_sz, imm_sz);
        }
    }
    if ((op & 0xC4) == 0x00 && (op >> 3) <= 7) {
        uint8_t grp = op >> 3;
        if (grp == 0 || grp == 1 || grp == 2 || grp == 3 || grp == 4 || grp == 5 || grp == 6 || grp == 7) {
            int mw = (op & 1) ? w : 1;
            bool dir_reg = (op & 2) != 0;
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            if (grp != 7) {
                if (dir_reg && reject_rsp_wr(m.reg, mw)) return false;
                if (!dir_reg && m.is_reg && reject_rsp_wr(m.rm, mw)) return false;
            }
            uint32_t total = i + m.len;
            if (commit) {
                uint64_t ea = (!m.is_reg) ? resolve_ea(m, i, total) : 0;
                uint64_t a = dir_reg ? leaf_gpr_rd(c, m.reg, mw, has_rex)
                                     : (m.is_reg ? leaf_gpr_rd(c, m.rm, mw, has_rex) : leaf_mem_rd(ea, mw));
                uint64_t b = dir_reg ? (m.is_reg ? leaf_gpr_rd(c, m.rm, mw, has_rex) : leaf_mem_rd(ea, mw))
                                     : leaf_gpr_rd(c, m.reg, mw, has_rex);
                uint64_t r = leaf_alu(c, grp, a, b, mw);
                if (grp != 7) {
                    if (dir_reg) leaf_gpr_wr(c, m.reg, r, mw, has_rex);
                    else if (m.is_reg) leaf_gpr_wr(c, m.rm, r, mw, has_rex);
                    else leaf_mem_wr(ea, r, mw);
                }
            }
            return fin(total, 0);
        }
    }
    if (op == 0x84 || op == 0x85) {
        int mw = (op == 0x84) ? 1 : w;
        LeafModRM m{};
        if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
        uint32_t total = i + m.len;
        if (commit) {
            uint64_t a = m.is_reg ? leaf_gpr_rd(c, m.rm, mw, has_rex) : leaf_mem_rd(resolve_ea(m, i, total), mw);
            uint64_t b = leaf_gpr_rd(c, m.reg, mw, has_rex);
            andv(c, a, b, mw);
        }
        return fin(total, 0);
    }
    if (op == 0xA8 || op == 0xA9) {
        int mw = (op == 0xA8) ? 1 : w;
        uint32_t imm_sz = (mw == 1) ? 1u : (mw == 2 ? 2u : 4u);
        if (avail - i < imm_sz) return false;
        if (commit) {
            uint64_t imm = 0;
            if (imm_sz == 1) imm = p[i];
            else if (imm_sz == 2) { uint16_t u; std::memcpy(&u, p + i, 2); imm = u; }
            else { int32_t s; std::memcpy(&s, p + i, 4); imm = (rex & 8) ? (uint64_t)(int64_t)s : (uint64_t)(uint32_t)s; }
            andv(c, leaf_gpr_rd(c, 0, mw, false), imm, mw);
        }
        return fin(i + imm_sz, imm_sz);
    }
    if (op == 0x80 || op == 0x81 || op == 0x83) {
        int mw = (op == 0x80) ? 1 : w;
        uint32_t imm_sz = (op == 0x80 || op == 0x83) ? 1u : (p66 ? 2u : 4u);
        LeafModRM m{};
        if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
        uint32_t sub = m.reg & 7;
        if (sub != 0 && sub != 1 && sub != 2 && sub != 3 && sub != 4 && sub != 5 && sub != 6 && sub != 7) return false;
        if (sub != 7 && m.is_reg && reject_rsp_wr(m.rm, mw)) return false;
        if (avail - i - m.len < imm_sz) return false;
        uint32_t total = i + m.len + imm_sz;
        if (commit) {
            uint64_t imm = 0;
            if (imm_sz == 1) imm = (uint64_t)(int64_t)(int8_t)p[i + m.len];
            else if (imm_sz == 2) { int16_t s; std::memcpy(&s, p + i + m.len, 2); imm = (uint64_t)(int64_t)s; }
            else { int32_t s; std::memcpy(&s, p + i + m.len, 4); imm = (uint64_t)(int64_t)s; }
            uint64_t ea = (!m.is_reg) ? resolve_ea(m, i, total) : 0;
            uint64_t a = m.is_reg ? leaf_gpr_rd(c, m.rm, mw, has_rex) : leaf_mem_rd(ea, mw);
            uint64_t r = leaf_alu(c, sub, a, imm, mw);
            if (sub != 7) {
                if (m.is_reg) leaf_gpr_wr(c, m.rm, r, mw, has_rex);
                else leaf_mem_wr(ea, r, mw);
            }
        }
        return fin(total, imm_sz);
    }
    if (op == 0xC0 || op == 0xC1 || (op >= 0xD0 && op <= 0xD3)) {
        int mw = (op == 0xC0 || op == 0xD0 || op == 0xD2) ? 1 : w;
        uint32_t imm_sz = (op == 0xC0 || op == 0xC1) ? 1u : 0u;
        LeafModRM m{};
        if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
        uint32_t sub = m.reg & 7;
        if (sub != 0 && sub != 1 && sub != 4 && sub != 5 && sub != 7) return false;
        if (m.is_reg && reject_rsp_wr(m.rm, mw)) return false;
        if (avail - i - m.len < imm_sz) return false;
        uint32_t total = i + m.len + imm_sz;
        if (commit) {
            unsigned cnt = (op == 0xC0 || op == 0xC1) ? p[i + m.len]
                         : (op == 0xD0 || op == 0xD1) ? 1u : (unsigned)c.cl;
            uint64_t ea = (!m.is_reg) ? resolve_ea(m, i, total) : 0;
            uint64_t a = m.is_reg ? leaf_gpr_rd(c, m.rm, mw, has_rex) : leaf_mem_rd(ea, mw);
            uint64_t r = 0;
            if (sub == 0 || sub == 1) {
                unsigned bits = (unsigned)(mw * 8);
                unsigned sh = (cnt & (bits == 64u ? 63u : 31u)) % bits;
                uint64_t mask = (bits == 64u) ? ~0ull : ((1ull << bits) - 1ull);
                uint64_t v = a & mask;
                r = (sh == 0u) ? v : ((sub == 0 ? ((v << sh) | (v >> (bits - sh)))
                                                : ((v >> sh) | (v << (bits - sh)))) & mask);
                if (sh != 0u) {
                    c.flags.cf = (sub == 0) ? (uint8_t)(r & 1u) : (uint8_t)((r >> (bits - 1u)) & 1u);
                    if (sh == 1u) {
                        c.flags.of = (sub == 0)
                            ? (uint8_t)(((r >> (bits - 1u)) ^ c.flags.cf) & 1u)
                            : (uint8_t)(((r >> (bits - 1u)) ^ (r >> (bits - 2u))) & 1u);
                    }
                }
            } else {
                r = (sub == 4) ? shlv(c, a, cnt, mw) : (sub == 5) ? shrv(c, a, cnt, mw) : sarv(c, a, cnt, mw);
            }
            if (m.is_reg) leaf_gpr_wr(c, m.rm, r, mw, has_rex);
            else leaf_mem_wr(ea, r, mw);
        }
        return fin(total, imm_sz);
    }
    if (op == 0xF6 || op == 0xF7) {
        int mw = (op == 0xF6) ? 1 : w;
        LeafModRM m{};
        if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
        uint32_t sub = m.reg & 7;
        if (sub == 0) {
            uint32_t imm_sz = (op == 0xF6) ? 1u : (p66 ? 2u : 4u);
            if (avail - i - m.len < imm_sz) return false;
            uint32_t total = i + m.len + imm_sz;
            if (commit) {
                uint64_t imm = 0;
                if (imm_sz == 1) imm = p[i + m.len];
                else if (imm_sz == 2) { uint16_t u; std::memcpy(&u, p + i + m.len, 2); imm = u; }
                else { int32_t s; std::memcpy(&s, p + i + m.len, 4); imm = (uint64_t)(int64_t)s; }
                uint64_t a = m.is_reg ? leaf_gpr_rd(c, m.rm, mw, has_rex) : leaf_mem_rd(resolve_ea(m, i, total), mw);
                andv(c, a, imm, mw);
            }
            return fin(total, imm_sz);
        }
        if (sub != 2 && sub != 3 && sub != 4 && sub != 5 && sub != 6 && sub != 7) return false;
        if (sub <= 3 && m.is_reg && reject_rsp_wr(m.rm, mw)) return false;
        uint32_t total = i + m.len;
        if (commit) {
            uint64_t ea = (!m.is_reg) ? resolve_ea(m, i, total) : 0;
            uint64_t a = m.is_reg ? leaf_gpr_rd(c, m.rm, mw, has_rex) : leaf_mem_rd(ea, mw);
            if (sub == 2 || sub == 3) {
                uint64_t r = (sub == 2) ? notv(a, mw) : negv(c, a, mw);
                if (m.is_reg) leaf_gpr_wr(c, m.rm, r, mw, has_rex);
                else leaf_mem_wr(ea, r, mw);
            } else if (sub == 4) {
                mul1(c, a, mw);
            } else if (sub == 5) {
                imul1(c, a, mw);
            } else {
                div1(c, a, mw, sub == 7);
            }
        }
        return fin(total, 0);
    }
    if (op == 0xFE || op == 0xFF) {
        int mw = (op == 0xFE) ? 1 : w;
        LeafModRM m{};
        if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
        uint32_t sub = m.reg & 7;
        uint32_t total = i + m.len;
        if (op == 0xFF && sub == 4) {
            is_term = true;
            if (commit) {
                tail_target = m.is_reg ? leaf_gpr_rd(c, m.rm, 8, has_rex)
                                       : l64(resolve_ea(m, i, total));
                if (tail_target == 0) return false;
            }
            return fin(total, 0);
        }
        if (sub != 0 && sub != 1) return false;
        if (m.is_reg && reject_rsp_wr(m.rm, mw)) return false;
        if (commit) {
            uint64_t ea = (!m.is_reg) ? resolve_ea(m, i, total) : 0;
            uint64_t a = m.is_reg ? leaf_gpr_rd(c, m.rm, mw, has_rex) : leaf_mem_rd(ea, mw);
            uint64_t r = (sub == 0) ? incv(c, a, mw) : decv(c, a, mw);
            if (m.is_reg) leaf_gpr_wr(c, m.rm, r, mw, has_rex);
            else leaf_mem_wr(ea, r, mw);
        }
        return fin(total, 0);
    }

    // Two-byte 0F opcodes
    if (op == 0x0F && i < avail) {
        uint8_t op2 = p[i++];
        if (op2 == 0xAE && !pf3 && !pf2 && !p66) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t sub = m.reg & 7;
            uint32_t total = i + m.len;
            if (!m.is_reg && (sub == 2 || sub == 3)) {
                if (commit) {
                    uint64_t ea = resolve_ea(m, i, total);
                    if (sub == 2) c.mxcsr = l32(ea);
                    else s32(ea, c.mxcsr);
                }
                return fin(total, 0);
            }
            if (m.is_reg && (sub == 5 || sub == 6 || sub == 7)) {
                if (commit) __atomic_thread_fence(__ATOMIC_SEQ_CST);
                return fin(total, 0);
            }
            return false;
        }
        if (op2 == 0x31) {
            if (commit) ac_rdtsc(c);
            return fin(i, 0);
        }
        if (op2 >= 0xC8 && op2 <= 0xCF) {
            int bw = (rex & 8) ? 8 : 4;
            uint8_t reg = (uint8_t)((op2 & 7) | ((rex & 1) ? 8 : 0));
            if (reject_rsp_wr(reg, bw)) return false;
            if (commit) {
                uint64_t v = leaf_gpr_rd(c, reg, bw, has_rex);
                uint64_t r = (bw == 8) ? __builtin_bswap64(v) : (uint64_t)__builtin_bswap32((uint32_t)v);
                leaf_gpr_wr(c, reg, r, bw, has_rex);
            }
            return fin(i, 0);
        }
        if (op2 == 0x0D || op2 == 0x18 || op2 == 0x19 || op2 == 0x1F) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, false, m)) return false;
            return fin(i + m.len, 0);
        }
        if (op2 >= 0x80 && op2 <= 0x8F) {
            if (avail - i < 4) return false;
            int32_t rel; std::memcpy(&rel, p + i, 4);
            uint32_t total = i + 4;
            has_jcc = true;
            jcc_tgt = cur_rva + total + rel;
            len = total;
            next_rva = (commit && cond(c.flags, op2 & 0xF)) ? jcc_tgt : (cur_rva + total);
            return true;
        }
        if (op2 >= 0x40 && op2 <= 0x4F) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            if (reject_rsp_wr(m.reg, w)) return false;
            uint32_t total = i + m.len;
            if (commit && cond(c.flags, op2 & 0xF)) {
                uint64_t v = m.is_reg ? leaf_gpr_rd(c, m.rm, w, has_rex) : leaf_mem_rd(resolve_ea(m, i, total), w);
                leaf_gpr_wr(c, m.reg, v, w, has_rex);
            }
            return fin(total, 0);
        }
        if (op2 >= 0x90 && op2 <= 0x9F) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                uint64_t v = cond(c.flags, op2 & 0xF) ? 1ull : 0ull;
                if (m.is_reg) leaf_gpr_wr(c, m.rm, v, 1, has_rex);
                else leaf_mem_wr(resolve_ea(m, i, total), v, 1);
            }
            return fin(total, 0);
        }
        if (op2 == 0xAF) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            if (reject_rsp_wr(m.reg, w)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                uint64_t dst = leaf_gpr_rd(c, m.reg, w, has_rex);
                uint64_t src = m.is_reg ? leaf_gpr_rd(c, m.rm, w, has_rex) : leaf_mem_rd(resolve_ea(m, i, total), w);
                leaf_gpr_wr(c, m.reg, imul2(c, dst, src, w), w, has_rex);
            }
            return fin(total, 0);
        }
        if (op2 == 0xB6 || op2 == 0xB7) {
            int sw = (op2 == 0xB6) ? 1 : 2;
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            if (reject_rsp_wr(m.reg, w)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                uint64_t v = m.is_reg ? leaf_gpr_rd(c, m.rm, sw, has_rex) : leaf_mem_rd(resolve_ea(m, i, total), sw);
                leaf_gpr_wr(c, m.reg, v, w, has_rex);
            }
            return fin(total, 0);
        }
        if (op2 == 0xBE || op2 == 0xBF) {
            int sw = (op2 == 0xBE) ? 1 : 2;
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            if (reject_rsp_wr(m.reg, w)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                uint64_t raw = m.is_reg ? leaf_gpr_rd(c, m.rm, sw, has_rex) : leaf_mem_rd(resolve_ea(m, i, total), sw);
                uint64_t v = (sw == 1) ? (uint64_t)(int64_t)(int8_t)(uint8_t)raw
                                       : (uint64_t)(int64_t)(int16_t)(uint16_t)raw;
                leaf_gpr_wr(c, m.reg, v, w, has_rex);
            }
            return fin(total, 0);
        }
        if (op2 == 0xBC || op2 == 0xBD) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            if (reject_rsp_wr(m.reg, w)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                uint64_t v = m.is_reg ? leaf_gpr_rd(c, m.rm, w, has_rex) : leaf_mem_rd(resolve_ea(m, i, total), w);
                uint64_t vm = v & mask_for(w);
                c.flags.zf = (vm == 0);
                uint64_t res = vm ? ((op2 == 0xBC) ? (uint64_t)__builtin_ctzll(vm)
                                                   : (uint64_t)(63 - __builtin_clzll(vm)))
                                  : 0ull;
                leaf_gpr_wr(c, m.reg, res, w, has_rex);
            }
            return fin(total, 0);
        }
        if (op2 == 0xA3 || op2 == 0xAB || op2 == 0xB3 || op2 == 0xBB || op2 == 0xBA) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t imm_sz = (op2 == 0xBA) ? 1u : 0u;
            uint32_t sub = (op2 == 0xBA) ? (m.reg & 7)
                         : (op2 == 0xA3 ? 4u : op2 == 0xAB ? 5u : op2 == 0xB3 ? 6u : 7u);
            if (sub < 4u) return false;
            if (avail - i - m.len < imm_sz) return false;
            if (sub != 4u && m.is_reg && reject_rsp_wr(m.rm, w)) return false;
            uint32_t total = i + m.len + imm_sz;
            if (commit) {
                uint64_t bit = (op2 == 0xBA) ? p[i + m.len] : leaf_gpr_rd(c, m.reg, w, has_rex);
                uint64_t ea = (!m.is_reg) ? resolve_ea(m, i, total) : 0;
                uint64_t v = m.is_reg ? leaf_gpr_rd(c, m.rm, w, has_rex) : leaf_mem_rd(ea, w);
                if (sub == 4u) {
                    btv(c, v, (unsigned)bit, w);
                } else {
                    uint64_t r = (sub == 5u) ? btsv(c, v, (unsigned)bit, w)
                               : (sub == 6u) ? btrv(c, v, (unsigned)bit, w)
                                             : btcv(c, v, (unsigned)bit, w);
                    if (m.is_reg) leaf_gpr_wr(c, m.rm, r, w, has_rex);
                    else leaf_mem_wr(ea, r, w);
                }
            }
            return fin(total, imm_sz);
        }
        if (op2 == 0x38 && pf2 && i < avail && (p[i] == 0xF0 || p[i] == 0xF1)) {
            uint8_t op3 = p[i++];
            int sw = (op3 == 0xF0) ? 1 : (p66 ? 2 : ((rex & 8) ? 8 : 4));
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            if (reject_rsp_wr(m.reg, 8)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                uint64_t v = m.is_reg ? leaf_gpr_rd(c, m.rm, sw, has_rex) : leaf_mem_rd(resolve_ea(m, i, total), sw);
                uint32_t r = leaf_crc32((uint32_t)leaf_gpr_rd(c, m.reg, 4, true), v, sw);
                leaf_gpr_wr(c, m.reg, r, (rex & 8) ? 8 : 4, true);
            }
            return fin(total, 0);
        }
        // SSE instructions
        if (op2 == 0x28 || op2 == 0x29 || ((op2 == 0x10 || op2 == 0x11) && !pf2 && !pf3) ||
            (p66 && (op2 == 0x6F || op2 == 0x7F))) {
            bool is_store = (op2 == 0x29 || op2 == 0x11 || op2 == 0x7F);
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                if (is_store) {
                    if (m.is_reg) c.xmm[m.rm].i = c.xmm[m.reg].i;
                    else sdq(resolve_ea(m, i, total), c.xmm[m.reg].i);
                } else {
                    c.xmm[m.reg].i = m.is_reg ? c.xmm[m.rm].i : ldq(resolve_ea(m, i, total));
                }
            }
            return fin(total, 0);
        }
        if ((pf3 || pf2) && (op2 == 0x10 || op2 == 0x11)) {
            bool is_store = (op2 == 0x11);
            int sw = pf3 ? 4 : 8;
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                if (is_store) {
                    if (m.is_reg) {
                        if (sw == 4) c.xmm[m.rm].u32[0] = c.xmm[m.reg].u32[0];
                        else c.xmm[m.rm].u64[0] = c.xmm[m.reg].u64[0];
                    } else {
                        leaf_mem_wr(resolve_ea(m, i, total), sw == 4 ? c.xmm[m.reg].u32[0] : c.xmm[m.reg].u64[0], sw);
                    }
                } else if (m.is_reg) {
                    if (sw == 4) c.xmm[m.reg].u32[0] = c.xmm[m.rm].u32[0];
                    else c.xmm[m.reg].u64[0] = c.xmm[m.rm].u64[0];
                } else {
                    std::memset(&c.xmm[m.reg], 0, 16);
                    uint64_t ea = resolve_ea(m, i, total);
                    if (sw == 4) c.xmm[m.reg].u32[0] = l32(ea);
                    else c.xmm[m.reg].u64[0] = l64(ea);
                }
            }
            return fin(total, 0);
        }
        if (op2 == 0x54 || op2 == 0x55 || op2 == 0x56 || op2 == 0x57) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                __m128i src = m.is_reg ? c.xmm[m.rm].i : ldq(resolve_ea(m, i, total));
                if (op2 == 0x54)      c.xmm[m.reg].i = _mm_and_si128(c.xmm[m.reg].i, src);
                else if (op2 == 0x55) c.xmm[m.reg].i = _mm_andnot_si128(c.xmm[m.reg].i, src);
                else if (op2 == 0x56) c.xmm[m.reg].i = _mm_or_si128(c.xmm[m.reg].i, src);
                else                  c.xmm[m.reg].i = _mm_xor_si128(c.xmm[m.reg].i, src);
            }
            return fin(total, 0);
        }
        if (!pf3 && !pf2 && !p66 &&
            (op2 == 0x58 || op2 == 0x59 || op2 == 0x5C || op2 == 0x5D || op2 == 0x5E || op2 == 0x5F)) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                AcXMM src{};
                if (m.is_reg) src = c.xmm[m.rm]; else src.i = ldq(resolve_ea(m, i, total));
                for (int k = 0; k < 4; ++k) {
                    float a, b;
                    std::memcpy(&a, &c.xmm[m.reg].u32[k], 4);
                    std::memcpy(&b, &src.u32[k], 4);
                    float r = (op2 == 0x58) ? (a + b)
                            : (op2 == 0x59) ? (a * b)
                            : (op2 == 0x5C) ? (a - b)
                            : (op2 == 0x5D) ? (a < b ? a : b)
                            : (op2 == 0x5E) ? (a / b)
                                            : (a > b ? a : b);
                    std::memcpy(&c.xmm[m.reg].u32[k], &r, 4);
                }
            }
            return fin(total, 0);
        }
        if (op2 == 0xC2) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            if (avail - i - m.len < 1) return false;
            uint8_t pred = p[i + m.len] & 7u;
            uint32_t total = i + m.len + 1;
            if (commit) {
                auto eval_cmp = [&](double a, double b) -> bool {
                    bool u = std::isnan(a) || std::isnan(b);
                    switch (pred) {
                        case 0: return !u && (a == b);
                        case 1: return !u && (a < b);
                        case 2: return !u && (a <= b);
                        case 3: return u;
                        case 4: return u || (a != b);
                        case 5: return u || !(a < b);
                        case 6: return u || !(a <= b);
                        default: return !u;
                    }
                };
                if (pf3) {
                    uint32_t bu = m.is_reg ? c.xmm[m.rm].u32[0] : (uint32_t)leaf_mem_rd(resolve_ea(m, i, total), 4);
                    float a, b;
                    std::memcpy(&a, &c.xmm[m.reg].u32[0], 4);
                    std::memcpy(&b, &bu, 4);
                    c.xmm[m.reg].u32[0] = eval_cmp((double)a, (double)b) ? 0xFFFFFFFFu : 0u;
                } else if (pf2) {
                    uint64_t bu = m.is_reg ? c.xmm[m.rm].u64[0] : leaf_mem_rd(resolve_ea(m, i, total), 8);
                    double a, b;
                    std::memcpy(&a, &c.xmm[m.reg].u64[0], 8);
                    std::memcpy(&b, &bu, 8);
                    c.xmm[m.reg].u64[0] = eval_cmp(a, b) ? 0xFFFFFFFFFFFFFFFFull : 0ull;
                } else if (p66) {
                    AcXMM src{};
                    if (m.is_reg) src = c.xmm[m.rm]; else src.i = ldq(resolve_ea(m, i, total));
                    for (int k = 0; k < 2; ++k) {
                        double a, b;
                        std::memcpy(&a, &c.xmm[m.reg].u64[k], 8);
                        std::memcpy(&b, &src.u64[k], 8);
                        c.xmm[m.reg].u64[k] = eval_cmp(a, b) ? 0xFFFFFFFFFFFFFFFFull : 0ull;
                    }
                } else {
                    AcXMM src{};
                    if (m.is_reg) src = c.xmm[m.rm]; else src.i = ldq(resolve_ea(m, i, total));
                    for (int k = 0; k < 4; ++k) {
                        float a, b;
                        std::memcpy(&a, &c.xmm[m.reg].u32[k], 4);
                        std::memcpy(&b, &src.u32[k], 4);
                        c.xmm[m.reg].u32[k] = eval_cmp((double)a, (double)b) ? 0xFFFFFFFFu : 0u;
                    }
                }
            }
            return fin(total, 1);
        }
        if (!pf3 && !pf2 && !p66 && op2 == 0x50) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m) || !m.is_reg) return false;
            if (reject_rsp_wr(m.reg, 4)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                uint32_t mask = 0u;
                for (int k = 0; k < 4; ++k)
                    mask |= ((c.xmm[m.rm].u32[k] >> 31) & 1u) << k;
                leaf_gpr_wr(c, m.reg, mask, 4, has_rex);
            }
            return fin(total, 0);
        }
        if (!pf3 && !pf2 && (op2 == 0x2E || op2 == 0x2F)) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                double a, b;
                if (p66) {
                    std::memcpy(&a, &c.xmm[m.reg].u64[0], 8);
                    uint64_t bu = m.is_reg ? c.xmm[m.rm].u64[0] : l64(resolve_ea(m, i, total));
                    std::memcpy(&b, &bu, 8);
                } else {
                    float fa, fb;
                    std::memcpy(&fa, &c.xmm[m.reg].u32[0], 4);
                    uint32_t bu = m.is_reg ? c.xmm[m.rm].u32[0] : l32(resolve_ea(m, i, total));
                    std::memcpy(&fb, &bu, 4);
                    a = (double)fa; b = (double)fb;
                }
                c.flags.of = 0; c.flags.sf = 0; c.flags.af = 0;
                if (std::isnan(a) || std::isnan(b)) {
                    c.flags.zf = 1; c.flags.pf = 1; c.flags.cf = 1;
                } else if (a > b) {
                    c.flags.zf = 0; c.flags.pf = 0; c.flags.cf = 0;
                } else if (a < b) {
                    c.flags.zf = 0; c.flags.pf = 0; c.flags.cf = 1;
                } else {
                    c.flags.zf = 1; c.flags.pf = 0; c.flags.cf = 0;
                }
            }
            return fin(total, 0);
        }
        if (p66 && op2 == 0xC4) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            if (avail - i - m.len < 1) return false;
            uint32_t total = i + m.len + 1;
            if (commit) {
                uint8_t lane = p[i + m.len] & 7u;
                uint16_t val = m.is_reg ? (uint16_t)leaf_gpr_rd(c, m.rm, 4, has_rex)
                                        : (uint16_t)leaf_mem_rd(resolve_ea(m, i, total), 2);
                std::memcpy(((uint8_t*)&c.xmm[m.reg]) + lane * 2, &val, 2);
            }
            return fin(total, 1);
        }
        if (p66 && op2 == 0xD7) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m) || !m.is_reg) return false;
            if (reject_rsp_wr(m.reg, (rex & 8) ? 8 : 4)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                uint32_t mask = 0u;
                const auto* sp = reinterpret_cast<const uint8_t*>(&c.xmm[m.rm]);
                for (int k = 0; k < 16; ++k) mask |= (uint32_t)((sp[k] >> 7) & 1u) << k;
                leaf_gpr_wr(c, m.reg, mask, (rex & 8) ? 8 : 4, has_rex);
            }
            return fin(total, 0);
        }
        if (p66 && op2 == 0xC5) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m) || !m.is_reg) return false;
            if (avail - i - m.len < 1) return false;
            if (reject_rsp_wr(m.reg, (rex & 8) ? 8 : 4)) return false;
            uint32_t total = i + m.len + 1;
            if (commit) {
                uint8_t lane = p[i + m.len] & 7u;
                uint16_t val = 0u;
                std::memcpy(&val, ((const uint8_t*)&c.xmm[m.rm]) + lane * 2, 2);
                leaf_gpr_wr(c, m.reg, val, (rex & 8) ? 8 : 4, has_rex);
            }
            return fin(total, 1);
        }
        if (op2 == 0xC6) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            if (avail - i - m.len < 1) return false;
            uint32_t total = i + m.len + 1;
            if (commit) {
                uint8_t imm = p[i + m.len];
                AcXMM src{};
                if (m.is_reg) src = c.xmm[m.rm]; else src.i = ldq(resolve_ea(m, i, total));
                AcXMM dst = c.xmm[m.reg];
                c.xmm[m.reg].u32[0] = dst.u32[imm & 3];
                c.xmm[m.reg].u32[1] = dst.u32[(imm >> 2) & 3];
                c.xmm[m.reg].u32[2] = src.u32[(imm >> 4) & 3];
                c.xmm[m.reg].u32[3] = src.u32[(imm >> 6) & 3];
            }
            return fin(total, 1);
        }
        if ((pf3 || pf2) && (op2 == 0x2A || op2 == 0x2C)) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            int iw = (rex & 8) ? 8 : 4;
            if (op2 == 0x2C && reject_rsp_wr(m.reg, iw)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                if (op2 == 0x2A) {
                    uint64_t raw = m.is_reg ? leaf_gpr_rd(c, m.rm, iw, has_rex) : leaf_mem_rd(resolve_ea(m, i, total), iw);
                    if (pf3) {
                        float f = (iw == 8) ? (float)(int64_t)raw : (float)(int32_t)raw;
                        std::memcpy(&c.xmm[m.reg].u32[0], &f, 4);
                    } else {
                        double d = (iw == 8) ? (double)(int64_t)raw : (double)(int32_t)raw;
                        std::memcpy(&c.xmm[m.reg].u64[0], &d, 8);
                    }
                } else {
                    double dv = 0.0;
                    if (pf3) {
                        uint32_t u = m.is_reg ? c.xmm[m.rm].u32[0] : l32(resolve_ea(m, i, total));
                        float f; std::memcpy(&f, &u, 4); dv = (double)f;
                    } else {
                        uint64_t u = m.is_reg ? c.xmm[m.rm].u64[0] : l64(resolve_ea(m, i, total));
                        std::memcpy(&dv, &u, 8);
                    }
                    uint64_t r = 0;
                    if (iw == 8) {
                        if (std::isnan(dv) || dv >= 9223372036854775808.0 || dv < -9223372036854775808.0)
                            r = 0x8000000000000000ull;
                        else
                            r = (uint64_t)(int64_t)dv;
                    } else {
                        if (std::isnan(dv) || dv >= 2147483648.0 || dv < -2147483648.0)
                            r = 0x80000000ull;
                        else
                            r = (uint32_t)(int32_t)dv;
                    }
                    leaf_gpr_wr(c, m.reg, r, iw, has_rex);
                }
            }
            return fin(total, 0);
        }
        if (op2 == 0x51 || ((!p66 && !pf2) && (op2 == 0x52 || op2 == 0x53))) { // postlift144: add packed rsqrtps/rcpps
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                if (pf3) {
                    uint32_t bu = m.is_reg ? c.xmm[m.rm].u32[0] : l32(resolve_ea(m, i, total));
                    float b; std::memcpy(&b, &bu, 4);
                    float r = (op2 == 0x51) ? std::sqrt(b)
                            : (op2 == 0x52) ? (1.0f / std::sqrt(b))
                                            : (1.0f / b);
                    std::memcpy(&c.xmm[m.reg].u32[0], &r, 4);
                } else if (pf2) {
                    uint64_t bu = m.is_reg ? c.xmm[m.rm].u64[0] : l64(resolve_ea(m, i, total));
                    double b; std::memcpy(&b, &bu, 8);
                    double r = std::sqrt(b);
                    std::memcpy(&c.xmm[m.reg].u64[0], &r, 8);
                } else if (!p66) {
                    AcXMM src{};
                    if (m.is_reg) src = c.xmm[m.rm]; else src.i = ldq(resolve_ea(m, i, total));
                    for (int k = 0; k < 4; ++k) {
                        float b; std::memcpy(&b, &src.u32[k], 4);
                        float r = (op2 == 0x51) ? std::sqrt(b)
                                : (op2 == 0x52) ? (1.0f / std::sqrt(b))
                                                : (1.0f / b);
                        std::memcpy(&c.xmm[m.reg].u32[k], &r, 4);
                    }
                } else {
                    return false;
                }
            }
            return fin(total, 0);
        }
        // SSE/SSE2 float<->double conversions (0F 5A): cvtss2sd, cvtsd2ss, cvtpd2ps, cvtps2pd
        if (op2 == 0x5A) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                if (pf3) {
                    uint32_t u = m.is_reg ? c.xmm[m.rm].u32[0] : l32(resolve_ea(m, i, total));
                    float f; std::memcpy(&f, &u, 4);
                    double d = (double)f;
                    std::memcpy(&c.xmm[m.reg].u64[0], &d, 8);
                } else if (pf2) {
                    uint64_t u = m.is_reg ? c.xmm[m.rm].u64[0] : l64(resolve_ea(m, i, total));
                    double d; std::memcpy(&d, &u, 8);
                    float f = (float)d;
                    std::memcpy(&c.xmm[m.reg].u32[0], &f, 4);
                } else if (p66) {
                    AcXMM src{};
                    if (m.is_reg) src = c.xmm[m.rm]; else src.i = ldq(resolve_ea(m, i, total));
                    double d0, d1;
                    std::memcpy(&d0, &src.u64[0], 8);
                    std::memcpy(&d1, &src.u64[1], 8);
                    float f0 = (float)d0, f1 = (float)d1;
                    std::memcpy(&c.xmm[m.reg].u32[0], &f0, 4);
                    std::memcpy(&c.xmm[m.reg].u32[1], &f1, 4);
                    c.xmm[m.reg].u64[1] = 0;
                } else {
                    uint64_t raw = m.is_reg ? c.xmm[m.rm].u64[0] : l64(resolve_ea(m, i, total));
                    float f0, f1;
                    std::memcpy(&f0, &raw, 4);
                    std::memcpy(&f1, reinterpret_cast<const uint8_t*>(&raw) + 4, 4);
                    double d0 = (double)f0, d1 = (double)f1;
                    std::memcpy(&c.xmm[m.reg].u64[0], &d0, 8);
                    std::memcpy(&c.xmm[m.reg].u64[1], &d1, 8);
                }
            }
            return fin(total, 0);
        }
        if ((pf3 || pf2) && (op2 == 0x58 || op2 == 0x59 || op2 == 0x5C || op2 == 0x5D || op2 == 0x5E || op2 == 0x5F)) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                if (pf3) {
                    float a, b;
                    std::memcpy(&a, &c.xmm[m.reg].u32[0], 4);
                    uint32_t b_u = m.is_reg ? c.xmm[m.rm].u32[0] : l32(resolve_ea(m, i, total));
                    std::memcpy(&b, &b_u, 4);
                    float r = (op2 == 0x58) ? (a + b) : (op2 == 0x59) ? (a * b)
                            : (op2 == 0x5C) ? (a - b) : (op2 == 0x5D) ? (a < b ? a : b)
                            : (op2 == 0x5E) ? (a / b) : (a > b ? a : b);
                    std::memcpy(&c.xmm[m.reg].u32[0], &r, 4);
                } else {
                    double a, b;
                    std::memcpy(&a, &c.xmm[m.reg].u64[0], 8);
                    uint64_t b_u = m.is_reg ? c.xmm[m.rm].u64[0] : l64(resolve_ea(m, i, total));
                    std::memcpy(&b, &b_u, 8);
                    double r = (op2 == 0x58) ? (a + b) : (op2 == 0x59) ? (a * b)
                             : (op2 == 0x5C) ? (a - b) : (op2 == 0x5D) ? (a < b ? a : b)
                             : (op2 == 0x5E) ? (a / b) : (a > b ? a : b);
                    c.xmm[m.reg].u64[0] = 0;
                    std::memcpy(&c.xmm[m.reg].u64[0], &r, 8);
                }
            }
            return fin(total, 0);
        }
        // SSE2 integer move/convert/unpack/shuffle/shift cluster (postlift24)
        if (p66 && (op2 == 0x6E || op2 == 0x7E)) {
            int mw = (rex & 8) ? 8 : 4;
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            if (op2 == 0x7E && m.is_reg && reject_rsp_wr(m.rm, mw)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                if (op2 == 0x6E) {
                    uint64_t v = m.is_reg ? leaf_gpr_rd(c, m.rm, mw, has_rex)
                                          : leaf_mem_rd(resolve_ea(m, i, total), mw);
                    std::memset(&c.xmm[m.reg], 0, 16);
                    if (mw == 4) c.xmm[m.reg].u32[0] = (uint32_t)v;
                    else c.xmm[m.reg].u64[0] = v;
                } else {
                    uint64_t v = (mw == 4) ? (uint64_t)c.xmm[m.reg].u32[0] : c.xmm[m.reg].u64[0];
                    if (m.is_reg) leaf_gpr_wr(c, m.rm, v, mw, has_rex);
                    else leaf_mem_wr(resolve_ea(m, i, total), v, mw);
                }
            }
            return fin(total, 0);
        }
        if (pf3 && op2 == 0x7E) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                uint64_t v = m.is_reg ? c.xmm[m.rm].u64[0] : l64(resolve_ea(m, i, total));
                c.xmm[m.reg].u64[0] = v;
                c.xmm[m.reg].u64[1] = 0;
            }
            return fin(total, 0);
        }
        if (!pf2 && op2 == 0x5B) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                AcXMM src{};
                if (m.is_reg) src = c.xmm[m.rm]; else src.i = ldq(resolve_ea(m, i, total));
                for (int k = 0; k < 4; ++k) {
                    if (!pf3 && !p66) {
                        float f = (float)(int32_t)src.u32[k];
                        std::memcpy(&c.xmm[m.reg].u32[k], &f, 4);
                    } else {
                        float f; std::memcpy(&f, &src.u32[k], 4);
                        double dv = p66 ? std::nearbyint((double)f) : (double)f;
                        uint32_t r = (std::isnan(dv) || dv >= 2147483648.0 || dv < -2147483648.0)
                                   ? 0x80000000u : (uint32_t)(int32_t)dv;
                        c.xmm[m.reg].u32[k] = r;
                    }
                }
            }
            return fin(total, 0);
        }
        // postlift127: SSE2 double/int32 conversions (F3 cvtdq2pd, F2 cvtpd2dq, 66 cvttpd2dq).
        if ((pf3 || pf2 || p66) && op2 == 0xE6) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                AcXMM src{};
                if (m.is_reg) {
                    src = c.xmm[m.rm];
                } else if (pf3) {
                    src.u64[0] = l64(resolve_ea(m, i, total));
                } else {
                    src.i = ldq(resolve_ea(m, i, total));
                }
                if (pf3) {
                    for (int k = 0; k < 2; ++k) {
                        const double dv = (double)(int32_t)src.u32[k];
                        std::memcpy(&c.xmm[m.reg].u64[k], &dv, 8);
                    }
                } else {
                    for (int k = 0; k < 2; ++k) {
                        double dv;
                        std::memcpy(&dv, &src.u64[k], 8);
                        if (pf2) dv = std::nearbyint(dv);
                        const uint32_t r = (std::isnan(dv) || dv >= 2147483648.0 || dv < -2147483648.0)
                                         ? 0x80000000u : (uint32_t)(int32_t)dv;
                        c.xmm[m.reg].u32[k] = r;
                    }
                    c.xmm[m.reg].u64[1] = 0;
                }
            }
            return fin(total, 0);
        }
        // SSE2 pack cluster (postlift145: packsswb 63 / packuswb 67 / packssdw 6B)
        if (p66 && (op2 == 0x63 || op2 == 0x67 || op2 == 0x6B)) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                AcXMM dst = c.xmm[m.reg], src{}, out{};
                if (m.is_reg) src = c.xmm[m.rm]; else src.i = ldq(resolve_ea(m, i, total));
                if (op2 == 0x63) {
                    for (int k = 0; k < 8; ++k) {
                        int32_t v0 = (int16_t)dst.u16[k], v1 = (int16_t)src.u16[k];
                        out.u8[k]     = (uint8_t)(int8_t)(v0 < -128 ? -128 : v0 > 127 ? 127 : v0);
                        out.u8[k + 8] = (uint8_t)(int8_t)(v1 < -128 ? -128 : v1 > 127 ? 127 : v1);
                    }
                } else if (op2 == 0x67) {
                    for (int k = 0; k < 8; ++k) {
                        int32_t v0 = (int16_t)dst.u16[k], v1 = (int16_t)src.u16[k];
                        out.u8[k]     = (uint8_t)(v0 < 0 ? 0 : v0 > 255 ? 255 : v0);
                        out.u8[k + 8] = (uint8_t)(v1 < 0 ? 0 : v1 > 255 ? 255 : v1);
                    }
                } else {
                    for (int k = 0; k < 4; ++k) {
                        int32_t v0 = (int32_t)dst.u32[k], v1 = (int32_t)src.u32[k];
                        out.u16[k]     = (uint16_t)(int16_t)(v0 < -32768 ? -32768 : v0 > 32767 ? 32767 : v0);
                        out.u16[k + 4] = (uint16_t)(int16_t)(v1 < -32768 ? -32768 : v1 > 32767 ? 32767 : v1);
                    }
                }
                c.xmm[m.reg] = out;
            }
            return fin(total, 0);
        }
        // SSE2 integer bitwise / compare / add / sub cluster (postlift66)
        if (p66 && (op2 == 0xDB || op2 == 0xDF || op2 == 0xEB || op2 == 0xEF)) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                __m128i src = m.is_reg ? c.xmm[m.rm].i : ldq(resolve_ea(m, i, total));
                if (op2 == 0xDB)      c.xmm[m.reg].i = _mm_and_si128(c.xmm[m.reg].i, src);
                else if (op2 == 0xDF) c.xmm[m.reg].i = _mm_andnot_si128(c.xmm[m.reg].i, src);
                else if (op2 == 0xEB) c.xmm[m.reg].i = _mm_or_si128(c.xmm[m.reg].i, src);
                else                  c.xmm[m.reg].i = _mm_xor_si128(c.xmm[m.reg].i, src);
            }
            return fin(total, 0);
        }
        if (p66 && (op2 == 0x64 || op2 == 0x65 || op2 == 0x66 ||
                    op2 == 0x74 || op2 == 0x75 || op2 == 0x76)) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                AcXMM src{};
                if (m.is_reg) src = c.xmm[m.rm]; else src.i = ldq(resolve_ea(m, i, total));
                AcXMM dst = c.xmm[m.reg];
                const bool is_eq = (op2 >= 0x74);
                const int lane = (int)(op2 & 3u); // 0=b, 1=w, 2=d
                if (lane == 0) {
                    const auto* dp = reinterpret_cast<const int8_t*>(&dst);
                    const auto* sp = reinterpret_cast<const int8_t*>(&src);
                    auto* op = reinterpret_cast<uint8_t*>(&c.xmm[m.reg]);
                    for (int k = 0; k < 16; ++k) op[k] = (is_eq ? (dp[k] == sp[k]) : (dp[k] > sp[k])) ? 0xFFu : 0u;
                } else if (lane == 1) {
                    const auto* dp = reinterpret_cast<const int16_t*>(&dst);
                    const auto* sp = reinterpret_cast<const int16_t*>(&src);
                    auto* op = reinterpret_cast<uint16_t*>(&c.xmm[m.reg]);
                    for (int k = 0; k < 8; ++k) op[k] = (is_eq ? (dp[k] == sp[k]) : (dp[k] > sp[k])) ? 0xFFFFu : 0u;
                } else {
                    for (int k = 0; k < 4; ++k) {
                        int32_t d = (int32_t)dst.u32[k], s = (int32_t)src.u32[k];
                        c.xmm[m.reg].u32[k] = (is_eq ? (d == s) : (d > s)) ? 0xFFFFFFFFu : 0u;
                    }
                }
            }
            return fin(total, 0);
        }
        if (p66 && (op2 == 0xFC || op2 == 0xFD || op2 == 0xFE || op2 == 0xD4 ||
                    op2 == 0xF8 || op2 == 0xF9 || op2 == 0xFA || op2 == 0xFB)) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                AcXMM src{};
                if (m.is_reg) src = c.xmm[m.rm]; else src.i = ldq(resolve_ea(m, i, total));
                AcXMM dst = c.xmm[m.reg];
                const bool is_add = (op2 >= 0xFC || op2 == 0xD4);
                const int esz = (op2 == 0xFC || op2 == 0xF8) ? 1 :
                                (op2 == 0xFD || op2 == 0xF9) ? 2 :
                                (op2 == 0xFE || op2 == 0xFA) ? 4 : 8;
                if (esz == 1) {
                    const auto* dp = reinterpret_cast<const uint8_t*>(&dst);
                    const auto* sp = reinterpret_cast<const uint8_t*>(&src);
                    auto* op = reinterpret_cast<uint8_t*>(&c.xmm[m.reg]);
                    for (int k = 0; k < 16; ++k) op[k] = is_add ? (uint8_t)(dp[k] + sp[k]) : (uint8_t)(dp[k] - sp[k]);
                } else if (esz == 2) {
                    const auto* dp = reinterpret_cast<const uint16_t*>(&dst);
                    const auto* sp = reinterpret_cast<const uint16_t*>(&src);
                    auto* op = reinterpret_cast<uint16_t*>(&c.xmm[m.reg]);
                    for (int k = 0; k < 8; ++k) op[k] = is_add ? (uint16_t)(dp[k] + sp[k]) : (uint16_t)(dp[k] - sp[k]);
                } else if (esz == 4) {
                    for (int k = 0; k < 4; ++k) c.xmm[m.reg].u32[k] = is_add ? (dst.u32[k] + src.u32[k]) : (dst.u32[k] - src.u32[k]);
                } else {
                    for (int k = 0; k < 2; ++k) c.xmm[m.reg].u64[k] = is_add ? (dst.u64[k] + src.u64[k]) : (dst.u64[k] - src.u64[k]);
                }
            }
            return fin(total, 0);
        }
        // SSE1/SSE2 float unpack + movlps/movhlps/movhps/movlhps cluster (postlift65)
        if (!pf3 && !pf2 && (op2 == 0x14 || op2 == 0x15)) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                AcXMM src{};
                if (m.is_reg) src = c.xmm[m.rm]; else src.i = ldq(resolve_ea(m, i, total));
                AcXMM dst = c.xmm[m.reg];
                AcXMM out{};
                const bool hi = (op2 == 0x15);
                if (p66) {
                    const int idx = hi ? 1 : 0;
                    out.u64[0] = dst.u64[idx];
                    out.u64[1] = src.u64[idx];
                } else {
                    const int base = hi ? 2 : 0;
                    out.u32[0] = dst.u32[base];
                    out.u32[1] = src.u32[base];
                    out.u32[2] = dst.u32[base + 1];
                    out.u32[3] = src.u32[base + 1];
                }
                c.xmm[m.reg] = out;
            }
            return fin(total, 0);
        }
        if (!p66 && !pf3 && !pf2 && (op2 == 0x12 || op2 == 0x16)) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                if (op2 == 0x12) {
                    uint64_t v = m.is_reg ? c.xmm[m.rm].u64[1] : leaf_mem_rd(resolve_ea(m, i, total), 8);
                    c.xmm[m.reg].u64[0] = v;
                } else {
                    uint64_t v = m.is_reg ? c.xmm[m.rm].u64[0] : leaf_mem_rd(resolve_ea(m, i, total), 8);
                    c.xmm[m.reg].u64[1] = v;
                }
            }
            return fin(total, 0);
        }
        if (!p66 && !pf3 && !pf2 && (op2 == 0x13 || op2 == 0x17)) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m) || m.is_reg) return false;
            uint32_t total = i + m.len;
            if (commit) {
                uint64_t v = (op2 == 0x13) ? c.xmm[m.reg].u64[0] : c.xmm[m.reg].u64[1];
                leaf_mem_wr(resolve_ea(m, i, total), v, 8);
            }
            return fin(total, 0);
        }
        if (p66 && (op2 == 0x60 || op2 == 0x61 || op2 == 0x62 ||
                    op2 == 0x68 || op2 == 0x69 || op2 == 0x6A)) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                AcXMM src{};
                if (m.is_reg) src = c.xmm[m.rm]; else src.i = ldq(resolve_ea(m, i, total));
                AcXMM dst = c.xmm[m.reg];
                bool hi = (op2 >= 0x68);
                int esz = ((op2 & 3) == 0) ? 1 : ((op2 & 3) == 1) ? 2 : 4;
                int base = hi ? 8 : 0;
                uint8_t out[16]{};
                const uint8_t* dp = reinterpret_cast<const uint8_t*>(&dst);
                const uint8_t* sp = reinterpret_cast<const uint8_t*>(&src);
                int lanes = 8 / esz;
                for (int k = 0; k < lanes; ++k) {
                    std::memcpy(out + k * 2 * esz,       dp + base + k * esz, (size_t)esz);
                    std::memcpy(out + k * 2 * esz + esz, sp + base + k * esz, (size_t)esz);
                }
                std::memcpy(&c.xmm[m.reg], out, 16);
            }
            return fin(total, 0);
        }
        if (p66 && op2 == 0x70) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            if (avail - i - m.len < 1) return false;
            uint32_t total = i + m.len + 1;
            if (commit) {
                uint8_t imm = p[i + m.len];
                AcXMM src{};
                if (m.is_reg) src = c.xmm[m.rm]; else src.i = ldq(resolve_ea(m, i, total));
                AcXMM out{};
                for (int k = 0; k < 4; ++k) out.u32[k] = src.u32[(imm >> (k * 2)) & 3];
                c.xmm[m.reg] = out;
            }
            return fin(total, 1);
        }
        if (p66 && op2 == 0x72) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m) || !m.is_reg) return false;
            uint32_t sub = m.reg & 7;
            if (sub != 2 && sub != 4 && sub != 6) return false;
            if (avail - i - m.len < 1) return false;
            uint32_t total = i + m.len + 1;
            if (commit) {
                uint8_t sh = p[i + m.len];
                for (int k = 0; k < 4; ++k) {
                    uint32_t v = c.xmm[m.rm].u32[k];
                    if (sub == 6) c.xmm[m.rm].u32[k] = (sh >= 32) ? 0u : (v << sh);
                    else if (sub == 2) c.xmm[m.rm].u32[k] = (sh >= 32) ? 0u : (v >> sh);
                    else c.xmm[m.rm].u32[k] = (sh >= 32) ? (((int32_t)v < 0) ? 0xFFFFFFFFu : 0u)
                                                         : (uint32_t)((int32_t)v >> sh);
                }
            }
            return fin(total, 1);
        }
        if (p66 && (op2 == 0xD2 || op2 == 0xE2 || op2 == 0xF2)) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                AcXMM src{};
                if (m.is_reg) src = c.xmm[m.rm]; else src.i = ldq(resolve_ea(m, i, total));
                uint64_t sh = src.u64[0];
                for (int k = 0; k < 4; ++k) {
                    uint32_t v = c.xmm[m.reg].u32[k];
                    if (op2 == 0xF2) c.xmm[m.reg].u32[k] = (sh >= 32) ? 0u : (v << sh);
                    else if (op2 == 0xD2) c.xmm[m.reg].u32[k] = (sh >= 32) ? 0u : (v >> sh);
                    else c.xmm[m.reg].u32[k] = (sh >= 32) ? (((int32_t)v < 0) ? 0xFFFFFFFFu : 0u)
                                                         : (uint32_t)((int32_t)v >> sh);
                }
            }
            return fin(total, 0);
        }
        // postlift158: SSE2 packed saturated add/sub, byte/word min/max, and word shift-imm.
        if (p66 && (op2 == 0xDC || op2 == 0xDD || op2 == 0xD8 || op2 == 0xD9 ||
                    op2 == 0xDA || op2 == 0xDE || op2 == 0xEA || op2 == 0xEE)) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                AcXMM src{};
                if (m.is_reg) src = c.xmm[m.rm]; else src.i = ldq(resolve_ea(m, i, total));
                if (op2 == 0xDC || op2 == 0xD8 || op2 == 0xDA || op2 == 0xDE) {
                    uint8_t a[16], b[16], out[16];
                    std::memcpy(a, &c.xmm[m.reg], 16);
                    std::memcpy(b, &src, 16);
                    for (int k = 0; k < 16; ++k) {
                        if (op2 == 0xDC) out[k] = (uint8_t)((a[k] + b[k] > 255u) ? 255u : (a[k] + b[k]));
                        else if (op2 == 0xD8) out[k] = (a[k] > b[k]) ? (uint8_t)(a[k] - b[k]) : 0u;
                        else if (op2 == 0xDA) out[k] = (a[k] < b[k]) ? a[k] : b[k];
                        else out[k] = (a[k] > b[k]) ? a[k] : b[k];
                    }
                    std::memcpy(&c.xmm[m.reg], out, 16);
                } else {
                    uint16_t a[8], b[8], out[8];
                    std::memcpy(a, &c.xmm[m.reg], 16);
                    std::memcpy(b, &src, 16);
                    for (int k = 0; k < 8; ++k) {
                        if (op2 == 0xDD) out[k] = (uint16_t)(((uint32_t)a[k] + b[k] > 65535u) ? 65535u : ((uint32_t)a[k] + b[k]));
                        else if (op2 == 0xD9) out[k] = (a[k] > b[k]) ? (uint16_t)(a[k] - b[k]) : 0u;
                        else if (op2 == 0xEA) out[k] = ((int16_t)a[k] < (int16_t)b[k]) ? a[k] : b[k];
                        else out[k] = ((int16_t)a[k] > (int16_t)b[k]) ? a[k] : b[k];
                    }
                    std::memcpy(&c.xmm[m.reg], out, 16);
                }
            }
            return fin(total, 0);
        }
        if (p66 && op2 == 0x71) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m) || !m.is_reg) return false;
            uint32_t sub = m.reg & 7;
            if (sub != 2 && sub != 4 && sub != 6) return false;
            if (avail - i - m.len < 1) return false;
            uint32_t total = i + m.len + 1;
            if (commit) {
                uint8_t sh = p[i + m.len];
                uint16_t v[8];
                std::memcpy(v, &c.xmm[m.rm], 16);
                for (int k = 0; k < 8; ++k) {
                    if (sub == 6) v[k] = (sh >= 16) ? 0u : (uint16_t)(v[k] << sh);
                    else if (sub == 2) v[k] = (sh >= 16) ? 0u : (uint16_t)(v[k] >> sh);
                    else v[k] = (sh >= 16) ? (((int16_t)v[k] < 0) ? 0xFFFFu : 0u)
                                           : (uint16_t)((int16_t)v[k] >> sh);
                }
                std::memcpy(&c.xmm[m.rm], v, 16);
            }
            return fin(total, 1);
        }
    }
    return false;
}

// postlift150: recognize forward conditional tail-jumps from frameless NO_PDATA
// stubs into compiled/overridden function entries (< 64 KiB ahead, e.g.
// 0x015456C0 -> 0x0154CF30) so Pass 1 does not try to interpret the callee prologue.
static bool leaf_is_func_entry(uint32_t rva) {
    uint32_t lo = 0, hi = kFuncCount;
    while (lo < hi) {
        uint32_t mid = (lo + hi) >> 1;
        if (g_ac_function_table[mid].rva < rva) lo = mid + 1; else hi = mid;
    }
    if (lo < kFuncCount && g_ac_function_table[lo].rva == rva) return true;
    for (const auto& ov : kRvaOverrides) {
        if (ov.rva == rva) return true;
    }
    return false;
}

static bool leaf_dispatch(CPUContext& c, uint32_t start_rva, int& depth) {
    std::vector<uint32_t> work{start_rva};
    std::unordered_set<uint32_t> seen;
    uint32_t insn_count = 0;
    while (!work.empty()) {
        uint32_t cur = work.back();
        work.pop_back();
        while (true) {
            if (cur >= kSizeOfImage || cur - start_rva >= 65536u) return false;
            if (!seen.insert(cur).second) break;
            if (++insn_count > 16384u) return false;
            uint32_t len = 0, next_rva = 0, jcc_tgt = 0;
            bool is_term = false, has_jcc = false;
            uint64_t tail_target = 0;
            if (!leaf_step(c, cur, false, len, next_rva, is_term, has_jcc, jcc_tgt, tail_target)) {
                log_info("leaf-fail-p1", start_rva, cur);
                return false;
            }
            if (has_jcc) {
                if (jcc_tgt >= kSizeOfImage) return false;
                if (jcc_tgt - start_rva < 65536u &&
                    !(jcc_tgt != start_rva && leaf_is_func_entry(jcc_tgt))) {
                    work.push_back(jcc_tgt);
                }
            }
            if (is_term) break;
            cur = next_rva;
        }
    }
    uint32_t cur = start_rva;
    // Pass 2 executes linearly (no address dedup), so loops count every
    // iteration. Bulk zero-fill initializers (e.g. 0xA664F0 zeroes
    // 0x400*0x10*0x20 bytes) legitimately exceed 65k instructions; this one
    // needs ~190.5k steps for its three loops.
    for (int step = 0; step < (4 * 1024 * 1024); ++step) {
        uint32_t len = 0, next_rva = 0, jcc_tgt = 0;
        bool is_term = false, has_jcc = false;
        uint64_t tail_target = 0;
        if (!leaf_step(c, cur, true, len, next_rva, is_term, has_jcc, jcc_tgt, tail_target)) {
            log_info("leaf-fail-p2", start_rva, cur);
            return false;
        }
        if (has_jcc && next_rva == jcc_tgt &&
            ((next_rva - start_rva) >= 65536u ||
             (next_rva != start_rva && leaf_is_func_entry(next_rva)))) {
            ++depth;
            dispatch_direct(c, kImageBase + next_rva);
            --depth;
            return true;
        }
        if (is_term) {
            if (tail_target) {
                ++depth;
                dispatch_direct(c, tail_target);
                --depth;
            } else {
                c.rsp += 8;
            }
            return true;
        }
        cur = next_rva;
    }
    log_info("leaf-step-cap", start_rva, cur);
    return false;
}

// ---------------------------------------------------------------- thunk prologues
// Strict interpreter for the argument-setup prologues MSVC emits in front of
// tail-jump thunks that have no .pdata entry (e.g. 0x3243750:
// xor r8d,r8d; mov edx,0xfa0; jmp 0x3243F1C). Only the forms below are
// accepted and the sequence must end at an E9 / FF 25 tail jump; anything else
// fails the match so the caller still reports unknown-target. Validation runs
// before any register/flag write, so a partial match has no side effects.
static bool thunk_prologue_pass(CPUContext& c, uint64_t va, const uint8_t* p,
                                uint32_t avail, uint32_t& used, bool commit) {
    uint64_t* const dsts[16] = {&c.rax, &c.rcx, &c.rdx, &c.rbx,
                                &c.rsp, &c.rbp, &c.rsi, &c.rdi,
                                &c.r8,  &c.r9,  &c.r10, &c.r11,
                                &c.r12, &c.r13, &c.r14, &c.r15};
    uint32_t i = 0;
    int steps = 0;
    while (steps < 6 && avail - i >= 10) {
        const uint8_t* q = p + i;
        const uint8_t* r = q;
        uint8_t rex = 0;
        if (*r >= 0x40 && *r <= 0x4F) rex = *r++;
        if (r[0] == 0xE9 || r[0] == 0xFF) break;   // tail jump: caller handles it
        uint32_t len = 0;
        if ((r[0] == 0x31 || r[0] == 0x33) && (r[1] & 0xC0) == 0xC0) {
            // xor r,r — zero the register and set the resulting flags.
            uint32_t regf = ((r[1] >> 3) & 7) + ((rex & 4) ? 8u : 0u);
            uint32_t rmf  = (r[1] & 7) + ((rex & 1) ? 8u : 0u);
            if (regf != rmf) return false;
            if (commit) {
                *dsts[regf] = 0;
                c.flags.zf = 1; c.flags.sf = 0; c.flags.pf = 1;
                c.flags.cf = 0; c.flags.of = 0;
            }
            len = 2;
        } else if (r[0] >= 0xB8 && r[0] <= 0xBF) {
            // mov r32,imm32 / mov r64,imm64
            uint32_t regf = (r[0] - 0xB8) + ((rex & 1) ? 8u : 0u);
            if (rex & 8) {
                uint64_t v; std::memcpy(&v, r + 1, 8);
                if (commit) *dsts[regf] = v;
                len = 9;
            } else {
                uint32_t v; std::memcpy(&v, r + 1, 4);
                if (commit) *dsts[regf] = v;
                len = 5;
            }
        } else if (r[0] == 0xC7 && (r[1] & 0xC0) == 0xC0) {
            // mov r/m32,imm32 (rex.W: mov r64, sign-extended imm32)
            uint32_t regf = (r[1] & 7) + ((rex & 1) ? 8u : 0u);
            int32_t v; std::memcpy(&v, r + 2, 4);
            if (commit) *dsts[regf] = (rex & 8) ? (uint64_t)(int64_t)v : (uint64_t)(uint32_t)v;
            len = 6;
        } else if (rex & 8 && r[0] == 0x8D && (r[1] & 0xC7) == 0x05) {
            // lea r64,[rip+d]
            int32_t d; std::memcpy(&d, r + 2, 4);
            uint32_t regf = ((r[1] >> 3) & 7) + ((rex & 4) ? 8u : 0u);
            if (commit) *dsts[regf] = va + i + 7 + (uint64_t)(int64_t)d;
            len = 6;
        } else if (r[0] == 0x8B && (r[1] & 0xC7) == 0x05) {
            // mov r32/r64,[rip+d]
            int32_t d; std::memcpy(&d, r + 2, 4);
            uint32_t regf = ((r[1] >> 3) & 7) + ((rex & 4) ? 8u : 0u);
            uint32_t ilen = (uint32_t)(r - q) + 6;
            if (commit) {
                uint64_t addr = va + i + ilen + (uint64_t)(int64_t)d;
                *dsts[regf] = (rex & 8) ? l64(addr) : (uint64_t)l32(addr);
            }
            len = 6;
        } else if ((r[0] == 0x8B || r[0] == 0x89) && (r[1] & 0xC0) == 0xC0) {
            // mov r32,r/m32 or mov r/m32,r32 (rex.W: 64-bit)
            uint32_t regf = ((r[1] >> 3) & 7) + ((rex & 4) ? 8u : 0u);
            uint32_t rmf  = (r[1] & 7) + ((rex & 1) ? 8u : 0u);
            if (commit) {
                if (r[0] == 0x8B) *dsts[regf] = (rex & 8) ? *dsts[rmf] : (uint64_t)(uint32_t)*dsts[rmf];
                else              *dsts[rmf]  = (rex & 8) ? *dsts[regf] : (uint64_t)(uint32_t)*dsts[regf];
            }
            len = 2;
        } else {
            return false;
        }
        i += (uint32_t)(r - q) + len;
        ++steps;
    }
    if (!steps || avail - i < 7) return false;
    const uint8_t* q = p + i;
    if (q[0] == 0xE9) { used = i; return true; }
    const uint8_t* r = q;
    if (*r >= 0x40 && *r <= 0x4F) ++r;
    if (r[0] == 0xFF && r[1] == 0x25) { used = i; return true; }
    return false;
}

static bool thunk_prologue(CPUContext& c, uint64_t va, const uint8_t* p,
                           uint32_t avail, uint32_t& used) {
    if (!thunk_prologue_pass(c, va, p, avail, used, false)) return false;
    uint32_t again = 0;
    return thunk_prologue_pass(c, va, p, avail, again, true) && again == used;
}

static bool try_rva_override(CPUContext& c, uint32_t rva) {
    for (const auto& o : kRvaOverrides)
        if (o.rva == rva) { o.fn(c); return true; }
    return false;
}

static bool thunk_dispatch(CPUContext& c, uint32_t rva) {
    for (const auto& s : kRvaShims)
        if (s.rva == rva) { s.fn(c); return true; }

    if (!g_image || rva + 16 > kSizeOfImage) return false;

    static thread_local int depth = 0;
    if (depth >= 64) { log_info("thunk-depth", rva, (uint64_t)depth); return false; }

    const uint8_t* p = g_image + rva;
    // Argument-setup prologue in front of a tail-jump thunk (no .pdata entry).
    {
        uint32_t used = 0;
        if (thunk_prologue(c, kImageBase + rva, p, kSizeOfImage - rva, used)) {
            rva += used;
            p = g_image + rva;
        }
    }
    // E9 rel32 — tail jmp to another guest function/thunk.
    if (p[0] == 0xE9) {
        int32_t rel; std::memcpy(&rel, p + 1, 4);
        uint64_t target = kImageBase + rva + 5 + (uint64_t)(int64_t)rel;
        ++depth;
        dispatch_direct(c, target);
        --depth;
        return true;
    }
    // FF 25 rel32 (optionally REX-prefixed: 48 FF 25) — jmp [rip+d]:
    // IAT import tail call or through-image function pointer (CFG slots).
    {
        const uint8_t* q = p;
        if (*q >= 0x40 && *q <= 0x4F) ++q;   // skip REX if present
        if (q[0] == 0xFF && q[1] == 0x25) {
            int32_t d; std::memcpy(&d, q + 2, 4);
            uint32_t next_rva = rva + (uint32_t)(q - p) + 6;
            uint64_t ptr = l64(kImageBase + next_rva + (uint64_t)(int64_t)d);
            ++depth;
            dispatch_direct(c, ptr);
            --depth;
            return true;
        }
    }
    // 48 8D 05 rel32 + C3 — lea rax,[rip+d]; ret: return a data pointer.
    if (p[0] == 0x48 && p[1] == 0x8D && p[2] == 0x05 && p[7] == 0xC3) {
        int32_t d; std::memcpy(&d, p + 3, 4);
        c.rax = kImageBase + rva + 7 + (uint64_t)(int64_t)d;
        c.rsp += 8;
        return true;
    }
    // 8B 05 rel32 + C3 — mov eax,[rip+d]; ret: return a dword global.
    if (p[0] == 0x8B && p[1] == 0x05 && p[6] == 0xC3) {
        int32_t d; std::memcpy(&d, p + 2, 4);
        c.rax = l32(kImageBase + rva + 6 + (uint64_t)(int64_t)d);
        c.rsp += 8;
        return true;
    }
    // 83 25 rel32 00 + C3 — and dword [rip+d],0; ret: zero a dword global.
    if (p[0] == 0x83 && p[1] == 0x25 && p[7] == 0xC3 && p[6] == 0x00) {
        int32_t d; std::memcpy(&d, p + 2, 4);
        s32(kImageBase + rva + 7 + (uint64_t)(int64_t)d, 0);
        c.rsp += 8;
        return true;
    }
    return leaf_dispatch(c, rva, depth);
}

void ac_dispatch(CPUContext& c, uint64_t target) {
    CtxGuard guard(c);
    if (target >= kHostTrampBase && target < kHostTrampBase + (uint64_t)kHostTrampMax * 8ull) {
        uint32_t idx = (uint32_t)((target - kHostTrampBase) >> 3);
        void (*fn)(CPUContext&) = g_host_tramps[idx];
        if (!fn) unknown_target(c, target);
        fn(c);
        c.rsp += 8; // emulate guest callee ret
        return;
    }
    if (target >= kImportStubBase && target < kImportStubBase + (uint64_t)kImportCount * 8ull) {
        ac_import_dispatch(c, (uint32_t)((target - kImportStubBase) / 8ull));
        return;
    }
    uint64_t rva = target;
    if (target >= kImageBase && target - kImageBase < kSizeOfImage) rva = target - kImageBase;
    struct InittermAbiGuard {
        CPUContext& c;
        bool active;
        uint64_t slot, fn, rbx, rbp, rsi, rdi, rsp;
        InittermAbiGuard(CPUContext& ctx, uint64_t rva_val)
            : c(ctx), active(rva_val == 0x3474000ull && l64(ctx.rsp) == 0x327593Full),
              slot(ctx.rbx), fn(ctx.rax), rbx(ctx.rbx), rbp(ctx.rbp),
              rsi(ctx.rsi), rdi(ctx.rdi), rsp(ctx.rsp) {}
        ~InittermAbiGuard() {
            if (!active) return;
            if (c.rbx != rbx || c.rbp != rbp || c.rsi != rsi || c.rdi != rdi || c.rsp != rsp + 8) {
                log_info("initterm-abi", slot, fn);
                log_info("initterm-d1", rbx ^ c.rbx, rsi ^ c.rsi);
                log_info("initterm-d2", rdi ^ c.rdi, (rsp + 8) ^ c.rsp);
                log_info("initterm-vals", c.rsi, c.rdi);
                __builtin_trap();
            }
        }
    } init_abi(c, rva);
    struct CrashAnalyserAbiGuard {
        CPUContext& c;
        bool active;
        uint64_t rbx, rsi, rdi, r14, rbp, rsp, saved, outer;
        CrashAnalyserAbiGuard(CPUContext& ctx, uint64_t rva_val)
            : c(ctx), active(rva_val == 0x603AA0ull && l64(ctx.rsp) == 0x6013E3ull),
              rbx(ctx.rbx), rsi(ctx.rsi), rdi(ctx.rdi), r14(ctx.r14), rbp(ctx.rbp),
              rsp(ctx.rsp), saved(active ? l64(ctx.rsp + 8ull) : 0),
              outer(active ? l64(ctx.rbx + 8ull) : 0) {
            if (active) g_crash603a_rsp = rsp;
        }
        ~CrashAnalyserAbiGuard() {
            if (!active) return;
            g_crash603a_rsp = 0;
            log_info("abi603a-in", rbx, outer);
            log_info("abi603a-out", c.rbx, (rsp + 8ull) ^ c.rsp);
            log_info("abi603a-slot", saved, l64(rsp + 8ull));
            log_info("abi603a-nv1", rsi ^ c.rsi, rdi ^ c.rdi);
            log_info("abi603a-nv2", r14 ^ c.r14, rbp ^ c.rbp);
        }
    } crash_abi(c, rva);
    audit_603aa0_stack(c);
    guest_trace(rva, 0);
    struct AbiWatch {
        CPUContext& c;
        uint64_t rva, rsp, rbx, rdi;
        bool active;
        AbiWatch(CPUContext& ctx, uint64_t r)
            : c(ctx), rva(r), rsp(ctx.rsp), rbx(ctx.rbx), rdi(ctx.rdi),
              active(g_watch_after_8716 && r != 0x008983E0u && r != 0x00898430u) {}
        ~AbiWatch() {
            if (!active) return;
            if (c.rsp != rsp + 8ull || c.rbx != rbx || c.rdi != rdi) {
                if (g_watch_after_8716_n.fetch_add(1, std::memory_order_relaxed) < 24u) {
                    log_info("abi-bad", rva, (rsp + 8ull) - c.rsp);
                    log_info("abi-bad2", rbx ^ c.rbx, rdi ^ c.rdi);
                }
            }
        }
    } abi_watch(c, rva);
    if (rva < kSizeOfImage && try_rva_override(c, (uint32_t)rva)) return;
    uint32_t lo = 0, hi = kFuncCount;
    while (lo < hi) {
        uint32_t mid = (lo + hi) >> 1;
        if (g_ac_function_table[mid].rva < rva) lo = mid + 1; else hi = mid;
    }
    if (lo < kFuncCount && g_ac_function_table[lo].rva == rva) {
        c.rip = (uint64_t)rva;
        g_ac_function_table[lo].fn(c);
        return;
    }
    if (rva < kSizeOfImage && thunk_dispatch(c, (uint32_t)rva)) return;
    unknown_target(c, target);
}

void ac_import_dispatch(CPUContext& c, uint32_t idx) {
    if (idx >= kImportCount) unknown_target(c, kImportStubBase + (uint64_t)idx * 8ull);
    uint32_t p = g_import_trace_pos.fetch_add(1, std::memory_order_relaxed) % 12;
    g_import_trace[p] = { idx, 0 };
    kImportTable[idx](c);
    g_import_trace[p].ret = c.rax;   // capture the shim's return value
    // The emulated imported routine returns to its caller; consume the return
    // address the generated call site placed on the guest stack.
    c.rsp += 8;
}

void ac_eh_dispatch(CPUContext& c, uint32_t rva) {
    uint32_t lo = 0, hi = kEhCount;
    while (lo < hi) {
        uint32_t mid = (lo + hi) >> 1;
        if (kEhTable[mid].function_rva < rva) lo = mid + 1; else hi = mid;
    }
    if (lo < kEhCount && kEhTable[lo].function_rva == rva) {
        if (kEhTable[lo].in_image) { ac_dispatch(c, kEhTable[lo].handler_rva); return; }
        quarantine_trap(c, rva, "out-of-image-eh-handler");
    }
    quarantine_trap(c, rva, "missing-eh-handler");
}

void ac_throw(CPUContext& c, uint64_t obj, uint64_t type) {
    throw AcCxxThrow{obj, type};
}

// ------------------------------------------------------------- flags misc
void ac_pushfq(CPUContext& c) {
    uint64_t v = 0x202;
    if (c.flags.cf) v |= 1 << 0;
    if (c.flags.pf) v |= 1 << 2;
    if (c.flags.af) v |= 1 << 4;
    if (c.flags.zf) v |= 1 << 6;
    if (c.flags.sf) v |= 1 << 7;
    if (c.flags.intf) v |= 1 << 9;
    if (c.flags.df) v |= 1 << 10;
    if (c.flags.of) v |= 1 << 11;
    push64(c, v);
}
void ac_popfq(CPUContext& c) {
    uint64_t v = pop64(c);
    c.flags.cf = v & 1; c.flags.pf = (v >> 2) & 1; c.flags.af = (v >> 4) & 1;
    c.flags.zf = (v >> 6) & 1; c.flags.sf = (v >> 7) & 1; c.flags.intf = (v >> 9) & 1;
    c.flags.df = (v >> 10) & 1; c.flags.of = (v >> 11) & 1;
}
void ac_lahf(CPUContext& c) {
    c.ah = (uint8_t)((c.flags.sf << 7) | (c.flags.zf << 6) | (c.flags.af << 4) |
                     (c.flags.pf << 2) | 0x02 | (c.flags.cf << 0));
}
void ac_sahf(CPUContext& c) {
    uint8_t v = c.ah;
    c.flags.sf = (v >> 7) & 1; c.flags.zf = (v >> 6) & 1; c.flags.af = (v >> 4) & 1;
    c.flags.pf = (v >> 2) & 1; c.flags.cf = v & 1;
}
void ac_enter(CPUContext& c, uint16_t size, uint8_t level) {
    push64(c, c.rbp);
    uint64_t frame = c.rsp;
    if (level & 31) {
        for (unsigned i = 1; i < (level & 31); i++) { c.rbp -= 8; push64(c, l64(c.rbp)); }
        push64(c, frame);
    }
    c.rbp = frame;
    c.rsp -= size;
}

static uint64_t monotonic_ns() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
void ac_rdtsc(CPUContext& c) {
    static uint64_t base = monotonic_ns();
    uint64_t v = monotonic_ns() - base;
    c.rax = v & 0xffffffffu;
    c.rdx = v >> 32;
}
void ac_cpuid(CPUContext& c, uint32_t leaf, uint32_t subleaf) {
    uint32_t a = leaf, b = 0, d = 0, cx = 0;
    auto str = [](const char* s) { uint32_t v = 0; std::memcpy(&v, s, 4); return v; };
    switch (leaf) {
        case 0: a = 1; b = str("Genu"); d = str("ineI"); cx = str("ntel"); break;
        case 1: a = 0x000906EAu; b = 0x00100800u; cx = 0x7FFAFBBFu; d = 0xBFEBFBFFu; break;
        case 7: a = 0; b = 0; cx = 0x0; d = 0; if (subleaf == 0) { b = 0x00000200u; cx = 0x00000000u; } break;
        case 0x80000000u: a = 0x80000008u; break;
        case 0x80000001u: a = 0; b = 0; cx = 0x00000121u; d = 0x2C100800u; break;
        case 0x80000002u: b = str("ACOr"); d = str("igin"); cx = str("s   "); a = str("    "); break;
        case 0x80000003u: a = b = cx = d = 0; break;
        case 0x80000004u: a = b = cx = d = 0; break;
        default: break;
    }
    c.rax = a; c.rbx = b; c.rcx = cx; c.rdx = d;
}
void ac_xgetbv(CPUContext& c, uint32_t idx) {
    (void)idx; c.rax = 0x7; c.rdx = 0;
}

// ------------------------------------------------------------- strings
static inline int df_delta(CPUContext& c, int elem) { return c.flags.df ? -elem : elem; }
void rep_movs(CPUContext& c, int elem) {
    int d = df_delta(c, elem);
    while (c.rcx) {
        if (elem == 1) s8(c.rdi, l8(c.rsi));
        else if (elem == 2) s16(c.rdi, l16(c.rsi));
        else if (elem == 4) s32(c.rdi, l32(c.rsi));
        else s64(c.rdi, l64(c.rsi));
        c.rsi += d; c.rdi += d; c.rcx--;
    }
}
void rep_stos(CPUContext& c, int elem) {
    int d = df_delta(c, elem);
    while (c.rcx) {
        if (elem == 1) s8(c.rdi, c.al);
        else if (elem == 2) s16(c.rdi, c.ax);
        else if (elem == 4) s32(c.rdi, c.eax);
        else s64(c.rdi, c.rax);
        c.rdi += d; c.rcx--;
    }
}
void rep_scas(CPUContext& c, int elem, bool repe) {
    int d = df_delta(c, elem);
    while (c.rcx) {
        uint64_t a, b;
        if (elem == 1) { a = c.al; b = l8(c.rdi); }
        else if (elem == 2) { a = c.ax; b = l16(c.rdi); }
        else if (elem == 4) { a = c.eax; b = l32(c.rdi); }
        else { a = c.rax; b = l64(c.rdi); }
        subv(c, a, b, elem);
        c.rdi += d; c.rcx--;
        if (repe && !c.flags.zf) break;
        if (!repe && c.flags.zf) break;
    }
}
void rep_cmps(CPUContext& c, int elem, bool repe) {
    int d = df_delta(c, elem);
    while (c.rcx) {
        uint64_t a, b;
        if (elem == 1) { a = l8(c.rsi); b = l8(c.rdi); }
        else if (elem == 2) { a = l16(c.rsi); b = l16(c.rdi); }
        else if (elem == 4) { a = l32(c.rsi); b = l32(c.rdi); }
        else { a = l64(c.rsi); b = l64(c.rdi); }
        subv(c, a, b, elem);
        c.rsi += d; c.rdi += d; c.rcx--;
        if (repe && !c.flags.zf) break;
        if (!repe && c.flags.zf) break;
    }
}
void rep_ins(CPUContext& c, int elem) { (void)c; (void)elem; /* port I/O unsupported */ }
void rep_outs(CPUContext& c, int elem) { (void)c; (void)elem; }
void lods(CPUContext& c, int elem) {
    int d = df_delta(c, elem);
    if (elem == 1) c.al = l8(c.rsi); else if (elem == 2) c.ax = l16(c.rsi);
    else if (elem == 4) c.eax = l32(c.rsi); else c.rax = l64(c.rsi);
    c.rsi += d;
}
void stos(CPUContext& c, int elem) {
    int d = df_delta(c, elem);
    if (elem == 1) s8(c.rdi, c.al); else if (elem == 2) s16(c.rdi, c.ax);
    else if (elem == 4) s32(c.rdi, c.eax); else s64(c.rdi, c.rax);
    c.rdi += d;
}
void scas(CPUContext& c, int elem) {
    uint64_t a = elem == 1 ? c.al : elem == 2 ? c.ax : elem == 4 ? c.eax : c.rax;
    uint64_t b = elem == 1 ? l8(c.rdi) : elem == 2 ? l16(c.rdi) : elem == 4 ? l32(c.rdi) : l64(c.rdi);
    subv(c, a, b, elem); c.rdi += df_delta(c, elem);
}
void cmps(CPUContext& c, int elem) {
    uint64_t a = elem == 1 ? l8(c.rsi) : elem == 2 ? l16(c.rsi) : elem == 4 ? l32(c.rsi) : l64(c.rsi);
    uint64_t b = elem == 1 ? l8(c.rdi) : elem == 2 ? l16(c.rdi) : elem == 4 ? l32(c.rdi) : l64(c.rdi);
    subv(c, a, b, elem); c.rsi += df_delta(c, elem); c.rdi += df_delta(c, elem);
}
void ins(CPUContext& c, int elem) { (void)c; (void)elem; }
void outs(CPUContext& c, int elem) { (void)c; (void)elem; }

// ------------------------------------------------------------- x87
void fpu_init(CPUContext& c) {
    for (int i = 0; i < 8; i++) c.st[i] = (AcQuad)0.0;
    c.st_top = 0;
    c.fcw = 0x037f;
}
void fpu_push(CPUContext& c, AcQuad v) {
    c.st_top = (c.st_top - 1) & 7;
    c.st[c.st_top] = v;
}
AcQuad fpu_pop(CPUContext& c) {
    AcQuad v = c.st[c.st_top];
    c.st_top = (c.st_top + 1) & 7;
    return v;
}
void fpu_compare(CPUContext& c, AcQuad a, AcQuad b) {
    uint16_t sw = 0;
    if (a != a || b != b) sw = 0x45;
    else if (a > b) sw = 0x00;
    else if (a < b) sw = 0x01;
    else sw = 0x40;
    c.flags.cf = sw & 1;
    c.flags.pf = (sw >> 2) & 1;
    c.flags.zf = (sw >> 6) & 1;
}

// ------------------------------------------------------------- misc
void ac_trace_call(CPUContext& c, uint32_t rva) { (void)c; (void)rva; }
void cmpxchg16b(CPUContext& c, uint64_t addr) {
    struct U128 { uint64_t lo, hi; };
    U128* p = (U128*)xlate(addr);
    U128 expected{c.rax, c.rdx};
    U128 desired{c.rbx, c.rcx};
    bool ok = __atomic_compare_exchange((U128*)p, &expected, &desired, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    if (ok) c.flags.zf = 1;
    else { c.rax = expected.lo; c.rdx = expected.hi; c.flags.zf = 0; }
}

} // namespace ac

// Link-time entry override for the .pdata-split function 0x64BCB0. Its only
// caller, sub_0063C7C0, uses a direct intra-TU call, so dispatch overrides
// cannot see it. runtime.cpp.o precedes the generated objects on the link
// line, and -Wl,--allow-multiple-definition keeps the first definition of
// _Z12sub_0064BCB0RN2ac10CPUContextE, so the CALL26 relocation at the call
// site resolves here instead of to the truncated lifted body.
void sub_0000B2D0(CPUContext& c) { ac::override_0000B2D0(c); }
void sub_0000B330(CPUContext& c) { ac::override_0000B330(c); }
void sub_0000CE90(CPUContext& c) { ac::override_0000CE90(c); }
void sub_00250E70(CPUContext& c) { ac::override_00250E70(c); }
void sub_005CF960(CPUContext& c) { ac::override_005CF960(c); }
void sub_005CD7E0(CPUContext& c) { ac::override_005CD7E0(c); }
void sub_005CD8C6(CPUContext& c) { ac::override_005CD8C6(c); }
void sub_005D2B10(CPUContext& c) { ac::override_005D2B10(c); }
void sub_005D4680(CPUContext& c) { ac::override_005D4680(c); }
void sub_005D5230(CPUContext& c) { ac::override_005D5230(c); }
void sub_005D52C0(CPUContext& c) { ac::override_005D52C0(c); }
void sub_005D5540(CPUContext& c) { ac::override_005D5540(c); }
void sub_005D8B80(CPUContext& c) { ac::override_005D8B80(c); }
void sub_005DFA30(CPUContext& c) { ac::override_005DFA30(c); }
void sub_005DFA8E(CPUContext& c) { ac::ov5df_A8E(c); }
void sub_005DFAC7(CPUContext& c) { ac::ov5df_AC7(c); }
void sub_0064BCB0(CPUContext& c) { ac::override_0064BCB0(c); }
void sub_005D4540(CPUContext& c) { ac::override_005D4540(c); }
void sub_005D5B00(CPUContext& c) { ac::override_005D5B00(c); }
void sub_005D79B0(CPUContext& c) { ac::override_005D79B0(c); }
void sub_005D457C(CPUContext& c) { ac::ov5d_457C(c); }
void sub_005D45A2(CPUContext& c) { ac::ov5d_45A2(c); }
void sub_00A88BA0(CPUContext& c) { ac::override_00A88BA0(c); }
void sub_00805570(CPUContext& c) { ac::override_00805570(c); }
void sub_008A4D20(CPUContext& c) { ac::override_008A4D20(c); }
void sub_00850CB0(CPUContext& c) { ac::override_00850CB0(c); }
void sub_00874B70(CPUContext& c) { ac::override_00874B70(c); }
void sub_00875BF0(CPUContext& c) { ac::override_00875BF0(c); }
void sub_0088F430(CPUContext& c) { ac::override_0088F430(c); }
void sub_008A4970(CPUContext& c) { ac::override_008A4970(c); }
void sub_00866350(CPUContext& c) { ac::override_00866350(c); }
void sub_00898E00(CPUContext& c) { ac::override_00898E00(c); }
void sub_01366290(CPUContext& c) { ac::override_01366290(c); }
void sub_01480E80(CPUContext& c) { ac::override_01480E80(c); }
void sub_01480D30(CPUContext& c) { ac::override_01480D30(c); }
void sub_00866800(CPUContext& c) { ac::override_00866800(c); }
void sub_01470FA0(CPUContext& c) { ac::override_01470FA0(c); }
void sub_0147BCF0(CPUContext& c) { ac::override_0147BCF0(c); }
void sub_015203D0(CPUContext& c) { ac::override_015203D0(c); }
void sub_01478420(CPUContext& c) { ac::override_01478420(c); }
void sub_01478760(CPUContext& c) { ac::override_01478760(c); }
void sub_02BF2AA0(CPUContext& c) { ac::override_02BF2AA0(c); }
void sub_02BFBE80(CPUContext& c) { ac::override_02BFBE80(c); }
void sub_02BFCCA0(CPUContext& c) { ac::override_02BFCCA0(c); }
void sub_02C00290(CPUContext& c) { ac::override_02C00290(c); }
void sub_02C01010(CPUContext& c) { ac::override_02C01010(c); }
void sub_02C01810(CPUContext& c) { ac::override_02C01810(c); }
void sub_02C04570(CPUContext& c) { ac::override_02C04570(c); }
void sub_02C04600(CPUContext& c) { ac::override_02C04600(c); }
void sub_02E1CC50(CPUContext& c) { ac::override_02E1CC50(c); }
void sub_0060BC70(CPUContext& c) { ac::override_0060BC70(c); }
void sub_0060C080(CPUContext& c) { ac::override_0060C080(c); }
void sub_0060E630(CPUContext& c) { ac::override_0060E630(c); }
void sub_0060E8E0(CPUContext& c) { ac::override_0060E8E0(c); }
void sub_0060EAA0(CPUContext& c) { ac::override_0060EAA0(c); }
void sub_0060F460(CPUContext& c) { ac::override_0060F460(c); }
void sub_0060FB80(CPUContext& c) { ac::override_0060FB80(c); }
void sub_00610420(CPUContext& c) { ac::override_00610420(c); }
void sub_006104C0(CPUContext& c) { ac::override_006104C0(c); }
void sub_00610950(CPUContext& c) { ac::override_00610950(c); }
void sub_00615780(CPUContext& c) { ac::override_00615780(c); }
void sub_00600430(CPUContext& c) { ac::override_00600430(c); }
void sub_0060ACB0(CPUContext& c) { ac::override_0060ACB0(c); }
void sub_0060AF40(CPUContext& c) { ac::override_0060AF40(c); }
void sub_00605550(CPUContext& c) { ac::override_00605550(c); }
void sub_00617BF0(CPUContext& c) { ac::override_00617BF0(c); }
void sub_00617C1B(CPUContext& c) { ac::override_00617C1B(c); }
void sub_0061A670(CPUContext& c) { ac::override_0061A670(c); }
void sub_0061B3C0(CPUContext& c) { ac::override_0061B3C0(c); }
void sub_0061DDA0(CPUContext& c) { ac::override_0061DDA0(c); }
void sub_0061DFC0(CPUContext& c) { ac::override_0061DFC0(c); }
void sub_0061E4E0(CPUContext& c) { ac::override_0061E4E0(c); }
void sub_0061F740(CPUContext& c) { ac::override_0061F740(c); }
void sub_0061E890(CPUContext& c) { ac::override_0061E890(c); }
void sub_0061EBB0(CPUContext& c) { ac::override_0061EBB0(c); }
void sub_00620500(CPUContext& c) { ac::override_00620500(c); }
void sub_00628860(CPUContext& c) { ac::override_00628860(c); }
void sub_00628910(CPUContext& c) { ac::override_00628910(c); }
void sub_006289C0(CPUContext& c) { ac::override_006289C0(c); }
void sub_00628A70(CPUContext& c) { ac::override_00628A70(c); }
void sub_0062A290(CPUContext& c) { ac::override_0062A290(c); }
void sub_0062C110(CPUContext& c) { ac::override_0062C110(c); }
void sub_0062EA70(CPUContext& c) { ac::override_0062EA70(c); }
void sub_0062C350(CPUContext& c) { ac::override_0062C350(c); }
void sub_006305B0(CPUContext& c) { ac::override_006305B0(c); }
void sub_0062E5F0(CPUContext& c) { ac::override_0062E5F0(c); }
void sub_0062FFD0(CPUContext& c) { ac::override_0062FFD0(c); }
void sub_006305F8(CPUContext& c) { ac::override_006305F8(c); }
void sub_00633F10(CPUContext& c) { ac::override_00633F10(c); }
void sub_00638480(CPUContext& c) { ac::override_00638480(c); }
void sub_006388B0(CPUContext& c) { ac::override_006388B0(c); }
void sub_00638FC0(CPUContext& c) { ac::override_00638FC0(c); }
void sub_006392B0(CPUContext& c) { ac::override_006392B0(c); }
void sub_005E3140(CPUContext& c) { ac::override_005E3140(c); }
void sub_005E3270(CPUContext& c) { ac::override_005E3270(c); }
void sub_005F79A0(CPUContext& c) { ac::override_005F79A0(c); }
void sub_005FBDF0(CPUContext& c) { ac::override_005FBDF0(c); }
void sub_00603090(CPUContext& c) { ac::override_00603090(c); }
void sub_00603140(CPUContext& c) { ac::override_00603140(c); }
void sub_005FDFD0(CPUContext& c) { ac::override_005FDFD0(c); }
void sub_005F9450(CPUContext& c) { ac::override_005F9450(c); }
void sub_005F9540(CPUContext& c) { ac::override_005F9540(c); }
void sub_005FC6F0(CPUContext& c) { ac::override_005FC6F0(c); }
void sub_005FFD50(CPUContext& c) { ac::override_005FFD50(c); }
void sub_00600D30(CPUContext& c) { ac::override_00600D30(c); }
void sub_00600FD0(CPUContext& c) { ac::override_00600FD0(c); }
void sub_00601940(CPUContext& c) { ac::override_00601940(c); }
void sub_00601F30(CPUContext& c) { ac::override_00601F30(c); }
void sub_00602D30(CPUContext& c) { ac::override_00602D30(c); }
void sub_005FA6A0(CPUContext& c) { ac::override_005FA6A0(c); }
void sub_00608220(CPUContext& c) { ac::override_00608220(c); }
void sub_0060A9F0(CPUContext& c) { ac::override_0060A9F0(c); }
void sub_0060B550(CPUContext& c) { ac::override_0060B550(c); }
void sub_0064FE30(CPUContext& c) { ac::override_0064FE30(c); }
void sub_00672290(CPUContext& c) { ac::override_00672290(c); }
void sub_007F8870(CPUContext& c) { ac::override_007F8870(c); }
void sub_007FE910(CPUContext& c) { ac::override_007FE910(c); }
void sub_007FF8E0(CPUContext& c) { ac::override_007FF8E0(c); }
void sub_008992D0(CPUContext& c) { ac::override_008992D0(c); }
void sub_0089FB70(CPUContext& c) { ac::override_0089FB70(c); }
void sub_0089D620(CPUContext& c) { ac::override_0089D620(c); }
void sub_0080BC10(CPUContext& c) { ac::override_0080BC10(c); }
void sub_00812EA0(CPUContext& c) { ac::override_00812EA0(c); }
void sub_00817290(CPUContext& c) { ac::override_00817290(c); }
void sub_007700F0(CPUContext& c) { ac::override_007700F0(c); }
void sub_00770B10(CPUContext& c) { ac::override_00770B10(c); }
void sub_00771810(CPUContext& c) { ac::override_00771810(c); }
void sub_008371B0(CPUContext& c) { ac::override_008371B0(c); }
void sub_00838800(CPUContext& c) { ac::override_00838800(c); }
void sub_0083B930(CPUContext& c) { ac::override_0083B930(c); }
void sub_00849940(CPUContext& c) { ac::override_00849940(c); }
void sub_00849E20(CPUContext& c) { ac::override_00849E20(c); }
void sub_00851700(CPUContext& c) { ac::override_00851700(c); }
void sub_008550F0(CPUContext& c) { ac::override_008550F0(c); }
void sub_0086C620(CPUContext& c) { ac::override_0086C620(c); }
void sub_008716B0(CPUContext& c) { ac::override_008716B0(c); }
void sub_00875280(CPUContext& c) { ac::override_00875280(c); }
void sub_008513E0(CPUContext& c) { ac::override_008513E0(c); }
void sub_00876F60(CPUContext& c) { ac::override_00876F60(c); }
void sub_0087BC60(CPUContext& c) { ac::override_0087BC60(c); }
void sub_0088F810(CPUContext& c) { ac::override_0088F810(c); }
void sub_008A6290(CPUContext& c) { ac::override_008A6290(c); }
void sub_008A6390(CPUContext& c) { ac::override_008A6390(c); }
void sub_01686370(CPUContext& c) { ac::override_01686370(c); }
void sub_013AB490(CPUContext& c) { ac::override_013AB490(c); }
void sub_007FC820(CPUContext& c) { ac::override_007FC820(c); }
void sub_0080C040(CPUContext& c) { ac::override_0080C040(c); }
void sub_0080C130(CPUContext& c) { ac::override_0080C130(c); }
void sub_0080D6F0(CPUContext& c) { ac::override_0080D6F0(c); }
void sub_00812FF0(CPUContext& c) { ac::override_00812FF0(c); }
void sub_007F87B0(CPUContext& c) { ac::override_007F87B0(c); }
void sub_00812770(CPUContext& c) { ac::override_00812770(c); }
void sub_007FF420(CPUContext& c) { ac::override_007FF420(c); }
void sub_00AAC410(CPUContext& c) { ac::override_00AAC410(c); }
void sub_00AAEE10(CPUContext& c) { ac::override_00AAEE10(c); }
void sub_016544A0(CPUContext& c) { ac::override_016544A0(c); }
void sub_00F5BB50(CPUContext& c) { ac::override_00F5BB50(c); }
void sub_00EBC7A0(CPUContext& c) { ac::override_00EBC7A0(c); }
void sub_0127EE40(CPUContext& c) { ac::override_0127EE40(c); }
void sub_00D8D570(CPUContext& c) { ac::override_00D8D570(c); }
void sub_00D72860(CPUContext& c) { ac::override_00D72860(c); }
void sub_00D96990(CPUContext& c) { ac::override_00D96990(c); }
void sub_00D9AA00(CPUContext& c) { ac::override_00D9AA00(c); }
void sub_00D9AD80(CPUContext& c) { ac::override_00D9AD80(c); }
void sub_00D7F470(CPUContext& c) { ac::override_00D7F470(c); }
void sub_00D73BD0(CPUContext& c) { ac::override_00D73BD0(c); }
void sub_00D8D7B0(CPUContext& c) { ac::override_00D8D7B0(c); }
void sub_00D8B3D0(CPUContext& c) { ac::override_00D8B3D0(c); }
void sub_00D8A2E0(CPUContext& c) { ac::override_00D8A2E0(c); }
void sub_00D8A410(CPUContext& c) { ac::override_00D8A410(c); }
void sub_00D8A540(CPUContext& c) { ac::override_00D8A540(c); }
void sub_00D8A670(CPUContext& c) { ac::override_00D8A670(c); }
void sub_00D8A7A0(CPUContext& c) { ac::override_00D8A7A0(c); }
void sub_00D8AA20(CPUContext& c) { ac::override_00D8AA20(c); }
void sub_00D88040(CPUContext& c) { ac::override_00D88040(c); }
void sub_0064D190(CPUContext& c) { ac::override_0064D190(c); }
void sub_0066FF10(CPUContext& c) { ac::override_0066FF10(c); }
void sub_00645E00(CPUContext& c) { ac::override_00645E00(c); }
void sub_00749CB0(CPUContext& c) { ac::override_00749CB0(c); }
void sub_00645880(CPUContext& c) { ac::override_00645880(c); }
void sub_00661910(CPUContext& c) { ac::override_00661910(c); }
void sub_00661939(CPUContext& c) { ac::override_00661939(c); }
void sub_0066F7B0(CPUContext& c) { ac::override_0066F7B0(c); }
void sub_00645730(CPUContext& c) { ac::override_00645730(c); }
void sub_0064E020(CPUContext& c) { ac::override_0064E020(c); }
void sub_0064E0E0(CPUContext& c) { ac::override_0064E0E0(c); }
void sub_0064E910(CPUContext& c) { ac::override_0064E910(c); }
void sub_0064EA40(CPUContext& c) { ac::override_0064EA40(c); }
void sub_0064ED70(CPUContext& c) { ac::override_0064ED70(c); }
void sub_0064EFE0(CPUContext& c) { ac::override_0064EFE0(c); }
void sub_0063F1F0(CPUContext& c) { ac::override_0063F1F0(c); }
void sub_0064ADA0(CPUContext& c) { ac::override_0064ADA0(c); }
void sub_00646540(CPUContext& c) { ac::override_00646540(c); }
void sub_006468E0(CPUContext& c) { ac::override_006468E0(c); }
void sub_00646050(CPUContext& c) { ac::override_00646050(c); }
void sub_0065D680(CPUContext& c) { ac::override_0065D680(c); }
void sub_005D8D80(CPUContext& c) { ac::override_005D8D80(c); }
void sub_00D857B0(CPUContext& c) { ac::override_00D857B0(c); }
void sub_00D85BC0(CPUContext& c) { ac::override_00D85BC0(c); }
void sub_00D85FA0(CPUContext& c) { ac::override_00D85FA0(c); }
void sub_00D86350(CPUContext& c) { ac::override_00D86350(c); }
void sub_00D89310(CPUContext& c) { ac::override_00D89310(c); }
void sub_00D893D0(CPUContext& c) { ac::override_00D893D0(c); }
void sub_00D89490(CPUContext& c) { ac::override_00D89490(c); }
void sub_00D754F0(CPUContext& c) { ac::override_00D754F0(c); }
void sub_00D756D0(CPUContext& c) { ac::override_00D756D0(c); }
void sub_00637AD0(CPUContext& c) { ac::override_00637AD0(c); }
void sub_0152AC30(CPUContext& c) { ac::override_0152AC30(c); }
void sub_00672EA0(CPUContext& c) { ac::override_00672EA0(c); }
void sub_00667C70(CPUContext& c) { ac::override_00667C70(c); }
void sub_00659C10(CPUContext& c) { ac::override_00659C10(c); }
void sub_00645C80(CPUContext& c) { ac::override_00645C80(c); }
void sub_00655820(CPUContext& c) { ac::override_00655820(c); }
void sub_005D3DB0(CPUContext& c) { ac::override_005D3DB0(c); }
void sub_00658C80(CPUContext& c) { ac::override_00658C80(c); }
void sub_0066FC80(CPUContext& c) { ac::override_0066FC80(c); }
void sub_00644C10(CPUContext& c) { ac::override_00644C10(c); }
void sub_00647310(CPUContext& c) { ac::override_00647310(c); }
void sub_0064AC40(CPUContext& c) { ac::override_0064AC40(c); }
void sub_00642DE0(CPUContext& c) { ac::override_00642DE0(c); }
void sub_00643050(CPUContext& c) { ac::override_00643050(c); }
void sub_00642FE0(CPUContext& c) { ac::override_00642FE0(c); }
void sub_006432A0(CPUContext& c) { ac::override_006432A0(c); }
void sub_0064B170(CPUContext& c) { ac::override_0064B170(c); }
void sub_0063CAB0(CPUContext& c) { ac::override_0063CAB0(c); }
void sub_0063CB50(CPUContext& c) { ac::override_0063CB50(c); }
void sub_0064B760(CPUContext& c) { ac::override_0064B760(c); }
void sub_0064B7E0(CPUContext& c) { ac::override_0064B7E0(c); }
void sub_00641960(CPUContext& c) { ac::override_00641960(c); }
void sub_0063D7C0(CPUContext& c) { ac::override_0063D7C0(c); }
void sub_0063D8E0(CPUContext& c) { ac::override_0063D8E0(c); }
void sub_02E1B3A0(CPUContext& c) { ac::override_02E1B3A0(c); }
void sub_00F2E7C0(CPUContext& c) { ac::override_00F2E7C0(c); }
void sub_02D82A90(CPUContext& c) { ac::override_02D82A90(c); }
void sub_02D789F0(CPUContext& c) { ac::override_02D789F0(c); }
void sub_02E1C1D0(CPUContext& c) { ac::override_02E1C1D0(c); }
void sub_02DB42D0(CPUContext& c) { ac::override_02DB42D0(c); }
void sub_02F83430(CPUContext& c) { ac::override_02F83430(c); }
void sub_0300DC20(CPUContext& c) { ac::override_0300DC20(c); }
void sub_03011A40(CPUContext& c) { ac::override_03011A40(c); }
void sub_034572C0(CPUContext& c) { ac::override_034572C0(c); }
void sub_02F833B0(CPUContext& c) { ac::override_02F833B0(c); }
void sub_0300DBA0(CPUContext& c) { ac::override_0300DBA0(c); }
void sub_030119C0(CPUContext& c) { ac::override_030119C0(c); }
void sub_03457240(CPUContext& c) { ac::override_03457240(c); }
void sub_00F66460(CPUContext& c) { ac::override_00F66460(c); }
void sub_02D78820(CPUContext& c) { ac::override_02D78820(c); }
void sub_02DCD2B0(CPUContext& c) { ac::override_02DCD2B0(c); }
void sub_02DD01C0(CPUContext& c) { ac::override_02DD01C0(c); }
void sub_02DF58B0(CPUContext& c) { ac::override_02DF58B0(c); }
void sub_02E10F70(CPUContext& c) { ac::override_02E10F70(c); }
void sub_02E188B0(CPUContext& c) { ac::override_02E188B0(c); }
void sub_02E1CE40(CPUContext& c) { ac::override_02E1CE40(c); }
void sub_02E35730(CPUContext& c) { ac::override_02E35730(c); }
void sub_02E64A10(CPUContext& c) { ac::override_02E64A10(c); }
void sub_00F66440(CPUContext& c) { ac::override_00F66440(c); }
void sub_02D78700(CPUContext& c) { ac::override_02D78700(c); }
void sub_02DCD230(CPUContext& c) { ac::override_02DCD230(c); }
void sub_02DD00A0(CPUContext& c) { ac::override_02DD00A0(c); }
void sub_02DF5830(CPUContext& c) { ac::override_02DF5830(c); }
void sub_02E10EF0(CPUContext& c) { ac::override_02E10EF0(c); }
void sub_02E18830(CPUContext& c) { ac::override_02E18830(c); }
void sub_02E1CD80(CPUContext& c) { ac::override_02E1CD80(c); }
void sub_02E35400(CPUContext& c) { ac::override_02E35400(c); }
void sub_02E64990(CPUContext& c) { ac::override_02E64990(c); }
void sub_02F93150(CPUContext& c) { ac::override_02F93150(c); }
void sub_02DF7DE0(CPUContext& c) { ac::override_02DF7DE0(c); }
void sub_02E1C0D0(CPUContext& c) { ac::override_02E1C0D0(c); }
void sub_02E1C150(CPUContext& c) { ac::override_02E1C150(c); }
void sub_02DA9FF0(CPUContext& c) { ac::override_02DA9FF0(c); }
void sub_02DF7750(CPUContext& c) { ac::override_02DF7750(c); }
void sub_02DF79A0(CPUContext& c) { ac::override_02DF79A0(c); }
void sub_02DF7810(CPUContext& c) { ac::override_02DF7810(c); }
void sub_02DF78A0(CPUContext& c) { ac::override_02DF78A0(c); }
void sub_02DE50C0(CPUContext& c) { ac::override_02DE50C0(c); }
void sub_02E447C0(CPUContext& c) { ac::override_02E447C0(c); }
void sub_02E44740(CPUContext& c) { ac::override_02E44740(c); }
void sub_02E11EF0(CPUContext& c) { ac::override_02E11EF0(c); }
void sub_02E109F0(CPUContext& c) { ac::override_02E109F0(c); }
void sub_02DCE7D0(CPUContext& c) { ac::override_02DCE7D0(c); }
void sub_02DCC890(CPUContext& c) { ac::override_02DCC890(c); }
void sub_02E108F0(CPUContext& c) { ac::override_02E108F0(c); }
void sub_02DE53B0(CPUContext& c) { ac::override_02DE53B0(c); }
void sub_02E6B220(CPUContext& c) { ac::override_02E6B220(c); }
void sub_02DD05A0(CPUContext& c) { ac::override_02DD05A0(c); }
void sub_02DCFFC0(CPUContext& c) { ac::override_02DCFFC0(c); }
void sub_02D73B90(CPUContext& c) { ac::override_02D73B90(c); }
void sub_02DE8640(CPUContext& c) { ac::override_02DE8640(c); }
void sub_02D73810(CPUContext& c) { ac::override_02D73810(c); }
void sub_02E13570(CPUContext& c) { ac::override_02E13570(c); }
void sub_02E0FD10(CPUContext& c) { ac::override_02E0FD10(c); }
void sub_02DE3320(CPUContext& c) { ac::override_02DE3320(c); }
void sub_03268100(CPUContext& c) { ac::override_03268100(c); }
void sub_03268218(CPUContext& c) { ac::override_03268218(c); }
void sub_033824F0(CPUContext& c) { ac::override_033824F0(c); }
void sub_031DDABA(CPUContext& c) { ac::override_031DDABA(c); }
void sub_010C6560(CPUContext& c) { ac::override_010C6560(c); }
void sub_02E32A70(CPUContext& c) { ac::override_02E32A70(c); }
void sub_0064A9F0(CPUContext& c) { ac::override_0064A9F0(c); }
void sub_00642480(CPUContext& c) { ac::override_00642480(c); }
void sub_00649EE0(CPUContext& c) { ac::override_00649EE0(c); }
void sub_0063F300(CPUContext& c) { ac::override_0063F300(c); }
void sub_00644830(CPUContext& c) { ac::override_00644830(c); }
void sub_00649F90(CPUContext& c) { ac::override_00649F90(c); }
void sub_006F8D80(CPUContext& c) { ac::override_006F8D80(c); }
void sub_006F96F0(CPUContext& c) { ac::override_006F96F0(c); }
void sub_006F98F0(CPUContext& c) { ac::override_006F98F0(c); }
void sub_006F9AF0(CPUContext& c) { ac::override_006F9AF0(c); }
void sub_006F9CF0(CPUContext& c) { ac::override_006F9CF0(c); }
void sub_006F9EF0(CPUContext& c) { ac::override_006F9EF0(c); }
void sub_006FA0F0(CPUContext& c) { ac::override_006FA0F0(c); }
void sub_006FA2F0(CPUContext& c) { ac::override_006FA2F0(c); }
void sub_006FA4F0(CPUContext& c) { ac::override_006FA4F0(c); }
void sub_006FA6F0(CPUContext& c) { ac::override_006FA6F0(c); }
void sub_006FA8F0(CPUContext& c) { ac::override_006FA8F0(c); }
void sub_006FAAF0(CPUContext& c) { ac::override_006FAAF0(c); }
void sub_006FACF0(CPUContext& c) { ac::override_006FACF0(c); }
void sub_006FAEF0(CPUContext& c) { ac::override_006FAEF0(c); }
void sub_00D87680(CPUContext& c) { ac::override_00D87680(c); }
void sub_00D8ACA0(CPUContext& c) { ac::override_00D8ACA0(c); }
void sub_00D8AF20(CPUContext& c) { ac::override_00D8AF20(c); }
void sub_00D71BE0(CPUContext& c) { ac::override_00D71BE0(c); }
void sub_00D86700(CPUContext& c) { ac::override_00D86700(c); }
void sub_00D88AC0(CPUContext& c) { ac::override_00D88AC0(c); }
void sub_0110E9A0(CPUContext& c) { ac::override_0110E9A0(c); }
void sub_01139240(CPUContext& c) { ac::override_01139240(c); }
void sub_0113A210(CPUContext& c) { ac::override_0113A210(c); }
void sub_0110FF80(CPUContext& c) { ac::override_0110FF80(c); }
void sub_01144140(CPUContext& c) { ac::override_01144140(c); }
void sub_01144650(CPUContext& c) { ac::override_01144650(c); }
void sub_01143860(CPUContext& c) { ac::override_01143860(c); }
void sub_01143D20(CPUContext& c) { ac::override_01143D20(c); }
void sub_01144AC0(CPUContext& c) { ac::override_01144AC0(c); }
void sub_01144F00(CPUContext& c) { ac::override_01144F00(c); }
void sub_01145310(CPUContext& c) { ac::override_01145310(c); }
void sub_01145750(CPUContext& c) { ac::override_01145750(c); }
void sub_01145B40(CPUContext& c) { ac::override_01145B40(c); }
void sub_01145F10(CPUContext& c) { ac::override_01145F10(c); }
void sub_014751F0(CPUContext& c) { ac::override_014751F0(c); }
void sub_014759C0(CPUContext& c) { ac::override_014759C0(c); }
void sub_01475650(CPUContext& c) { ac::override_01475650(c); }
void sub_0120EF00(CPUContext& c) { ac::override_0120EF00(c); }
void sub_0138EA50(CPUContext& c) { ac::override_0138EA50(c); }
void sub_013DCA90(CPUContext& c) { ac::override_013DCA90(c); }
void sub_0088D620(CPUContext& c) { ac::override_0088D620(c); }
void sub_00771360(CPUContext& c) { ac::override_00771360(c); }
void sub_0077E5D0(CPUContext& c) { ac::override_0077E5D0(c); }
void sub_0077EC60(CPUContext& c) { ac::override_0077EC60(c); }
void sub_0077F380(CPUContext& c) { ac::override_0077F380(c); }
void sub_0077F980(CPUContext& c) { ac::override_0077F980(c); }
void sub_00780020(CPUContext& c) { ac::override_00780020(c); }
void sub_00781200(CPUContext& c) { ac::override_00781200(c); }
void sub_00782680(CPUContext& c) { ac::override_00782680(c); }
void sub_008511B0(CPUContext& c) { ac::override_008511B0(c); }
void sub_008A6860(CPUContext& c) { ac::override_008A6860(c); }
void sub_008383C0(CPUContext& c) { ac::override_008383C0(c); }
void sub_00839440(CPUContext& c) { ac::override_00839440(c); }
void sub_0084B920(CPUContext& c) { ac::override_0084B920(c); }
void sub_008182E0(CPUContext& c) { ac::override_008182E0(c); }
void sub_0080E060(CPUContext& c) { ac::override_0080E060(c); }
void sub_0080E120(CPUContext& c) { ac::override_0080E120(c); }
void sub_008103B0(CPUContext& c) { ac::override_008103B0(c); }
void sub_008136C0(CPUContext& c) { ac::override_008136C0(c); }
void sub_0081B920(CPUContext& c) { ac::override_0081B920(c); }
void sub_008915D0(CPUContext& c) { ac::override_008915D0(c); }
void sub_00899F00(CPUContext& c) { ac::override_00899F00(c); }
void sub_0089AA50(CPUContext& c) { ac::override_0089AA50(c); }
void sub_0089E3C9(CPUContext& c) { ac::override_0089E3C9(c); }
void sub_008A13A0(CPUContext& c) { ac::override_008A13A0(c); }
void sub_008A3D20(CPUContext& c) { ac::override_008A3D20(c); }
void sub_008A6960(CPUContext& c) { ac::override_008A6960(c); }
void sub_008AEEE0(CPUContext& c) { ac::override_008AEEE0(c); }
void sub_009F2330(CPUContext& c) { ac::override_009F2330(c); }
void sub_009F4470(CPUContext& c) { ac::override_009F4470(c); }
void sub_009F5660(CPUContext& c) { ac::override_009F5660(c); }
void sub_009F5A00(CPUContext& c) { ac::override_009F5A00(c); }
void sub_0159CD10(CPUContext& c) { ac::override_0159CD10(c); }
void sub_00DB0542(CPUContext& c) { ac::override_00DB0542(c); }
void sub_00DB0570(CPUContext& c) { ac::override_00DB0570(c); }
void sub_00DB05A9(CPUContext& c) { ac::override_00DB05A9(c); }
void sub_00DB0625(CPUContext& c) { ac::override_00DB0625(c); }
void sub_00DB0655(CPUContext& c) { ac::override_00DB0655(c); }
void sub_014D96D0(CPUContext& c) { ac::override_014D96D0(c); }
void sub_014E82F0(CPUContext& c) { ac::override_014E82F0(c); }
void sub_014E8C40(CPUContext& c) { ac::override_014E8C40(c); }
void sub_014EFAA0(CPUContext& c) { ac::override_014EFAA0(c); }
void sub_0173DA89(CPUContext& c) { ac::override_0173DA89(c); }
void sub_0201F6F2(CPUContext& c) { ac::override_0201F6F2(c); }
void sub_020A4BF4(CPUContext& c) { ac::override_020A4BF4(c); }
void sub_02C2F6E0(CPUContext& c) { ac::override_02C2F6E0(c); }
void sub_02C46FB0(CPUContext& c) { ac::override_02C46FB0(c); }
void sub_02C48DD0(CPUContext& c) { ac::override_02C48DD0(c); }
void sub_00760170(CPUContext& c) { ac::override_00760170(c); }
void sub_014F5330(CPUContext& c) { ac::override_014F5330(c); }
void sub_0209DAC0(CPUContext& c) { ac::override_0209DAC0(c); }
void sub_020E7540(CPUContext& c) { ac::override_020E7540(c); }
void sub_02C85F80(CPUContext& c) { ac::override_02C85F80(c); }
void sub_02C92840(CPUContext& c) { ac::override_02C92840(c); }
void sub_02CD8CE0(CPUContext& c) { ac::override_02CD8CE0(c); }
void sub_02CEAC80(CPUContext& c) { ac::override_02CEAC80(c); }
void sub_02CEAEA0(CPUContext& c) { ac::override_02CEAEA0(c); }
void sub_02CE0D00(CPUContext& c) { ac::override_02CE0D00(c); }
void sub_0159CE70(CPUContext& c) { ac::override_0159CE70(c); }
void sub_03242BB4(CPUContext& c) { ac::override_03242BB4(c); }
void sub_03248460(CPUContext& c) { ac::override_03248460(c); }
void sub_032484D0(CPUContext& c) { ac::override_032484D0_memcpy(c); }
void sub_03248C00(CPUContext& c) { ac::shim_03248C00_memset(c); }
void sub_0324966C(CPUContext& c) { ac::override_0324966C(c); }
void sub_032497AC(CPUContext& c) { ac::override_032497AC(c); }
void sub_03249A3C(CPUContext& c) { ac::override_03249A3C(c); }
void sub_03252CE8(CPUContext& c) { ac::override_03252CE8(c); }
void sub_03258DA8(CPUContext& c) { ac::override_03258DA8(c); }
void sub_03255940(CPUContext& c) { ac::override_03255940(c); }
void sub_0325B0C0(CPUContext& c) { ac::override_0325B0C0(c); }
void sub_0325F350(CPUContext& c) { ac::override_0325F350(c); }
void sub_03267000(CPUContext& c) { ac::override_03267000(c); }
void sub_00637510(CPUContext& c) { ac::override_00637510(c); }
void sub_00637670(CPUContext& c) { ac::override_00637670(c); }
void sub_006397B0(CPUContext& c) { ac::override_006397B0(c); }
void sub_00639810(CPUContext& c) { ac::override_00639810(c); }
void sub_00763329(CPUContext& c) { ac::override_00763329(c); }
void sub_0085712B(CPUContext& c) { ac::override_0085712B(c); }
void sub_0085713E(CPUContext& c) { ac::override_0085713E(c); }
void sub_00857153(CPUContext& c) { ac::override_00857153(c); }
void sub_00857167(CPUContext& c) { ac::override_00857167(c); }
void sub_00857180(CPUContext& c) { ac::override_00857180(c); }
void sub_008571BB(CPUContext& c) { ac::override_008571BB(c); }
void sub_008571E7(CPUContext& c) { ac::override_008571E7(c); }
void sub_00857227(CPUContext& c) { ac::override_00857227(c); }
void sub_00857230(CPUContext& c) { ac::override_00857230(c); }
void sub_00857286(CPUContext& c) { ac::override_00857286(c); }
void sub_0085728F(CPUContext& c) { ac::override_0085728F(c); }
void sub_008572A4(CPUContext& c) { ac::override_008572A4(c); }
void sub_008572AD(CPUContext& c) { ac::override_008572AD(c); }
void sub_008572C5(CPUContext& c) { ac::override_008572C5(c); }
void sub_008572ED(CPUContext& c) { ac::override_008572ED(c); }
void sub_00857371(CPUContext& c) { ac::override_00857371(c); }
void sub_0085B4F9(CPUContext& c) { ac::override_0085B4F9(c); }
void sub_01594FB7(CPUContext& c) { ac::override_01594FB7(c); }
void sub_01594FE0(CPUContext& c) { ac::override_01594FE0(c); }
void sub_0159516A(CPUContext& c) { ac::override_0159516A(c); }
void sub_01595746(CPUContext& c) { ac::override_01595746(c); }
void sub_0159591D(CPUContext& c) { ac::override_0159591D(c); }
void sub_01595A1E(CPUContext& c) { ac::override_01595A1E(c); }
void sub_01595E30(CPUContext& c) { ac::override_01595E30(c); }
void sub_006B167D(CPUContext& c) { ac::override_006B167D(c); }
void sub_006C6E2C(CPUContext& c) { ac::override_006C6E2C(c); }
void sub_006C8637(CPUContext& c) { ac::override_006C8637(c); }
void sub_00740C00(CPUContext& c) { ac::override_00740C00(c); }
void sub_0078156E(CPUContext& c) { ac::override_0078156E(c); }
void sub_0078C8F4(CPUContext& c) { ac::override_0078C8F4(c); }
void sub_007ACA29(CPUContext& c) { ac::override_007ACA29(c); }
void sub_007D565E(CPUContext& c) { ac::override_007D565E(c); }
void sub_007D6120(CPUContext& c) { ac::override_007D6120(c); }
void sub_00A4B280(CPUContext& c) { ac::override_00A4B280(c); }
void sub_00A4C82F(CPUContext& c) { ac::override_00A4C82F(c); }
void sub_00B25C2D(CPUContext& c) { ac::override_00B25C2D(c); }
void sub_00B88381(CPUContext& c) { ac::override_00B88381(c); }
void sub_00D962BF(CPUContext& c) { ac::override_00D962BF(c); }
void sub_00D9FD73(CPUContext& c) { ac::override_00D9FD73(c); }
void sub_00E98CDE(CPUContext& c) { ac::override_00E98CDE(c); }
void sub_00EE47A1(CPUContext& c) { ac::override_00EE47A1(c); }
void sub_011C2FE9(CPUContext& c) { ac::override_011C2FE9(c); }
void sub_0126D514(CPUContext& c) { ac::override_0126D514(c); }
void sub_015787E5(CPUContext& c) { ac::override_015787E5(c); }
void sub_01585D86(CPUContext& c) { ac::override_01585D86(c); }
void sub_017CC7DE(CPUContext& c) { ac::override_017CC7DE(c); }
void sub_017F7BB8(CPUContext& c) { ac::override_017F7BB8(c); }
void sub_019E2093(CPUContext& c) { ac::override_019E2093(c); }
void sub_01A19D94(CPUContext& c) { ac::override_01A19D94(c); }
void sub_01BF7F82(CPUContext& c) { ac::override_01BF7F82(c); }
void sub_01C9991C(CPUContext& c) { ac::override_01C9991C(c); }
void sub_01D29F9D(CPUContext& c) { ac::override_01D29F9D(c); }
void sub_01F792B6(CPUContext& c) { ac::override_01F792B6(c); }
void sub_01FEE93B(CPUContext& c) { ac::override_01FEE93B(c); }
void sub_0209C419(CPUContext& c) { ac::override_0209C419(c); }
void sub_020A25C0(CPUContext& c) { ac::override_020A25C0(c); }
void sub_02153059(CPUContext& c) { ac::override_02153059(c); }
void sub_0215E68C(CPUContext& c) { ac::override_0215E68C(c); }
void sub_023835B7(CPUContext& c) { ac::override_023835B7(c); }
void sub_023A4BEE(CPUContext& c) { ac::override_023A4BEE(c); }
void sub_02580748(CPUContext& c) { ac::override_02580748(c); }
void sub_026CC875(CPUContext& c) { ac::override_026CC875(c); }
void sub_027DB2C9(CPUContext& c) { ac::override_027DB2C9(c); }
void sub_027FE5EC(CPUContext& c) { ac::override_027FE5EC(c); }
void sub_0280D50D(CPUContext& c) { ac::override_0280D50D(c); }
void sub_028AB8F5(CPUContext& c) { ac::override_028AB8F5(c); }
void sub_029E852D(CPUContext& c) { ac::override_029E852D(c); }
void sub_02D6043B(CPUContext& c) { ac::override_02D6043B(c); }
void sub_02D8666D(CPUContext& c) { ac::override_02D8666D(c); }
void sub_02DB7E7C(CPUContext& c) { ac::override_02DB7E7C(c); }
void sub_02E04357(CPUContext& c) { ac::override_02E04357(c); }
void sub_02EEE1A5(CPUContext& c) { ac::override_02EEE1A5(c); }
void sub_02F2E269(CPUContext& c) { ac::override_02F2E269(c); }
void sub_02F9D2C0(CPUContext& c) { ac::override_02F9D2C0(c); }
void sub_02F9E426(CPUContext& c) { ac::override_02F9E426(c); }
void sub_02FFEFD5(CPUContext& c) { ac::override_02FFEFD5(c); }
void sub_02FFF14B(CPUContext& c) { ac::override_02FFF14B(c); }
void sub_0300DE29(CPUContext& c) { ac::override_0300DE29(c); }
void sub_03051C11(CPUContext& c) { ac::override_03051C11(c); }
void sub_0306CEA9(CPUContext& c) { ac::override_0306CEA9(c); }
void sub_0306D0B5(CPUContext& c) { ac::override_0306D0B5(c); }
void sub_0306D175(CPUContext& c) { ac::override_0306D175(c); }
void sub_030FB1AC(CPUContext& c) { ac::override_030FB1AC(c); }
void sub_03306418(CPUContext& c) { ac::override_03306418(c); }
void sub_03307730(CPUContext& c) { ac::override_03307730(c); }
void sub_0330B531(CPUContext& c) { ac::override_0330B531(c); }
void sub_033AF9F8(CPUContext& c) { ac::override_033AF9F8(c); }
void sub_033C5854(CPUContext& c) { ac::override_033C5854(c); }
void sub_033C62C0(CPUContext& c) { ac::override_033C62C0(c); }
void sub_033C79EA(CPUContext& c) { ac::override_033C79EA(c); }
void sub_033F5047(CPUContext& c) { ac::override_033F5047(c); }
void sub_033F713B(CPUContext& c) { ac::override_033F713B(c); }
void sub_00A13E10(CPUContext& c) { ac::override_00A13E10(c); }
void sub_00A13FA7(CPUContext& c) { ac::override_00A13FA7(c); }
void sub_00A1A283(CPUContext& c) { ac::override_00A1A283(c); }
void sub_00A1A294(CPUContext& c) { ac::override_00A1A294(c); }
void sub_00A1A2A5(CPUContext& c) { ac::override_00A1A2A5(c); }
void sub_00A1A2B6(CPUContext& c) { ac::override_00A1A2B6(c); }
void sub_00A1A2C7(CPUContext& c) { ac::override_00A1A2C7(c); }
void sub_00A1C8F6(CPUContext& c) { ac::override_00A1C8F6(c); }
void sub_00AC6082(CPUContext& c) { ac::override_00AC6082(c); }
void sub_00AC60B2(CPUContext& c) { ac::override_00AC60B2(c); }
void sub_00AC615F(CPUContext& c) { ac::override_00AC615F(c); }
void sub_00AC61AE(CPUContext& c) { ac::override_00AC61AE(c); }
void sub_00AC61FD(CPUContext& c) { ac::override_00AC61FD(c); }
void sub_00AC6248(CPUContext& c) { ac::override_00AC6248(c); }
void sub_00AC6293(CPUContext& c) { ac::override_00AC6293(c); }
void sub_00AC62DE(CPUContext& c) { ac::override_00AC62DE(c); }
void sub_00AC632D(CPUContext& c) { ac::override_00AC632D(c); }
void sub_00AC6378(CPUContext& c) { ac::override_00AC6378(c); }
void sub_00AC63C3(CPUContext& c) { ac::override_00AC63C3(c); }
void sub_00AC6412(CPUContext& c) { ac::override_00AC6412(c); }
void sub_00AC645D(CPUContext& c) { ac::override_00AC645D(c); }
void sub_01036DD0(CPUContext& c) { ac::override_01036DD0(c); }
void sub_0088288C(CPUContext& c) { ac::override_0088288C(c); }
void sub_008828BD(CPUContext& c) { ac::override_008828BD(c); }
void sub_008828EE(CPUContext& c) { ac::override_008828EE(c); }
void sub_00882932(CPUContext& c) { ac::override_00882932(c); }
void sub_00882976(CPUContext& c) { ac::override_00882976(c); }
void sub_00882982(CPUContext& c) { ac::override_00882982(c); }
void sub_00B9BB20(CPUContext& c) { ac::override_00B9BB20(c); }
void sub_007EF850(CPUContext& c) { ac::override_007EF850(c); }
void sub_009B8250(CPUContext& c) { ac::override_009B8250(c); }
void sub_009C3BE0(CPUContext& c) { ac::override_009C3BE0(c); }
void sub_00B75F30(CPUContext& c) { ac::override_00B75F30(c); }
void sub_0327E710(CPUContext& c) { ac::override_0327E710(c); }
void sub_0065AA10(CPUContext& c) { ac::override_0065AA10(c); }
void sub_0065AA18(CPUContext& c) { ac::override_0065AA18(c); }
void sub_00660A0B(CPUContext& c) { ac::override_00660A0B(c); }
void sub_00663739(CPUContext& c) { ac::override_00663739(c); }
void sub_00663AF0(CPUContext& c) { ac::override_00663AF0(c); }
void sub_0066CCF0(CPUContext& c) { ac::override_0066CCF0(c); }
void sub_006FBA3D(CPUContext& c) { ac::override_006FBA3D(c); }
void sub_006FFB96(CPUContext& c) { ac::override_006FFB96(c); }
void sub_00D55E9A(CPUContext& c) { ac::override_00D55E9A(c); }
void sub_00D567BE(CPUContext& c) { ac::override_00D567BE(c); }
void sub_00D56E6C(CPUContext& c) { ac::override_00D56E6C(c); }
void sub_00E1B0C5(CPUContext& c) { ac::override_00E1B0C5(c); }
void sub_00E32EF7(CPUContext& c) { ac::override_00E32EF7(c); }
void sub_00E45E83(CPUContext& c) { ac::override_00E45E83(c); }
void sub_005D1052(CPUContext& c) { ac::override_005D1052(c); }
void sub_02C705C0(CPUContext& c) { ac::override_02C705C0(c); }
void sub_02CA62EF(CPUContext& c) { ac::override_02CA62EF(c); }
void sub_0076FFDC(CPUContext& c) { ac::override_0076FFDC(c); }
void sub_020E63A0(CPUContext& c) { ac::override_020E63A0(c); }
void sub_00A465D0(CPUContext& c) { ac::override_00A465D0(c); }
void sub_00A49F00(CPUContext& c) { ac::override_00A49F00(c); }
void sub_008580C2(CPUContext& c) { ac::override_008580C2(c); }
void sub_00857B35(CPUContext& c) { ac::override_00857B35(c); }
void sub_00857B5D(CPUContext& c) { ac::override_00857B5D(c); }
void sub_00857BCF(CPUContext& c) { ac::override_00857BCF(c); }
void sub_00857C12(CPUContext& c) { ac::override_00857C12(c); }
void sub_00857C85(CPUContext& c) { ac::override_00857C85(c); }
void sub_00857CEE(CPUContext& c) { ac::override_00857CEE(c); }
void sub_00857E46(CPUContext& c) { ac::override_00857E46(c); }
void sub_00857E6D(CPUContext& c) { ac::override_00857E6D(c); }
void sub_00B3EC80(CPUContext& c) { ac::override_00B3EC80(c); }
void sub_01E97CAD(CPUContext& c) { ac::override_01E97CAD(c); }
void sub_025E8326(CPUContext& c) { ac::override_025E8326(c); }
void sub_02F9FC40(CPUContext& c) { ac::override_02F9FC40(c); }
void sub_02F9FD10(CPUContext& c) { ac::override_02F9FD10(c); }
