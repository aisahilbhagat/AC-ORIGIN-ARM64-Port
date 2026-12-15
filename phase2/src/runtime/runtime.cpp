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
    size_t block_sz = (size_t)len + zero_fill + 0x4000;
    uint8_t* block = (uint8_t*)mmap(nullptr, block_sz, PROT_READ | PROT_WRITE,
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
    c->gs_base = (uint64_t)g_teb;
    c->fs_base = 0;
    c->fcw = 0x037f;
    c->mxcsr = 0x1f80;
    fpu_init(*c);
    return c;
}

void ac_destroy_context(CPUContext* c) {
    if (!c) return;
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
        for (int i = 0; i < 15 && !done.load(std::memory_order_relaxed); ++i) {
            sleep(2);
            if (done.load(std::memory_order_relaxed)) break;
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
    uint64_t dst = c.rcx;
    if (c.r8) std::memset((void*)xlate(dst), (int)(uint8_t)c.rdx, (size_t)c.r8);
    c.rax = dst;    // memset returns dst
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
        uint64_t tbl = l64(0x47A6990ull);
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
    if (not_found) {
        c.r9 = c.rdx;
        ::sub_00850D10(c);
    }
    ::sub_00850E68(c);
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
    subv(c, l8(c.r8), 0x0ull, 1);
    if (!cond(c.flags, 4)) {
        ::sub_00874B8F(c);
    }
    ::sub_00874C97(c);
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
    andv(c, c.cl, c.cl, 1);
    if (!cond(c.flags, 4)) {
        ::sub_00875C62(c);
    }
    ::sub_00875CE9(c);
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
    c.rcx = l64(0x4B9C598ull);
    if (!c.rcx) {
        c.r8 = l64(0x47F3B80ull);
        c.rdx = 8ull;
        c.rcx = 8ull;
        ::sub_013662B2(c);
    }
    ::sub_01366344(c);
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
    ::sub_01480F0C(c);
}

static void override_01480D30(CPUContext& c) {
    // PE 0x01480D30..0x01480E18 is .pdata-split (0x1480D30 / 0x1480D45 / 0x1480E0C).
    push64(c, c.rbx);
    c.rsp = subv(c, c.rsp, 0x20ull, 8);
    c.rbx = (uint32_t)c.ecx;
    push64(c, 0x1480D3Dull);
    ::sub_014740F0(c);
    if ((c.al & 0xFFu) == 0) {
        ::sub_01480D45(c);
    }
    ::sub_01480E0C(c);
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
    c.rax = (uint32_t)l32(0x4BA47E8ull);
    if ((uint32_t)c.eax == 0) {
        uint64_t frame_rsp = c.rsp;
        ::sub_01470FC0(c);
        if (c.rsp != frame_rsp) return; // took 0x1471A0E -> ret
        ::sub_01470FEB(c);
        ::sub_01471860(c);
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
    ::sub_0147BE7C(c);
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
    if (c.ebp != 0) {
        s64(c.rsp + 0x30ull, c.rbx);
        c.rbx = c.rsi + 0xA8ull;
        if (c.rbx != 0) {
            ::sub_015204EE(c);
        }
        ::sub_01520527(c);
    }
    ::sub_0152056D(c);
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
                        uint64_t mgr = l64(0x047A6990ull);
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
                        uint64_t mgr = l64(0x047A6990ull);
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
    sub_005D8C90(c);
    insert();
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
    sub_006157E1(c);
    ac_dispatch(c, 0x00615EC7ull);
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
    subv(c, l32(c.rcx + 0x430ull), c.ebp, 4);
    if (cond(c.flags, 5)) {
        sub_0061B3F7(c);
    }
    // 0x61B4A0 is the empty-list entry to this same epilogue.
    c.rax = (uint32_t)(uint8_t)c.sil;
    sub_0061B486(c);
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
    andv(c, c.edx, c.edx, 4);
    if (cond(c.flags, 5)) sub_0061DFD6(c);
    sub_0061E194(c);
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
    c.rbx = l64(c.r15 + 0x328ull);
    andv(c, c.rbx, c.rbx, 8);
    if (cond(c.flags, 5)) {
        c.r13 = l64(c.rsp + 0x80ull);
        sub_0061F7A7(c);
    }
    ac_dispatch(c, 0x0061F8D4ull);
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
    c.rcx = (uint32_t)(c.r8 + 0x21ull);
    sub_0060FC21(c);
    const uint64_t frame_rsp = c.rsp;
    sub_0060FC2C(c);
    // 0x60FFC4's null-string path already ran 0x610024 and the epilogue.
    if (c.rsp != frame_rsp) return;
    sub_0060FFD5(c);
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
        uint64_t mgr = l64(0x047A6990ull);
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
                uint64_t mgr = l64(0x047A6990ull);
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
                uint64_t mgr = l64(0x047A6990ull);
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
                    c.rcx = mgr;
                    push64(c, 0x008A1531ull); ac_dispatch(c, l64(l64(mgr) + 0x28ull));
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
            uint64_t mgr = l64(0x047A6990ull);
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
                    uint64_t mgr = l64(0x047A6990ull);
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
            uint64_t mgr = l64(0x047A6990ull);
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

struct AcRvaOverride { uint32_t rva; void (*fn)(CPUContext&); };
static const AcRvaOverride kRvaOverrides[] = {
    {0x0000B2D0u, &override_0000B2D0},
    {0x0000B330u, &override_0000B330},
    {0x0000CE90u, &override_0000CE90},
    {0x00250E70u, &override_00250E70},
    {0x005CF960u, &override_005CF960},
    {0x005D5230u, &override_005D5230},
    {0x005D52C0u, &override_005D52C0},
    {0x005D5540u, &override_005D5540},
    {0x005D8B80u, &override_005D8B80},
    {0x005DFA30u, &override_005DFA30},
    {0x005DFA8Eu, &ov5df_A8E},
    {0x005DFAC7u, &ov5df_AC7},
    {0x005DFAE8u, &ov5df_AE8},
    {0x03242BB4u, &override_03242BB4},
    {0x032484D0u, &override_032484D0_memcpy},
    {0x03248C00u, &shim_03248C00_memset},
    {0x0325B0C0u, &override_0325B0C0},
    {0x0325F350u, &override_0325F350},
    {0x03267000u, &override_03267000},
    {0x0327E710u, &override_0327E710},
    {0x0064BCB0u, &override_0064BCB0},
    {0x0064BCE6u, &override_0064BCE6},
    {0x0064BD65u, &override_0064BD65},
    {0x0064BD6Fu, &override_0064BD6F},
    {0x005D4540u, &override_005D4540},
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
    {0x02E1CC50u, &override_02E1CC50},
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
    {0x0062C350u, &override_0062C350},
    {0x0062E5F0u, &override_0062E5F0},
    {0x0062FFD0u, &override_0062FFD0},
    {0x00633F10u, &override_00633F10},
    {0x00638480u, &override_00638480},
    {0x006388B0u, &override_006388B0},
    {0x00638FC0u, &override_00638FC0},
    {0x006392B0u, &override_006392B0},
    {0x007FF8E0u, &override_007FF8E0},
    {0x0080BC10u, &override_0080BC10},
    {0x0080E060u, &override_0080E060},
    {0x0080E120u, &override_0080E120},
    {0x0081B920u, &override_0081B920},
    {0x008915D0u, &override_008915D0},
    {0x00899F00u, &override_00899F00},
    {0x0089AA50u, &override_0089AA50},
    {0x008A13A0u, &override_008A13A0},
    {0x008A3D20u, &override_008A3D20},
    {0x008A6960u, &override_008A6960},
    {0x008AEEE0u, &override_008AEEE0},
    {0x0159CD10u, &override_0159CD10},
    {0x0159CE70u, &override_0159CE70},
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
    while (i < avail && i < 6) {
        uint8_t b = p[i];
        if (b == 0x66) { p66 = true; ++i; }
        else if (b == 0x65) { pgs = true; ++i; }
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

    if (lock) {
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
        return false;
    }

    // Single-byte opcodes
    if (op == 0x90) return fin(i, 0);
    if (op == 0xC3) { is_term = true; return fin(i, 0); }
    // int3 (CC) / ud2 (0F 0B): assertion-guard terminators (e.g. the safe
    // list-insert consistency check at 0x6376C5). Pass 1 accepts them as block
    // terminators so NO_PDATA functions ending in a trap still validate;
    // actually reaching one during Pass 2 execution is fatal.
    if (op == 0xCC || (op == 0x0F && i < avail && p[i] == 0x0B)) {
        if (op == 0x0F) ++i;
        if (commit) {
            log_fatal(op == 0xCC ? "leaf-int3" : "leaf-ud2", cur_rva, c.rip);
            __builtin_trap();
        }
        is_term = true;
        return fin(i, 0);
    }
    if (op == 0x98 && (rex & 8)) {
        if (commit) c.rax = (uint64_t)(int64_t)(int32_t)c.eax;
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
        if (grp == 0 || grp == 1 || grp == 4 || grp == 5 || grp == 6 || grp == 7) {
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
        if (grp == 0 || grp == 1 || grp == 4 || grp == 5 || grp == 6 || grp == 7) {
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
        if (sub != 0 && sub != 1 && sub != 4 && sub != 5 && sub != 6 && sub != 7) return false;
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
        if (sub != 4 && sub != 5 && sub != 7) return false;
        if (m.is_reg && reject_rsp_wr(m.rm, mw)) return false;
        if (avail - i - m.len < imm_sz) return false;
        uint32_t total = i + m.len + imm_sz;
        if (commit) {
            unsigned cnt = (op == 0xC0 || op == 0xC1) ? p[i + m.len]
                         : (op == 0xD0 || op == 0xD1) ? 1u : (unsigned)c.cl;
            uint64_t ea = (!m.is_reg) ? resolve_ea(m, i, total) : 0;
            uint64_t a = m.is_reg ? leaf_gpr_rd(c, m.rm, mw, has_rex) : leaf_mem_rd(ea, mw);
            uint64_t r = (sub == 4) ? shlv(c, a, cnt, mw) : (sub == 5) ? shrv(c, a, cnt, mw) : sarv(c, a, cnt, mw);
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
        if (sub != 2 && sub != 3 && sub != 4 && sub != 5) return false;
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
            } else {
                imul1(c, a, mw);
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
        if (op2 == 0x19 || op2 == 0x1F) {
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
        if (op2 == 0xBD) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            if (reject_rsp_wr(m.reg, w)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                uint64_t v = m.is_reg ? leaf_gpr_rd(c, m.rm, w, has_rex) : leaf_mem_rd(resolve_ea(m, i, total), w);
                leaf_gpr_wr(c, m.reg, bsrv(c, v, w), w, has_rex);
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
        if (op2 == 0x54 || op2 == 0x57) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                __m128i src = m.is_reg ? c.xmm[m.rm].i : ldq(resolve_ea(m, i, total));
                c.xmm[m.reg].i = (op2 == 0x54) ? _mm_and_si128(c.xmm[m.reg].i, src)
                                               : _mm_xor_si128(c.xmm[m.reg].i, src);
            }
            return fin(total, 0);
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
        if (pf3 && (op2 == 0x58 || op2 == 0x59 || op2 == 0x5C || op2 == 0x5E)) {
            LeafModRM m{};
            if (!leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)) return false;
            uint32_t total = i + m.len;
            if (commit) {
                float a, b;
                std::memcpy(&a, &c.xmm[m.reg].u32[0], 4);
                uint32_t b_u = m.is_reg ? c.xmm[m.rm].u32[0] : l32(resolve_ea(m, i, total));
                std::memcpy(&b, &b_u, 4);
                float r = (op2 == 0x58) ? (a + b) : (op2 == 0x59) ? (a * b) : (op2 == 0x5C) ? (a - b) : (a / b);
                std::memcpy(&c.xmm[m.reg].u32[0], &r, 4);
            }
            return fin(total, 0);
        }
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
            if (has_jcc) work.push_back(jcc_tgt);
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

static bool thunk_dispatch(CPUContext& c, uint32_t rva) {
    for (const auto& s : kRvaShims)
        if (s.rva == rva) { s.fn(c); return true; }

    if (!g_image || rva + 16 > kSizeOfImage) return false;

    static thread_local int depth = 0;
    if (depth >= 8) { log_info("thunk-depth", rva, (uint64_t)depth); return false; }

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
    guest_trace(rva, 0);
    if (rva < kSizeOfImage) {
        for (const auto& o : kRvaOverrides)
            if (o.rva == (uint32_t)rva) { o.fn(c); return; }
    }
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
void sub_005D5230(CPUContext& c) { ac::override_005D5230(c); }
void sub_005D52C0(CPUContext& c) { ac::override_005D52C0(c); }
void sub_005D5540(CPUContext& c) { ac::override_005D5540(c); }
void sub_005D8B80(CPUContext& c) { ac::override_005D8B80(c); }
void sub_005DFA30(CPUContext& c) { ac::override_005DFA30(c); }
void sub_005DFA8E(CPUContext& c) { ac::ov5df_A8E(c); }
void sub_005DFAC7(CPUContext& c) { ac::ov5df_AC7(c); }
void sub_0064BCB0(CPUContext& c) { ac::override_0064BCB0(c); }
void sub_005D4540(CPUContext& c) { ac::override_005D4540(c); }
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
void sub_0062C350(CPUContext& c) { ac::override_0062C350(c); }
void sub_0062E5F0(CPUContext& c) { ac::override_0062E5F0(c); }
void sub_0062FFD0(CPUContext& c) { ac::override_0062FFD0(c); }
void sub_00633F10(CPUContext& c) { ac::override_00633F10(c); }
void sub_00638480(CPUContext& c) { ac::override_00638480(c); }
void sub_006388B0(CPUContext& c) { ac::override_006388B0(c); }
void sub_00638FC0(CPUContext& c) { ac::override_00638FC0(c); }
void sub_006392B0(CPUContext& c) { ac::override_006392B0(c); }
void sub_007FF8E0(CPUContext& c) { ac::override_007FF8E0(c); }
void sub_0080BC10(CPUContext& c) { ac::override_0080BC10(c); }
void sub_0080E060(CPUContext& c) { ac::override_0080E060(c); }
void sub_0080E120(CPUContext& c) { ac::override_0080E120(c); }
void sub_0081B920(CPUContext& c) { ac::override_0081B920(c); }
void sub_008915D0(CPUContext& c) { ac::override_008915D0(c); }
void sub_00899F00(CPUContext& c) { ac::override_00899F00(c); }
void sub_0089AA50(CPUContext& c) { ac::override_0089AA50(c); }
void sub_008A13A0(CPUContext& c) { ac::override_008A13A0(c); }
void sub_008A3D20(CPUContext& c) { ac::override_008A3D20(c); }
void sub_008A6960(CPUContext& c) { ac::override_008A6960(c); }
void sub_008AEEE0(CPUContext& c) { ac::override_008AEEE0(c); }
void sub_0159CD10(CPUContext& c) { ac::override_0159CD10(c); }
void sub_0159CE70(CPUContext& c) { ac::override_0159CE70(c); }
void sub_03242BB4(CPUContext& c) { ac::override_03242BB4(c); }
void sub_032484D0(CPUContext& c) { ac::override_032484D0_memcpy(c); }
void sub_03248C00(CPUContext& c) { ac::shim_03248C00_memset(c); }
void sub_0325B0C0(CPUContext& c) { ac::override_0325B0C0(c); }
void sub_0325F350(CPUContext& c) { ac::override_0325F350(c); }
void sub_03267000(CPUContext& c) { ac::override_03267000(c); }
void sub_0327E710(CPUContext& c) { ac::override_0327E710(c); }
