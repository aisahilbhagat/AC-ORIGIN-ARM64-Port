// Phase 2 ARM64 lifting runtime: MS x64 CPU context, memory model, flags,
// atomics, x87, string ops and dispatch ABI. Generated code targets this header.
#pragma once
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <atomic>
#include <cmath>
#include <arm_neon.h>
#include "sse2neon.h"

#if defined(__ANDROID__)
#include <android/log.h>
#endif

using AcQuad = long double;

namespace ac {

constexpr uint64_t kImageBase = 0x140000000ull;
constexpr uint32_t kSizeOfImage = 0x5761000u;
constexpr uint64_t kImportStubBase = 0x100000000ull;
constexpr uint32_t kImportCount = 1658;

struct AcFlags {
    uint8_t cf, pf, af, zf, sf, of, df, intf;
};

union AcXMM {
    __m128   f;
    __m128d  d;
    __m128i  i;
    uint64_t u64[2];
    uint32_t u32[4];
    uint16_t u16[8];
    uint8_t  u8[16];
};

struct alignas(16) CPUContext {
    union { uint64_t rax; uint32_t eax; uint16_t ax; struct { uint8_t al, ah; }; };
    union { uint64_t rbx; uint32_t ebx; uint16_t bx; struct { uint8_t bl, bh; }; };
    union { uint64_t rcx; uint32_t ecx; uint16_t cx; struct { uint8_t cl, ch; }; };
    union { uint64_t rdx; uint32_t edx; uint16_t dx; struct { uint8_t dl, dh; }; };
    union { uint64_t rsi; uint32_t esi; uint16_t si; uint8_t sil; };
    union { uint64_t rdi; uint32_t edi; uint16_t di; uint8_t dil; };
    union { uint64_t rbp; uint32_t ebp; uint16_t bp; uint8_t bpl; };
    union { uint64_t rsp; uint32_t esp; uint16_t sp; uint8_t spl; };
    union { uint64_t r8;  uint32_t r8d;  uint16_t r8w;  uint8_t r8b; };
    union { uint64_t r9;  uint32_t r9d;  uint16_t r9w;  uint8_t r9b; };
    union { uint64_t r10; uint32_t r10d; uint16_t r10w; uint8_t r10b; };
    union { uint64_t r11; uint32_t r11d; uint16_t r11w; uint8_t r11b; };
    union { uint64_t r12; uint32_t r12d; uint16_t r12w; uint8_t r12b; };
    union { uint64_t r13; uint32_t r13d; uint16_t r13w; uint8_t r13b; };
    union { uint64_t r14; uint32_t r14d; uint16_t r14w; uint8_t r14b; };
    union { uint64_t r15; uint32_t r15d; uint16_t r15w; uint8_t r15b; };
    uint64_t rip;
    AcXMM xmm[16];
    AcXMM ymm_hi[16];
    AcFlags flags;
    uint64_t fs_base;
    uint64_t gs_base;
    AcQuad st[8];
    int32_t st_top;
    uint16_t fcw;
    uint32_t mxcsr;
    uint64_t pending_exception;
    uint64_t thrown_object;
    uint8_t* stack;
    uint64_t stack_size;
    uint64_t host_spare[8];
};

} // namespace ac

using CPUContext = ac::CPUContext;

namespace ac {

// ---------------------------------------------------------------- memory
extern uint8_t* g_image;
extern uint8_t g_image_blob[];
extern uint8_t g_image_blob_end[];

void ac_bad_memory(uint64_t addr) __attribute__((noreturn));

static inline uint64_t xlate(uint64_t a) {
    // Generated lifted code refers to static guest locations by *bare RVA*
    // (e.g. l64(0x34923F8) for the IAT, lea r9 = 0 for __ImageBase) and to
    // dynamic locations by full guest VA. Translate both forms; anything
    // else (guest stack, import stubs >= 0x100000000, host tramps) passes
    // through as a host address. Host mappings never live below kSizeOfImage.
    if (a >= kImageBase) {
        uint64_t o = a - kImageBase;
        if (o < kSizeOfImage) return (uint64_t)(g_image + o);
        return a;
    }
    if (a < kSizeOfImage) return (uint64_t)(g_image + a);
    if (a < 0x10000ull) ac_bad_memory(a);
    return a;
}

template <typename T> static inline T ld(uint64_t a) {
    T v;
    std::memcpy(&v, (const void*)xlate(a), sizeof(T));
    return v;
}
template <typename T> static inline void st(uint64_t a, T v) {
    std::memcpy((void*)xlate(a), &v, sizeof(T));
}
static inline uint8_t  l8(uint64_t a)  { return ld<uint8_t>(a); }
static inline uint16_t l16(uint64_t a) { return ld<uint16_t>(a); }
static inline uint32_t l32(uint64_t a) { return ld<uint32_t>(a); }
static inline uint64_t l64(uint64_t a) { return ld<uint64_t>(a); }
static inline void s8(uint64_t a, uint8_t v)   { st<uint8_t>(a, v); }
static inline void s16(uint64_t a, uint16_t v) { st<uint16_t>(a, v); }
static inline void s32(uint64_t a, uint32_t v) { st<uint32_t>(a, v); }
static inline void s64(uint64_t a, uint64_t v) { st<uint64_t>(a, v); }

static inline float lf32(uint64_t a) { uint32_t u = l32(a); float f; std::memcpy(&f, &u, 4); return f; }
static inline double lf64(uint64_t a) { uint64_t u = l64(a); double d; std::memcpy(&d, &u, 8); return d; }
static inline void sf32(uint64_t a, float f) { uint32_t u; std::memcpy(&u, &f, 4); s32(a, u); }
static inline void sf64(uint64_t a, double d) { uint64_t u; std::memcpy(&u, &d, 8); s64(a, u); }
static inline __m128  lps(uint64_t a) { return _mm_loadu_ps((const float*)xlate(a)); }
static inline __m128d lpd(uint64_t a) { return _mm_loadu_pd((const double*)xlate(a)); }
static inline __m128i ldq(uint64_t a) { return _mm_loadu_si128((const __m128i*)xlate(a)); }
static inline void sps(uint64_t a, __m128 v)  { _mm_storeu_ps((float*)xlate(a), v); }
static inline void spd(uint64_t a, __m128d v) { _mm_storeu_pd((double*)xlate(a), v); }
static inline void sdq(uint64_t a, __m128i v) { _mm_storeu_si128((__m128i*)xlate(a), v); }

static inline void push64(CPUContext& c, uint64_t v) { c.rsp -= 8; s64(c.rsp, v); }
static inline uint64_t pop64(CPUContext& c) { uint64_t v = l64(c.rsp); c.rsp += 8; return v; }

// ---------------------------------------------------------------- flags
// Width arguments in lifted code are byte widths: 1, 2, 4 or 8. The helpers
// below must use the same convention (an earlier bit-width mix truncated every
// 64-bit operation to 8 bits, corrupting c.rsp on the first lifted call).
static inline uint64_t mask_for(int w) {
    return w == 1 ? 0xffull : w == 2 ? 0xffffull : w == 4 ? 0xffffffffull : ~0ull;
}
static inline AcFlags flags_add(uint64_t a, uint64_t b, uint64_t r, int w) {
    uint64_t m = mask_for(w), sb = 1ull << (w * 8 - 1);
    uint64_t ar = a & m, br = b & m, rr = r & m;
    AcFlags f{};
    f.cf = rr < ar;
    f.zf = rr == 0;
    f.sf = (rr & sb) != 0;
    f.af = ((ar ^ br ^ rr) & 0x10) != 0;
    f.of = (((ar ^ rr) & (br ^ rr)) & sb) != 0;
    f.pf = !__builtin_parity((unsigned)(rr & 0xff));
    return f;
}
static inline AcFlags flags_sub(uint64_t a, uint64_t b, uint64_t r, int w) {
    uint64_t m = mask_for(w), sb = 1ull << (w * 8 - 1);
    uint64_t ar = a & m, br = b & m, rr = r & m;
    AcFlags f{};
    f.cf = ar < br;
    f.zf = rr == 0;
    f.sf = (rr & sb) != 0;
    f.af = ((ar ^ br ^ rr) & 0x10) != 0;
    f.of = (((ar ^ br) & (ar ^ rr)) & sb) != 0;
    f.pf = !__builtin_parity((unsigned)(rr & 0xff));
    return f;
}
static inline AcFlags flags_logic(uint64_t r, int w) {
    AcFlags f{};
    uint64_t rr = r & mask_for(w);
    f.zf = rr == 0;
    f.sf = (rr & (1ull << (w * 8 - 1))) != 0;
    f.pf = !__builtin_parity((unsigned)(rr & 0xff));
    return f;
}
static inline void setf(CPUContext& c, AcFlags f) {
    f.df = c.flags.df; f.intf = c.flags.intf; c.flags = f;
}
static inline uint64_t addv(CPUContext& c, uint64_t a, uint64_t b, int w) {
    uint64_t r = (a + b) & mask_for(w); setf(c, flags_add(a, b, r, w)); return r;
}
static inline uint64_t subv(CPUContext& c, uint64_t a, uint64_t b, int w) {
    uint64_t r = (a - b) & mask_for(w); setf(c, flags_sub(a, b, r, w)); return r;
}
static inline uint64_t adcv(CPUContext& c, uint64_t a, uint64_t b, int w) {
    uint64_t cf = c.flags.cf ? 1 : 0;
    uint64_t r = (a + b + cf) & mask_for(w);
    AcFlags f = flags_add(a, b + cf, r, w);
    setf(c, f); return r;
}
static inline uint64_t sbbv(CPUContext& c, uint64_t a, uint64_t b, int w) {
    uint64_t borrow = c.flags.cf ? 1 : 0;
    uint64_t r = (a - b - borrow) & mask_for(w);
    AcFlags f = flags_sub(a, b + borrow, r, w); setf(c, f); return r;
}
static inline uint64_t andv(CPUContext& c, uint64_t a, uint64_t b, int w) { uint64_t r = (a & b) & mask_for(w); setf(c, flags_logic(r, w)); return r; }
static inline uint64_t orv(CPUContext& c, uint64_t a, uint64_t b, int w)  { uint64_t r = (a | b) & mask_for(w); setf(c, flags_logic(r, w)); return r; }
static inline uint64_t xorv(CPUContext& c, uint64_t a, uint64_t b, int w) { uint64_t r = (a ^ b) & mask_for(w); setf(c, flags_logic(r, w)); return r; }
static inline uint64_t notv(uint64_t a, int w) { return (~a) & mask_for(w); }
static inline uint64_t negv(CPUContext& c, uint64_t a, int w) { return subv(c, 0, a, w); }
static inline uint64_t incv(CPUContext& c, uint64_t a, int w) {
    uint8_t cf = c.flags.cf; uint64_t r = (a + 1) & mask_for(w);
    AcFlags f = flags_add(a, 1, r, w); f.cf = cf; setf(c, f); return r;
}
static inline uint64_t decv(CPUContext& c, uint64_t a, int w) {
    uint8_t cf = c.flags.cf; uint64_t r = (a - 1) & mask_for(w);
    AcFlags f = flags_sub(a, 1, r, w); f.cf = cf; setf(c, f); return r;
}
static inline bool cond(const AcFlags& f, int cc) {
    switch (cc & 15) {
        case 0: return f.of;
        case 1: return !f.of;
        case 2: return f.cf;
        case 3: return !f.cf;
        case 4: return f.zf;
        case 5: return !f.zf;
        case 6: return f.cf || f.zf;
        case 7: return !f.cf && !f.zf;
        case 8: return f.sf;
        case 9: return !f.sf;
        case 10: return f.pf;
        case 11: return !f.pf;
        case 12: return f.sf != f.of;
        case 13: return f.sf == f.of;
        case 14: return f.zf || (f.sf != f.of);
        default: return !f.zf && (f.sf == f.of);
    }
}

// ---------------------------------------------------------------- shifts
static inline uint64_t shlv(CPUContext& c, uint64_t v, unsigned n, int w) {
    unsigned bits = w * 8; n &= bits - 1;
    if (!n) return v & mask_for(w);
    uint64_t m = mask_for(w), r = (v << n) & m;
    AcFlags f = flags_logic(r, w);
    f.cf = (v >> (bits - n)) & 1;
    f.of = ((r >> (bits - 1)) & 1) != f.cf;
    c.flags = f; return r;
}
static inline uint64_t shrv(CPUContext& c, uint64_t v, unsigned n, int w) {
    unsigned bits = w * 8; n &= bits - 1;
    if (!n) return v & mask_for(w);
    uint64_t r = (v & mask_for(w)) >> n;
    AcFlags f = flags_logic(r, w);
    f.cf = (v >> (n - 1)) & 1;
    f.of = (v >> (bits - 1)) & 1;
    c.flags = f; return r;
}
static inline uint64_t sarv(CPUContext& c, uint64_t v, unsigned n, int w) {
    unsigned bits = w * 8; n &= bits - 1;
    if (!n) return v & mask_for(w);
    int64_t sv;
    if (w == 8) sv = (int64_t)v; else if (w == 4) sv = (int32_t)v;
    else if (w == 2) sv = (int16_t)v; else sv = (int8_t)v;
    uint64_t r = (uint64_t)(sv >> n) & mask_for(w);
    AcFlags f = flags_logic(r, w);
    f.cf = ((uint64_t)sv >> (n - 1)) & 1;
    f.of = 0;
    c.flags = f; return r;
}
static inline uint64_t rolv(CPUContext& c, uint64_t v, unsigned n, int w) {
    unsigned bits = w * 8; n &= bits - 1;
    uint64_t m = mask_for(w); v &= m;
    if (!n) return v;
    uint64_t r = ((v << n) | (v >> (bits - n))) & m;
    c.flags.cf = r & 1; c.flags.of = ((r >> (bits - 1)) & 1) != c.flags.cf;
    return r;
}
static inline uint64_t rorv(CPUContext& c, uint64_t v, unsigned n, int w) {
    unsigned bits = w * 8; n &= bits - 1;
    uint64_t m = mask_for(w); v &= m;
    if (!n) return v;
    uint64_t r = ((v >> n) | (v << (bits - n))) & m;
    c.flags.cf = (r >> (bits - 1)) & 1;
    c.flags.of = ((r >> (bits - 1)) ^ (r >> (bits - 2))) & 1;
    return r;
}
static inline uint64_t rclv(CPUContext& c, uint64_t v, unsigned n, int w) {
    unsigned bits = w * 8; n %= bits + 1;
    uint64_t m = mask_for(w); v &= m; uint64_t cf = c.flags.cf;
    for (unsigned i = 0; i < n; i++) { uint64_t nc = (v >> (bits - 1)) & 1; v = ((v << 1) | cf) & m; cf = nc; }
    c.flags.cf = cf; return v;
}
static inline uint64_t rcrv(CPUContext& c, uint64_t v, unsigned n, int w) {
    unsigned bits = w * 8; n %= bits + 1;
    uint64_t m = mask_for(w); v &= m; uint64_t cf = c.flags.cf;
    for (unsigned i = 0; i < n; i++) { uint64_t nc = v & 1; v = ((v >> 1) | (cf << (bits - 1))) & m; cf = nc; }
    c.flags.cf = cf; return v;
}
static inline uint64_t shldv(CPUContext& c, uint64_t d, uint64_t s, unsigned n, int w) {
    unsigned bits = w * 8; n &= bits - 1; if (!n) return d & mask_for(w);
    uint64_t m = mask_for(w); d &= m; s &= m;
    uint64_t r = ((d << n) | (s >> (bits - n))) & m;
    setf(c, flags_logic(r, w)); c.flags.cf = (d >> (bits - n)) & 1; return r;
}
static inline uint64_t shrdv(CPUContext& c, uint64_t d, uint64_t s, unsigned n, int w) {
    unsigned bits = w * 8; n &= bits - 1; if (!n) return d & mask_for(w);
    uint64_t m = mask_for(w); d &= m; s &= m;
    uint64_t r = ((d >> n) | (s << (bits - n))) & m;
    setf(c, flags_logic(r, w)); c.flags.cf = (d >> (n - 1)) & 1; return r;
}

// ---------------------------------------------------------------- mul/div
static inline uint64_t imul2(CPUContext& c, uint64_t a, uint64_t b, int w) {
    uint64_t m = mask_for(w), r = (a * b) & m;
    int64_t sa = w == 8 ? (int64_t)a : w == 4 ? (int32_t)a : w == 2 ? (int16_t)a : (int8_t)a;
    int64_t sb = w == 8 ? (int64_t)b : w == 4 ? (int32_t)b : w == 2 ? (int16_t)b : (int8_t)b;
    __int128 p = (__int128)sa * (__int128)sb;
    c.flags.cf = c.flags.of = ((uint64_t)p & m) != (uint64_t)p;
    return r;
}
static inline uint64_t imul3(CPUContext& c, uint64_t a, uint64_t b, int w) { return imul2(c, a, b, w); }
static inline void imul1(CPUContext& c, uint64_t src, int w) {
    if (w == 8) {
        __int128 p = (__int128)(int64_t)c.rax * (__int128)(int64_t)src;
        c.rax = (uint64_t)p; c.rdx = (uint64_t)(p >> 64);
        c.flags.cf = c.flags.of = ((int64_t)p != (int64_t)(uint64_t)p);
    } else if (w == 4) {
        int64_t p = (int64_t)(int32_t)c.eax * (int64_t)(int32_t)src;
        c.rax = (uint32_t)p; c.rdx = (uint32_t)(p >> 32);
        c.flags.cf = c.flags.of = (p != (int64_t)(int32_t)p);
    } else if (w == 2) {
        int32_t p = (int32_t)(int16_t)c.ax * (int32_t)(int16_t)src;
        c.ax = (uint16_t)p; c.dx = (uint16_t)(p >> 16);
        c.flags.cf = c.flags.of = (p != (int32_t)(int16_t)p);
    } else {
        int16_t p = (int16_t)c.al * (int16_t)(int8_t)src;
        c.ax = (uint16_t)p;
        c.flags.cf = c.flags.of = (p != (int16_t)(int8_t)p);
    }
}
static inline void mul1(CPUContext& c, uint64_t src, int w) {
    if (w == 8) {
        __uint128_t p = (__uint128_t)c.rax * (__uint128_t)src;
        c.rax = (uint64_t)p; c.rdx = (uint64_t)(p >> 64);
        c.flags.cf = c.flags.of = c.rdx != 0;
    } else if (w == 4) {
        uint64_t p = (uint64_t)(uint32_t)c.eax * (uint32_t)src;
        c.rax = (uint32_t)p; c.rdx = (uint32_t)(p >> 32);
        c.flags.cf = c.flags.of = c.rdx != 0;
    } else if (w == 2) {
        uint32_t p = (uint32_t)c.ax * (uint16_t)src;
        c.ax = (uint16_t)p; c.dx = (uint16_t)(p >> 16);
        c.flags.cf = c.flags.of = c.dx != 0;
    } else {
        uint16_t p = (uint16_t)c.al * (uint8_t)src;
        c.ax = p; c.flags.cf = c.flags.of = (p >> 8) != 0;
    }
}
void divide_error(CPUContext&) __attribute__((noreturn));
static inline void div1(CPUContext& c, uint64_t src, int w, bool sign) {
    uint64_t m = mask_for(w);
    if ((src & m) == 0) divide_error(c);
    if (w == 8) {
        if (!sign) { __uint128_t n = ((__uint128_t)c.rdx << 64) | c.rax; c.rax = (uint64_t)(n / src); c.rdx = (uint64_t)(n % src); }
        else { __int128 n = ((__int128)(int64_t)c.rdx << 64) | c.rax; c.rax = (uint64_t)(n / (int64_t)src); c.rdx = (uint64_t)(n % (int64_t)src); }
    } else if (w == 4) {
        if (!sign) { uint64_t n = ((uint64_t)c.edx << 32) | c.eax; c.rax = (uint32_t)(n / (uint32_t)src); c.rdx = (uint32_t)(n % (uint32_t)src); }
        else { int64_t n = ((int64_t)(int32_t)c.edx << 32) | c.eax; c.rax = (uint32_t)(n / (int32_t)src); c.rdx = (uint32_t)(n % (int32_t)src); }
    } else if (w == 2) {
        if (!sign) { uint32_t n = ((uint32_t)c.dx << 16) | c.ax; c.ax = (uint16_t)(n / (uint16_t)src); c.dx = (uint16_t)(n % (uint16_t)src); }
        else { int32_t n = ((int32_t)(int16_t)c.dx << 16) | c.ax; c.ax = (uint16_t)(n / (int16_t)src); c.dx = (uint16_t)(n % (int16_t)src); }
    } else {
        if (!sign) { uint16_t n = c.ax; c.al = (uint8_t)(n / (uint8_t)src); c.ah = (uint8_t)(n % (uint8_t)src); }
        else { int16_t n = (int16_t)c.ax; c.al = (uint8_t)(n / (int8_t)src); c.ah = (uint8_t)(n % (int8_t)src); }
    }
}

// ---------------------------------------------------------------- bit ops
static inline void btv(CPUContext& c, uint64_t v, unsigned bit, int w) {
    bit &= w * 8 - 1; c.flags.cf = (v >> bit) & 1;
}
static inline uint64_t btsv(CPUContext& c, uint64_t v, unsigned bit, int w) {
    bit &= w * 8 - 1; c.flags.cf = (v >> bit) & 1; return v | (1ull << bit);
}
static inline uint64_t btrv(CPUContext& c, uint64_t v, unsigned bit, int w) {
    bit &= w * 8 - 1; c.flags.cf = (v >> bit) & 1; return v & ~(1ull << bit);
}
static inline uint64_t btcv(CPUContext& c, uint64_t v, unsigned bit, int w) {
    bit &= w * 8 - 1; c.flags.cf = (v >> bit) & 1; return v ^ (1ull << bit);
}
static inline uint64_t bsfv(CPUContext& c, uint64_t v, int w) {
    v &= mask_for(w); c.flags.zf = v == 0; return v ? (uint64_t)__builtin_ctzll(v) : 0;
}
static inline uint64_t bsrv(CPUContext& c, uint64_t v, int w) {
    v &= mask_for(w); c.flags.zf = v == 0;
    if (!v) return 0;
    unsigned bits = w * 8; return (uint64_t)(bits - 1 - __builtin_clzll(v));
}
static inline uint64_t bswapv(uint64_t v, int w) {
    return w == 8 ? __builtin_bswap64(v) : w == 4 ? __builtin_bswap32((uint32_t)v) : __builtin_bswap16((uint16_t)v);
}
static inline uint64_t popcntv(CPUContext& c, uint64_t v, int w) {
    v &= mask_for(w); c.flags.zf = v == 0; return (uint64_t)__builtin_popcountll(v);
}
static inline uint64_t crc32v(uint64_t crc, uint64_t v, int w) {
    // x86 CRC32C polynomial 0x82F63B78, reflected.
    uint32_t c = (uint32_t)crc;
    int bytes = w;
    for (int i = 0; i < bytes; i++) {
        c ^= (uint32_t)((v >> (8 * i)) & 0xff);
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0x82F63B78u & (0u - (c & 1)));
    }
    return c;
}

// ---------------------------------------------------------------- atomics
// The NDK r27c libc++ predates std::atomic_ref, so use the compiler's
// __atomic builtins (same sequentially-consistent semantics).
template <typename T> static inline T atomic_xchg(uint64_t a, T v) {
    return __atomic_exchange_n((T*)xlate(a), v, __ATOMIC_SEQ_CST);
}
template <typename T> static inline T atomic_add(CPUContext& c, uint64_t a, T v, int w) {
    T old = __atomic_fetch_add((T*)xlate(a), v, __ATOMIC_SEQ_CST);
    setf(c, flags_add((uint64_t)old, (uint64_t)v, (uint64_t)(T)(old + v), w));
    return old;
}
template <typename T> static inline T atomic_sub(CPUContext& c, uint64_t a, T v, int w) {
    T old = __atomic_fetch_sub((T*)xlate(a), v, __ATOMIC_SEQ_CST);
    setf(c, flags_sub((uint64_t)old, (uint64_t)v, (uint64_t)(T)(old - v), w));
    return old;
}
template <typename T> static inline T atomic_or(CPUContext& c, uint64_t a, T v, int w) {
    T old = __atomic_fetch_or((T*)xlate(a), v, __ATOMIC_SEQ_CST);
    setf(c, flags_logic((uint64_t)(T)(old | v), w)); return old;
}
template <typename T> static inline T atomic_and(CPUContext& c, uint64_t a, T v, int w) {
    T old = __atomic_fetch_and((T*)xlate(a), v, __ATOMIC_SEQ_CST);
    setf(c, flags_logic((uint64_t)(T)(old & v), w)); return old;
}
template <typename T> static inline T atomic_xor(CPUContext& c, uint64_t a, T v, int w) {
    T old = __atomic_fetch_xor((T*)xlate(a), v, __ATOMIC_SEQ_CST);
    setf(c, flags_logic((uint64_t)(T)(old ^ v), w)); return old;
}
template <typename T> static inline T atomic_inc(CPUContext& c, uint64_t a, int w) {
    uint8_t cf = c.flags.cf;
    T old = __atomic_fetch_add((T*)xlate(a), (T)1, __ATOMIC_SEQ_CST);
    setf(c, flags_add((uint64_t)old, 1, (uint64_t)(T)(old + 1), w)); c.flags.cf = cf; return old;
}
template <typename T> static inline T atomic_dec(CPUContext& c, uint64_t a, int w) {
    uint8_t cf = c.flags.cf;
    T old = __atomic_fetch_sub((T*)xlate(a), (T)1, __ATOMIC_SEQ_CST);
    setf(c, flags_sub((uint64_t)old, 1, (uint64_t)(T)(old - 1), w)); c.flags.cf = cf; return old;
}
template <typename T> static inline T atomic_cmpxchg(CPUContext& c, uint64_t a, T expected, T desired, int w) {
    T exp = expected;
    bool ok = __atomic_compare_exchange_n((T*)xlate(a), &exp, desired, false,
                                          __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    c.flags.zf = ok ? 1 : 0;
    return ok ? expected : exp;
}
void cmpxchg16b(CPUContext& c, uint64_t addr);
static inline void lock_inc(CPUContext& c, uint64_t a, int w) {
    if (w == 8) { uint8_t cf = c.flags.cf; uint64_t o = atomic_inc<uint64_t>(c, a, 8); (void)o; c.flags.cf = cf; }
    else if (w == 4) { uint8_t cf = c.flags.cf; atomic_inc<uint32_t>(c, a, 4); c.flags.cf = cf; }
    else if (w == 2) { uint8_t cf = c.flags.cf; atomic_inc<uint16_t>(c, a, 2); c.flags.cf = cf; }
    else { uint8_t cf = c.flags.cf; atomic_inc<uint8_t>(c, a, 1); c.flags.cf = cf; }
}
static inline void lock_dec(CPUContext& c, uint64_t a, int w) {
    if (w == 8) { uint8_t cf = c.flags.cf; atomic_dec<uint64_t>(c, a, 8); c.flags.cf = cf; }
    else if (w == 4) { uint8_t cf = c.flags.cf; atomic_dec<uint32_t>(c, a, 4); c.flags.cf = cf; }
    else if (w == 2) { uint8_t cf = c.flags.cf; atomic_dec<uint16_t>(c, a, 2); c.flags.cf = cf; }
    else { uint8_t cf = c.flags.cf; atomic_dec<uint8_t>(c, a, 1); c.flags.cf = cf; }
}

// ---------------------------------------------------------------- x87
static inline AcQuad& fst(CPUContext& c, int i) { return c.st[(c.st_top + i) & 7]; }
void fpu_push(CPUContext&, AcQuad);
AcQuad fpu_pop(CPUContext&);
void fpu_compare(CPUContext&, AcQuad a, AcQuad b);
void fpu_init(CPUContext&);
static inline long double fpu_ld80(const uint8_t* p) {
    // Minimal x87 80-bit extended decode (sign/exponent + 64-bit mantissa).
    uint16_t se = *(const uint16_t*)(p + 8);
    uint64_t mant = *(const uint64_t*)p;
    int sign = se >> 15; int exp = se & 0x7fff;
    long double v;
    if (exp == 0 && mant == 0) v = 0.0L;
    else if (exp == 0x7fff) v = mant ? __builtin_nanl("") : __builtin_infl();
    else {
        v = (long double)mant * std::pow((long double)2.0, (long double)(exp - 16383 - 63));
    }
    return sign ? -v : v;
}
static inline void fpu_st80(uint8_t* p, long double v) {
    // Approximate encode; used only for fstp m80fp.
    uint16_t se = 0; uint64_t mant = 0;
    if (v == 0.0L) { se = 0; mant = 0; }
    else {
        int neg = v < 0; if (neg) v = -v;
        int e = 0; long double m = std::frexp(v, &e);
        mant = (uint64_t)std::ldexp(m, 64);
        se = (uint16_t)((neg ? 0x8000 : 0) | (e + 16382));
    }
    *(uint16_t*)(p + 8) = se; *(uint64_t*)p = mant;
}

// ---------------------------------------------------------------- strings
void rep_movs(CPUContext&, int elem);
void rep_stos(CPUContext&, int elem);
void rep_scas(CPUContext&, int elem, bool repe);
void rep_cmps(CPUContext&, int elem, bool repe);
void rep_ins(CPUContext&, int elem);
void rep_outs(CPUContext&, int elem);
void lods(CPUContext&, int elem);
void stos(CPUContext&, int elem);
void scas(CPUContext&, int elem);
void cmps(CPUContext&, int elem);
void ins(CPUContext&, int elem);
void outs(CPUContext&, int elem);

// ---------------------------------------------------------------- misc
void quarantine_trap(CPUContext&, uint32_t rva, const char* reason) __attribute__((noreturn));
void unsupported_insn(CPUContext&, uint32_t rva, const char* mnemonic) __attribute__((noreturn));
void unknown_target(CPUContext&, uint64_t target) __attribute__((noreturn));
void divide_error(CPUContext&) __attribute__((noreturn));
void ac_rdtsc(CPUContext&);
void ac_cpuid(CPUContext&, uint32_t leaf, uint32_t subleaf);
void ac_xgetbv(CPUContext&, uint32_t idx);
void ac_pushfq(CPUContext&);
void ac_popfq(CPUContext&);
void ac_lahf(CPUContext&);
void ac_sahf(CPUContext&);
void ac_enter(CPUContext&, uint16_t size, uint8_t level);
void ac_init_image();
CPUContext* ac_make_context();
void ac_destroy_context(CPUContext*);
uint64_t ac_run(uint32_t rva);
extern thread_local CPUContext* ac_current_ctx;   // innermost executing guest context
void ac_import_dispatch(CPUContext&, uint32_t);
void ac_shim_dispatch(CPUContext&, uint32_t);
void ac_dispatch(CPUContext&, uint64_t);
void ac_eh_dispatch(CPUContext&, uint32_t);
struct AcCxxThrow { uint64_t obj; uint64_t type; };
void ac_throw(CPUContext&, uint64_t obj, uint64_t type);

// Optional performance hook for host diagnostics.
void ac_trace_call(CPUContext&, uint32_t rva);

} // namespace ac
