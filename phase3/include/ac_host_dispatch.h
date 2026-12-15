// Phase 3/4 — Guest COM dispatch bridge.
// Host COM method trampolines receive a synthetic guest-callable address from
// ac_host_tramp_alloc() (implemented in src/runtime/runtime.cpp). Guest vtables
// store these 64-bit addresses; ac_dispatch() resolves them and pops the guest
// return address exactly like an imported Win32 function.
#pragma once
#include <cstdint>
#include <cstring>
#include "ac_runtime.hpp"

namespace ac { struct CPUContext; }

// Allocate a dispatchable guest stub for a host method. Returns 0 on overflow.
extern "C" uint64_t ac_host_tramp_alloc(void (*fn)(ac::CPUContext&));

namespace acshim {

// MS x64 ABI integer argument extraction (rcx, rdx, r8, r9, then stack).
// Stack argument 5 lives at [rsp+0x28] on entry: 8-byte return address +
// 0x20 shadow space.
static inline uint64_t host_arg(ac::CPUContext& c, unsigned i) {
    switch (i) {
        case 0: return c.rcx;
        case 1: return c.rdx;
        case 2: return c.r8;
        case 3: return c.r9;
        default: return l64(c.rsp + 0x28ull + (uint64_t)(i - 4) * 8ull);
    }
}

// MS x64 ABI float argument: positional XMM register (arg 0 uses xmm0, etc.).
static inline float host_farg(ac::CPUContext& c, unsigned xmm_idx) {
    float f;
    std::memcpy(&f, &c.xmm[xmm_idx & 15].u32[0], sizeof(float));
    return f;
}

static inline void host_ret(ac::CPUContext& c, uint64_t v) { c.rax = v; }

// Register a method once; the returned address is cached by the caller.
// Trampolines may use any return type (HRESULT, ULONG, void); the runtime only
// ever invokes them for side effects and reads ctx.rax.
template <typename Fn>
static inline uint64_t host_stub(Fn fn) {
    return ac_host_tramp_alloc(reinterpret_cast<void (*)(ac::CPUContext&)>(fn));
}

} // namespace acshim
