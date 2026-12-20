// Force-included for generated shards only (via CMakeLists.txt -include).
// Routes the 10 SSE load/store intrinsics that emitter.py emitted without
// xlate() through ac::xlate(), without editing phase2/src/generated/* or
// ac_runtime.hpp.
//
// Including ac_runtime.hpp first ensures sse2neon.h and ac_runtime.hpp's own
// lps/lpd/ldq/sps/spd/sdq helpers are parsed before any macro redirection, so
// there is no macro clobbering and no double-xlate inside ac_runtime.hpp.
// (If generated shards are ever re-lifted with the patched emitter.py, this
// -include can be removed to eliminate redundant double-xlate calls.)
#pragma once
#include "ac_runtime.hpp"

namespace ac_sse_xlate {

static inline __m128 load_ss(const void* p) {
    return _mm_load_ss(reinterpret_cast<const float*>(ac::xlate(reinterpret_cast<uintptr_t>(p))));
}
static inline __m128d load_sd(const void* p) {
    return _mm_load_sd(reinterpret_cast<const double*>(ac::xlate(reinterpret_cast<uintptr_t>(p))));
}
static inline __m128 load_ps(const void* p) {
    return _mm_load_ps(reinterpret_cast<const float*>(ac::xlate(reinterpret_cast<uintptr_t>(p))));
}
static inline __m128d load_pd(const void* p) {
    return _mm_load_pd(reinterpret_cast<const double*>(ac::xlate(reinterpret_cast<uintptr_t>(p))));
}
static inline __m128i load_si128(const void* p) {
    return _mm_load_si128(reinterpret_cast<const __m128i*>(ac::xlate(reinterpret_cast<uintptr_t>(p))));
}
static inline __m128 loadu_ps(const void* p) {
    return _mm_loadu_ps(reinterpret_cast<const float*>(ac::xlate(reinterpret_cast<uintptr_t>(p))));
}
static inline __m128d loadu_pd(const void* p) {
    return _mm_loadu_pd(reinterpret_cast<const double*>(ac::xlate(reinterpret_cast<uintptr_t>(p))));
}
static inline __m128i loadu_si128(const void* p) {
    return _mm_loadu_si128(reinterpret_cast<const __m128i*>(ac::xlate(reinterpret_cast<uintptr_t>(p))));
}
static inline void store_ss(void* p, __m128 v) {
    _mm_store_ss(reinterpret_cast<float*>(ac::xlate(reinterpret_cast<uintptr_t>(p))), v);
}
static inline void store_sd(void* p, __m128d v) {
    _mm_store_sd(reinterpret_cast<double*>(ac::xlate(reinterpret_cast<uintptr_t>(p))), v);
}

} // namespace ac_sse_xlate

#undef _mm_load_ss
#undef _mm_load_sd
#undef _mm_load_ps
#undef _mm_load_pd
#undef _mm_load_si128
#undef _mm_loadu_ps
#undef _mm_loadu_pd
#undef _mm_loadu_si128
#undef _mm_store_ss
#undef _mm_store_sd

#define _mm_load_ss(p)     ::ac_sse_xlate::load_ss(p)
#define _mm_load_sd(p)     ::ac_sse_xlate::load_sd(p)
#define _mm_load_ps(p)     ::ac_sse_xlate::load_ps(p)
#define _mm_load_pd(p)     ::ac_sse_xlate::load_pd(p)
#define _mm_load_si128(p)  ::ac_sse_xlate::load_si128(p)
#define _mm_loadu_ps(p)    ::ac_sse_xlate::loadu_ps(p)
#define _mm_loadu_pd(p)    ::ac_sse_xlate::loadu_pd(p)
#define _mm_loadu_si128(p) ::ac_sse_xlate::loadu_si128(p)
#define _mm_store_ss(p, v) ::ac_sse_xlate::store_ss(p, v)
#define _mm_store_sd(p, v) ::ac_sse_xlate::store_sd(p, v)
