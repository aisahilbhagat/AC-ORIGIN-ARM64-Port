#pragma once
// Compatibility header for vendored zao/ooz decoder (ARM64/Android NDK r27c).
// Maps the 31 simde SSE2 primitives used by ooz directly to phase2/include/sse2neon.h.

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS 1
#endif
#ifndef OOZ_BUILD_DLL
#define OOZ_BUILD_DLL 1
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <limits.h>

#if defined(__aarch64__) || defined(_M_ARM64)
#include "sse2neon.h"
#else
#include <emmintrin.h>
#include <xmmintrin.h>
#endif

#ifndef _MSC_VER
#ifndef __forceinline
#define __forceinline inline
#endif
#ifndef _byteswap_ushort
#define _byteswap_ushort(x) __builtin_bswap16((uint16_t)(x))
#endif
#ifndef _byteswap_ulong
#define _byteswap_ulong(x) __builtin_bswap32((uint32_t)(x))
#endif
#ifndef _byteswap_uint64
#define _byteswap_uint64(x) __builtin_bswap64((uint64_t)(x))
#endif
#ifndef _BitScanForward
#define _BitScanForward(dst, x) (*(dst) = (unsigned long)__builtin_ctz((unsigned int)(x)))
#endif
#ifndef _BitScanReverse
#define _BitScanReverse(dst, x) (*(dst) = (unsigned long)(__builtin_clz((unsigned int)(x)) ^ 31))
#endif
static inline uint32_t _rotl(uint32_t x, int n) {
  return (x << n) | (x >> ((32 - n) & 31));
}
#endif

using simde__m128i = __m128i;
using simde__m64 = __m64;
#define SIMDE_MM_HINT_T0 _MM_HINT_T0
#define simde_mm_add_epi16 _mm_add_epi16
#define simde_mm_add_epi8 _mm_add_epi8
#define simde_mm_and_si128 _mm_and_si128
#define simde_mm_castsi128_ps _mm_castsi128_ps
#define simde_mm_cmpeq_epi8 _mm_cmpeq_epi8
#define simde_mm_cmpgt_epi16 _mm_cmpgt_epi16
#define simde_mm_cvtsi32_si128 _mm_cvtsi32_si128
#define simde_mm_loadl_epi64 _mm_loadl_epi64
#define simde_mm_loadu_si128 _mm_loadu_si128
#define simde_mm_max_epu8 _mm_max_epu8
#define simde_mm_movemask_epi8 _mm_movemask_epi8
#define simde_mm_packs_epi16 _mm_packs_epi16
#define simde_mm_prefetch _mm_prefetch
#define simde_mm_set_epi16 _mm_set_epi16
#define simde_mm_set1_epi16 _mm_set1_epi16
#define simde_mm_set1_epi32 _mm_set1_epi32
#define simde_mm_set1_epi8 _mm_set1_epi8
#define simde_mm_shuffle_epi32 _mm_shuffle_epi32
#define simde_mm_slli_si128 _mm_slli_si128
#define simde_mm_srai_epi16 _mm_srai_epi16
#define simde_mm_srli_epi16 _mm_srli_epi16
#define simde_mm_storeh_pi _mm_storeh_pi
#define simde_mm_storel_epi64 _mm_storel_epi64
#define simde_mm_storeu_si128 _mm_storeu_si128
#define simde_mm_sub_epi16 _mm_sub_epi16
#define simde_mm_sub_epi8 _mm_sub_epi8
#define simde_mm_unpackhi_epi8 _mm_unpackhi_epi8
#define simde_mm_unpacklo_epi16 _mm_unpacklo_epi16
#define simde_mm_unpacklo_epi8 _mm_unpacklo_epi8
#define simde_mm_xor_si128 _mm_xor_si128

typedef uint8_t byte;
typedef uint8_t uint8;
typedef uint32_t uint32;
typedef uint64_t uint64;
typedef int64_t int64;
typedef int32_t int32;
typedef uint16_t uint16;
typedef int16_t int16;
typedef unsigned int uint;
