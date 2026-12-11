# Register and mnemonic translation tables for the Phase 2 x86-64 lifter.
import sys
sys.dont_write_bytecode = True

# ---------------------------------------------------------------- registers
R64_PAIRS = [
    ("rax", "eax", "ax", "al"), ("rbx", "ebx", "bx", "bl"),
    ("rcx", "ecx", "cx", "cl"), ("rdx", "edx", "dx", "dl"),
    ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil"),
    ("rbp", "ebp", "bp", "bpl"), ("rsp", "esp", "sp", "spl"),
]
for i in range(8, 16):
    R64_PAIRS.append(("r%d" % i, "r%dd" % i, "r%dw" % i, "r%db" % i))

# name -> (cpu member used for reads/writes of that width, width bytes)
REG_READ = {}
REG_WRITE = {}   # name -> (base64 member, width, alias member for 16/8)
for b, a32, a16, a8 in R64_PAIRS:
    REG_READ[b] = ("c." + b, 8)
    REG_READ[a32] = ("c." + a32, 4)
    REG_READ[a16] = ("c." + a16, 2)
    REG_READ[a8] = ("c." + a8, 1)
    REG_WRITE[b] = (b, 8, None)
    REG_WRITE[a32] = (b, 4, None)
    REG_WRITE[a16] = (b, 2, a16)
    REG_WRITE[a8] = (b, 1, a8)
for h in ("ah", "bh", "ch", "dh"):
    REG_READ[h] = ("c." + h, 1)
    REG_WRITE[h] = (None, 1, h)

# x87 FPU registers (st0-st7, 80-bit extended precision; treated as 10 bytes)
for i in range(8):
    REG_READ["st%d" % i] = ("c.st[%d]" % i, 10)
    REG_WRITE["st%d" % i] = ("st[%d]" % i, 10, None)
# mm0-mm7 are aliases of st0-st7 (lower 64 bits)
for i in range(8):
    REG_READ["mm%d" % i] = ("c.st[%d]" % i, 8)
    REG_WRITE["mm%d" % i] = ("st[%d]" % i, 8, None)

# xmm/ymm name -> (index, half) where half 0 = low xmm, 1 = ymm high
XMM_REGS = {}
for i in range(16):
    XMM_REGS["xmm%d" % i] = (i, 0)
    XMM_REGS["ymm%d" % i] = (i, 0)
    XMM_REGS["ymm%d_hi" % i] = (i, 1)
# x87 FPU registers (mm0-mm7 alias st0-st7)
for i in range(8):
    XMM_REGS["mm%d" % i] = (i, 0)
    XMM_REGS["st%d" % i] = (i, 0)

# ---------------------------------------------------------------- SSE
# mnemonic -> (intrinsic, view) for two-operand float/vector ops.
SSE_BIN = {}
for op in ("add", "sub", "mul", "div", "max", "min"):
    for sfx in ("ps", "pd", "ss", "sd"):
        view = "f" if sfx in ("ps", "ss") else "d"
        SSE_BIN[op + sfx] = ("_mm_%s_%s" % (op, sfx), view)
for sfx in ("ps", "pd"):
    view = "f" if sfx == "ps" else "d"
    SSE_BIN["and" + sfx] = ("_mm_and_" + sfx, view)
    SSE_BIN["andn" + sfx] = ("_mm_andnot_" + sfx, view)
    SSE_BIN["or" + sfx] = ("_mm_or_" + sfx, view)
    SSE_BIN["xor" + sfx] = ("_mm_xor_" + sfx, view)
    SSE_BIN["addsub" + sfx] = ("_mm_addsub_" + sfx, view)
    SSE_BIN["hadd" + sfx] = ("_mm_hadd_" + sfx, view)
    SSE_BIN["unpckl" + sfx] = ("_mm_unpacklo_" + sfx, view)
    SSE_BIN["unpckh" + sfx] = ("_mm_unpackhi_" + sfx, view)
for sfx in ("ps", "pd", "ss", "sd"):
    view = "f" if sfx in ("ps", "ss") else "d"
    for c in ("eq", "lt", "le", "neq", "nlt", "nle", "ord", "unord"):
        SSE_BIN["cmp" + c + sfx] = ("_mm_cmp%s_%s" % (c, sfx), view)

SSE_UNARY = {}
for sfx in ("ps", "pd", "ss", "sd"):
    view = "f" if sfx in ("ps", "ss") else "d"
    for op in ("sqrt", "rcp", "rsqrt"):
        if (op == "rcp" or op == "rsqrt") and sfx in ("pd", "sd"):
            continue
        SSE_UNARY[op + sfx] = ("_mm_%s_%s" % (op, sfx), view)
for sfx in ("ps", "pd"):
    view = "f" if sfx == "ps" else "d"
    SSE_UNARY["movshdup" + sfx] = ("_mm_movehdup_" + sfx, view)
    SSE_UNARY["movsldup" + sfx] = ("_mm_moveldup_" + sfx, view)

SSE_SHUF = {
    "shufps": ("_mm_shuffle_ps", "f"), "shufpd": ("_mm_shuffle_pd", "d"),
    "pshufd": ("_mm_shuffle_epi32", "i"), "pshuflw": ("_mm_shufflelo_epi16", "i"),
    "pshufhw": ("_mm_shufflehi_epi16", "i"), "pshufb": ("_mm_shuffle_epi8", "i"),
    "dpps": ("_mm_dp_ps", "f"), "dppd": ("_mm_dp_pd", "d"),
    "roundps": ("_mm_round_ps", "f"), "roundpd": ("_mm_round_pd", "d"),
    "roundss": ("_mm_round_ss", "f"), "roundsd": ("_mm_round_sd", "d"),
    "pclmulqdq": ("_mm_clmulepi64_si128", "i"),
    "pblendw": ("_mm_blend_epi16", "i"), "palignr": ("_mm_alignr_epi8", "i"),
}

SSE_MOVES = {
    "movaps", "movups", "movapd", "movupd", "movdqa", "movdqu",
    "movss", "movsd", "movd", "movq", "movlps", "movhps", "movlpd", "movhpd",
    "movhlps", "movlhps", "vmovaps", "vmovups", "vmovapd", "vmovupd",
    "vmovdqa", "vmovdqu", "vmovss", "vmovsd", "vmovd", "vmovq",
    "vmovlps", "vmovhps", "vmovlpd", "vmovhpd", "vmovhlps", "vmovlhps",
}

# integer vector binary ops
INT_BIN = {
    "paddb": "_mm_add_epi8", "paddw": "_mm_add_epi16", "paddd": "_mm_add_epi32", "paddq": "_mm_add_epi64",
    "psubb": "_mm_sub_epi8", "psubw": "_mm_sub_epi16", "psubd": "_mm_sub_epi32", "psubq": "_mm_sub_epi64",
    "paddusb": "_mm_adds_epu8", "paddusw": "_mm_adds_epu16",
    "psubusb": "_mm_subs_epu8", "psubusw": "_mm_subs_epu16",
    "pand": "_mm_and_si128", "por": "_mm_or_si128", "pxor": "_mm_xor_si128", "pandn": "_mm_andnot_si128",
    "pcmpeqb": "_mm_cmpeq_epi8", "pcmpeqw": "_mm_cmpeq_epi16", "pcmpeqd": "_mm_cmpeq_epi32", "pcmpeqq": "_mm_cmpeq_epi64",
    "pcmpgtb": "_mm_cmpgt_epi8", "pcmpgtw": "_mm_cmpgt_epi16", "pcmpgtd": "_mm_cmpgt_epi32", "pcmpgtq": "_mm_cmpgt_epi64",
    "pmullw": "_mm_mullo_epi16", "pmulld": "_mm_mullo_epi32", "pmuludq": "_mm_mul_epu32",
    "pmaddwd": "_mm_madd_epi16", "pavgb": "_mm_avg_epu8", "pavgw": "_mm_avg_epu16",
    "pmaxub": "_mm_max_epu8", "pmaxsw": "_mm_max_epi16", "pmaxuw": "_mm_max_epu16", "pmaxsd": "_mm_max_epi32",
    "pminub": "_mm_min_epu8", "pminsw": "_mm_min_epi16", "pminuw": "_mm_min_epu16", "pminsd": "_mm_min_epi32",
    "packsswb": "_mm_packs_epi16", "packssdw": "_mm_packs_epi32", "packuswb": "_mm_packus_epi16",
    "punpcklbw": "_mm_unpacklo_epi8", "punpckhbw": "_mm_unpackhi_epi8",
    "punpcklwd": "_mm_unpacklo_epi16", "punpckhwd": "_mm_unpackhi_epi16",
    "punpckldq": "_mm_unpacklo_epi32", "punpckhdq": "_mm_unpackhi_epi32",
    "punpcklqdq": "_mm_unpacklo_epi64", "punpckhqdq": "_mm_unpackhi_epi64",
}
for a, b in (("psll", "sll"), ("psrl", "srl"), ("psra", "sra")):
    for sfx, bits in (("w", 16), ("d", 32), ("q", 64)):
        INT_BIN[a + sfx] = "_mm_%s_epi%d" % (b, bits)
        INT_BIN["v" + a + sfx] = INT_BIN[a + sfx]
INT_IMM_SHIFT = {
    "psllw": "_mm_slli_epi16", "pslld": "_mm_slli_epi32", "psllq": "_mm_slli_epi64",
    "psrlw": "_mm_srli_epi16", "psrld": "_mm_srli_epi32", "psrlq": "_mm_srli_epi64",
    "psraw": "_mm_srai_epi16", "psrad": "_mm_srai_epi32",
    "pslldq": "_mm_slli_si128", "psrldq": "_mm_srli_si128",
}
INT_UNARY = {
    "pmovmskb": None, "pabsb": "_mm_abs_epi8", "pabsw": "_mm_abs_epi16", "pabsd": "_mm_abs_epi32",
    "pmovzxbw": "_mm_cvtepu8_epi16", "pmovzxbd": "_mm_cvtepu8_epi32", "pmovzxbq": "_mm_cvtepu8_epi64",
    "pmovzxwd": "_mm_cvtepu16_epi32", "pmovzxwq": "_mm_cvtepu16_epi64", "pmovzxdq": "_mm_cvtepu32_epi64",
    "pmovsxbw": "_mm_cvtepi8_epi16", "pmovsxbd": "_mm_cvtepi8_epi32", "pmovsxbq": "_mm_cvtepi8_epi64",
    "pmovsxwd": "_mm_cvtepi16_epi32", "pmovsxwq": "_mm_cvtepi16_epi64", "pmovsxdq": "_mm_cvtepi32_epi64",
}
SSE_CVT = {
    "cvtdq2ps": ("_mm_cvtepi32_ps", "i", "f", False),
    "cvtdq2pd": ("_mm_cvtepi32_pd", "i", "d", False),
    "cvtps2dq": ("_mm_cvtps_epi32", "f", "i", False),
    "cvttps2dq": ("_mm_cvttps_epi32", "f", "i", False),
    "cvtpd2dq": ("_mm_cvtpd_epi32", "d", "i", False),
    "cvttpd2dq": ("_mm_cvttpd_epi32", "d", "i", False),
    "cvtps2pd": ("_mm_cvtps_pd", "f", "d", False),
    "cvtpd2ps": ("_mm_cvtpd_ps", "d", "f", False),
    "cvtss2sd": ("_mm_cvtss_sd", "f", "d", True),
    "cvtsd2ss": ("_mm_cvtsd_ss", "d", "f", True),
}
SSE_GP_TO_XMM = {
    "cvtsi2ss": ("_mm_cvtsi32_ss", "_mm_cvtsi64_ss", "f"),
    "cvtsi2sd": ("_mm_cvtsi32_sd", "_mm_cvtsi64_sd", "d"),
}
SSE_XMM_TO_GP = {
    "cvttss2si": ("_mm_cvttss_si32", "_mm_cvttss_si64"),
    "cvtss2si": ("_mm_cvtss_si32", "_mm_cvtss_si64"),
    "cvttsd2si": ("_mm_cvttsd_si32", "_mm_cvttsd_si64"),
    "cvtsd2si": ("_mm_cvtsd_si32", "_mm_cvtsd_si64"),
}
