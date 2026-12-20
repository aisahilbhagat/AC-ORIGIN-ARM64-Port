# Core operand and integer/control-flow emission for the Phase 2 lifter.
import sys
sys.dont_write_bytecode = True
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
from x86_tables import (REG_READ, REG_WRITE, XMM_REGS, SSE_BIN, SSE_UNARY, SSE_SHUF,
                        SSE_MOVES, INT_BIN, INT_IMM_SHIFT, INT_UNARY, SSE_CVT,
                        SSE_GP_TO_XMM, SSE_XMM_TO_GP)


def mask_for(w):
    return (1 << (w * 8)) - 1


# x86 condition-code indices used by ac::cond().
CC = {
    "jo": 0, "jno": 1, "jb": 2, "jc": 2, "jnae": 2, "jae": 3, "jnb": 3, "jnc": 3,
    "je": 4, "jz": 4, "jne": 5, "jnz": 5, "jbe": 6, "jna": 6, "ja": 7, "jnbe": 7,
    "js": 8, "jns": 9, "jp": 10, "jpe": 10, "jnp": 11, "jpo": 11, "jl": 12,
    "jnge": 12, "jge": 13, "jnl": 13, "jle": 14, "jng": 14, "jg": 15, "jnle": 15,
}
COND = {k[1:]: v for k, v in CC.items() if k.startswith("j")}


class Emitter:
    def __init__(self, md, blob, func_rvas, imports_by_iat, switches_by_insn):
        self.md = md
        self.blob = blob
        self.func_rvas = func_rvas          # set of every callable symbol RVA
        self.imports_by_iat = imports_by_iat
        self.switches_by_insn = switches_by_insn
        self.switch_captures = {}
        self.stats = {"insns": 0, "unsupported": 0, "indirect_calls": 0,
                      "unknown_direct": 0, "switch_jumps": 0}

    # ------------------------------------------------------------ basics
    def rn(self, rid):
        return self.md.reg_name(rid)

    def is_gpr(self, rid):
        return self.rn(rid) in REG_READ

    def is_xmm(self, rid):
        n = self.rn(rid)
        return n.startswith("xmm") or n.startswith("ymm")

    def is_ymm(self, rid):
        return self.rn(rid).startswith("ymm")

    def read_gpr(self, rid):
        return REG_READ[self.rn(rid)][0]

    def gpr_size(self, rid):
        return REG_READ[self.rn(rid)][1]

    def write_gpr(self, rid, expr):
        base, width, alias = REG_WRITE[self.rn(rid)]
        if width == 8:
            return "c.%s = (uint64_t)(%s);" % (base, expr)
        if width == 4:
            return "c.%s = (uint32_t)(%s);" % (base, expr)
        if width == 2:
            return "c.%s = (uint16_t)(%s);" % (alias or base, expr)
        return "c.%s = (uint8_t)(%s);" % (alias or base, expr)

    def imm(self, v, size):
        return "0x%Xull" % (int(v) & mask_for(size))

    def reg64(self, rid):
        n = self.rn(rid)
        if n in REG_WRITE:
            return REG_WRITE[n][0] or "rax"
        return n

    def mem_ea(self, insn, op):
        base = op.mem.base
        index = op.mem.index
        disp = int(op.mem.disp)
        rip_relative = False
        seg = self.rn(op.mem.segment) if op.mem.segment else ""
        if base:
            bn = self.rn(base)
            if bn in ("rip", "eip"):
                rip_relative = True
                const = insn.address + insn.size + disp
                expr = "0x%Xull" % const
                return ("c.%s_base + %s" % (seg, expr)) if seg in ("fs", "gs") else expr
        parts = []
        if base:
            parts.append("c." + self.reg64(base))
        if index:
            inn = self.rn(index)
            if inn not in ("eiz", "riz", "nop"):
                parts.append("(c.%s * %d)" % (self.reg64(index), op.mem.scale or 1))
        expr = " + ".join(parts) if parts else "0"
        if disp > 0:
            expr += " + 0x%Xull" % disp
        elif disp < 0:
            expr += " - 0x%Xull" % (-disp)
        expr = "(%s)" % expr
        if seg in ("fs", "gs"):
            expr = "c.%s_base + %s" % (seg, expr)
        return expr

    def mem_read(self, insn, op, kind, size):
        ea = self.mem_ea(insn, op)
        if kind == "i":
            return {1: "l8", 2: "l16", 4: "l32", 8: "l64"}[size] + "(" + ea + ")"
        if kind == "s":
            return {1: "(int8_t)l8", 2: "(int16_t)l16", 4: "(int32_t)l32", 8: "(int64_t)l64"}[size] + "(" + ea + ")"
        if kind == "f32":
            return "lf32(%s)" % ea
        if kind == "f64":
            return "lf64(%s)" % ea
        if kind == "ps":
            return "lps(%s)" % ea
        if kind == "pd":
            return "lpd(%s)" % ea
        if kind == "dq":
            return "ldq(%s)" % ea
        if kind == "ss":
            return "_mm_load_ss((const float*)xlate(%s))" % ea
        if kind == "sd":
            return "_mm_load_sd((const double*)xlate(%s))" % ea
        if kind == "x87_32":
            return "(AcQuad)lf32(%s)" % ea
        if kind == "x87_64":
            return "(AcQuad)lf64(%s)" % ea
        if kind == "x87_80":
            return "(AcQuad)fpu_ld80((const uint8_t*)xlate(%s))" % ea
        raise ValueError("mem_read kind " + kind)

    def mem_write(self, insn, op, expr, kind, size):
        ea = self.mem_ea(insn, op)
        if kind == "i":
            return {1: "s8", 2: "s16", 4: "s32", 8: "s64"}[size] + "(" + ea + ", (uint%d_t)(%s));" % (size * 8, expr)
        if kind == "f32":
            return "sf32(%s, (float)(%s));" % (ea, expr)
        if kind == "f64":
            return "sf64(%s, (double)(%s));" % (ea, expr)
        if kind == "ps":
            return "sps(%s, %s);" % (ea, expr)
        if kind == "pd":
            return "spd(%s, %s);" % (ea, expr)
        if kind == "dq":
            return "sdq(%s, %s);" % (ea, expr)
        if kind == "ss":
            return "_mm_store_ss((float*)xlate(%s), %s);" % (ea, expr)
        if kind == "sd":
            return "_mm_store_sd((double*)xlate(%s), %s);" % (ea, expr)
        if kind == "x87_32":
            return "sf32(%s, (float)(%s));" % (ea, expr)
        if kind == "x87_64":
            return "sf64(%s, (double)(%s));" % (ea, expr)
        if kind == "x87_80":
            return "fpu_st80((uint8_t*)xlate(%s), (long double)(%s));" % (ea, expr)
        raise ValueError("mem_write kind " + kind)

    def read_op(self, insn, op, kind="i", size=None):
        if op.type == X86_OP_REG:
            if self.is_gpr(op.reg):
                return self.read_gpr(op.reg)
            n = self.rn(op.reg)
            if n in XMM_REGS:
                i, hi = XMM_REGS[n]
                return ("c.ymm_hi[%d].%s" % (i, kind)) if hi else ("c.xmm[%d].%s" % (i, kind))
            if n.startswith("st"):
                return "fst(c, %d)" % self.st_index(n)
            return "0"
        if op.type == X86_OP_IMM:
            return self.imm(op.imm, size or op.size or 8)
        if op.type == X86_OP_MEM:
            return self.mem_read(insn, op, kind, size or op.size or 8)
        return "0"

    def write_op(self, insn, op, expr, kind="i", size=None):
        if op.type == X86_OP_REG:
            if self.is_gpr(op.reg):
                return self.write_gpr(op.reg, expr)
            n = self.rn(op.reg)
            if n in XMM_REGS:
                i, hi = XMM_REGS[n]
                if hi:
                    return "c.ymm_hi[%d].%s = %s;" % (i, kind, expr)
                return "c.xmm[%d].%s = %s;" % (i, kind, expr)
            return "/* unsupported register dest */"
        if op.type == X86_OP_MEM:
            return self.mem_write(insn, op, expr, kind, size or op.size or 8)
        return "/* unsupported dest */"

    def st_index(self, name):
        if name in ("st", "st(0)", "st0"):
            return 0
        digits = "".join(ch for ch in name if ch.isdigit())
        return int(digits) if digits else 0

    def op_size(self, op):
        if op.type == X86_OP_REG:
            if self.is_gpr(op.reg):
                return self.gpr_size(op.reg)
            n = self.rn(op.reg)
            if n.startswith("xmm"):
                return 16
            if n.startswith("ymm"):
                return 32
        return op.size or 8

    def dest_size(self, op):
        return self.op_size(op)

    # ------------------------------------------------------------ helpers
    def stack_push(self, out, expr):
        out.append("push64(c, (uint64_t)(%s));" % expr)

    def stack_pop(self, out, op, width=8):
        if op.type == X86_OP_REG:
            out.append(self.write_gpr(op.reg, "pop64(c)"))
        else:
            out.append("{ uint64_t _pv = pop64(c); %s }" % self.mem_write(None, op, "_pv", "i", width))

    def emit_cond_branch(self, insn, out, cc, target, taken_label=True):
        cond = "cond(c.flags, %d)" % cc
        if target is not None and self.in_func(target):
            out.append("if (%s) goto L_%08X;" % (cond, target))
        else:
            out.append("if (%s) { ac_dispatch(c, 0x%Xull); return; }" % (cond, target or 0))

    def in_func(self, target):
        return target in self.cur_labels

    # ------------------------------------------------------------ main
    def emit(self, insn, out):
        self.stats["insns"] += 1
        for var, expr in self.switch_captures.get(insn.address, ()):
            out.append("%s = (uint64_t)(%s);" % (var, expr))
        mn = insn.mnemonic
        # prefixes represented in the mnemonic string by Capstone
        if mn.startswith("bnd "):
            mn = mn[4:]
        if mn.startswith(("rep ", "repe ", "repne ")):
            return self.emit_string(insn, out, mn)
        if mn.startswith("lock "):
            return self.emit_arith(insn, out, mn[5:], True)
        base = mn[1:] if mn.startswith("v") else mn
        simd_extra = ("comiss", "ucomiss", "comisd", "ucomisd", "blendvps", "blendvpd",
                      "pblendvb", "pmovmskb", "pextrw", "pextrd", "pextrq", "pinsrw",
                      "pinsrb", "pinsrd", "pinsrq", "aesenc", "aesenclast", "aesdec",
                      "aesdeclast", "aesimc", "aeskeygenassist", "movmskps", "movmskpd",
                      "crc32", "pcmpeqq", "ptest", "movntps", "movntpd", "movntdq", "movnti",
                      "ldmxcsr", "stmxcsr")
        fma = base.startswith(("fmadd", "fmsub", "fnmadd", "fnmsub"))
        if mn == "vzeroupper":
            return self.emit_sse(insn, out, mn)
        if fma or base in SSE_BIN or base in SSE_UNARY or base in SSE_SHUF \
                or base in SSE_MOVES or base in INT_BIN or base in INT_IMM_SHIFT \
                or base in INT_UNARY or base in SSE_CVT or base in SSE_GP_TO_XMM \
                or base in SSE_XMM_TO_GP or base in simd_extra:
            return self.emit_sse(insn, out, mn)
        if mn.startswith("f") and self.is_x87(mn):
            return self.emit_x87(insn, out, mn)
        return self.emit_core(insn, out, mn)

    def is_x87(self, mn):
        return mn in ("fld", "fst", "fstp", "fild", "fist", "fistp", "fisttp",
                      "fadd", "fsub", "fmul", "fdiv", "faddp", "fsubp", "fmulp", "fdivp",
                      "fsubr", "fdivr", "fsubrp", "fdivrp", "fiadd", "fisub", "fisubr",
                      "fimul", "fidiv", "fidivr", "ficom", "ficomp",
                      "fchs", "fabs", "fsqrt",
                      "fxch", "fldz", "fld1", "fldpi", "fucomi", "fcomi", "fucomip",
                      "fcomip", "fucompp", "fcomp", "fcom", "fnstcw", "fldcw", "fnstsw",
                      "fcmovb", "fcmove", "fcmovbe", "fcmovu", "fcmovnb", "fcmovne",
                      "fcmovnbe", "fcmovnu", "fnclex", "fnstenv", "fldenv", "fnsave",
                      "frstor", "fwait", "fbld", "fbstp", "fisttp", "fprem", "fprem1",
                      "f2xm1", "fyl2x", "fpatan", "fscale", "frndint", "fxam", "ftst",
                      "fdecstp", "fincstp", "ffree", "finit", "fninit")

    # ------------------------------------------------------------ core
    def emit_core(self, insn, out, mn):
        ops = insn.operands
        n = len(ops)
        c = insn
        def rd(i, kind="i", size=None):
            return self.read_op(c, ops[i], kind, size)
        def wr(i, e, kind="i", size=None):
            return self.write_op(c, ops[i], e, kind, size)

        if mn in ("nop", "endbr64", "pause", "prefetchnta", "prefetcht0", "prefetcht1",
                  "prefetcht2", "prefetchw", "lfence", "mfence", "sfence", "wait", "fwait",
                  "cld", "std", "cli", "sti"):
            if mn in ("lfence", "mfence", "sfence"):
                out.append("std::atomic_thread_fence(std::memory_order_seq_cst);")
            elif mn in ("cld", "std"):
                out.append("c.flags.df = %d;" % (1 if mn == "std" else 0))
            return
        if mn == "stc":
            out.append("c.flags.cf = 1;"); return
        if mn == "clc":
            out.append("c.flags.cf = 0;"); return
        if mn == "cmc":
            out.append("c.flags.cf ^= 1;"); return
        if mn == "lsl":
            w = self.gpr_size(ops[0].reg)
            out.append("{ uint32_t _lsl = 0; c.flags.zf = (_lsl == 0); %s }" %
                       self.write_gpr(ops[0].reg, "0xffffffffu"))
            return

        if mn == "mov":
            return self.emit_mov(insn, out)
        if mn == "movabs":
            if ops[0].type == X86_OP_REG and ops[1].type == X86_OP_IMM:
                out.append(self.write_gpr(ops[0].reg, self.imm(ops[1].imm, 8)))
            else:
                return self.emit_mov(insn, out)
            return
        if mn in ("movzx", "movsx", "movsxd"):
            ssize = self.op_size(ops[1])
            src = self.read_op(c, ops[1], "i", ssize)
            dsize = self.dest_size(ops[0])
            if mn == "movzx":
                e = "(uint64_t)(uint%d_t)(%s)" % (ssize * 8, src)
            elif mn == "movsx":
                e = "(uint64_t)(int%d_t)(%s)" % (ssize * 8, src)
            else:
                e = "(uint64_t)(int64_t)(int32_t)(%s)" % src
            if dsize == 4:
                e = "(uint32_t)(%s)" % e
            out.append(self.write_gpr(ops[0].reg, e))
            return
        if mn == "lea":
            out.append(self.write_gpr(ops[0].reg, self.mem_ea(insn, ops[1])))
            return
        if mn == "xchg":
            if ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
                a, b = ops[0].reg, ops[1].reg
                tmp = "_xchg_tmp"
                out.append("{ uint64_t %s = (uint64_t)%s; %s %s }" %
                           (tmp, self.read_gpr(a), self.write_gpr(a, self.read_gpr(b)),
                            self.write_gpr(b, tmp)))
            else:
                mi = 0 if ops[0].type == X86_OP_MEM else 1
                ri = 1 - mi
                w = self.gpr_size(ops[ri].reg)
                ty = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[w]
                out.append("{ %s _xv = (%s)%s; %s _xo = atomic_xchg<%s>(%s, _xv); %s }" %
                           (ty, ty, self.read_gpr(ops[ri].reg),
                            ty, ty, self.mem_ea(insn, ops[mi]),
                            self.write_gpr(ops[ri].reg, "_xo")))
            return
        if mn == "bswap":
            out.append(self.write_gpr(ops[0].reg, "bswapv(%s, %d)" % (rd(0), self.gpr_size(ops[0].reg))))
            return
        if mn in ("push", "pop"):
            if mn == "push":
                if n == 0:
                    return
                if ops[0].type == X86_OP_IMM:
                    self.stack_push(out, self.imm(ops[0].imm, 8))
                else:
                    self.stack_push(out, rd(0))
            else:
                self.stack_pop(out, ops[0])
            return
        if mn == "pushfq":
            out.append("ac_pushfq(c);"); return
        if mn == "popfq":
            out.append("ac_popfq(c);"); return
        if mn == "lahf":
            out.append("ac_lahf(c);"); return
        if mn == "sahf":
            out.append("ac_sahf(c);"); return
        if mn in ("cdqe",):
            out.append("c.rax = (uint64_t)(int64_t)(int32_t)c.eax;"); return
        if mn in ("cwde",):
            out.append("c.rax = (uint32_t)(int32_t)(int16_t)c.ax;"); return
        if mn in ("cbw",):
            out.append("c.ax = (uint16_t)(int16_t)(int8_t)c.al;"); return
        if mn in ("cqo",):
            out.append("c.rdx = (c.rax & 0x8000000000000000ull) ? ~0ull : 0ull;"); return
        if mn in ("cdq",):
            out.append("c.rdx = (c.eax & 0x80000000u) ? 0xffffffffull : 0ull;"); return
        if mn in ("cwd",):
            out.append("c.dx = (c.ax & 0x8000u) ? 0xffffu : 0u;"); return
        if mn == "xlatb":
            out.append("c.al = l8(c.rbx + (uint64_t)c.al);"); return
        if mn == "enter":
            out.append("ac_enter(c, %d, %d);" % (ops[0].imm & 0xffff, ops[1].imm & 0xff)); return
        if mn == "leave":
            out.append("c.rsp = c.rbp; c.rbp = pop64(c);"); return
        if mn in ("rdtsc", "rdtscp"):
            out.append("ac_rdtsc(c);"); return
        if mn == "cpuid":
            out.append("ac_cpuid(c, c.eax, c.ecx);"); return
        if mn in ("xgetbv",):
            out.append("ac_xgetbv(c, (uint32_t)c.ecx);"); return

        if mn in ("add", "sub", "adc", "sbb", "and", "or", "xor", "cmp", "test", "inc",
                  "dec", "neg", "not", "shl", "sal", "shr", "sar", "rol", "ror", "rcl",
                  "rcr", "shld", "shrd", "bt", "bts", "btr", "btc", "imul", "mul", "div",
                  "idiv", "xadd", "cmpxchg", "cmpxchg16b", "bsf", "bsr", "popcnt",
                  "rdrand", "rdseed"):
            return self.emit_arith(insn, out, mn, False)

        if mn == "jmp" or mn == "ljmp":
            if n == 0:
                return
            sw = self.switches_by_insn.get(insn.address)
            if sw and ops[0].type != X86_OP_IMM:
                self.stats["switch_jumps"] += 1
                sv = sw.get("var")
                out.append("{ uint64_t _sid = (uint64_t)(%s); switch (_sid) {" %
                           (sv if sv else sw["index"]))
                for val, t in sw["cases"]:
                    if self.in_func(t):
                        out.append("case %d: goto L_%08X;" % (val, t))
                    else:
                        out.append("case %d: ac_dispatch(c, 0x%Xull); return;" % (val, t))
                out.append("default: unknown_target(c, _sid); } }")
                return
            if ops[0].type == X86_OP_IMM:
                t = int(ops[0].imm)
                if self.in_func(t):
                    out.append("goto L_%08X;" % t)
                else:
                    out.append("ac_dispatch(c, 0x%Xull); return;" % t)
            elif ops[0].type == X86_OP_MEM:
                ea = self.mem_ea(insn, ops[0])
                iat = self.iat_target(insn, ops[0])
                if iat is not None:
                    # Tail jump into an import: the imported routine performs a
                    # ret, which consumes the return address already on the
                    # guest stack.
                    out.append("c.rip = 0x%Xull; acimp_%04d(c); c.rsp += 8; return;" %
                               (insn.address, iat))
                else:
                    out.append("ac_dispatch(c, l64(%s)); return;" % ea)
            else:
                out.append("ac_dispatch(c, %s); return;" % rd(0))
            return
        if mn in CC:
            t = int(ops[0].imm)
            out.append("if (cond(c.flags, %d)) %s" %
                       (CC[mn], "goto L_%08X;" % t if self.in_func(t)
                        else "{ ac_dispatch(c, 0x%Xull); return; }" % t))
            return
        if mn in ("jrcxz", "jecxz", "jcxz"):
            t = int(ops[0].imm)
            out.append("if (c.rcx == 0) %s" % ("goto L_%08X;" % t if self.in_func(t)
                                               else "{ ac_dispatch(c, 0x%Xull); return; }" % t))
            return
        if mn in ("loop", "loope", "loopne"):
            t = int(ops[0].imm)
            cond = {"loop": "c.rcx != 0", "loope": "c.rcx != 0 && c.flags.zf",
                    "loopne": "c.rcx != 0 && !c.flags.zf"}[mn]
            out.append("c.rcx--; if (%s) %s" % (cond, "goto L_%08X;" % t if self.in_func(t)
                                                 else "{ ac_dispatch(c, 0x%Xull); return; }" % t))
            return
        if mn.startswith("set") and mn[3:] in COND:
            out.append(self.write_op(insn, ops[0], "cond(c.flags, %d) ? 1 : 0" % COND[mn[3:]], "i", 1))
            return
        if mn.startswith("cmov") and mn[4:] in COND:
            w = self.op_size(ops[0])
            src = self.read_op(insn, ops[1], "i", w)
            out.append("if (cond(c.flags, %d)) { %s }" %
                       (COND[mn[4:]], self.write_op(insn, ops[0], src, "i", w)))
            return
        if mn == "call":
            ret = insn.address + insn.size
            if ops[0].type == X86_OP_IMM:
                t = int(ops[0].imm)
                self.stack_push(out, "0x%Xull" % ret)
                if t in self.func_rvas:
                    out.append("sub_%08X(c);" % t)
                else:
                    self.stats["unknown_direct"] += 1
                    out.append("ac_dispatch(c, 0x%Xull);" % t)
            elif ops[0].type == X86_OP_MEM:
                iat = self.iat_target(insn, ops[0])
                self.stack_push(out, "0x%Xull" % ret)
                if iat is not None:
                    # The shim returns like the imported routine: pop the
                    # return address pushed above, then fall through.
                    out.append("c.rip = 0x%Xull; acimp_%04d(c); c.rsp += 8;" %
                               (insn.address, iat))
                else:
                    self.stats["indirect_calls"] += 1
                    out.append("ac_dispatch(c, l64(%s));" % self.mem_ea(insn, ops[0]))
            else:
                self.stack_push(out, "0x%Xull" % ret)
                self.stats["indirect_calls"] += 1
                out.append("ac_dispatch(c, %s);" % rd(0))
            return
        if mn in ("ret", "retn"):
            imm = int(ops[0].imm) if n else 0
            out.append("c.rsp += 8 + %d; return;" % imm); return
        if mn in ("retf", "retfq", "iret", "iretd", "iretq", "int3", "int1", "int", "ud2",
                  "hlt", "syscall", "sysenter", "sysexit", "swapgs"):
            out.append('c.rip = 0x%Xull; unsupported_insn(c, 0x%Xull, "%s");' % (insn.address, insn.address, mn))
            return
        if mn in ("in", "out", "invd", "wbinvd", "invlpg"):
            out.append("/* privileged/port I/O ignored */"); return
        if mn in ("movbe",):
            w = self.dest_size(ops[0])
            out.append(self.write_gpr(ops[0].reg, "bswapv(%s, %d)" % (rd(1, "i", w), w))); return
        if mn in ("rdrand", "rdseed"):
            out.append("ac_rdtsc(c); c.flags.cf = 1;"); return

        self.stats["unsupported"] += 1
        out.append('c.rip = 0x%Xull; unsupported_insn(c, 0x%Xull, "%s");' % (insn.address, insn.address, mn))

    def iat_target(self, insn, op):
        if op.type != X86_OP_MEM:
            return None
        if not op.mem.base or self.rn(op.mem.base) not in ("rip", "eip"):
            return None
        if op.mem.index:
            return None
        va = insn.address + insn.size + int(op.mem.disp)
        return self.imports_by_iat.get(va)

    def emit_mov(self, insn, out):
        ops = insn.operands
        d, s = ops[0], ops[1]
        if s.type == X86_OP_IMM:
            w = self.dest_size(d)
            out.append(self.write_op(insn, d, self.imm(s.imm, w), "i", w)); return
        if d.type == X86_OP_MEM:
            w = self.op_size(s)
            e = self.read_op(insn, s, "i", w)
            out.append(self.mem_write(insn, d, e, "i", w)); return
        if d.type == X86_OP_REG:
            w = self.gpr_size(d.reg)
            e = self.read_op(insn, s, "i", w)
            out.append(self.write_gpr(d.reg, e)); return

    def emit_string(self, insn, out, mn):
        parts = mn.split()
        base = parts[-1]
        repe = "repne" not in parts and "rep" in parts
        elem = {"movsb": 1, "movsw": 2, "movsd": 4, "movsq": 8,
                "stosb": 1, "stosw": 2, "stosd": 4, "stosq": 8,
                "lodsb": 1, "lodsw": 2, "lodsd": 4, "lodsq": 8,
                "scasb": 1, "scasw": 2, "scasd": 4, "scasq": 8,
                "cmpsb": 1, "cmpsw": 2, "cmpsd": 4, "cmpsq": 8,
                "insb": 1, "insw": 2, "insd": 4, "outsb": 1, "outsw": 2, "outsd": 4}.get(base)
        if elem is None:
            out.append("/* unknown string op */"); return
        if base.startswith("movs"):
            out.append("rep_movs(c, %d);" % elem)
        elif base.startswith("stos"):
            out.append("rep_stos(c, %d);" % elem)
        elif base.startswith("lods"):
            out.append("lods(c, %d);" % elem)
        elif base.startswith("scas"):
            out.append("rep_scas(c, %d, %d);" % (elem, 1 if repe else 0))
        elif base.startswith("cmps"):
            out.append("rep_cmps(c, %d, %d);" % (elem, 1 if repe else 0))
        elif base.startswith("ins"):
            out.append("rep_ins(c, %d);" % elem)
        elif base.startswith("outs"):
            out.append("rep_outs(c, %d);" % elem)

    # ------------------------------------------------------------ arith
    def emit_arith(self, insn, out, mn, locked):
        ops = insn.operands
        n = len(ops)
        def rd(i, kind="i", size=None):
            return self.read_op(insn, ops[i], kind, size)
        def wr(i, e, kind="i", size=None):
            return self.write_op(insn, ops[i], e, kind, size)

        if mn in ("add", "sub", "and", "or", "xor"):
            w = self.op_size(ops[0])
            fn = {"add": "addv", "sub": "subv", "and": "andv", "or": "orv", "xor": "xorv"}[mn]
            if locked and ops[0].type == X86_OP_MEM:
                ty = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[w]
                afn = {"add": "atomic_add", "sub": "atomic_sub", "and": "atomic_and",
                       "or": "atomic_or", "xor": "atomic_xor"}[mn]
                out.append("%s<%s>(c, %s, (%s)%s, %d);" %
                           (afn, ty, self.mem_ea(insn, ops[0]), ty, rd(1), w))
                return
            av = rd(0, "i", w)
            bv = rd(1, "i", w)
            r = "%s(c, %s, %s, %d)" % (fn, av, bv, w)
            out.append(wr(0, r, "i", w)); return
        if mn in ("adc", "sbb"):
            w = self.op_size(ops[0])
            fn = "adcv" if mn == "adc" else "sbbv"
            av = rd(0, "i", w); bv = rd(1, "i", w)
            out.append(wr(0, "%s(c, %s, %s, %d)" % (fn, av, bv, w), "i", w)); return
        if mn in ("cmp", "test"):
            w = self.op_size(ops[0])
            av = rd(0, "i", w); bv = rd(1, "i", w)
            fn = "subv" if mn == "cmp" else "andv"
            out.append("%s(c, %s, %s, %d);" % (fn, av, bv, w)); return
        if mn in ("inc", "dec"):
            w = self.op_size(ops[0])
            if locked and ops[0].type == X86_OP_MEM:
                out.append("lock_%s(c, %s, %d);" % (mn, self.mem_ea(insn, ops[0]), w)); return
            out.append(wr(0, "%sv(c, %s, %d)" % (mn, rd(0, "i", w), w), "i", w)); return
        if mn in ("neg", "not"):
            w = self.op_size(ops[0])
            fn = "negv" if mn == "neg" else "notv"
            if mn == "not":
                out.append(wr(0, "notv(%s, %d)" % (rd(0, "i", w), w), "i", w))
            else:
                out.append(wr(0, "negv(c, %s, %d)" % (rd(0, "i", w), w), "i", w))
            return
        if mn in ("shl", "sal", "shr", "sar", "rol", "ror", "rcl", "rcr"):
            w = self.op_size(ops[0])
            cnt = rd(1, "i", 1) if ops[1].type == X86_OP_IMM else "(unsigned)(%s & 0xff)" % rd(1, "i", 1)
            fn = {"shl": "shlv", "sal": "shlv", "shr": "shrv", "sar": "sarv",
                  "rol": "rolv", "ror": "rorv", "rcl": "rclv", "rcr": "rcrv"}[mn]
            out.append(wr(0, "%s(c, %s, %s, %d)" % (fn, rd(0, "i", w), cnt, w), "i", w)); return
        if mn in ("shld", "shrd"):
            w = self.op_size(ops[0])
            fn = "shldv" if mn == "shld" else "shrdv"
            out.append(wr(0, "%s(c, %s, %s, %s, %d)" % (fn, rd(0, "i", w), rd(1, "i", w), rd(2, "i", 1), w), "i", w)); return
        if mn in ("bt", "bts", "btr", "btc"):
            w = self.op_size(ops[0])
            fn = {"bt": "btv", "bts": "btsv", "btr": "btrv", "btc": "btcv"}[mn]
            if ops[0].type == X86_OP_MEM:
                if mn == "bt":
                    out.append("%s(c, l%d(%s), (unsigned)%s, %d);" % (fn, w * 8, self.mem_ea(insn, ops[0]), rd(1, "i", 1), w))
                else:
                    out.append("{ uint64_t _bv = l%d(%s); s%d(%s, %s(c, _bv, (unsigned)%s, %d)); }" %
                               (w * 8, self.mem_ea(insn, ops[0]), w * 8, self.mem_ea(insn, ops[0]), fn, rd(1, "i", 1), w))
            elif mn == "bt":
                out.append("%s(c, %s, (unsigned)%s, %d);" % (fn, rd(0, "i", w), rd(1, "i", 1), w))
            else:
                out.append(wr(0, "%s(c, %s, (unsigned)%s, %d)" % (fn, rd(0, "i", w), rd(1, "i", 1), w), "i", w))
            return
        if mn in ("bsf", "bsr", "popcnt"):
            w = self.gpr_size(ops[0].reg)
            fn = {"bsf": "bsfv", "bsr": "bsrv", "popcnt": "popcntv"}[mn]
            out.append(self.write_gpr(ops[0].reg, "%s(c, %s, %d)" % (fn, rd(1, "i", w), w))); return
        if mn == "imul":
            w = self.op_size(ops[0]) if n == 1 else self.gpr_size(ops[0].reg)
            if n == 1:
                out.append("imul1(c, %s, %d);" % (rd(0, "i", w), w))
            elif n == 2:
                out.append(self.write_gpr(ops[0].reg, "imul2(c, %s, %s, %d)" % (rd(0, "i", w), rd(1, "i", w), w)))
            else:
                out.append(self.write_gpr(ops[0].reg, "imul3(c, %s, %s, %d)" % (rd(1, "i", w), rd(2, "i", w), w)))
            return
        if mn == "mul":
            w = self.op_size(ops[0]); out.append("mul1(c, %s, %d);" % (rd(0, "i", w), w)); return
        if mn in ("div", "idiv"):
            w = self.op_size(ops[0]); out.append("div1(c, %s, %d, %d);" % (rd(0, "i", w), w, mn == "idiv")); return
        if mn in ("xadd", "lock xadd"):
            w = self.op_size(ops[0])
            ty = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[w]
            if ops[0].type == X86_OP_MEM:
                out.append("{ %s _old = atomic_add<%s>(c, %s, (%s)%s, %d); %s }" %
                           (ty, ty, self.mem_ea(insn, ops[0]), ty, rd(1), w, wr(1, "_old")))
            else:
                out.append("{ %s _old = atomic_add<%s>(c, (uint64_t)&c.%s, (%s)%s, %d); %s }" %
                           (ty, ty, self.reg64(ops[1].reg), ty, rd(1), w, wr(1, "_old")))
            return
        if mn in ("cmpxchg", "lock cmpxchg"):
            w = self.op_size(ops[0])
            ty = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[w]
            acc = {1: "c.al", 2: "c.ax", 4: "c.rax", 8: "c.rax"}[w]
            accval = {1: "c.al", 2: "c.ax", 4: "c.eax", 8: "c.rax"}[w]
            ea = self.mem_ea(insn, ops[0]) if ops[0].type == X86_OP_MEM else ("(uint64_t)&c." + self.reg64(ops[0].reg))
            out.append("{ %s _cx = atomic_cmpxchg<%s>(c, %s, (%s)%s, (%s)%s, %d); %s = (%s)_cx; }" %
                       (ty, ty, ea, ty, accval, ty, rd(1), w, acc, ty))
            return
        if mn == "cmpxchg16b":
            out.append("cmpxchg16b(c, %s);" % self.mem_ea(insn, ops[0])); return
        if mn in ("rdrand", "rdseed"):
            out.append("ac_rdtsc(c); c.flags.cf = 1;"); return
        self.stats["unsupported"] += 1
        out.append('c.rip = 0x%Xull; unsupported_insn(c, 0x%Xull, "%s");' % (insn.address, insn.address, mn))

    # ------------------------------------------------------------ SSE
    def sse_arg(self, insn, op, view):
        if op.type == X86_OP_REG:
            n = self.rn(op.reg)
            i, hi = XMM_REGS[n]
            return ("c.ymm_hi[%d].%s" % (i, view)) if hi else ("c.xmm[%d].%s" % (i, view))
        if op.type == X86_OP_MEM:
            ea = self.mem_ea(insn, op)
            if view == "f":
                return "lps(%s)" % ea
            if view == "d":
                return "lpd(%s)" % ea
            return "ldq(%s)" % ea
        return "0"

    def sse_dst(self, insn, op, view, val):
        if op.type == X86_OP_REG:
            n = self.rn(op.reg)
            i, hi = XMM_REGS[n]
            return ("c.ymm_hi[%d].%s = %s;" % (i, view, val)) if hi else ("c.xmm[%d].%s = %s;" % (i, view, val))
        ea = self.mem_ea(insn, op)
        if view == "f":
            return "sps(%s, %s);" % (ea, val)
        if view == "d":
            return "spd(%s, %s);" % (ea, val)
        return "sdq(%s, %s);" % (ea, val)

    def arg_hi(self, insn, op, view):
        if op.type == X86_OP_REG:
            i = XMM_REGS[self.rn(op.reg)][0]
            return "c.ymm_hi[%d].%s" % (i, view)
        if op.type == X86_OP_MEM:
            ea = self.mem_ea(insn, op)
            if view == "f":
                return "lps((uint64_t)(%s) + 16)" % ea
            if view == "d":
                return "lpd((uint64_t)(%s) + 16)" % ea
            return "ldq((uint64_t)(%s) + 16)" % ea
        return "0"

    def zero_upper(self, op):
        if op.type != X86_OP_REG:
            return ""
        n = self.rn(op.reg)
        if not n.startswith("xmm"):
            return ""
        return "c.ymm_hi[%d].i = vdupq_n_s32(0);" % XMM_REGS[n][0]

    def emit_sse(self, insn, out, mn):
        ops = insn.operands
        n = len(ops)
        vex = mn.startswith("v")
        base = mn[1:] if vex else mn
        ymm = any(op.type == X86_OP_REG and self.is_ymm(op.reg) for op in ops)
        def arg(op, view):
            return self.sse_arg(insn, op, view)

        # ---- moves
        if base in ("movaps", "movups", "movapd", "movupd", "movdqa", "movdqu"):
            kind = "f" if base.endswith("ps") else "d" if base.endswith("pd") else "i"
            aligned = "a" in base[3:6] or base in ("movaps", "movapd", "movdqa")
            d, s = ops[0], ops[1]
            if d.type == X86_OP_MEM:
                # Store form: mov* [mem], xmm/ymm.  The source operand is the
                # register; mem_ea() must be taken from the destination, or it
                # emits "0" for the register operand (the old lift crash).
                if s.type != X86_OP_REG:
                    self.stats["unsupported"] += 1
                    out.append('c.rip = 0x%Xull; unsupported_insn(c, 0x%Xull, "%s");' %
                               (insn.address, insn.address, mn))
                    return
                if ymm:
                    ea = self.mem_ea(insn, d)
                    si = XMM_REGS[self.rn(s.reg)][0]
                    if kind == "f":
                        out.append("sps(%s, c.xmm[%d].f);" % (ea, si))
                        out.append("sps((%s + 16), c.ymm_hi[%d].f);" % (ea, si))
                    elif kind == "d":
                        out.append("spd(%s, c.xmm[%d].d);" % (ea, si))
                        out.append("spd((%s + 16), c.ymm_hi[%d].d);" % (ea, si))
                    else:
                        out.append("sdq(%s, c.xmm[%d].i);" % (ea, si))
                        out.append("sdq((%s + 16), c.ymm_hi[%d].i);" % (ea, si))
                    return
                out.append(self.sse_dst(insn, d, kind, arg(s, kind)))
                return
            if s.type == X86_OP_REG:
                v = arg(s, kind)
            else:
                ea = self.mem_ea(insn, s)
                if kind == "f":
                    v = ("_mm_load_ps" if aligned else "_mm_loadu_ps") + "((const float*)xlate(%s))" % ea
                elif kind == "d":
                    v = ("_mm_load_pd" if aligned else "_mm_loadu_pd") + "((const double*)xlate(%s))" % ea
                else:
                    v = ("_mm_load_si128" if aligned else "_mm_loadu_si128") + "((const __m128i*)xlate(%s))" % ea
            if ymm:
                dlo = ops[0]
                si = XMM_REGS[self.rn(dlo.reg)][0]
                if s.type == X86_OP_REG:
                    out.append("c.xmm[%d].%s = %s;" % (si, kind, arg(s, kind)))
                    out.append("c.ymm_hi[%d].%s = c.ymm_hi[%d].%s;" % (si, kind, XMM_REGS[self.rn(s.reg)][0], kind))
                else:
                    ea = self.mem_ea(insn, s)
                    if kind == "f":
                        out.append("c.xmm[%d].f = _mm_loadu_ps((const float*)xlate(%s));" % (si, ea))
                        out.append("c.ymm_hi[%d].f = _mm_loadu_ps((const float*)xlate(%s + 16));" % (si, ea))
                    elif kind == "d":
                        out.append("c.xmm[%d].d = _mm_loadu_pd((const double*)xlate(%s));" % (si, ea))
                        out.append("c.ymm_hi[%d].d = _mm_loadu_pd((const double*)xlate(%s + 16));" % (si, ea))
                    else:
                        out.append("c.xmm[%d].i = _mm_loadu_si128((const __m128i*)xlate(%s));" % (si, ea))
                        out.append("c.ymm_hi[%d].i = _mm_loadu_si128((const __m128i*)xlate(%s + 16));" % (si, ea))
                return
            out.append(self.sse_dst(insn, d, kind, v))
            if vex:
                out.append(self.zero_upper(d))
            return

        if base in ("movss", "movsd"):
            view = "f" if base == "movss" else "d"
            d, s = ops[0], ops[1]
            if d.type == X86_OP_REG and s.type == X86_OP_REG:
                intr = "_mm_move_ss" if base == "movss" else "_mm_move_sd"
                out.append(self.sse_dst(insn, d, view, "%s(%s, %s)" % (intr, arg(d, view), arg(s, view))))
            elif d.type == X86_OP_REG:
                ea = self.mem_ea(insn, s)
                ld = "_mm_load_ss((const float*)xlate(%s))" if base == "movss" else "_mm_load_sd((const double*)xlate(%s))"
                out.append(self.sse_dst(insn, d, view, ld % ea))
            else:
                ea = self.mem_ea(insn, d)
                st = "_mm_store_ss((float*)xlate(%s), %s);" if base == "movss" else "_mm_store_sd((double*)xlate(%s), %s);"
                out.append(st % (ea, arg(s, view)))
            if vex and d.type == X86_OP_REG:
                out.append(self.zero_upper(d))
            return

        if base in ("movd", "movq"):
            d, s = ops[0], ops[1]
            if d.type == X86_OP_REG and d.reg and self.is_gpr(d.reg):
                if s.type == X86_OP_MEM:
                    ea = self.mem_ea(insn, s)
                    val = "l%d(%s)" % (32 if base == "movd" else 64, ea)
                else:
                    i = XMM_REGS[self.rn(s.reg)][0]
                    val = "c.xmm[%d].%s[0]" % (i, "u32" if base == "movd" else "u64")
                out.append(self.write_gpr(d.reg, val))
                return
            if s.type == X86_OP_REG and s.reg and self.is_gpr(s.reg):
                intr = "_mm_cvtsi32_si128" if base == "movd" else "_mm_cvtsi64_si128"
                out.append(self.sse_dst(insn, d, "i", "%s((int%s_t)%s)" % (intr, "32" if base == "movd" else "64", self.read_gpr(s.reg))))
                return
            if d.type == X86_OP_REG:
                i = XMM_REGS[self.rn(d.reg)][0]
                if s.type == X86_OP_MEM:
                    ea = self.mem_ea(insn, s)
                    out.append("c.xmm[%d].u64[0] = l%d(%s);" % (i, 32 if base == "movd" else 64, ea))
                    out.append("c.xmm[%d].u64[1] = 0;" % i)
                else:
                    out.append("c.xmm[%d].u64[0] = c.xmm[%d].u64[0];" %
                               (i, XMM_REGS[self.rn(s.reg)][0]))
                    out.append("c.xmm[%d].u64[1] = 0;" % i)
                if vex:
                    out.append(self.zero_upper(d))
                return
            ea = self.mem_ea(insn, d)
            i = XMM_REGS[self.rn(s.reg)][0]
            out.append("s%d(%s, c.xmm[%d].u32[0]);" % (32 if base == "movd" else 64, ea, i))
            return

        if base in ("movlps", "movhps", "movlpd", "movhpd"):
            d, s = ops[0], ops[1]
            hi = base.startswith("movh")
            if d.type == X86_OP_MEM:
                i = XMM_REGS[self.rn(s.reg)][0]
                out.append("s64(%s, c.xmm[%d].u64[%d]);" % (self.mem_ea(insn, d), i, 1 if hi else 0))
            else:
                i = XMM_REGS[self.rn(d.reg)][0]
                out.append("c.xmm[%d].u64[%d] = l64(%s);" % (i, 1 if hi else 0, self.mem_ea(insn, s)))
            return

        if base in ("movhlps", "movlhps"):
            intr = "_mm_movehl_ps" if base == "movhlps" else "_mm_movelh_ps"
            out.append(self.sse_dst(insn, ops[0], "f", "%s(%s, %s)" % (intr, arg(ops[0], "f"), arg(ops[1], "f"))))
            return

        if base == "vzeroupper" or mn == "vzeroupper":
            for i in range(16):
                out.append("c.ymm_hi[%d].i = vdupq_n_s32(0);" % i)
            return

        # ---- FMA
        if base.startswith(("fmadd", "fmsub", "fnmadd", "fnmsub")):
            return self.emit_fma(insn, out, base, ymm)

        # ---- float binary
        if base in SSE_BIN:
            intr, view = SSE_BIN[base]
            d = ops[0]
            if vex and n >= 3:
                a1, a2 = ops[1], ops[2]
            else:
                a1, a2 = d, ops[1]
            if ymm and d.type == X86_OP_REG:
                i = XMM_REGS[self.rn(d.reg)][0]
                out.append("c.xmm[%d].%s = %s(%s, %s);" % (i, view, intr, arg(a1, view), arg(a2, view)))
                out.append("c.ymm_hi[%d].%s = %s(%s, %s);" %
                           (i, view, intr, self.arg_hi(insn, a1, view), self.arg_hi(insn, a2, view)))
            else:
                out.append(self.sse_dst(insn, d, view, "%s(%s, %s)" % (intr, arg(a1, view), arg(a2, view))))
            if vex and not ymm:
                out.append(self.zero_upper(d))
            return

        if base in SSE_UNARY:
            intr, view = SSE_UNARY[base]
            if base in ("sqrtss", "sqrtsd"):
                if base == "sqrtsd":
                    expr = "_mm_sqrt_sd(%s, %s)" % (arg(ops[0], view), arg(ops[1], view))
                else:
                    expr = "_mm_sqrt_ss(%s)" % arg(ops[1], view)
                out.append(self.sse_dst(insn, ops[0], view, expr))
                return
            if ymm and ops[0].type == X86_OP_REG:
                i = XMM_REGS[self.rn(ops[0].reg)][0]
                out.append("c.xmm[%d].%s = %s(%s);" % (i, view, intr, arg(ops[1], view)))
                out.append("c.ymm_hi[%d].%s = %s(%s);" % (i, view, intr, self.arg_hi(insn, ops[1], view)))
            else:
                out.append(self.sse_dst(insn, ops[0], view, "%s(%s)" % (intr, arg(ops[1], view))))
            if vex and not ymm:
                out.append(self.zero_upper(ops[0]))
            return

        if base in SSE_SHUF:
            intr, view = SSE_SHUF[base]
            if base == "pshufb":
                # pshufb xmm1, xmm2/m128: no immediate, mask is in xmm2/m128
                if vex and n >= 3:
                    a1, a2 = ops[1], ops[2]
                else:
                    a1, a2 = ops[0], ops[1]
                out.append(self.sse_dst(insn, ops[0], view, "%s(%s, %s)" % (intr, arg(a1, view), arg(a2, view))))
            else:
                imm = int(ops[-1].imm) if ops[-1].type == X86_OP_IMM else 0
                if base in ("pshufd", "pshuflw", "pshufhw", "roundps", "roundpd"):
                    out.append(self.sse_dst(insn, ops[0], view, "%s(%s, %d)" % (intr, arg(ops[1], view), imm)))
                elif base in ("roundss", "roundsd"):
                    out.append(self.sse_dst(insn, ops[0], view, "%s(%s, %s, %d)" %
                                            (intr, arg(ops[0], view), arg(ops[1], view), imm)))
                else:
                    if vex and n >= 3:
                        a1, a2 = ops[1], ops[2]
                    else:
                        a1, a2 = ops[0], ops[1]
                    out.append(self.sse_dst(insn, ops[0], view, "%s(%s, %s, %d)" %
                                            (intr, arg(a1, view), arg(a2, view), imm)))
            if vex:
                out.append(self.zero_upper(ops[0]))
            return

        if base in ("comiss", "ucomiss", "comisd", "ucomisd"):
            view = "f" if base.endswith("ss") else "d"
            ext = "_mm_cvtss_f32" if view == "f" else "_mm_cvtsd_f64"
            out.append("fpu_compare(c, (AcQuad)%s(%s), (AcQuad)%s(%s));" %
                       (ext, arg(ops[0], view), ext, arg(ops[1], view)))
            return

        if base in ("movmskps", "movmskpd"):
            view = "f" if base.endswith("ps") else "d"
            intr = "_mm_movemask_ps" if base.endswith("ps") else "_mm_movemask_pd"
            out.append(self.write_gpr(ops[0].reg, "%s(%s)" % (intr, arg(ops[1], view))))
            return

        if base == "pmovmskb":
            out.append(self.write_gpr(ops[0].reg, "_mm_movemask_epi8(%s)" % arg(ops[1], "i")))
            return

        if base == "pextrw":
            out.append(self.write_gpr(ops[0].reg, "_mm_extract_epi16(%s, %d)" % (arg(ops[1], "i"), ops[2].imm & 7)))
            return
        if base == "pinsrw":
            v = arg(ops[0], "i")
            src = self.read_op(insn, ops[1], "i", 2)
            out.append(self.sse_dst(insn, ops[0], "i", "_mm_insert_epi16(%s, (int)%s, %d)" % (v, src, ops[2].imm & 7)))
            return
        if base in ("pextrb", "pextrd", "pextrq"):
            w = {"pextrb": 8, "pextrd": 32, "pextrq": 64}[base]
            fn = {"pextrb": "_mm_extract_epi8", "pextrd": "_mm_extract_epi32", "pextrq": "_mm_extract_epi64"}[base]
            out.append(self.write_gpr(ops[0].reg, "%s(%s, %d)" % (fn, arg(ops[1], "i"), ops[2].imm & 15)))
            return
        if base in ("pinsrb", "pinsrd", "pinsrq"):
            fn = {"pinsrb": "_mm_insert_epi8", "pinsrd": "_mm_insert_epi32", "pinsrq": "_mm_insert_epi64"}[base]
            out.append(self.sse_dst(insn, ops[0], "i",
                                    "%s(%s, (int64_t)%s, %d)" % (fn, arg(ops[0], "i"),
                                                                 self.read_op(insn, ops[1], "i", ops[1].size or 4),
                                                                 ops[2].imm & 15)))
            return
        if base in ("blendvps", "blendvpd", "pblendvb"):
            view = "f" if base == "blendvps" else "d" if base == "blendvpd" else "i"
            fn = {"blendvps": "_mm_blendv_ps", "blendvpd": "_mm_blendv_pd", "pblendvb": "_mm_blendv_epi8"}[base]
            mask = "c.xmm[0].%s" % view
            out.append(self.sse_dst(insn, ops[0], view, "%s(%s, %s, %s)" %
                                    (fn, arg(ops[0], view), arg(ops[1], view), mask)))
            return

        # ---- integer binary
        if base in INT_BIN:
            intr = INT_BIN[base]
            d = ops[0]
            if vex and n >= 3:
                a1, a2 = ops[1], ops[2]
            else:
                a1, a2 = d, ops[1]
            shift_ops = ("psllw", "pslld", "psllq", "psrlw", "psrld", "psrlq", "psraw", "psrad")
            imm_op = None
            if base in shift_ops and base in INT_IMM_SHIFT:
                if vex and n >= 3 and ops[2].type == X86_OP_IMM:
                    imm_op = ops[2]
                elif not vex and n >= 2 and ops[1].type == X86_OP_IMM:
                    imm_op = ops[1]
            if imm_op is not None:
                expr = "%s(%s, %d)" % (INT_IMM_SHIFT[base], arg(a1, "i"), imm_op.imm & 0xff)
                if ymm and d.type == X86_OP_REG:
                    i = XMM_REGS[self.rn(d.reg)][0]
                    out.append("c.xmm[%d].i = %s;" % (i, expr))
                    out.append("c.ymm_hi[%d].i = %s(%s, %d);" %
                               (i, INT_IMM_SHIFT[base], self.arg_hi(insn, a1, "i"), imm_op.imm & 0xff))
                else:
                    out.append(self.sse_dst(insn, d, "i", expr))
            else:
                expr = "%s(%s, %s)" % (intr, arg(a1, "i"), arg(a2, "i"))
                if ymm and d.type == X86_OP_REG:
                    i = XMM_REGS[self.rn(d.reg)][0]
                    out.append("c.xmm[%d].i = %s;" % (i, expr))
                    out.append("c.ymm_hi[%d].i = %s(%s, %s);" %
                               (i, intr, self.arg_hi(insn, a1, "i"), self.arg_hi(insn, a2, "i")))
                else:
                    out.append(self.sse_dst(insn, d, "i", expr))
            if vex and not ymm:
                out.append(self.zero_upper(d))
            return

        if base in INT_IMM_SHIFT:
            imm = int(ops[1].imm) & 0xff if len(ops) > 1 and ops[1].type == X86_OP_IMM else 0
            out.append(self.sse_dst(insn, ops[0], "i", "%s(%s, %d)" %
                                    (INT_IMM_SHIFT[base], arg(ops[0], "i"), imm)))
            return

        if base in INT_UNARY and INT_UNARY[base]:
            out.append(self.sse_dst(insn, ops[0], "i", "%s(%s)" % (INT_UNARY[base], arg(ops[1], "i"))))
            return

        # ---- conversions
        if base in SSE_CVT:
            intr, sv, dv, two = SSE_CVT[base]
            if two:
                out.append(self.sse_dst(insn, ops[0], dv, "%s(%s, %s)" % (intr, arg(ops[0], dv), arg(ops[1], sv))))
            else:
                out.append(self.sse_dst(insn, ops[0], dv, "%s(%s)" % (intr, arg(ops[1], sv))))
            return
        if base in SSE_GP_TO_XMM:
            i32, i64, view = SSE_GP_TO_XMM[base]
            s = ops[1]
            w = self.op_size(s)
            if s.type == X86_OP_REG and self.rn(s.reg).startswith(("xmm", "ymm")):
                i, hi = XMM_REGS[self.rn(s.reg)]
                val = "c.%s[%d].u%d[0]" % ("ymm_hi" if hi else "xmm", i, 32 if w <= 4 else 64)
            else:
                val = self.read_op(insn, s, "i", w)
            out.append(self.sse_dst(insn, ops[0], view, "%s(%s, (%s)%s)" %
                                    (i32 if w <= 4 else i64, arg(ops[0], view),
                                     "int32_t" if w <= 4 else "int64_t", val)))
            return
        if base in SSE_XMM_TO_GP:
            i32, i64 = SSE_XMM_TO_GP[base]
            w = self.gpr_size(ops[0].reg)
            view = "f" if "ss" in base else "d"
            out.append(self.write_gpr(ops[0].reg, "%s(%s)" % (i32 if w <= 4 else i64, arg(ops[1], view))))
            return

        if base == "crc32":
            w = self.op_size(ops[1])
            out.append(self.write_gpr(ops[0].reg, "crc32v((uint32_t)%s, %s, %d)" %
                                      (self.read_gpr(ops[0].reg), self.read_op(insn, ops[1], "i", w), w * 8)))
            return

        if base.startswith("aes"):
            if base == "aeskeygenassist":
                out.append(self.sse_dst(insn, ops[0], "i", "_mm_aeskeygenassist_si128(%s, %d)" %
                                        (arg(ops[1], "i"), ops[2].imm & 0xff)))
            elif base == "aesimc":
                # aesimc is unary: aesimc xmm1, xmm2/m128
                out.append(self.sse_dst(insn, ops[0], "i", "_mm_aesimc_si128(%s)" %
                                        arg(ops[1], "i")))
            else:
                # aesenc, aesenclast, aesdec, aesdeclast are binary
                fn = {"aesenc": "_mm_aesenc_si128", "aesenclast": "_mm_aesenclast_si128",
                      "aesdec": "_mm_aesdec_si128", "aesdeclast": "_mm_aesdeclast_si128"}[base]
                out.append(self.sse_dst(insn, ops[0], "i", "%s(%s, %s)" %
                                        (fn, arg(ops[0], "i"), arg(ops[1], "i"))))
            return

        if base == "ptest":
            out.append("{ __m128i _pa = %s, _pb = %s; c.flags.zf = _mm_testz_si128(_pa, _pb); c.flags.cf = _mm_testc_si128(_pa, _pb); }" %
                       (arg(ops[0], "i"), arg(ops[1], "i")))
            return

        if base in ("movntps", "movntpd", "movntdq"):
            view = "f" if base == "movntps" else "d" if base == "movntpd" else "i"
            fn = {"movntps": "_mm_stream_ps", "movntpd": "_mm_stream_pd",
                  "movntdq": "_mm_stream_si128"}[base]
            cast = {"movntps": "float", "movntpd": "double", "movntdq": "__m128i"}[base]
            out.append("%s((%s*)xlate(%s), %s);" %
                       (fn, cast, self.mem_ea(insn, ops[0]), arg(ops[1], view)))
            return

        if base == "movnti":
            w = self.op_size(ops[1])
            out.append("s%d(%s, %s);" % (min(w * 8, 64), self.mem_ea(insn, ops[0]),
                                         self.read_op(insn, ops[1], "i", w)))
            return

        if base == "ldmxcsr":
            out.append("c.mxcsr = l32(%s);" % self.mem_ea(insn, ops[0]))
            return

        if base == "stmxcsr":
            out.append("s32(%s, c.mxcsr);" % self.mem_ea(insn, ops[0]))
            return

        self.stats["unsupported"] += 1
        out.append('c.rip = 0x%Xull; unsupported_insn(c, 0x%Xull, "%s");' % (insn.address, insn.address, mn))

    def emit_fma(self, insn, out, base, ymm):
        ops = insn.operands
        order = base[5:8]
        neg = base.startswith("fn")
        sub = "sub" in base[3:5]
        sfx = base[-2:]
        view = "d" if sfx == "sd" else "f"
        ty = "d" if sfx == "sd" else "f"
        mul = "_mm_mul_sd" if sfx == "sd" else "_mm_mul_ss"
        add = "_mm_sub_sd" if sub else "_mm_add_sd"
        if sfx == "ss":
            add = "_mm_sub_ss" if sub else "_mm_add_ss"
        d = ops[0]
        a = self.sse_arg(insn, ops[1], ty)
        b = self.sse_arg(insn, ops[2], ty)
        dv = self.sse_arg(insn, d, ty)
        if order == "132":
            prod = "%s(%s, %s)" % (mul, a, b)
            acc = dv
        elif order == "231":
            prod = "%s(%s, %s)" % (mul, a, dv)
            acc = b
        else:
            prod = "%s(%s, %s)" % (mul, dv, a)
            acc = b
        if neg:
            zero = "_mm_setzero_pd()" if sfx == "sd" else "_mm_setzero_ps()"
            prod = "_mm_sub_%s(%s, %s)" % (sfx, zero, prod)
        expr = "%s(%s, %s)" % (add, prod, acc)
        out.append(self.sse_dst(insn, d, view, expr))

    # ------------------------------------------------------------ x87
    def emit_x87(self, insn, out, mn):
        ops = insn.operands
        n = len(ops)
        def st(i):
            return "fst(c, %d)" % i
        def src_int():
            op = ops[0]
            w = self.op_size(op)
            return self.read_op(insn, op, "s", w)
        if mn == "fld":
            if ops[0].type == X86_OP_REG:
                out.append("fpu_push(c, (AcQuad)%s);" % st(self.st_index(self.rn(ops[0].reg))))
            else:
                w = self.op_size(ops[0])
                kind = "x87_80" if w >= 10 else "x87_64" if w == 8 else "x87_32"
                out.append("fpu_push(c, %s);" % self.mem_read(insn, ops[0], kind, w))
            return
        if mn in ("fst", "fstp"):
            pop = mn == "fstp"
            if n == 1 and ops[0].type == X86_OP_REG:
                out.append("%s = %s;" % (st(self.st_index(self.rn(ops[0].reg))), st(0)))
            elif n == 1:
                w = self.op_size(ops[0])
                kind = "x87_64" if w == 8 else "x87_32"
                out.append(self.mem_write(insn, ops[0], st(0), kind, w))
            else:
                out.append("%s = %s;" % (st(self.st_index(self.rn(ops[0].reg))), st(0)))
            if pop:
                out.append("(void)fpu_pop(c);")
            return
        if mn in ("fild", "fist", "fistp", "fisttp"):
            w = self.op_size(ops[0])
            if mn == "fild":
                out.append("fpu_push(c, (AcQuad)%s);" % self.read_op(insn, ops[0], "s", w))
            else:
                out.append("{ __int128 _iv = (__int128)%s; %s }" % (st(0), self.mem_write(insn, ops[0], "_iv", "i", w)))
                if mn != "fist":
                    out.append("(void)fpu_pop(c);")
            return
        if mn in ("fadd", "fsub", "fmul", "fdiv", "fsubr", "fdivr",
                  "faddp", "fsubp", "fmulp", "fdivp", "fsubrp", "fdivrp"):
            opname = mn[:4].rstrip("p")
            base_op = {"fadd": "+", "fsub": "-", "fmul": "*", "fdiv": "/",
                       "fsubr": "-", "fdivr": "/"}[opname]
            rev = mn.startswith("fsubr") or mn.startswith("fdivr")
            pop = mn.endswith("p")
            if n == 1 and ops[0].type == X86_OP_MEM:
                other = self.read_op(insn, ops[0], "x87_64" if self.op_size(ops[0]) == 8 else "x87_32", self.op_size(ops[0]))
                lhs, rhs = (other, st(0)) if rev else (st(0), other)
            else:
                idx = self.st_index(self.rn(ops[0].reg)) if n >= 1 and ops[0].type == X86_OP_REG else 1
                lhs, rhs = (st(idx), st(0)) if rev else (st(0), st(idx))
            expr = "((AcQuad)(%s) %s (AcQuad)(%s))" % (lhs, base_op, rhs)
            if pop:
                out.append("%s = %s; (void)fpu_pop(c);" % (st(1), expr))
            else:
                out.append("%s = %s;" % (st(0), expr))
            return
        if mn in ("fiadd", "fisub", "fisubr", "fimul", "fidiv", "fidivr"):
            other = "(AcQuad)%s" % self.read_op(insn, ops[0], "s", self.op_size(ops[0]))
            base_op = {"fiadd": "+", "fisub": "-", "fisubr": "-", "fimul": "*",
                       "fidiv": "/", "fidivr": "/"}[mn]
            rev = mn in ("fisubr", "fidivr")
            lhs, rhs = ("%s, %s" % (other, st(0))) if rev else ("%s, %s" % (st(0), other))
            out.append("%s = (AcQuad)(%s %s %s);" % (st(0), lhs, base_op, rhs))
            return
        if mn in ("ficom", "ficomp"):
            other = "(AcQuad)%s" % self.read_op(insn, ops[0], "s", self.op_size(ops[0]))
            out.append("fpu_compare(c, %s, %s);" % (st(0), other))
            if mn == "ficomp":
                out.append("(void)fpu_pop(c);")
            return
        if mn in ("fchs", "fabs", "fsqrt"):
            e = {"fchs": "-%s", "fabs": "__builtin_fabsl(%s)", "fsqrt": "__builtin_sqrtl(%s)"}[mn] % st(0)
            out.append("%s = (AcQuad)(%s);" % (st(0), e)); return
        if mn == "fxch":
            i = self.st_index(self.rn(ops[0].reg)) if n else 1
            out.append("{ AcQuad _fx = %s; %s = %s; %s = _fx; }" % (st(0), st(0), st(i), st(i))); return
        if mn in ("fldz", "fld1", "fldpi"):
            v = {"fldz": "0.0", "fld1": "1.0", "fldpi": "3.14159265358979323846"}[mn]
            out.append("fpu_push(c, (AcQuad)(%s));" % v); return
        if mn in ("fucomi", "fcomi", "fucomip", "fcomip"):
            i = self.st_index(self.rn(ops[0].reg)) if n else 1
            out.append("fpu_compare(c, %s, %s);" % (st(0), st(i)))
            if mn.endswith("p"):
                out.append("(void)fpu_pop(c);")
            return
        if mn in ("fcom", "fcomp", "fucompp", "fcompi", "fcompp"):
            i = self.st_index(self.rn(ops[0].reg)) if n else 1
            out.append("fpu_compare(c, %s, %s);" % (st(0), st(i)))
            if mn in ("fcomp", "fucompp", "fcompp"):
                out.append("(void)fpu_pop(c);")
            return
        if mn == "fnstcw":
            out.append(self.mem_write(insn, ops[0], "c.fcw", "i", 2)); return
        if mn == "fldcw":
            out.append("c.fcw = (uint16_t)%s;" % self.read_op(insn, ops[0], "i", 2)); return
        if mn == "fnstsw":
            if ops[0].type == X86_OP_REG:
                out.append("c.ax = 0;")
            else:
                out.append(self.mem_write(insn, ops[0], "0", "i", 2))
            return
        if mn.startswith("fcmov"):
            cc = {"fcmovb": 2, "fcmove": 4, "fcmovbe": 6, "fcmovu": 10,
                  "fcmovnb": 3, "fcmovne": 5, "fcmovnbe": 7, "fcmovnu": 11}[mn]
            i = self.st_index(self.rn(ops[0].reg)) if n else 1
            out.append("if (cond(c.flags, %d)) %s = %s;" % (cc, st(0), st(i))); return
        if mn in ("fnclex", "fwait", "wait", "fnstenv", "fldenv", "fnsave", "frstor",
                  "finit", "fninit", "fdecstp", "fincstp", "ffree"):
            return
        if mn in ("fbld", "fbstp", "fprem", "fprem1", "f2xm1", "fyl2x", "fpatan",
                  "fscale", "frndint", "fxam", "ftst"):
            out.append('c.rip = 0x%Xull; unsupported_insn(c, 0x%Xull, "%s");' % (insn.address, insn.address, mn)); return
        out.append('c.rip = 0x%Xull; unsupported_insn(c, 0x%Xull, "%s");' % (insn.address, insn.address, mn))
