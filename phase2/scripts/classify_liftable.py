import json, os, sys, collections, time
sys.dont_write_bytecode = True
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM, CS_OP_REG, CS_OP_MEM

P1 = r"F:\AC-ORIGIN\phase1\output"
EXE = r"E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe"
pe = pefile.PE(EXE, fast_load=True)
secs = [(s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
data = open(EXE, "rb").read()

def rva_off(rva):
    for va, vs, pr, rs in secs:
        if va <= rva < va + max(vs, rs):
            return pr + (rva - va)
    return None

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

SIMPLE = {
    "nop", "ret", "leave", "endbr64", "int3", "ud2",
    "mov", "movabs", "movzx", "movsx", "movsxd", "lea", "xchg",
    "add", "sub", "and", "or", "xor", "cmp", "test", "inc", "dec", "neg", "not",
    "shl", "shr", "sar", "imul", "mul", "idiv", "div",
    "push", "pop", "cdqe", "cqo", "cdq", "cwd",
    "movss", "movsd", "movaps", "movups", "movdqa", "movdqu", "movq", "movd",
    "pxor", "paddd", "psubd", "pand", "por", "pcmpeqd", "pcmpeqb",
    "addps", "subps", "mulps", "divps", "addss", "subss", "mulss", "divss",
    "addsd", "subsd", "mulsd", "divsd", "xorps", "xorpd", "andps", "andpd",
    "cvtsi2ss", "cvtsi2sd", "cvttss2si", "cvttsd2si", "cvtss2sd", "cvtsd2ss",
    "comiss", "ucomiss", "comisd", "ucomisd",
    "fld", "fst", "fstp", "fild", "fistp", "fadd", "fsub", "fmul", "fdiv",
    "faddp", "fsubp", "fmulp", "fdivp", "fxch", "fldz", "fld1", "fucomi", "fcomi",
}

def operands(insn):
    kinds = []
    for op in insn.operands:
        kinds.append(op.type)
    return kinds

stats = collections.Counter()
insn_hist = collections.Counter()
samples = collections.defaultdict(list)
t0 = time.time()
count = 0
for name in sorted(os.listdir(os.path.join(P1, "batches"))):
    if not (name.startswith("batch_0") and name.endswith(".json")):
        continue
    d = json.load(open(os.path.join(P1, "batches", name), encoding="utf-8"))
    for f in d["functions"]:
        begin, end = f["begin_rva"], f["end_rva"]
        off = rva_off(begin)
        if off is None or end <= begin:
            stats["bad_range"] += 1
            continue
        code = data[off:off + min(end - begin, 4096)]
        insns = list(md.disasm(code, begin))
        stats["functions"] += 1
        stats["insns"] += len(insns)
        insn_hist[min(len(insns), 50)] += 1
        count += 1
        if not insns:
            stats["no_insns"] += 1
            continue
        if len(insns) == 1 and insns[0].mnemonic == "ret":
            stats["ret_only"] += 1
            samples["ret_only"].append(begin)
            continue
        if len(insns) == 2 and insns[-1].mnemonic == "ret" and insns[0].mnemonic in ("xor", "mov") and insns[0].op_str in ("eax, eax", "rax, rax") or (len(insns) == 2 and insns[-1].mnemonic == "ret" and insns[0].mnemonic == "mov" and insns[0].op_str.startswith("eax, 0")):
            stats["zero_ret"] += 1
            samples["zero_ret"].append(begin)
            continue
        if len(insns) == 1 and insns[0].mnemonic == "jmp":
            stats["jmp_only"] += 1
            samples["jmp_only"].append(begin)
            continue
        last_ret = insns[-1].mnemonic == "ret"
        has_branch = any(i.mnemonic.startswith("j") or i.mnemonic in ("call", "ret") for i in insns[:-1])
        all_simple = all(i.mnemonic in SIMPLE for i in insns)
        has_sse = any(i.mnemonic.startswith(("mov", "add", "sub", "mul", "div", "pxor", "padd", "psub", "pand", "por", "pcmp", "xor", "and", "cvt", "com", "uco")) and i.mnemonic not in ("mov", "movzx", "movsx", "movsxd") for i in insns)
        if last_ret and not has_branch and all_simple:
            stats["straight_simple"] += 1
            stats["straight_simple_insns"] += len(insns)
            samples["straight_simple"].append(begin)
            if has_sse:
                stats["straight_simple_sse"] += 1
        elif len(insns) <= 8:
            stats["small_branchy"] += 1
        elif len(insns) <= 32:
            stats["medium_branchy"] += 1
        else:
            stats["large_branchy"] += 1
        if not all_simple:
            stats["has_complex_insn"] += 1

print("elapsed_s", round(time.time() - t0, 1))
for k in sorted(stats):
    print(k, stats[k])
print("insn_hist", dict(sorted(insn_hist.items())))
json.dump({"stats": stats, "samples": {k: v[:20] for k, v in samples.items()}}, open(r"F:\AC-ORIGIN\phase2\logs\liftable_stats.json", "w"), indent=1)
