import json, os, sys, collections
sys.dont_write_bytecode = True
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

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
hist = collections.Counter()
opkind = collections.Counter()
prefix = collections.Counter()
distinct = set()
total = 0
for name in sorted(os.listdir(os.path.join(P1, "batches"))):
    if not (name.startswith("batch_0") and name.endswith(".json")):
        continue
    d = json.load(open(os.path.join(P1, "batches", name), encoding="utf-8"))
    for f in d["functions"]:
        begin, end = f["begin_rva"], f["end_rva"]
        off = rva_off(begin)
        if off is None or end <= begin:
            continue
        code = data[off:off + min(end - begin, 65536)]
        for insn in md.disasm(code, begin):
            total += 1
            hist[insn.mnemonic] += 1
            distinct.add(insn.mnemonic)
            if insn.prefix:
                prefix["lock" if insn.prefix[0] == 0xf0 else "rep" if insn.prefix[0] in (0xf2, 0xf3) else "other"] += 1
            for op in insn.operands:
                opkind[(insn.mnemonic, op.type)] += 1
print("total", total, "distinct", len(distinct))
for m, c in hist.most_common(80):
    print(f"{m}\t{c}")
print("--- prefixes", dict(prefix))
json.dump({"total": total, "hist": hist, "opkind": {f"{k[0]}|{k[1]}": v for k, v in opkind.items()}},
          open(r"F:\AC-ORIGIN\phase2\logs\insn_histogram.json", "w"), indent=0)
