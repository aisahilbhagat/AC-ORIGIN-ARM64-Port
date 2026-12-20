import json
import re
import struct
import subprocess
from pathlib import Path

import capstone
import pefile

ROOT = Path(r"F:\AC-ORIGIN")
EXE = Path(r"E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe")
BLOB = ROOT / "phase2/data/pe_image_blob.bin"
GENERATED = ROOT / "phase2/src/generated"
QSTUB = ROOT / "phase2/src/quarantine/quarantined_stubs.cpp"
QJSON = ROOT / "phase2/data/quarantine.json"
NM = ROOT / "tools/android-ndk-r27c/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-nm.exe"
SYM = ROOT / "phase2/build/libacorigins_sym.so"

TARGETS = [0x61F8D4, 0x61E6B0, 0x611100, 0x60CAE0, 0x60DB70, 0x6208D0]
NAMES = [f"sub_{x:08X}" for x in TARGETS]

pe = pefile.PE(str(EXE), fast_load=False)
pdata_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
pdata_rva, pdata_size = pdata_dir.VirtualAddress, pdata_dir.Size
pdata = pe.get_data(pdata_rva, pdata_size)
entries = []
for off in range(0, pdata_size - 11, 12):
    begin, end, unwind = struct.unpack_from("<III", pdata, off)
    if begin <= end:
        entries.append((begin, end, unwind))
entries.sort()
print(f"PE={EXE}")
print(f".pdata RVA={pdata_rva:08X} size={pdata_size:X} entries={len(entries)}")

qdata = json.loads(QJSON.read_text())
qmap = {int(r["rva"]): r.get("reason", "?") for r in qdata["records"]}
qtext = QSTUB.read_text(errors="replace")


def near_pdata(rva, radius=3):
    containing = [i for i, e in enumerate(entries) if e[0] <= rva < e[1]]
    if containing:
        i = containing[0]
    else:
        i = min(range(len(entries)), key=lambda j: min(abs(entries[j][0] - rva), abs(entries[j][1] - rva)))
    lo, hi = max(0, i - radius), min(len(entries), i + radius + 1)
    print(f"\nPDATA {rva:08X}: index={i} containing={bool(containing)}")
    for j in range(lo, hi):
        b, e, u = entries[j]
        mark = " <== TARGET" if j == i else ""
        print(f"  [{j}] {b:08X}..{e:08X} len={e-b:04X} unwind={u:08X} q={qmap.get(b, '-')}{mark}")
    return entries[i]


def disasm(start, end, label):
    code = pe.get_data(start, end - start)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    print(f"\nDISASM {label} {start:08X}..{end:08X}")
    count = 0
    for ins in md.disasm(code, start):
        if ins.address >= end:
            break
        print(f"  {ins.address:08X}  {ins.bytes.hex(' '):<28} {ins.mnemonic:<9} {ins.op_str}")
        count += 1
        if count >= 140:
            print("  ... output capped ...")
            break


selected = {}
for t in TARGETS:
    selected[t] = near_pdata(t)

# Exact fault site and the unaligned split chunk (bounded by .pdata end).
disasm(0x61E6C0, 0x61E700, "fault site")
b, e, _ = selected[0x61F8D4]
if e - b <= 0x500:
    disasm(b, e, "61F8D4 containing/parent chunk")
else:
    disasm(max(b, 0x61F8D4 - 0x80), min(e, 0x61F8D4 + 0x180), "61F8D4 local window")
# Immediate callers around the path, bounded to small windows near direct calls to 61E6B0/61F8D4.
for caller in [0x611100, 0x60CAE0, 0x60DB70, 0x6208D0]:
    cb, ce, _ = selected[caller]
    if ce - cb <= 0x240:
        disasm(cb, ce, f"caller {caller:08X}")
    else:
        code = pe.get_data(cb, ce - cb)
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        hits = []
        for ins in md.disasm(code, cb):
            if ins.mnemonic.startswith("call") or ins.mnemonic.startswith("jmp"):
                hits.append(ins.address)
        print(f"\nCALLER {caller:08X} large chunk {cb:08X}..{ce:08X}; branch sites: " + ", ".join(f"{x:08X}" for x in hits[-30:]))

# Locate only relevant generated definitions/calls; print compact source windows.
patterns = {name: re.compile(rf"\b{name}\b") for name in NAMES}
for path in sorted(GENERATED.rglob("*.cpp")):
    if path.parts[-2] == "vtable_thunks":
        continue
    lines = path.read_text(errors="replace").splitlines()
    hits = []
    for n, line in enumerate(lines):
        for name, pat in patterns.items():
            if pat.search(line):
                hits.append((name, n, line.strip()))
    if not hits:
        continue
    print(f"\nSOURCE {path.relative_to(ROOT)}")
    shown = set()
    for name, n, line in hits:
        key = (name, n)
        if key in shown:
            continue
        shown.add(key)
        print(f"  {name} L{n+1}: {line}")
        if line.startswith("void ") or f"{name}(c);" in line or "ac_dispatch" in line:
            lo, hi = max(0, n - 4), min(len(lines), n + 9)
            for j in range(lo, hi):
                print(f"    {j+1}: {lines[j]}")

print("\nQUARANTINED STUB exact matches:")
for name in NAMES:
    matches = [(i + 1, line.strip()) for i, line in enumerate(qtext.splitlines()) if name in line]
    print(f"  {name}: {matches if matches else 'none'}")
print("QUARANTINE JSON exact matches:")
for t in TARGETS:
    print(f"  {t:08X}: {qmap.get(t, 'none')}")

# Check linked symbol ownership: an unaligned chunk may be folded into a parent symbol.
if NM.exists() and SYM.exists():
    out = subprocess.run([str(NM), "-S", "-C", str(SYM)], capture_output=True, text=True, errors="replace").stdout
    print("\nLINKED SYMBOLS:")
    for line in out.splitlines():
        if any(name in line for name in NAMES):
            print("  " + line)
