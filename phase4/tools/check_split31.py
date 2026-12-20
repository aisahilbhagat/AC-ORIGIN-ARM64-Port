import json
import re
import struct
from pathlib import Path

import capstone
import pefile

ROOT = Path(r"F:\AC-ORIGIN")
EXE = Path(r"E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe")
GENERATED = ROOT / "phase2/src/generated"
QSTUB = ROOT / "phase2/src/quarantine/quarantined_stubs.cpp"
QJSON = ROOT / "phase2/data/quarantine.json"

pe = pefile.PE(str(EXE), fast_load=False)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
pd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
raw = pe.get_data(pd.VirtualAddress, pd.Size)
entries = sorted(struct.unpack_from("<III", raw, o) for o in range(0, len(raw) - 11, 12))
qmap = {int(r["rva"]): r.get("reason", "?") for r in json.loads(QJSON.read_text())["records"]}
qtext = QSTUB.read_text(errors="replace")


def containing(rva):
    for i, e in enumerate(entries):
        if e[0] <= rva < e[1]:
            return i
    raise ValueError(hex(rva))


def disasm(start, end, cap=180):
    print(f"\nDISASM {start:08X}..{end:08X}")
    for n, ins in enumerate(md.disasm(pe.get_data(start, end - start), start)):
        if n >= cap:
            print("  ... capped ...")
            break
        print(f"  {ins.address:08X}: {ins.bytes.hex(' '):<25} {ins.mnemonic:<8} {ins.op_str}")


def show_pdata(rva, radius=2):
    i = containing(rva)
    print(f"\nPDATA {rva:08X} index={i}")
    for j in range(max(0, i - radius), min(len(entries), i + radius + 1)):
        b, e, u = entries[j]
        print(f"  [{j}] {b:08X}..{e:08X} len={e-b:04X} unwind={u:08X} q={qmap.get(b, '-')}" + (" TARGET" if j == i else ""))
    return entries[i]


for target in [0x61848E, 0x61F8D4, 0x618510, 0x60C690, 0x60C980, 0x61A750, 0x61B3C0]:
    show_pdata(target)

disasm(0x618360, 0x6184E3)
disasm(0x61F740, 0x61F8EE)
disasm(0x61A750, 0x61A87C)
disasm(0x61B3C0, 0x61B4A6)
disasm(0x610420, 0x610560)

callees = [
    0x617EB0, 0x61DFC0, 0x61DDA0, 0x61A750, 0x840310,
    0x60C390, 0x6173D0, 0x61FBF0, 0x60CB90, 0x60C690,
    0x61FAC0, 0x610420, 0x61B3C0, 0x610EB0, 0x631B80,
    0x636CA0, 0x61F740,
]
print("\nIMMEDIATE CALLEE PDATA / QUARANTINE")
for target in callees:
    try:
        i = containing(target)
    except ValueError:
        print(f"  {target:08X}: NO_PDATA q={qmap.get(target, '-')}")
        continue
    b, e, u = entries[i]
    following = " ".join(f"{x[0]:08X}..{x[1]:08X}" for x in entries[i + 1:i + 3])
    print(f"  {target:08X}: {b:08X}..{e:08X} next={following} q={qmap.get(b, '-')}")

names = [f"sub_{x:08X}" for x in [0x618360, 0x618510, 0x60C690, 0x60C980, 0x61A750, 0x61B3C0] + callees]
name_re = re.compile(r"void (sub_[0-9A-Fa-f]{8})\(CPUContext& c\) \{")
print("\nGENERATED DEFINITION TERMINATORS")
for path in sorted(GENERATED.rglob("*.cpp")):
    text = path.read_text(errors="replace")
    for match in name_re.finditer(text):
        name = match.group(1)
        if name not in names:
            continue
        start = match.end()
        end = text.find("\n}", start)
        body = text[start:end if end >= 0 else start + 12000]
        lines = [x.strip() for x in body.splitlines() if x.strip()]
        print(f"  {name} {path.relative_to(ROOT)}: last={lines[-3:]}")

print("\nQUARANTINED STUB EXACT MATCHES")
for name in names:
    hits = [(i + 1, line.strip()) for i, line in enumerate(qtext.splitlines()) if name in line]
    if hits:
        print(f"  {name}: {hits}")
