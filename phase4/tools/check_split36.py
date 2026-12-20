import json
import struct
import subprocess
from pathlib import Path

import capstone
import pefile

ROOT = Path(r"F:\AC-ORIGIN")
EXE = Path(r"E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe")
BLOB = ROOT / "phase2/data/pe_image_blob.bin"
SYM = ROOT / "phase2/build/libacorigins_sym.so"
NM = ROOT / "tools/android-ndk-r27c/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-nm.exe"
OBJDUMP = ROOT / "tools/android-ndk-r27c/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-objdump.exe"
QSTUB = ROOT / "phase2/src/quarantine/quarantined_stubs.cpp"
QJSON = ROOT / "phase2/data/quarantine.json"

pe = pefile.PE(str(EXE), fast_load=False)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
pd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
raw = pe.get_data(pd.VirtualAddress, pd.Size)
entries = sorted(struct.unpack_from("<III", raw, o) for o in range(0, len(raw) - 11, 12))
qmap = {int(r["rva"]): r.get("reason", "?") for r in json.loads(QJSON.read_text())["records"]}
qtext = QSTUB.read_text(errors="replace")
blob = BLOB.read_bytes()


def show_pdata(rva, radius=3):
    found = [i for i, e in enumerate(entries) if e[0] <= rva < e[1]]
    print(f"\nPDATA {rva:08X}")
    if not found:
        print(f"  NO_PDATA q={qmap.get(rva, '-')}")
        return None
    i = found[0]
    for j in range(max(0, i - radius), min(len(entries), i + radius + 1)):
        b, e, u = entries[j]
        print(f"  [{j}] {b:08X}..{e:08X} len={e-b:04X} unwind={u:08X} q={qmap.get(b, '-')}" + (" TARGET" if j == i else ""))
    return entries[i]


def disasm(start, end):
    print(f"\nDISASM {start:08X}..{end:08X}")
    for ins in md.disasm(pe.get_data(start, end - start), start):
        print(f"  {ins.address:08X}: {ins.bytes.hex(' '):<25} {ins.mnemonic:<8} {ins.op_str}")


for target in [0x615780, 0x6157E1, 0x615EC7, 0x631B80, 0x620500, 0x61E4E0, 0x62C110, 0x60FB80]:
    show_pdata(target)

disasm(0x615780, 0x6157E1)
disasm(0x615EC7, 0x615ED8)
disasm(0x631B80, 0x631B90)
disasm(0x620500, 0x6205D3)
disasm(0x61E50F, 0x61E5A5)

print("\nRAW CODE VALUE / CANDIDATE LIST TRANSITION")
for a in [0x616931, 0x616939, 0x61693A]:
    print(f"  {a:08X}: {blob[a:a+24].hex(' ')}")
print(f"  qword[0x616939] = {struct.unpack_from('<Q', blob, 0x616939)[0]:016X}")
print(f"  qword[0x616939]+0x18 = {struct.unpack_from('<Q', blob, 0x616939)[0] + 0x18:016X}")
print("  This matches SEGV x8=8d4800007d71e898 when a code node at 0x616931 is advanced with l64(node+8), then read with l64(node+0x18).")

print("\nQUARANTINE EXACT MATCHES")
for target in [0x615780, 0x6157E1, 0x615EC7, 0x631B80, 0x620500, 0x61E4E0, 0x62C110, 0x60FB80]:
    name = f"sub_{target:08X}"
    hits = [(i + 1, line.strip()) for i, line in enumerate(qtext.splitlines()) if name in line]
    print(f"  {name}: json={qmap.get(target, 'none')} stubs={hits if hits else 'none'}")

print("\nHOST ARM64 AROUND sub_0061E4E0+1356")
nmout = subprocess.run([str(NM), "-S", "-C", str(SYM)], capture_output=True, text=True, errors="replace").stdout
for line in nmout.splitlines():
    if " sub_0061E4E0(ac::CPUContext&)" in line:
        fields = line.split()
        start = int(fields[0], 16)
        size = int(fields[1], 16)
        print(f"  symbol={line} crash_off=0x54c crash_pc={start + 0x54c:X}")
        lo = start + 0x4E0
        hi = start + 0x5A0
        out = subprocess.run([str(OBJDUMP), "-d", "--demangle", f"--start-address={lo}", f"--stop-address={hi}", str(SYM)], capture_output=True, text=True, errors="replace").stdout
        print(out)
        break
