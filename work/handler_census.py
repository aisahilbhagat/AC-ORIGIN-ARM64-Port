import sys, struct, collections
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

EXE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = common.PEFile(EXE)
rf = common.parse_exception_directory(EXE)
md = Cs(CS_ARCH_X86, CS_MODE_64)
handlers = collections.Counter()
kinds = collections.Counter()
for e in rf:
    u = e['unwind_info_rva']
    if not u:
        continue
    try:
        hdr = pe.read_u32(u); flags = (hdr >> 3) & 0x1f; count = pe.read_u8(u+2)
        if not (flags & 3):
            continue
        aligned = (u + 4 + count*2 + 3) & ~3
        h = pe.read_u32(aligned)
        handlers[h] += 1
        kinds[(flags & 3)] += 1
    except Exception:
        pass
print('distinct handlers', len(handlers))
for h, n in handlers.most_common(40):
    try:
        ins = list(md.disasm(pe.read_rva(h, 24), pe.image_base + h))[:6]
        txt = '; '.join(f'{i.mnemonic} {i.op_str}' for i in ins)
    except Exception as exc:
        txt = f'ERR {exc}'
    print(f'{hex(h)} count={n} :: {txt}')
print('kind counts', kinds)
