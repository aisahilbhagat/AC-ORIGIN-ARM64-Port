import sys, struct, bisect
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

EXE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = common.PEFile(EXE)
rf = common.parse_exception_directory(EXE)
starts = {e['begin_rva'] for e in rf}
ranges = sorted((e['begin_rva'], e['end_rva']) for e in rf)
begins = [r[0] for r in ranges]

def containing(rva):
    i = bisect.bisect_right(begins, rva) - 1
    if i >= 0 and ranges[i][0] <= rva < ranges[i][1]:
        return ranges[i]
    return None

for v in (0x3474273, 0xc8fe80, 0xc90470, 0xc90860, 0xd458b2, 0xf43123):
    print(hex(v), 'pdata_start', v in starts, 'containing', containing(v))

md = Cs(CS_ARCH_X86, CS_MODE_64)
for v in (0xc8fe80, 0xc90470):
    print('=== disasm', hex(v))
    for ins in list(md.disasm(pe.read_rva(v, 64), pe.image_base + v))[:14]:
        print(' ', hex(ins.address), ins.mnemonic, ins.op_str)
