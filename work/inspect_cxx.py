import sys, struct
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

pe = common.PEFile(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
md = Cs(CS_ARCH_X86, CS_MODE_64)

def dump(rva, n, label):
    print(label, hex(rva), pe.read_rva(rva, n).hex())
    for off in range(0, n, 16):
        b = pe.read_rva(rva + off, 16)
        print('  %08x' % (rva + off), b.hex(), ' ', ''.join(chr(c) if 32 <= c < 127 else '.' for c in b))

for rva in (0x34cab48, 0x34cab70, 0x34cab98, 0x37dd680):
    dump(rva, 96, 'FUNCINFO')

dump(0x3a2ceac, 64, 'UNWINDMAP')
dump(0x3957790, 96, 'IPMAP+TRY?')
dump(0x39577c0, 48, 'ESTYPE')
dump(0x3957474, 64, 'UNWINDMAP2')
dump(0x3957494, 64, 'IPMAP2')
dump(0x39574f0, 48, 'ESTYPE2')

print('=== Cxx handler 0x3249560')
for ins in md.disasm(pe.read_rva(0x3249560, 320), pe.image_base + 0x3249560):
    print(hex(ins.address), ins.mnemonic, ins.op_str)
