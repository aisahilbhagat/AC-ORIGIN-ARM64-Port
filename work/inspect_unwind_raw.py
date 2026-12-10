import sys, struct
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

pe = common.PEFile(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
u = 0x3bb8854
raw = pe.read_rva(u, 64)
print('unwind bytes:', raw.hex())
ver_flags, prolog, count, frame = struct.unpack_from('<BBBB', raw, 0)
print('ver', ver_flags & 7, 'flags', ver_flags >> 3, 'prolog', prolog, 'count', count, 'frame', hex(frame))
print('codes', [hex(x) for x in struct.unpack_from('<' + 'H' * count, raw, 4)])
aligned = (u + 4 + count * 2 + 3) & ~3
print('aligned', hex(aligned), 'handler rva', hex(pe.read_u32(aligned)), 'data', hex(aligned + 4))
print('data 128', pe.read_rva(aligned + 4, 128).hex())

md = Cs(CS_ARCH_X86, CS_MODE_64)
for start, n in [(0x3244e10, 64), (0x3244e30, 300)]:
    print('=== code', hex(start))
    for ins in md.disasm(pe.read_rva(start, n), pe.image_base + start):
        print(hex(ins.address), ins.mnemonic, ins.op_str)
