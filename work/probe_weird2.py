import json, sys
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

pe = common.PEFile(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
md = Cs(CS_ARCH_X86, CS_MODE_64)

targets = [
    (0x398f1fc, 0x986200),
    (0x3a092f4, 0x12afdc0),
    (0x3a09318, 0x12afe81),
    (0x3a0d6d0, 0x12e2e30),
    (0x3a8ebf0, 0x1b96af8),
    (0x3a8ec14, 0x1b96cf9),
    (0x3b5f640, 0x2bb9e80),
    (0x3b5f668, 0x2bb9fb8),
    (0x3bb96fc, 0x3111e70),
]

for uw, fn in targets:
    print('=' * 70)
    print('uw', hex(uw), 'func', hex(fn))
    raw = pe.read_rva(uw, 64)
    print('  raw', raw.hex())
    ver_flags, prolog, cnt, fr = raw[0], raw[1], raw[2], raw[3]
    print('  version', ver_flags & 7, 'flags', ver_flags >> 3, 'prolog', prolog, 'codes', cnt, 'frame', fr >> 4, fr & 0xF)
    for i in range(cnt):
        b0, b1 = raw[4 + i * 2], raw[5 + i * 2]
        sl = {0: 1, 1: 2, 2: 3, 3: 0, 4: 3, 5: 3, 6: 0, 7: 0, 8: 1, 9: 2, 10: 1}[b1 & 0xF]
        print('   [%2d] off=%3d op=%2d info=%2d slots=%d' % (i, b0, b1 & 0xF, b1 >> 4, sl))
    print('  disasm:')
    for ins in list(md.disasm(pe.read_rva(fn, 96), pe.image_base + fn))[:40]:
        print('    ', hex(ins.address), ins.mnemonic, ins.op_str)
