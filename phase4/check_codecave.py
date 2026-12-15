import pefile, capstone, struct, io, re

PE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = pefile.PE(PE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__

print('--- section characteristics ---')
for s in pe.sections:
    name = s.Name.rstrip(b'\x00').decode('latin1')
    c = s.Characteristics
    flags = []
    for bit, label in [(0x20000000,'EXEC'),(0x40000000,'READ'),(0x80000000,'WRITE'),
                       (0x00000020,'CODE'),(0x00000040,'IDATA'),(0x10000000,'SHARED')]:
        if c & bit:
            flags.append(label)
    print('  %-8s rva=0x%08X vsize=0x%08X chars=0x%08X %s' % (name, s.VirtualAddress, s.Misc_VirtualSize, c, ' '.join(flags)))

def dump(rva, n, label):
    print('\n=== %s @0x%08X (len 0x%X) ===' % (label, rva, n))
    off = pe.get_offset_from_rva(rva)
    b = data[off:off+n]
    for i in range(0, len(b), 16):
        print('  %08X  %s' % (rva + i, b[i:i+16].hex(' ')))

dump(0x42FFF80, 0x100, 'code cave start (file bytes)')
dump(0x430080, 0x90, 'code cave 0x430080')

print('\n--- initial x86 decode at 0x42FFFF8 ---')
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
off = pe.get_offset_from_rva(0x42FFFF8)
for insn in md.disasm(data[off:off+0x100], base + 0x42FFFF8):
    print('  %08X  %-20s %s %s' % (insn.address-base, insn.bytes.hex(), insn.mnemonic, insn.op_str))
    if insn.address - base > 0x430080:
        break

ft = io.open(r'F:\AC-ORIGIN\phase2\src\runtime\function_table.inc', 'r', encoding='utf-8', errors='ignore').read()
for r in (0x140860, 0x1408EC, 0x64B980):
    print('membership 0x%08X lifted=%s' % (r, ('0x%08Xu' % r) in ft))
