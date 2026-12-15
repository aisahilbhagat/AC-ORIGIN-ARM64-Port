import pefile, capstone, struct

PE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = pefile.PE(PE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

text_rva, text_sz = 0x1000, 0x3491000
off = pe.get_offset_from_rva(text_rva)
buf = data[off:off + text_sz]

TARGETS = {0x64B980, 0x42FFF8, 0x430000}

print('--- direct call/jmp to 0x64B980 (Release) ---')
n = 0
for insn in md.disasm(buf, base + text_rva):
    if insn.mnemonic in ('call', 'jmp'):
        try:
            t = int(insn.op_str, 16) - base
        except Exception:
            continue
        if t in TARGETS:
            print('  %08X %-10s -> 0x%X' % (insn.address - base, insn.mnemonic, t))
            n += 1
print('total:', n)

print('\n--- all direct calls to any address in [0x42FF00,0x430100) ---')
n = 0
for insn in md.disasm(buf, base + text_rva):
    if insn.mnemonic == 'call':
        try:
            t = int(insn.op_str, 16) - base
        except Exception:
            continue
        if 0x42FF00 <= t < 0x430100:
            print('  caller %08X -> 0x%X' % (insn.address - base, t))
            n += 1
print('total:', n)

print('\n--- vtable/data qword refs to 0x14064B980 ---')
pat = struct.pack('<Q', 0x14064B980)
start = 0
n = 0
while True:
    i = data.find(pat, start)
    if i < 0:
        break
    try:
        print('  file off 0x%X -> rva 0x%08X' % (i, pe.get_rva_from_offset(i)))
    except Exception:
        pass
    start = i + 1
    n += 1
print('total:', n)

print('\n--- what is at 0x64B980 (PE code) ---')
for insn in md.disasm(data[pe.get_offset_from_rva(0x64B980):][:64], base + 0x64B980):
    print('  %08X  %-20s %s %s' % (insn.address - base, insn.bytes.hex(), insn.mnemonic, insn.op_str))
    if insn.mnemonic == 'ret':
        break
