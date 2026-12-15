import pefile, capstone, struct, io, re, json

PE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = pefile.PE(PE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

ft = io.open(r'F:\AC-ORIGIN\phase2\src\runtime\function_table.inc', 'r', encoding='utf-8', errors='ignore').read()
rt = io.open(r'F:\AC-ORIGIN\phase2\src\runtime\runtime.cpp', 'r', encoding='utf-8', errors='ignore').read()
inc = io.open(r'F:\AC-ORIGIN\phase2\src\runtime\import_iat.inc', 'r', encoding='utf-8', errors='ignore').read()
shim = set(int(x, 16) for x in re.findall(r'\{0x([0-9A-Fa-f]{8})u, &shim_', rt))
iat_patched = set(int(r, 16) for r in re.findall(r'\{0x([0-9A-Fa-f]+)u', inc))

def lifted(r): return ('0x%08Xu' % r) in ft

def dump(rva, n):
    off = pe.get_offset_from_rva(rva)
    for insn in md.disasm(data[off:off + n], base + rva):
        note = ''
        for op in insn.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                note += ' ; [rip]->0x%08X' % (insn.address + insn.size + op.mem.disp - base)
        if insn.mnemonic in ('call', 'jmp') and not note:
            try:
                note = ' ; ->0x%08X' % (int(insn.op_str, 16) - base)
            except Exception:
                pass
        print('  %08X  %-18s %-6s %s%s' % (insn.address - base, insn.bytes.hex(), insn.mnemonic, insn.op_str, note))
        if insn.mnemonic in ('ret', 'jmp', 'int3'):
            break

print('=== 0x3274E7C (tail target of 0x32751A8) lifted=%s shim=%s ===' % (lifted(0x3274E7C), 0x3274E7C in shim))
dump(0x3274E7C, 96)
print()

print('=== 0x32751A8 lifted=%s shim=%s ===' % (lifted(0x32751A8), 0x32751A8 in shim))
dump(0x32751A8, 16)
print()

imp = {e['iat_rva']: e for e in json.load(open(r'F:\AC-ORIGIN\phase2\data\imports.json'))}
for slot in (0x3492210,):
    e = imp.get(slot)
    print('IAT 0x%08X patched=%s -> %s' % (slot, slot in iat_patched,
          (e['module'] + '!' + e['symbol']) if e else 'NOT FOUND'))
print()

for r in (0x3274E7C, 0x32751A8, 0x3244F44):
    print('membership 0x%08X lifted=%s shim=%s' % (r, lifted(r), r in shim))
