import pefile, capstone, struct, io, re

PE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = pefile.PE(PE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

# .pdata
pdata_rva, pdata_sz = 0x52AB000, 0x321A00
pdata_off = pe.get_offset_from_rva(pdata_rva)
pdata = []
for i in range(pdata_sz // 12):
    b, e, u = struct.unpack_from('<III', data, pdata_off + i * 12)
    if b:
        pdata.append((b, e))

def pdata_of(rva):
    for b, e in pdata:
        if b <= rva < e:
            return b, e
    return None

def dump(rva, n, label):
    print('=== 0x%08X (%s) ===' % (rva, label))
    pb = pdata_of(rva)
    print('  .pdata: %s' % (('0x%08X-0x%08X' % pb) if pb else 'none'))
    off = pe.get_offset_from_rva(rva)
    for insn in md.disasm(data[off:off + n], base + rva):
        a = insn.address - base
        note = ''
        for op in insn.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                t = insn.address + insn.size + op.mem.disp - base
                note += '  ; [rip]->0x%08X' % t
        if insn.mnemonic == 'call' and not note:
            try:
                t = int(insn.op_str, 16) - base
                note = '  ; ->0x%08X' % t
            except Exception:
                pass
        print('  %08X  %-20s %-6s %s%s' % (a, insn.bytes.hex(), insn.mnemonic, insn.op_str, note))
        if insn.mnemonic in ('ret', 'jmp', 'int3'):
            break
    print()

for r, lbl in [(0x3275638, 'caller (unknown-target b=)'),
               (0x327559C, 'missing target (unknown-target a=)'),
               (0x327582C, 'cookie store 1'),
               (0x325CCFC, 'cookie store 2'),
               (0x327566C, 'known caller')]:
    dump(r, 96, lbl)

# membership checks
ft = io.open(r'F:\AC-ORIGIN\phase2\src\runtime\function_table.inc', 'r', encoding='utf-8', errors='ignore').read()
rt = io.open(r'F:\AC-ORIGIN\phase2\src\runtime\runtime.cpp', 'r', encoding='utf-8', errors='ignore').read()
shim = set(int(x, 16) for x in re.findall(r'\{0x([0-9A-Fa-f]{8})u, &shim_', rt))
print('--- membership ---')
for r in (0x3275638, 0x327559C, 0x327582C, 0x325CCFC):
    print('  0x%08X lifted=%s shim=%s' % (r, ('0x%08Xu' % r) in ft, r in shim))

# initializer tables: find who points at these
print('--- initializer table entries ---')
for tname, t0, t1 in [('tblA', 0x34C6D30, 0x34C6D90), ('tblB', 0x38D90F0, 0x38D91F0)]:
    off0 = pe.get_offset_from_rva(t0)
    print(' %s @0x%08X:' % (tname, t0))
    for i in range((t1 - t0) // 8):
        v = struct.unpack_from('<Q', data, off0 + i * 8)[0]
        rva_v = v - base if base <= v < base + 0x5761000 else v
        mark = ''
        if rva_v in (0x3275638, 0x327559C, 0x327566C, 0x327582C):
            mark = '   <== MATCH 0x%08X' % rva_v
        print('   [%02d] 0x%016X -> 0x%08X%s' % (i, v, rva_v, mark))
