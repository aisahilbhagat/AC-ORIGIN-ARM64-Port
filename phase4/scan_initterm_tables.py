import pefile, capstone, struct, io, re

PE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = pefile.PE(PE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

ft = io.open(r'F:\AC-ORIGIN\phase2\src\runtime\function_table.inc', 'r', encoding='utf-8', errors='ignore').read()
rt = io.open(r'F:\AC-ORIGIN\phase2\src\runtime\runtime.cpp', 'r', encoding='utf-8', errors='ignore').read()
shim = set(int(x, 16) for x in re.findall(r'\{0x([0-9A-Fa-f]{8})u, &shim_', rt))

def lifted(r): return ('0x%08Xu' % r) in ft

def preview(rva, n=32):
    off = pe.get_offset_from_rva(rva)
    out = []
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
        out.append('      %08X %-16s %s%s' % (insn.address - base, insn.bytes.hex(), insn.op_str, note))
        if insn.mnemonic in ('ret', 'jmp', 'int3'):
            break
    return out

for name, t0, t1 in [('tableA', 0x34C7C80, 0x34C7CD0), ('tableB', 0x38D90F0, 0x38D91E0)]:
    print('=== %s 0x%08X..0x%08X (%d slots) ===' % (name, t0, t1, (t1 - t0) // 8))
    o = pe.get_offset_from_rva(t0)
    for i in range((t1 - t0) // 8):
        v = struct.unpack_from('<Q', data, o + i * 8)[0]
        if v == 0:
            print('  [%02d] 0x%016X  (null)' % (i, v))
            continue
        rva = v - base if base <= v < base + 0x5761000 else v
        if not (0x1000 <= rva < 0x3491000):
            print('  [%02d] 0x%016X -> 0x%08X (non-text)' % (i, v, rva))
            continue
        st = 'lifted' if lifted(rva) else ('shim' if rva in shim else 'MISSING')
        print('  [%02d] 0x%016X -> 0x%08X  %s' % (i, v, rva, st))
        if st == 'MISSING':
            for line in preview(rva):
                print(line)
