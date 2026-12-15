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

pdata_rva, pdata_sz = 0x52AB000, 0x321A00
po = pe.get_offset_from_rva(pdata_rva)
pdata = []
for i in range(pdata_sz // 12):
    b, e, u = struct.unpack_from('<III', data, po + i * 12)
    if b:
        pdata.append((b, e))

def pdata_of(rva):
    for b, e in pdata:
        if b <= rva < e:
            return b, e
    return None

def disasm_one(rva, n):
    off = pe.get_offset_from_rva(rva)
    out = []
    for insn in md.disasm(data[off:off + n], base + rva):
        note = ''
        for op in insn.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                t = insn.address + insn.size + op.mem.disp - base
                note += ' ; [rip]->0x%08X' % t
        if insn.mnemonic in ('call', 'jmp') and not note:
            try:
                note = ' ; ->0x%08X' % (int(insn.op_str, 16) - base)
            except Exception:
                pass
        out.append('    %08X  %-18s %-6s %s%s' % (insn.address - base, insn.bytes.hex(), insn.mnemonic, insn.op_str, note))
        if insn.mnemonic in ('ret', 'jmp', 'int3'):
            break
    return out

# 1. full body of the startup function
start, end = pdata_of(0x3244BA8) or (0x3244BA8, 0x3244C63)
print('=== 0x%08X-0x%08X ===' % (start, end))
calls = []
off = pe.get_offset_from_rva(start)
for insn in md.disasm(data[off:off + (end - start)], base + start):
    if insn.address - base >= end:
        break
    note = ''
    for op in insn.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            note += ' ; [rip]->0x%08X' % (insn.address + insn.size + op.mem.disp - base)
    if insn.mnemonic in ('call', 'jmp') and not note:
        try:
            t = int(insn.op_str, 16) - base
            note = ' ; ->0x%08X' % t
            if insn.mnemonic == 'call':
                calls.append(t)
        except Exception:
            pass
    print('  %08X  %-18s %-6s %s%s' % (insn.address - base, insn.bytes.hex(), insn.mnemonic, insn.op_str, note))

print('\n=== callee classification ===')
seen = set()
for t in calls:
    if t in seen:
        continue
    seen.add(t)
    if not (0x1000 <= t < 0x3491000):
        kind = 'NON-TEXT (import/other)'
        print('  0x%08X  %s' % (t, kind))
        continue
    print('  0x%08X  lifted=%-5s shim=%-5s pdata=%s' % (t, lifted(t), t in shim,
          ('0x%08X-0x%08X' % pdata_of(t)) if pdata_of(t) else 'none'))
    if not lifted(t) and t not in shim:
        for line in disasm_one(t, 64):
            print(line)
