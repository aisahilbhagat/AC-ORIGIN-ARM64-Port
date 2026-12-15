import pefile, capstone, struct

PE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = pefile.PE(PE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

pdata_rva, pdata_sz = 0x52AB000, 0x321A00
pdata_off = pe.get_offset_from_rva(pdata_rva)
pdata = []
for i in range(pdata_sz // 12):
    b, e, u = struct.unpack_from('<III', data, pdata_off + i * 12)
    if b:
        pdata.append((b, e))

def pdata_of(rva):
    hits = [(b, e) for b, e in pdata if b <= rva < e]
    return hits[0] if hits else None

def dump(rva, n, label, stop_at_end=True):
    print('=== 0x%08X (%s) len=%d ===' % (rva, label, n))
    pb = pdata_of(rva)
    print('  .pdata: %s' % (('0x%08X-0x%08X' % pb) if pb else 'none'))
    off = pe.get_offset_from_rva(rva)
    end = rva + n
    for insn in md.disasm(data[off:off + n], base + rva):
        a = insn.address - base
        if a >= end:
            break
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
        if insn.mnemonic == 'jmp' and not note:
            try:
                t = int(insn.op_str, 16) - base
                note = '  ; ->0x%08X' % t
            except Exception:
                pass
        print('  %08X  %-20s %-6s %s%s' % (a, insn.bytes.hex(), insn.mnemonic, insn.op_str, note))
    print()

# full function body of the missing helper (no early stop)
dump(0x327559C, 0x120, 'missing init-once helper (full window)')
# neighbours for context
dump(0x3275624, 0x40, 'already shimmed 0x3275624')
dump(0x327565C, 0x30, 'tblB[27] initializer')
dump(0x32756C0, 0x60, 'already shimmed 0x32756C0')

# who else calls 0x327559C? scan nearby initializers
print('=== callers of 0x327559C (scan .text direct calls in 0x3275000-0x3276000) ===')
off0 = pe.get_offset_from_rva(0x3275000)
n = 0x1000
for insn in md.disasm(data[off0:off0 + n], base + 0x3275000):
    if insn.mnemonic == 'call':
        try:
            t = int(insn.op_str, 16)
        except Exception:
            continue
        if t == base + 0x327559C:
            print('  caller 0x%08X' % (insn.address - base))
