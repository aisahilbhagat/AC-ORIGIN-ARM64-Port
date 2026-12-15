import pefile, capstone, struct, io, re

PE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = pefile.PE(PE, fast_load=True)
data = pe.__data__
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = False

pdata_rva, pdata_sz = 0x52AB000, 0x321A00
po = pe.get_offset_from_rva(pdata_rva)
funcs = []
for i in range(pdata_sz // 12):
    b, e, u = struct.unpack_from('<III', data, po + i * 12)
    if b and e > b:
        funcs.append((b, e))
funcs.sort()
starts = {b for b, e in funcs}
by_start = {b: e for b, e in funcs}

TERM = {'ret', 'jmp', 'int3', 'ud2', 'hlt'}

ft = io.open(r'F:\AC-ORIGIN\phase2\src\runtime\function_table.inc', 'r', encoding='utf-8', errors='ignore').read()

cands = []
for b, e in funcs:
    if b < 0x1000 or e > 0x3492000:
        continue
    try:
        off = pe.get_offset_from_rva(b)
    except Exception:
        continue
    n = e - b
    last = None
    last_end = b
    for insn in md.disasm(data[off:off + n], b):
        if insn.address - b >= n:
            break
        last = insn
        last_end = insn.address + insn.size
    if last is None:
        continue
    # fall-through: no terminator at the end and the next bytes are a new function
    if last_end == e and last.mnemonic not in TERM and e in starts:
        nxt_end = by_start.get(e)
        cands.append((b, e, last.mnemonic, last.op_str, nxt_end))

print('fall-through chunk candidates:', len(cands))
for b, e, mn, ops, ne in cands:
    lifted_a = ('0x%08Xu' % b) in ft
    lifted_b = ('0x%08Xu' % e) in ft
    print('  0x%08X-0x%08X last=%-6s %-24s next=0x%08X-0x%08X liftedA=%s liftedB=%s'
          % (b, e, mn, ops, e, ne, lifted_a, lifted_b))
