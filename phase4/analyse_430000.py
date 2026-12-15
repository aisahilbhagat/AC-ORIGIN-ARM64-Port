import pefile, capstone, struct

PE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = pefile.PE(PE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__

pdata_rva, pdata_sz = 0x52AB000, 0x321A00
po = pe.get_offset_from_rva(pdata_rva)
pdata = []
for i in range(pdata_sz // 12):
    b, e, u = struct.unpack_from('<III', data, po + i * 12)
    if b:
        pdata.append((b, e))
pdata.sort()

rva = 0x430000
print('--- bytes at RVA 0x%08X ---' % rva)
off = pe.get_offset_from_rva(rva)
print(data[off:off + 64].hex())

print('\n--- pdata function containing / preceding 0x%08X ---' % rva)
for b, e in pdata:
    if b <= rva < e:
        print('  contains: 0x%08X-0x%08X' % (b, e))
        break
else:
    prev = [x for x in pdata if x[1] <= rva]
    if prev:
        b, e = prev[-1]
        print('  previous: 0x%08X-0x%08X (gap=%d bytes)' % (b, e, rva - e))
    nxt = [x for x in pdata if x[0] > rva]
    if nxt:
        b, e = nxt[0]
        print('  next:     0x%08X-0x%08X' % (b, e))

print('\n--- disassembly at 0x430000 (x86) ---')
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for insn in md.disasm(data[off:off + 48], base + rva):
    print('  %08X  %-16s %s %s' % (insn.address - base, insn.bytes.hex(), insn.mnemonic, insn.op_str))
    if insn.mnemonic in ('ret', 'int3', 'jmp'):
        break

print('\n--- stored pointers equal to 0x140430000 / 0x430000 ---')
targets = [struct.pack('<Q', 0x140430000), struct.pack('<I', 0x430000)]
for t, label in zip(targets, ['VA qword', 'RVA dword']):
    hits = []
    start = 0
    while True:
        i = data.find(t, start)
        if i < 0:
            break
        hits.append(i)
        start = i + 1
        if len(hits) > 4000:
            break
    print('  %s: %d hits' % (label, len(hits)))
    shown = 0
    for i in hits:
        try:
            hr = pe.get_rva_from_offset(i)
        except Exception:
            continue
        print('    file off 0x%X -> rva 0x%08X' % (i, hr))
        shown += 1
        if shown >= 12:
            break
