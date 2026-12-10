import sys, struct, collections
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

EXE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = common.PEFile(EXE)
finfos = []
for s in pe.sections:
    if s['name'].lower() not in ('.rdata', '_rdata', '.data'):
        continue
    raw = pe.data[s['raw_pointer']:s['raw_pointer'] + s['raw_size']]
    for magic in (0x19930520, 0x19930521, 0x19930522):
        pat = struct.pack('<I', magic)
        start = 0
        while True:
            i = raw.find(pat, start)
            if i < 0: break
            finfos.append((s['virtual_address'] + i, magic))
            start = i + 1
print('hits', len(finfos))
es_nonzero = []
action_nonzero = []
for rva, magic in finfos:
    try:
        f = struct.unpack('<10I', pe.read_rva(rva, 40))
    except Exception:
        continue
    if f[1] > 0x10000 or f[3] > 0x1000 or f[5] > 0x10000:
        continue
    if f[8]:
        es_nonzero.append((rva, f[8], f[1]))
    # unwind map
    if 0 < f[2] < pe.size_of_image:
        for i in range(min(f[1], 4096)):
            try:
                to_state, action = struct.unpack('<iI', pe.read_rva(f[2] + i*8, 8))
            except Exception:
                break
            if action:
                action_nonzero.append((rva, i, to_state, action, 0x1000 <= action < 0x3492000))
print('ESTypeList nonzero funcs', len(es_nonzero))
for rva, es, ms in es_nonzero[:10]:
    try:
        cnt = pe.read_u32(es)
        vals = list(struct.unpack('<'+'I'*min(cnt,8), pe.read_rva(es+4, 4*min(cnt,8))))
        print(' ', hex(rva), 'es', hex(es), 'count', cnt, [hex(v) for v in vals], 'magic@es', hex(pe.read_u32(es)))
    except Exception as exc:
        print(' ', hex(rva), 'es', hex(es), 'ERR', exc)
print('non-zero unwind actions', len(action_nonzero))
for x in action_nonzero[:15]:
    print(' ', hex(x[0]), 'idx', x[1], 'to', x[2], 'action', hex(x[3]), 'in_text', x[4])
