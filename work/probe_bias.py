import sys, struct
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

EXE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = common.PEFile(EXE)
rf = common.parse_exception_directory(EXE)
starts = {e['begin_rva'] for e in rf}
# gather bad handler values from reachable cxx records + all funcinfo tryblocks
bad = set()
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
            finfos.append(s['virtual_address'] + i)
            start = i + 1
for rva in finfos:
    try:
        f = struct.unpack('<10I', pe.read_rva(rva, 40))
    except Exception:
        continue
    if f[1] > 0x10000 or f[3] > 0x1000 or not (0 < f[4] < pe.size_of_image):
        continue
    for t in range(min(f[3], 64)):
        try:
            lo, hi, ch, nc, harr = struct.unpack('<4iI', pe.read_rva(f[4] + t*20, 20))
        except Exception:
            break
        if not (0 < harr < pe.size_of_image) or nc <= 0 or nc > 256:
            continue
        for c in range(nc):
            try:
                v = struct.unpack('<5I', pe.read_rva(harr + c*20, 20))[3]
            except Exception:
                break
            if v and not (0x1000 <= v < 0x3492000):
                bad.add(v)

print('distinct bad handler rvas', len(bad))
deltas = [0xa000000, 0xa800000, 0xa0000000 & 0xffffffff]
for d in deltas:
    hits = sum(1 for v in bad if (v - d) in starts)
    print(f'delta {hex(d)}: exact pdata start hits {hits}/{len(bad)}')

# inspect alignment / low bits
print('sample mappings:')
for v in sorted(bad)[:20]:
    m = v - 0xa000000
    print(hex(v), '->', hex(m), 'in_text', 0x1000 <= m < 0x3492000, 'pdata_start', m in starts)
