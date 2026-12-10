import sys, struct, collections
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

EXE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = common.PEFile(EXE)
rf = common.parse_exception_directory(EXE)
print('pdata', len(rf))

# 1. Collect FuncInfo magic RVAs from .rdata and .data.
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
            if i < 0:
                break
            finfos.append((s['virtual_address'] + i, magic))
            start = i + 1
print('funcinfo magic hits', len(finfos))
finfo_set = {rva for rva, _ in finfos}

# 2. Validate table offset interpretation for first few.
def try_at(rva, n=16):
    try:
        return pe.read_rva(rva, n)
    except Exception:
        return None

for rva, magic in finfos[:8]:
    f = struct.unpack('<8I', pe.read_rva(rva, 32))
    print('FUNCINFO', hex(rva), hex(magic), [hex(x) for x in f])
    for label, val in [('unwind', f[2]), ('try', f[3]), ('ip', f[4]), ('help', f[5]), ('es', f[6])]:
        for mode in ('abs', 'rel'):
            t = val if mode == 'abs' else rva + val
            if 0 < t < pe.size_of_image:
                b = try_at(t, 16)
                if b:
                    print('  ', label, mode, hex(t), b.hex())

# 3. Scan all unwind handlers: first dword of handler data.
stats = collections.Counter()
kinds = collections.Counter()
samples = collections.defaultdict(list)
for e in rf:
    u = e['unwind_info_rva']
    if not u:
        continue
    try:
        hdr = pe.read_u32(u)
        count = pe.read_u8(u + 2)
        flags = (hdr >> 3) & 0x1F
        if not (flags & 3):
            stats['no_handler'] += 1
            continue
        aligned = (u + 4 + count * 2 + 3) & ~3
        handler = pe.read_u32(aligned)
        data = aligned + 4
        first = pe.read_u32(data)
        if first in finfo_set:
            stats['first_is_funcinfo_rva'] += 1
            kinds['cxx_ptr'] += 1
            if len(samples['cxx_ptr']) < 5:
                samples['cxx_ptr'].append((e['begin_rva'], u, handler, data, first))
        elif first in (0x19930520, 0x19930521, 0x19930522):
            stats['first_is_magic'] += 1
            kinds['cxx_inline'] += 1
            if len(samples['cxx_inline']) < 5:
                samples['cxx_inline'].append((e['begin_rva'], u, handler, data, first))
        elif first < 0x100000:
            stats['first_small'] += 1
            kinds['gs_or_scope'] += 1
            if len(samples['gs_or_scope']) < 5:
                samples['gs_or_scope'].append((e['begin_rva'], u, handler, data, first))
        else:
            stats['other'] += 1
            kinds['other'] += 1
            if len(samples['other']) < 10:
                samples['other'].append((e['begin_rva'], u, handler, data, first))
    except Exception as exc:
        stats['error'] += 1
print('handler scan', dict(stats))
print('kinds', dict(kinds))
for k, v in samples.items():
    print('samples', k)
    for x in v:
        print('  ', [hex(y) for y in x])

# 4. Count all validated FuncInfos.
valid = 0
for rva, magic in finfos:
    f = struct.unpack('<8I', pe.read_rva(rva, 32))
    if f[1] < 0x10000:
        valid += 1
print('valid-ish funcinfos', valid)
