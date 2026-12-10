import sys, struct, collections
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

EXE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = common.PEFile(EXE)
IB = pe.image_base

def sec(rva):
    s = pe.section_for_rva(rva)
    return s['name'].lower() if s else None

def type_name(rva):
    if not (0 < rva < pe.size_of_image):
        return None
    try:
        n = pe.read_cstr(rva + 16, 512)
    except Exception:
        return None
    if n.startswith('.') and 3 < len(n) < 500 and all(32 <= ord(c) < 127 for c in n):
        return n
    return None

def col_at(rva):
    if not (0 < rva < pe.size_of_image) or sec(rva) != '.rdata':
        return None
    try:
        sig, off, cd, ptd, pchd, pself = struct.unpack('<6I', pe.read_rva(rva, 24))
    except Exception:
        return None
    if sig not in (0, 1) or pself != rva:
        return None
    if off > 0x1000000 or cd > 0x1000000:
        return None
    tn = type_name(ptd)
    if not tn:
        return None
    try:
        csig, cattrs, nbase, parr = struct.unpack('<4I', pe.read_rva(pchd, 16))
    except Exception:
        return None
    if csig not in (0, 1) or cattrs > 0x10000 or not (0 < nbase <= 1024):
        return None
    if not (0 < parr < pe.size_of_image):
        return None
    return {'sig': sig, 'off': off, 'cd': cd, 'ptd': ptd, 'pchd': pchd, 'pself': pself,
            'name': tn, 'chd': (csig, cattrs, nbase, parr)}

# scan .rdata and .data qwords
candidates = []
for sname in ('.rdata', '.data'):
    s = next(x for x in pe.sections if x['name'].lower() == sname)
    raw = pe.data[s['raw_pointer']:s['raw_pointer'] + s['raw_size']]
    base = s['virtual_address']
    for off in range(0, len(raw) - 8, 8):
        q = struct.unpack_from('<Q', raw, off)[0]
        rva = q - IB
        if 0 < rva < pe.size_of_image:
            c = col_at(rva)
            if c:
                candidates.append((base + off, c))
print('COL-reference qwords', len(candidates))
names = collections.Counter(c['name'] for _, c in candidates)
print('distinct type names', len(names))
for (vrva, c) in candidates[:12]:
    print(hex(vrva), '-> COL', hex(c['pself']), c['name'])
# validate method runs
runs = []
for vrva, c in candidates:
    # vtable starts after the COL pointer
    start = vrva + 8
    n = 0
    rva = start
    while n < 4096:
        try:
            q = pe.read_u64(rva)
        except Exception:
            break
        if sec(q - IB) != '.text':
            break
        n += 1
        rva += 8
    if n:
        runs.append((start, n, c['pself'], c['name']))
print('vtables with >=1 method', len(runs))
lens = collections.Counter(min(n, 50) for _, n, _, _ in runs)
print('method count top', lens.most_common(12))
print('total methods', sum(n for _, n, _, _ in runs))
