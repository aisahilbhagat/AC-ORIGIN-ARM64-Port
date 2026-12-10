import sys, struct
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
                adj, pt, dco, dh, df = struct.unpack('<5I', pe.read_rva(harr + c*20, 20))
            except Exception:
                break
            if pt:
                print('TYPED CATCH func_info', hex(rva), 'try', t, 'catch', c,
                      'adj', hex(adj), 'pType', hex(pt), 'catch_obj', hex(dco),
                      'handler', hex(dh), 'frame', hex(df))
                name = pe.read_cstr(pt+16, 512) if 0 < pt < pe.size_of_image else None
                print('  name@+16:', name)
                print('  raw type descriptor:', pe.read_rva(pt, 32).hex())
