import sys, struct
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

pe = common.PEFile(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
for secname in ('.rdata', '.data', '_RDATA', '.text'):
    s = next((x for x in pe.sections if x['name'].lower() == secname.lower()), None)
    if not s:
        continue
    raw = pe.data[s['raw_pointer']:s['raw_pointer'] + s['raw_size']]
    print('section', secname, 'size', len(raw))
    for magic in (0x19930520, 0x19930521, 0x19930522):
        pat = struct.pack('<I', magic)
        offs = []
        start = 0
        while True:
            i = raw.find(pat, start)
            if i < 0:
                break
            offs.append(s['virtual_address'] + i)
            start = i + 1
            if len(offs) >= 20:
                break
        print(' magic', hex(magic), 'hits(first20)', len(offs), [hex(x) for x in offs[:10]])
        for rva in offs[:3]:
            fields = struct.unpack('<8I', pe.read_rva(rva, 32))
            print('   ', hex(rva), [hex(x) for x in fields])
