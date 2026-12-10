import json, sys
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

pe = common.PEFile(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
xdata = next(s for s in pe.sections if s['name'] == '.rdata')
lo = xdata['virtual_address']
raw = pe.data[xdata['raw_pointer']:xdata['raw_pointer'] + xdata['raw_size']]
print('.xdata', hex(lo), hex(lo + len(raw)))

patterns = {
    '0x3a270c8_expected': bytes.fromhex('13620cf00ae008d006c00470036002300150'),
    '0x3b63cf8_expected': bytes.fromhex('05018e000130'),
    '0x3b6be1c_expected': bytes.fromhex('0a32067005340100'),
    '0x3b816dc_expected': bytes.fromhex('1264070005340600'),
    '0x3b9e90c_expected': bytes.fromhex('1264070005340600'),
    '0x3b816dc_actual': bytes.fromhex('156407006d340600'),
    '0x3b9e90c_actual': bytes.fromhex('72640700f2340600'),
}
for name, pat in patterns.items():
    hits = []
    i = 0
    while True:
        i = raw.find(pat, i)
        if i < 0:
            break
        hits.append(lo + i)
        i += 1
    print(name, 'hits', [hex(h) for h in hits][:8])
