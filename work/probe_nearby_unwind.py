import json, sys
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

d = json.load(open(r'F:\AC-ORIGIN\phase1\output\unwind_tables.json'))
pe = common.PEFile(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
known = set(u['unwind_info_rva'] for u in d['unwind_infos'])

def decode(rva, prolog_max=255):
    try:
        h = pe.read_u32(rva)
    except Exception:
        return None
    ver = h & 7
    flags = (h >> 3) & 0x1F
    if ver != 1 or flags > 7:
        return None
    prolog = pe.read_u8(rva + 1)
    count = pe.read_u8(rva + 2)
    if count > 40:
        return None
    codes = pe.read_rva(rva + 4, count * 2)
    ops = []
    slot = 0
    last = 256
    while slot < count:
        b0, b1 = codes[slot * 2], codes[slot * 2 + 1]
        op, info = b1 & 0xF, b1 >> 4
        if op > 10:
            return None
        if b0 > prolog or b0 > last:
            return None
        last = b0
        slots = {0: 1, 1: 2 if info == 0 else 3, 2: 1, 3: 1, 4: 2, 5: 3,
                 6: 1, 7: 1, 8: 2, 9: 3, 10: 1}[op]
        ops.append((b0, op, info))
        slot += slots
    if slot != count:
        return None
    return {'prolog': prolog, 'count': count, 'flags': flags, 'ops': ops}

targets = [(0x3a270c8, 0x1478760), (0x3b63cf8, 0x2bf2aa0), (0x3b6be1c, 0x2c48dd0),
           (0x3b816dc, 0x2d715fa), (0x3b9e90c, 0x2f5089a)]
for uw, fn in targets:
    print('=' * 70)
    print('uw', hex(uw), 'func', hex(fn))
    lo, hi = uw - 48, uw + 48
    raw = pe.read_rva(lo, hi - lo)
    print('  bytes', raw.hex())
    found = []
    for cand in range(lo, hi, 1):
        dec = decode(cand)
        if dec:
            found.append((cand, dec))
    for cand, dec in found:
        print('  cand', hex(cand), 'delta', cand - uw, 'prolog', dec['prolog'],
              'count', dec['count'], 'flags', dec['flags'],
              'known', cand in known,
              'ops', dec['ops'][:12])
