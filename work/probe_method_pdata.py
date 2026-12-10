import json, sys
from bisect import bisect_right
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

d = json.load(open(r'F:\AC-ORIGIN\phase1\output\rtti_classes.json'))
pe = common.PEFile(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
rf = common.parse_exception_directory(pe.path)
ranges = sorted(((e['begin_rva'], e['end_rva']) for e in rf if 0 < e['begin_rva'] < e['end_rva']), key=lambda x: x[0])
merged = []
for b, e in ranges:
    if merged and b <= merged[-1][1]:
        if e > merged[-1][1]:
            merged[-1][1] = e
    else:
        merged.append([b, e])
mb = [x[0] for x in merged]
print('ranges', len(ranges), 'merged', len(merged))

def find(rva):
    i = bisect_right(mb, rva) - 1
    if i >= 0 and merged[i][0] <= rva < merged[i][1]:
        return merged[i]
    return None

m = [x for c in d['classes'] for v in c['vtables'] for x in v['methods']]
miss = [x for x in m if find(x['rva']) is None]
print('methods', len(m), 'miss', len(miss))
print('miss sample', [hex(x['rva']) for x in miss[:20]])
for x in miss[:5]:
    r = x['rva']
    i = bisect_right(mb, r)
    print('method', hex(r), 'neighbors', [(hex(b), hex(e)) for b, e in merged[max(0, i-2):i+2]])
tot = sum(e - b for b, e in merged)
print('text size', hex(pe.sections[0]['raw_size']), 'covered', hex(tot), 'pct', round(100 * tot / pe.sections[0]['raw_size'], 2))
