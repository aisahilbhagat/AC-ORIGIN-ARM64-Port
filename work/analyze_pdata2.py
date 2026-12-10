import json, sys
from collections import Counter
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

rf = common.parse_exception_directory(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
print('entries', len(rf))
nonmono = 0
zero_len = 0
corrupt = 0
for i, e in enumerate(rf):
    if e['begin_rva'] == e['end_rva']:
        zero_len += 1
    if e['end_rva'] < e['begin_rva']:
        corrupt += 1
    if i and e['begin_rva'] < rf[i-1]['begin_rva']:
        nonmono += 1
print('nonmono begin', nonmono, 'zero_len', zero_len, 'end<begin', corrupt)

# overlaps among normal rows in table order
prev_end = 0
prev_idx = None
deltas = Counter()
runs = []
cur = None
for i, e in enumerate(rf):
    b, en = e['begin_rva'], e['end_rva']
    if b == en or not (0x1000 <= b < en <= 0x3492000):
        continue
    if b < prev_end:
        d = prev_end - b
        deltas[d] += 1
        if cur is None:
            cur = [i, i, d, prev_idx]
        else:
            cur[1] = i
            cur[2] = max(cur[2], d)
    else:
        if cur is not None:
            runs.append(tuple(cur))
            cur = None
    prev_end = max(prev_end, en)
    prev_idx = i
if cur is not None:
    runs.append(tuple(cur))
print('overlap rows', sum(deltas.values()), 'runs', len(runs))
print('top deltas', deltas.most_common(10))
print('sample runs', runs[:20])
print('max delta', max(deltas) if deltas else 0)

# check monotonicity of ends too
nonmono_end = sum(1 for i in range(1, len(rf)) if rf[i]['end_rva'] < rf[i-1]['end_rva'])
print('nonmono end', nonmono_end)
