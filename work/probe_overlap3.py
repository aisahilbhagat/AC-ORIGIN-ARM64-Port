import json, sys
from collections import Counter
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

d = json.load(open(r'F:\AC-ORIGIN\phase1\output\unwind_tables.json'))
infos = {u['unwind_info_rva']: u for u in d['unwind_infos']}
rows_by_uw = {}
for f in d['functions']:
    rows_by_uw.setdefault(f['unwind_info_rva'], []).append(f)
funcs = [f for f in d['functions'] if f.get('entry_kind') == 'normal']
funcs.sort(key=lambda f: (f['begin_rva'], f['end_rva']))

nested = [f for f in funcs if f.get('overlap_kind') == 'nested']
print('nested', len(nested))
pairs = Counter()
examples = {}
for idx, f in enumerate(funcs):
    if f.get('overlap_kind') != 'nested':
        continue
    best = None
    j = idx - 1
    while j >= 0 and funcs[j]['begin_rva'] <= f['begin_rva']:
        g = funcs[j]
        if g['end_rva'] >= f['end_rva']:
            if best is None or g['begin_rva'] > best['begin_rva']:
                best = g
            break
        j -= 1
    if best is not None:
        pairs[(best['unwind_info_rva'], f['unwind_info_rva'])] += 1
        examples.setdefault((best['unwind_info_rva'], f['unwind_info_rva']), (best, f))
print('distinct pairs', len(pairs))
for (cuw, fuw), cnt in pairs.most_common(10):
    b, f = examples[(cuw, fuw)]
    print('pair uw', hex(cuw), 'child_uw', hex(fuw), 'count', cnt)
    print('   container', hex(b['begin_rva']), hex(b['end_rva']), 'len', b['end_rva'] - b['begin_rva'])
    print('   child    ', hex(f['begin_rva']), hex(f['end_rva']), 'len', f['end_rva'] - f['begin_rva'])
    for u in (cuw, fuw):
        i = infos.get(u, {})
        print('   info', hex(u), 'prolog', i.get('prolog_size'), 'count', i.get('count_of_codes'),
              'flags', i.get('flags'), 'chained', bool(i.get('chained')), 'ops', i.get('ops')[:6])

print('top child infos', [(hex(k), v) for k, v in Counter(f['unwind_info_rva'] for f in nested).most_common(8)])

print('=== medium infos')
for u in d['unwind_infos']:
    if u.get('confidence') == 'medium':
        print(hex(u['unwind_info_rva']), u.get('warnings'), 'flags', u['flags'],
              'rows', [(hex(f['begin_rva']), hex(f['end_rva'])) for f in rows_by_uw.get(u['unwind_info_rva'], [])][:3])
