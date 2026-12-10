import json, sys
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

d = json.load(open(r'F:\AC-ORIGIN\phase1\output\unwind_tables.json'))
infos = {u['unwind_info_rva']: u for u in d['unwind_infos']}
funcs = [f for f in d['functions'] if f.get('entry_kind') == 'normal']
funcs.sort(key=lambda f: (f['begin_rva'], f['end_rva']))
bybegin = {}
for f in funcs:
    bybegin.setdefault(f['begin_rva'], []).append(f)

print('=== non-chained nested samples')
n = 0
for idx, f in enumerate(funcs):
    if f.get('overlap_kind') != 'nested' or (infos[f['unwind_info_rva']]['flags'] & 4):
        continue
    n += 1
    cont = None
    for j in range(idx - 1, -1, -1):
        g = funcs[j]
        if g['end_rva'] >= f['end_rva']:
            cont = g
            break
    if n <= 8:
        print(hex(f['begin_rva']), hex(f['end_rva']), 'uw', hex(f['unwind_info_rva']),
              'prolog', infos[f['unwind_info_rva']]['prolog_size'],
              'ops', infos[f['unwind_info_rva']]['ops'])
        if cont:
            print('   container', hex(cont['begin_rva']), hex(cont['end_rva']),
                  'uw', hex(cont['unwind_info_rva']),
                  'prolog', infos[cont['unwind_info_rva']]['prolog_size'],
                  'chained', bool(infos[cont['unwind_info_rva']]['flags'] & 4))
print('total non-chained nested', n)

print('=== chained parent invalid')
u = infos[0x39ade50]
print(json.dumps(u, indent=1)[:1500])
