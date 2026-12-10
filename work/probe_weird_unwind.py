import json, sys, struct
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

d = json.load(open(r'F:\AC-ORIGIN\phase1\output\unwind_tables.json'))
pe = common.PEFile(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
# map unwind rva -> functions
fn_by_uw = {}
for f in d['functions']:
    if 'error' not in f:
        fn_by_uw.setdefault(f['unwind_info_rva'], []).append(f)

weird = []
for u in d['unwind_infos']:
    names = [o[1] for o in u.get('ops', [])]
    if any(n in ('UWOP_EPILOG','UWOP_SPARE') or n.startswith('UNKNOWN_') for n in names):
        weird.append(u)
print('weird unwind infos', len(weird))
for u in weird[:25]:
    rva = u['unwind_info_rva']
    cnt = u['count_of_codes']
    raw = pe.read_rva(rva, 4 + cnt*2 + 16)
    print('uw', hex(rva), 'prolog', u['prolog_size'], 'cnt', cnt, 'flags', u['flags'],
          'ops', [(o[0], o[1], o[2]) for o in u['ops']])
    print('  raw', raw.hex())
    print('  funcs', [(hex(f['begin_rva']), hex(f['end_rva'])) for f in fn_by_uw.get(rva, [])][:3])

# invalid pdata contexts
print('=== invalid pdata rows')
rf = common.parse_exception_directory(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
idx_by_key = {}
for i, e in enumerate(rf):
    idx_by_key.setdefault((e['begin_rva'], e['end_rva'], e['unwind_info_rva']), []).append(i)
for f in d['functions']:
    if 'error' in f:
        key = (f['begin_rva'], f['end_rva'], f['unwind_info_rva'])
        i = idx_by_key[key][0]
        print('idx', i, 'row', [hex(x) for x in key], 'prev', [hex(x) for x in (rf[i-1].values() if i else [])],
              'next', [hex(x) for x in (rf[i+1].values() if i+1 < len(rf) else [])])
        print('  raw row', pe.read_rva(0x52ab000 + i*12, 12).hex())
