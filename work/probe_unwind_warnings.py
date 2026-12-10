import json, sys
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

d = json.load(open(r'F:\AC-ORIGIN\phase1\output\unwind_tables.json'))
pe = common.PEFile(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
md = Cs(CS_ARCH_X86, CS_MODE_64)
fn_by_uw = {}
for f in d['functions']:
    if f.get('entry_kind') == 'normal':
        fn_by_uw.setdefault(f['unwind_info_rva'], []).append(f)

print('=== infos with code-offset warnings')
n = 0
for u in d['unwind_infos']:
    ws = [w for w in u.get('warnings', []) if w.startswith('code_')]
    if not ws:
        continue
    n += 1
    rva = u['unwind_info_rva']
    print('uw', hex(rva), 'prolog', u['prolog_size'], 'count', u['count_of_codes'],
          'flags', u['flags'], 'warn', ws)
    print('  raw', pe.read_rva(rva, 4 + u['count_of_codes'] * 2).hex())
    print('  funcs', [(hex(f['begin_rva']), hex(f['end_rva'])) for f in fn_by_uw.get(rva, [])][:3])
    f = (fn_by_uw.get(rva) or [None])[0]
    if f:
        print('  disasm:')
        for ins in list(md.disasm(pe.read_rva(f['begin_rva'], 80), pe.image_base + f['begin_rva']))[:16]:
            print('    ', hex(ins.address), ins.mnemonic, ins.op_str)
print('total', n)

print('=== overlap samples')
ov = [f for f in d['functions'] if f.get('overlapping_previous_in_rva_order')]
print('overlap rows', len(ov), 'kinds', {k: sum(1 for f in ov if f.get('overlap_kind') == k) for k in ('nested', 'partial')})
for kind in ('nested', 'partial'):
    print('---', kind)
    for f in [x for x in ov if x.get('overlap_kind') == kind][:6]:
        print(hex(f['begin_rva']), hex(f['end_rva']), 'uw', hex(f['unwind_info_rva']),
              'len', f['end_rva'] - f['begin_rva'])
