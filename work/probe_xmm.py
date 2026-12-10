import json, sys
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

d = json.load(open(r'F:\AC-ORIGIN\phase1\output\unwind_tables.json'))
pe = common.PEFile(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
md = Cs(CS_ARCH_X86, CS_MODE_64)
fn_by_uw = {}
for f in d['functions']:
    if 'error' not in f:
        fn_by_uw.setdefault(f['unwind_info_rva'], []).append(f)
shown = 0
for u in d['unwind_infos']:
    if any(o[1] == 'UWOP_SAVE_XMM128' for o in u.get('ops', [])):
        rva = u['unwind_info_rva']
        f = fn_by_uw.get(rva, [None])[0]
        print('uw', hex(rva), 'prolog', u['prolog_size'], 'cnt', u['count_of_codes'], 'frame', u['frame_size'])
        print('  ops', [(o[0], o[1], o[2], o[3]) for o in u['ops']])
        print('  raw', pe.read_rva(rva, 4 + u['count_of_codes']*2).hex())
        if f:
            begin = f['begin_rva']
            print('  func', hex(begin), hex(f['end_rva']))
            for ins in list(md.disasm(pe.read_rva(begin, 64), pe.image_base + begin))[:10]:
                print('    ', hex(ins.address), ins.mnemonic, ins.op_str)
        shown += 1
        if shown >= 4: break
