import json, struct, sys
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

j = json.load(open(r'F:\AC-ORIGIN\work\unwind_sample.json'))
pe = common.PEFile(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
md = Cs(CS_ARCH_X86, CS_MODE_64)
for r in j['functions']:
    uw = r.get('unwind', {})
    if uw.get('handler_rva'):
        print('FUNC', hex(r['begin_rva']), hex(r['end_rva']), 'u', hex(r['unwind_info_rva']),
              'flags', uw['flags'], 'handler', hex(uw['handler_rva']), 'data', hex(uw['handler_data_rva']))
        print('  head', pe.read_rva(uw['handler_data_rva'], 64).hex())
        print('  hcode', pe.read_rva(uw['handler_rva'], 48).hex())
        for ins in md.disasm(pe.read_rva(uw['handler_rva'], 48), pe.image_base + uw['handler_rva']):
            print('   ', hex(ins.address), ins.mnemonic, ins.op_str)
        print('  handler record', json.dumps(uw.get('handler'), indent=2)[:1500])
