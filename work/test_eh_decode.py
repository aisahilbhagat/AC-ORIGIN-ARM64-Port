import sys, json
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common
from unwind_scan import Decoder

EXE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = common.PEFile(EXE)
d = Decoder(pe)

for uw in (0x3957770, 0x395745c, 0x3b65508, 0x39568f8, 0x3b64078):
    r = d.decode_unwind(uw)
    print('==== UNWIND', hex(uw), 'flags', r.get('flags'), 'frame', r.get('frame_size'), 'confidence', r.get('confidence'))
    h = r.get('handler')
    print(' handler:', json.dumps(h, indent=1)[:1200] if h else None)

for fi in (0x34cab98, 0x34cab48, 0x37dd680, 0x37dde40):
    r = d.decode_cxx_funcinfo(fi, pe.read_u32(fi))
    print('==== FUNCINFO', hex(fi), 'max_state', r.get('max_state'), 'tries', r.get('try_block_count'),
          'catches', r.get('catch_handler_count'), 'typed', r.get('typed_catch_count'),
          'ip', r.get('ip_to_state_count'), 'warn', r.get('warnings'))
    for tb in r.get('try_blocks', []):
        print('  try', tb['try_low'], tb['try_high'], tb['catch_high'], 'handlers', len(tb['handlers']))
        for hd in tb['handlers']:
            print('    handler', hex(hd['handler_rva']), 'in_text', hd['handler_rva_in_text'],
                  'type', hd['type_name'], 'frame', hex(hd['frame_offset']))
    for ip in r.get('ip_to_state_map', [])[:10]:
        print('  ip', hex(ip['ip']), 'state', ip['state'], 'in_text', ip['ip_in_text'])
