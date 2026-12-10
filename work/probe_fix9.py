import sys, json
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common
import unwind_scan

pe = common.PEFile(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
dec = unwind_scan.Decoder(pe)
targets = [0x398f1fc, 0x3a092f4, 0x3a09318, 0x3a0d6d0, 0x3a8ebf0,
           0x3a8ec14, 0x3b5f640, 0x3b5f668, 0x3bb96fc]
for t in targets:
    u = dec.decode_unwind(t)
    print('uw', hex(t), 'flags', u.get('flags'), 'prolog', u.get('prolog_size'),
          'count', u.get('count_of_codes'), 'frame', u.get('frame_size'),
          'conf', u.get('confidence'), 'depth', u.get('chain_depth'))
    print('   ops', [(o[0], o[1], o[2], o[3]) for o in u.get('ops', [])])
    print('   warnings', u.get('warnings'))
    if u.get('chained'):
        print('   chained', {k: (hex(v) if isinstance(v, int) else v) for k, v in u['chained'].items()})
