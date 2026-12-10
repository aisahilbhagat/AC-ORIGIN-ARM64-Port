import sys, struct, collections
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

EXE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = common.PEFile(EXE)
rf = common.parse_exception_directory(EXE)

UWOP_NAMES = {0:'PUSH_NONVOL',1:'ALLOC_LARGE',2:'ALLOC_SMALL',3:'SET_FPREG',4:'SAVE_NONVOL',5:'SAVE_NONVOL_FAR',6:'SAVE_XMM128',7:'SAVE_XMM128_FAR',8:'PUSH_MACHFRAME',9:'EPILOG',10:'SPARE'}

def slots_for(op, info):
    if op == 0: return 1
    if op == 1: return 2 if info == 0 else (3 if info == 1 else 1)
    if op == 2: return 1
    if op == 3: return 1
    if op == 4: return 2
    if op == 5: return 3
    if op == 6: return 2
    if op == 7: return 3
    if op == 8: return 1
    return 1

bad = []
for e in rf[:20000]:
    u = e['unwind_info_rva']
    if not u: continue
    hdr = pe.read_u32(u)
    ver = hdr & 7; flags = (hdr >> 3) & 0x1f
    cnt = pe.read_u8(u+2)
    if ver != 1: continue
    slot = 0; unknown = []
    while slot < cnt:
        b0 = pe.read_u8(u+4+slot*2); b1 = pe.read_u8(u+4+slot*2+1)
        op = (b1 >> 4) & 0xf; info = b1 & 0xf
        if op > 10:
            unknown.append((slot, b0, op, info))
        slot += slots_for(op, info)
        if slot > 255: break
    if unknown:
        bad.append((e, u, flags, cnt, unknown))
print('records with unknown ops in first 20k:', len(bad))
for e, u, flags, cnt, unknown in bad[:12]:
    raw = pe.read_rva(u, min(4 + cnt*2 + 16, 128))
    print('func', hex(e['begin_rva']), hex(e['end_rva']), 'uw', hex(u), 'flags', flags, 'cnt', cnt,
          'unknown', [('slot',s,'off',hex(o),'op',op,'info',i) for s,o,op,i in unknown])
    print('  raw', raw.hex())
    # dump decoded slots
    slot = 0
    while slot < cnt:
        b0 = pe.read_u8(u+4+slot*2); b1 = pe.read_u8(u+4+slot*2+1)
        op = (b1 >> 4) & 0xf; info = b1 & 0xf
        print('   slot', slot, 'off', hex(b0), 'op', op, UWOP_NAMES.get(op,'?'), 'info', info)
        slot += slots_for(op, info)
