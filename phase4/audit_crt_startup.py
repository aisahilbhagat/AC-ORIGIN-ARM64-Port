import pefile, capstone, struct, json, io, re, glob, os
from collections import defaultdict, deque

print('='*70)
print('PHASE 1: FIXED-POINT TRANSITIVE-CLOSURE AUDIT')
print('='*70)

# ---------- 1. LOAD PE METADATA ----------
pe = pefile.PE(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe', fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__

# Section ranges
text_rva, text_sz = 0x1000, 0x3491000
rdata_rva, rdata_sz = 0x3492000, 0x75BC00
data_rva, data_sz = 0x3BEE000, 0x16BCC5C

def in_text(rva): return text_rva <= rva < text_rva + text_sz
def in_rdata(rva): return rdata_rva <= rva < rdata_rva + rdata_sz
def in_data(rva): return data_rva <= rva < data_rva + data_sz

# .pdata RUNTIME_FUNCTION table
pdata_rva, pdata_sz = 0x52AB000, 0x321A00
pdata_off = pe.get_offset_from_rva(pdata_rva)
pdata_entries = []
for i in range(pdata_sz // 12):
    b, e, u = struct.unpack_from('<III', data, pdata_off + i*12)
    pdata_entries.append((b, e))
pdata_entries.sort()
pdata_starts = [b for b,e in pdata_entries]

def pdata_bounds(rva):
    import bisect
    i = bisect.bisect_right(pdata_starts, rva) - 1
    if i >= 0:
        b, e = pdata_entries[i]
        if b <= rva < e:
            return b, e
    return None

# IAT from imports.json
imp = {e['iat_rva']: e for e in json.load(open(r'F:\AC-ORIGIN\phase2\data\imports.json'))}

# Import dispatch table (import_iat.inc) - RVAs patched to stubs
inc = io.open(r'F:\AC-ORIGIN\phase2\src\runtime\import_iat.inc','r',encoding='utf-8',errors='ignore').read()
iat_rvas_patched = set(int(r,16) for r in re.findall(r'\{0x([0-9A-Fa-f]+)u', inc))

# ---------- 2. LOAD LIFTED FUNCTIONS & RUNTIME SHIMS ----------
funcs = {}
for p in glob.glob(r'F:\AC-ORIGIN\phase2\src\generated\**\part_*.cpp', recursive=True):
    with io.open(p, 'r', encoding='utf-8', errors='ignore') as f:
        txt = f.read()
    for m in re.finditer(r'void (sub_[0-9A-Fa-f]{8})\(CPUContext& c\)', txt):
        j = txt.find('\nvoid ', m.end())
        funcs[m.group(1)] = txt[m.end():j if j >= 0 else len(txt)]

ft = io.open(r'F:\AC-ORIGIN\phase2\src\runtime\function_table.inc','r',encoding='utf-8',errors='ignore').read()
lifted_rvas = set(int(m,16) for m in re.findall(r'0x([0-9A-Fa-f]{8})u', ft))

# runtime.cpp shims
rt = io.open(r'F:\AC-ORIGIN\phase2\src\runtime\runtime.cpp','r',encoding='utf-8',errors='ignore').read()
shim_rvas = set(int(x,16) for x in re.findall(r'\{0x([0-9A-Fa-f]{8})u, &shim_', rt))

# import_shims.cpp shim names
impsh = io.open(r'F:\AC-ORIGIN\phase2\src\generated_shims\import_shims.cpp','r',encoding='utf-8',errors='ignore').read()
shimmed_imports = set(re.findall(r'sh_([A-Za-z0-9_]+)\(CPUContext', impsh))

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

def get_function_bounds(rva):
    b = pdata_bounds(rva)
    if b: return b
    # BFS basic blocks
    visited = set()
    work = [rva]
    min_a, max_a = rva, rva
    while work:
        cur = work.pop()
        if cur in visited or not in_text(cur): continue
        visited.add(cur)
        min_a = min(min_a, cur)
        max_a = max(max_a, cur)
        off = pe.get_offset_from_rva(cur)
        if off >= len(data): continue
        blk = data[off:off+128]
        for insn in md.disasm(blk, base+cur):
            a = insn.address - base
            if a >= text_rva + text_sz: break
            if insn.mnemonic == 'ret':
                max_a = max(max_a, a + insn.size)
                break
            if insn.mnemonic == 'jmp' and insn.op_str.startswith('0x'):
                try:
                    t = int(insn.op_str, 16)
                    if in_text(t - base):
                        work.append(t - base)
                        max_a = max(max_a, a + insn.size)
                except: pass
            if insn.mnemonic == 'call' and insn.op_str.startswith('0x'):
                try:
                    t = int(insn.op_str, 16)
                    if in_text(t - base):
                        work.append(t - base)
                except: pass
            if a > cur + 512: break
    return min_a, max_a + 16

def extract_targets_from_range(start, end):
    targets = set()
    iat_calls = set()
    rip_accesses = []
    off = pe.get_offset_from_rva(start)
    end_off = pe.get_offset_from_rva(end)
    blk = data[off:end_off]
    for insn in md.disasm(blk, base+start):
        a = insn.address - base
        if a >= end: break
        # direct call
        if insn.mnemonic == 'call' and '[' not in insn.op_str:
            try:
                t = int(insn.op_str, 16)
                if in_text(t - base):
                    targets.add(t - base)
            except: pass
        # tail jmp
        if insn.mnemonic == 'jmp' and '[' not in insn.op_str:
            try:
                t = int(insn.op_str, 16)
                if in_text(t - base) and t - base >= end:
                    targets.add(t - base)
            except: pass
        # RIP-relative lea
        if insn.mnemonic == 'lea' and 'rip' in insn.op_str:
            try:
                disp = int(insn.op_str.split('[')[-1].split('+')[-1].rstrip(']').strip(), 16)
                t = a + insn.size + disp
                if in_text(t):
                    targets.add(t)
                if in_rdata(t) or in_data(t):
                    rip_accesses.append(('lea', a, t))
            except: pass
        # RIP-relative call/jmp [rip+d] -> IAT
        if 'rip' in insn.op_str and '[' in insn.op_str and insn.mnemonic in ('call','jmp'):
            try:
                disp = int(insn.op_str.split('[')[-1].split('+')[-1].rstrip(']').strip(), 16)
                t = a + insn.size + disp
                if in_rdata(t) or in_data(t):
                    iat_calls.add(t)
                    rip_accesses.append(('iat', a, t))
            except: pass
        # RIP-relative mem access
        if 'rip' in insn.op_str and '[' in insn.op_str and insn.mnemonic in ('mov','and','or','xor','add','sub','cmp','test'):
            try:
                disp = int(insn.op_str.split('[')[-1].split('+')[-1].rstrip(']').strip(), 16)
                t = a + insn.size + disp
                if in_rdata(t) or in_data(t):
                    rip_accesses.append((insn.mnemonic, a, t))
            except: pass
    return targets, iat_calls, rip_accesses

# ---------- 3. SEED BFS ----------
seed_rvas = [0x327566C, 0x32557F0, 0x3272DC8, 0x327582C]

# Add initializer tables
tables = []
for t_start in [0x34C6D30, 0x38D91C8]:
    if t_start + 0x1000 >= len(data): continue
    for a in range(t_start, t_start + 0x1000, 8):
        v = struct.unpack_from('<Q', data, a)[0]
        if v == 0: break
        rva = v - base if v >= base else v
        if in_text(rva):
            tables.append(rva)
        elif v > base + 0x5761000:
            break

seed_rvas.extend(tables)
print(f'Seed RVAs: {len(seed_rvas)} (including {len(tables)} from initializer tables)')
for r in sorted(set(seed_rvas))[:20]:
    print(f'  0x{r:08X}')
if len(set(seed_rvas)) > 20:
    print(f'  ... and {len(set(seed_rvas))-20} more from tables')

# ---------- 4. FIXED-POINT BFS ----------
closure = set()
missing = {}
iat_closure = set()
missing_iat = {}
rip_accesses_all = []

work = deque(set(seed_rvas))
iteration = 0
while work:
    rva = work.popleft()
    if rva in closure: continue
    closure.add(rva)
    iteration += 1
    
    b, e = get_function_bounds(rva)
    targets, iat_calls, rip_acc = extract_targets_from_range(b, e)
    
    for t in targets:
        if t not in closure and t not in work:
            work.append(t)
    
    for iat in iat_calls:
        iat_closure.add(iat)
    
    rip_accesses_all.extend(rip_acc)
    
    known = rva in lifted_rvas or rva in shim_rvas
    if not known:
        missing.setdefault(rva, set()).add(rva)
    
    for iat in iat_calls:
        if iat not in iat_rvas_patched:
            missing_iat[iat] = iat

print(f'\nBFS complete. Iterations: {iteration}')
print(f'Reachable code RVAs: {len(closure)}')
print(f'Missing code RVAs: {len(missing)}')
print(f'IAT slots called: {len(iat_closure)}')
print(f'Missing IAT slots: {len(missing_iat)}')

# ---------- 5. CLASSIFY MISSING ----------
print('\n' + '='*70)
print('MISSING CODE RVAs (from BFS closure):')
print('='*70)
for rva in sorted(missing):
    in_pdata = pdata_bounds(rva) is not None
    already_lifted = rva in lifted_rvas
    print(f'  0x{rva:08X} | in_pdata={in_pdata} | already_lifted={already_lifted}')

print('\n' + '='*70)
print('MISSING IAT IMPORTS:')
print('='*70)
for iat in sorted(missing_iat):
    e = imp.get(iat)
    print(f'  0x{iat:08X} -> {e["module"]}!{e["symbol"]}' if e else f'  0x{iat:08X} -> NOT IN imports.json')

print('\n' + '='*70)
print('RIP-RELATIVE MEM ACCESSES (from reachable code):')
print('='*70)
rip_by_target = defaultdict(list)
for kind, src, tgt in rip_accesses_all:
    rip_by_target[tgt].append((kind, src))
for tgt in sorted(rip_by_target):
    kinds = set(k for k,s in rip_by_target[tgt])
    print(f'  0x{tgt:08X} ({"/".join(kinds)}) from {len(rip_by_target[tgt])} sites')

# Disassembly for missing code RVAs
print('\n' + '='*70)
print('DISASSEMBLY OF MISSING CODE RVAs:')
print('='*70)
for rva in sorted(missing):
    print(f'\n--- 0x{rva:08X} ---')
    d = pe.__data__[pe.get_offset_from_rva(rva):pe.get_offset_from_rva(rva)+80]
    for insn in md.disasm(d, base+rva):
        note = ''
        if 'rip' in insn.op_str and insn.mnemonic in ('call','jmp'):
            try:
                d2 = int(insn.op_str.split('+ ')[-1].rstrip(']'), 16)
                t = insn.address - base + insn.size + d2
                e = imp.get(t)
                note = f'   ; IAT 0x{t:08X} = {e["module"]+"!"+e["symbol"] if e else "?"}'
            except: pass
        elif insn.mnemonic == 'call':
            try: note = f'   ; -> 0x{int(insn.op_str,16)-base:08X}'
            except: pass
        print(f'  {insn.address-base:08X}  {insn.bytes.hex():<18s} {insn.mnemonic:<6s} {insn.op_str}{note}')
        if insn.mnemonic in ('ret','jmp') or insn.address-base >= rva+64: break
