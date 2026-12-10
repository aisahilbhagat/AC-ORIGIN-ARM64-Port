import json, collections, sys
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')

d = json.load(open(r'F:\AC-ORIGIN\phase1\output\unwind_tables.json'))
fns = d['functions']
print('functions', len(fns))
errs = [f for f in fns if 'error' in f]
print('error entries', len(errs))
for e in errs:
    print(' ', e)
ov = [f for f in fns if f.get('overlapping_previous')]
print('overlap rows', len(ov))
# analyze duplicates and nesting
seen = {}
dup = 0
nested = 0
partial = 0
prev = None
examples = []
for f in fns:
    if 'error' in f: continue
    b, e = f['begin_rva'], f['end_rva']
    key = (b, e)
    if key in seen:
        dup += 1
        if len(examples) < 8: examples.append(('dup', hex(b), hex(e)))
    elif prev and b < prev[1]:
        if e <= prev[1]:
            nested += 1
            if len(examples) < 8: examples.append(('nested', hex(b), hex(e), 'inside', hex(prev[0]), hex(prev[1])))
        else:
            partial += 1
            if len(examples) < 8: examples.append(('partial', hex(b), hex(e), 'prev_end', hex(prev[1])))
    seen[key] = True
    prev = (b, e)
print('exact duplicates', dup, 'nested', nested, 'partial', partial)
for x in examples: print(' ', x)

# funcinfo warnings
warn = collections.Counter()
for fi in d['funcinfos']:
    for w in fi.get('warnings', []):
        warn[w.split(':')[0]] += 1
print('funcinfo warnings', dict(warn))
print('funcinfos with 0 tables', sum(1 for fi in d['funcinfos'] if fi.get('try_block_count',0)==0 and fi.get('max_state',0)>0))
# check the 12 errors begin/end
print('stats', json.dumps(d['stats'], indent=1)[:3000])
