import re
s = ' 0x2C12310ull; unsupported_insn(c, 0x2C12310ull, "movshdup");\n  c.rip = 0x2C12315ull; unsupported_insn(c, 0x2C12315ull, "movsldup");\n  c.r11 = (uint64'
pattern = re.compile(r'unsupported_insn\s*\(\s*c\s*,\s*0x[0-9A-Fa-f]+u\s*,\s*"movshdup"\s*\)\s*;')
matches = list(pattern.finditer(s))
print('Matches:', len(matches))
for m in matches:
    print('Match:', repr(m.group()))
