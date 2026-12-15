import re
# Test simpler patterns
s = ' 0x2C12310ull; unsupported_insn(c, 0x2C12310ull, "movshdup");\n  c.rip = 0x2C12315ull; unsupported_insn(c, 0x2C12315ull, "movsldup");\n  c.r11 = (uint64'

patterns = [
    r'unsupported_insn',
    r'unsupported_insn\s*\(',
    r'unsupported_insn\s*\(\s*c',
    r'unsupported_insn\s*\(\s*c\s*,',
    r'unsupported_insn\s*\(\s*c\s*,\s*0x',
    r'unsupported_insn\s*\(\s*c\s*,\s*0x[0-9A-Fa-f]+',
    r'unsupported_insn\s*\(\s*c\s*,\s*0x[0-9A-Fa-f]+u',
    r'unsupported_insn\s*\(\s*c\s*,\s*0x[0-9A-Fa-f]+u\s*,',
    r'unsupported_insn\s*\(\s*c\s*,\s*0x[0-9A-Fa-f]+u\s*,\s*"',
    r'unsupported_insn\s*\(\s*c\s*,\s*0x[0-9A-Fa-f]+u\s*,\s*"movshdup"',
]

for p in patterns:
    pattern = re.compile(p)
    m = pattern.search(s)
    print(f'{p:60s} -> {bool(m)}')
