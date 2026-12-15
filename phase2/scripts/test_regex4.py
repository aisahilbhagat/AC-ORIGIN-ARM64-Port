import re
s = ' 0x2C12310ull; unsupported_insn(c, 0x2C12310ull, "movshdup");\n  c.rip = 0x2C12315ull; unsupported_insn(c, 0x2C12315ull, "movsldup");\n  c.r11 = (uint64'

# Check what's after the hex number
pattern = re.compile(r'0x[0-9A-Fa-f]+u')
m = pattern.search(s)
if m:
    print('Found hex:', repr(m.group()))
    # Show context after
    end = m.end()
    print('After hex:', repr(s[end:end+20]))

# Try matching the comma
pattern2 = re.compile(r'unsupported_insn\s*\(\s*c\s*,\s*0x[0-9A-Fa-f]+u')
m = pattern2.search(s)
if m:
    print('Matched up to u:', repr(m.group()))
    end = m.end()
    print('After:', repr(s[end:end+30]))
