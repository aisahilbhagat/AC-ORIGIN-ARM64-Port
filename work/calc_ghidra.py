IB=0x140000000
print("pdata0 rva", hex(0x52ab000))
print("vt rva/va", hex(58581736), hex(IB+58581736))
print("method0 va", hex(IB+46095792))
print("col rva/va", hex(59985432), hex(IB+59985432))
print("switch table rva", hex(0x7f4f38), "site", hex(0x7ef912), "func", hex(0x7ef850))
print("typed td rva", hex(75025824))
