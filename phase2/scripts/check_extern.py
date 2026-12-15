with open(r'F:\AC-ORIGIN\phase2\src\android_host\input_bridge.cpp', 'r', encoding='utf-8') as f:
    lines = f.readlines()
    for i, line in enumerate(lines, 1):
        if 'extern "C"' in line:
            print(f'Line {i}: {line.strip()}')
        if '} // extern "C"' in line:
            print(f'Line {i}: {line.strip()}')
