import json
d=json.load(open(r'F:\AC-ORIGIN\phase2\data\pe_sections.json',encoding='utf-8'))
for s in d['sections']:
    print(f"{s['name']:12} RVA=0x{s['virtual_address']:08X} VSize=0x{s['virtual_size']:08X} RawSize=0x{s['size_of_raw_data']:08X} RawPtr=0x{s['pointer_to_raw_data']:08X} Chars=0x{s['characteristics']:X}")
print(f"ImageBase=0x{d['image_base']:X} SizeOfImage=0x{d['size_of_image']:X}")
