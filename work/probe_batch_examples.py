import json
for b in ["batch_02_crt_runtime","batch_05_audio","batch_07_d3d11_render_frontend","batch_04_physics_animation"]:
    d=json.load(open(rf"F:\AC-ORIGIN\work\cfg_validate20k\{b}.json"))
    print("==",b,d["function_count"])
    for f in d["functions"][:6]:
        print(" ", hex(f["begin_rva"]), f["insn_count"], f["classification_score"], f["classification_evidence"][:4])
