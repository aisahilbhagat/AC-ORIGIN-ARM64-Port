# Patch: Steam fake interface objects (apply to `phase2/src/shim/host_win32.cpp` AFTER the xlate rebuild finishes)

## Why (evidence)

1. The only delay-loaded DLL is `steam_api64.dll` (PE DataDir[13], RVA 0x3BE4BB8).
   Its 10 delay-IAT slots (0x479BD68..0x479BDB0) ARE in `import_iat.inc`
   (idx 552..561), so lifted calls route directly to `sh_Steam*` shims.
2. `SteamAPI_Init` call site 0x887FCC: result saved in `edi`, then the code
   UNCONDITIONALLY does `mov rcx,[rax+0x68]; mov rdx,[rcx]; call [rdx]` and
   `call [rdx+0x10]` on the `SteamInternal_ContextInit` result BEFORE testing
   Init's result. Current shim returns 0 -> with the fixed xlate, [0x68] reads
   the DOS-header page -> garbage vtable -> `unknown-target` trap.
   => `ContextInit` MUST return a fake object with a callable vtable.
3. `CreateInterface` call site 0x86CA0F: result stored, vtable methods
   [+0x28]/[+0x40]/[+0x48] called, every result null-checked with a graceful
   fail path (`ret`) -> no-op methods returning 0 degrade cleanly.
4. `SteamAPI_RestartAppIfNecessary` called with appid 0x8E210 (582000, correct
   AC Origins AppID); shim returns 0 ("don't restart") - correct.

## Change

Replace the two ContextInit/CreateInterface shims (host_win32.cpp lines ~894-895):

```cpp
extern "C" uint64_t sh_SteamInternal_ContextInit(CPUContext&, uint64_t*) { return 0; }
extern "C" uint64_t sh_SteamInternal_CreateInterface(CPUContext&, uint64_t*) { return 0; }
```

with the block below, and add `#include "ac_host_dispatch.h"` next to the
other includes (line ~5):

```cpp
// ---- steam_api64.dll emulation (delay-loaded; slots patched to stubs 552..561)
// Lifted code dereferences SteamInternal_ContextInit's result without a null
// check ([+0x68] -> iface -> vtable[0]/[2] calls), so the context must be a
// real object. Host-allocated; host addresses pass through xlate() unchanged.
static void ac_steam_noop(ac::CPUContext& c) { c.rax = 0; }
struct SteamFake {
    uint64_t vtable[64];
    uint64_t iface[2];
    uint64_t ctx[0x70 / 8];
};
static SteamFake* g_steam_fake = nullptr;
static const SteamFake* steam_fake() {
    static SteamFake* f = nullptr;
    if (!f) {
        f = new SteamFake();
        std::memset(f, 0, sizeof(SteamFake));
        uint64_t tramp = ac_host_tramp_alloc(&ac_steam_noop);
        for (auto& v : f->vtable) v = tramp;
        f->iface[0] = (uint64_t)f->vtable;   // iface -> vtable
        for (auto& m : f->ctx)   m = (uint64_t)f->iface;  // every member "set"
        g_steam_fake = f;
    }
    return f;
}
extern "C" uint64_t sh_SteamInternal_ContextInit(CPUContext&, uint64_t*) {
    return (uint64_t)steam_fake()->ctx;
}
extern "C" uint64_t sh_SteamInternal_CreateInterface(CPUContext&, uint64_t*) {
    return (uint64_t)steam_fake()->iface;
}
```

## Notes

- Every ctx qword points at the fake iface: unchecked virtual-call patterns
  always hit the no-op tramp; checked patterns pass the null test and then
  fail gracefully on the no-op's null return (matches "steam feature absent").
- The no-op tramp does NOT pop the guest return address; ac_dispatch pops it
  (verified: runtime.cpp ac_dispatch tramp path + dispatch_direct match).
- `ac_host_tramp_alloc` comes from `phase3/include/ac_host_dispatch.h`
  (include dir already on the compile line).
