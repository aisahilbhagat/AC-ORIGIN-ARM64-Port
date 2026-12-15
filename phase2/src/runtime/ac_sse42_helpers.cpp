// Phase 2.5 — SSE4.2 Instruction Lowering Helpers (definitions)
#include "ac_sse42_helpers.hpp"

namespace ac {

thread_local PcmpistriFlags g_pcmpistri_flags;

// Phase 4: no-op Itanium ABI TLS-init wrapper (all fields are default-false and
// .tbss is zero-filled, so dynamic initialization is equivalent to zero-init).
extern "C" void _ZTHN2ac17g_pcmpistri_flagsE() {}

} // namespace ac
