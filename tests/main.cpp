// The standalone loom suite executable (loom_tests; with LOOM_SANITIZE=thread
// the TSAN run):
// links ONLY loom — no engine, no window, no third-party threads — so the
// TSAN run reports loom's races and nothing else. The doctest main registers
// the suite's TEST_CASEs from loom/LoomTests.h; a host (TinyEngine's tinytest)
// runs the same cases in the full-suite binary.

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
// doctest includes <ciso646> under Clang, whose libstdc++ warns about it from
// C++20 on.
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-W#warnings"
#endif
#include <doctest/doctest.h>
#if defined(__clang__)
#pragma clang diagnostic pop
#endif

#include "loom/LoomTests.h"
