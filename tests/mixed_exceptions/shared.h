// loom_mixed_exceptions: one program of two files, one built without
// exceptions (without.cpp) and one with (with.cpp), linked in that order so
// the linker meets the first file's copies of the templates both use first.
// The same comparator type and the same function pointer type in both, so
// both files instantiate the same ParallelSort and Async specialisations.
#pragma once
#include <loom/loom.h>
#include <vector>

void MaybeThrow(); // in with.cpp: throws when it is told to
int Answer();      // in with.cpp: 42, or throws when it is told to

struct Less
{
	bool operator()(int a, int b) const
	{
		MaybeThrow();
		return a < b;
	}
};

// In without.cpp.
void SortWithoutExceptions(std::vector<int>& v);
int AsyncWithoutExceptions();
