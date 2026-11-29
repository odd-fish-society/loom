// Built with -fno-exceptions (see shared.h).
#include "shared.h"

void SortWithoutExceptions(std::vector<int>& v)
{
	loom::ParallelSort(v.begin(), v.end(), Less{});
}

int AsyncWithoutExceptions()
{
	return loom::Async(&Answer).Get();
}
