// Built with exceptions (see shared.h): what a callable throws here is caught
// whichever file's copy of a template the linker kept.
#include "shared.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <stdexcept>

static std::atomic<long> s_calls{ 0 }, s_throwAt{ -1 };
static std::atomic<bool> s_fail{ false };

void MaybeThrow()
{
	if (s_calls++ == s_throwAt.load())
		throw std::runtime_error("comparator");
}

int Answer()
{
	if (s_fail)
		throw std::runtime_error("callable");
	return 42;
}

static void Fill(std::vector<int>& v)
{
	for (size_t i = 0; i < v.size(); i++)
		v[i] = int((i * 2654435761u) % 100000);
}

int main()
{
	loom::Pool pool(loom::PoolConfig{ .workerCount = 3 });
	int failures = 0;
	std::vector<int> v(400000); // large enough for the parallel sort
	Fill(v);
	SortWithoutExceptions(v);
	if (!std::is_sorted(v.begin(), v.end()))
	{
		std::printf("FAIL: the sort from the file without exceptions did not sort\n");
		failures++;
	}
	if (AsyncWithoutExceptions() != 42)
	{
		std::printf("FAIL: Async from the file without exceptions\n");
		failures++;
	}

	Fill(v);
	s_calls = 0;
	s_throwAt = 300000;
	bool caught = false;
	try
	{
		loom::ParallelSort(v.begin(), v.end(), Less{});
	}
	catch (const std::runtime_error&)
	{
		caught = true;
	}
	s_throwAt = -1;
	if (!caught)
	{
		std::printf("FAIL: a comparator's exception did not reach ParallelSort's caller\n");
		failures++;
	}

	s_fail = true;
	caught = false;
	try
	{
		(void)loom::Async(&Answer).Get();
	}
	catch (const std::runtime_error&)
	{
		caught = true;
	}
	if (!caught)
	{
		std::printf("FAIL: a callable's exception did not reach its future\n");
		failures++;
	}
	std::printf(failures ? "loom_mixed_exceptions: %d failed\n" : "loom_mixed_exceptions: all checks passed\n", failures);
	return failures ? 1 : 0;
}
