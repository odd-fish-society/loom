# Changelog

Each release is an annotated tag (`v0.x.0`, or `v0.x.y` for a release of
fixes only) whose message is the entry below.
Versions before 1.0 may change the API; every entry says whether existing
callers need to change anything.

## Updating from an older version

Seven releases changed things for existing callers. Updating from 0.9.0 to
any later version, check these:

- 0.10.0: `Shutdown` drains every live task first, so it blocks until they
  have run (it gives up on what can never run, after
  `PoolConfig::shutdownTimeoutMs`). `DedicatedId`s are handed out once per
  pool and are no longer small, dense indices. `ThreadStats::tasksRun`
  includes tasks run while helping. `LiveTaskCount` and `PendingTaskCount` can
  lag briefly behind finished tasks.
- 0.11.0: `ParallelFor` with `chunkSize` 0 now chunks automatically (it did
  nothing). A task's exception now cancels its counter: that counter's tasks
  that have not started are skipped.
- 0.19.0: names changed across the API, all at once (the full list is in
  its entry below; the compiler finds every use). Handles are their own
  types: code that stores one as an integer needs a cast
  (`static_cast<uint32_t>(h)`, `CounterHandle{ v }`), and a positional
  `TaskDesc{ ... }` that gives 0 for `thread` gives `{}`. A Dedicated task
  with no `thread` now asserts instead of going to the first dedicated
  thread.
- 0.20.2: some misuse that used to fail quietly in a release build now
  ends the program, saying why (the list is in its entry below).
  `UnregisterDedicatedThread` waits for every task submitted to the
  thread, `ParkAll` refuses a second park and pool-thread callers, and
  `PumpMainThreadTasks` runs only on the main thread.
- 0.20.3: more misuse ends the program, saying why, and so does running
  out of memory inside loom's own bookkeeping (the list is in its entry
  below). A Shutdown from another thread needs the main thread to only
  pump from then on, and the default worker count follows the CPUs the
  process may use.
- 0.20.4: pipelines and graph runs no longer isolate themselves deep in
  waits (0.20.3 did from 64 deep), and a pump inside Isolated runs only
  that region's main-thread tasks.
- 0.21.0: a moving `co_await` of a future waits for the other
  continuations to read the value instead of copying it, and main-thread
  work runs only on the thread that made the pool.

## 0.21.3 (2026-12-04): docs with Lantern

Existing callers don't need to change.

- The docs are built with Lantern: `docs.cluau` declares them, the design
  and the rules are manual pages (`docs/manual/`), the API pages come from
  the public headers, each release publishes the site to GitHub Pages and
  attaches its database, and CI runs `lantern check`.

## 0.21.2 (2026-11-29): a woken wait, a thread's exit, and mixed exception builds

Fixes:

- A WaitFor woken as its counter reached zero could wait on another
  counter instead of returning. If the counter was destroyed and its entry
  reused 4,095 times before the woken thread looked again, which takes
  only a few thousand creates and destroys with a small `maxCounters`,
  the handle's 12-bit generation had come round to the same value and the
  wait took the new counter for its own. Each entry now counts its
  lifetimes in 64 bits and a wait compares that count; handles are
  unchanged.
- In a build without futexes, a thread's sleep state (a mutex and a
  condition variable) was destroyed when the thread exited, so a
  `thread_local` made before the thread first slept, destroyed after it,
  could wait on destroyed objects in its destructor. The state is now made
  on the first sleep and never destroyed; none of loom's `thread_local`s
  has a destructor.
- A program with some files built with exceptions and some without could
  lose a callable's exception, or end on it. Futures and ParallelSort
  caught exceptions in header code that differed between the two builds,
  and where two files used the same callable or comparator type the
  linker kept one of the two bodies, by link order. The catching now
  happens inside the library, so it depends only on how loom was built. A
  new test program, `loom_mixed_exceptions`, builds a file each way and
  runs in CI and in hamr.
- A test of reused counter entries assumed its waiter was asleep after
  200 microseconds; under a sanitizer it sometimes was not and the test
  ended on a destroyed counter. It now waits until the debug dump shows
  the waiter asleep.

What existing callers may notice: nothing in the API or its behaviour.

## 0.21.1 (2026-11-29): loom builds with Kiln

loom builds with [Kiln](https://github.com/odd-fish-society/kiln) 0.4 or
later, and with CMake as before. `kiln build loom_tests loom_faults
loom_fuzz loom_stress loom_bench` builds the suite and the test programs;
`--config dev` is a debug build, `dev-asan`, `dev-ubsan`, `dev-tsan` and
`dev-asan-ubsan` build with the sanitizers they name, and `--feature
no_futex=1`, `no_thread_records=1` and `werror=1` are the options. A Kiln
0.5.1 workspace can include loom's and depend on `loom/loom`, which needs
nothing else, and on `loom_suite/suite` to run loom's cases in its own
doctest binary; a doctest plugin the workspace already has is used
instead of loom's. CI builds every configuration with Kiln, and with CMake
a GCC Release run, the no-exceptions build and the installed package. The
release is built with Kiln, and its notes say how to include loom from a
workspace.

Fixes:

- A dedicated thread being unregistered could still leave holding a wake
  for pool work, which 0.21.0 set out to fix. It read its stop flag twice
  in a pass, once to decide whether to pass the wake on and once whether
  to steal, and an unregister between the two left the wake neither
  passed on nor used: with no worker free, a WaitFor on the main thread
  slept on. It reads the flag once.
- The suite's header compiles against a library built without the test
  hooks again, as a host's test binary uses it: one case added in 0.20.4
  used them outside their guard. It also builds under Clang with warnings
  as errors: doctest's `<ciso646>` warns there, and a test's decoy
  `operator&` called itself.
- The fuzzer's tasks read their dedicated thread's entry without
  `operator[]`'s bounds check, which in an unoptimised build read the
  list's size while the main thread added to it (ThreadSanitizer reported
  it in about half of an -O0 build's programs).

What existing callers may notice: nothing in the API or its behaviour.
In a checkout, `build/` now holds Kiln's target files, so the README's
CMake examples build in `build-cmake/`.

## 0.21.0 (2026-11-29): regions in the debug dump, a lean build, and a third bug hunt

- The debug dump shows Isolated regions. `DebugThread::region` is the
  region a thread is in and `DebugThread::waitingRegion` the region of
  the wait it is in; `DebugTask::region` is the region a task waiting on
  a counter or a limiter was submitted in; `DebugState::regions` lists,
  for each region, the threads in it and how many of its tasks are
  queued for the main thread, for dedicated threads and in the shared
  queue (a worker's own deque is lock-free, so its entries are not
  counted). The text has a regions section, and a hint for the main
  thread waiting in a region while main-thread tasks from outside it are
  queued: that wait never runs them. Region numbers are 32-bit.
- `LOOM_THREAD_RECORDS=OFF` in CMake (the define `LOOM_NO_THREAD_RECORDS`)
  leaves out what each thread records for the dump (the task it runs, the
  wait it is in and its region) for a shipping build: the smallest tasks
  run about 1 ns, a few percent, faster. The dump still shows the
  counters and limiters with the tasks waiting on them and the queues by
  region, says the records are missing (`DebugState::threadRecords`) and
  leaves out the hints that need them. The records stay on by default.

A third bug hunt found the rest. The fixes that could hang, crash or give
wrong results:

- A Shutdown that found another under way read the Pool again after the
  first returned, so an owner that destroyed the Pool right then (the
  destructor, or a thread that shuts down and deletes) freed memory it
  still read. A Shutdown on the main thread inside Isolated drained with
  the region's filter and gave up, at its timeout, on main-thread tasks
  queued outside the region; it now leaves the region while it runs.
- A region's tag was 16 bits: a region still open after 65535 later
  Isolated calls shared its tag with a new one, each one's waits ran the
  other's tasks, and a wait that picked up a task waiting for it never
  ended. Tags are 32 bits.
- ParkAll could return true while a dedicated thread being unregistered
  was still inside a pool task. Such a thread could also take the wake
  meant for new pool work and not pass it on, so with no worker free a
  WaitFor on the main thread, which could have run the task, slept on.
- A future dropped from a thread_local's or a static's destructor at exit
  wrote into freed memory.
- A pool knew its main thread by its `std::thread::id`. Made on a thread
  that then exited, it ran main-thread work on a later thread given the
  same id, often one of its own dedicated threads. Only the thread that
  made the pool is its main thread now.
- ParallelSort and the scans wrote neighbouring elements of a
  `vector<bool>` from several threads, a data race past about two million
  elements. A range whose iterators give a proxy rather than a reference
  is now sorted by `std::sort`, and a scan into one runs serially.
- Future::Get, `co_await` of a future, Promise::SetException and a
  coroutine's unhandled exception had one body with exceptions and
  another without. A program mixing both builds got one of each from the
  linker, and code with exceptions could see a failed future's Get end
  the program instead of throwing. The bodies are the same in every build.
- A Pipeline stage whose adding threw bad_alloc was left half-added: a
  Source added again ended the program as a second Source, and a stage
  added after a failed Source became the source.

And smaller ones:

- The header compiles where the docs say it does and did not: `co_await`
  of a temporary future and `PerThread::Local` of a type that claims a
  copy it cannot make (a vector of unique_ptr), ParallelFor given a plain
  function's name, ParallelReduce of bool, and Async or Then with a
  callable returning a type that cannot be moved. A callable, comparator
  or pipeline item with its own unary `&` no longer runs what that
  returns. It also builds without warnings under `-Wsign-conversion`, and
  with `min` and `max` macros (windows.h).
- Three costs grew with counts a caller controls: a pump inside a region
  ran a resubmitting task once for every outside entry queued, the debug
  dump counted regions slowly under the queues' locks, and an isolated
  wait walked the whole shared queue for each of its own tasks there.
  Isolated regions' entries now sit in shared queues of their own.
- The default worker count takes the CPU quotas of the cgroups above the
  process's own too.
- A free slot batch listed its slots in bytes holding an atomic. A batch
  now holds 14 slots and a thread's cache 28.
- Three debug dump texts said more than loom knew.
- The README says what loom keeps per process and per thread, what a fork
  with a live pool leaves the child, why `std::exit` inside a task ends a
  program whose Pool is a static, that a library built without exceptions
  needs tasks that do not throw, and that loom is 64-bit only (a
  static_assert says so). The header says High tasks waiting on a limiter
  run latest first, and what unregistering a parked dedicated thread does.

The fuzzer now makes pools of up to 31 workers, Shutdown from another
thread, profiler hooks, Submit batches, void futures and coroutines,
limiters changed from their own tasks, Isolated from every kind of
thread, graph runs sharing a counter, and dedicated threads registered
and unregistered from outside threads, some while parked. Every fix above
that could be shown has a test that fails without it.

What existing callers may notice:

- A moving `co_await` of a future (of a temporary, or
  `co_await std::move(f)`) waits for the other continuations still
  reading the value, as it already did for a type that cannot be copied,
  rather than copying the value for them.
- Main-thread work runs only on the thread that made the pool, and
  nowhere once that thread has exited.
- The default worker count can be lower where a cgroup above the process
  sets a CPU quota.
- A `vector<bool>` or another range of proxies sorts and scans on the
  calling thread.

## 0.20.5 (2026-11-27): the Odd Fish Society License

No changes to the library. loom is now under the Odd Fish Society
License, which it shares with kiln, cluau, hamr, wisp, hearth and tmath.
Like the loom License before it, it is MIT plus a credit line. The credit
now reads "Uses loom - Copyright (c) 2026 Odd Fish Society / Felipe Lara",
and a product that uses several of these libraries may credit them all
in one line, giving the copyright notice once. The license also counts as
covered a product that one of these libraries builds, compiles, checks or
tests.

The repository moved to github.com/odd-fish-society/loom; the old address
redirects there. The README's badges and links and the FetchContent
snippet in each release's notes use the new one.

The fault-injection tests under ThreadSanitizer now finish in seconds
instead of about twenty minutes: ThreadSanitizer slept a second at the
exit of every child process they fork, and they turn that off.

What existing callers may notice: nothing in the API or its behaviour.
A product's credit for loom can name Odd Fish Society / Felipe Lara.

## 0.20.4 (2026-11-26): a fuzzer, and what it found in 0.20.3

Fixes only. The ones that could hang:

- 0.20.3 made graph runs and pipelines isolate themselves from 64 waits
  deep. A limiter's unit is held from the moment its task is queued, so a
  task queued outside the graph could hold the unit a step needed, and
  the isolated wait never ran it: a hang in a program that keeps to the
  rules. They no longer isolate. ParallelFor, the reductions, the scans
  and the sort still run on the calling thread from 16 waits deep.
- PumpMainThreadTasks inside an isolated region ran every main-thread
  task, though the region's waits and TryHelp run only its own. An
  outside task it ran could wait on work that a thread isolated in the
  same region would never run. Inside a region the pump now runs only the
  region's tasks.
- Two Shutdowns at once (on two threads, or a thread and the destructor)
  both drained and joined the same threads. The second now waits for the
  first, pumping meanwhile on the main thread.

And smaller ones: a sort piece or ParallelFor chunk that threw signalled
its counter from inside its handler, which ThreadSanitizer reported as a
race on the exception; a waiting task's dependency count was reached
through an atomic_ref that could outlive the slot; loom.cpp's own types
had external linkage, so a host's types of the same names could collide
with them; and the unused LOOM_TSAN define is gone. The header says that
two tasks becoming runnable at the same moment on different threads take
a limiter's units in either order.

tests/fuzz is new: loom_fuzz turns a seed into a random program of pools,
dedicated threads, lanes, limiters, dependency graphs, futures,
coroutines, algorithms, pipelines, graph runs and parking, and checks
each against what loom promises (README, Building). CI runs a fresh batch
of seeds in every configuration on each push. Three fixes of 0.20.3 that
had no test now have one that fails on 0.20.2: a Pool whose threads
cannot all start, a SetLimit raise that cannot allocate, and a pump the
Pool must outlive.

What existing callers may notice:

- Pipelines and graph runs nested through helping are not bounded, as
  before 0.20.2: each level holds a counter and a stack frame.
- A PumpMainThreadTasks call inside Isolated leaves other regions'
  main-thread tasks for a later pump.

## 0.20.3 (2026-11-26): a second bug hunt, and running out of memory

Fixes only. The ones that could hang, crash or lose work:

- UnregisterDedicatedThread, and the moving `co_await` of a value that
  cannot be copied, held back signals that other tasks waited on, so the
  unregister never returned and the coroutine spun on a full core. The
  moving `co_await` now suspends until the last continuation has read the
  value. Unregistering a thread that takes pool work could also join it
  while it was inside a pool task.
- A helper woken for pool work could run work of its own first and keep
  the wake, so the pool work waited with another helper asleep.
- An isolated wait missed its own region's tasks when a thread outside
  the region made them runnable, or when they sat below more than 64
  other entries on its deque. Its waits on the main and dedicated threads
  were also woken by every other region's work.
- A worker feeding its own deque starved High work queued anywhere else,
  and a Priority outside the enum wrote past an array.
- A WaitFor woken by its counter's last signal could, once the counter
  was destroyed and its entry reused, wait on the new counter.
- Shutdown took a long task for a stuck one and dropped the main-thread
  work it went on to submit. The Pool could be freed while the main
  thread's pump still read it.
- A Pool whose later worker failed to start called std::terminate, and a
  dedicated thread or lane that failed to start left freed memory on the
  park roster. A thread-local destructor that called loom leaked a thread
  index each time, until PerThread ran out.
- Running out of memory left loom broken almost anywhere: fork-joins
  unwound while their tasks still ran, tasks were lost, locks stayed held
  and ParallelSort lost its elements. A call now either throws with
  nothing left behind or ends the program, saying where (rules.md has the
  rule). `loom_faults`, a new test program, fails each allocation in turn.
- A future made in a translation unit built with exceptions and read in
  one built without them crashed: the two had different layouts.
- 0.20.2's isolation of fork-joins 16 waits deep hung programs that
  relied on helping. ParallelFor, the reductions, the scans and the sort
  now run on the calling thread at that depth (the sort keeps the same
  order of equal elements). Pipelines and graph runs isolate only from 64
  waits deep.

And smaller ones: lowering a limit took one step per unit removed (9 s
from 2147483646 to 1); a SetLimit raise that could not allocate left the
limit stored but not added; PumpMainThreadTasks ran a self-resubmitting
task up to a million times in one call; a pinned pipeline stage ran most
of the stream in one pump; a GCC LTO build with -Werror failed to link;
the slot trampolines lacked std::launder; and tests/tsan.supp hid every
race on malloc or free. The header, README and rules.md now say what the
code does where they did not: the counter and limiter caps, no-pool
calls, queue depths, static linking, and mixing exception modes.

What existing callers may notice:

- These now end the program in every build, with a message: a hook that
  throws (a profiler hook, onThreadStart, a park wake); signalling a
  counter past zero; submitting or waiting from a pool thread's
  thread-local destructor; running out of memory in loom's own
  bookkeeping. Pipeline and Promise misuse that called std::terminate now
  prints why first.
- A Shutdown from a thread other than the main one needs the main thread
  to do nothing but pump from then on.
- `PumpMainThreadTasks` runs only what was queued when it started.
- The default worker count follows the CPUs the process may use (its
  affinity mask and a cgroup's quota), not the machine's.
- `CurrentThreadIndex` is no longer promised to be 0 on the main thread.

## 0.20.2 (2026-11-26): a bug hunt across the whole library

Fixes only. The ones that could hang, crash or lose work:

- Shutdown's drain could read the live-task count as zero while tasks
  were still live, and abandon main-thread work they went on to submit.
- A ParallelFor inside another's chunks nested without end through
  helping waits, ran out of counters, and in a release build returned
  before its chunks had run. loom's fork-joins now isolate themselves
  once a thread is 16 waits deep (docs/rules.md has the general hazard).
- A wake for pool work could go to a helper that never passed it on, so
  a worker slept with a task queued. An isolated wait on the main or a
  dedicated thread spun instead of sleeping, and in a pool with no
  workers a dedicated thread hung in any fork-join it started.
- UnregisterDedicatedThread could drop a task queued as it stopped, or
  one still waiting for its counters or its limiter.
- Parking: destroying a parked pool hung, ParkAll could return with a
  worker still running, and UnregisterParkParticipant could return while
  a wake still used the participant's `user`.
- The Pool constructor published the pool before it was built, and
  Shutdown from a thread other than the main one, or from inside a task,
  went wrong.
- Futures: `co_await std::move(f)` raced with a `Then` reading the same
  value, and dropping a long chain of coroutines overflowed the stack.
- Running out of counters, limiters or task slots failed quietly in a
  release build, and a `maxTasks` above 4194304 wrote past an array.

And smaller ones: TryWaitFor could return false with the count already
at zero by its own work; a stale handle matched a new counter after
4095 reuses of its entry; DestroyLimiter missed tasks still waiting for
their counters; a limiter's unit indices were built up front (960 MB
for a limit of 200 million); ReleaseLane took any dedicated thread;
profiler zones could come unpaired; the sort move-assigned elements onto
themselves; a pipeline with no Source never ended; and the debug dump
cut long lines. Several docs said things that were not so.

What existing callers may notice:

- These now end the program in every build, with a message: running out
  of counters, limiters or task slots; submitting to a dedicated thread
  that is not registered; Shutdown from inside a task; a pipeline stage
  added before its Source.
- `UnregisterDedicatedThread` waits for every task submitted to the
  thread, including ones still waiting for their counters.
- `ParkAll` refuses a second park while one is in effect, and calls from
  a pool thread (an assert in a debug build, `false` in a release one).
- `PumpMainThreadTasks` runs main-thread tasks only on the main thread.
- The profiler's state marks show a helped task from the moment it
  starts.

## 0.20.1 (2026-11-25): thread indices are given back, and GitHub releases

- A thread gives its index back when it exits, and a new thread takes
  the lowest index free, so indices stay below the most threads alive at
  once. A process that kept creating and destroying pools used to run
  through them: `PerThread` keys at most 65536, and past that `Local()`
  terminated. What was keyed on an index passes to the next thread that
  takes it, whole: a `PerThread` value carries on, and a dedicated thread
  takes over the stats row of the thread whose index it took, under its
  own name.
- `hamr.cluau` runs, locally, the configurations the Linux workflow checks
  (`hamr run`; `--tier nightly` adds the portable sleep, the sanitizers,
  the no-exceptions embedding and the installed package).
- Releases: `main` holds tagged releases only, work gathers on `dev` (where
  CI runs) and is built on streams (`CONTRIBUTING.md`). A version tag
  publishes a GitHub release.

Nothing changes for existing callers.

## 0.20.0 (2026-11-23): coroutines, an installable package, and a stress test

- Coroutines: a coroutine can return a `Future<T>`, and `co_await` a
  future (`co_await f`, or `co_await After(f, opts)`), a counter
  (`After(counter)`) or several (`After({ a, b })`) without holding a
  thread while it waits: a task resumes it once they are ready.
  `co_await ResumeOn(opts)` moves the rest of a coroutine onto a task with
  those options, to the main thread, a dedicated thread, a priority or a
  limiter. Errors reach the coroutine at its `co_await`, and its future if
  it does not catch them. `LOOM_COROUTINES` says whether the compiler
  supports them. docs/rules.md has what not to hold across a `co_await`.
- `loom/loom_version.h` (included by `loom/loom.h`) defines
  `LOOM_VERSION_MAJOR`, `_MINOR`, `_PATCH`, `LOOM_VERSION_STRING`, and
  `LOOM_VERSION` with `LOOM_MAKE_VERSION` to compare it against.
- `cmake --install` installs the library, headers and a CMake package:
  `find_package(loom 0.20)` and the `loom::loom` target, which
  `add_subdirectory` users get too. The package accepts only its own minor
  version, since a minor release before 1.0 may change the API.
- The library a host links, installs or benchmarks never has the test
  hooks: the suite now links its own copy that does.
- `loom_stress` runs random mixes of every feature on random pools for as
  long as asked, checking what each promises, and names the seed of a
  failing round so it can be run again. CI runs it for a minute in every
  configuration.

No changes for existing callers.

## 0.19.0 (2026-11-23): consistent names, and handles as types

Every rename is in this one release, with no old names kept alongside, so
a caller updates once.

- `CounterHandle`, `LimiterHandle` and `DedicatedId` are each an enum class
  over 32 bits, so passing one where another belongs, or a plain integer,
  no longer compiles. `LaneId` is a `DedicatedId`. `TaskDesc::thread`
  defaults to `kInvalidDedicated`, so a Dedicated task with no thread
  asserts instead of going to the first dedicated thread.
- "Park" now means only what `ParkAll` does to threads: the debug dump
  calls the tasks held back by a counter "waiting", as it already did for a
  limiter's, and the threads asleep on it "sleepers".
- Yes-or-no queries all start with `Is` or `Has`, and the limiter queries,
  which no longer need the type in their names, drop it.

Changes for existing callers (old name, then new):

- Pool: `LoomConfig` is `PoolConfig`; `IsInitialised()` is
  `HasActivePool()`; `SnapshotThreadStats()` is `SnapshotPool()`;
  `PoolSnapshot::anyQueueDepth` is `queueDepth`; `ThreadStats::helpedRun`
  and `ThreadStatsView::helpedRun` are `tasksHelped`.
- Counters: `Load(counter)` is `Count(counter)`.
- Limiters: `LimiterHeld` is `HeldUnits`, `LimiterWaiting` is
  `WaitingTasks`, `SetLimiterLimit` is `SetLimit`, `LimiterLimit` is
  `Limit`, and `LimiterUnit()` is `CurrentLimiterUnit()`.
- Futures and graphs: `Future::Valid()` and `Ready()` are `IsValid()` and
  `IsReady()`; `TaskGraph::Running()` is `IsRunning()`.
- Parking: `ParkRequested()` is `IsParkRequested()`.
- Tasks: `TaskDesc::window` is `profilerTag`, as is the matching
  `ProfilerZoneFn` parameter.
- Debug dump: `DebugCounter::parked`, `parkedTotal` and `waiters` are
  `waiting`, `waitingTotal` and `sleepers` (and the text says "N waiting");
  `DebugThread::running` and `runningName` are `runningDepth` and
  `runningNameId`; `DebugState::queued`, `queuedHigh`, `queuedLow` and
  `mainQueued` are `queueDepth`, `highQueueDepth`, `lowQueueDepth` and
  `mainQueueDepth`.
- Handles: see the first point above.

## 0.18.1 (2026-11-23): a pipeline fix, and CI

- A pipeline stage with a limiter could still hold its unit for a moment
  after `Run` returned, so a caller that destroyed the limiter straight away
  could have a task give a unit back to a limiter that was gone (a Debug
  build asserted in `DestroyLimiter`). A stage task now gives its unit back
  before it hands on its last item, as a future's task does before its
  signal.
- GitHub Actions builds and tests every push on Linux with GCC and Clang,
  in Debug and Release, with the portable sleep instead of the futex, and
  under the address, undefined-behaviour and thread sanitizers, and builds
  loom as an engine embeds it, without exceptions. The README shows a badge
  per platform: Linux tested, Windows and macOS not supported yet.
- A debug-dump test no longer fails when it captures a wait between naming
  its counter and going to sleep on it.

No changes for existing callers.

## 0.18.0 (2026-11-23): counter increments

- `AddToCounter(counter, n)` raises a count that has not reached zero yet, so
  work that finds more work as it runs (a tree walk, culling a
  bounding-volume hierarchy) adds 1 for each task it submits and the whole
  tree runs on one counter and one wait, with no task waiting for its
  children. It returns false, changing nothing, once the count has reached
  zero; a running task of that counter always succeeds.
- The README has examples of everything added since 0.9.0 (each checked to
  compile and run against this release), and this changelog collects the
  release notes.
- loom's own test build has hooks to hold a thread at a point inside loom;
  a test uses one to check that a limiter unit's index is free before the
  unit is. Builds that embed loom do not have them.

No changes for existing callers.

## 0.17.0 (2026-11-23): parallel algorithms, pipelines, per-thread storage, limiter units

- LimiterUnit() gives a running limited task a stable index in [0, limit),
  unique among that limiter's running tasks, to pick a scratch or staging
  buffer without a lock. SetLimiterLimit changes a limit while tasks run;
  lowering it never stops a task. LimiterLimit reads it back.
- PerThread<T>: one T per thread, made on first use on its own cache lines,
  merged with ForEach after the work's wait.
- ParallelInclusiveScan / ParallelExclusiveScan: the arguments of the
  std scans with an initial value, in place allowed, the same bits whatever
  the pool. Faster than std on cache-sized arrays; bandwidth bound beyond.
- ParallelSort: a drop-in for std::sort, sample sort into a three-way
  parallel quicksort, the same order whatever the pool; ~12.6x std::sort
  on 4M keys with 31 workers. A throwing comparator is rethrown, leaving
  the range valid in no particular order, as std::sort does.
- Pipeline<T>(inFlight): a source, serial stages in source order and
  parallel stages, each with its own TaskDesc (a main-thread upload stage,
  a limited decode stage); a few hundred ns per item.

No changes for existing callers.

## 0.16.0 (2026-11-22): debug dump

- DebugDump(nameOf) prints what every pool thread and the main thread is
  running and waiting on (and for how long), every live counter with its
  count, the tasks parked on it and the threads asleep on it, and every
  limiter with its held units and waiting tasks. nameOf maps a task's
  nameId to a name, such as the profiler's name table.
- CaptureDebugState returns the same as plain structs (for an editor
  view); FormatDebugState prints one.
- Hints for the common reasons a wait never returns: nothing running or
  queued, main-thread work nobody pumps, and a limited task waiting on
  work of its own limiter.
- Safe to call from any thread on a stuck pool: each lock is tried for
  about 2 ms and marked busy rather than waited on.
- A few relaxed stores per task and one clock read per wait; no change in
  loom_bench's submit cost.

No changes for existing callers.

## 0.15.0 (2026-11-22): futures, promises and continuations

- Async(fn, opts) runs fn as a task and returns a Future<T>. Get() waits
  (helping, by default) and returns the value, or rethrows what fn threw,
  every time it is called. Ready, Wait and TryWait check or wait without
  reading. Works for void and move-only results.
- A future is also a counter: a task can wait for Counter() through
  waitsFor or waitsForAll and then read Get() without blocking. A future
  can be dropped before its task runs; the task still runs and frees it.
- Promise<T> makes a future for a value produced outside loom, such as an
  IO callback. SetValue or SetException completes it from any thread; a
  promise destroyed unset completes it with BrokenPromise.
- future.Then(fn) runs fn on the value as a task once it is ready and
  returns the future of its result. A chain may be built from
  temporaries; a failure skips the rest of the chain and reaches its end.
- The TaskDesc passes affinity, priority, limiter and waits on to a
  future's task. Futures ignore Cancel. A limited future gives its unit
  back before its value is ready.
- About 2x a plain task per result (~130-155 ns), and ~1.7-1.95x a
  hand-written counter per step for Then chains (~190-260 ns per step).
- Fix: a task released by a counter now always reads that counter as
  zero; before, it could briefly read 1 while the final signal was still
  releasing the counter's other tasks.

No changes for existing callers.

## 0.14.0 (2026-11-22): limiters

- CreateLimiter(n), or ScopedLimiter: at most n tasks with
  TaskDesc::limiter run at once, so background work (asset loading,
  decompression, uploads) cannot take every worker. A limit of 1 is a
  serial queue.
- A task takes a unit when it becomes runnable and gives it back when it
  finishes; while none is free it waits in the limiter, not in a run
  queue. High tasks go first, otherwise in the order they became runnable.
- Works with every affinity, dependencies, Cancel, exceptions and
  TaskGraph nodes. LimiterHeld and LimiterWaiting report its state;
  LoomConfig::maxLimiters sizes the table (64 by default).
- About 4-15 ns per task while units are free. In loom_bench, a frame
  beside 1 ms background tasks on every worker went from a ~986 us median
  to ~124 us (the same as with no background) with the background limited
  to 4 workers.

No changes for existing callers.

## 0.13.0 (2026-11-22): task graphs

- TaskGraph: a dependency graph declared once and run every frame, with
  no counters to rebuild. Nodes take a TaskDesc or a callable; Precede
  orders them; cycles are found once per change.
- A run acts as one task: Submit(graph, signals, waitsFor) waits on a
  counter and signals one when done, and a node's exception or a Cancel
  skips the nodes not yet started. Run(graph) submits and waits.
- Nodes with the same predecessors share one wait, ready nodes are queued
  in groups and a run's completion is batched, so a run matches or beats
  the cheapest hand-built counter form on every shape in loom_bench.
- loom_bench times a frame-shaped DAG and four graph shapes against their
  counter equivalents.

No changes for existing callers.

## 0.12.0 (2026-11-21): any callable, timed waits, a portable waiter

- Submit(F) takes any callable. A nothrow-movable one of up to 40 bytes is
  moved into the task slot; anything larger or over-aligned goes to the
  heap. It is destroyed after the task runs, throws or is skipped.
  Trivially copyable callables of up to 48 bytes are stored as before.
- TryWaitFor(counter, timeoutMs, help): a wait with a time limit, returning
  false if the time runs out first; 0 only checks.
- Off Linux, threads sleep on a mutex and condition variable (it supports
  a timeout, unlike std::atomic::wait); LOOM_NO_FUTEX tests that path on
  Linux.
- Fix: two dedicated threads with the same name no longer share a stats
  row's queue depth.

No changes for existing callers.

## 0.11.0 (2026-11-21): dependencies, priorities, cancellation, isolation, auto-chunking

- TaskDesc::waitsForAll: a task can wait for several counters.
- TaskDesc::priority: High runs before Normal; Low only when no other pool
  work is queued. High goes to the front of main and dedicated queues.
- Cancel and IsCancelled: skip a counter's tasks that have not started.
- Isolated(fn): a wait inside the region helps only with the region's own
  tasks, so a frame-critical wait never picks up an unrelated long task.
- ParallelFor chunks automatically with chunkSize 0 (or no chunk size),
  splitting work whenever a worker is idle.
- ParallelReduce: a reduction that gives the same bits on every run and
  with any number of workers.
- The counter table moved off the free-slot stack's cache line (about
  40 ns per task back to 20-28 ns at 16 workers).
- docs/design.md and docs/rules.md cover all of the above, and the
  scheduler internals are commented throughout.

**Changes for existing callers:**
- ParallelFor with chunkSize 0 now chunks automatically (it did nothing).
- A task's exception now cancels its counter: that counter's tasks that
  have not started are skipped.

## 0.10.0 (2026-11-21): a work-stealing scheduler

The same API on a lock-free core, and the correctness fixes found while
building it.

- Task slots in chunks that never move, with per-thread free-slot caches:
  submitting and finishing a task takes no lock.
- One Chase-Lev deque per worker and one for the main thread; idle threads
  steal. Submit(span) hands tasks over in groups of up to 32.
- A counter is one atomic; only the final signal locks, and a worker
  applies its finished tasks' signals to a counter in one go.
- A task's exception is kept on its counter and rethrown by WaitFor
  (before, it terminated the program). Builds without exceptions still work.
- Fixes: long thread names are cut to the OS limit; thread stats count
  helped tasks and own their names (a use-after-free); a submit to a
  dedicated thread can no longer race its unregister.

**Changes for existing callers:**
- Shutdown drains every live task first, and may block for up to
  LoomConfig::shutdownTimeoutMs.
- DedicatedIds are handed out once per pool and are no longer small,
  dense indices.
- ThreadStats::tasksRun includes the tasks a thread ran while helping.
- LiveTaskCount and Load can lag briefly behind finished tasks.

## 0.9.0 (2026-11-20): the library as extracted from TinyEngine, before generalisation
