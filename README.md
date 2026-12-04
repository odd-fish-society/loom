# loom

[![Linux](https://github.com/odd-fish-society/loom/actions/workflows/linux.yml/badge.svg?branch=dev)](https://github.com/odd-fish-society/loom/actions/workflows/linux.yml)
[![Windows: not supported](https://img.shields.io/badge/Windows-not%20supported-lightgrey)](#building)
[![macOS: not supported](https://img.shields.io/badge/macOS-not%20supported-lightgrey)](#building)

[![Release](https://img.shields.io/github/v/release/odd-fish-society/loom)](https://github.com/odd-fish-society/loom/releases/latest)

A task and threading library for C++20: one pool of worker threads,
dedicated threads and lanes, atomic counters as the only synchronisation
primitive, and **help-while-waiting**, so a thread that waits on work runs
eligible tasks instead of sleeping. It has no dependencies beyond the
standard library and POSIX threads.

loom was written for [TinyEngine](https://github.com/Aosiee/TinyEngine), whose
renderer, physics, editor and server have run on it since 2026-09. It knows
nothing about the engine.

## A taste

```cpp
#include "loom/loom.h"

loom::Pool pool;                          // workers = hardware threads - 1

loom::ScopedCounter done(2);
loom::Submit([&]() { BuildShadows(); },   { .signals = done });
loom::Submit([&]() { BuildParticles(); }, { .signals = done });
loom::WaitFor(done);                      // runs eligible tasks while it waits

loom::ParallelFor(0, meshes.size(), 64, [&](size_t begin, size_t end) {
    for (size_t i = begin; i < end; i++)
        Cull(meshes[i]);
});
```

## More examples

A frame's systems declared once as a graph, then run every frame:

```cpp
loom::TaskGraph frame;
auto input   = frame.Add([&] { PollInput(); });
auto physics = frame.Add([&] { StepPhysics(); });
auto anim    = frame.Add([&] { Animate(); });
auto submit  = frame.Add([&] { SubmitDraws(); }, { .affinity = loom::Affinity::MainThread });
frame.Precede(input, physics);
frame.Precede(input, anim);
frame.Precede(physics, submit);
frame.Precede(anim, submit);
loom::Run(frame);                         // each frame
```

A value from a task, a continuation on it, and a value from outside loom:

```cpp
loom::Future<Mesh> mesh = loom::Async([&] { return LoadMesh(path); });
loom::Future<size_t> bytes = mesh.Then([](Mesh& m) { return Upload(m); });

loom::Promise<Texture> texture;
loom::Future<Texture> ready = texture.GetFuture();
io.ReadAsync(file, [p = std::move(texture)](Texture t) mutable { p.SetValue(std::move(t)); });
```

A coroutine that waits without holding a thread, and moves to the main
thread for its last step:

```cpp
loom::Future<GpuMesh> LoadMesh(std::string path)
{
    Bytes bytes = co_await loom::Async([&] { return ReadFile(path); });
    Mesh mesh = co_await loom::Async([&] { return ParseMesh(bytes); });
    co_await loom::ResumeOn({ .affinity = loom::Affinity::MainThread });
    co_return Upload(mesh);
}
```

Background work on at most four workers, each with a staging buffer of its own:

```cpp
loom::ScopedLimiter decoders(4);
std::vector<StagingBuffer> staging(4);
loom::ScopedCounter decoded((int)assets.size());
for (Asset& a : assets)
    loom::Submit([&] { Decode(a, staging[loom::CurrentLimiterUnit()]); },
                 { .signals = decoded, .priority = loom::Priority::Low, .limiter = decoders });
loom::WaitFor(decoded);
```

Work that finds more work as it goes, on one counter and one wait:

```cpp
void Visit(Node* node, loom::CounterHandle done)
{
    if (!Visible(node))
        return;
    for (Node* child : node->children)
    {
        loom::AddToCounter(done);         // before the child's task can signal
        loom::Submit([=] { Visit(child, done); }, { .signals = done });
    }
}
loom::ScopedCounter done(1);
loom::Submit([&] { Visit(root, done); }, { .signals = done });
loom::WaitFor(done);
```

Per-thread results, sorting and prefix sums:

```cpp
loom::PerThread<std::vector<Hit>> hits;
loom::ParallelFor(0, rays.size(), [&](size_t b, size_t e) {
    for (size_t i = b; i < e; i++)
        Trace(rays[i], hits.Local());
});
hits.ForEach([&](std::vector<Hit>& h) { all.insert(all.end(), h.begin(), h.end()); });

loom::ParallelSort(keys.begin(), keys.end());
loom::ParallelExclusiveScan(counts.begin(), counts.end(), offsets.begin(), size_t(0));
```

A stream of items through stages, uploads in order on the main thread:

```cpp
struct Chunk { std::vector<char> raw; Mesh mesh; };
loom::Pipeline<Chunk> stream(8);          // at most 8 chunks in flight
stream.Source([&](Chunk& c) { return file.ReadNext(c.raw); })
      .Parallel([](Chunk& c) { c.mesh = Decode(c.raw); })
      .Serial([&](Chunk& c) { Upload(c.mesh); }, { .affinity = loom::Affinity::MainThread });
stream.Run();
```

When a wait does not return, `loom::DebugDump()` says what every thread,
counter and limiter is doing.

## The model

- **Pool tasks** (`Affinity::AnyWorker`) run on any worker, or on a waiting
  thread that helps.
- **Main-thread tasks** (`Affinity::MainThread`) run only on the thread that
  created the pool, when it waits or calls `PumpMainThreadTasks()`: the place
  for APIs that are tied to one thread (a GPU device, a windowing system).
  Once that thread has exited, they run nowhere.
- **Dedicated threads** (`RegisterDedicatedThread`) are long-lived, named
  threads with their own queue; they can sleep when idle or help the pool.
  **Lanes** (`AcquireLane`) are dedicated threads reserved for one owner.
- **Counters** are the only synchronisation: a task can signal one when it
  finishes and wait for one or several before it may start, so a dependency
  graph is a set of counters. `WaitFor` either helps (`Help::WhileWaiting`)
  or blocks (`Help::BlockOnly`), and rethrows an exception a task of that
  counter threw; `TryWaitFor` does the same with a time limit. `Cancel`
  skips a counter's tasks that have not started. `AddToCounter` raises a
  count that has not reached zero, so work that finds more work as it runs
  (a tree walk) needs one counter and one wait.
- **Handles** (`CounterHandle`, `LimiterHandle`, `DedicatedId`) are each
  their own type, so passing a limiter where a counter belongs does not
  compile.
- **Task graphs** (`TaskGraph`): a dependency graph declared once and run
  every frame, without rebuilding counters. A run acts as one task: it can
  wait on a counter, signals one when done, and reports exceptions and
  cancellation through it.
- **Priorities**: `Priority::High` work runs before Normal, and `Low` only
  when nothing else is queued.
- **Futures** (`Async`): a task that returns a value; `Get()` waits for it
  or rethrows, and `Counter()` lets another task wait for it first.
  `Then` runs a task on the value once it is ready, and a `Promise` makes a
  future for a value that comes from outside loom, such as an IO callback.
- **Coroutines**: a coroutine can return a `Future` and `co_await` futures
  and counters (`After`) without holding a thread while it waits, and
  `ResumeOn` moves its rest to the main thread, a dedicated thread or a
  limiter.
- **Limiters** (`CreateLimiter`): at most N tasks of a kind run at once, so
  background work (asset decompression, uploads) cannot take every worker;
  a limit of 1 is a serial queue. `CurrentLimiterUnit()` tells a task which
  of the N units it holds (one staging buffer each), and `SetLimit` changes
  N while the work runs.
- **Isolation** (`Isolated`): a wait inside an isolated region helps only
  with that region's tasks, so a frame-critical wait never picks up an
  unrelated long task.
- **Parallel loops**: `ParallelFor` chunks automatically (or by a chunk size
  you give), and `ParallelReduce` combines per-chunk results in a fixed
  order, so the result is the same on every run.
- **Parallel algorithms**: `ParallelInclusiveScan` / `ParallelExclusiveScan`
  (prefix sums, reproducible bit for bit) and `ParallelSort` (a sample sort
  into a parallel quicksort; the same order whatever the pool).
- **Pipelines** (`Pipeline<T>`): a stream of items through serial and
  parallel stages, at most N items in flight: read, decode and upload
  overlapping, uploads in order and on the main thread if need be.
- **Per-thread storage** (`PerThread<T>`): one scratch buffer or partial
  result per thread, made on first use, merged once the work is done.
- **Parking** (`ParkAll` / `UnparkAll`) stops every pool thread at a known
  point with its stack recorded: the hook a live code reloader needs.
- **Introspection**: `SnapshotPool()` for a thread-pool view, and
  profiler hooks (`loom_profiler_shim.h`) for wait/help states and per-task
  zones.
- **Debug dump** (`DebugDump`, `CaptureDebugState`): when a wait does not
  return, what each thread is running and waiting on, every live counter
  with the tasks waiting for it and who sleeps on it, every limiter's
  waiting tasks, and the Isolated regions threads wait in with the tasks
  queued in each, with hints for the common mistakes.

The rules that keep this safe (no helping while holding a lock, no blocking
IO on workers, no ambient thread-local assumptions) are in
[`docs/manual/rules.md`](docs/manual/rules.md); the internals in
[`docs/manual/design.md`](docs/manual/design.md). [`CHANGELOG.md`](CHANGELOG.md) lists
what each release added and what, if anything, an existing caller must
change.

## Process state

The free-function API resolves one **active pool** per process: constructing a
`Pool` installs it, and `Shutdown()` (or the destructor) uninstalls it. loom's
process-wide state is that pointer, the allocator that hands out thread
indices (so a thread keeps its index across pools; a pthread key gives a
thread's index back as it exits), a count of the threads inside
`PumpMainThreadTasks`, and the count of pools made so far. Each thread has
a few thread_locals of its own: plain values and pointers, and the state it
sleeps on, made on its first sleep and never destroyed (none has a
destructor, so a host's thread_local destructors may still call loom). A
host that audits its globals lists those.

A `fork()` while a pool is alive leaves a child without the pool's threads:
the child may only `exec` or `_exit`. `std::exit` inside a task runs the
static destructors on that thread, so a `Pool` that is a static is shut
down from inside a task, and the program ends saying so; leave from a task
with `_exit` or `std::quick_exit`, or by returning from `main`.

## Building

With [Kiln](https://github.com/odd-fish-society/kiln) 0.4 or later:

```sh
kiln build loom_tests loom_faults loom_fuzz loom_stress loom_bench
B=.kiln/out/linux-release/bin
$B/loom_tests                      # the suite (doctest, vendored)
$B/loom_faults                     # every allocation of loom's calls failed in turn
$B/loom_stress --seconds 60        # random mixes of every feature on random pools
$B/loom_bench [tasks] [runs]       # per-task cost and contention by worker count
python3 tests/fuzz/fuzz.py run $B/loom_fuzz --seeds 1-1000 --grow   # random programs
```

`--config dev` is a debug build, and `--config dev-tsan`, `dev-asan`,
`dev-ubsan` and `dev-asan-ubsan` build with the sanitizers they name (each
config has its own `.kiln/out/linux-<config>/bin`). `--feature no_futex=1`
and `--feature no_thread_records=1` are the two options below, and
`--feature werror=1` makes warnings errors, as CI builds.

With CMake:

```sh
cmake -S . -B build-cmake && cmake --build build-cmake
./build-cmake/loom_tests           # and the same binaries as above
```

`loom_fuzz` turns a seed into a random program (pools, dedicated threads,
lanes, limiters, and the main thread starting dependency graphs, futures,
coroutines, algorithms, pipelines, graph runs and parking) and checks what
loom's contract says must happen: every task runs once or is skipped only
when cancelled, it starts only after what it waits for, limits hold, tasks
run on the threads they name, results match the sequential ones, and
nothing is left live at the end. `fuzz.py run` runs many seeds in parallel
and keeps the log of each that fails, headed with its seed and size
(`loom_fuzz --seed S --size N` runs it again); `fuzz.py shrink` cuts a
failing program down to the operations that still fail. The generated programs keep to
[`docs/manual/rules.md`](docs/manual/rules.md), so a hang is loom's: `--block-only`
(`--extra=--block-only` through `fuzz.py`) adds BlockOnly waits, which the
rules allow only when another thread is free, and can hang without loom
being wrong.

In CMake, `-DLOOM_SANITIZE=thread|address|undefined` builds everything
with a sanitizer, and `-DLOOM_NO_FUTEX=ON` uses the portable sleep instead
of the futex. Under TSAN run the suite with
`TSAN_OPTIONS=suppressions=tests/tsan.supp`.

`-DLOOM_THREAD_RECORDS=OFF` (Kiln's `no_thread_records` feature, the
define `LOOM_NO_THREAD_RECORDS` for a build that compiles `src/loom.cpp`
itself) leaves out what each thread
records for the debug dump: the task it runs, the wait it is in and its
Isolated region. That saves a few stores per task and a clock read per
wait, a few percent of the smallest task's cost. The dump then still shows
every counter and limiter with the tasks waiting on them, and the queues,
but not what each thread is doing. It is on by default.

A host project uses loom in one of four ways:

- a Kiln workspace (Kiln 0.5.1 or later) includes loom's, with
  `workspaces = { { path = "libs/loom" } }` in its `kiln.workspace.cluau`,
  and depends on `loom/loom`, which needs nothing else. To run loom's
  cases in its own doctest binary it depends on `loom_suite/suite` too;
  a doctest plugin the workspace already has is used instead of loom's;
- installed: `cmake --install build-cmake --prefix <dir>`, then
  `find_package(loom 0.21 REQUIRED)` with `<dir>` on `CMAKE_PREFIX_PATH`.
  Before 1.0 the package accepts only its own minor version, since a minor
  release may change the API.
- `add_subdirectory(loom)`, which builds neither the tests nor the install
  rules (these two link `loom::loom`);
- or compiling `src/loom.cpp` with `include/` on the include path.

loom builds as a static library only (`BUILD_SHARED_LIBS` does not change
that). To link it into a shared library of your own, build it with
`-DCMAKE_POSITION_INDEPENDENT_CODE=ON`; give each program one copy of
loom. The library and the code that calls it may be built with or without
exceptions in any mix, but a library built without them cannot carry a
task's exception to `WaitFor`, so its tasks must not throw: an exception
that leaves a task there passes through loom without loom seeing it, and
ends the program, or, caught around the wait, leaves that task's counter
and the thread that ran it as they were mid-task. Code
built with `-D_GLIBCXX_DEBUG` changes the layout of the standard containers
in loom's introspection types, so it needs a library built the same way.

`LOOM_VERSION` (from `loom/loom_version.h`, which `loom/loom.h` includes)
lets code build against more than one release:
`#if LOOM_VERSION >= LOOM_MAKE_VERSION(0, 20, 0)`.

The configurations the CI checks also run locally as a
[hamr](https://github.com/odd-fish-society/hamr) suite, `hamr.cluau`: `hamr run` builds
and tests the GCC release and debug builds and a Clang release, and
`hamr run --tier nightly` adds the portable sleep, a build without thread
records, the three sanitizers,
the no-exceptions embedding, a program mixing files built with and without
exceptions, and the installed package. It builds with Kiln
(each build's binaries copied into its own `build-kiln-<name>` directory),
or with CMake in `build-hamr-<name>` with `--set builder=cmake`, and the
report times every test case. `hamr list` shows each step's budget and recent times.

64-bit Linux is supported, and every push to `dev` is built and tested there (the
Linux badge above), built with Kiln: GCC in dev and release, with the
portable sleep, without thread records and under each sanitizer, and Clang
in release; and with CMake, GCC in Release. A release on `main` is a commit that passed there first. Windows and macOS are not supported yet: the thread naming, the OS
thread id and the stack walk used by parking are Linux and POSIX calls
today.

## Branches and releases

`main` holds releases only, each one tagged. New work is built on a stream
branched from `dev`, lands on `dev` once it passes locally, and is checked
there by CI; when enough has gathered, `dev` becomes the next release. See
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## Licence

loom is released under the Odd Fish Society License ([`LICENSE`](LICENSE)), which is MIT
with one added condition. A product that includes loom credits it in its credits, about
box or documentation, as "Uses loom - Copyright (c) 2026 Odd Fish Society / Felipe
Lara". A product that uses several Odd Fish Society libraries can credit them together,
on one line or several, such as "Uses kiln, cluau and wisp - Copyright (c) 2026 Odd Fish
Society / Felipe Lara". No logo or splash screen is required.