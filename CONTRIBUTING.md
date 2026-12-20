# Contributing

Find out whether your change passes before you open a pull request. Both ways below are free.

## Check it on your fork

1. Fork the repository on GitHub.
2. Open your fork's **Actions** tab and enable workflows. GitHub turns them off on a new fork.
3. Push your branch to the fork. **Build and test** starts by itself: the same two jobs a pull request gets, on GitHub's machines.
4. When both jobs are green, open the pull request.

A red job shows the failing test in its log. Fix it and push again.

## Check it on your own machine

`make test-unit` runs the host tests, about a minute once built. It is the first of the two CI jobs, and it catches most failures, including a broken build of the host integration tests. It needs Rust and Python; see [Prerequisites](README.md#prerequisites).

`make test-local` is the full loop with the QEMU boots, about six minutes on an Apple Silicon Mac. Run it if you can; your fork's CI covers the QEMU job if you cannot.

## What makes a pull request quick to merge

- Say why. The pull request form asks what, why and how you checked it; the why is what a reviewer reads first.
- One change per pull request. If it depends on another pull request, name it in the description.
- A test for new behavior: a few lines in [tests/integration](tests/integration/README.md), which run in milliseconds. [README](README.md#testing) says what belongs in QEMU instead.
- For anything visible, a screenshot or recording from the emulator.
- Say what you ran and what you did not.
