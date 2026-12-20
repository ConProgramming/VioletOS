# Rune on Violet

`violet-rune` is an optional Rust adapter for apps that want Rune's retained,
declarative UI. The ordinary `violet` crate continues to own screen presentation,
device events, app isolation, file storage and the platform services. Existing
Faceplate apps and Python apps work with their existing dependencies. Rune apps
publish the same owner-scoped semantic UI tree.

The adapter uses Rune's MIT-licensed source at revision
[`aeb97cbe`](https://github.com/anomalyco/rune/tree/aeb97cbef6b9739039a4cf810d470e254b9c757e),
whose toolchain pin is Rust 1.99.1. It lives outside the standard open-app Cargo
workspace so ordinary Violet builds keep their current toolchain, dependencies
and build times. App distributors should keep the applicable Rune and
transitive dependency license notices with their release.

## Get started

Use Rust 1.99.1 or a compatible compiler. From your own app, depend on the
adapter and the existing SDK if you need additional Violet features.

```toml
[dependencies]
violet-rune = { path = "../violet-rune" }
violet = { path = "../violet", default-features = false }
```

The adapter re-exports `rune_runtime`, `rune_core` and `violet` so app code
can use the exact same types. Use a single source and revision for each of
these crates in the whole app graph. In a different project the paths point to
the respective libraries in this checkout. Resolve and lock app dependencies
before building an offline release. The adapter normalizes Rune's scale to one
so logical layout, touch and semantic coordinates match Violet device pixels.

See [counter.rs](examples/counter.rs) for a complete retained UI app. It uses
`runtime` to construct a 720×1600 Rune tree, `run` to use the standard Violet
screen and event loop, and a small allowlist of public semantic controls.
The app keeps its state in ordinary Rust and can use existing SDK services
such as `violet::home()`, device settings, haptics, storage or the usual
network feature/manifest consent.

Run the focused host regressions from the repository root:

```sh
cargo +1.99.1 test --manifest-path apps/lib/violet-rune/Cargo.toml --release
```

These exercise real Rune painting and input without an emulator or any
network/account access. A normal AArch64 Violet program needs the usual static
PIE/RELRO build and loader checks. See the existing
[development guide](../../../docs/developing-on-your-violet.md).

For the sample, choose a Rust 1.99.1 toolchain with
`aarch64-unknown-linux-musl` installed and the Violet open-app C toolchain
(`clang`, `llvm-ar`, musl sysroot) used by the normal builder. The currently
bundled older Rust compiler cannot build this Rune revision. The following
uses the existing Violet RELRO seal and ELF checker. Run it from the repository
root, supplying the path to the C toolchain in `VIOLET_TOOLCHAIN`.

```sh
export VIOLET_TOOLCHAIN=/path/to/violet/toolchain
export CC_aarch64_unknown_linux_musl="$VIOLET_TOOLCHAIN/bin/clang"
export AR_aarch64_unknown_linux_musl="$VIOLET_TOOLCHAIN/bin/llvm-ar"
export CC_SHELL_ESCAPED_FLAGS=1
export CFLAGS_aarch64_unknown_linux_musl="--target=aarch64-linux-musl --sysroot=\"$VIOLET_TOOLCHAIN/sysroot/aarch64-unknown-linux-musl\" -mcpu=cortex-a53"
RUNE_TARGET=aarch64-unknown-linux-musl
RUNE_SDK=apps/lib/violet-rune
RUNE_BUILD="$PWD/$RUNE_SDK/target"
mkdir -p "$RUNE_BUILD"
SYSROOT="$(rustc +1.99.1 --print sysroot)"
HOST="$(rustc +1.99.1 -vV | sed -n 's/^host: //p')"
CRT="$SYSROOT/lib/rustlib/$RUNE_TARGET/lib/self-contained"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$SYSROOT/lib/rustlib/$HOST/bin/rust-lld"
rustc +1.99.1 --edition=2021 --crate-type=lib --emit=obj \
  -C opt-level=2 -C panic=abort -C relocation-model=pic -C codegen-units=1 \
  --target "$RUNE_TARGET" tools/relro_seal.rs -o "$RUNE_BUILD/relro-seal.o"
export CARGO_ENCODED_RUSTFLAGS="$(python3 - "$CRT" "$RUNE_BUILD/relro-seal.o" <<'PY'
import sys
crt, seal = sys.argv[1:]
flags = ["-C", "target-cpu=cortex-a53", "-C", "target-feature=-outline-atomics",
         "-C", "linker-flavor=ld.lld", "-C", "relocation-model=pic",
         "-C", "link-self-contained=no"]
for arg in ("-pie", "--no-dynamic-linker", "-static", "-z", "text", "-z", "relro",
            f"{crt}/rcrt1.o", f"{crt}/crti.o", f"{crt}/crtbeginS.o",
            f"-L{crt}", seal, f"{crt}/crtendS.o", f"{crt}/crtn.o"):
    flags += ["-C", f"link-arg={arg}"]
print(chr(31).join(flags), end="")
PY
)"
cargo +1.99.1 build --manifest-path "$RUNE_SDK/Cargo.toml" \
  --release --target "$RUNE_TARGET" --example counter
python3 tools/elf_check.py "$RUNE_BUILD/$RUNE_TARGET/release/examples/counter"
```

Install the validated binary into a developer Preview already running the
semantic SDK changes. The sample needs no additional capability grant:

```sh
python3 tools/violet_emu.py ctl apps install runecounter \
  "$RUNE_BUILD/$RUNE_TARGET/release/examples/counter" --title 'Rune Counter' --launch
python3 tools/violet_emu.py ctl ui tree
python3 tools/violet_emu.py ctl ui tap --id increment
python3 tools/violet_emu.py ctl ui tree
```

If your Preview has an isolated support profile, specify that same profile
with the CLI's support-directory option. The next tree should show a count
of one. This is the same CLI and owner enforcement as the existing Python and
Faceplate SDKs.

## Embedding and backend boundary

An app with its own account or asynchronous engine, such as a chat client,
can own its engine and create a Rune runtime using `runtime`. It can drive
that runtime with `Input` or its own tailored controller and rasterize on
the shared Violet Canvas through `render_cpu` (bytes) or `render_pixels`
(0xAARRGGBB device pixels). Embedded applications can select their own
backend with `render_with` (bytes) or `render_pixels_with` (device pixels).
The adapter consumes Violet's existing event ABI
through the public `violet::Event` and `Screen` types. Focus loss cancels an
active touch and suspends the render loop; the next focus gain repaints.
Settled foreground views sleep until input or a Rune timer wakes them.

Primary touch, focus and quit events, Unicode text and the supported basic
nonprinting Bluetooth keys are mapped. The optional `text-edit` feature
enables Rune's editable text controls when needed; apps with an on-screen
keyboard, advanced modifier handling, multitouch or a separate engine wake
source should provide their own controller. This adapter does not add an
IME, desktop window manager or new system service.

### Semantic disclosure

Give public controls a stable Rune `test_id` or `key`; if both exist,
`test_id` wins. The SDK only publishes keys that the app's policy explicitly
allows. The policy supplies public labels and optional status values, never
automatic rendered strings or user input. Secure subtrees, inactive/exiting
elements, off-screen geometry, and duplicate IDs are excluded; disabled
controls remain marked disabled. Geometry comes from Rune's presented
layout, including scroll clipping. Publish the tree after presenting the
matching frame. `Publisher` skips identical successful snapshots and can
clear the owner tree when the view loses focus. The existing runtime remains
authoritative about app focus, coverage, screen sharing and action dispatch.

### Accelerated backends

CPU rendering is available on both developer hosts and supported little-endian
Violet screens without a GPU service. `Backend` is a narrow synchronous
rasterizer for a borrowed resolved Rune `Frame`, including atlas data and
the instance tree at the pinned revision. It must write a complete
BGRA8888 target before returning success. `FallbackBackend` selects CPU
for an unsupported accelerator scene and tries the primary again on the next
frame. Other accelerator errors disable it until the caller explicitly retries.
Both paths reuse the same retained runtime, input and metadata. Unsupported CPU
effects return an error so a malformed or incomplete frame is not presented.

The existing Mac Metal transport proof can be implemented behind that
boundary, with its supported scene validation, networking permissions and
timeouts. A GPU transport is not started by the SDK. The physical Moto GPU
backend still needs device validation and is outside this initial adapter
review. No driver handles or GPU command streams are exposed to apps here.
