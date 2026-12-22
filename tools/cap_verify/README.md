# `tools/cap_verify` — seL4 Capability-Graph & Authority-Confinement Verifier (Moto G Play 2024 / `fogona`)

A zero-dependency (Python 3.9+ stdlib) source-driven capability extractor, exact seL4 authority-flow fixpoint solver, CapDL (`.cdl`) exporter, and live source-mutation test suite for VioletOS on Moto G Play 2024 (`fogona`, 8-core AArch64 seL4).

## How It Works (Source-Driven, Zero Hardcoded Graphs)

`tools/cap_verify/extract.py` parses and symbolically executes the **actual shipped C sources** — never a hand-maintained duplicate model — so source changes and proof checks cannot drift:

- `targets/moto-g-play-2024/fogona_supervisor.h`
- `targets/moto-g-play-2024/gpu_handoff.h`
- `targets/moto-g-play-2024/wlan/memory.h`
- `system/supervisor/supervisor.c`
- `system/supervisor/timekeeper_thread.h`
- `platform/sel4/include/timekeeper.h`
- `platform/sel4/include/tasks.h`

The extractor:
1. Preprocesses C `#ifdef` / `#ifndef` / `#if` / `#elif` / `#else` / `#endif` conditionals using the active Fogona feature profile (`full`, `daily`, or `minimal`), preserving exact 1-based line numbers for every extracted capability edge.
2. Evaluates all `enum` constants, numeric `#define`s, static device/pool/SMC tables (`fg_low_devices[]`, `fg_gpu_low_devices[]`, `fg_ram_devices[]`, `fg_pool[]`, `fp_smc_caps[]`), and helper implementations (`grant()`, `give_open()`, `give_pm()`, `map_shared()`, `map_lane()`, `share_with_open()`, `share_with_open_attrs()`, `surface()`, `open_surface()`, `camera_frames()`).
3. Symbolically executes `wire()` and its Fogona callees (`fogona_wire_devices`, `fogona_map_devices`, `fogona_open_memory`, `fogona_display_map`, `procmgr_setup`, `open_runtime`, `workers`, `timekeeper_*`) against seL4 capability operations (`CNode_Mint`, `CNode_Copy`, `CNode_Move`, `ARM_Page_Map`, `ARM_Page_Unmap`, `TCB_BindNotification`, `IRQControl_Get*`, `Untyped_Retype`), deriving framebuffer (`FG_PA_FB`, `FG_PA_FB1`), `/apps` initfs, and GPU DRAM/pool ranges directly from parsed loop bounds.
4. Explicitly models dynamic `OPEN_APP` processes spawned at runtime by `PROCMGR` from `fg_pool[]` + `PM_SLOT_KERNEL` + badged `Write|GrantReply` on `fault_ep`.

## Formal Authority Propagation (`verify.py`)

`compute_authority_closure()` computes the **exact least fixpoint** over `(subject, authority, object)` under standard seL4 access-control propagation rules (capDL / `l4v/proof/access-control/Access.thy` Take-Grant semantics) with shortest derivation witnesses:

- **P1a (`IPC-Grant-Send`) & P1b (`IPC-Grant-CallReply`):** `Write + Grant` on an Endpoint to a `Read` holder transfers capabilities in both directions (on seL4 non-MCS, `Call` with `Grant` mints a `Grant`-bearing Reply cap). `GrantReply` *without* `Grant` transfers only data, never capabilities.
- **P2a (`CNode-Take`) & P2b (`CNode-Insert`):** `Read`/`Control` on another component's CNode reads its caps; `Write`/`Control` inserts caps.
- **P3 (`TCB-Control`):** `Control` on another component's TCB inherits its authorities.
- **P4 (`VSpace-Control`, conservative):** `Write`/`Control` on another component's VSpace conservatively models execution-integrity influence (e.g., `PROCMGR`'s `PM_SLOT_FILES_PD`).
- **P5 (`Untyped-Overlap`):** `Retype` on an Untyped whose physical range overlaps any physical object grants `Read`/`Write` on that object.

## What Is Proved

| Theorem | Property | Current Result (`fogona-full`) |
| :--- | :--- | :--- |
| **A** | **Exclusive hardware MMIO ownership:** every page in `fg_low_devices[]`, `fg_gpu_low_devices[]`, and Radio/Supervisor MMIO has at most one non-supervisor owner (with audited RO-only sharing of MDSS `INTF_1` `0x05e6b000`). | **PASS** (96 MMIO regions checked) |
| **B** | **Scanout integrity (`FG_PA_FB` & `FG_PA_FB1`):** only `DISPLAY` and `SUPERVISOR` have `Write` authority to `0x5c000000..0x5c47ffff` and `0x5c600000..0x5ca7ffff`; `OPEN_RT`/`OPEN_APP` have zero direct or transitive access; `DISPLAY` maps `open_surface` RO. | **PASS** (3 FB objects, 2 surfaces) |
| **C** | **Passcode, root-key & biometric confidentiality:** `OPEN_RT`, `OPEN_APP`, and `PROCMGR` have zero direct or transitive `Read`/`Write`/`Control` authority to `FG_PA_ROOT_KEY` (strictly RO in `STORAGE` + `SENTINEL`), Touch SPI/GPIO/mbox, Display↔Storage passcode page, UFSHCI + UFS DMA, Sentinel private heap, BT sealing key, SMC caps, and Fingerprint MMIO/TA/SHM/DB window. | **PASS** (24 sensitive objects across 14 categories) |
| **D1** | **No `Grant` on trusted-service IPC endpoints:** zero `grant()`-minted service endpoints (`RUNTIME`, `DISPLAY`, `SENTINEL`, `PROCMGR`, `NET`, `BT`, `FILES`, `GPU`, `life`) carry `seL4_CapRights_Grant`. | **PASS** |
| **D** | **No capability smuggling across untrusted boundary (strict, all endpoints):** zero IPC endpoints shared between `OPEN_RT`/`OPEN_APP` and any trusted service carry `seL4_CapRights_Grant`. | **PASS** (56 cross-boundary edges checked) |
| **E** | **Physical region disjointness:** all 219 extracted physical regions (MMIO, DRAM, FB/FB1, WLAN, Camera, GPU, FP, `/apps`, surfaces, 2 GiB `fg_pool[]`) are pairwise disjoint. | **PASS** |

### Real Bug Found & Fixed: Over-Broad `Grant` Right on `fault_ep`

Running this verifier against `origin/main` uncovered an over-broad capability copy in `system/supervisor/supervisor.c` (`procmgr_setup`), where `fault_ep` was previously copied via `give_open(OPEN_SLOT_FAULT_EP, fault_ep)` and `give_pm(PM_SLOT_FAULT_EP, fault_ep)` with `seL4_AllRights` (`Read | Write | Grant | GrantReply`).

- `PROCMGR` only mints badged send-only fault caps (`FAULT_EP_RIGHTS = Write | GrantReply`) for app threads; it never needs `Read` or `Grant`.
- `OPEN_RT` receives faults (`Read`) and (under MCS) mints badged `FAULT_EP_RIGHTS` copies (`Write | GrantReply`); it never needs `Grant`.
- **Fix landed in `system/supervisor/supervisor.c`:** `procmgr_setup()` now uses `seL4_CNode_Copy` with attenuated rights — `seL4_CapRights_new(1, 0, 1, 1)` (`R|W|GReply`, no `Grant`) for `OPEN_SLOT_FAULT_EP` and `seL4_CapRights_new(1, 0, 0, 1)` (`W|GReply`, no `Read`/`Grant`) for `PM_SLOT_FAULT_EP`.
- **Regression guard:** `test_mutation_fault_ep_all_rights_regression_caught` verifies that reverting to `seL4_AllRights` immediately fails Theorem D.

## Usage

Run from the repository root:

```bash
# 0. Runs automatically inside the existing host test target (and CI):
make test-unit

# 1. Run all unit tests + live C-source mutation tests (<4s, zero dependencies)
python3 -m unittest -v tools/cap_verify/test_cap_verify.py

# 2. Run the verifier on real Fogona sources (full = WLAN+DailyAudio+FP+GPU)
python3 -m tools.cap_verify --profile full

# 3. Check other build profiles (daily / minimal) and dump boundary edges
python3 -m tools.cap_verify --profile daily --dump-graph
python3 -m tools.cap_verify --profile minimal

# 4. Regenerate the CapDL (.cdl) artifact and JSON report
python3 -m tools.cap_verify --profile full \
  --capdl tools/cap_verify/fogona.cdl \
  --json /tmp/fogona-cap-report.json

# 5. Test against a mutated copy of fogona_supervisor.h or supervisor.c
python3 -m tools.cap_verify \
  --fogona-header /tmp/mutated_fogona_supervisor.h \
  --supervisor /tmp/mutated_supervisor.c
```

## seL4 proof coverage

The [seL4 proofs](https://github.com/seL4/l4v) use Isabelle/HOL to check kernel properties such as functional correctness for [specific configurations](https://docs.sel4.systems/projects/sel4/verified-configurations.html). `cap_verify` checks the VioletOS capability graph using seL4 access-control rules.

The [Fogona build](../../targets/moto-g-play-2024/build.py) runs seL4 17.0.0 on eight AArch64 cores with SMC calls enabled and three local patches (`linux-svc`, `ellis-timer`, `fogona-reset`). The upstream proofs do not cover this configuration. The graph results depend on this kernel enforcing the modeled capability rules.

## Remaining Trust Assumptions

1. **Supervisor root task (`bootstrap`):** Trusted to execute `wire()` accurately, hold initial untypeds/SMC/IRQControl, and not leak root capabilities at runtime.
2. **Hardware DMA / SMMU confinement:** seL4 capabilities confine CPU MMU accesses. DMA isolation for Adreno 610 (`kgsl-smmu CB0`), Camera (`TFE0 RDI0`), UFSHCI, WLAN/ADSP, and DWC3 USB relies on bootloader/TZ SMMU programming.
3. **Trusted service logic & declassifiers:** Multi-hop data flow from `FG_PA_ROOT_KEY` to `OPEN_RT` is mediated by trusted services `STORAGE` (via `FILES`) and `SENTINEL` (via `SENTINEL_REPLY`); trusted UI touch/band enforcement and `PROCMGR` frame/W^X invariants are verified separately in `tests/formal/`.
