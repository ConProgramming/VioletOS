# VioletOS Formal Verification Architecture (Moto G Play 2024 / `fogona`)

VioletOS combines **two complementary, source-driven formal verification layers** targeting the actual shipped code for Moto G Play 2024 (`fogona`, 8-core AArch64 seL4):

1. **System-wide seL4 Capability-Graph & Authority-Confinement Verification (`tools/cap_verify/`)** — parses the real C supervisor wiring (`targets/moto-g-play-2024/fogona_supervisor.h`, `system/supervisor/supervisor.c`, `system/supervisor/timekeeper_thread.h`, and platform headers), computes the exact least fixpoint of seL4 Take-Grant authority propagation, proves hardware-isolation and secret-confidentiality theorems, and exports a standard AArch64 CapDL specification (`tools/cap_verify/fogona.cdl`).
2. **Component-level Rust Enforcement-Boundary Verification (`tests/formal/`, detailed in `docs/rust-formal-proofs.md`)** — imports the real shipped `system/compositor/scene.rs`, `system/procmgr/frames.rs`, and `runtime/open/vma.rs` directly via `#[path]` and verifies trusted UI band/cover/touch-routing invariants, physical frame single-ownership/accounting, and W^X + 64 KiB window invariants via exhaustive finite-domain proofs, unbounded-depth BFS state-space model checking, and `#[cfg(kani)]` symbolic harnesses.

Together, Layer 1 proves that the **seL4 capability topology** makes untrusted code (`OpenRuntime` and dynamically spawned `OPEN_APP` processes) incapable of bypassing the trusted enforcement services (`Display`, `Storage`, `Sentinel`, `Touch`, `ProcMgr`, `Fingerprint`), while Layer 2 proves that the **core enforcement algorithms inside those trusted services** uphold their security invariants across all reachable states.

---

## Layer 1: seL4 Capability Confinement (`tools/cap_verify/`)

### Source-Driven Extraction (Zero Drift)

Instead of verifying a hand-written model that can drift from the C supervisor, `tools/cap_verify/extract.py`:
- Preprocesses the actual C sources with exact Fogona feature flags (`FOGONA_WLAN_LOADER`, `FOGONA_DAILY_AUDIO`, `FOGONA_FP_SERVICE`, `FOGONA_GPU`, `VM_AARCH64=1`, `VIOLET_QEMU=1`, `VIOLET_FOGONA=1`, `CONFIG_KERNEL_MCS=0`, `VIOLET_MOTO=0`), supporting `full`, `daily`, and `minimal` profiles.
- Extracts all `enum` constants, `#define` addresses, static device/pool/SMC tables (`fg_low_devices[]`, `fg_gpu_low_devices[]`, `fg_ram_devices[]`, `fg_pool[]`, `fp_smc_caps[]`), and helper implementations (`grant()`, `give_open()`, `give_pm()`, `map_shared()`, `map_lane()`, `share_with_open()`, `share_with_open_attrs()`, `surface()`, `open_surface()`, `camera_frames()`).
- Symbolically executes `wire()` and its Fogona wiring callees (`fogona_wire_devices`, `fogona_map_devices`, `fogona_open_memory`, `fogona_display_map`, `procmgr_setup`, `open_runtime`, `workers`, `timekeeper_*`), deriving framebuffer (`FG_PA_FB`, `FG_PA_FB1`), `/apps` initfs, and GPU DRAM/pool ranges directly from parsed C loop bounds and mapping calls, while recording exact `file:line` provenance and SHA-256 hashes of all parsed C sources.
- Models dynamic `OPEN_APP` processes explicitly (pages retyped solely from `PROCMGR`'s `fg_pool[]`, kernel objects from `PM_SLOT_KERNEL`, badged `Write|GrantReply` on `fault_ep`).

On `fogona-full`, this extracts **28 components**, **435 kernel/physical objects**, and **650 capability edges**.

### Exact Authority Fixpoint & Theorems

`tools/cap_verify/verify.py` computes the exact least fixpoint of seL4 access-control propagation (matching seL4 capDL / `l4v/proof/access-control/Access.thy`: `IPC-Grant-Send`, `IPC-Grant-CallReply`, `CNode-Take`, `CNode-Insert`, `TCB-Control`, conservative `VSpace-Control`, and `Untyped-Overlap`) with shortest derivation witnesses:

| Theorem | Formal Property Verified | Status (`fogona-full`) |
| :--- | :--- | :--- |
| **A** | **Exclusive hardware MMIO ownership:** Every MMIO page in `fg_low_devices[]` (55), `fg_gpu_low_devices[]` (7), and Radio/Supervisor MMIO has at most one non-supervisor owner (with audited RO-only sharing of MDSS `INTF_1` `0x05e6b000`) and zero cross-owner PA overlaps. | **PASS** (96 MMIO regions) |
| **B** | **Scanout integrity (`FG_PA_FB` & `FG_PA_FB1`):** Only `DISPLAY` and `SUPERVISOR` have `Write` authority to both double-buffered scanout framebuffers (`0x5c000000..0x5c47ffff` and `0x5c600000..0x5ca7ffff`); `OPEN_RT` and `OPEN_APP` have zero direct or transitive `Read`/`Write` authority; `DISPLAY` maps both 8 MiB `open_surface` buffers read-only. | **PASS** (3 FB objects, 2 surfaces) |
| **C** | **Passcode, root-key & biometric confidentiality:** `OPEN_RT`, `OPEN_APP`, and `PROCMGR` have zero direct or transitive `Read`/`Write`/`Control` authority to `FG_PA_ROOT_KEY` (`0xc5013000`, strictly RO in `STORAGE` + `SENTINEL`), Touch SPI (`FG_PA_QUP_SPI0`) & GPIO80 (`FG_PA_TLMM_GPIO80`), Touch mailbox (`FG_PA_TOUCH_MBOX`), Display↔Storage passcode page (`0x0d320000`/`0x09810000`), UFSHCI (`0x04804000`) & UFS DMA, Sentinel private heap/image, BT sealing key (`STORAGE_BT_KEY`), SMC capabilities (`seL4_CapSMC`), and Fingerprint GPIOs / `FG_PA_FP_TA` / `FG_PA_FP_SHM` / template DB window. | **PASS** (24 sensitive objects across 14 categories) |
| **D1** | **No `Grant` on trusted-service IPC endpoints:** Zero `grant()`-minted service endpoints held by `OPEN_RT` (`RUNTIME`, `DISPLAY`, `SENTINEL`, `PROCMGR`, `NET`, `BT`, `FILES`, `GPU`, `life`) carry `seL4_CapRights_Grant`. | **PASS** |
| **D** | **No capability smuggling across untrusted boundary (strict, all endpoints):** Zero IPC endpoints shared between `OPEN_RT`/`OPEN_APP` and any trusted service carry `seL4_CapRights_Grant` in either direction. | **PASS** (56 cross-boundary edges; fixed in `supervisor.c`) |
| **E** | **Physical region disjointness:** All 219 extracted physical regions (MMIO, DRAM, FB/FB1, pstore log, WLAN/ADSP, Camera, GPU DRAM, FP TA/SHM, `/apps`, surfaces, and 6 `fg_pool[]` pieces totaling 2.0 GiB) are pairwise disjoint. | **PASS** |

### CapDL Bridge (`tools/cap_verify/fogona.cdl`)

`tools/cap_verify/capdl.py` emits a valid AArch64 CapDL (`.cdl`) specification directly from the extracted graph, with 100% referential integrity (all 435 objects declared, all referenced targets valid, zero unresolved `0x0` VAs, and source SHA-256 provenance recorded in the header).

---

## Layer 2: Pure-Rust Enforcement Boundaries (`tests/formal/`)

See [`docs/rust-formal-proofs.md`](rust-formal-proofs.md) for the complete theorem list, BFS state-space counts, Kani harnesses, and witnesses covering:
- **`system/compositor/scene.rs`:** Trusted UI band partition, overflow-free `Scene::submit`, lock-screen/cover blocking, `Damage::add` closure, and 128-state / 10,880-transition complete BFS touch-routing confidentiality.
- **`system/procmgr/frames.rs`:** 400-state / 28,400-transition complete BFS ownership partitioning, `SHARED`/`SEALED`/`ORPHAN`/`SEALED_ORPHAN` isolation, exact 12-bit refcount saturation, and accounting invariants.
- **`runtime/open/vma.rs`:** Hardware W^X backstop over all $2^{32}$ inputs, 825-state non-JIT BFS, and 5,913-state / 1.48M-transition JIT BFS W^X + 64 KiB non-mixing verification (0 mixed-window transitions).

---

## Real Security & Invariant Bugs Found and Fixed

Formal verification uncovered **three concrete, reproducible bugs** on `origin/main`, all now fixed and guarded by regression proofs:

### Finding 1 (Capability Layer — Fixed): Over-Broad `Grant` Right on `fault_ep`
- **Location:** `system/supervisor/supervisor.c` (`procmgr_setup`).
- **Original Issue:** `give_open(OPEN_SLOT_FAULT_EP, fault_ep)` and `give_pm(PM_SLOT_FAULT_EP, fault_ep)` copied `fault_ep` using `seL4_AllRights` (`Read | Write | Grant | GrantReply`), placing `seL4_CapRights_Grant` on an IPC endpoint shared across the `OPEN_RT` ↔ `PROCMGR` trust boundary (and giving `PROCMGR` an unnecessary `Read` right).
- **Fix Applied:** Replaced those copies with attenuated unbadged `seL4_CNode_Copy` calls using exact minimal rights:
  - `OPEN_SLOT_FAULT_EP`: `seL4_CapRights_new(1, 0, 1, 1)` (`Read | Write | GrantReply`, no `Grant` — supports fault `Recv` plus MCS `mint_into(..., FAULT_EP_RIGHTS)`).
  - `PM_SLOT_FAULT_EP`: `seL4_CapRights_new(1, 0, 0, 1)` (`Write | GrantReply`, no `Read`, no `Grant` — supports minting badged `FAULT_EP_RIGHTS` caps into app CNodes).
- **Verification:** `python3 -m tools.cap_verify --profile full` now exits `0` with all 6 theorems (A, B, C, D1, D, E) passing; `test_mutation_fault_ep_all_rights_regression_caught` guards against re-introducing `seL4_AllRights`.

### Finding 2 (Rust Frame Ledger — Fixed): Missing Reserved-Owner Guard in `Frames::release`
- **Location:** `system/procmgr/frames.rs` (`Frames::release`, detailed in `docs/rust-formal-proofs.md`).
- **Original Issue:** `Frames::release` lacked the `owner == 0 || owner >= SEALED_ORPHAN` guard present in `claim`, allowing reserved shared owners (`SHARED`, `SEALED`, etc.) to underflow refcounts or desync `shared`/`sealed` accounting if ever passed.

### Finding 3 (Rust VMA Policy — Fixed): `mprotect` Stripping `PROT_JIT` Breaks 64 KiB Non-Mixing
- **Location:** `runtime/open/vma.rs` (`vma::refuses`) + `procmgr.rs::Space::protect` (detailed in `docs/rust-formal-proofs.md`).
- **Original Issue:** Calling `mprotect(PROT_READ|PROT_EXEC)` spanning a `JIT|RX` region when `jit_only` was false stripped `PROT_JIT` and bypassed `refuses`, breaking `!vma::mixed(&vmas)` (strict 4 KiB W^X held throughout).

---

## Trust Boundary & Remaining Assumptions

| Component / Layer | Verification Status | Remaining Assumption |
| :--- | :--- | :--- |
| **8-core SMP seL4 17.0.0 kernel (`fogona`)** | [seL4 proofs](../tools/cap_verify/README.md#sel4-proof-coverage) check kernel properties for specific configurations. | The patched Fogona SMP build falls outside that coverage and must enforce the modeled capability rules. |
| **Supervisor root task (`supervisor.c`, `fogona_supervisor.h`)** | Static capability topology extracted & proved by `tools/cap_verify/` | Trusted to execute `wire()` faithfully and not leak root caps at runtime. |
| **Hardware DMA / SMMU** | Outside CPU-MMU capability graph | Relies on bootloader/TZ SMMU confinement of Adreno GPU (`kgsl-smmu CB0`), Camera (`TFE0 RDI0`), UFSHCI, WLAN/ADSP, and DWC3 USB. |
| **Multi-hop data declassifiers** | Verified zero direct/transitive authority bypass | `STORAGE` (via `FILES`) and `SENTINEL` (via `SENTINEL_REPLY`) are trusted not to leak raw `FG_PA_ROOT_KEY` bytes in IPC replies; `DISPLAY` is trusted to route touches per `scene.rs` (proved in Layer 2). |
| **Dynamic app memory & W^X** | `PROCMGR` static caps verified in Layer 1; `frames.rs` & `vma.rs` proved in Layer 2 | `procmgr.rs` glue checked by `tools/test_open_contain.py` and `runtime/open/tests/test_page_rights.py`. |

---

## Running All Formal Verification Checks

Both formal verification layers run automatically inside the existing `make test-unit` target (and GitHub Actions CI, following `AGENTS.md`). To run each layer directly:

```bash
# Run the full host unit + formal verification suite (same entry point as CI):
make test-unit

# Or run each formal verification layer directly:
# 1. seL4 capability-confinement unit + live C-source mutation tests (22 tests, pure Python stdlib)
python3 -m unittest -v tools/cap_verify/test_cap_verify.py

# 2. Full Fogona capability report (exits 0; all 6 theorems A/B/C/D1/D/E pass)
python3 -m tools.cap_verify --profile full

# 3. Rust formal proof suite (14 exhaustive proofs + unbounded-depth BFS model checks)
cargo test --release --tests --manifest-path tests/formal/Cargo.toml

# 4. Existing VioletOS source-level confinement & page-rights checks
python3 tools/test_open_contain.py
python3 -m unittest runtime/open/tests/test_page_rights.py
```
