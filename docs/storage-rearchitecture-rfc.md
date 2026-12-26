# RFC: `/data` without the mirror

**Status:** Proposal (December 22, 2026). Nothing here is built. It follows the review of [#373](https://github.com/Immortal-Protocols/VioletOS/pull/373).
**Scope:** the open apps' `/data` on AArch64 (Open Runtime, [file bridge](../services/files/README.md), [Storage](../services/storage/README.md)). The on-disk format of VioletFS, the encryption, the app store's extent and the boot slots do not change.

## Why

`/data` today is two file systems. VioletFS in Storage holds the durable one. The file bridge holds a second one in memory ([fs.rs](../runtime/open/fs.rs)) that apps actually use, and [writeback.rs](../services/storage/writeback.rs) copies it to the first, a whole file at a time. Every problem found in the review comes from keeping two and reconciling them:

1. **The mirror is unbounded and the quota is not tied to it.** Every file of 64 KiB or less is held in the bridge's heap (64 MiB on the Moto G Play 2024, 32 MiB on the Moto G Pure), with a second copy for files the write-back remembers as stored. One app's quota on a handset is the volume less the reserve ([vfs.rs](../services/storage/vfs.rs) `def_blocks`), about a gibibyte. A browser cache of small files fills the heap for every app. At the next start, app files that do not fit are skipped, so the app sees them missing and cannot remove them, and a system file that does not fit fails the load, which keeps the phone locked at every start.
2. **`fsync` can say yes without a commit.** What is durable is tracked in the bridge (`Saver::dirty`). After a bridge fault that state is new, while Storage's open transaction still holds what was sent. A host probe on #373's head: a file sent and not committed, a fault, then `fsync` of that file answers 0 with no request to Storage.
3. **A file is its path.** A descriptor holds a name, so an unlink or a rename over an open file has to copy the file into shared memory first (up to 16 MiB, charged to nobody), and after a bridge restart a descriptor names older contents.
4. **Disk I/O runs on the one thread that serves every app.** Reads and (since #373) writes of disk-only files wait for Storage in the serve loop.
5. **Errors arrive late.** For a resident file, `ENOSPC` and `EDQUOT` come from `fsync`, not from `write`. Most programs do not check there.
6. **A cut keeps a state no program made.** The write-back saves the current contents of each changed path, in path order, writes before removals. A commit while paths are still queued keeps some files new and others old.

## Principles

1. **One source of truth.** VioletFS is `/data`. Memory holds a cache: bounded, and correct to throw away at any moment.
2. **A file is an inode.** A path is used once, at `open`. Everything after names a handle that Storage gave.
3. **Storage enforces.** Ownership, permission and quota are checked in Storage on every request, with the app named (`who`, which vfsproto.rs already carries and nothing sends). The bridge's path rule stays as the second check.
4. **A call's error is that call's.** `write` returns `ENOSPC`, `EDQUOT` or a short count itself.
5. **Durability is Storage's fact.** `fsync` returns 0 only when Storage says the transaction that holds the file's last change is committed.
6. **Every bound is stated and checked.** Memory per app and in total, handles per app, requests per app. No quota promises what memory cannot serve.
7. **The serve loop never waits for the disk.**
8. **After a cut, `/data` is a prefix of what happened.** Operations reach the journal in the order apps made them.

## Design

```
app ── syscall ──► Open Runtime        descriptor = handle (slot, inode, generation, mount)
                        │              a thread that needs the disk waits; the loop goes on
                        ▼
                   File bridge         path rule at open; relays by handle; bounded cache
                        │              holds no namespace and nothing that is not on its way
                        ▼
                   Storage             handle table; who, quota, order; transaction numbers
                        ▼
                   VioletFS ► XTS-AES-256 ► eMMC
```

### Storage: handles and transaction numbers

VioletFS already works by inode (`read`, `write`, `truncate`, `stat` take one) and every inode has a generation. The server gains:

- **`OPEN(path, flags, who)`** walks the path once, checks owner, mode and quota row, and returns a handle: a slot in a fixed table (no heap; 256 entries is under 8 KiB), the inode, its generation and the mount number. `READ`, `WRITE`, `TRUNCATE`, `FSTAT`, `CHMOD` and `CLOSE` take a handle. A handle whose generation or mount no longer matches answers `ESTALE`.
- **Open files outlive their name.** `REMOVE` or a `RENAME` over an inode with open handles moves it to `/.vfs/open/INODE` in the same transaction instead of freeing it. The last `CLOSE` frees it; `mount` empties the folder. This needs no format change and replaces the shared-memory copy.
- **`RENAME` is VioletFS's rename**, one transaction: the new name or the old, never both and never neither.
- **Every answer to a change carries the transaction's number**, and `COMMIT` answers the last number committed. A handle's `FSYNC` is "commit if my last change is above the committed number". The answer does not depend on anything the bridge remembers.
- **Per-app budgets** for handles and for requests per second move here from the bridge's `Limiter`, since Storage is where the cost is.
- **Group commit** stays: when idle, after a bounded delay, and when an `FSYNC` asks.

The whole-file `PUT` stays for the runtime's own small saves (settings, grants, bonds), which want all-or-nothing replacement.

### File bridge: policy and a bounded cache

The bridge keeps Storage's window and stays the only holder of Storage's lane. It no longer loads `/data`, and `fs.rs` no longer serves it there.

- `open`, `stat`, `mkdir`, `unlink`, `rename` and `list` apply the path rule and pass to Storage with `who`.
- Reads and writes go by handle.
- A small cache may sit here later (below). Whatever it holds is clean or already charged in Storage, so dropping it loses nothing and a bridge fault loses nothing.
- At start it reads the system's files by name from a fixed list (`.settings`, `.grants`, `.lock`, `.shield-mode`, `.shield-link`, `.bluetooth-sealed`, `networks`, `relay`), each with a size bound. Nothing an app stores can make that fail.

### Open Runtime: handles and waiting threads

- `Kind::File` holds the handle. `Kind::Detached`, `keep_open`, `retarget` and `materialize` go away.
- A call that needs Storage parks its thread (`Wait::File`, as `Wait::Sync` does for `fsync` today) and the loop serves the next call. One request is in the window at a time; waiting calls queue per app, served round robin, so one app's large write delays its own calls first.
- After a bridge restart descriptors still work: the handle is Storage's. After Storage mounts again (a device error) every handle is `ESTALE` and descriptors answer `EIO`, as the whole of `/data` does today.

### What apps get

| | Today | Proposed |
| --- | --- | --- |
| `write` out of space or quota | success; error at `fsync` | `ENOSPC`, `EDQUOT` or a short count |
| `fsync` returning 0 | usually committed | committed, by Storage's number |
| `rename` | new name, later old name removed | atomic |
| unlink of an open file | copied to shared memory | the inode lives until the last close |
| after a power cut | a mix of new and old files | a prefix of the operations |
| largest file | 16 MiB, and it must fit the heap | the quota |
| memory used by `/data` | grows with what is stored | fixed |
| start-up | reads every small file | reads the system's listed files |

### Cache, only if measured

Write-through is the simplest design that is correct, and it is where to start. Whether it is fast enough depends on what one small `WRITE` costs on each handset's eMMC through the encrypted volume, which nobody has measured. If it is too slow:

- a read cache of whole blocks, a fixed budget in the bridge, evicted least recently used;
- write-behind of at most a window per handle, allowed only after Storage has **reserved** the blocks against the owner's quota (`RESERVE`), so `write` still reports space and quota itself. A bridge fault then loses at most what `fsync` was never asked about, as on Linux.

### Not in this proposal

`mmap(MAP_SHARED)` write-back, file data integrity (docs/encryption-at-rest.md), exposing links to apps, and the 32-bit system beyond keeping it working: it has no bridge and runs the same client inside the Open Runtime, as it does now.

## Order of work

Each step ships alone and is tested on the host ([tests/integration](../tests/integration/README.md) and Storage's power-cut sweep), per AGENTS.md. No new QEMU suites; `make test-system` keeps its abi64 file checks.

0. **Stop the two live faults in the current design** (small, before anything else).
   - `fsync` after a bridge restart: commit at `LOAD`, or start the write-back dirty.
   - A budget for resident bytes: over it, small committed files are served as disk-only, and the system's files are loaded first by name.
   - Make the handset quota and the README agree.
1. **Storage handles**: `OPEN`/`CLOSE`, requests by handle, `/.vfs/open`, transaction numbers, `who` on every request. The sweep proves a cut at every write leaves a prefix and frees orphaned inodes at mount.
2. **Measure** one `WRITE`, `READ` and `COMMIT` on both handsets. This decides step 5.
3. **Waiting threads**: `Wait::File` in the Open Runtime, so nothing after this adds disk time to the loop.
4. **Descriptors by handle** in the runtime and bridge. Remove the detach copy and path retargeting. Atomic `rename`.
5. **Remove the mirror**: no load at start, listing passed through, resident files and the per-file write-back deleted (`PUT` kept for the runtime's own saves). Add the cache here if step 2 says so.
6. Lift the 16 MiB bound; then `MAP_SHARED`.

## Open questions

1. Is write-through fast enough on the handsets (step 2)? If one small write costs tens of milliseconds, the reserved write-behind cache is required, not optional.
2. How many open files may one app hold? 256 handles for the phone and 64 per app is a guess; Ladybird's cache decides.
3. Should the 32-bit system move to handles too, or keep today's client until it is retired?
4. Does #373 merge first? Its returned write counts and staged replacement carry over; its shared-memory copy is replaced in step 4.


## What was built

All of the steps above are in this pull request, on top of #373's branch. Where the build differs from the text above, the build is right:

| Step | Built as |
| --- | --- |
| Storage handles | `HOPEN`, `HCLOSE` and requests by handle in [vfs.rs](../services/storage/vfs.rs). A file that loses its name while open is kept under `/.vfs/open` and freed at its last close or at the next mount. A rename over an open file links the old file there first, so the rename stays one step. |
| fsync from Storage's own count | Storage counts transactions and records, per handle, the one that last changed it. The bridge does not carry numbers; it remembers only "something was sent since the last commit" and assumes so after a restart. |
| `who` on every request | The bridge names the app on every request it passes on, with `SHARED` only where the manifest shares a name. |
| The bridge as policy and pass-through | Apps' paths go straight to Storage. The bridge still holds the system's own names (dot names, `networks`, `relay`) in memory and sends them whole: they are small, and the passcode's boot path depends on that load. |
| Handles in the runtime | An open description carries Storage's handle. The copy made before unlink or rename is gone for `/data`. |
| Waiting threads | `read`, `write`, `pread` and `pwrite` on an open `/data` file. Other calls still wait in the loop. |
| No mirror, no 16 MiB bound | An app's file is never in the bridge's memory; its size is its quota's to bound. |
| `MAP_SHARED` | Each mapping is its process's own pages. Writes to the file are copied into its mappings at once; `msync`, `munmap`, `execve` and exit write back only what the process changed ([mapsync.rs](../runtime/open/mapsync.rs)). Not one page cache shared between processes. |
| Cache | None. Writes go through. No handset was measured, so nothing here says a cache is needed or not. |

The open questions, as assumed for the build (none of them decided by the maintainer):

1. **Write-through speed on the handsets**: not measured. Built without a cache; a read-ahead or write-behind cache can be added in the bridge later without changing any interface.
2. **Handle counts**: 256 in all, 64 for one owner.
3. **The 32-bit system**: unchanged. It keeps `/data` in the runtime's memory with the old client; Storage serves both.
4. **#373**: this branch contains it. If #373 merges first, the diff here shrinks to the new work.
