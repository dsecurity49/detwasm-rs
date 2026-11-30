# DetWasm (`detwasm-rs`)

> **Think of DetWasm like a Game Boy emulator with instant save-states and a fast-forward button—except instead of running Mario, it runs your entire distributed cluster (servers, networks, clocks, and disks) inside one single-threaded Rust process.**

Distributed bugs are normally awful to debug because they vanish the moment you add a `println!`. A packet arrives 2 ms later, a clock ticks differently, or a disk flushes in a different order—and the bug disappears.

**DetWasm** puts your cluster inside a sealed, deterministic WebAssembly sandbox (`wasmtime 50.0.3`). Give it a single number (a **seed**, like `seed = 6`), and it replays the **exact same universe—down to every single byte of RAM, disk sector, and network packet—every time**, with zero KVM, zero kernel modules, and zero hardware counters.

---

## Why? (Real World vs. DetWasm)

| What happens when you test a cluster... | On real machines / Docker | Inside DetWasm |
| :--- | :--- | :--- |
| **Clocks (`Instant::now`, `sleep`)** | Real wall-clock time; sleeping 250 ms actually wastes 250 ms. | **Fast-forward clock**: `sleep(250 ms)` finishes in **`~1.8 ms`** of real time and advances virtual time by *exact* 250 ms. |
| **Randomness (`rand`, `HashMap`)** | Different every run; bugs vanish on retry. | **One seed = one movie**: identical BLAKE3 memory, VFS, and socket hashes across runs. |
| **Networks & Partitions** | Flaky, slow, hard to reproduce exact packet drops. | **Virtual switch** (`DetSocketHub` / `VirtualNetwork`): bounded TCP backpressure, virtual TCP latency, drops, and partitions deterministically. |
| **Power-loss Crashes & Disks** | Hard to simulate mid-write SSD corruption safely. | **Two-tier virtual disk (`DetVfs`)**: un-fsynced writes lose or tear 512-byte sectors deterministically on crash, with strict parent-dir `fsync`, `ENOSPC`, and Linux `errseq_t` `EIO` injection. |
| **Reproducing a 1-in-1000 bug** | "Works on my machine." | Share one tiny `.detrepro` or shrunk cluster manifest JSON; replay the exact crash in milliseconds. |

---

## How It Works (4 Plain-English Ideas)

```text
  Seed64(6) ──► [ DetWasm Engine (single OS thread, zero Tokio) ]
                   │
                   ├── Virtual Clock & Isolated ChaCha8 RNG streams
                   ├── Virtual Network (TCP + UDP + latency + backpressure + partitions)
                   ├── Virtual Disk (RAM page cache + durable disk + 512B torn writes + fsync/ENOSPC/EIO)
                   └── mprotect CoW Save-States (0.08 ms snapshots on a 16 MiB heap)
                   │
                   ▼
        Deterministic Run ──► Parallel Swarm ──► Auto-Shrinker (41 -> 2 faults) ──► Portable Repro
```

1. **One Seed = One Identical Movie**: Every random draw, clock tick, and network packet is driven by domain-separated `ChaCha8` streams derived from one `u64` seed. A workspace-wide `clippy.toml` bans `HashMap`, `HashSet`, `SystemTime`, and `Instant` inside the simulator at compile time so non-determinism can't sneak in.
2. **Instant Save-States (`0.08 ms` on a 16 MiB heap)**: Instead of copying a whole 16 MiB heap on every snapshot, DetWasm marks memory read-only (`mprotect`) and only copies the **exact 4 KiB pages your code actually scribbled on**, storing them in a 64-ary BLAKE3 `PageTree`.
3. **Automatic Bug Shrinking**: When the parallel swarm fuzzer catches a split-brain or linearizability violation across many random faults, `detwasm shrink` (or `detwasm cluster --shrink-out`) strips away every irrelevant fault until only the **minimal failing fault schedule** remains.
4. **Run Unmodified Rust `wasm32-wasip2` Clusters**: You don't have to rewrite your app for a custom simulator API. Standard Rust code using `std::net::TcpListener`, `std::net::TcpStream`, `std::fs::File`, `file.sync_all()`, `std::time::Instant`, and `std::thread::sleep` runs directly inside DetWasm's pure-Rust WASI Preview 2 virtual host—and is differentially tested byte-for-byte against the native host filesystem (`guests/wasip2_fs_conformance`).

---

## Try It in 60 Seconds

### Prerequisites
```bash
rustup target add wasm32-wasip2
```

### 1. Catch a Real Un-Fsynced Power-Loss Bug in an Unmodified Rust WASI P2 KV Cluster
`guests/wasip2_kv_service/src/main.rs` is an ordinary Rust TCP KV server + client (`std::net` + `std::fs`) with a `--bug-no-fsync` flag. Run it declaratively with `detwasm cluster`:

```bash
# Compile the unmodified Rust KV service to wasm32-wasip2
rustc --edition=2021 --target=wasm32-wasip2 -O \
  guests/wasip2_kv_service/src/main.rs \
  -o guests/wasip2_kv_service/kv_service.wasm

# Swarm across 8 seeds on 4 threads, catch the non-linearizable lost write, and shrink 5 faults -> 1
cargo run -p detwasm-cli -- cluster guests/wasip2_kv_service/cluster_buggy.json \
  --seeds 8 -j 4 --stop-on-first --check-determinism --shrink-out /tmp/min_cluster.json

# Replay the minimal 1-fault manifest directly
cargo run -p detwasm-cli -- cluster /tmp/min_cluster.json

# Verify the fsync-fixed manifest passes Porcupine linearizability (exit 0)
cargo run -p detwasm-cli -- cluster guests/wasip2_kv_service/cluster_fixed.json --check-determinism
```

### 2. Hunt a Raft Split-Brain Bug, Shrink It, and Replay It
A 3-node Raft KV guest (`guests/kv_raft.wasm`) is bundled in this repo with an intentional stale-leader lease bug (`--bug-mode 1`):

```bash
# Find the first failing seed across 4 worker threads and save a portable .detrepro
cargo run -p detwasm-cli -- swarm guests/kv_raft.wasm --seeds 100 -j 4 --stop-on-first --out fail.detrepro

# Automatically shrink 41 random faults down to the minimal reproducer using CoW save-states
cargo run -p detwasm-cli -- shrink fail.detrepro -o min.detrepro

# Replay the 2-fault reproducer in ~17 ms and export a readable JSON event trace
cargo run -p detwasm-cli -- replay min.detrepro --export-json min_trace.json
```

Observed output:
```text
swarm workers=4 executed=11/100 elapsed=106.9ms failures=1 ...
  FAIL seed=6 steps=453 violation=[STALE_LEADER_SPLIT_BRAIN] ...
shrink faults: 41 -> 2 | evals=42 | snapshots_cached=8 | steps_skipped_via_snap=832 | elapsed=93.3ms
replay seed=6 faults=2 steps=183 violations=1 elapsed=16.68ms
  REPRODUCED [STALE_LEADER_SPLIT_BRAIN]: Node 2 committed key=1 val=138 in stale term=3 ...
```

### 3. Run a Single Unmodified Rust `wasm32-wasip2` Binary
```bash
rustc --edition=2021 --target=wasm32-wasip2 -O guests/wasip2_wal_node/src/main.rs -o /tmp/wal.wasm
cargo run -p detwasm-cli -- wasip2 /tmp/wal.wasm --seed 777 --check-determinism --arg write
```

### 4. Diff Two Binary Execution Traces (`.dettrace`)
```bash
cargo run -p detwasm-cli -- run guests/kv_raft.wasm --seed 1 --steps 500 --check-determinism --trace a.dettrace
cargo run -p detwasm-cli -- run guests/kv_raft.wasm --seed 2 --steps 500 --trace b.dettrace
cargo run -p detwasm-cli -- diff a.dettrace b.dettrace
```

---

## Workspace Map

Each crate has one clear job, with zero circular dependencies (`detwasm-runtime` is the only crate that compiles `wasmtime`):

| Crate | What it does |
| :--- | :--- |
| `detwasm-types` | Root `Seed64`, domain-separated `ChaCha8` `DetRng`, `SimTimeNs`, `PageHash`, and 80-byte `TraceEntry`. |
| `detwasm-snap` | `mprotect` write-barrier, 4 KiB 64-ary BLAKE3 `PageTree`, `TableSnapshot`, and refcounted CoW `SnapshotStore`. |
| `detwasm-sim` | Single-threaded `BinaryHeap` event loop, `VirtualNetwork`, incarnation fencing, fault tapes, and `SometimesSummary`. |
| `detwasm-runtime` | Wasmtime 50 deterministic engine, load-time global/table instrumentation, `DetVfs`, `DetSocketHub` (TCP+UDP), and `DetWasiP2Cluster`. |
| `detwasm-verify` | `.dettrace` + `.dettrace.zst` zstd sidecars, Porcupine `LinearizabilityOracle`, `EventuallyOracle`, parallel `run_swarm`, and 3-phase `ddmin` shrinker. |
| `detwasm-cli` | `detwasm` CLI (`run`, `swarm`, `replay`, `shrink`, `diff`, `wasip2`, `cluster`) with CI exit codes (`0`/`1`/`2`/`3`). |

---

## Verification

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --nocapture
```

---

## Current Scope & Limitations

- **Core Actor path** (`run`, `swarm`, `replay`, `shrink`, `diff`): full discrete-event scheduling, `mprotect` CoW snapshots, deterministic multi-core `--stop-on-first` swarm exploration, BLAKE3-verified `.detrepro` replay, and CoW-accelerated 3-phase `ddmin` shrinking.
- **WASI Preview 2 path** (`wasip2`, `cluster`, `DetWasiP2Cluster`): runs unmodified Rust `wasm32-wasip2` binaries across single-node and cooperative multi-node clusters with virtual clocks, RNG, permission-enforced `DetVfs` (512 B torn writes, strict parent-dir `fsync`, `ENOSPC`, `EIO`), IPv4 virtual TCP/UDP sockets (`DetSocketHub` with bounded receive-buffer backpressure and virtual TCP latency), declarative JSON manifests, Porcupine linearizability checking, multi-seed parallel swarm mode, fault shrinking, and differential host-OS filesystem conformance tests.
- **Planned next**: IPv6 socket support and a parallel WASI 0.3 Component Model native-async adapter (`wasmtime::component::bindgen!` + `Store::run_concurrent`, keeping the simulation core WASI-version-independent—see [`COMPATIBILITY.md`](COMPATIBILITY.md)).

## Go Deeper

- **[`SPEC.md`](SPEC.md)** — Formal determinism invariants, binary `.dettrace`/`.dettrace.zst` layouts, WASI Preview 2 virtual host semantics, CoW snapshot state machine, and oracle definitions.
- **[`COMPATIBILITY.md`](COMPATIBILITY.md)** — WASI 0.2.12 vs. WASI 0.3 compatibility strategy, version-independent simulation core boundaries, and support matrix.
- **[`CONTRIBUTING.md`](CONTRIBUTING.md)** — Development setup, determinism rules (`clippy.toml`), and testing checklist.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
