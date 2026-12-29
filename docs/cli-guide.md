# CLI & Developer Guide

This guide covers day-to-day workflows for `detwasm`: WASI cluster testing, core actor fuzzing, shrinking, replay exports, interactive Studio debugging, and GitHub Actions CI.

For low-level architecture, snapshot internals, and exit codes, see [`SPEC.md`](../SPEC.md).

## Command Overview

| Command | Target | What It Does |
| :--- | :--- | :--- |
| `detwasm init <dir>` | WASI P2 | Scaffolds a starter Rust `wasm32-wasip2` project and `cluster.json` |
| `detwasm validate <manifest>` | WASI P2/P3 | Validates a cluster manifest JSON without running it |
| `detwasm wasip1 <wasm>` | WASI P1 | Runs a single `wasm32-wasip1` core module deterministically |
| `detwasm wasip2 <wasm>` | WASI P2 | Runs a single `wasm32-wasip2` component deterministically |
| `detwasm wasip3 <wasm>` | WASI P3 | Runs a single `wasm32-wasip3` async component deterministically |
| `detwasm cluster <manifest>` | WASI P2/P3 | Sweeps seeds, injects faults, checks oracles, shrinks failing manifests |
| `detwasm pathfinder <wasm>` | WASI P2 | Enumerates crash-consistent disk images and double-crash recovery cuts |
| `detwasm run <wasm>` | Core Actor | Executes one seeded simulation run |
| `detwasm swarm <wasm>` | Core Actor | Multi-core coverage-guided swarm fuzzing across seeds |
| `detwasm shrink <repro>` | Core Actor | Minimizes a failing `.detrepro` fault tape (`ProbDD` or `ddmin`) |
| `detwasm replay <repro>` | Core Actor | Replays a `.detrepro` with probes, Perfetto, HTML, SARIF, or `--verbose-sink` |
| `detwasm explore --wasm <wasm>` | Core Actor | State-tree search (`bfs`, `dfs`, `beam:<width>`) from checkpoints |
| `detwasm blame` | Core Actor | Pinpoints the step window where a failure probability spikes |
| `detwasm bisect` | Core Actor | Pinpoints the first divergent step between a good and bad `.wasm` build |
| `detwasm trace <trace>` | `.dettrace` | Exports a binary trace ledger to Perfetto `.pftrace`, HTML, or JSON |
| `detwasm diff <left> <right>` | `.dettrace` | Reports the first divergent `seq_id` between two traces |
| `detwasm inspect <file>` | `.detrepro`/`.dettrace`/`.wasm` | Prints metadata, schema version, and DWARF/name symbols |
| `detwasm studio <target>` | Actor / WASI P1 / P2 / P3 | Opt-in localhost time-travel debugger (`--features studio`) |
| `detwasm doctor` | Host | Reports platform, snapshot backend, OS page size, and installed Wasm targets |
| `detwasm completions <shell>` | Host | Prints shell completion scripts (`bash`, `zsh`, `fish`, `powershell`) |

## 1. Verify a Single WASI Binary

Compile a Rust program that reads the clock or writes files to WASI Preview 2 and verify two runs with the same seed produce identical output and state hashes:

```rust
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    println!("virtual_epoch_ms={ms}");
}
```

```sh
rustc --target wasm32-wasip2 clock_demo.rs -o clock_demo.wasm
detwasm wasip2 clock_demo.wasm --seed 42 --check-determinism
```

## 2. Catch and Shrink a Multi-Node WASI Crash Bug

From a clone of `detwasm-rs`, compile the sample KV service (which skips `fsync` and loses acknowledged writes on power loss), sweep seeds in parallel, shrink the failing manifest, and export CI artifacts:

```sh
rustc --edition=2021 --target=wasm32-wasip2 -O \
  guests/wasip2_kv_service/src/main.rs \
  -o guests/wasip2_kv_service/kv_service.wasm

detwasm cluster guests/wasip2_kv_service/cluster_buggy.json \
  --seeds 8 -j 4 --stop-on-first --check-determinism \
  --shrink-out min.json --sarif report.sarif.json --triage-bundle triage.json

detwasm cluster min.json --check-determinism
```

## 3. Core Actor Fuzzing, Replay, and Diagnostics

Core actors (`wasm32-unknown-unknown`) support CoW snapshots, coverage-guided swarm search, and retroactive replay diagnostics. See `guests/sansio_kv_core` for a Rust actor written with `detwasm-sansio`.

```sh
# Coverage-guided swarm search saving a .detrepro artifact
detwasm swarm guests/kv_raft.wasm --guided --coverage --seeds 200 -j 4 \
  --stop-on-first --out fail.detrepro --sarif swarm.sarif.json --triage-bundle triage.json

# Shrink the fault sequence while preserving the violation
detwasm shrink fail.detrepro -o min.detrepro

# Inspect schema metadata and resolved DWARF / Wasm symbols
detwasm inspect min.detrepro --json

# Replay with HTML report, Perfetto trace, and retroactive verbose NDJSON
detwasm replay min.detrepro \
  --html-report audit.html \
  --perfetto trace.pftrace \
  --verbose-sink verbose.ndjson

# Explore alternative schedules from checkpoints using bounded beam search
detwasm explore --wasm guests/kv_raft.wasm --strategy beam:16 --max-depth 5
```

### Retroactive Replay Flags

- **`--verbose-sink <PATH>`**: Re-executes a `.detrepro` with full per-step NDJSON logging enabled and fails if the resulting `trace_hash` differs from the recorded artifact (proving zero observer perturbation). Legacy artifacts without a recorded `trace_hash` are compared against a fresh silent control replay instead.
- **`--probe <seq_id|start..=end>`** & **`--probe-mem <node:offset:len>`**: Reads host-side state and linear-memory slices at specific sequence IDs without perturbing guest fuel or RNG.

## 4. Fault Injection & Assertions

### WASI Cluster Faults (`cluster.json`)

- **Network:** `PartitionNode`, `LinkPartition`, rolling `SwizzleClog`, asymmetric drops, Pareto tail latency, token-bucket bandwidth caps, slow-loris 1-byte reads, and deterministic `wasi:http@0.3.0` service/middleware L7 chaos (`detwasm_runtime::wasi_http_p3`).
- **Storage:** `StrictPosix`, `Ext4Ordered`, `Ext4Writeback`, and `XfsReorder` crash profiles; honest `fdatasync` vs `fsync` metadata rollback (`durable_times`); lying `fsync` phantom writes; torn 512-byte writes; `ENOSPC`/`EIO`; bitrot; misdirected writes; and `WipeDisk` (clears durable and cached disk state).
- **Lifecycle & Clocks:** `PowerLossCrash`, `UpgradeNode` (rolling binary swap with pre-loop compilation), and per-node monotonic + decoupled realtime clock drift (`realtime_drift_ppm`).

### 5-State Assertion Matrix

Every swarm run, HTML report, and `<= 32 KiB` triage bundle aggregates guest assertions (`always!`, `sometimes!`, `unreachable!`) into a monotonic 5-state matrix:

- `AlwaysPassed` / `AlwaysFailed`
- `SometimesReached` / `SometimesUnreached` (fails CI with exit code `11` when required)
- `UnreachableHit` (fails CI with exit code `10`)

## 5. Interactive Studio (`--features studio`)

Build or install with `--features studio` to launch the zero-Tokio localhost debugger (binds strictly to `127.0.0.1`, requires a per-session `?token=`, and confines all file reads inside `--workspace-root`):

```sh
# Core Wasm actor (CoW checkpoint-accelerated timeline scrubbing)
detwasm studio guests/kv_raft.wasm --workspace-root . --seed 6

# WASI Preview 1 module (auto-detected via wasi_snapshot_preview1 import)
detwasm studio my_guest_p1.wasm --workspace-root . --mode wasip1

# Build the WASI P2 KV guest first (`cargo build --manifest-path guests/wasip2_kv_service/Cargo.toml --target wasm32-wasip2 --release`), then launch Studio:
# WASI Preview 2 or 3 cluster manifest (O(1) event-level timeline scrubbing)
detwasm studio guests/wasip2_kv_service/cluster_buggy.json --workspace-root .
```

Use `--mode auto|actor|wasip1|wasi-manifest` to override auto-detection, and `--wasi-version p2|p3` to override a manifest's WASI version. When `--seed` is omitted for a WASI manifest, Studio preserves the manifest's declared `seed`. In Core Actor mode, Studio supports live branch forking (`POST /api/branch/inject`), branch switching/deletion, and side-by-side linear-memory hex diffs (`GET /api/diff/memory`); in WASI modes, `GET /api/diff/vfs` inspects VFS path and sector diffs. For coverage-guided WASI P2/P3 cluster fuzzing, pass `--guided --cmplog --ortho-seed --fault-policy safety|liveness` to `detwasm cluster`.

## 6. GitHub Action CI

Use the bundled composite action (`action.yml`) to run deterministic checks and upload `.detrepro`, SARIF, and triage artifacts automatically:

```yaml
- uses: dsecurity49/detwasm-rs@v0.6.0
  with:
    command: swarm
    target: guests/kv_raft.wasm
    seeds: 64
    repro-output: failure.detrepro
    sarif-output: detwasm.sarif.json
    triage-bundle: triage.json
```

All inputs (`command`, `target`, `version`, `seeds`, `jobs`, `nodes`, `steps`, `repro-output`, `sarif-output`, `triage-bundle`, `extra-args`, `upload-artifacts`, `artifact-name`) are documented in [`action.yml`](../action.yml).
