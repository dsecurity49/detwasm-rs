# TinyGo WASI 0.2 Deterministic KV Guest

Demonstrates compiling a Go program directly to a WASI 0.2 component with TinyGo and running it inside `detwasm-rs` with deterministic clocks, virtual filesystem, and Porcupine v2 linearizability checking.

## Build & Run

```sh
tinygo build -target=wasip2 -o kv_node.wasm main.go
detwasm validate cluster.json
detwasm cluster cluster.json --check-determinism --sarif report.sarif.json
```
