package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Minimal TinyGo WASI 0.2 smoke fixture for detwasm-rs cluster & Porcupine KV checks.
// The primary persists key 1 to `/kv.log` and emits a `put` event; the replica reads
// `/kv.log` (falling back to missing) and emits the observed `get` event.
//
// Build:
//   tinygo build -target=wasip2 -o kv_node.wasm main.go
// Validate & run:
//   detwasm validate cluster.json
//   detwasm cluster cluster.json --check-determinism
func main() {
	role := "primary"
	if len(os.Args) > 1 {
		role = os.Args[1]
	}
	if role == "primary" {
		if err := os.WriteFile("/kv.log", []byte("1=42\n"), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "write /kv.log failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(`DETWASM_EVENT {"kind":"kv_op","client":0,"op":"put","key":1,"val":42,"invoke_ms":1,"return_ms":4}`)
	} else {
		val := 0
		hasVal := false
		if data, err := os.ReadFile("/kv.log"); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && k == "1" {
					if parsed, err := strconv.Atoi(v); err == nil {
						val = parsed
						hasVal = true
					}
				}
			}
		}
		if hasVal {
			fmt.Printf("DETWASM_EVENT {\"kind\":\"kv_op\",\"client\":1,\"op\":\"get\",\"key\":1,\"val\":%d,\"invoke_ms\":6,\"return_ms\":9}\n", val)
		} else {
			fmt.Println(`DETWASM_EVENT {"kind":"kv_op","client":1,"op":"get","key":1,"val":null,"invoke_ms":6,"return_ms":9}`)
		}
	}
	fmt.Printf("tinygo-wasip2 role=%s ok\n", role)
}
