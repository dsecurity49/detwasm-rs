package main

import (
	"fmt"
	"os"
)

// Minimal TinyGo WASI 0.2 key-value node harness for detwasm-rs.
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
		_ = os.WriteFile("/kv.log", []byte("k1=42\n"), 0644)
		fmt.Println(`DETWASM_EVENT {"kind":"kv_op","client":0,"op":"put","key":1,"val":42,"invoke_ms":1,"return_ms":4}`)
	} else {
		fmt.Println(`DETWASM_EVENT {"kind":"kv_op","client":1,"op":"get","key":1,"val":42,"invoke_ms":6,"return_ms":9}`)
	}
	fmt.Printf("tinygo-wasip2 role=%s ok\n", role)
}
