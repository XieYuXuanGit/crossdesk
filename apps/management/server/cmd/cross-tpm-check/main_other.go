//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "cross-tpm-check requires Windows; no software TPM fallback is available.")
	os.Exit(1)
}
