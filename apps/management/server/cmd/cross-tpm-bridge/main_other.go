//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "TPM identity bridge requires a Windows LocalSystem service.")
	os.Exit(1)
}
