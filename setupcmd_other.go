//go:build !unix

package main

import (
	"fmt"
	"os"
)

func runSetup([]string) int {
	fmt.Fprintln(os.Stderr, "securl setup: this system cannot have the securl daemon yet")
	return 3
}
