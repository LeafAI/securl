//go:build darwin && !ios

package main

import "github.com/LeafAI/securl/internal/setup"

// Only a desktop sets machines up. Phones do without this code.
func init() {
	s := setup.Desktop()
	extra = func(in []byte) ([]byte, bool) {
		if !setup.Handles(in) {
			return nil, false
		}
		return s.Call(in), true
	}
}
