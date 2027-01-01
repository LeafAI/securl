//go:build !linux && !darwin

package hidden

import "errors"

// echoOff is not there on this system: reading hides what is typed, a moment after the question.
func echoOff(int) error { return errors.New("not available") }
