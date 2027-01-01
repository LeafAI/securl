// Command golib is the library that the Flutter app loads: package approverapp behind two C functions.
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"unsafe"

	"github.com/LeafAI/securl/internal/approverapp"
)

var app approverapp.App

// extra answers what only some platforms can do.
var extra func(in []byte) (out []byte, ok bool)

//export securl_call
func securl_call(in *C.char) *C.char {
	b := []byte(C.GoString(in))
	if extra != nil {
		if out, ok := extra(b); ok {
			return C.CString(string(out))
		}
	}
	return C.CString(string(app.Call(b)))
}

//export securl_free
func securl_free(p *C.char) { C.free(unsafe.Pointer(p)) }

func main() {}
