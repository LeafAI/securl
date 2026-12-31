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

//export securl_call
func securl_call(in *C.char) *C.char { return C.CString(string(app.Call([]byte(C.GoString(in))))) }

//export securl_free
func securl_free(p *C.char) { C.free(unsafe.Pointer(p)) }

func main() {}
