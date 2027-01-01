//go:build unix

package setup

import "github.com/LeafAI/securl/internal/daemon"

// peerCheck lets in only the user who runs the app.
var peerCheck = daemon.CheckPeer
