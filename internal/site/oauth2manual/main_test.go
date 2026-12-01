package oauth2manual

import (
	"os"
	"testing"
)

// The provider of these tests is a server on this machine, over http: the one place the scheme is not https.
func TestMain(m *testing.M) {
	idpScheme = "http"
	os.Exit(m.Run())
}
