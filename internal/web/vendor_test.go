package web_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

// The vendored library must be exactly the published release (npm openpgp@6.4.0, dist/openpgp.min.js).
func TestVendoredOpenPGPIsTheOfficialRelease(t *testing.T) {
	b, err := os.ReadFile("static/openpgp.min.js")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	const want = "422c635be12123da2c20fbd1bbdcae5d0e919da16918ebbcf9ea5c729d47d133"
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("openpgp.min.js sha256 = %s, want %s (npm openpgp@6.4.0). If you upgraded it on purpose, re-verify against the npm tarball and update this value, THIRD_PARTY_NOTICES.md and the SRI hash.", got, want)
	}
}
