package config

import (
	"os"
	"strconv"
	"testing"
)

func TestApproverSettings(t *testing.T) {
	for _, c := range []struct {
		a  Approver
		ok bool
	}{{Approver{}, true}, {Approver{Address: "10.0.0.5:22", User: "securl-phone"}, true}, {Approver{Address: "[fd00::1]:22", User: "securl-phone", Dir: "/run/x"}, true},
		{Approver{Address: "10.0.0.5:22"}, false}, {Approver{Address: "10.0.0.5:22", User: "root"}, false}, {Approver{User: "securl-phone"}, false},
		{Approver{Address: "10.0.0.5", User: "securl-phone"}, false}, {Approver{Address: ":22", User: "securl-phone"}, false}, {Approver{Address: "10.0.0.5:0", User: "securl-phone"}, false},
		{Approver{Address: "10.0.0.5:22", User: "securl-phone", Dir: "x"}, false}, {Approver{Address: "10.0.0.5:22", User: "securl-phone", Dir: `/a" b`}, false}} {
		if err := c.a.Validate(); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.a, err)
		}
	}
	c := parse(t, t.TempDir(), "approver: {address: \"10.0.0.5:22\", user: securl-phone}\n")
	if c.Approver.Key == "" || c.Approver.Dir != "/tmp/securl-approver-"+strconv.Itoa(os.Getuid()) {
		t.Errorf("%+v", c.Approver)
	}
	if parse(t, t.TempDir(), "").Approver.On() {
		t.Error("on by itself")
	}
}
