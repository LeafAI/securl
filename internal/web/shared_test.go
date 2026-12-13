package web_test

import (
	"strings"
	"testing"
)

func TestBrowserSharedAndIndependentChanges(t *testing.T) {
	for _, tc := range []struct{ mode, action, values string }{
		{"credential_replace", "JOIN", `{"login_action":"JOIN","login_name":"company-login"}`},
		{"credential_setup", "JOIN", `{"login_action":"JOIN","login_name":"company-login"}`},
		{"credential_setup", "SHARE", `{"login_action":"SHARE","login_name":"company-login","username":"alice","password":"shared-value"}`},
		{"daily_approval", "SHARE", `{"login_action":"SHARE","login_name":"company-login"}`},
		{"daily_approval", "JOIN", `{"login_action":"JOIN","login_name":"company-login"}`},
		{"shared_approval", "ROTATE", `{"login_action":"ROTATE","username":"alice","password":"shared-value"}`},
		{"shared_approval", "SET_TOTP", `{"login_action":"SET_TOTP","totp_secret":"GEZDGNBVGY3TQOJQ"}`},
		{"daily_approval", "CLEAR_TOTP", `{"login_action":"CLEAR_TOTP"}`},
	} {
		t.Run(tc.mode+"_"+tc.action, func(t *testing.T) {
			r := managedRig(t, tc.mode, nil)
			result, sub, err := r.drive(r.frag, "submit", tc.values, "")
			if err != nil || len(result.Errors) > 0 {
				t.Fatalf("browser failed: %v %v", err, result.Errors)
			}
			for _, value := range []string{"company-login", "shared-value", "GEZDGNBVGY3TQOJQ"} {
				if strings.Contains(result.RequestBody, value) {
					t.Fatal("unsealed value")
				}
			}
			f := sub.Fields
			if tc.mode == "credential_setup" {
				if f["remember"] != "yes" || f["login_action"] != tc.action {
					t.Fatal("missing enrollment consent")
				}
			} else if tc.mode == "credential_replace" {
				if f["login_action"] != tc.action {
					t.Fatal("wrong replacement choice")
				}
			} else if f["confirm"] != tc.action {
				t.Fatal("wrong choice")
			}
			if (tc.action == "JOIN" || tc.action == "SHARE") && f["login_name"] != "company-login" {
				t.Fatal("missing name")
			}
			if tc.action == "JOIN" && (f["username"] != "" || f["password"] != "") {
				t.Fatal("join included credentials")
			}
			if tc.action == "SET_TOTP" && (f["remember_totp"] != "yes" || f["totp_secret"] == "" || f["password"] != "") {
				t.Fatal("wrong seed consent")
			}
			if tc.action == "ROTATE" && (f["username"] != "alice" || f["password"] != "shared-value" || f["totp_secret"] != "") {
				t.Fatal("wrong login update")
			}
		})
	}
}
