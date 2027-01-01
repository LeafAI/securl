package setup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Hosts are the names that somebody gave their machines in an ssh configuration, with the files it includes. Patterns are left out.
func Hosts(path string) []string {
	var out []string
	seen := map[string]bool{}
	var read func(path string, depth int)
	read = func(path string, depth int) {
		b, err := os.ReadFile(path)
		if err != nil || depth > 8 || seen[path] {
			return
		}
		seen[path] = true
		for line := range strings.Lines(string(b)) {
			f := strings.Fields(keyEquals.ReplaceAllString(line, "$1 "))
			if len(f) < 2 || strings.HasPrefix(f[0], "#") {
				continue
			}
			switch strings.ToLower(f[0]) {
			case "host":
				for _, h := range f[1:] {
					if ValidHost(h) == nil && !slices.Contains(out, h) {
						out = append(out, h)
					}
				}
			case "include":
				for _, p := range f[1:] {
					p = strings.Trim(p, `"`)
					if rest, ok := strings.CutPrefix(p, "~/"); ok {
						home, _ := os.UserHomeDir()
						p = filepath.Join(home, rest)
					} else if !filepath.IsAbs(p) {
						p = filepath.Join(filepath.Dir(path), p)
					}
					files, _ := filepath.Glob(p)
					for _, x := range files {
						read(x, depth+1)
					}
				}
			}
		}
	}
	read(path, 0)
	return out
}

var keyEquals = regexp.MustCompile(`^(\s*\w+)\s*=`)

var hostName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,200}$`)

// ValidHost refuses what ssh or a shell would read as something else than a name.
func ValidHost(h string) error {
	if !hostName.MatchString(h) {
		return fmt.Errorf("%q is not the name of a machine", h)
	}
	return nil
}

// Target is a machine as it was found.
type Target struct {
	Host      string `json:"host"` // "" is this computer
	OS        string `json:"os"`   // linux, darwin
	Arch      string `json:"arch"` // amd64, arm64
	Installed string `json:"installed,omitempty"`
	Package   string `json:"package,omitempty"` // rpm or deb, when securl came from one
	Systemd   bool   `json:"systemd"`
	Linger    bool   `json:"linger"` // the services of the user go on after logout
}

// probe says everything in one go. It changes nothing.
const probe = `echo "os=$(uname -s)"; echo "arch=$(uname -m)"
p=$(command -v securl 2>/dev/null || ls "$HOME/.local/bin/securl" 2>/dev/null)
[ -n "$p" ] && echo "installed=$("$p" version 2>/dev/null | head -n 1)"
if [ -e /usr/bin/securl ]; then rpm -qf /usr/bin/securl >/dev/null 2>&1 && echo package=rpm; dpkg -S /usr/bin/securl >/dev/null 2>&1 && echo package=deb; fi
[ -d /run/systemd/system ] && systemctl --user show-environment >/dev/null 2>&1 && echo systemd=yes
[ "$(loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null)" = yes ] && echo linger=yes
true`

// Runner runs a script on a machine with input, and returns its output. A test has its own.
type Runner func(ctx context.Context, host, script string, input []byte) ([]byte, error)

// ErrNeedsTerminal is a machine that ssh cannot reach without asking the person something: a password, or whether its key is right.
var ErrNeedsTerminal = errors.New("ssh has to ask you something first: connect to it once in a terminal")

// SSH is the real Runner. It uses the person's own ssh settings and asks nothing.
func SSH(ctx context.Context, host, script string, input []byte) ([]byte, error) {
	if err := ValidHost(host); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-T", "--", host, "sh -c "+quote(script))
	cmd.Stdin = bytes.NewReader(input)
	var out, trouble bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &trouble
	err := cmd.Run()
	if err == nil {
		return out.Bytes(), nil
	}
	said := strings.TrimSpace(trouble.String())
	if strings.Contains(said, "Permission denied") || strings.Contains(said, "Host key verification failed") {
		return nil, fmt.Errorf("%s: %w", host, ErrNeedsTerminal)
	}
	if i := strings.LastIndexByte(said, '\n'); i >= 0 {
		said = said[i+1:]
	}
	return nil, fmt.Errorf("%s: %s (%w)", host, said, err)
}

// quote makes one word of a POSIX shell.
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Probe looks at a machine and changes nothing.
func Probe(ctx context.Context, run Runner, host string) (Target, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	b, err := run(ctx, host, probe, nil)
	if err != nil {
		return Target{}, err
	}
	t := Target{Host: host}
	for line := range strings.Lines(string(b)) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "os":
			t.OS = strings.ToLower(v)
		case "arch":
			t.Arch = map[string]string{"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[v]
		case "installed":
			t.Installed = v
		case "package":
			t.Package = v
		case "systemd":
			t.Systemd = true
		case "linger":
			t.Linger = true
		}
	}
	if t.OS == "" {
		return t, fmt.Errorf("%s did not say what it is", host)
	}
	return t, nil
}

// Plan says, in words for the person, what installing will do to a machine. pkg is a package file that the person chose for it, or "".
// An error is a machine that setup cannot do.
func (t Target) Plan(pkg string) ([]string, error) {
	switch {
	case t.OS != "linux":
		return nil, fmt.Errorf("%s runs %s: over ssh, setup can only do Linux", t.Host, t.OS)
	case t.Arch == "":
		return nil, fmt.Errorf("%s has a processor that securl is not built for", t.Host)
	case !t.Systemd:
		return nil, fmt.Errorf("%s has no systemd for users, which has to start the daemon", t.Host)
	case pkg != "" && strings.TrimPrefix(filepath.Ext(pkg), ".") != "rpm" && filepath.Ext(pkg) != ".deb":
		return nil, fmt.Errorf("%s is no .rpm or .deb package", filepath.Base(pkg))
	case t.Package != "" && pkg == "":
		return nil, fmt.Errorf("%s has securl from a %s package: choose a newer %s file for it", t.Host, t.Package, t.Package)
	case t.Package != "" && filepath.Ext(pkg) != "."+t.Package:
		return nil, fmt.Errorf("%s has securl from a %s package, and %s is another kind", t.Host, t.Package, filepath.Base(pkg))
	}
	if pkg != "" {
		return []string{"install " + filepath.Base(pkg) + " with sudo, which asks you in the terminal window",
			"restart securl, which locks its vault until you have typed the passphrase"}, nil
	}
	p := []string{"put securl in ~/.local/bin", "make a service of your user, in ~/.config/systemd/user, and start it"}
	if t.Installed != "" {
		p[0] = "replace " + t.Installed + " in ~/.local/bin"
		p = append(p, "restart securl, which locks its vault until you have typed the passphrase")
	}
	if !t.Linger {
		p = append(p, "turn on that your services go on after you log out (loginctl enable-linger)")
	}
	return p, nil
}

const unit = `[Unit]
Description=securl secure daemon
ConditionUser=!root

[Service]
ExecStart=%h/.local/bin/securl daemon
Restart=on-failure
RestartSec=5s
UMask=0077
NoNewPrivileges=yes

[Install]
WantedBy=default.target
`

// Install puts a securl binary for this machine in place and makes its service. It does not start it: joining does.
func Install(ctx context.Context, run Runner, t Target, binary []byte) error {
	if _, err := t.Plan(""); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	// The new binary has to run before it takes the place of the old one.
	if _, err := run(ctx, t.Host, `set -e; umask 077; mkdir -p "$HOME/.local/bin"; n="$HOME/.local/bin/.securl.new"; cat > "$n"; chmod 755 "$n"
"$n" version >/dev/null || { rm -f "$n"; echo "the program does not run here" >&2; exit 1; }
mv -f "$n" "$HOME/.local/bin/securl"`, binary); err != nil {
		return fmt.Errorf("copying securl: %w", err)
	}
	if _, err := run(ctx, t.Host, `set -e; d="$HOME/.config/systemd/user"; mkdir -p "$d"; cat > "$d/securl.service"
systemctl --user daemon-reload; systemctl --user enable securl.service 2>/dev/null; loginctl enable-linger 2>/dev/null || true`, []byte(unit)); err != nil {
		return fmt.Errorf("making the service: %w", err)
	}
	return nil
}
