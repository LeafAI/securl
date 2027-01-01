package setup

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
)

// findPackages lists the packages of securl that the user of a machine has there, the newest first. It changes nothing.
const findPackages = `find "$HOME" /tmp -xdev -maxdepth 4 -name '.?*' -prune -o -type f -user "$(id -u)" \( -name 'securl*.rpm' -o -name 'securl*.deb' \) -exec ls -1t {} + 2>/dev/null | head -n 20`

// Packages are the package files of securl on a machine.
func Packages(ctx context.Context, run Runner, host string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	b, err := run(ctx, host, findPackages, nil)
	if err != nil {
		return nil, err
	}
	var out []string
	for line := range strings.Lines(string(b)) {
		if p := strings.TrimRight(line, "\r\n"); validRemotePath(p) == nil && !slices.Contains(out, p) { // a home in /tmp is searched twice
			out = append(out, p)
		}
	}
	return out, nil
}

func validRemotePath(p string) error {
	if !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "~/") || strings.ContainsFunc(p, unicode.IsControl) {
		return errors.New("give the whole path of the package on that machine, for example ~/securl.rpm")
	}
	return nil
}

// remoteFile sets $f to a path of the machine.
func remoteFile(p string) string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		return `f="$HOME"/` + quote(rest)
	}
	return "f=" + quote(p)
}

// inspect says what a package on a machine is, and refuses one that is not securl for that machine.
func inspect(ctx context.Context, run Runner, t Target, p string) (version string, err error) {
	if err := validRemotePath(p); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	b, err := run(ctx, t.Host, remoteFile(p)+`
[ -f "$f" ] && [ -r "$f" ] || { echo missing; exit 0; }
case "$f" in
*.rpm) rpm -qp --nosignature --qf '%{NAME} %{ARCH} %{VERSION}\n' "$f" 2>/dev/null ;;
*.deb) dpkg-deb --show --showformat='${Package} ${Architecture} ${Version}\n' "$f" 2>/dev/null ;;
esac
true`, nil)
	if err != nil {
		return "", err
	}
	f := strings.Fields(string(b))
	switch {
	case len(f) == 1 && f[0] == "missing":
		return "", fmt.Errorf("%s has no file %s that you can read", t.Host, p)
	case len(f) != 3:
		return "", fmt.Errorf("%s cannot read %s as a package", t.Host, path.Base(p))
	case f[0] != "securl":
		return "", fmt.Errorf("%s is a package of %s, and not of securl", path.Base(p), f[0])
	}
	if arch := map[string]string{"x86_64": "amd64", "aarch64": "arm64"}[f[1]]; arch != t.Arch && f[1] != t.Arch {
		return "", fmt.Errorf("%s is for %s, and %s has %s", path.Base(p), f[1], t.Host, t.Arch)
	}
	return f[2], nil
}
