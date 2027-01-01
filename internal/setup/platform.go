package setup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"time"

	"github.com/LeafAI/securl/internal/launchd"
)

var remoteDir = regexp.MustCompile(`^/tmp/securl-setup-[A-Za-z0-9]{6}$`)

// Window opens a terminal window on this computer that runs the script. The window stays open when the script has ended, so that the
// person can read what it said.
func Window(ctx context.Context, title, script string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("terminal windows are opened on macOS only for now")
	}
	dir, err := os.MkdirTemp("", "securl-window-")
	if err != nil {
		return err
	}
	file := filepath.Join(dir, "securl setup.command")
	text := "#!/bin/sh\nrm -rf " + quote(dir) + "\nclear\nprintf '%s\\n\\n' " + quote("securl setup: "+title) + "\n" + script
	if err := os.WriteFile(file, []byte(text), 0o700); err != nil {
		return err
	}
	if out, err := exec.CommandContext(ctx, "/usr/bin/open", "-a", "Terminal", file).CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

// RestartDaemon has the service of this user start the daemon anew, so that it reads the configuration that setup wrote.
func RestartDaemon(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemctl", "--user", "restart", "securl.service")
	if runtime.GOOS == "darwin" {
		cmd = exec.CommandContext(ctx, "/bin/launchctl", "kickstart", "-k", fmt.Sprintf("gui/%d/%s", os.Getuid(), launchd.Label))
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}
