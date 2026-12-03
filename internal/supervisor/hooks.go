package supervisor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"transmission-windscribe/internal/logx"
)

const scriptKill = 10 * time.Second

func scriptDir(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return errors.New("symlink")
	}
	if !st.IsDir() {
		return errors.New("not a directory")
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid != 0 {
		return errors.New("not owned by root")
	}
	if st.Mode()&0o022 != 0 {
		return errors.New("writable by group or other")
	}
	return nil
}

func scriptFile(st os.FileInfo) error {
	if st.Mode()&os.ModeSymlink != 0 {
		return errors.New("symlink")
	}
	if !st.Mode().IsRegular() {
		return errors.New("not a file")
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid != 0 {
		return errors.New("not owned by root")
	}
	if st.Mode()&0o022 != 0 {
		return errors.New("writable by group or other")
	}
	return nil
}

func secretEnvName(k string) bool {
	lk := strings.ToLower(k)
	lk = strings.ReplaceAll(lk, "-", "")
	lk = strings.ReplaceAll(lk, "_", "")
	return strings.Contains(lk, "pass") || strings.Contains(lk, "secret") || strings.Contains(lk, "token") || strings.Contains(lk, "credential") || strings.Contains(lk, "privatekey") || strings.Contains(lk, "preshared") || strings.Contains(lk, "psk")
}

func childEnv(env []string) []string {
	var out []string
	for _, e := range env {
		k, _, ok := strings.Cut(e, "=")
		if !ok || secretEnvName(k) || k == "DBUS_SESSION_BUS_ADDRESS" {
			continue
		}
		out = append(out, e)
	}
	return out
}

// dropEnv removes named keys. glibc getenv returns the first match, so a later
// HOME=/windscribe does not override HOME=/root unless the first one is gone.
func dropEnv(env []string, keys ...string) []string {
	drop := map[string]bool{}
	for _, k := range keys {
		drop[k] = true
	}
	var out []string
	for _, e := range env {
		k, _, ok := strings.Cut(e, "=")
		if !ok || drop[k] {
			continue
		}
		out = append(out, e)
	}
	return out
}

func redactSecret(line, secret string) string {
	if len(secret) < 3 {
		return line
	}
	return strings.ReplaceAll(line, secret, "[redacted]")
}

func hookArgs(bind, location, ctxName string) []string {
	return []string{"", "", "", bind, location, ctxName}
}

// runScript runs one hook. A missing file is success. The reaper collects the child.
func runScript(r *Reaper, path string, args []string, redact func(string) string) error {
	st, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := scriptDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%s: %w", filepath.Dir(path), err)
	}
	if err := scriptFile(st); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	bin := path
	argv := args
	if st.Mode()&0o111 == 0 {
		bin = "/bin/sh"
		argv = append([]string{path}, args...)
	}
	p, err := startProc(r, procSpec{Path: bin, Args: argv, Env: childEnv(os.Environ())})
	if err != nil {
		return err
	}
	out, code, err := p.collect(scriptKill)
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if line == "" {
			continue
		}
		if redact != nil {
			line = redact(line)
		}
		logx.Child("script", line)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if code != 0 {
		return fmt.Errorf("%s: exit %d", filepath.Base(path), code)
	}
	return nil
}
