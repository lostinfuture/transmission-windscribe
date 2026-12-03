package supervisor

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"transmission-windscribe/internal/logx"
	"transmission-windscribe/internal/nofollow"
	"transmission-windscribe/internal/transmission"
)

const transKill = 10 * time.Second

var errStay = errors.New("stay")

func (s *Sup) startTM() error {
	if err := runScript(s.reaper, "/scripts/transmission-pre-start.sh", s.hook("up"), s.redact); err != nil {
		logx.Error("supervisor", "pre-start script failed", "error", err.Error())
		return errStay
	}
	user, err := readUserSettings(filepath.Join(s.cfg.Home, "settings.json"))
	if err != nil {
		return err
	}
	s.user = user
	merged, err := transmission.Merge(s.dump, s.user, os.Environ(), transmission.Options{
		AllowUPnP:    s.cfg.AllowUPnP,
		AllowScripts: s.cfg.AllowScripts,
		RPCUser:      s.cfg.RPCUser,
		RPCPassword:  s.cfg.RPCPassword,
		TunIPv4:      s.bind4,
	})
	if err != nil {
		return err
	}
	if s.cfg.IPv6 && s.bind6 != "" {
		merged["bind_address_ipv6"] = s.bind6
	}
	peer := transmission.Int(merged, "peer_port", 51413)
	if peer == s.cfg.RPCPort {
		return fmt.Errorf("peer port %d equals TRANSMISSION_RPC_PORT", peer)
	}
	s.peerPort = peer
	if err := writeSettings(filepath.Join(s.cfg.Home, "settings.json"), merged, s.cfg.PUID, s.cfg.PGID); err != nil {
		return err
	}
	args := []string{
		"--foreground",
		"--config-dir", s.cfg.Home,
		"--bind-address-ipv4", s.bind4,
		"--rpc-bind-address", "0.0.0.0",
		"--port", strconv.Itoa(s.cfg.RPCPort),
		"--peerport", strconv.Itoa(s.peerPort),
		"--no-lpd",
	}
	if s.cfg.IPv6 && s.bind6 != "" {
		args = append(args, "--bind-address-ipv6", s.bind6)
	}
	if !s.cfg.AllowUPnP {
		args = append(args, "--no-portmap")
	}
	if !s.cfg.LogStdout {
		args = append(args, "--logfile", filepath.Join(s.cfg.Home, "transmission.log"))
	}
	spec := procSpec{Env: s.tmEnv(), LogAs: "transmission"}
	if s.cfg.PUID == 0 {
		bin, err := exec.LookPath("transmission-daemon")
		if err != nil {
			return err
		}
		spec.Path = bin
		spec.Args = args
	} else {
		self, err := os.Executable()
		if err != nil {
			return err
		}
		spec.Path = self
		spec.Args = append([]string{"drop-exec", "--uid", strconv.Itoa(s.cfg.PUID), "--gid", strconv.Itoa(s.cfg.PGID), "--nofile", strconv.Itoa(s.cfg.OpenFiles), "--", "transmission-daemon"}, args...)
	}
	p, err := startProc(s.reaper, spec)
	if err != nil {
		return err
	}
	s.tm = p
	s.watch("transmission", p)
	logx.Info("transmission", "transmission started", "pid", strconv.Itoa(p.Pid), "bind", s.bind4)
	// The previous process's success must not make this process's first
	// check a single attempt. It has not listened yet.
	s.loopOK = false
	if err := s.loopback(); err != nil {
		return err
	}
	if err := runScript(s.reaper, "/scripts/transmission-post-start.sh", s.hook("up"), s.redact); err != nil {
		logx.Warn("supervisor", "post-start script failed", "error", err.Error())
	}
	return nil
}

func (s *Sup) stopTM(grace time.Duration) {
	p := s.tm
	if p == nil {
		return
	}
	s.tm = nil
	if grace <= 0 {
		_ = p.Kill()
		<-p.finished
		return
	}
	_ = p.Signal(syscall.SIGTERM)
	select {
	case <-p.finished:
	case <-time.After(grace):
		_ = p.Kill()
		<-p.finished
	}
}

func (s *Sup) reassert() {
	if s.tm == nil {
		return
	}
	if !s.reassertAt.IsZero() && time.Since(s.reassertAt) < 30*time.Second {
		return
	}
	s.reassertAt = time.Now()
	merged, err := transmission.Merge(s.dump, s.user, os.Environ(), transmission.Options{
		AllowUPnP: s.cfg.AllowUPnP, AllowScripts: s.cfg.AllowScripts,
		RPCUser: s.cfg.RPCUser, RPCPassword: s.cfg.RPCPassword, TunIPv4: s.bind4,
	})
	if err != nil {
		return
	}
	auth, _ := merged["rpc_authentication_required"].(bool)
	pass, _ := merged["rpc_password"].(string)
	if !rpcAuthUsable(auth, pass, s.cfg.RPCPassword) {
		if !s.reassertWarn {
			s.reassertWarn = true
			logx.Warn("supervisor", "RPC authentication is required and TRANSMISSION_RPC_PASSWORD is unset; a hashed settings password cannot be sent")
		}
		return
	}
	c := &transmission.Client{
		URL:      "http://127.0.0.1:" + strconv.Itoa(s.cfg.RPCPort) + "/transmission/rpc",
		User:     s.cfg.RPCUser,
		Password: s.cfg.RPCPassword,
	}
	got, err := c.SessionGet()
	if err != nil {
		logx.Warn("supervisor", "session_get failed", "error", err.Error())
		return
	}
	if !s.cfg.AllowUPnP {
		if b, ok := got["port_forwarding_enabled"].(bool); ok && b {
			s.warnOnce("port_forwarding_enabled")
			if err := c.SetPortForwardingEnabled(false); err != nil {
				logx.Warn("supervisor", "session_set failed", "error", err.Error())
			}
		}
	}
	if !s.cfg.AllowScripts {
		hit := false
		for _, key := range []string{"script_torrent_done_enabled", "script_torrent_done_seeding_enabled", "script_torrent_added_enabled"} {
			if b, ok := got[key].(bool); ok && b {
				s.warnOnce(key)
				hit = true
			}
		}
		if hit {
			if err := c.SetScriptsDisabled(); err != nil {
				logx.Warn("supervisor", "session_set failed", "error", err.Error())
			}
		}
	}
}

func rpcAuthUsable(auth bool, filePass, envPass string) bool {
	if !auth {
		return true
	}
	if envPass != "" {
		return true
	}
	if strings.HasPrefix(strings.TrimSpace(filePass), "{") {
		return false
	}
	return false
}

func (s *Sup) warnOnce(key string) {
	if s.reasserted == nil {
		s.reasserted = map[string]time.Time{}
	}
	if !s.reasserted[key].IsZero() && time.Since(s.reasserted[key]) <= time.Minute {
		return
	}
	s.reasserted[key] = time.Now()
	if key == "port_forwarding_enabled" {
		logx.Warn("supervisor", "turning port forwarding back off", "key", key)
		return
	}
	logx.Warn("supervisor", "turning torrent script back off", "key", key)
}

func (s *Sup) tmEnv() []string {
	env := childEnv(os.Environ())
	if s.cfg.WebHome != "" {
		env = append(env, "TRANSMISSION_WEB_HOME="+s.cfg.WebHome)
	}
	return env
}

func readUserSettings(path string) (map[string]any, error) {
	b, err := nofollow.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]any{}, nil
		}
		if errors.Is(err, nofollow.ErrSymlink) {
			logx.Warn("supervisor", "settings.json is a symlink; starting from defaults")
			return map[string]any{}, nil
		}
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil || m == nil {
		bad := path + ".bad"
		_ = os.Rename(path, bad)
		logx.Warn("supervisor", "settings.json is not a JSON object; starting from defaults", "saved", bad)
		return map[string]any{}, nil
	}
	return m, nil
}

func writeSettings(path string, m map[string]any, uid, gid int) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := nofollow.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".settings-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chown(uid, gid); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}
