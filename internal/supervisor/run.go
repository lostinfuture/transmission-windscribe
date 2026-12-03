package supervisor

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"transmission-windscribe/internal/logx"
	"transmission-windscribe/internal/nofollow"
	"transmission-windscribe/internal/transmission"
	"transmission-windscribe/internal/windscribe"
)

const (
	phaseBoot    = "boot"
	phaseLogin   = "login"
	phaseDown    = "down"
	phaseRecover = "recover"
	phaseUp      = "up"
)

type exitNote struct {
	role string
	pid  int
	code int
}

// Sup is PID 1.
type Sup struct {
	cfg    Config
	cred   *syscall.Credential
	gid    uint32
	reaper *Reaper
	hold   *cliHold
	calls  chan pageCall
	busy   busyFlag
	cur    view
	exits  chan exitNote
	token  string
	fatal  error

	dbus, helper, engine, tm, login *Proc
	helperSock                      string

	stop     chan struct{}
	stopOnce sync.Once

	resolvBefore  []string
	gw, extif     string
	gw6, extif6   string
	prev4, prev6  map[string]bool
	location      string
	protocol      string
	argvPort      int
	gatePort      int
	static        bool
	useLast       bool
	firewall      bool
	bind4, bind6  string
	exitIP        string
	connectState  string
	firewallState string
	loginState    string
	protoName     string
	protoPort     int
	phase         string
	flash         string
	pass          string
	captcha       bool
	mfaUntil      time.Time
	viewMu        sync.Mutex
	locations     []windscribe.Location
	list          string
	loopOK        bool
	warnedLogin   bool
	reassertAt    time.Time
	reassertWarn  bool
	reasserted    map[string]time.Time
	dump, user    map[string]any
	peerPort      int
	operator      bool
	httpSrv       *http.Server
	pageReady     busyFlag
	egress        *egressTracker
	// recoverUntil is when a paused tunnel stops waiting for Windscribe
	// and the supervisor connects again. Zero means force on the next poll.
	recoverUntil time.Time
}

// Run is the container entrypoint.
func Run(cfg Config) error {
	if _, err := os.Stat(cfg.CLI); err != nil {
		return fmt.Errorf("%s: %w", cfg.CLI, err)
	}
	dump, err := transmission.DumpSettings("transmission-daemon")
	if err != nil {
		return err
	}
	s, err := newSup(cfg, dump)
	if err != nil {
		return err
	}
	defer s.reaper.Stop()
	return s.loop()
}

func newSup(cfg Config, dump map[string]any) (*Sup, error) {
	g, err := user.LookupGroup("windscribe")
	if err != nil {
		return nil, fmt.Errorf("windscribe group: %w", err)
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil || gid <= 0 {
		return nil, fmt.Errorf("windscribe gid %q", g.Gid)
	}
	cred, err := vpnCredential(uint32(gid))
	if err != nil {
		return nil, err
	}
	if cfg.DBus, err = look(cfg.DBus); err != nil {
		return nil, err
	}
	if cfg.IP, err = look(cfg.IP); err != nil {
		return nil, err
	}
	token, err := newToken()
	if err != nil {
		return nil, err
	}
	s := &Sup{
		cfg: cfg, cred: cred, gid: uint32(gid), reaper: NewReaper(),
		hold:  &cliHold{path: filepath.Join(cfg.RunDir, "cli.lock")},
		calls: make(chan pageCall), exits: make(chan exitNote, 32),
		token: token, dump: dump, phase: phaseBoot, stop: make(chan struct{}),
		firewall: cfg.Firewall, protocol: cfg.Protocol, location: cfg.Location, argvPort: cfg.Port,
		prev4: map[string]bool{}, prev6: map[string]bool{},
		egress: newEgressTracker(filepath.Join(cfg.RunDir, "egress.json")),
	}
	s.gatePort = cfg.ExpectedPort()
	ps, err := newPageServer(token, s.calls, s.busy.get, s.getView)
	if err != nil {
		s.reaper.Stop()
		return nil, err
	}
	ps.ready = s.pageReady.get
	s.httpSrv = &http.Server{Handler: ps, ReadHeaderTimeout: 10 * time.Second}
	return s, nil
}

func look(p string) (string, error) {
	if strings.Contains(p, "/") {
		return p, nil
	}
	return exec.LookPath(p)
}

func (s *Sup) requestStop() {
	s.stopOnce.Do(func() { close(s.stop) })
}

func (s *Sup) stopped() error {
	select {
	case <-s.stop:
		return errStopped
	default:
		return nil
	}
}

func (s *Sup) sleep(d time.Duration) error {
	if err := s.stopped(); err != nil {
		return err
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-s.stop:
		return errStopped
	case <-t.C:
		return nil
	}
}

func (s *Sup) loop() error {
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sig)
	go func() {
		select {
		case <-sig:
			s.requestStop()
		case <-s.stop:
		}
	}()
	if err := s.boot(); err != nil {
		if errors.Is(err, errStopped) {
			return s.shutdown()
		}
		return s.fail(err)
	}
	s.phase = phaseLogin
	s.pageReady.set(true)
	poll := time.NewTimer(200 * time.Millisecond)
	defer poll.Stop()
	var mfa <-chan time.Time
	for {
		if s.fatal != nil {
			if errors.Is(s.fatal, errStopped) {
				return s.shutdown()
			}
			return s.fail(s.fatal)
		}
		select {
		case <-s.stop:
			return s.shutdown()
		case call := <-s.calls:
			s.dispatch(call)
			if s.stopped() != nil {
				return s.shutdown()
			}
			if !s.mfaUntil.IsZero() {
				mfa = time.After(time.Until(s.mfaUntil))
			} else {
				mfa = nil
			}
		case n := <-s.exits:
			if err := s.onExit(n); err != nil {
				if errors.Is(err, errStopped) {
					return s.shutdown()
				}
				return s.fail(err)
			}
		case <-mfa:
			s.expireMFA()
			mfa = nil
		case <-poll.C:
			if err := s.poll(); err != nil {
				if errors.Is(err, errStopped) {
					return s.shutdown()
				}
				return s.fail(err)
			}
			poll.Reset(s.cfg.StatusInterval)
		}
	}
}

func (s *Sup) boot() error {
	if s.cfg.RootWarned {
		logx.Warn("supervisor", "PUID 0 runs Transmission as root")
	}
	if s.cfg.AllowUPnP {
		logx.Warn("supervisor", "ALLOW_UPNP is on; Transmission may map its peer port on the LAN")
	}
	if !s.cfg.AllowLAN {
		logx.Warn("supervisor", "WS_ALLOW_LAN=false; LAN clients will not reach the UI")
	}
	if err := s.prepareDirs(); err != nil {
		return err
	}
	path := filepath.Join(s.cfg.HomeVPN, "wrapper.json")
	loc, proto, port, static, warn := ResolveChoice(s.cfg, path)
	if warn != nil {
		logx.Warn("supervisor", "wrapper.json is invalid; using the environment", "error", warn.Error())
	}
	s.location, s.protocol, s.argvPort, s.static = loc, proto, port, static
	s.useLast = loc == ""
	s.gatePort = s.argvPort
	if s.gatePort == 0 {
		s.gatePort = 443
	}
	s.firewall = s.cfg.Firewall
	if err := s.writeConf(); err != nil {
		return err
	}
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		s.resolvBefore = Nameservers(string(b))
	}
	ln, err := net.Listen("tcp", s.cfg.Wrapper)
	if err != nil {
		return err
	}
	go s.httpSrv.Serve(ln)
	if err := s.startBus(); err != nil {
		return err
	}
	if err := s.startStack(); err != nil {
		return err
	}
	s.snapshotNet()
	_, _, _ = s.call(10*time.Second, "preferences", "reload")
	return nil
}

func (s *Sup) prepareDirs() error {
	if err := ensureVPNHome(s.cfg.HomeVPN); err != nil {
		return err
	}
	for _, d := range []string{s.cfg.Home, "/data/completed", "/data/incomplete", "/data/watch", s.cfg.RunDir} {
		if err := nofollow.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	runtime := filepath.Join(s.cfg.RunDir, "runtime")
	if err := nofollow.MkdirAll(runtime, 0o700); err != nil {
		return err
	}
	if err := os.Lchown(runtime, 61000, 61000); err != nil {
		return err
	}
	if err := os.Lchown(s.cfg.RunDir, 61000, 61000); err != nil {
		return err
	}
	lock := filepath.Join(s.cfg.RunDir, "cli.lock")
	fd, err := syscall.Open(lock, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o660)
	if err != nil {
		if err == syscall.ELOOP {
			return errors.New("cli.lock is a symlink")
		}
		return err
	}
	if err := syscall.Fchown(fd, 61000, 61000); err != nil {
		_ = syscall.Close(fd)
		return err
	}
	_ = syscall.Close(fd)
	if err := chownTree(s.cfg.Home, s.cfg.PUID, s.cfg.PGID); err != nil {
		return err
	}
	if s.cfg.ApplyPerms {
		if err := chownTree("/data", s.cfg.PUID, s.cfg.PGID); err != nil {
			return err
		}
	}
	return nil
}

func ensureVPNHome(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		if err := os.MkdirAll(path, 0o700); err != nil {
			return err
		}
		return os.Lchown(path, 61000, 61000)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return errors.New("/windscribe is a symlink")
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return err
	}
	return os.Lchown(path, 61000, 61000)
}

func chownTree(root string, uid, gid int) error {
	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		return os.Lchown(path, uid, gid)
	})
}

func (s *Sup) writeConf() error {
	path := filepath.Join(s.cfg.HomeVPN, ".config", "Windscribe", "windscribe_cli.conf")
	if err := windscribe.Write(path, windscribe.Conf{
		AllowLAN: s.cfg.AllowLAN, Protocol: s.protocol, Port: s.argvPort, Firewall: s.firewall, IPv6: s.cfg.IPv6,
	}, 61000, 61000); err != nil {
		return err
	}
	if err := os.Lchown(filepath.Dir(filepath.Dir(path)), 61000, 61000); err != nil {
		return err
	}
	if err := os.Lchown(filepath.Dir(path), 61000, 61000); err != nil {
		return err
	}
	return os.Lchown(path, 61000, 61000)
}

func (s *Sup) startBus() error {
	p, err := startProc(s.reaper, procSpec{
		Path: s.cfg.DBus,
		Args: []string{"--session", "--nofork", "--nopidfile", "--address=unix:path=" + filepath.Join(s.cfg.RunDir, "bus")},
		Env:  s.vpnEnv(),
		Cred: s.cred,
	})
	if err != nil {
		return err
	}
	s.dbus = p
	s.watch("dbus", p)
	deadline := time.Now().Add(5 * time.Second)
	bus := filepath.Join(s.cfg.RunDir, "bus")
	for time.Now().Before(deadline) {
		if err := s.stopped(); err != nil {
			return err
		}
		if _, err := os.Stat(bus); err == nil {
			b, rerr := os.ReadFile("/proc/net/unix")
			if rerr == nil {
				if _, ok := UnixPaths(string(b))[bus]; ok {
					return nil
				}
			}
		}
		select {
		case <-s.stop:
			return errStopped
		case <-p.finished:
			return errors.New("session bus socket missing")
		case <-time.After(50 * time.Millisecond):
		}
	}
	return errors.New("session bus socket missing")
}

func (s *Sup) startStack() error {
	var last error
	for attempt := 1; attempt <= 3; attempt++ {
		if err := s.stopped(); err != nil {
			return err
		}
		if s.helper != nil {
			s.stopProc(s.helper, time.Second)
			s.helper = nil
		}
		if s.engine != nil {
			s.stopProc(s.engine, time.Second)
			s.engine = nil
		}
		if attempt > 1 {
			if err := s.sleep(2 * time.Second); err != nil {
				return err
			}
		}
		if err := s.startOnce(); err != nil {
			if errors.Is(err, errStopped) {
				return err
			}
			last = err
			logx.Warn("supervisor", "helper socket attempt failed", "error", err.Error(), "attempt", strconv.Itoa(attempt))
			continue
		}
		return nil
	}
	if last == nil {
		last = errors.New("helper did not become ready")
	}
	return last
}

func (s *Sup) startOnce() error {
	b, err := os.ReadFile("/proc/net/unix")
	if err != nil {
		return err
	}
	before := UnixPaths(string(b))
	p, err := startProc(s.reaper, procSpec{
		Path: s.cfg.Helper, Env: s.helperEnv(), LogAs: "helper",
	})
	if err != nil {
		return err
	}
	s.helper = p
	s.watch("helper", p)
	deadline := time.Now().Add(15 * time.Second)
	var last []string
	for time.Now().Before(deadline) {
		select {
		case <-s.stop:
			return errStopped
		case <-p.finished:
			return fmt.Errorf("helper exited %d", p.code)
		default:
		}
		nowb, err := os.ReadFile("/proc/net/unix")
		if err != nil {
			if err := s.sleep(100 * time.Millisecond); err != nil {
				return err
			}
			continue
		}
		added := NewUnix(before, UnixPaths(string(nowb)))
		last = added
		if len(added) == 1 {
			if err := socketOwned(added[0], s.gid); err != nil {
				if err := s.sleep(100 * time.Millisecond); err != nil {
					return err
				}
				continue
			}
			s.helperSock = added[0]
			logx.Info("helper", "helper started", "helper_socket", s.helperSock, "pid", strconv.Itoa(p.Pid))
			return s.startEngine()
		}
		if err := s.sleep(100 * time.Millisecond); err != nil {
			return err
		}
	}
	return fmt.Errorf("helper socket missing: %s", strings.Join(last, ","))
}

func socketOwned(path string, gid uint32) error {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFSOCK {
		return fmt.Errorf("%s is not a socket", path)
	}
	if st.Uid != 0 || uint32(st.Gid) != gid {
		return fmt.Errorf("%s owner %d:%d", path, st.Uid, st.Gid)
	}
	return nil
}

func (s *Sup) startEngine() error {
	p, err := startProc(s.reaper, procSpec{
		Path: s.cfg.Engine, Env: s.vpnEnv(), Cred: s.cred, LogAs: "engine",
	})
	if err != nil {
		return err
	}
	s.engine = p
	s.watch("engine", p)
	logx.Info("engine", "engine started", "pid", strconv.Itoa(p.Pid))
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-s.stop:
			return errStopped
		case <-p.finished:
			return fmt.Errorf("engine exited %d", p.code)
		default:
		}
		out, _, err := s.call(10*time.Second, "status")
		if errors.Is(err, errStopped) {
			return err
		}
		text := out
		if strings.Contains(text, "Could not start application") {
			if err := s.sleep(time.Second); err != nil {
				return err
			}
			continue
		}
		st, perr := windscribe.ParseStatus(text)
		if err == nil && perr == nil && st.Login != "" {
			s.loginState = st.Login
			return nil
		}
		if err := s.sleep(time.Second); err != nil {
			return err
		}
	}
	return errors.New("engine did not become ready")
}

func (s *Sup) poll() error {
	if s.login != nil || s.operator || s.phase == phaseBoot {
		s.writeStatus()
		return nil
	}
	switch s.phase {
	case phaseLogin:
		st, _, err := s.status(10 * time.Second)
		if errors.Is(err, errFlock) || errors.Is(err, errDeadline) {
			return nil
		}
		if err != nil {
			return nil
		}
		s.loginState = st.Login
		s.connectState = st.ConnectState
		s.firewallState = st.Firewall
		if st.Login == "Logged in" {
			if err := s.startupConnect(); err != nil {
				if errors.Is(err, errStopped) {
					return err
				}
				// The attempt already used ConnectTimeout. Poll again and connect.
				s.beginRecover(err, 0)
				return nil
			}
			return nil
		}
		s.warnLogin()
		s.writeStatus()
		s.setView(s.view())
		return nil
	case phaseDown:
		st, _, err := s.status(10 * time.Second)
		if errors.Is(err, errStopped) {
			return err
		}
		if err != nil {
			if s.tm != nil {
				s.stopTM(0)
			}
			return nil
		}
		s.noteStatus(st)
		if st.Login != "Logged in" {
			s.sessionLost()
		}
		s.writeStatus()
		return nil
	case phaseRecover:
		return s.pollRecover()
	case phaseUp:
		st, _, err := s.status(10 * time.Second)
		if errors.Is(err, errStopped) {
			return err
		}
		if errors.Is(err, errFlock) || errors.Is(err, errDeadline) {
			logx.Error("supervisor", "status deadline")
			return err
		}
		if err != nil {
			s.beginRecover(err, s.cfg.ConnectTimeout)
			return nil
		}
		if st.Login != "Logged in" {
			s.sessionLost()
			return nil
		}
		if err := s.gate(st); err != nil {
			s.beginRecover(err, s.cfg.ConnectTimeout)
			return nil
		}
		s.noteStatus(st)
		if s.tm == nil {
			if err := s.startTM(); err != nil {
				if errors.Is(err, errStopped) {
					return err
				}
				if !errors.Is(err, errStay) {
					logx.Warn("supervisor", "transmission did not start", "error", err.Error())
				}
			}
			s.writeStatus()
			s.setView(s.view())
			return nil
		}
		if err := s.loopback(); err != nil {
			if errors.Is(err, errStopped) {
				return err
			}
			s.beginRecover(err, 0)
			return nil
		}
		s.reassert()
		s.writeStatus()
		return nil
	default:
		return nil
	}
}

// beginRecover stops Transmission and waits for the tunnel. wait is how long
// Windscribe may reconnect on its own before the supervisor connects again.
// A second call while already recovering does not move the deadline.
func (s *Sup) beginRecover(reason error, wait time.Duration) {
	if reason == nil {
		reason = errors.New("tunnel lost")
	}
	if s.phase != phaseRecover {
		logx.Warn("supervisor", "pausing transmission", "error", reason.Error())
		s.recoverUntil = time.Now().Add(wait)
		s.flash = "Transmission is paused until the tunnel reconnects."
	}
	s.loopOK = false
	s.phase = phaseRecover
	if s.tm != nil {
		s.stopTM(transKill)
	}
	s.writeStatus()
	s.setView(s.view())
}

func (s *Sup) pollRecover() error {
	if s.tm != nil {
		s.stopTM(transKill)
	}
	if err := s.ensureStack(); err != nil {
		if errors.Is(err, errStopped) {
			return err
		}
		logx.Warn("supervisor", "vpn stack restart failed", "error", err.Error())
		s.recoverUntil = time.Now().Add(s.cfg.StatusInterval)
		s.writeStatus()
		s.setView(s.view())
		return nil
	}
	st, _, err := s.status(10 * time.Second)
	if errors.Is(err, errStopped) {
		return err
	}
	if err == nil {
		s.noteStatus(st)
		if st.Login != "Logged in" {
			s.sessionLost()
			return nil
		}
		if s.gate(st) == nil {
			if ferr := s.finishTunnel(true); ferr != nil {
				if errors.Is(ferr, errStopped) {
					return ferr
				}
				logx.Warn("supervisor", "transmission stayed stopped", "error", ferr.Error())
				if s.tm != nil {
					s.stopTM(transKill)
				}
				s.phase = phaseRecover
			} else {
				logx.Info("supervisor", "tunnel restored")
				s.recoverUntil = time.Time{}
				s.flash = ""
				s.setView(s.view())
				return nil
			}
		}
	} else if !errors.Is(err, errFlock) && !errors.Is(err, errDeadline) {
		logx.Warn("supervisor", "status failed while reconnecting", "error", err.Error())
	}
	if time.Now().Before(s.recoverUntil) {
		s.writeStatus()
		s.setView(s.view())
		return nil
	}
	if err := s.forceReconnect(); err != nil {
		if errors.Is(err, errStopped) {
			return err
		}
		logx.Warn("supervisor", "reconnect failed", "error", err.Error())
		s.phase = phaseRecover
		if s.tm != nil {
			s.stopTM(transKill)
		}
		s.recoverUntil = time.Now().Add(s.cfg.ConnectTimeout)
		s.writeStatus()
		s.setView(s.view())
		return nil
	}
	s.setView(s.view())
	return nil
}

// forceReconnect drops a stuck Connecting session and connects again.
func (s *Sup) forceReconnect() error {
	logx.Info("supervisor", "forcing reconnect")
	s.recoverUntil = time.Now().Add(s.cfg.ConnectTimeout)
	if err := s.ensureStack(); err != nil {
		return err
	}
	_, _, _ = s.call(5*time.Second, "disconnect")
	if err := s.bringUp(true); err != nil {
		return err
	}
	s.recoverUntil = time.Time{}
	s.flash = ""
	return nil
}

func (s *Sup) ensureStack() error {
	if s.dbus == nil {
		if err := s.startBus(); err != nil {
			return err
		}
	}
	if s.helper == nil || s.engine == nil {
		return s.startStack()
	}
	return nil
}

func (s *Sup) startupConnect() error {
	s.operator = false
	if err := s.bringUp(true); err != nil {
		return err
	}
	s.phase = phaseUp
	return nil
}

func (s *Sup) bringUp(restart bool) error {
	if err := s.applyFirewall(); err != nil {
		return err
	}
	if err := s.installRoutes(); err != nil {
		return err
	}
	if err := runScript(s.reaper, "/scripts/windscribe-pre-start.sh", s.hook("init"), s.redact); err != nil {
		return err
	}
	if err := s.dial(); err != nil {
		return err
	}
	return s.finishTunnel(restart)
}

func (s *Sup) applyFirewall() error {
	if err := s.writeConf(); err != nil {
		return err
	}
	arg := "on"
	if !s.firewall {
		arg = "off"
		logx.Warn("supervisor", "WS_FIREWALL=false disables the CLI firewall")
	}
	if _, _, err := s.call(10*time.Second, "firewall", arg); err != nil {
		return err
	}
	st, _, err := s.status(10 * time.Second)
	if err != nil {
		return err
	}
	if s.firewall {
		if st.Firewall != "On" && st.Firewall != "Always On" {
			return fmt.Errorf("firewall state %q", st.Firewall)
		}
		logx.Info("supervisor", "firewall on")
	} else if st.Firewall != "Off" {
		return fmt.Errorf("firewall state %q", st.Firewall)
	} else {
		logx.Info("supervisor", "firewall off")
	}
	s.firewallState = st.Firewall
	return nil
}

func (s *Sup) dial() error {
	if err := s.allowKeyRotation(); err != nil {
		return err
	}
	deadline := time.Now().Add(s.cfg.ConnectTimeout)
	var args []string
	var err error
	if s.useLast {
		args, err = windscribe.LastLocationArgs(s.protocol, s.argvPort)
	} else if s.static {
		base, berr := windscribe.ConnectArgs("best", s.protocol, s.argvPort)
		if berr != nil {
			return berr
		}
		args = []string{"connect", "static", s.location, base[2]}
	} else {
		args, err = windscribe.ConnectArgs(s.location, s.protocol, s.argvPort)
	}
	if err != nil {
		return err
	}
	out, _, err := s.call(time.Until(deadline), args...)
	cliText := strings.TrimSpace(s.redactText(out))
	s.flash = cliText
	if err != nil {
		logx.Error("supervisor", "status deadline", "error", err.Error())
		return err
	}
	if time.Now().After(deadline) {
		deadline = time.Now().Add(10 * time.Second)
	}
	st, text, err := s.waitHealthy(deadline)
	if cliText == "" {
		s.flash = s.redactText(text)
	}
	if err != nil {
		return err
	}
	s.noteStatus(st)
	return nil
}

// allowKeyRotation tells this engine run to drop the oldest WireGuard key
// if a new one would exceed the account limit. The CLI default is keep,
// which leaves the tunnel disconnected.
func (s *Sup) allowKeyRotation() error {
	if s.protocol != "wireguard" {
		return nil
	}
	if _, _, err := s.call(10*time.Second, "keylimit", "delete"); err != nil {
		return err
	}
	logx.Info("supervisor", "wireguard key limit will drop the oldest key")
	return nil
}

func (s *Sup) waitHealthy(deadline time.Time) (windscribe.Status, string, error) {
	var last windscribe.Status
	var text string
	var err error
	for {
		last, text, err = s.status(10 * time.Second)
		if errors.Is(err, errStopped) {
			return last, text, err
		}
		if errors.Is(err, errFlock) || errors.Is(err, errDeadline) {
			logx.Error("supervisor", "status deadline")
			return last, text, err
		}
		if err == nil && !last.Starred {
			if gerr := s.gate(last); gerr == nil {
				return last, text, nil
			} else {
				err = gerr
			}
		}
		if !time.Now().Before(deadline) {
			if err == nil {
				err = errors.New("status deadline")
			}
			logx.Error("supervisor", "status deadline", "error", err.Error())
			return last, text, err
		}
		if err := s.sleep(time.Second); err != nil {
			return last, text, err
		}
	}
}

func (s *Sup) finishTunnel(restart bool) error {
	if err := s.checkResolv(); err != nil {
		return err
	}
	bind, err := s.discover()
	if err != nil {
		return err
	}
	prev := s.bind4
	s.bind4 = bind
	if s.cfg.IPv6 {
		if ip6, err := s.discover6(); err != nil {
			logx.Warn("supervisor", "ipv6 bind not found", "error", err.Error())
		} else {
			s.bind6 = ip6
		}
	}
	if err := s.recheckRoutes(); err != nil {
		return err
	}
	logx.Info("supervisor", "tunnel up", "protocol", s.protocol, "port", strconv.Itoa(s.gatePort), "exit_ip", s.exitIP, "bind_ipv4", s.bind4, "location", s.location)
	if restart || (s.tm != nil && prev != s.bind4) {
		if s.tm != nil {
			s.stopTM(transKill)
		}
		if err := s.startTM(); err != nil {
			if errors.Is(err, errStay) {
				s.phase = phaseUp
				s.writeStatus()
				return nil
			}
			return err
		}
	} else if s.tm == nil {
		if err := s.startTM(); err != nil {
			if errors.Is(err, errStay) {
				s.phase = phaseUp
				s.writeStatus()
				return nil
			}
			return err
		}
	}
	s.phase = phaseUp
	s.writeStatus()
	return nil
}

func (s *Sup) gate(st windscribe.Status) error {
	err := st.Healthy(s.protocol, s.gatePort, s.firewall, s.cfg.IPv6)
	if err != nil && err.Error() == "port fallback rejected" {
		logx.Error("supervisor", "port fallback rejected")
	}
	return err
}

func (s *Sup) noteStatus(st windscribe.Status) {
	s.connectState = st.ConnectState
	s.firewallState = st.Firewall
	s.loginState = st.Login
	s.protoName = st.Protocol
	s.protoPort = st.Port
	if st.ExitIP.IsValid() {
		s.exitIP = st.ExitIP.String()
	} else {
		s.exitIP = ""
	}
}

func (s *Sup) checkResolv() error {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return err
	}
	bad := ResolvProblem(s.resolvBefore, Nameservers(string(b)))
	if len(bad) > 0 {
		logx.Error("supervisor", "resolv.conf still has the pre-tunnel resolver", "nameserver", strings.Join(bad, ","))
		return errors.New("resolv.conf still has the pre-tunnel resolver")
	}
	logx.Info("supervisor", "resolv.conf accepted")
	return nil
}

func (s *Sup) discover() (string, error) {
	out, err := s.ip("-4", "-o", "addr", "show", "scope", "global")
	if err != nil {
		return "", err
	}
	ip, err := ChooseBind(s.prev4, ParseIPAddr(out), s.extif)
	if err != nil {
		if strings.Contains(err.Error(), "no local tunnel address") {
			logx.Error("supervisor", "no local tunnel address")
		}
		return "", err
	}
	return ip, nil
}

func (s *Sup) discover6() (string, error) {
	out, err := s.ip("-6", "-o", "addr", "show", "scope", "global")
	if err != nil {
		return "", err
	}
	ext := s.extif6
	if ext == "" {
		ext = s.extif
	}
	return ChooseBind(s.prev6, ParseIPAddr(out), ext)
}

func (s *Sup) snapshotNet() {
	if out, err := s.ip("-4", "route", "show", "default"); err == nil {
		if gw, dev, err := ParseDefault(out); err == nil {
			s.gw, s.extif = gw, dev
		}
	}
	if out, err := s.ip("-6", "route", "show", "default"); err == nil {
		if gw, dev, err := ParseDefault(out); err == nil {
			s.gw6, s.extif6 = gw, dev
		}
	}
	s.prev4 = map[string]bool{}
	if out, err := s.ip("-4", "-o", "addr", "show", "scope", "global"); err == nil {
		for _, a := range ParseIPAddr(out) {
			s.prev4[a.IP] = true
		}
	}
	s.prev6 = map[string]bool{}
	if out, err := s.ip("-6", "-o", "addr", "show", "scope", "global"); err == nil {
		for _, a := range ParseIPAddr(out) {
			s.prev6[a.IP] = true
		}
	}
}

func (s *Sup) installRoutes() error {
	if len(s.cfg.Local) == 0 {
		logx.Warn("supervisor", "LOCAL_NETWORK is empty; RFC1918 UI replies follow the tunnel default and the UI hangs")
		return nil
	}
	// The first snapshot can run before the container has a default route,
	// which happens when Docker starts this container during a host boot.
	if s.gw == "" && s.gw6 == "" {
		s.snapshotNet()
	}
	for _, p := range s.cfg.Local {
		if p.Bits() == 0 {
			return fmt.Errorf("LOCAL_NETWORK %s is rejected", p)
		}
		if WidePrefix(p) {
			logx.Warn("supervisor", "LOCAL_NETWORK prefix is wide", "prefix", p.String())
		}
		fam, gw, dev, err := RouteFamily(p, s.gw, s.extif, s.gw6, s.extif6)
		if err != nil {
			return err
		}
		if _, err := s.ip(fam, "route", "replace", p.String(), "via", gw, "dev", dev); err != nil {
			return err
		}
	}
	dev, gw := s.extif, s.gw
	if dev == "" {
		dev, gw = s.extif6, s.gw6
	}
	logx.Info("supervisor", "lan route installed", "dev", dev, "via", gw)
	return nil
}

func (s *Sup) recheckRoutes() error {
	if len(s.cfg.Local) == 0 {
		return nil
	}
	for _, p := range s.cfg.Local {
		if err := s.recheckOne(p); err != nil {
			return err
		}
	}
	return nil
}

func (s *Sup) recheckOne(p netip.Prefix) error {
	fam, gw, dev, err := RouteFamily(p, s.gw, s.extif, s.gw6, s.extif6)
	if err != nil {
		return err
	}
	addr := FirstHost(p).String()
	out, gerr := s.ip(fam, "route", "get", addr)
	if gerr != nil || RouteDev(out) != dev {
		if _, err := s.ip(fam, "route", "replace", p.String(), "via", gw, "dev", dev); err != nil {
			logx.Error("supervisor", "lan route missing", "prefix", p.String())
			return errors.New("lan route missing")
		}
		out, gerr = s.ip(fam, "route", "get", addr)
		if gerr != nil || RouteDev(out) != dev {
			logx.Error("supervisor", "lan route missing", "prefix", p.String())
			return errors.New("lan route missing")
		}
	}
	return nil
}

const (
	loopbackDial  = time.Second
	loopbackFirst = 60 * time.Second
)

// dialLoopback checks that Transmission is accepting TCP on loopback.
// It does not read an HTTP status. The session thread serves HTTP and also
// writes piece data, so a header timeout is disk time, not a dropped port.
func dialLoopback(port int, timeout time.Duration) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("rpc port %d", port)
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), timeout)
	if err != nil {
		return err
	}
	return c.Close()
}

func (s *Sup) loopback() error {
	deadline := time.Now().Add(loopbackFirst)
	var lastErr error
	for {
		err := dialLoopback(s.cfg.RPCPort, loopbackDial)
		if err == nil {
			if !s.loopOK {
				logx.Info("supervisor", "loopback rpc ok")
			}
			s.loopOK = true
			return nil
		}
		lastErr = err
		// After the first success, one attempt per poll. The 60 second budget
		// is only for a process that has not listened yet.
		if s.loopOK || !time.Now().Before(deadline) {
			break
		}
		if err := s.sleep(300 * time.Millisecond); err != nil {
			return err
		}
	}
	logx.Error("supervisor", "loopback rpc blocked", "error", lastErr.Error())
	return errors.New("loopback rpc blocked")
}

func (s *Sup) call(timeout time.Duration, args ...string) (string, int, error) {
	return s.invoke(timeout, true, args...)
}

// callFinal runs a CLI command during shutdown. A stop request does not abort it.
func (s *Sup) callFinal(timeout time.Duration, args ...string) (string, int, error) {
	return s.invoke(timeout, false, args...)
}

func (s *Sup) invoke(timeout time.Duration, honorStop bool, args ...string) (string, int, error) {
	var stop <-chan struct{}
	if honorStop {
		if err := s.stopped(); err != nil {
			return "", -1, err
		}
		stop = s.stop
	}
	if timeout <= 0 {
		timeout = time.Second
	}
	if err := s.hold.lock(15*time.Second, stop); err != nil {
		return "", -1, err
	}
	defer s.hold.unlock()
	p, err := startProc(s.reaper, procSpec{Path: s.cfg.CLI, Args: args, Env: s.vpnEnv(), Cred: s.cred})
	if err != nil {
		return "", -1, err
	}
	return p.collectStop(timeout, stop)
}

func (s *Sup) status(timeout time.Duration) (windscribe.Status, string, error) {
	out, _, err := s.call(timeout, "status")
	if err != nil {
		return windscribe.Status{}, out, err
	}
	st, perr := windscribe.ParseStatus(out)
	if perr != nil {
		return windscribe.Status{}, out, perr
	}
	return st, out, nil
}

func (s *Sup) ip(args ...string) (string, error) {
	p, err := startProc(s.reaper, procSpec{Path: s.cfg.IP, Args: args, Env: os.Environ()})
	if err != nil {
		return "", err
	}
	out, code, err := p.collect(5 * time.Second)
	if err != nil {
		return out, err
	}
	if code != 0 {
		return out, fmt.Errorf("ip %s: exit %d (%s)", strings.Join(args, " "), code, strings.TrimSpace(out))
	}
	return out, nil
}

func (s *Sup) vpnEnv() []string {
	env := dropEnv(childEnv(os.Environ()), "HOME", "PATH", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR", "XDG_CACHE_HOME", "DBUS_SESSION_BUS_ADDRESS")
	return append(env,
		"HOME="+s.cfg.HomeVPN,
		"XDG_CONFIG_HOME="+filepath.Join(s.cfg.HomeVPN, ".config"),
		"XDG_DATA_HOME="+filepath.Join(s.cfg.HomeVPN, ".local", "share"),
		"XDG_RUNTIME_DIR="+filepath.Join(s.cfg.RunDir, "runtime"),
		"DBUS_SESSION_BUS_ADDRESS=unix:path="+filepath.Join(s.cfg.RunDir, "bus"),
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
	)
}

func (s *Sup) helperEnv() []string {
	env := dropEnv(childEnv(os.Environ()), "PATH")
	return append(env, "PATH=/usr/sbin:/usr/bin:/sbin:/bin")
}

func (s *Sup) watch(role string, p *Proc) {
	go func() {
		<-p.finished
		s.exits <- exitNote{role: role, pid: p.Pid, code: p.code}
	}()
}

func (s *Sup) onExit(n exitNote) error {
	switch n.role {
	case "helper":
		if s.helper == nil || s.helper.Pid != n.pid {
			return nil
		}
		s.helper = nil
		if s.phase == phaseUp && s.operator {
			return nil
		}
		if !s.operator && (s.phase == phaseUp || s.phase == phaseRecover) {
			s.beginRecover(fmt.Errorf("helper exited %d", n.code), 0)
		}
		if err := s.startStack(); err != nil {
			if errors.Is(err, errStopped) {
				return err
			}
			logx.Warn("supervisor", "helper restart failed", "error", err.Error())
			return nil
		}
		return nil
	case "engine":
		if s.engine == nil || s.engine.Pid != n.pid {
			return nil
		}
		s.engine = nil
		if s.operator {
			return nil
		}
		if s.phase == phaseUp || s.phase == phaseRecover {
			s.beginRecover(fmt.Errorf("engine exited %d", n.code), 0)
		}
		if err := s.startStack(); err != nil {
			if errors.Is(err, errStopped) {
				return err
			}
			logx.Warn("supervisor", "engine restart failed", "error", err.Error())
			return nil
		}
		return nil
	case "dbus":
		if s.dbus == nil || s.dbus.Pid != n.pid {
			return nil
		}
		s.dbus = nil
		if !s.operator && (s.phase == phaseUp || s.phase == phaseRecover) {
			s.beginRecover(fmt.Errorf("session bus exited %d", n.code), 0)
		}
		if err := s.startBus(); err != nil {
			if errors.Is(err, errStopped) {
				return err
			}
			logx.Warn("supervisor", "session bus restart failed", "error", err.Error())
			return nil
		}
		return nil
	case "transmission":
		if s.tm == nil || s.tm.Pid != n.pid {
			return nil
		}
		s.tm = nil
		if s.phase == phaseUp && !s.operator {
			logx.Error("supervisor", "transmission exited", "code", strconv.Itoa(n.code))
		}
	case "login":
		if s.login != nil && s.login.Pid == n.pid {
			s.login.CloseStdin()
			s.login = nil
			s.hold.drop()
			s.mfaUntil = time.Time{}
		}
	}
	return nil
}

func (s *Sup) stopProc(p *Proc, grace time.Duration) {
	if p == nil {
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

func (s *Sup) shutdown() error {
	logx.Info("supervisor", "disconnecting")
	if s.login != nil {
		s.login.CloseStdin()
		_ = s.login.Kill()
		<-s.login.finished
		s.login = nil
		s.hold.drop()
	}
	if s.tm != nil {
		_ = runScript(s.reaper, "/scripts/transmission-pre-stop.sh", s.hook("stop"), s.redact)
		s.stopTM(transKill)
		_ = runScript(s.reaper, "/scripts/transmission-post-stop.sh", s.hook("stop"), s.redact)
	}
	if s.engine != nil {
		_, _, _ = s.callFinal(30*time.Second, "disconnect")
	}
	s.stopProc(s.engine, 5*time.Second)
	s.engine = nil
	s.stopProc(s.helper, 5*time.Second)
	s.helper = nil
	s.stopProc(s.dbus, 2*time.Second)
	s.dbus = nil
	s.phase = phaseDown
	s.connectState = ""
	s.writeStatus()
	return nil
}

func (s *Sup) fail(err error) error {
	logx.Error("supervisor", err.Error())
	if s.tm != nil {
		s.stopTM(0)
	}
	if s.engine != nil {
		_, _, _ = s.callFinal(5*time.Second, "disconnect")
	}
	s.phase = phaseDown
	s.writeStatus()
	return err
}

func (s *Sup) sessionLost() {
	s.stopTM(0)
	_, _, _ = s.call(5*time.Second, "disconnect")
	s.phase = phaseLogin
	s.recoverUntil = time.Time{}
	s.loopOK = false
	s.connectState = ""
	s.exitIP = ""
	s.bind4 = ""
	s.warnedLogin = false
	s.writeStatus()
	s.warnLogin()
}

func (s *Sup) warnLogin() {
	if s.warnedLogin {
		return
	}
	s.warnedLogin = true
	logx.Info("supervisor", "waiting for login")
	fmt.Printf("not logged in; the container stays up. Open http://<host>:9090/ or run:\n%s\n", s.execCmd())
}

func (s *Sup) execCmd() string {
	host, _ := os.Hostname()
	if host == "" {
		host = "transmission-windscribe"
	}
	return "docker exec -it -u wsvpn -e HOME=/windscribe -e XDG_CONFIG_HOME=/windscribe/.config -e XDG_DATA_HOME=/windscribe/.local/share -e XDG_RUNTIME_DIR=/run/ws-supervisor/runtime -e DBUS_SESSION_BUS_ADDRESS=unix:path=/run/ws-supervisor/bus " + host + " windscribe-cli login"
}

func (s *Sup) hook(name string) []string {
	return hookArgs(s.bind4, s.location, name)
}

func (s *Sup) redact(line string) string {
	return redactSecret(line, s.cfg.RPCPassword)
}

func (s *Sup) redactText(text string) string {
	text = redactSecret(text, s.pass)
	text = redactSecret(text, s.cfg.RPCPassword)
	return text
}

func (s *Sup) writeStatus() {
	st := Snapshot{
		ConnectState: s.connectState, FirewallState: s.firewallState, Protocol: s.protoName, ProtocolPort: s.protoPort,
		LoginState: s.loginState, ExitIP: s.exitIP, BindIPv4: s.bind4, Location: s.location, HelperSocket: s.helperSock,
		RPCPort: s.cfg.RPCPort, FirewallRequired: s.firewall, TunnelUp: s.phase == phaseUp, UpdatedUnix: time.Now().Unix(),
		OperatorAction: s.operator, ExpectProtocol: s.protocol, ExpectPort: s.gatePort,
	}
	if s.helper != nil {
		st.HelperPID = s.helper.Pid
	}
	if s.engine != nil {
		st.EnginePID = s.engine.Pid
	}
	if s.tm != nil {
		st.TransmissionPID = s.tm.Pid
	}
	_ = nofollow.MkdirAll(filepath.Dir(s.cfg.Status), 0o755)
	_ = writeSnapshot(s.cfg.Status, st)
	s.egress.Update(s.phase == phaseUp, s.exitIP)
}

func (s *Sup) getView() view {
	s.viewMu.Lock()
	defer s.viewMu.Unlock()
	v := s.cur
	v.Flash = ""
	return v
}

func (s *Sup) setView(v view) {
	s.viewMu.Lock()
	s.cur = v
	s.viewMu.Unlock()
}
