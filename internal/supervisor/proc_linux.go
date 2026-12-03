//go:build linux

package supervisor

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"transmission-windscribe/internal/logx"
	"transmission-windscribe/internal/windscribe"
)

var errDeadline = errors.New("status deadline")

// errStopped is a SIGTERM or SIGINT that arrived while a child was still running.
var errStopped = errors.New("stopped")

// The syscall package does not name these. amd64 and arm64 both use the same numbers.
const (
	sysPidfdOpen       = 434
	sysPidfdSendSignal = 424
	// Generic Linux ioctl numbers. amd64 and arm64 use the same encoding.
	sysTIOCGPTN    = 0x80045430
	sysTIOCSPTLCK  = 0x40045431
	sysTIOCGPTPEER = 0x5441 // _IO('T', 0x41). Linux 4.13+. Returns the slave fd.
)

// Reaper is the only wait loop. It collects registered children and discards adopted orphans.
type Reaper struct {
	mu      sync.Mutex
	waiters map[int]chan int
	orphans int
	stop    chan struct{}
	done    chan struct{}
}

// NewReaper starts the wait loop.
func NewReaper() *Reaper {
	r := &Reaper{
		waiters: map[int]chan int{},
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	go r.loop()
	return r
}

// Stop ends the wait loop. Children started after Stop are not collected here.
func (r *Reaper) Stop() {
	select {
	case <-r.stop:
	default:
		close(r.stop)
	}
	<-r.done
}

func (r *Reaper) loop() {
	defer close(r.done)
	for {
		select {
		case <-r.stop:
			return
		default:
		}
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		if pid <= 0 || err != nil {
			select {
			case <-r.stop:
				return
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}
		code := 1
		if ws.Exited() {
			code = ws.ExitStatus()
		} else if ws.Signaled() {
			code = 128 + int(ws.Signal())
		}
		r.deliver(pid, code)
	}
}

func (r *Reaper) deliver(pid, code int) {
	r.mu.Lock()
	ch := r.waiters[pid]
	if ch == nil {
		r.orphans++
		r.mu.Unlock()
		return
	}
	delete(r.waiters, pid)
	r.mu.Unlock()
	ch <- code
	close(ch)
}

// forkExec starts a process and records its waiter before any other Wait4 can
// observe that pid. Unregistered pids are discarded, so a recycled pid cannot
// inherit a stale exit status.
func (r *Reaper) forkExec(path string, argv []string, attr *syscall.ProcAttr) (int, *os.File, <-chan int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	pid, err := syscall.ForkExec(path, argv, attr)
	if err != nil {
		return 0, nil, nil, err
	}
	var pf *os.File
	raw, _, errno := syscall.Syscall(sysPidfdOpen, uintptr(pid), 0, 0)
	if errno == 0 {
		pf = os.NewFile(raw, "pidfd")
	}
	ch := make(chan int, 1)
	r.waiters[pid] = ch
	return pid, pf, ch, nil
}

// Orphans is the number of exited pids that had no waiter.
func (r *Reaper) Orphans() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.orphans
}

type accum struct {
	mu   sync.Mutex
	b    bytes.Buffer
	done bool
}

func newAccum() *accum { return &accum{} }

const accumCap = 1 << 20

func (a *accum) Write(p []byte) (int, error) {
	a.mu.Lock()
	room := accumCap - a.b.Len()
	if room > 0 {
		if len(p) < room {
			_, _ = a.b.Write(p)
		} else {
			_, _ = a.b.Write(p[:room])
		}
	}
	a.mu.Unlock()
	return len(p), nil
}

func (a *accum) close() {
	a.mu.Lock()
	a.done = true
	a.mu.Unlock()
}

func (a *accum) snapshot() (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.b.String(), a.done
}

func (a *accum) String() string {
	s, _ := a.snapshot()
	return s
}

// waitKind waits until Classify sees a result in the bytes after the first after bytes.
// A chunk is checked as soon as it is written. A newline is not required.
func (a *accum) waitKind(after int, deadline time.Time, stop <-chan struct{}) (string, string) {
	for {
		if stop != nil {
			select {
			case <-stop:
				s, _ := a.snapshot()
				return "stopped", s
			default:
			}
		}
		s, done := a.snapshot()
		if len(s) > after {
			k := windscribe.Classify(s)
			switch k {
			case "logged-in", "captcha":
				return k, s
			case "mfa":
				if strings.LastIndex(s, "2FA code:") >= after {
					return k, s
				}
			}
		}
		if done {
			return "exit", s
		}
		if !time.Now().Before(deadline) {
			return "timeout", s
		}
		timer := time.NewTimer(15 * time.Millisecond)
		select {
		case <-stop:
			timer.Stop()
			s, _ = a.snapshot()
			return "stopped", s
		case <-timer.C:
		}
	}
}

type Proc struct {
	Pid      int
	acc      *accum
	stdin    *os.File
	finished chan struct{}
	code     int
	mu       sync.Mutex
	pidfd    *os.File
	done     bool
}

func (p *Proc) Signal(sig syscall.Signal) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done {
		return os.ErrProcessDone
	}
	if p.pidfd != nil {
		return pidfdSend(p.pidfd, sig)
	}
	return syscall.Kill(p.Pid, sig)
}

func pidfdSend(f *os.File, sig syscall.Signal) error {
	_, _, errno := syscall.Syscall6(sysPidfdSendSignal, f.Fd(), uintptr(sig), 0, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func (p *Proc) markDone() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.done = true
	if p.pidfd != nil {
		_ = p.pidfd.Close()
		p.pidfd = nil
	}
}

func (p *Proc) Kill() error {
	return p.Signal(syscall.SIGKILL)
}

func (p *Proc) Write(b []byte) error {
	if p.stdin == nil {
		return errors.New("no stdin")
	}
	_, err := p.stdin.Write(b)
	return err
}

func (p *Proc) CloseStdin() {
	if p.stdin != nil {
		_ = p.stdin.Close()
		p.stdin = nil
	}
}

func (p *Proc) collect(timeout time.Duration) (string, int, error) {
	return p.collectStop(timeout, nil)
}

func (p *Proc) collectStop(timeout time.Duration, stop <-chan struct{}) (string, int, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-p.finished:
		return p.acc.String(), p.code, nil
	case <-timer.C:
		_ = p.Kill()
		<-p.finished
		return p.acc.String(), p.code, errDeadline
	case <-stop:
		_ = p.Kill()
		<-p.finished
		return p.acc.String(), p.code, errStopped
	}
}

type procSpec struct {
	Path  string
	Args  []string
	Env   []string
	Cred  *syscall.Credential
	Stdin bool
	LogAs string
}

func startProc(r *Reaper, spec procSpec) (*Proc, error) {
	var stdinR, stdinW *os.File
	var err error
	if spec.Stdin {
		// v2.25.7 prints "2FA code:" only when stdin is a terminal. A pipe
		// makes it read a line and print nothing, so the page never sees MFA.
		stdinW, stdinR, err = openPty()
		if err != nil {
			return nil, err
		}
	} else {
		stdinR, err = os.Open("/dev/null")
		if err != nil {
			return nil, err
		}
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		stdinR.Close()
		if stdinW != nil {
			stdinW.Close()
		}
		return nil, err
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		stdinR.Close()
		if stdinW != nil {
			stdinW.Close()
		}
		stdoutR.Close()
		stdoutW.Close()
		return nil, err
	}
	argv := append([]string{spec.Path}, spec.Args...)
	attr := &syscall.ProcAttr{
		Dir:   "/",
		Env:   spec.Env,
		Files: []uintptr{stdinR.Fd(), stdoutW.Fd(), stderrW.Fd()},
		Sys:   &syscall.SysProcAttr{Credential: spec.Cred},
	}
	pid, pidfd, exited, err := r.forkExec(spec.Path, argv, attr)
	stdinR.Close()
	stdoutW.Close()
	stderrW.Close()
	if err != nil {
		if stdinW != nil {
			stdinW.Close()
		}
		stdoutR.Close()
		stderrR.Close()
		return nil, err
	}
	acc := newAccum()
	p := &Proc{Pid: pid, acc: acc, stdin: stdinW, pidfd: pidfd, finished: make(chan struct{})}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		copyPipe(stdoutR, acc, spec.LogAs)
		stdoutR.Close()
		wg.Done()
	}()
	go func() {
		copyPipe(stderrR, acc, spec.LogAs)
		stderrR.Close()
		wg.Done()
	}()
	go func() {
		p.code = <-exited
		drained := make(chan struct{})
		go func() {
			wg.Wait()
			close(drained)
		}()
		select {
		case <-drained:
		case <-time.After(200 * time.Millisecond):
		}
		acc.close()
		p.markDone()
		close(p.finished)
	}()
	return p, nil
}

// vpnCredential is the uid 61000 credential with supplementary group windscribe.
// An empty group list or NoSetGroups is a failed start.
func copyPipe(r io.Reader, acc *accum, logAs string) {
	if logAs == "" {
		_, _ = io.Copy(acc, r)
		return
	}
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, err := br.ReadString('\n')
		if line != "" {
			logx.Child(logAs, strings.TrimRight(line, "\n"))
		}
		if err != nil {
			return
		}
	}
}

// openPty returns the master, then the slave. The child reads the slave.
// The parent writes the master. Both opens use O_NOCTTY.
func openPty() (master, slave *os.File, err error) {
	fd, name, err := openPtmx()
	if err != nil {
		return nil, nil, err
	}
	master = os.NewFile(uintptr(fd), name)
	// A new pty is locked. int32 matches the 4-byte ioctl argument.
	var unlock int32
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), sysTIOCSPTLCK, uintptr(unsafe.Pointer(&unlock)))
	if errno != 0 {
		master.Close()
		return nil, nil, errno
	}
	// TIOCGPTPEER returns this master's slave. Opening /dev/pts/N by the
	// index from TIOCGPTN can attach a different devpts, which is what
	// Docker does when /dev/ptmx is the host device.
	flags := uintptr(syscall.O_RDWR | syscall.O_NOCTTY | syscall.O_CLOEXEC)
	sfd, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), sysTIOCGPTPEER, flags)
	if errno == 0 && sfd > 2 {
		return master, os.NewFile(sfd, "pty-slave"), nil
	}
	if errno == 0 {
		_ = syscall.Close(int(sfd))
	}
	slave, err = openPtySlave(fd)
	if err != nil {
		master.Close()
		return nil, nil, err
	}
	return master, slave, nil
}

// openPtmx prefers the ptmx node of this mount. Docker bind-mounts the host
// /dev/ptmx, and that master's slave is not this container's /dev/pts/N.
func openPtmx() (int, string, error) {
	const flags = syscall.O_RDWR | syscall.O_NOCTTY | syscall.O_CLOEXEC
	if fd, err := syscall.Open("/dev/pts/ptmx", flags, 0); err == nil {
		return fd, "/dev/pts/ptmx", nil
	}
	fd, err := syscall.Open("/dev/ptmx", flags, 0)
	if err != nil {
		return -1, "", err
	}
	return fd, "/dev/ptmx", nil
}

func openPtySlave(masterfd int) (*os.File, error) {
	var n uint32
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(masterfd), sysTIOCGPTN, uintptr(unsafe.Pointer(&n)))
	if errno != 0 {
		return nil, errno
	}
	name := "/dev/pts/" + strconv.FormatUint(uint64(n), 10)
	sfd, err := syscall.Open(name, syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(sfd), name), nil
}

func vpnCredential(gid uint32) (*syscall.Credential, error) {
	if gid == 0 {
		return nil, errors.New("windscribe group is missing")
	}
	c := &syscall.Credential{Uid: 61000, Gid: 61000, Groups: []uint32{gid}}
	if len(c.Groups) == 0 || c.NoSetGroups {
		return nil, errors.New("credential groups are empty")
	}
	return c, nil
}
