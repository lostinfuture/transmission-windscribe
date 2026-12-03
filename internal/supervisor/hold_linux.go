//go:build linux

package supervisor

import (
	"errors"
	"os"
	"sync"
	"syscall"
	"time"
)

var errFlock = errors.New("cli lock busy")

// cliHold is the in-process hold. The mutex is taken before the lock file is opened.
// Two opens in this process do not share one flock. A caller that already owns the
// mutex waits on the mutex, and that wait has no flock budget.
type cliHold struct {
	path string
	mu   sync.Mutex
	f    *os.File
}

func (h *cliHold) lock(wait time.Duration, stop <-chan struct{}) error {
	h.mu.Lock()
	if h.f != nil {
		h.mu.Unlock()
		return errors.New("cli lock already held")
	}
	f, err := os.OpenFile(h.path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o660)
	if err != nil {
		h.mu.Unlock()
		if errors.Is(err, syscall.ELOOP) {
			return errors.New("cli.lock is a symlink")
		}
		return err
	}
	if err := flockTimeout(f, wait, stop); err != nil {
		_ = f.Close()
		h.mu.Unlock()
		return err
	}
	h.f = f
	return nil
}

// releaseMu keeps the flock and lets the loop accept another request.
// The login child is still running. drop clears the flock when that child exits.
func (h *cliHold) releaseMu() {
	h.mu.Unlock()
}

func (h *cliHold) drop() {
	if h.f != nil {
		_ = syscall.Flock(int(h.f.Fd()), syscall.LOCK_UN)
		_ = h.f.Close()
		h.f = nil
	}
}

func (h *cliHold) unlock() {
	h.drop()
	h.mu.Unlock()
}

func flockTimeout(f *os.File, timeout time.Duration, stop <-chan struct{}) error {
	deadline := time.Now().Add(timeout)
	for {
		if stop != nil {
			select {
			case <-stop:
				return errStopped
			default:
			}
		}
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if !time.Now().Before(deadline) {
			return errFlock
		}
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-stop:
			timer.Stop()
			return errStopped
		case <-timer.C:
		}
	}
}
