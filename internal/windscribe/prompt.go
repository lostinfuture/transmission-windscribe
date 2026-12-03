package windscribe

import (
	"io"
	"strings"
	"time"
)

// Classify reports the latest login prompt in a CLI transcript.
// "Logged in" after a 2FA prompt is success. A later "2FA code:" asks again.
func Classify(s string) string {
	mfa := strings.LastIndex(s, "2FA code:")
	captcha := strings.LastIndex(s, "Please type the numbers above to continue:")
	logged := strings.LastIndex(s, "Logged in")
	if logged >= 0 && logged >= mfa && logged >= captcha {
		return "logged-in"
	}
	if captcha >= 0 && captcha >= mfa {
		return "captcha"
	}
	if mfa >= 0 {
		return "mfa"
	}
	return ""
}

// ReadPrompt reads r until Classify matches, r ends, or timeout.
// It checks each chunk. It does not wait for a newline.
func ReadPrompt(r io.Reader, timeout time.Duration) (string, string) {
	type piece struct {
		b   []byte
		err error
	}
	ch := make(chan piece, 1)
	go func() {
		buf := make([]byte, 512)
		for {
			n, err := r.Read(buf)
			ch <- piece{append([]byte(nil), buf[:n]...), err}
			if err != nil {
				return
			}
		}
	}()
	var acc []byte
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			return "timeout", string(acc)
		case p := <-ch:
			acc = append(acc, p.b...)
			if k := Classify(string(acc)); k != "" {
				return k, string(acc)
			}
			if p.err != nil {
				return "exit", string(acc)
			}
		}
	}
}
