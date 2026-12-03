//go:build linux

// Package nofollow reads and writes files without following a symlink.
// A directory uid 61000 can write must not be able to aim a root write at another path.
package nofollow

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ErrSymlink is returned when a path component is a symbolic link.
var ErrSymlink = errors.New("symlink")

// ReadFile reads path. The last component and every directory above it must not be a symlink.
func ReadFile(path string) ([]byte, error) {
	dir, err := openDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	fd, err := syscall.Openat(int(dir.Fd()), filepath.Base(path), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if err == syscall.ELOOP {
			return nil, fmt.Errorf("%w: %s", ErrSymlink, path)
		}
		if err == syscall.ENOENT {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// MkdirAll creates path. An existing symlink component is an error. It is not replaced.
func MkdirAll(path string, mode os.FileMode) error {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%s is not absolute", path)
	}
	if path == "/" {
		return nil
	}
	parent := filepath.Dir(path)
	if parent != path {
		if err := MkdirAll(parent, mode); err != nil {
			return err
		}
	}
	dir, err := openDir(parent)
	if err != nil {
		return err
	}
	defer dir.Close()
	base := filepath.Base(path)
	err = syscall.Mkdirat(int(dir.Fd()), base, uint32(mode.Perm()))
	if err != nil && err != syscall.EEXIST {
		return err
	}
	fd, oerr := syscall.Openat(int(dir.Fd()), base, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if oerr != nil {
		if oerr == syscall.ELOOP {
			return fmt.Errorf("%w: %s", ErrSymlink, path)
		}
		return oerr
	}
	return syscall.Close(fd)
}

// WriteFile creates a new file in the destination directory and renames it over path.
// uid and gid below zero skip the owner change. A symlink at path is replaced.
// The symlink target is not opened.
func WriteFile(path string, data []byte, mode os.FileMode, uid, gid int) error {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%s is not absolute", path)
	}
	if err := MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	dir, err := openDir(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := "." + filepath.Base(path) + "." + hex.EncodeToString(rnd[:]) + ".tmp"
	fd, err := syscall.Openat(int(dir.Fd()), tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(mode.Perm()))
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	_, werr := f.Write(data)
	if werr == nil && uid >= 0 {
		werr = f.Chown(uid, gid)
	}
	if werr == nil {
		werr = f.Chmod(mode.Perm())
	}
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = syscall.Unlinkat(int(dir.Fd()), tmp)
		if werr != nil {
			return werr
		}
		return cerr
	}
	if err := syscall.Renameat(int(dir.Fd()), tmp, int(dir.Fd()), filepath.Base(path)); err != nil {
		_ = syscall.Unlinkat(int(dir.Fd()), tmp)
		return err
	}
	return nil
}

func openDir(path string) (*os.File, error) {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%s is not absolute", path)
	}
	f, err := os.OpenFile("/", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if path == "/" {
		return f, nil
	}
	for _, part := range strings.Split(strings.Trim(path, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			f.Close()
			return nil, fmt.Errorf("%s is not absolute", path)
		}
		next, err := syscall.Openat(int(f.Fd()), part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			name := path
			f.Close()
			if err == syscall.ELOOP {
				return nil, fmt.Errorf("%w: %s", ErrSymlink, name)
			}
			if err == syscall.ENOENT {
				return nil, os.ErrNotExist
			}
			return nil, err
		}
		f.Close()
		f = os.NewFile(uintptr(next), part)
	}
	return f, nil
}
