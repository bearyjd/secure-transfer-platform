// Package unnamed opens files that have no name, with the Linux flag
// O_TMPFILE, and gives them one. The judge's tests and the wrong fakes use it
// to publish a file half written.
package unnamed

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"unsafe"
)

const (
	// oTmpfile is O_TMPFILE, which the syscall package does not name. The first
	// bit is the same on amd64 and arm64; O_DIRECTORY, part of it, is not.
	oTmpfile = 0x400000 | syscall.O_DIRECTORY

	atFDCWD         = -100
	atSymlinkFollow = 0x400
)

// Open opens for writing a new file in dir that has no name.
func Open(dir string) (*os.File, error) {
	f, err := os.OpenFile(dir, os.O_WRONLY|oTmpfile, 0o600) //nolint:gosec // A directory of a test.
	if err != nil {
		return nil, fmt.Errorf("open an unnamed file in %s: %w", dir, err)
	}
	return f, nil
}

// Link gives the open file the name path, which nothing may have.
func Link(f *os.File, path string) error {
	from, fromErr := syscall.BytePtrFromString("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
	to, toErr := syscall.BytePtrFromString(path)
	if err := errors.Join(fromErr, toErr); err != nil {
		return fmt.Errorf("name the file %s: %w", path, err)
	}
	cwd := atFDCWD
	_, _, errno := syscall.Syscall6(syscall.SYS_LINKAT,
		uintptr(cwd), uintptr(unsafe.Pointer(from)), //nolint:gosec // The kernel reads the string during the call.
		uintptr(cwd), uintptr(unsafe.Pointer(to)), //nolint:gosec // And this one.
		atSymlinkFollow, 0)
	if errno != 0 {
		return fmt.Errorf("name the file %s: %w", path, errno)
	}
	return nil
}
