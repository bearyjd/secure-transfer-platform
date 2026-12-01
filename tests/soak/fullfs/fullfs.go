// Package fullfs fills a small memory file system, so that the soak suite's
// scheduled run meets a disk that really is full: a write then fails with "no
// space left on device".
//
// It refuses to fill anything but a tmpfs of at most MaxSize bytes, so that a
// wrong directory never fills a disk anyone else uses.
package fullfs

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

const (
	// MaxSize is the largest file system Fill touches.
	MaxSize = 256 << 20
	// tmpfsMagic is the type statfs reports for a tmpfs.
	tmpfsMagic = 0x01021994
)

// Volume is what a file system says about itself.
type Volume struct {
	// Type is statfs's magic number.
	Type int64
	// BlockSize is in bytes; Blocks are all of the file system's, Free those a
	// user may still take.
	BlockSize    int64
	Blocks, Free uint64
}

// Fillable returns nil if the volume is one this package may fill.
func (v Volume) Fillable() error {
	switch {
	case v.Type != tmpfsMagic:
		return fmt.Errorf("not a tmpfs (type %#x)", v.Type)
	case v.BlockSize <= 0 || v.Blocks == 0:
		return errors.New("a tmpfs without a size limit")
	case v.Blocks > MaxSize/uint64(v.BlockSize):
		return fmt.Errorf("larger than %d bytes", MaxSize)
	case v.Free > v.Blocks:
		return errors.New("more free blocks than blocks")
	}
	return nil
}

// Stat asks the file system that holds dir.
func Stat(dir string) (Volume, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(dir, &s); err != nil {
		return Volume{}, fmt.Errorf("statfs %s: %w", dir, err)
	}
	return Volume{Type: s.Type, BlockSize: s.Bsize, Blocks: s.Blocks, Free: s.Bavail}, nil
}

// Fill takes all but headroom bytes of the free space of the file system that
// holds dir, rounded to whole blocks, with one file in dir. The returned
// function gives the space back.
func Fill(dir string, headroom uint64) (release func() error, err error) {
	v, err := Stat(dir)
	if err != nil {
		return nil, err
	}
	if err := v.Fillable(); err != nil {
		return nil, fmt.Errorf("refusing to fill %s: %w", dir, err)
	}
	ballast, err := os.CreateTemp(dir, ".ballast-")
	if err != nil {
		return nil, fmt.Errorf("fill %s: %w", dir, err)
	}
	release = func() error { return os.Remove(ballast.Name()) }
	defer func() {
		if closeErr := ballast.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("fill %s: %w", dir, closeErr)
		}
		if err != nil {
			err = errors.Join(err, release())
			release = nil
		}
	}()
	size := uint64(v.BlockSize) //nolint:gosec // Above zero, checked above.
	keep := headroom / size
	if v.Free > keep {
		length := int64((v.Free - keep) * size) //nolint:gosec // At most MaxSize, checked above.
		if err := syscall.Fallocate(int(ballast.Fd()), 0, 0, length); err != nil {
			return release, fmt.Errorf("fill %s: allocate %d bytes: %w", dir, length, err)
		}
	}
	after, err := Stat(dir)
	if err != nil {
		return release, err
	}
	if after.Free > keep {
		return release, fmt.Errorf("fill %s: %d blocks are still free, want at most %d", dir, after.Free, keep)
	}
	return release, nil
}
