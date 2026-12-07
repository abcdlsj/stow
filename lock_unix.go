//go:build unix

package stow

import (
	"os"
	"syscall"
)

// lockExclusive takes a blocking advisory exclusive lock on f, serializing
// writers across processes. The lock is released by unlock.
func lockExclusive(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
}

// unlock releases a lock previously taken by lockExclusive.
func unlock(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
