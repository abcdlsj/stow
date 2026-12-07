//go:build windows

package stow

import (
	"os"

	"golang.org/x/sys/windows"
)

// lockExclusive takes a blocking advisory exclusive lock on f, serializing
// writers across processes. The lock is released by unlock.
func lockExclusive(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, new(windows.Overlapped))
}

// unlock releases a lock previously taken by lockExclusive.
func unlock(f *os.File) error {
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, new(windows.Overlapped))
}
