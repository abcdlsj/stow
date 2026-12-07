//go:build !unix && !windows

package stow

import "os"

// lockExclusive is a no-op on platforms without advisory file locking
// (js, wasip1, plan9). Single-process writers are still serialized by the
// in-process mutex; cross-process writers must not share a lock file there.
func lockExclusive(_ *os.File) error { return nil }

// unlock is a no-op counterpart of lockExclusive.
func unlock(_ *os.File) error { return nil }
