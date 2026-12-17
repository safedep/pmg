//go:build unix

package setup

import "golang.org/x/sys/unix"

// dirWritable asks the kernel whether this account can write in dir. It
// creates no file, so a check that reads only local state can use it.
func dirWritable(dir string) bool { return unix.Access(dir, unix.W_OK) == nil }
