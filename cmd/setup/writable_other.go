//go:build !unix

package setup

// dirWritable has no check that writes nothing outside Unix. The event log
// check with a probe file finds the error there.
func dirWritable(string) bool { return true }
