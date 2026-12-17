//go:build !unix

package setup

// dirWritable has no check outside Unix that creates no file. A warning would
// make every status report degraded, so the folder counts as writable. pmg
// setup doctor checks it with a probe file.
func dirWritable(string) bool { return true }
