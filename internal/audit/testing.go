package audit

import (
	"testing"

	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/dry/environment"
)

// UseSinksForTest sends the audit events of this process to sinks until the
// returned function restores the previous auditor. A test outside this
// package uses it to check the events of a flow.
func UseSinksForTest(sinks ...Sink) (restore func()) {
	if !testing.Testing() {
		panic("audit: UseSinksForTest called outside a test")
	}
	previous := global
	setGlobal(newAuditor(sinks...))
	return func() { setGlobal(previous) }
}

// UseEnvironmentForTest makes env the environment that this process detects,
// until the returned function restores the detection. A test outside this
// package uses it to give the CI job or the Pod of a run.
func UseEnvironmentForTest(env *environment.Environment) (restore func()) {
	if !testing.Testing() {
		panic("audit: UseEnvironmentForTest called outside a test")
	}
	previous := detectEnvironment
	detectEnvironment = func() *environment.Environment { return env }
	return func() { detectEnvironment = previous }
}

// UseManagedEndpointIDForTest makes resolve the reader of the endpoint id
// file, until the returned function restores the reader. A test cannot write
// the file, because it is in a system folder.
func UseManagedEndpointIDForTest(resolve func() (endpointsync.ResolvedEndpointID, error)) (restore func()) {
	if !testing.Testing() {
		panic("audit: UseManagedEndpointIDForTest called outside a test")
	}
	previous := resolveManagedEndpointID
	resolveManagedEndpointID = resolve
	return func() { resolveManagedEndpointID = previous }
}
