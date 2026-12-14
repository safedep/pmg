package audit

import (
	"fmt"
	"testing"

	controltowerv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/controltower/v1"
	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/dry/environment"
)

// UseHostWithoutMachineIDForTest makes the host have no machine id, as a
// container with no /etc/machine-id has, until the returned function restores
// it. An endpoint id still names the endpoint.
func UseHostWithoutMachineIDForTest() (restore func()) {
	if !testing.Testing() {
		panic("audit: UseHostWithoutMachineIDForTest called outside a test")
	}
	previous := hostEndpointIdentity
	hostEndpointIdentity = func(endpointID string) (*controltowerv1.EndpointIdentity, error) {
		if endpointID == "" {
			return nil, fmt.Errorf("%w: open /etc/machine-id: no such file or directory", endpointsync.ErrNoMachineID)
		}
		return previous(endpointID)
	}
	return func() { hostEndpointIdentity = previous }
}

// UseCloudLoginForTest makes the run have a SafeDep Cloud login when
// loggedIn is true, until the returned function restores the check. A test
// then needs no keychain and no credential variable.
func UseCloudLoginForTest(loggedIn bool) (restore func()) {
	if !testing.Testing() {
		panic("audit: UseCloudLoginForTest called outside a test")
	}
	previous := cloudLoginExists
	cloudLoginExists = func() bool { return loggedIn }
	return func() { cloudLoginExists = previous }
}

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
