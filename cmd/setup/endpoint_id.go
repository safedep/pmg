package setup

import (
	"errors"
	"fmt"

	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudauth"
	"github.com/safedep/pmg/internal/doctor"
)

const checkEndpointID = "endpoint-id"

// noMachineIDAfterLogin says why a host with no machine id is only a warning
// with no login, and when it stops pmg.
const noMachineIDAfterLogin = "After a SafeDep Cloud login, each command that checks in stops"

// endpointIDCheck is the doctor result of the endpoint id that pmg sends to
// SafeDep Cloud. Each other command stops when the id is not valid, so
// doctor fails the check and names the cause. Under global_lockdown, an id
// from the environment that pmg ignores is a warning. Otherwise a VDI pool or
// a runner image that names each machine with a variable merges into one
// endpoint, and nothing tells the administrator.
func endpointIDCheck(cfg *config.RuntimeConfig, local bool) doctor.CheckResult {
	resolved, err := audit.ResolveEndpointID(cfg)
	if err == nil && resolved.ID == "" {
		_, err = audit.NewEndpointIdentityResolver(cfg).Resolve()
	}
	if err != nil {
		message, fix := err.Error(), audit.EndpointIDHelp
		if usefulErr, ok := usefulerror.AsUsefulError(err); ok {
			message, fix = usefulErr.HumanError(), usefulErr.Help()
		}
		if noMachineIDWarns(err, local) {
			return doctor.CheckResult{Status: doctor.StatusWarn, Message: message + ". " + noMachineIDAfterLogin, Fix: fix}
		}
		return doctor.CheckResult{Status: doctor.StatusFail, Message: message, Fix: fix}
	}

	message := "Endpoint id from the machine id"
	if resolved.ID != "" {
		message = fmt.Sprintf("Endpoint id %s from the %s", resolved.ID, endpointIDSourceName(resolved.Source))
	}
	ignored, ok := audit.LockdownIgnoredEndpointIDSource(cfg)
	if !ok {
		return doctor.CheckResult{Status: doctor.StatusPass, Message: message}
	}
	return doctor.CheckResult{
		Status:  doctor.StatusWarn,
		Message: fmt.Sprintf("%s. global_lockdown ignores the %s", message, ignoredSourceName(ignored)),
		Fix: fmt.Sprintf("To name this machine, write its endpoint id to %s, or set cloud.endpoint_id in the managed config",
			endpointsync.ManagedEndpointIDFilePath()),
	}
}

// noMachineIDWarns reports whether err is a host with no machine id that
// doctor only warns about. A --local run reads no credentials, so it warns
// without the login check.
func noMachineIDWarns(err error, local bool) bool {
	if local {
		return errors.Is(err, endpointsync.ErrNoMachineID)
	}
	return audit.NoMachineIDWithoutLogin(err)
}

// ignoredSourceName names the variable, because under global_lockdown
// cloud.endpoint_id comes only from the managed config.
func ignoredSourceName(source endpointsync.EndpointIDSource) string {
	if source == endpointsync.EndpointIDSourceTool {
		return audit.ToolEndpointIDEnvVar + " variable"
	}
	return endpointIDSourceName(source)
}

func endpointIDSourceName(source endpointsync.EndpointIDSource) string {
	switch source {
	case endpointsync.EndpointIDSourceTool:
		return "PMG configuration"
	case endpointsync.EndpointIDSourceVariable:
		return endpointsync.EndpointIDEnvVar + " variable"
	case endpointsync.EndpointIDSourceUserCloudFile:
		return "SafeDep user cloud file " + cloudauth.UserCloudFileName()
	case endpointsync.EndpointIDSourceCI:
		return "CI job"
	case endpointsync.EndpointIDSourceKubernetes:
		return "Kubernetes Pod"
	case endpointsync.EndpointIDSourceFile:
		return "endpoint id file " + endpointsync.ManagedEndpointIDFilePath()
	default:
		return string(source) + " source"
	}
}
