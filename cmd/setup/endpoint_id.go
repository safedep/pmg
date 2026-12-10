package setup

import (
	"fmt"

	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/doctor"
)

const checkEndpointID = "endpoint-id"

// endpointIDResult is the doctor result of the endpoint id that pmg sends to
// SafeDep Cloud. Each other command stops when the id is not valid, so
// doctor fails the check and names the cause.
func endpointIDResult(resolved endpointsync.ResolvedEndpointID, err error) doctor.CheckResult {
	if err != nil {
		message := err.Error()
		if usefulErr, ok := usefulerror.AsUsefulError(err); ok {
			message = usefulErr.HumanError()
		}
		return doctor.CheckResult{Status: doctor.StatusFail, Message: message, Fix: audit.EndpointIDHelp}
	}
	if resolved.ID == "" {
		return doctor.CheckResult{Status: doctor.StatusPass, Message: "Endpoint id from the machine id"}
	}
	return doctor.CheckResult{
		Status:  doctor.StatusPass,
		Message: fmt.Sprintf("Endpoint id %s from the %s", resolved.ID, endpointIDSourceName(resolved.Source)),
	}
}

func endpointIDSourceName(source endpointsync.EndpointIDSource) string {
	switch source {
	case endpointsync.EndpointIDSourceTool:
		return "PMG configuration"
	case endpointsync.EndpointIDSourceVariable:
		return endpointsync.EndpointIDEnvVar + " variable"
	case endpointsync.EndpointIDSourceCI:
		return "CI job"
	case endpointsync.EndpointIDSourceKubernetes:
		return "Kubernetes Pod"
	default:
		return string(source) + " source"
	}
}
