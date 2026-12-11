package main

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
)

// An endpoint id that is not valid must not keep a user from stopping a
// running proxy, from setting an id that repairs it, or from a command that
// does not check in. Installs, proxy start and cloud sync still stop before
// they check in.
func TestEndpointIDCheckWanted(t *testing.T) {
	root := &cobra.Command{Use: "pmg"}
	npm := &cobra.Command{Use: "npm"}
	proxy := &cobra.Command{Use: "proxy"}
	proxyStart := &cobra.Command{Use: "start"}
	proxyStop := &cobra.Command{Use: "stop"}
	proxyStatus := &cobra.Command{Use: "status"}
	version := &cobra.Command{Use: "version"}
	completion := &cobra.Command{Use: "completion"}
	completionBash := &cobra.Command{Use: "bash"}
	cloud := &cobra.Command{Use: "cloud"}
	cloudLogin := &cobra.Command{Use: "login"}
	cloudLogout := &cobra.Command{Use: "logout"}
	cloudSync := &cobra.Command{Use: "sync"}
	sandbox := &cobra.Command{Use: "sandbox"}
	sandboxStatus := &cobra.Command{Use: "status"}
	setup := &cobra.Command{Use: "setup"}
	setupDoctor := &cobra.Command{Use: "doctor"}
	config := &cobra.Command{Use: "config"}
	configSet := &cobra.Command{Use: "set"}
	configEdit := &cobra.Command{Use: "edit"}
	internal := &cobra.Command{Use: "sandbox-exec", Hidden: true}
	proxy.AddCommand(proxyStart, proxyStop, proxyStatus)
	completion.AddCommand(completionBash)
	cloud.AddCommand(cloudLogin, cloudLogout, cloudSync)
	sandbox.AddCommand(sandboxStatus)
	setup.AddCommand(setupDoctor)
	config.AddCommand(configSet, configEdit)
	root.AddCommand(npm, proxy, setup, config, internal, version, completion, cloud, sandbox)

	tests := []struct {
		name string
		cmd  *cobra.Command
		want bool
	}{
		{"package manager command", npm, true},
		{"proxy start", proxyStart, true},
		{"proxy stop", proxyStop, false},
		{"proxy status", proxyStatus, false},
		{"version", version, false},
		{"completion bash", completionBash, false},
		{"cloud login", cloudLogin, false},
		{"cloud logout", cloudLogout, false},
		{"cloud sync", cloudSync, true},
		{"a status command that is not proxy status", sandboxStatus, true},
		{"setup subcommand", setupDoctor, false},
		{"config set", configSet, false},
		{"config edit", configEdit, false},
		{"internal command", internal, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, endpointIDCheckWanted(tt.cmd))
		})
	}
}
