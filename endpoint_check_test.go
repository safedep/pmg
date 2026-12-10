package main

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
)

// An endpoint id that is not valid must not keep a user from stopping a
// running proxy or from setting an id that repairs it. Installs and proxy
// start still stop before they check in.
func TestEndpointIDCheckWanted(t *testing.T) {
	root := &cobra.Command{Use: "pmg"}
	npm := &cobra.Command{Use: "npm"}
	proxy := &cobra.Command{Use: "proxy"}
	proxyStart := &cobra.Command{Use: "start"}
	proxyStop := &cobra.Command{Use: "stop"}
	setup := &cobra.Command{Use: "setup"}
	setupDoctor := &cobra.Command{Use: "doctor"}
	config := &cobra.Command{Use: "config"}
	configSet := &cobra.Command{Use: "set"}
	configEdit := &cobra.Command{Use: "edit"}
	internal := &cobra.Command{Use: "sandbox-exec", Hidden: true}
	proxy.AddCommand(proxyStart, proxyStop)
	setup.AddCommand(setupDoctor)
	config.AddCommand(configSet, configEdit)
	root.AddCommand(npm, proxy, setup, config, internal)

	tests := []struct {
		name string
		cmd  *cobra.Command
		want bool
	}{
		{"package manager command", npm, true},
		{"proxy start", proxyStart, true},
		{"proxy stop", proxyStop, false},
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
