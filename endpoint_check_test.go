package main

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
)

// An endpoint id that is not valid must not keep a user from stopping a
// running proxy. Installs and proxy start still stop before they check in.
func TestEndpointIDCheckWanted(t *testing.T) {
	root := &cobra.Command{Use: "pmg"}
	npm := &cobra.Command{Use: "npm"}
	proxy := &cobra.Command{Use: "proxy"}
	proxyStart := &cobra.Command{Use: "start"}
	proxyStop := &cobra.Command{Use: "stop"}
	setup := &cobra.Command{Use: "setup"}
	setupDoctor := &cobra.Command{Use: "doctor"}
	internal := &cobra.Command{Use: "sandbox-exec", Hidden: true}
	proxy.AddCommand(proxyStart, proxyStop)
	setup.AddCommand(setupDoctor)
	root.AddCommand(npm, proxy, setup, internal)

	tests := []struct {
		name string
		cmd  *cobra.Command
		want bool
	}{
		{"package manager command", npm, true},
		{"proxy start", proxyStart, true},
		{"proxy stop", proxyStop, false},
		{"setup subcommand", setupDoctor, false},
		{"internal command", internal, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, endpointIDCheckWanted(tt.cmd))
		})
	}
}
