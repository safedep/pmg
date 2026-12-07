package main

import (
	"testing"

	"github.com/safedep/pmg/internal/ui"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
)

func TestUpdateCheckWanted(t *testing.T) {
	root := &cobra.Command{Use: "pmg"}
	npm := &cobra.Command{Use: "npm"}
	npmInstall := &cobra.Command{Use: "install"}
	proxy := &cobra.Command{Use: "proxy"}
	npm.AddCommand(npmInstall)
	root.AddCommand(npm, proxy)

	packageManagerCommands[npm] = true
	t.Cleanup(func() { delete(packageManagerCommands, npm) })

	tests := []struct {
		name      string
		cmd       *cobra.Command
		verbosity ui.VerbosityLevel
		want      bool
	}{
		{"package manager command", npm, ui.VerbosityLevelNormal, true},
		{"sub command of a package manager", npmInstall, ui.VerbosityLevelNormal, true},
		{"other command", proxy, ui.VerbosityLevelNormal, false},
		{"root command", root, ui.VerbosityLevelNormal, false},
		{"silent", npm, ui.VerbosityLevelSilent, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ui.SetVerbosityLevel(tt.verbosity)
			t.Cleanup(func() { ui.SetVerbosityLevel(ui.VerbosityLevelNormal) })
			assert.Equal(t, tt.want, updateCheckWanted(tt.cmd))
		})
	}
}
