//go:build !windows

package shim

import (
	"fmt"
	"strings"

	"github.com/safedep/dry/toolcontract"
	"github.com/safedep/pmg/internal/alias"
	"github.com/safedep/pmg/internal/contract"
	"github.com/safedep/pmg/internal/platform"
)

func shimFileName(pm string) string { return pm }

// parseShimBinary reads the pmg path out of the PMG_BIN line of a sh shim.
func parseShimBinary(content string) (string, bool) {
	return parseShimPMGBin(content)
}

func shimScript(pmgBin, pm string) string {
	return fmt.Sprintf(`#!/bin/sh
%[1]s
%[2]s=%[3]s
if [ ! -x "$%[2]s" ]; then
  echo "[pmg] error: PMG binary not found or not executable: $%[2]s" >&2
  echo "[pmg] error: run 'pmg setup install' again or remove shims with 'pmg setup remove'" >&2
  exit 127
fi
PMG_SHIM_PATH=$(cd -- "$(dirname -- "$0")" && pwd)/$(basename -- "$0")
export PMG_SHIM_PATH
exec "$%[2]s" %[4]s "$@"
`, shimScriptMarker, shimPMGBinVar, platform.ShellQuote(pmgBin), pm)
}

// The shim directory reaches PATH through each shell's rc file.
func (m *ShimManager) installPath() error { return m.addPathToShells() }

func (m *ShimManager) removePath() error { return m.removePathFromShells() }

func (m *ShimManager) pathInstalled() (bool, error) {
	return len(m.rcFilesWithPath()) > 0, nil
}

func (m *ShimManager) userPathFootprint() []toolcontract.Wrote {
	var entries []toolcontract.Wrote
	for _, path := range m.rcFilesWithPath() {
		entries = append(entries, toolcontract.Wrote{Kind: contract.WroteShellBlock, Path: path})
	}
	return entries
}

func (m *ShimManager) rcFilesWithPath() []string {
	return alias.RcFilesWith(m.config.Shells, m.config.HomeDir, func(line string) bool {
		return strings.Contains(line, shimMarker)
	})
}
