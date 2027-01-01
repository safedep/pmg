package config

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/safedep/dry/toolcontract"
	appConfig "github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/contract"
	"github.com/spf13/cobra"
)

func newShowCommand() *cobra.Command {
	var origin bool
	var output *contract.Format
	cmd := &cobra.Command{
		Use:          "show",
		Short:        "Print the effective config. With --origin, print where each value comes from",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			show := appConfig.Show(cmd.Flags().Changed)
			if output.JSON() {
				return contract.Write(cmd.OutOrStdout(), show)
			}
			return writeShowText(cmd.OutOrStdout(), show, origin)
		},
	}
	cmd.Flags().BoolVar(&origin, "origin", false, "Print the layer and the source of each value, and the lock that keeps it. The JSON output always has them")
	output = contract.AddOutputFlag(cmd)
	return cmd
}

func writeShowText(out io.Writer, show toolcontract.ConfigShow, origin bool) error {
	if show.File != "" {
		if _, err := fmt.Fprintf(out, "# config file: %s\n", show.File); err != nil {
			return err
		}
	}
	for _, k := range show.Keys {
		value, err := json.Marshal(k.Value)
		if err != nil {
			return fmt.Errorf("failed to marshal the value of %s: %w", k.Key, err)
		}
		line := fmt.Sprintf("%s = %s", k.Key, value)
		if origin {
			line += "  # " + originText(k)
		}
		if _, err := fmt.Fprintln(out, line); err != nil {
			return err
		}
	}
	return nil
}

func originText(k toolcontract.ConfigKey) string {
	text := string(k.Origin.Layer)
	switch {
	case k.Origin.ContractPath != "":
		text += fmt.Sprintf(" %s revision %d", k.Origin.ContractPath, k.Origin.Revision)
	case k.Origin.Source != "":
		text += " " + k.Origin.Source
	}
	if k.Locked != nil {
		text += ", locked by " + string(k.Locked.By)
	}
	return text
}
