// Package app holds assetcheck's command table. Check is a filter that never
// prompts; resolve asks the questions a person must answer and saves them on
// the component records it emits.
package app

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/astr4liteEx/chainkit/cli"
	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/assetcheck/internal/assessment"
	"github.com/astr4liteEx/assetcheck/internal/command"
)

// Version is a development build's version; the shared release script stamps
// it from the tag.
var Version = "dev"

// NewTool describes the command once.
func NewTool() *cli.Tool {
	t := &cli.Tool{
		Name:    "assetcheck",
		Summary: "Check a project's components for outdated, unsupported or vulnerable software and hardware",
		Long: "assetcheck judges a project's components from assetlist records. check reads\n" +
			"records and emits one assetcycle-assessment for each component, passing other\n" +
			"records and every upstream problem through. It never prompts or fetches. resolve\n" +
			"asks the product-choice and hardware-approval questions, and writes the\n" +
			"answers on the component records it emits.",
		Version: Version,
		SchemaVersions: map[string]int{
			assessment.Kind:        assessment.SchemaVersion,
			resolutionKind:         resolutionSchemaVersion,
			record.KindComponent:   1,
			record.KindObservation: 1,
			record.KindProblem:     1,
		},
		Commands: []*cobra.Command{checkCommand(), resolveCommand()},
	}
	return t
}

// Run is the whole program apart from the process's streams.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return cli.Run(ctx, NewTool(), args, stdin, stdout, stderr)
}

func checkCommand() *cobra.Command {
	cmd := commandEntry(
		"check",
		"Judge components and emit assessments; never prompt",
		"assetcheck check --sources sources --vulnx vulnx < components.jsonl",
		[]string{record.RoleFilter},
		"component,observation,inventory-component,problem",
		assessment.Kind+",problem",
	)
	cmd.Flags().String("sources", "", "Ask this source-platform command for lifecycle facts")
	cmd.Flags().String("knowledgebase", "", "Removed; use --sources (kept only for a clear compatibility error)")
	cmd.Flags().String("vulnx", "", "Ask this vulnx command for matching CVEs")
	cmd.Flags().String("at", "", "Judge at this time (RFC 3339 or YYYY-MM-DD; default now)")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if len(args) > 0 {
			return cli.Usagef("takes no arguments; read records on stdin")
		}
		now, err := evaluationTime(flag(cmd, "at"))
		if err != nil {
			return cli.Usagef("%v", err)
		}
		if name := flag(cmd, "knowledgebase"); name != "" {
			return cli.Usagef("--knowledgebase was removed in 03.6; use --sources <command> for lifecycle facts (the knowledgebase lifecycle command is removed in 02.7)")
		}
		opts := CheckOptions{Now: now}
		if name := flag(cmd, "sources"); name != "" {
			opts.Sources = &command.Sources{Command: name}
		}
		if name := flag(cmd, "vulnx"); name != "" {
			opts.Vulnx = &command.Vulnx{Command: name}
		}
		if code := Check(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr(), opts); code != 0 {
			return cli.Exit(code, nil)
		}
		return nil
	}
	return cmd
}

func resolveCommand() *cobra.Command {
	cmd := commandEntry(
		"resolve",
		"Ask product and hardware questions and save the answers on components",
		"assetcheck resolve --sources sources < components.jsonl",
		[]string{record.RoleFilter},
		"component,inventory-component,observation,problem",
		resolutionKind+",component,problem",
	)
	cmd.Flags().String("sources", "", "Ask this source-platform command which candidates its answer means")
	cmd.Flags().String("knowledgebase", "", "Removed; use --sources (kept only for a clear compatibility error)")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if len(args) > 0 {
			return cli.Usagef("takes no arguments; read records on stdin")
		}
		if name := flag(cmd, "knowledgebase"); name != "" {
			return cli.Usagef("--knowledgebase was removed in 03.6; use --sources <command> for lifecycle evidence (the knowledgebase lifecycle command is removed in 02.7)")
		}
		opts := ResolveOptions{}
		if name := flag(cmd, "sources"); name != "" {
			opts.Sources = &command.Sources{Command: name}
		}
		if code := Resolve(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr(), opts); code != 0 {
			return cli.Exit(code, nil)
		}
		return nil
	}
	return cmd
}

func commandEntry(use, short, example string, roles []string, reads, emits string) *cobra.Command {
	return &cobra.Command{
		Use:          use,
		Short:        short,
		Example:      example,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		Annotations: map[string]string{
			cli.InputAnnotation:  "records",
			cli.OutputAnnotation: "records",
			cli.RolesAnnotation:  strings.Join(roles, ","),
			cli.ReadsAnnotation:  reads,
			cli.EmitsAnnotation:  emits,
		},
	}
}

func flag(cmd *cobra.Command, name string) string {
	value, _ := cmd.Flags().GetString(name)
	return value
}

// evaluationTime reads --at as an RFC 3339 time or a date in UTC. Empty means
// now, so check stays useful in a pipeline; tests pass a fixed time.
func evaluationTime(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Now().UTC(), nil
	}
	if at, err := time.Parse(time.RFC3339, value); err == nil {
		return at.UTC(), nil
	}
	if at, err := time.Parse(time.DateOnly, value); err == nil {
		return at.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("--at is not an RFC 3339 time or a date: %q", value)
}
