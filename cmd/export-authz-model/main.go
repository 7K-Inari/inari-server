// export-authz-model renders the canonical content-pinned OpenFGA model
// without connecting to any infrastructure.
package main

import (
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func run(out io.Writer, releases ...string) error {
	release := "v1"
	if len(releases) > 1 {
		return fmt.Errorf("render authorization model: multiple releases specified")
	}
	if len(releases) == 1 {
		release = releases[0]
	}
	var encoded []byte
	var err error
	switch release {
	case "v1":
		encoded, err = authz.MarshalModelV1Export()
	case "v2":
		encoded, err = authz.MarshalModelV2Export()
	default:
		return fmt.Errorf("render authorization model: unknown release %q", release)
	}
	if err != nil {
		return fmt.Errorf("render authorization model: %w", err)
	}
	_, err = out.Write(encoded)
	return err
}

func main() {
	flags := flag.NewFlagSet("export-authz-model", flag.ContinueOnError)
	release := flags.String("release", "v1", "authorization model release (v1 or v2)")
	if err := flags.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if *release != "v1" && *release != "v2" {
		slog.Error("export-authz-model", "error", fmt.Sprintf("unknown release %q", *release))
		os.Exit(1)
	}
	if flags.NArg() > 1 {
		slog.Error("export-authz-model", "error", "expected at most one output file")
		os.Exit(2)
	}
	out := io.Writer(os.Stdout)
	if flags.NArg() == 1 {
		file, err := os.Create(flags.Arg(0))
		if err != nil {
			slog.Error("create output file", "error", err)
			os.Exit(1)
		}
		defer func() { _ = file.Close() }()
		out = file
	}
	if err := run(out, *release); err != nil {
		slog.Error("export-authz-model", "error", err)
		os.Exit(1)
	}
}
