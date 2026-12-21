// export-authz-model renders the canonical content-pinned OpenFGA model
// without connecting to any infrastructure.
package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/7K-Inari/inari-server/internal/authz"
)

func run(out io.Writer) error {
	encoded, err := authz.MarshalModelV1Export()
	if err != nil {
		return fmt.Errorf("render authorization model: %w", err)
	}
	_, err = out.Write(encoded)
	return err
}

func main() {
	out := io.Writer(os.Stdout)
	if len(os.Args) > 1 {
		file, err := os.Create(os.Args[1])
		if err != nil {
			slog.Error("create output file", "error", err)
			os.Exit(1)
		}
		defer func() { _ = file.Close() }()
		out = file
	}
	if err := run(out); err != nil {
		slog.Error("export-authz-model", "error", err)
		os.Exit(1)
	}
}
