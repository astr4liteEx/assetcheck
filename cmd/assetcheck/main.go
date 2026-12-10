// Command assetcheck checks a project's components against lifecycle and
// vulnerability evidence.
package main

import (
	"context"
	"os"

	"github.com/astr4liteEx/assetcheck/internal/app"
)

func main() {
	os.Exit(app.Run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
