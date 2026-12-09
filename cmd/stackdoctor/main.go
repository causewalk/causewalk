// Command stackdoctor is an infrastructure diagnostic engine for humans and AI agents.
package main

import (
	"os"

	"github.com/stackdoctor/stackdoctor/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
