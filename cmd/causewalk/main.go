// Command causewalk is an infrastructure diagnostic engine for humans and AI agents.
package main

import (
	"os"

	"github.com/causewalk/causewalk/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
