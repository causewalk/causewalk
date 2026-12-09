// Package rules embeds StackDoctor's built-in diagnostic rules.
//
// Rules live in builtin/<provider>/<name>.yaml; see ARCHITECTURE.md §7.1 for the
// format and AGENTS.md §6 for how to add one.
package rules

import (
	"embed"
	"io/fs"
)

//go:embed builtin
var builtin embed.FS

// Builtin returns the built-in rules as a file system rooted at builtin/.
func Builtin() fs.FS {
	sub, err := fs.Sub(builtin, "builtin")
	if err != nil {
		panic(err) // the directory is embedded at compile time
	}
	return sub
}
