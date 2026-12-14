package queue

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"
)

// TestOnlyDurableGoChangesTheDisk holds the package to what the kill tests rest
// on: no other file calls anything that changes a file system, so that no change
// is made untold. It reads names, so it does not see a call made through a
// function value.
func TestOnlyDurableGoChangesTheDisk(t *testing.T) {
	changes := []string{
		"Chmod", "Chown", "Chtimes", "Copy", "CopyFS", "Create", "CreateTemp", "Lchown", "Link", "Mkdir", "MkdirAll",
		"MkdirTemp", "Receive", "Remove", "RemoveAll", "Rename", "Renameat", "Symlink", "Sync", "Truncate", "Unlink",
		"Write", "WriteAt", "WriteFile", "WriteString",
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name == "durable.go" {
			continue
		}
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		read++
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			called := selector.Sel.Name
			if slices.Contains(changes, called) {
				t.Errorf("%s calls %s: a change of the disk belongs in durable.go", set.Position(call.Pos()), called)
			}
			// A file may be opened to read, and nothing else.
			if called == "OpenFile" {
				ast.Inspect(call, func(inner ast.Node) bool {
					if flag, ok := inner.(*ast.Ident); ok && slices.Contains(
						[]string{"O_APPEND", "O_CREATE", "O_RDWR", "O_TRUNC", "O_WRONLY"}, flag.Name) {
						t.Errorf("%s opens a file with %s outside durable.go", set.Position(call.Pos()), flag.Name)
					}
					return true
				})
			}
			return true
		})
	}
	if read < 5 {
		t.Fatalf("only %d files were read", read)
	}
}
