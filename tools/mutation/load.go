package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"path"
	"runtime"
	"strings"
)

// listed is what go list says about one package.
type listed struct {
	ImportPath string
	Export     string
	GoFiles    []string
	CgoFiles   []string
	ImportMap  map[string]string
	Module     *struct{ GoVersion string }
	DepOnly    bool
}

// loaded is one package of the change's tree with its types, which say which
// edits make sense and which of them the compiler would take.
type loaded struct {
	fset      *token.FileSet
	path      string
	goVersion string
	// names is the files the package is built from, by their paths in the
	// tree, in the order go list gives them.
	names []string
	files map[string]*ast.File
	src   map[string][]byte
	imp   types.Importer
	// info holds the types of the files as they are, nil for a package that
	// uses cgo.
	info *types.Info
}

// decodeList reads the output of go list -json: the package asked for and the
// export data of every package listed.
func decodeList(data []byte) (target listed, exports map[string]string, err error) {
	exports = map[string]string{}
	found := 0
	d := json.NewDecoder(bytes.NewReader(data))
	for {
		var p listed
		if err := d.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return listed{}, nil, fmt.Errorf("decode the output of go list: %w", err)
		}
		exports[p.ImportPath] = p.Export
		if !p.DepOnly {
			target, found = p, found+1
		}
	}
	if found != 1 {
		return listed{}, nil, fmt.Errorf("go list named %d packages where one was asked for", found)
	}
	return target, exports, nil
}

// pattern is the argument that names the package in dir to the go command.
func pattern(dir string) string {
	if dir == "." {
		return "."
	}
	return "./" + dir
}

// load reads the package in dir of the tree and checks its types. problem says
// why the package as it is cannot be built; an error means the go command
// could not be asked.
func load(ctx context.Context, goTool goRunner, head tree, dir string) (pkg *loaded, problem string, err error) {
	stdout, stderr, status, err := goTool(ctx, head.root, nil, "list", "-export", "-deps",
		"-json=ImportPath,Export,GoFiles,CgoFiles,ImportMap,Module,DepOnly", pattern(dir))
	if err != nil {
		return nil, "", fmt.Errorf("list the package in %s: %w", dir, err)
	}
	if status != 0 {
		return nil, fmt.Sprintf("go list exited %d: %s", status, strings.TrimSpace(string(stderr))), nil
	}
	target, exports, err := decodeList(stdout)
	if err != nil {
		return nil, "", fmt.Errorf("list the package in %s: %w", dir, err)
	}
	pkg = &loaded{fset: token.NewFileSet(), path: target.ImportPath,
		files: map[string]*ast.File{}, src: map[string][]byte{}}
	// With cgo, the types are of code the go command writes first.
	if len(target.CgoFiles) > 0 {
		return pkg, "", nil
	}
	if target.Module != nil && target.Module.GoVersion != "" {
		pkg.goVersion = "go" + target.Module.GoVersion
	}
	pkg.imp = importer.ForCompiler(pkg.fset, "gc", func(imported string) (io.ReadCloser, error) {
		if mapped, ok := target.ImportMap[imported]; ok {
			imported = mapped
		}
		name := exports[imported]
		if name == "" {
			return nil, fmt.Errorf("go list gave no export data for %q", imported)
		}
		return os.Open(name) //nolint:gosec // G304: a file go list named in the build cache
	})
	var files []*ast.File
	for _, name := range target.GoFiles {
		rel := path.Join(dir, name)
		file, ok := head.files[rel]
		if !ok {
			return nil, "", fmt.Errorf("go list names %s, which the tree does not hold", rel)
		}
		parsed, err := parser.ParseFile(pkg.fset, rel, file.src, parser.SkipObjectResolution)
		if err != nil {
			return nil, err.Error(), nil
		}
		pkg.names = append(pkg.names, rel)
		pkg.files[rel], pkg.src[rel] = parsed, file.src
		files = append(files, parsed)
	}
	pkg.info = &types.Info{
		Types: map[ast.Expr]types.TypeAndValue{},
		Defs:  map[*ast.Ident]types.Object{},
		Uses:  map[*ast.Ident]types.Object{},
	}
	if err := pkg.check(files, pkg.info); err != nil {
		return nil, err.Error(), nil
	}
	return pkg, "", nil
}

// typeCheck is how the types of the package are checked.
func (l *loaded) typeCheck() types.Config {
	return types.Config{Importer: l.imp, GoVersion: l.goVersion, Sizes: types.SizesFor("gc", runtime.GOARCH)}
}

// check checks the types of the package made of files, up to the first fault.
func (l *loaded) check(files []*ast.File, info *types.Info) error {
	conf := l.typeCheck()
	if _, err := conf.Check(l.path, l.fset, files, info); err != nil {
		return fmt.Errorf("check the types of %s: %w", l.path, err)
	}
	return nil
}

// accepts reports whether the package with the edit made parses and its types
// check, as far as go/types says.
func (l *loaded) accepts(m mutant) bool {
	edited, faults := l.diagnose(m)
	return edited != nil && len(faults) == 0
}

// diagnose is the edited file and every fault the type checker finds in the
// package with it. The file is nil if the edit does not parse, or if the check
// fails without saying where.
func (l *loaded) diagnose(m mutant) (*ast.File, []types.Error) {
	edited, err := parser.ParseFile(l.fset, m.file, m.apply(l.src[m.file]), parser.SkipObjectResolution)
	if err != nil {
		return nil, nil
	}
	files := make([]*ast.File, len(l.names))
	for i, name := range l.names {
		files[i] = l.files[name]
		if name == m.file {
			files[i] = edited
		}
	}
	var faults []types.Error
	unplaced := false
	conf := l.typeCheck()
	conf.Error = func(err error) {
		var fault types.Error
		if errors.As(err, &fault) {
			faults = append(faults, fault)
		} else {
			unplaced = true
		}
	}
	_, err = conf.Check(l.path, l.fset, files, nil)
	if unplaced || (err != nil && len(faults) == 0) {
		return nil, nil
	}
	return edited, faults
}
