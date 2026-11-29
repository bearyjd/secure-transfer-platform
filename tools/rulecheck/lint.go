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
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// lint runs every rule of the lint command on the module rooted at root.
func lint(ctx context.Context, root string) ([]finding, error) {
	found, err := cryptoImports(root)
	if err != nil {
		return nil, err
	}
	pkgs, err := goList(ctx, root)
	if err != nil {
		return nil, err
	}
	tests, err := testFindings(root, pkgs)
	if err != nil {
		return nil, err
	}
	return append(found, tests...), nil
}

// skipDir reports whether the go command ignores a directory of this name.
func skipDir(name string) bool {
	return strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") ||
		name == "testdata" || name == "vendor"
}

// isCryptoImport reports whether an import path is a cryptography package.
func isCryptoImport(path string) bool {
	for _, p := range []string{"crypto", "golang.org/x/crypto"} {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// cryptoImports reports every import of a cryptography package in a Go file
// outside internal/crypto/. Build constraints are ignored: a file excluded
// from today's build is still checked.
func cryptoImports(root string) ([]finding, error) {
	var found []finding
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, err := relPath(root, path)
		if err != nil {
			return err
		}
		if strings.HasPrefix(rel, "internal/crypto/") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}
		for _, spec := range f.Imports {
			p, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return fmt.Errorf("parse %s: import %s: %w", rel, spec.Path.Value, err)
			}
			if isCryptoImport(p) {
				found = append(found, finding{
					file: rel,
					line: fset.Position(spec.Path.Pos()).Line,
					rule: "crypto-outside-internal-crypto",
					msg:  fmt.Sprintf("import of %s outside internal/crypto; use the wrappers in internal/crypto", p),
				})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return found, nil
}

func relPath(root, path string) (string, error) {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return "", fmt.Errorf("path %s: %w", path, err)
	}
	return filepath.ToSlash(rel), nil
}

// listPackage holds the fields of `go list -json` that lint reads.
type listPackage struct {
	ImportPath   string
	Dir          string
	Export       string
	ForTest      string
	GoFiles      []string
	CgoFiles     []string
	TestGoFiles  []string
	XTestGoFiles []string
	ImportMap    map[string]string
	Module       *struct{ Main bool }
}

// goList lists every package of the module at root, its test variants and
// all their dependencies, each with its compiled export data. A package that
// does not build fails the listing, and so the check.
func goList(ctx context.Context, root string) (map[string]*listPackage, error) {
	args := []string{"list", "-deps", "-test", "-export",
		"-json=ImportPath,Dir,Export,ForTest,GoFiles,CgoFiles,TestGoFiles,XTestGoFiles,ImportMap,Module",
		"./..."}
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = root
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go list: %w\n%s", err, stderr.String())
	}
	pkgs := map[string]*listPackage{}
	dec := json.NewDecoder(&stdout)
	for {
		var p listPackage
		err := dec.Decode(&p)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("go list output: %w", err)
		}
		pkgs[p.ImportPath] = &p
	}
	return pkgs, nil
}

// testFindings type-checks the test files of every package of the main
// module and applies the test rules to them.
func testFindings(root string, pkgs map[string]*listPackage) ([]finding, error) {
	var paths []string
	for id, p := range pkgs {
		if p.Module != nil && p.Module.Main && p.ForTest == "" && !strings.Contains(id, " ") {
			paths = append(paths, id)
		}
	}
	sort.Strings(paths)
	var found []finding
	for _, path := range paths {
		p := pkgs[path]
		if len(p.TestGoFiles) > 0 {
			files := append(append(append([]string{}, p.GoFiles...), p.CgoFiles...), p.TestGoFiles...)
			fs, err := checkTests(root, p.Dir, path, files, p.TestGoFiles, importMap(pkgs, path+" ["+path+".test]"), pkgs)
			if err != nil {
				return nil, err
			}
			found = append(found, fs...)
		}
		if len(p.XTestGoFiles) > 0 {
			fs, err := checkTests(root, p.Dir, path+"_test", p.XTestGoFiles, p.XTestGoFiles, importMap(pkgs, path+"_test ["+path+".test]"), pkgs)
			if err != nil {
				return nil, err
			}
			found = append(found, fs...)
		}
	}
	return found, nil
}

func importMap(pkgs map[string]*listPackage, id string) map[string]string {
	if p, ok := pkgs[id]; ok {
		return p.ImportMap
	}
	return nil
}

// checkTests type-checks one package made of files, all in dir, and applies
// the test rules to those of them named in tests. Imports resolve to the
// export data go list built, through the package's import map, so a test
// sees the same packages the compiler does. Any type error fails the check:
// without types the rules could not see what a call is.
func checkTests(root, dir, pkgPath string, files, tests []string, imap map[string]string,
	pkgs map[string]*listPackage) ([]finding, error) {
	fset := token.NewFileSet()
	isTest := map[string]bool{}
	for _, name := range tests {
		isTest[name] = true
	}
	var parsed, testFiles []*ast.File
	for _, name := range files {
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		parsed = append(parsed, f)
		if isTest[name] {
			testFiles = append(testFiles, f)
		}
	}
	lookup := func(path string) (io.ReadCloser, error) {
		id := path
		if m, ok := imap[path]; ok {
			id = m
		}
		p, ok := pkgs[id]
		if !ok || p.Export == "" {
			return nil, fmt.Errorf("no export data for %s", id)
		}
		return os.Open(p.Export)
	}
	var typeErrs []error
	conf := types.Config{
		Importer:    importer.ForCompiler(fset, "gc", lookup),
		FakeImportC: true,
		Error:       func(err error) { typeErrs = append(typeErrs, err) },
	}
	info := &types.Info{
		Types: map[ast.Expr]types.TypeAndValue{},
		Uses:  map[*ast.Ident]types.Object{},
	}
	_, _ = conf.Check(pkgPath, fset, parsed, info) // every error is in typeErrs
	if len(typeErrs) > 0 {
		return nil, fmt.Errorf("type-check %s: %w", pkgPath, errors.Join(typeErrs...))
	}
	var found []finding
	for _, f := range testFiles {
		rel, err := relPath(root, fset.Position(f.Pos()).Filename)
		if err != nil {
			return nil, err
		}
		found = append(found, testCallFindings(fset, info, f, rel)...)
		found = append(found, retryFindings(fset, info, f, rel)...)
	}
	return found, nil
}

// testCallFindings reports every use of a skip, a sleep or a network call in
// one test file.
func testCallFindings(fset *token.FileSet, info *types.Info, f *ast.File, rel string) []finding {
	selOf := map[*ast.Ident]*ast.SelectorExpr{}
	ast.Inspect(f, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			selOf[s.Sel] = s
		}
		return true
	})
	network := networkFuncs()
	var found []finding
	ast.Inspect(f, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		fn, ok := info.Uses[id].(*types.Func)
		if !ok || fn.Pkg() == nil {
			return true
		}
		at := func(rule, msg string) {
			found = append(found, finding{file: rel, line: fset.Position(id.Pos()).Line, rule: rule, msg: msg})
		}
		pkg, name := fn.Pkg().Path(), fn.Name()
		recv := fn.Type().(*types.Signature).Recv()
		switch {
		case pkg == "testing" && recv != nil && (name == "Skip" || name == "Skipf" || name == "SkipNow"):
			text := name
			if s, ok := selOf[id]; ok {
				text = types.ExprString(s)
			}
			at("test-skip", text+" in a test; a test that cannot run must fail, not skip")
		case pkg == "time" && recv == nil && name == "Sleep":
			at("test-sleep", fn.FullName()+" in a test; wait for the event, not for the clock")
		case network[pkg+"."+receiverName(recv)+name]:
			at("test-network", fn.FullName()+" in a test; tests must not use the network")
		}
		return true
	})
	return found
}

// receiverName returns "T." for a method on T or *T, and "" for a function.
func receiverName(recv *types.Var) string {
	if recv == nil {
		return ""
	}
	t := recv.Type()
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	if n, ok := t.(*types.Named); ok {
		return n.Obj().Name() + "."
	}
	return ""
}

// networkFuncs lists the functions and methods, as "<package>.<name>" or
// "<package>.<type>.<method>", that open a connection, listen, or resolve a
// name.
func networkFuncs() map[string]bool {
	names := map[string][]string{
		"net": {"Dial", "DialTimeout", "DialIP", "DialTCP", "DialUDP", "DialUnix",
			"Listen", "ListenPacket", "ListenIP", "ListenTCP", "ListenUDP", "ListenUnix",
			"ListenUnixgram", "ListenMulticastUDP", "FileConn", "FileListener", "FilePacketConn",
			"LookupAddr", "LookupCNAME", "LookupHost", "LookupIP", "LookupMX", "LookupNS",
			"LookupPort", "LookupSRV", "LookupTXT",
			"Dialer.Dial", "Dialer.DialContext",
			"ListenConfig.Listen", "ListenConfig.ListenPacket",
			"Resolver.LookupAddr", "Resolver.LookupCNAME", "Resolver.LookupHost", "Resolver.LookupIP",
			"Resolver.LookupIPAddr", "Resolver.LookupMX", "Resolver.LookupNS", "Resolver.LookupNetIP",
			"Resolver.LookupPort", "Resolver.LookupSRV", "Resolver.LookupTXT"},
		"net/http": {"Get", "Head", "Post", "PostForm", "ListenAndServe", "ListenAndServeTLS",
			"Serve", "ServeTLS",
			"Client.Do", "Client.Get", "Client.Head", "Client.Post", "Client.PostForm",
			"Server.ListenAndServe", "Server.ListenAndServeTLS", "Server.Serve", "Server.ServeTLS",
			"Transport.RoundTrip"},
		"net/http/httptest": {"NewServer", "NewTLSServer", "NewUnstartedServer"},
		"net/rpc":           {"Dial", "DialHTTP", "DialHTTPPath"},
		"net/rpc/jsonrpc":   {"Dial"},
		"net/smtp":          {"Dial", "SendMail"},
		"crypto/tls":        {"Dial", "DialWithDialer", "Listen", "Dialer.Dial", "Dialer.DialContext"},
		"log/syslog":        {"Dial"},
	}
	set := map[string]bool{}
	for pkg, list := range names {
		for _, n := range list {
			set[pkg+"."+n] = true
		}
	}
	return set
}

// retryFindings reports every loop in one test file that ends when an error
// is nil, or goes round again when it is not: a retry.
func retryFindings(fset *token.FileSet, info *types.Info, f *ast.File, rel string) []finding {
	errType := types.Universe.Lookup("error").Type().Underlying().(*types.Interface)
	var found []finding
	ast.Inspect(f, func(n ast.Node) bool {
		var body *ast.BlockStmt
		switch loop := n.(type) {
		case *ast.ForStmt:
			body = loop.Body
		case *ast.RangeStmt:
			// Ranging over a collection visits each element once; ranging
			// over a count or a function repeats the same thing.
			if tv, ok := info.Types[loop.X]; ok {
				if b, ok := tv.Type.Underlying().(*types.Basic); ok && b.Info()&types.IsInteger != 0 {
					body = loop.Body
				}
			}
		}
		if body == nil {
			return true
		}
		inspectLoopBody(body, func(s *ast.IfStmt) {
			cond, ok := s.Cond.(*ast.BinaryExpr)
			if !ok || (cond.Op != token.EQL && cond.Op != token.NEQ) {
				return
			}
			errSide := nilComparison(info, cond, errType)
			if errSide == nil {
				return
			}
			var desc string
			switch {
			case cond.Op == token.EQL && endsLoop(s.Body):
				desc = types.ExprString(errSide) + " == nil ends the loop"
			case cond.Op == token.NEQ && continuesLoop(s.Body):
				desc = types.ExprString(errSide) + " != nil goes round the loop again"
			default:
				return
			}
			found = append(found, finding{
				file: rel,
				line: fset.Position(s.Pos()).Line,
				rule: "test-retry",
				msg:  desc + " in a test; a test that passes sometimes is failing, so fix the cause, do not retry",
			})
		})
		return true
	})
	return found
}

// inspectLoopBody calls fn for every if statement in a loop body that belongs
// to that loop: not inside a nested loop, a switch or select (where a break
// leaves the switch), or a function literal.
func inspectLoopBody(body *ast.BlockStmt, fn func(*ast.IfStmt)) {
	ast.Inspect(body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.FuncLit, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
			return false
		case *ast.IfStmt:
			fn(s)
		}
		return true
	})
}

// nilComparison returns the error side of "x == nil" or "x != nil", or nil.
func nilComparison(info *types.Info, cond *ast.BinaryExpr, errType *types.Interface) ast.Expr {
	isNil := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		if !ok {
			return false
		}
		_, ok = info.Uses[id].(*types.Nil)
		return ok
	}
	isErr := func(e ast.Expr) bool {
		tv, ok := info.Types[e]
		return ok && tv.Type != nil && types.Implements(tv.Type, errType) && types.IsInterface(tv.Type)
	}
	switch {
	case isNil(cond.Y) && isErr(cond.X):
		return cond.X
	case isNil(cond.X) && isErr(cond.Y):
		return cond.Y
	}
	return nil
}

// endsLoop reports whether a block's own statements break out of the loop or
// return.
func endsLoop(b *ast.BlockStmt) bool {
	for _, s := range b.List {
		switch s := s.(type) {
		case *ast.ReturnStmt:
			return true
		case *ast.BranchStmt:
			if s.Tok == token.BREAK || s.Tok == token.GOTO {
				return true
			}
		}
	}
	return false
}

// continuesLoop reports whether a block's own statements continue the loop.
func continuesLoop(b *ast.BlockStmt) bool {
	for _, s := range b.List {
		if br, ok := s.(*ast.BranchStmt); ok && br.Tok == token.CONTINUE {
			return true
		}
	}
	return false
}
