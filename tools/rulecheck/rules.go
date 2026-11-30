package main

// The rules about what a test calls: skips (rule 5), waiting for the clock
// (rule 5) and the network (rule 6).

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"
)

// testCallFindings reports every skip, sleep and network use in one file.
func testCallFindings(fset *token.FileSet, info *types.Info, f *ast.File, rel string) []finding {
	var found []finding
	report := func(pos token.Pos, rule, msg string) {
		// Acceptance tests talk to the programs under test over loopback.
		// Source does not say which address a call reaches: make runs the
		// checks only where loopback is the one network interface.
		if rule == "test-network" && inAcceptance(rel) {
			return
		}
		found = append(found, finding{file: rel, line: fset.Position(pos).Line, rule: rule, msg: msg})
	}
	useFindings(info, f, report)
	flagFindings(info, f, report)
	argsFindings(info, f, report)
	testMainFindings(info, f, report)
	timerFindings(info, f, report)
	return found
}

type reporter func(pos token.Pos, rule, msg string)

const (
	skipAdvice    = "a test that cannot run must fail, not skip"
	sleepAdvice   = " in a test; wait for the event, not for the clock"
	networkAdvice = " in a test; tests must not use the network"
)

// useFindings reports every mention of a function or variable that skips,
// sleeps or uses the network, called or not: a method value is a mention.
func useFindings(info *types.Info, f *ast.File, report reporter) {
	selOf := map[*ast.Ident]*ast.SelectorExpr{}
	ast.Inspect(f, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			selOf[s.Sel] = s
		}
		return true
	})
	network := networkFuncs()
	handsOn := roundTripBodies(f)
	ast.Inspect(f, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		if v, ok := info.Uses[id].(*types.Var); ok && v.Pkg() != nil && v.Pkg().Path() == "net/http" &&
			v.Parent() == v.Pkg().Scope() && (v.Name() == "DefaultClient" || v.Name() == "DefaultTransport") {
			report(id.Pos(), "test-network", "net/http."+v.Name()+networkAdvice)
		}
		fn, ok := info.Uses[id].(*types.Func)
		if !ok || fn.Pkg() == nil {
			return true
		}
		sig, ok := fn.Type().(*types.Signature)
		if !ok {
			return true
		}
		pkg, name, recv := fn.Pkg().Path(), fn.Name(), sig.Recv()
		text := name
		if s, ok := selOf[id]; ok {
			text = types.ExprString(s)
		}
		switch {
		case recv != nil && isSkip(pkg, name, sig):
			report(id.Pos(), "test-skip", text+" in a test; "+skipAdvice)
		case pkg == "runtime" && recv == nil && name == "Goexit":
			report(id.Pos(), "test-skip", "runtime.Goexit in a test ends it without failing it; "+skipAdvice)
		case recv == nil && (name == "Sleep" || name == "AfterFunc") && pkg == "time",
			recv == nil && name == "Nanosleep" && (pkg == "syscall" || pkg == "golang.org/x/sys/unix"):
			report(id.Pos(), "test-sleep", fn.FullName()+sleepAdvice)
		case network[pkg+"."+receiverName(recv)+name]:
			key := pkg + "." + receiverName(recv) + name
			s := selOf[id]
			msg := fn.FullName() + networkAdvice
			switch {
			case strings.HasPrefix(key, "net/http.Client."):
				if s != nil && isTestServerClient(info, s.X) {
					return true
				}
				msg += " (for a server in memory, write <server>.Client()." + name + " where it is used)"
			case key == "net/http.RoundTripper.RoundTrip":
				if s != nil && isTestServerTransport(info, s.X) || within(handsOn, id.Pos()) {
					return true
				}
			}
			report(id.Pos(), "test-network", msg)
		}
		return true
	})
}

// isTestServerClient reports whether an expression is written as a call of
// (*httptest.Server).Client. The client of a server made by NewTestServer
// dials that server in memory, whatever the address; every other way to make a
// server, and starting one, is reported on its own.
func isTestServerClient(info *types.Info, e ast.Expr) bool {
	call, ok := ast.Unparen(e).(*ast.CallExpr)
	if !ok {
		return false
	}
	fn := calledFunc(info, call)
	return fn != nil && fn.FullName() == "(*net/http/httptest.Server).Client"
}

// isTestServerTransport reports whether an expression is written as the
// Transport of such a client.
func isTestServerTransport(info *types.Info, e ast.Expr) bool {
	sel, ok := ast.Unparen(e).(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Transport" && isTestServerClient(info, sel.X)
}

// roundTripBodies returns the bodies of the file's own RoundTrip methods. A
// round tripper of the test's own may hand a request to the one it wraps:
// whoever calls it, or the client that holds it, is judged.
func roundTripBodies(f *ast.File) []*ast.BlockStmt {
	var bodies []*ast.BlockStmt
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv != nil && fn.Body != nil && fn.Name.Name == "RoundTrip" {
			bodies = append(bodies, fn.Body)
		}
	}
	return bodies
}

func within(blocks []*ast.BlockStmt, pos token.Pos) bool {
	return slices.ContainsFunc(blocks, func(b *ast.BlockStmt) bool { return b.Pos() < pos && pos < b.End() })
}

// isSkip reports whether a method skips a test: testing's own, or one of the
// same name and signature on an interface, which *testing.T satisfies.
func isSkip(pkg, name string, sig *types.Signature) bool {
	if name != "Skip" && name != "Skipf" && name != "SkipNow" {
		return false
	}
	if pkg == "testing" {
		return true
	}
	if !types.IsInterface(sig.Recv().Type()) || sig.Results().Len() != 0 {
		return false
	}
	params := sig.Params()
	anys := func(i int) bool {
		s, ok := params.At(i).Type().(*types.Slice)
		if !ok || !sig.Variadic() {
			return false
		}
		in, ok := s.Elem().Underlying().(*types.Interface)
		return ok && in.Empty()
	}
	switch name {
	case "SkipNow":
		return params.Len() == 0
	case "Skip":
		return params.Len() == 1 && anys(0)
	default:
		return params.Len() == 2 && types.Identical(params.At(0).Type(), types.Typ[types.String]) && anys(1)
	}
}

// flagFindings reports every way to one of go test's own flags, such as
// test.skip or test.run, which leave tests out. They are registered on the
// command line's flag set, so what is reported is that set itself, a visit of
// its flags, and flag.Set or flag.Lookup of a test.* name, of a name that is
// not a constant, or as a value.
func flagFindings(info *types.Info, f *ast.File, report reporter) {
	calls := map[*ast.Ident]*ast.CallExpr{}
	ast.Inspect(f, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if id := calledIdent(call); id != nil {
				calls[id] = call
			}
		}
		return true
	})
	ast.Inspect(f, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		o := info.Uses[id]
		if o == nil || o.Pkg() == nil || o.Pkg().Path() != "flag" || o.Parent() != o.Pkg().Scope() {
			return true // not a package-level name of flag (a method has no parent scope)
		}
		const chooses = " in a test chooses which tests run or count; "
		switch o.Name() {
		case "CommandLine", "Visit", "VisitAll":
			report(id.Pos(), "test-skip", "flag."+o.Name()+" reaches go test's own flags, and using it"+
				chooses+skipAdvice)
		case "Set", "Lookup":
			name, constantName := "", false
			if call := calls[id]; call != nil && len(call.Args) > 0 {
				if tv := info.Types[call.Args[0]]; tv.Value != nil && tv.Value.Kind() == constant.String {
					name, constantName = constant.StringVal(tv.Value), true
				}
			}
			switch {
			case !constantName:
				report(id.Pos(), "test-skip", "flag."+o.Name()+" of a name this check cannot read can reach "+
					"go test's own flags, and using it"+chooses+skipAdvice+" (call it with a constant name)")
			case strings.HasPrefix(name, "test."):
				report(id.Pos(), "test-skip", "flag."+o.Name()+" of "+name+chooses+skipAdvice)
			}
		}
		return true
	})
}

// argsFindings reports a change to os.Args, from which go test reads its flags:
// an argument added or rewritten before the tests start chooses which of them
// run. Reading it is not reported, nor a change inside the branch of a helper
// process.
func argsFindings(info *types.Info, f *ast.File, report reporter) {
	// isArgs reports whether an expression is os.Args or a part of it.
	isArgs := func(e ast.Expr) bool {
		for {
			var id *ast.Ident
			switch x := ast.Unparen(e).(type) {
			case *ast.IndexExpr:
				e = x.X
				continue
			case *ast.SliceExpr:
				e = x.X
				continue
			case *ast.Ident:
				id = x
			case *ast.SelectorExpr:
				id = x.Sel
			default:
				return false
			}
			v, ok := info.Uses[id].(*types.Var)
			return ok && v.Pkg() != nil && v.Pkg().Path() == "os" && v.Name() == "Args" &&
				v.Parent() == v.Pkg().Scope()
		}
	}
	// writes returns the expressions through which a node changes os.Args.
	writes := func(n ast.Node) []ast.Expr {
		switch x := n.(type) {
		case *ast.AssignStmt:
			return x.Lhs
		case *ast.RangeStmt:
			if x.Tok == token.ASSIGN {
				return []ast.Expr{x.Key, x.Value}
			}
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				return []ast.Expr{x.X}
			}
		case *ast.CallExpr:
			id, ok := ast.Unparen(x.Fun).(*ast.Ident)
			if !ok || len(x.Args) == 0 {
				return nil
			}
			if _, builtin := info.Uses[id].(*types.Builtin); !builtin {
				return nil
			}
			switch id.Name {
			case "copy", "clear":
				return x.Args[:1]
			case "append":
				// Appending to a slice cut short writes over what follows.
				if s, ok := ast.Unparen(x.Args[0]).(*ast.SliceExpr); ok && s.High != nil {
					return x.Args[:1]
				}
			}
		}
		return nil
	}
	for _, d := range f.Decls {
		exempt := func(token.Pos) bool { return false }
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
			exempt = helperBranches(info, fn.Body, fn.Body.End())
		}
		ast.Inspect(d, func(n ast.Node) bool {
			for _, e := range writes(n) {
				if e != nil && isArgs(e) && !exempt(n.Pos()) {
					report(n.Pos(), "test-skip", "changing os.Args in a test changes go test's own flags, which "+
						"choose which tests run or count; "+skipAdvice+
						` (a helper process goes inside if os.Getenv("..HELPER..") == "<value>")`)
					break
				}
			}
			return true
		})
	}
}

// timerFindings reports waiting for a timer and for nothing else: a receive
// from time.After, time.Tick, a Timer or a Ticker outside a select that also
// waits for something else.
func timerFindings(info *types.Info, f *ast.File, report reporter) {
	isTimer := func(e ast.Expr) bool {
		switch x := ast.Unparen(e).(type) {
		case *ast.CallExpr:
			fn := calledFunc(info, x)
			if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != "time" {
				return false
			}
			sig, ok := fn.Type().(*types.Signature)
			return ok && sig.Recv() == nil && (fn.Name() == "After" || fn.Name() == "Tick")
		case *ast.SelectorExpr:
			t := info.TypeOf(x.X)
			if x.Sel.Name != "C" || t == nil {
				return false
			}
			if p, ok := types.Unalias(t).(*types.Pointer); ok {
				t = p.Elem()
			}
			n, ok := types.Unalias(t).(*types.Named)
			return ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "time" &&
				(n.Obj().Name() == "Timer" || n.Obj().Name() == "Ticker")
		}
		return false
	}
	received := func(s ast.Stmt) *ast.UnaryExpr {
		var e ast.Expr
		switch x := s.(type) {
		case *ast.ExprStmt:
			e = x.X
		case *ast.AssignStmt:
			if len(x.Rhs) == 1 {
				e = x.Rhs[0]
			}
		}
		if u, ok := ast.Unparen(e).(*ast.UnaryExpr); ok && u.Op == token.ARROW {
			return u
		}
		return nil
	}
	guarded := map[*ast.UnaryExpr]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectStmt)
		if !ok {
			return true
		}
		other := false // a default, or a case that is not a timer
		var timers []*ast.UnaryExpr
		for _, c := range sel.Body.List {
			comm, ok := c.(*ast.CommClause)
			if !ok {
				continue
			}
			if u := received(comm.Comm); u != nil && isTimer(u.X) {
				timers = append(timers, u)
			} else {
				other = true
			}
		}
		if other {
			for _, u := range timers {
				guarded[u] = true
			}
		}
		return true
	})
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.UnaryExpr:
			if x.Op == token.ARROW && isTimer(x.X) && !guarded[x] {
				report(x.Pos(), "test-sleep", "<-"+types.ExprString(x.X)+sleepAdvice)
			}
		case *ast.RangeStmt:
			if isTimer(x.X) {
				report(x.Pos(), "test-sleep", "range "+types.ExprString(x.X)+sleepAdvice)
			}
		}
		return true
	})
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
// name. httptest.NewTestServer is not one: its network is in memory until
// Start or StartTLS is called.
func networkFuncs() map[string]bool {
	names := map[string][]string{
		"net": {"Dial", "DialTimeout", "DialIP", "DialTCP", "DialUDP", "DialUnix",
			"Listen", "ListenPacket", "ListenIP", "ListenTCP", "ListenUDP", "ListenUnix",
			"ListenUnixgram", "ListenMulticastUDP", "FileConn", "FileListener", "FilePacketConn",
			"LookupAddr", "LookupCNAME", "LookupHost", "LookupIP", "LookupMX", "LookupNS",
			"LookupPort", "LookupSRV", "LookupTXT",
			"ResolveIPAddr", "ResolveTCPAddr", "ResolveUDPAddr",
			"Dialer.Dial", "Dialer.DialContext", "Dialer.DialIP", "Dialer.DialTCP", "Dialer.DialUDP",
			"Dialer.DialUnix",
			"ListenConfig.Listen", "ListenConfig.ListenPacket",
			"Resolver.LookupAddr", "Resolver.LookupCNAME", "Resolver.LookupHost", "Resolver.LookupIP",
			"Resolver.LookupIPAddr", "Resolver.LookupMX", "Resolver.LookupNS", "Resolver.LookupNetIP",
			"Resolver.LookupPort", "Resolver.LookupSRV", "Resolver.LookupTXT"},
		"net/http": {"Get", "Head", "Post", "PostForm", "ListenAndServe", "ListenAndServeTLS",
			"Serve", "ServeTLS",
			"Client.Do", "Client.Get", "Client.Head", "Client.Post", "Client.PostForm",
			"Server.ListenAndServe", "Server.ListenAndServeTLS", "Server.Serve", "Server.ServeTLS",
			"RoundTripper.RoundTrip",
			"Transport.RoundTrip", "Transport.NewClientConn", "ClientConn.RoundTrip"},
		"net/http/httptest": {"NewServer", "NewTLSServer", "NewUnstartedServer",
			"Server.Start", "Server.StartTLS"},
		"net/rpc":               {"Dial", "DialHTTP", "DialHTTPPath"},
		"net/rpc/jsonrpc":       {"Dial"},
		"net/smtp":              {"Dial", "SendMail"},
		"net/textproto":         {"Dial"},
		"crypto/tls":            {"Dial", "DialWithDialer", "Listen", "Dialer.Dial", "Dialer.DialContext"},
		"log/syslog":            {"Dial", "New", "NewLogger"},
		"syscall":               {"Socket", "Connect", "Bind"},
		"golang.org/x/sys/unix": {"Socket", "Connect", "Bind"},
	}
	set := map[string]bool{}
	for pkg, list := range names {
		for _, n := range list {
			set[pkg+"."+n] = true
		}
	}
	return set
}
