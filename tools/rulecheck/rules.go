package main

// The rules about what a test calls: skips (rule 5), waiting for the clock
// (rule 5) and the network (rule 6).

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strings"
)

// testCallFindings reports every skip, sleep and network use in one file.
func testCallFindings(fset *token.FileSet, info *types.Info, f *ast.File, rel string) []finding {
	var found []finding
	report := func(pos token.Pos, rule, msg string) {
		found = append(found, finding{file: rel, line: fset.Position(pos).Line, rule: rule, msg: msg})
	}
	useFindings(info, f, report)
	flagFindings(info, f, report)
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
		case recv == nil && name == "Sleep" && pkg == "time",
			recv == nil && name == "Nanosleep" && (pkg == "syscall" || pkg == "golang.org/x/sys/unix"):
			report(id.Pos(), "test-sleep", fn.FullName()+sleepAdvice)
		case network[pkg+"."+receiverName(recv)+name]:
			report(id.Pos(), "test-network", fn.FullName()+networkAdvice)
		}
		return true
	})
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

// flagFindings reports setting one of go test's own flags, such as test.skip
// or test.run, which leaves tests out.
func flagFindings(info *types.Info, f *ast.File, report reporter) {
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return true
		}
		fn := calledFunc(info, call)
		if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != "flag" || fn.Name() != "Set" {
			return true
		}
		tv := info.Types[call.Args[0]]
		if tv.Value != nil && tv.Value.Kind() == constant.String &&
			strings.HasPrefix(constant.StringVal(tv.Value), "test.") {
			report(call.Pos(), "test-skip", "setting "+constant.StringVal(tv.Value)+
				" in a test chooses which tests run or count; "+skipAdvice)
		}
		return true
	})
}

// testMainFindings reports a TestMain that does not run the tests, or that
// drops their result and exits by itself.
func testMainFindings(info *types.Info, f *ast.File, report reporter) {
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Body == nil || fn.Name.Name != "TestMain" {
			continue
		}
		params := fn.Type.Params.List
		if len(params) != 1 {
			continue
		}
		// By its type, whatever name testing is imported under.
		if t := info.TypeOf(params[0].Type); t == nil || t.String() != "*testing.M" {
			continue
		}
		var m types.Object
		if len(params[0].Names) == 1 {
			m = info.Defs[params[0].Names[0]]
		}
		isM := func(e ast.Expr) bool {
			id, ok := ast.Unparen(e).(*ast.Ident)
			return ok && m != nil && info.Uses[id] == m
		}
		isRun := func(e ast.Expr) bool {
			call, ok := ast.Unparen(e).(*ast.CallExpr)
			if !ok {
				return false
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			return ok && sel.Sel.Name == "Run" && isM(sel.X)
		}
		var runs, handedOn bool
		var dropped, ran token.Pos
		var exits []*ast.CallExpr
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ExprStmt:
				if isRun(x.X) {
					dropped = x.Pos()
				}
			case *ast.AssignStmt:
				for i, r := range x.Rhs {
					if id, ok := x.Lhs[min(i, len(x.Lhs)-1)].(*ast.Ident); ok && id.Name == "_" && isRun(r) {
						dropped = x.Pos()
					}
				}
			case *ast.CallExpr:
				if isRun(x) {
					runs, ran = true, x.End()
				}
				for _, a := range x.Args {
					if isM(a) {
						handedOn = true
					}
				}
				if called := calledFunc(info, x); called != nil && called.Pkg() != nil &&
					(called.Pkg().Path() == "os" || called.Pkg().Path() == "syscall") && called.Name() == "Exit" {
					exits = append(exits, x)
				}
			}
			return true
		})
		if !runs && !handedOn {
			report(fn.Pos(), "test-skip", "TestMain never runs the tests; "+skipAdvice)
			continue
		}
		if dropped.IsValid() && len(exits) > 0 {
			report(dropped, "test-skip", "TestMain drops the result of m.Run and exits by itself; "+
				"a failing test must fail the run")
			continue
		}
		for _, call := range exits {
			if len(call.Args) != 1 || !runs || call.Pos() < ran {
				continue
			}
			if tv := info.Types[call.Args[0]]; tv.Value != nil && tv.Value.ExactString() == "0" {
				report(call.Pos(), "test-skip", "TestMain exits 0 after the tests whatever their result; "+
					"a failing test must fail the run")
			}
		}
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
			if p, ok := t.(*types.Pointer); ok {
				t = p.Elem()
			}
			n, ok := t.(*types.Named)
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
