package main

import (
	"go/types"
	"slices"
	"strings"
)

// This file decides, from a function's type, whether it takes input that can
// come from outside. Types cannot say where a value came from, so every
// parameter that can carry raw bytes or text counts, with one exception.
//
//   - bytes: a slice or array of bytes, and anything that is read from (an
//     io.Reader, an *os.File, an *http.Request, an fs.FS and the like), or
//     that points to, lists or maps one of these;
//   - text: a string or runes, and anything that points to, lists or maps one;
//   - raw memory, counted as bytes: an unsafe.Pointer, and a type of C, of
//     which this check reads nothing;
//   - a method's receiver, when its type is itself text or bytes and the
//     method can reject it (an error or a boolean result) or is named as a
//     parser.
//
// The exception: a function whose only such input is text, that returns only
// text or bytes, and is not named as a parser, is taken to format its input.

// parserNames are the beginnings of the names that say a function reads what it
// is given.
var parserNames = []string{"Parse", "Decode", "Unmarshal", "Verify", "Validate"}

func namedAsParser(name string) bool {
	return slices.ContainsFunc(parserNames, func(p string) bool { return strings.HasPrefix(name, p) })
}

// sources are the types of the standard library that hand out outside input
// without a Read method of the usual form.
var sources = map[string]bool{
	"bufio.Scanner": true, "encoding/csv.Reader": true, "encoding/gob.Decoder": true,
	"encoding/json.Decoder": true, "encoding/json/jsontext.Decoder": true, "encoding/xml.Decoder": true,
	"io/fs.FS": true, "mime/multipart.FileHeader": true, "mime/multipart.Reader": true,
	"net/http.Request": true,
}

// kinds is what a value of a type can carry.
type kinds struct{ bytes, text bool }

func (k kinds) or(o kinds) kinds { return kinds{k.bytes || o.bytes, k.text || o.text} }

func (k kinds) any() bool { return k.bytes || k.text }

var (
	byteType  = types.Typ[types.Byte]
	runeType  = types.Typ[types.Rune]
	intType   = types.Typ[types.Int]
	int64Type = types.Typ[types.Int64]
	errorType = types.Universe.Lookup("error").Type()
)

// readMethods are the ways a value is read from, each with the parameters and
// results that make a method of that name one.
var readMethods = map[string][2][]types.Type{
	"Read":     {{types.NewSlice(byteType)}, {intType, errorType}},
	"ReadAt":   {{types.NewSlice(byteType), int64Type}, {intType, errorType}},
	"ReadByte": {nil, {byteType, errorType}},
	"ReadRune": {nil, {runeType, intType, errorType}},
}

func sameTypes(tuple *types.Tuple, want []types.Type) bool {
	if tuple.Len() != len(want) {
		return false
	}
	for i, w := range want {
		if !types.Identical(tuple.At(i).Type(), w) {
			return false
		}
	}
	return true
}

// isInputSource reports whether a value of t is something input is read from.
func isInputSource(t types.Type) bool {
	base := types.Unalias(t)
	if p, ok := base.(*types.Pointer); ok {
		base = types.Unalias(p.Elem())
	}
	if n, ok := base.(*types.Named); ok {
		if obj := n.Obj(); obj.Pkg() != nil && sources[obj.Pkg().Path()+"."+obj.Name()] {
			return true
		}
		// A value of a type can be read from through its address too.
		if _, isInterface := n.Underlying().(*types.Interface); !isInterface {
			t = types.NewPointer(n)
		}
	}
	set := types.NewMethodSet(t)
	for method := range set.Methods() {
		f, ok := method.Obj().(*types.Func)
		if !ok {
			continue
		}
		sig := f.Signature()
		if want, ok := readMethods[f.Name()]; ok && sameTypes(sig.Params(), want[0]) && sameTypes(sig.Results(), want[1]) {
			return true
		}
		// An fs.FS under another name: Open(string) (fs.File, error).
		if f.Name() == "Open" && sig.Params().Len() == 1 && sig.Results().Len() == 2 &&
			types.TypeString(sig.Results().At(0).Type(), nil) == "io/fs.File" {
			return true
		}
	}
	return false
}

// classify says what a value of t can carry.
func classify(t types.Type, seen map[types.Type]bool) kinds {
	t = types.Unalias(t)
	if seen[t] {
		return kinds{}
	}
	seen[t] = true
	if p, ok := t.(*types.TypeParam); ok {
		return classifyConstraint(p.Constraint(), seen)
	}
	if isInputSource(t) {
		return kinds{bytes: true}
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		// An invalid type in a package that type-checks is one of C
		// (typeCheck), which may well hold bytes.
		raw := u.Kind() == types.Invalid || u.Kind() == types.UnsafePointer
		return kinds{bytes: raw, text: u.Info()&types.IsString != 0}
	case *types.Slice:
		return classifyElements(u.Elem(), seen)
	case *types.Array:
		return classifyElements(u.Elem(), seen)
	case *types.Pointer:
		return classify(u.Elem(), seen)
	case *types.Chan:
		return classify(u.Elem(), seen)
	case *types.Map:
		return classify(u.Key(), seen).or(classify(u.Elem(), seen))
	}
	return kinds{}
}

// classifyElements says what a list of values of elem can carry.
func classifyElements(elem types.Type, seen map[types.Type]bool) kinds {
	var k kinds
	for _, t := range typeSet(elem) {
		if b, ok := t.Underlying().(*types.Basic); ok {
			k = k.or(kinds{bytes: b.Kind() == types.Uint8, text: b.Kind() == types.Int32})
		}
	}
	if k.any() {
		return k
	}
	return classify(elem, seen)
}

// typeSet is the types a value of t may have, as far as one step tells: those
// a type parameter's constraint names, or t itself.
func typeSet(t types.Type) []types.Type {
	p, ok := types.Unalias(t).(*types.TypeParam)
	if !ok {
		return []types.Type{t}
	}
	var set []types.Type
	if iface, ok := p.Constraint().Underlying().(*types.Interface); ok {
		for embedded := range iface.EmbeddedTypes() {
			if union, ok := embedded.(*types.Union); ok {
				for term := range union.Terms() {
					set = append(set, term.Type())
				}
				continue
			}
			set = append(set, embedded)
		}
	}
	return set
}

// classifyConstraint says what a value of a type parameter can carry: what any
// type its constraint names can. A constraint that names none, such as any,
// carries nothing that this check sees.
func classifyConstraint(constraint types.Type, seen map[types.Type]bool) kinds {
	iface, ok := constraint.Underlying().(*types.Interface)
	if !ok {
		return classify(constraint, seen)
	}
	k := kinds{bytes: isInputSource(iface)}
	for embedded := range iface.EmbeddedTypes() {
		if union, ok := embedded.(*types.Union); ok {
			for term := range union.Terms() {
				k = k.or(classifyConstraint(term.Type(), seen))
			}
			continue
		}
		k = k.or(classifyConstraint(embedded, seen))
	}
	return k
}

// isData reports whether t is text or bytes, or a list, or a list of lists, of
// them: a result that a function made out of its input without taking it
// apart.
func isData(t types.Type) bool { return isDataWithin(t, 2) }

func isDataWithin(t types.Type, lists int) bool {
	var elem types.Type
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Info()&types.IsString != 0
	case *types.Slice:
		elem = u.Elem()
	case *types.Array:
		elem = u.Elem()
	default:
		return false
	}
	if b, ok := elem.Underlying().(*types.Basic); ok && (b.Kind() == types.Uint8 || b.Kind() == types.Int32) {
		return true
	}
	return lists > 0 && isDataWithin(elem, lists-1)
}

// canReject reports whether a function can say no: whether one of its results
// is an error or a boolean.
func canReject(results *types.Tuple) bool {
	for v := range results.Variables() {
		if b, ok := v.Type().Underlying().(*types.Basic); ok && b.Info()&types.IsBoolean != 0 {
			return true
		}
		if iface, ok := errorType.Underlying().(*types.Interface); ok && types.Implements(v.Type(), iface) {
			return true
		}
	}
	return false
}

// takesInput says which parameters, or receiver, of a function called name
// make it one that takes input from outside, each written "name type"; none if
// it does not.
func takesInput(name string, sig *types.Signature, from *types.Package) []string {
	var inputs []string
	var all kinds
	for v := range sig.Params().Variables() {
		k := classify(v.Type(), map[types.Type]bool{})
		if !k.any() {
			continue
		}
		all = all.or(k)
		param := v.Name()
		if param == "" {
			param = "_"
		}
		written := types.TypeString(v.Type(), types.RelativeTo(from))
		inputs = append(inputs, param+" "+strings.ReplaceAll(written, "invalid type", "C type"))
	}
	formats := sig.Results().Len() > 0 && !namedAsParser(name)
	for v := range sig.Results().Variables() {
		formats = formats && isData(v.Type())
	}
	if !all.bytes && formats {
		inputs = nil
	}
	if recv := sig.Recv(); recv != nil && (canReject(sig.Results()) || namedAsParser(name)) {
		base := types.Unalias(recv.Type())
		if p, ok := base.(*types.Pointer); ok {
			base = types.Unalias(p.Elem())
		}
		switch base.Underlying().(type) {
		case *types.Basic, *types.Slice, *types.Array:
			if classify(base.Underlying(), map[types.Type]bool{}).any() {
				inputs = append([]string{"receiver " + types.TypeString(recv.Type(), types.RelativeTo(from))}, inputs...)
			}
		}
	}
	return inputs
}
