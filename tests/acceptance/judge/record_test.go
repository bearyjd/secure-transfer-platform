package judge_test

import (
	"os"
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

func TestRecord(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		body   func(testing.TB)
		failed bool
		want   []string
	}{
		"passes":          {func(r testing.TB) { r.Log("fine") }, false, nil},
		"Error goes on":   {func(r testing.TB) { r.Error("a", 1); r.Errorf("b %d", 2) }, true, []string{"a 1", "b 2"}},
		"Fatal ends":      {func(r testing.TB) { r.Fatal("c"); r.Error("not reached") }, true, []string{"c"}},
		"Fatalf ends":     {func(r testing.TB) { r.Fatalf("d %d", 4); r.Error("not reached") }, true, []string{"d 4"}},
		"Fail":            {func(r testing.TB) { r.Fail() }, true, nil},
		"FailNow":         {func(r testing.TB) { r.FailNow(); r.Error("not reached") }, true, nil},
		"in a helper":     {func(r testing.TB) { fatalFrom(r, "g") }, true, []string{"g"}},
		"Failed is its":   {func(r testing.TB) { r.Error("h"); r.Log(r.Failed()) }, true, []string{"h"}},
		"nested recorder": {func(r testing.TB) { nested(r) }, false, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := judge.Record(t, c.body)
			if got.Failed != c.failed || !slices.Equal(got.Messages, c.want) {
				t.Fatalf("verdict %+v, want failed %v with %q", got, c.failed, c.want)
			}
		})
	}
}

func fatalFrom(t testing.TB, message string) {
	t.Helper()
	t.Fatal(message)
}

func nested(r testing.TB) {
	r.Helper()
	inner := judge.Record(r, func(i testing.TB) { i.Fatal("inner") })
	if !inner.Failed || r.Failed() {
		r.Error("the inner body's failure is not kept to itself")
	}
}

func TestRecordRunsCleanupsLastFirst(t *testing.T) {
	t.Parallel()
	var order []string
	var dir string
	verdict := judge.Record(t, func(r testing.TB) {
		dir = r.TempDir()
		r.Cleanup(func() { order = append(order, "first registered") })
		r.Cleanup(func() {
			order = append(order, "second registered")
			r.Cleanup(func() { order = append(order, "registered while cleaning up") })
			r.Fatal("from a cleanup")
		})
		r.Fatal("from the body")
	})
	order = append(order, "returned")
	want := []string{"second registered", "registered while cleaning up", "first registered", "returned"}
	if !slices.Equal(order, want) {
		t.Fatalf("order %q, want %q", order, want)
	}
	if !slices.Equal(verdict.Messages, []string{"from the body", "from a cleanup"}) {
		t.Fatalf("verdict %+v", verdict)
	}
	// The directory is the outer test's and lasts as long as it does.
	if _, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	}
}

func TestRecordPassesOtherPanicsOn(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]func(testing.TB){
		"in the body":   func(testing.TB) { panic("mine") },
		"in a cleanup":  func(r testing.TB) { r.Cleanup(func() { panic("mine") }) },
		"another's end": func(r testing.TB) { judge.Record(r, func(testing.TB) { r.FailNow() }) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				p := recover()
				if name == "another's end" {
					// Fatal of the outer body inside the inner one unwinds past
					// the inner recorder to the outer one, which stops it.
					if p != nil {
						t.Fatalf("panic %v", p)
					}
					return
				}
				if p != "mine" {
					t.Fatalf("recovered %v", p)
				}
			}()
			judge.Record(t, body)
		})
	}
}
