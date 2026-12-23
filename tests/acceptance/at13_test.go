package acceptance

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_13: a duplicate package is handled safely (docs/ACCEPTANCE.md section
// 7). The same bytes under the same id are collected once and answered
// DUPLICATE after that: at once, after a restart, after a kill that followed the
// answer, and when two uploads arrive together. There is one COLLECTED receipt
// for the id, ever, and LOW-DROP leaves one promotion entry.
//
// Offline storage, what may ask what, and the outbox are provisional
// (docs/requests/T-005.md, items 7, 8 and 10).
func Test_AT_13(t *testing.T) {
	t.Parallel()
	at13(t, judge.Build(t, receiverPackage))
}

// rounds is how often two uploads are sent at once.
const rounds = 3

func at13(t testing.TB, prog judge.Program) {
	for _, isHigh := range []bool{true, false} {
		duplicates(t, prog, isHigh)
	}
}

func duplicates(t testing.TB, prog judge.Program, isHigh bool) {
	t.Helper()
	b := startDrop(t, prog, isHigh)
	n := b.name()
	p := b.routePackage("sent again")
	b.collects(n+": the accepted case", p)
	b.duplicate(n+": the same package again", p)
	b.duplicate(n+": the same package a third time", p)
	b.good(n + ": after the duplicates")
	b.restart(n + ": a restart")
	b.duplicate(n+": the same package after a restart", p)

	// Killed after the answer: what the answer reported is stored.
	k := b.routePackage("collected before a kill")
	b.killedAfter(n+": collected before a kill", signed{p: k, outcome: records.Collected})
	b.duplicate(n+": sent again after the kill", k)
	b.duplicate(n+": an earlier package after the kill", p)
	// And the same of the answer to a duplicate, at a time of which no receipt
	// has been signed yet.
	b.restart(n + ": a restart before a duplicate")
	b.killedAfter(n+": a duplicate answered before a kill", signed{p: k, outcome: records.Duplicate})
	b.duplicate(n+": sent again after the second kill", k)

	for i := range rounds {
		label := n + ": twice at once, round " + decimal(uint64(i+1))
		twice := b.routePackage("sent twice at once " + decimal(uint64(i)))
		collected, duplicate := b.together(label, twice, twice)
		if resultOf(collected.Body) != records.Collected {
			collected, duplicate = duplicate, collected
		}
		b.answered(label+": one is collected", collected, nil, records.Collected, twice)
		b.answered(label+": the other is a duplicate", duplicate, nil, records.Duplicate, twice)
		b.signs(label, signed{p: twice, outcome: records.Collected}, signed{p: twice, outcome: records.Duplicate})
		b.duplicate(label+": once more", twice)
	}
	if !isHigh {
		only := b.pack(n+" for LOW alone", low, 300,
			func(m *records.Manifest) { m.Recipients = []string{low} })
		b.collects(n+": a package for LOW alone", only)
		b.duplicate(n+": a package for LOW alone, again", only)
	}
	b.good(n + ": at the end")
	b.stop(n + ": the end")
}

// resultOf is the member result of an answer, empty if it has none.
func resultOf(body []byte) string {
	object, err := judge.ParseObject(body)
	if err != nil {
		return ""
	}
	s, _ := object["result"].(string)
	return s
}
