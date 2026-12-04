// Package ledger is the soak suite's account of every synthetic transfer: what
// should become of each, and every way in which what the programs show differs
// from that. It reads no file, runs no program and uses no clock; the harness
// gives it what it observed.
//
// The suite calls a transfer lost when it should have been collected and no
// valid signed receipt shows it, or the programs no longer hold their account
// of it, and duplicated when more than one collection receipt, or more than one
// record, exists for it where there may be one. No finding and no lack
// of one says that anything was delivered.
package ledger

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// The two routes, which also name the two sides and their drops.
const (
	High = "HIGH"
	Low  = "LOW"
)

// Fate is what should have become of a transfer once every fault is mended.
type Fate string

const (
	// Collected: collected by the drops of its route and reconciled by CONTROL.
	Collected Fate = "collected"
	// NeverSent: SOURCE never takes the authorization, and nothing of the
	// transfer exists past CONTROL.
	NeverSent Fate = "never-sent"
)

// Kind says what is wrong.
type Kind string

const (
	// Lost: something that should hold or show the transfer does not.
	Lost Kind = "LOST"
	// Duplicated: more than one where there may be one.
	Duplicated Kind = "DUPLICATED"
	// WrongRoute: something of the transfer is on the other route's path.
	WrongRoute Kind = "WRONG_ROUTE"
	// Unknown: something nobody was asked to send.
	Unknown Kind = "UNKNOWN"
	// Mismatch: two accounts of one transfer disagree.
	Mismatch Kind = "MISMATCH"
	// Withdrawn: a receipt a drop served before is served no longer.
	Withdrawn Kind = "WITHDRAWN"
	// Unexpected: a state or count that the faults injected do not explain.
	Unexpected Kind = "UNEXPECTED"
)

// Finding is one difference between what should be and what was observed.
type Finding struct {
	Kind     Kind   `json:"kind"`
	Transfer string `json:"transfer_id,omitempty"`
	Detail   string `json:"detail"`
}

func (f Finding) String() string { return fmt.Sprintf("%s %s: %s", f.Kind, f.Transfer, f.Detail) }

// Range is a count the injected faults allow, both ends included.
type Range struct{ Min, Max int }

// Exactly allows one count.
func Exactly(n int) Range { return Range{Min: n, Max: n} }

func (r Range) holds(n int) bool { return n >= r.Min && n <= r.Max }

func (r Range) String() string {
	if r.Min == r.Max {
		return fmt.Sprint(r.Min)
	}
	return fmt.Sprintf("%d to %d", r.Min, r.Max)
}

// Transfer is what the harness expects of one transfer.
type Transfer struct {
	ID    string
	Route string
	// Authorization is the digest of the signed authorization CONTROL issued.
	Authorization string
	// Package is the digest SOURCE reported for the package, empty where no
	// run of SOURCE lived to report it.
	Package string
	Fate    Fate
	// Attempts are the attempts SOURCE may have recorded.
	Attempts Range
	// HighRepeats and LowRepeats are the DUPLICATE receipts each drop may have
	// signed: one for each upload the faults make the platform repeat.
	HighRepeats, LowRepeats Range
	// Quarantined are the codes under which the route's gateway must hold
	// entries of this transfer, one for each entry.
	Quarantined []string
}

// Receipt is what a receipt that passed verification says, with the digest of
// its envelope, which tells two receipts apart.
type Receipt struct {
	Envelope      string
	TransferID    string
	Collection    string
	Outcome       string
	Ingest        string
	OriginalRoute string
	Authorization string
	Manifest      string
	Ciphertext    string
	// ReceivedAt is the time the drop signed, in seconds since 1970. The audit
	// judges no time.
	ReceivedAt uint64
}

// The outcomes and ingests of a receipt.
const (
	outcomeCollected = "COLLECTED"
	outcomeDuplicate = "DUPLICATE"
	ingestDirect     = "DIRECT"
	ingestPromoted   = "PROMOTED"
)

// SourceEntry is one element of SOURCE's status.
type SourceEntry struct {
	ID, Route, State string
	Attempts         int
}

// Package is a package a gateway lists.
type Package struct{ ID, Digest string }

// Quarantine is a spool entry a gateway holds apart.
type Quarantine struct{ Name, Code string }

// Gateway is a gateway's status.
type Gateway struct {
	Queued, Acknowledged, Held []Package
	Quarantined                []Quarantine
}

// ControlEntry is one element of CONTROL's status.
type ControlEntry struct{ ID, Route, State string }

// Place is a directory in which a transfer's name may be seen.
type Place string

// The places the harness looks at. The pending, sent and rejected ones are the
// flow directories of the CDS ingress spool, egress the gateways' spools, and
// the outbox LOW-DROP's promotion outbox.
const (
	PendingHigh  Place = "pending-high"
	PendingLow   Place = "pending-low"
	SentHigh     Place = "sent-high"
	SentLow      Place = "sent-low"
	RejectedHigh Place = "rejected-high"
	RejectedLow  Place = "rejected-low"
	EgressHigh   Place = "egress-high"
	EgressLow    Place = "egress-low"
	Outbox       Place = "outbox"
)

// Route is the route whose transfers alone may be seen in the place.
func (p Place) Route() string {
	switch p {
	case PendingHigh, SentHigh, RejectedHigh, EgressHigh:
		return High
	default:
		return Low
	}
}

// resting reports whether a name may stay in the place once everything is
// done: what the CDS has sent, and LOW-DROP's outbox, which nothing empties.
func (p Place) resting() bool { return p == SentHigh || p == SentLow || p == Outbox }

// Sighting is a name seen in a place.
type Sighting struct {
	Place Place
	Name  string
}

// Observation is everything the harness read after a fault was mended and every
// stage had run once more.
type Observation struct {
	Source []SourceEntry
	// HighGateway and LowGateway are the two gateways' status.
	HighGateway, LowGateway Gateway
	// HighDrop and LowDrop are every receipt each drop serves now.
	HighDrop, LowDrop []Receipt
	Control           []ControlEntry
	// Now are the names in the places at this moment.
	Now []Sighting
	// Seen are the names that appeared in a place at any moment since the last
	// observation.
	Seen []Sighting
}

// Book holds the expectations of one set of appliances, and every receipt its
// drops have served so far. It is not safe for concurrent use.
type Book struct {
	transfers map[string]*Transfer
	served    map[string]map[copyOf]Receipt // by drop
}

// copyOf tells apart the receipts a drop serves: by the envelope's digest, and
// where one answer holds the same envelope more than once, by which of them it
// is. Two uploads in one second can be signed alike, and are two all the same.
type copyOf struct {
	envelope string
	number   int
}

// NewBook returns an empty book.
func NewBook() *Book {
	return &Book{
		transfers: map[string]*Transfer{},
		served:    map[string]map[copyOf]Receipt{High: {}, Low: {}},
	}
}

// Expect enters a transfer and returns the book's own record of it, which the
// harness changes as it injects faults. An id is entered once.
func (b *Book) Expect(t Transfer) (*Transfer, error) {
	if t.ID == "" || (t.Route != High && t.Route != Low) || (t.Fate != Collected && t.Fate != NeverSent) {
		return nil, fmt.Errorf("ledger: %q of route %q with fate %q is no transfer", t.ID, t.Route, t.Fate)
	}
	if _, there := b.transfers[t.ID]; there {
		return nil, fmt.Errorf("ledger: %s is entered twice", t.ID)
	}
	entered := t
	b.transfers[t.ID] = &entered
	return &entered, nil
}

// Len is the number of transfers entered.
func (b *Book) Len() int { return len(b.transfers) }

// audit collects the findings of one observation.
type audit struct{ findings []Finding }

func (a *audit) add(kind Kind, id, format string, args ...any) {
	f := Finding{Kind: kind, Transfer: id, Detail: fmt.Sprintf(format, args...)}
	if !slices.Contains(a.findings, f) {
		a.findings = append(a.findings, f)
	}
}

// Audit compares an observation with every transfer entered, and returns what
// differs, in a stable order. It is for a moment at which every fault has been
// mended and every stage has run since: before that, what is still on its way
// reads as lost.
func (b *Book) Audit(o Observation) []Finding {
	a := &audit{}
	b.keep(a, High, o.HighDrop)
	b.keep(a, Low, o.LowDrop)
	b.strangers(a, o)
	for _, id := range sorted(b.transfers) {
		t := b.transfers[id]
		places(a, t, o)
		if t.Fate == NeverSent {
			b.neverSent(a, t, o)
			continue
		}
		source(a, t, o.Source)
		b.drops(a, t)
		control(a, t, o.Control)
		gateways(a, t, o)
	}
	slices.SortFunc(a.findings, func(x, y Finding) int {
		return cmp.Or(cmp.Compare(x.Transfer, y.Transfer), cmp.Compare(x.Kind, y.Kind), cmp.Compare(x.Detail, y.Detail))
	})
	return a.findings
}

func sorted[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// keep adds what a drop serves to what it has served, and reports what it has
// stopped serving. What was served once stays in the book, so a second
// collection by a drop that has forgotten the first is still seen as two.
func (b *Book) keep(a *audit, drop string, now []Receipt) {
	present := map[copyOf]Receipt{}
	numbers := map[string]int{}
	for _, r := range now {
		present[copyOf{envelope: r.Envelope, number: numbers[r.Envelope]}] = r
		numbers[r.Envelope]++
	}
	for _, key := range b.copies(drop) {
		if _, there := present[key]; !there {
			r := b.served[drop][key]
			a.add(Withdrawn, r.TransferID, "%s-DROP no longer serves its %s receipt %s", drop, r.Outcome, key.envelope)
		}
	}
	maps.Copy(b.served[drop], present)
}

// copies are the keys of everything a drop has served, in a stable order.
func (b *Book) copies(drop string) []copyOf {
	return slices.SortedFunc(maps.Keys(b.served[drop]), func(x, y copyOf) int {
		return cmp.Or(cmp.Compare(x.envelope, y.envelope), cmp.Compare(x.number, y.number))
	})
}

// receipts are those a drop has ever served for a transfer.
func (b *Book) receipts(drop, id string) []Receipt {
	var found []Receipt
	for _, key := range b.copies(drop) {
		if r := b.served[drop][key]; r.TransferID == id {
			found = append(found, r)
		}
	}
	return found
}

// idOf is the transfer a name in a place stands for.
func idOf(name string) string {
	return strings.TrimSuffix(strings.TrimSuffix(name, ".pkg"), ".promote")
}

// strangers reports everything that names a transfer nobody entered.
func (b *Book) strangers(a *audit, o Observation) {
	check := func(id, where string) {
		if _, known := b.transfers[id]; !known {
			a.add(Unknown, id, "%s names a transfer nobody asked for", where)
		}
	}
	for _, e := range o.Source {
		check(e.ID, "SOURCE")
	}
	for _, e := range o.Control {
		check(e.ID, "CONTROL")
	}
	for _, side := range []struct {
		name    string
		gateway Gateway
	}{{High, o.HighGateway}, {Low, o.LowGateway}} {
		for _, list := range [][]Package{side.gateway.Queued, side.gateway.Acknowledged, side.gateway.Held} {
			for _, p := range list {
				check(p.ID, "the "+side.name+" gateway")
			}
		}
		for _, q := range side.gateway.Quarantined {
			check(idOf(q.Name), "the "+side.name+" gateway's quarantine")
		}
	}
	for _, drop := range []string{High, Low} {
		for _, key := range b.copies(drop) {
			check(b.served[drop][key].TransferID, drop+"-DROP")
		}
	}
	for _, s := range slices.Concat(o.Now, o.Seen) {
		check(idOf(s.Name), "the place "+string(s.Place))
	}
}

// places reports the transfer's names on the other route's path, ever, and on
// its own path where they should be gone by now.
func places(a *audit, t *Transfer, o Observation) {
	for _, s := range slices.Concat(o.Now, o.Seen) {
		if idOf(s.Name) == t.ID && s.Place.Route() != t.Route {
			a.add(WrongRoute, t.ID, "a %s transfer was seen in %s", t.Route, s.Place)
		}
	}
	for _, s := range o.Now {
		if idOf(s.Name) != t.ID || s.Place.Route() != t.Route {
			continue
		}
		switch {
		case t.Fate == NeverSent:
			a.add(Unexpected, t.ID, "a transfer never to be sent is in %s", s.Place)
		case !s.Place.resting():
			a.add(Unexpected, t.ID, "still in %s after every stage has run", s.Place)
		}
	}
}

func (b *Book) neverSent(a *audit, t *Transfer, o Observation) {
	for _, e := range o.Source {
		if e.ID == t.ID {
			a.add(Unexpected, t.ID, "SOURCE records a transfer never to be sent, as %s", e.State)
		}
	}
	for _, drop := range []string{High, Low} {
		for _, r := range b.receipts(drop, t.ID) {
			a.add(Unexpected, t.ID, "%s-DROP signed a %s receipt for a transfer never to be sent", drop, r.Outcome)
		}
	}
	var states []string
	for _, e := range o.Control {
		if e.ID == t.ID {
			states = append(states, e.State)
		}
	}
	if !slices.Equal(states, []string{"AWAITING_RECEIPT"}) {
		a.add(Unexpected, t.ID, "CONTROL shows %q for a transfer never to be sent, want AWAITING_RECEIPT once", states)
	}
	for _, g := range []Gateway{o.HighGateway, o.LowGateway} {
		for _, p := range slices.Concat(g.Queued, g.Acknowledged, g.Held) {
			if p.ID == t.ID {
				a.add(Unexpected, t.ID, "a gateway holds a transfer never to be sent")
			}
		}
		for _, q := range g.Quarantined {
			if idOf(q.Name) == t.ID {
				a.add(Unexpected, t.ID, "a gateway quarantined a transfer never to be sent")
			}
		}
	}
}

func source(a *audit, t *Transfer, entries []SourceEntry) {
	var mine []SourceEntry
	for _, e := range entries {
		if e.ID == t.ID {
			mine = append(mine, e)
		}
	}
	switch {
	case len(mine) == 0:
		a.add(Lost, t.ID, "SOURCE has no record of it")
		return
	case len(mine) > 1:
		a.add(Duplicated, t.ID, "SOURCE lists it %d times", len(mine))
	}
	for _, e := range mine {
		if e.Route != t.Route {
			a.add(Mismatch, t.ID, "SOURCE records route %s, issued %s", e.Route, t.Route)
		}
		if e.State != "CDS_SUBMITTED" {
			a.add(Unexpected, t.ID, "SOURCE shows %s, want CDS_SUBMITTED", e.State)
		}
		if !t.Attempts.holds(e.Attempts) {
			a.add(Unexpected, t.ID, "SOURCE records %d attempts, want %s", e.Attempts, t.Attempts)
		}
	}
}

// drops judges the receipts: one COLLECTED at each drop of the route and no
// more, repeats no more than the faults explain, nothing at any other drop, and
// every receipt about the same package.
func (b *Book) drops(a *audit, t *Transfer) {
	var manifest, ciphertext string
	for _, drop := range []string{Low, High} {
		found := b.receipts(drop, t.ID)
		if drop == Low && t.Route == High {
			for _, r := range found {
				a.add(WrongRoute, t.ID, "LOW-DROP signed a %s receipt for a HIGH transfer", r.Outcome)
			}
			continue
		}
		ingest := ingestDirect
		if drop != t.Route {
			ingest = ingestPromoted
		}
		collected, repeats := 0, 0
		for _, r := range found {
			switch r.Outcome {
			case outcomeCollected:
				collected++
			case outcomeDuplicate:
				repeats++
			default:
				a.add(Unexpected, t.ID, "%s-DROP signed a %s receipt", drop, r.Outcome)
			}
			if r.Collection != drop || r.OriginalRoute != t.Route || r.Ingest != ingest ||
				r.Authorization != t.Authorization {
				a.add(Mismatch, t.ID, "a %s-DROP receipt says collection %s, route %s, ingest %s, authorization %s",
					drop, r.Collection, r.OriginalRoute, r.Ingest, r.Authorization)
			}
			if manifest == "" {
				manifest, ciphertext = r.Manifest, r.Ciphertext
			} else if r.Manifest != manifest || r.Ciphertext != ciphertext {
				a.add(Mismatch, t.ID, "its receipts are about different packages")
			}
		}
		switch {
		case collected == 0:
			a.add(Lost, t.ID, "no valid signed COLLECTED receipt of %s-DROP", drop)
		case collected > 1:
			a.add(Duplicated, t.ID, "%d COLLECTED receipts of %s-DROP", collected, drop)
		}
		allowed := t.HighRepeats
		if drop == Low {
			allowed = t.LowRepeats
		}
		if !allowed.holds(repeats) {
			a.add(Unexpected, t.ID, "%d DUPLICATE receipts of %s-DROP, the faults explain %s", repeats, drop, allowed)
		}
	}
}

func control(a *audit, t *Transfer, entries []ControlEntry) {
	var mine []ControlEntry
	for _, e := range entries {
		if e.ID == t.ID {
			mine = append(mine, e)
		}
	}
	switch {
	case len(mine) == 0:
		a.add(Lost, t.ID, "CONTROL has no record of it")
	case len(mine) > 1:
		a.add(Duplicated, t.ID, "CONTROL lists it %d times", len(mine))
	}
	for _, e := range mine {
		if e.Route != t.Route {
			a.add(Mismatch, t.ID, "CONTROL lists route %s, issued %s", e.Route, t.Route)
		}
		switch e.State {
		case "RECONCILED":
		case "CONFLICT":
			a.add(Mismatch, t.ID, "CONTROL shows CONFLICT")
		default:
			a.add(Lost, t.ID, "CONTROL shows %s, not RECONCILED", e.State)
		}
	}
}

func gateways(a *audit, t *Transfer, o Observation) {
	own, other := o.HighGateway, o.LowGateway
	if t.Route == Low {
		own, other = other, own
	}
	for _, p := range slices.Concat(other.Queued, other.Acknowledged, other.Held) {
		if p.ID == t.ID {
			a.add(WrongRoute, t.ID, "the other route's gateway holds it")
		}
	}
	for _, q := range other.Quarantined {
		if idOf(q.Name) == t.ID {
			a.add(WrongRoute, t.ID, "the other route's gateway quarantined it")
		}
	}
	acknowledged := 0
	for _, p := range own.Acknowledged {
		if p.ID != t.ID {
			continue
		}
		acknowledged++
		if t.Package != "" && p.Digest != t.Package {
			a.add(Mismatch, t.ID, "its gateway acknowledged another package than SOURCE wrote")
		}
	}
	switch {
	case acknowledged == 0:
		a.add(Lost, t.ID, "its gateway lists no acknowledged upload")
	case acknowledged > 1:
		a.add(Duplicated, t.ID, "its gateway lists it %d times as acknowledged", acknowledged)
	}
	for _, p := range own.Queued {
		if p.ID == t.ID {
			a.add(Unexpected, t.ID, "its gateway still has it queued")
		}
	}
	for _, p := range own.Held {
		if p.ID == t.ID {
			a.add(Unexpected, t.ID, "its gateway holds it")
		}
	}
	var codes []string
	for _, q := range own.Quarantined {
		if idOf(q.Name) == t.ID {
			codes = append(codes, q.Code)
		}
	}
	slices.Sort(codes)
	want := slices.Sorted(slices.Values(t.Quarantined))
	if !slices.Equal(codes, want) {
		a.add(Unexpected, t.ID, "its gateway quarantined %q, want %q", codes, want)
	}
}
