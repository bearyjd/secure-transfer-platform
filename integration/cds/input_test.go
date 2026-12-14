package cds_test

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
)

// The tests' own statement of what the parsers accept.
const uuid7Pattern = `[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`

var (
	wantID    = regexp.MustCompile(`\A` + uuid7Pattern + `\z`)
	wantName  = regexp.MustCompile(`\A` + uuid7Pattern + `\.pkg\z`)
	wantLimit = regexp.MustCompile(`\A[1-9][0-9]{0,7}\z`)
)

const goodID = "01927f3a-8c11-7abc-9def-0123456789ab"

// wantRefusal fails the test unless err is a refusal with the code.
func wantRefusal(t testing.TB, err error, code cds.Code) {
	t.Helper()
	var refusal *cds.Refusal
	if !errors.As(err, &refusal) {
		t.Fatalf("got %v, want the refusal %s", err, code)
	}
	if refusal.Code != code {
		t.Fatalf("refused with %s (%v), want %s", refusal.Code, err, code)
	}
	if !strings.Contains(err.Error(), string(code)) {
		t.Fatalf("the message %q does not name the code", err)
	}
}

// wantFault fails the test unless err is an error that is no refusal.
func wantFault(t testing.TB, err error) {
	t.Helper()
	var refusal *cds.Refusal
	if err == nil || errors.As(err, &refusal) {
		t.Fatalf("got %v, want a fault that is no refusal", err)
	}
}

func TestParseRoute(t *testing.T) {
	for _, good := range []cds.Route{cds.RouteHigh, cds.RouteLow} {
		got, err := cds.ParseRoute(string(good))
		if err != nil || got != good {
			t.Errorf("%q: %q, %v", good, got, err)
		}
	}
	for _, bad := range []string{
		"", "high", "low", "High", "HIGH ", " LOW", "HIGH\n", "BOTH", "HIGH,LOW", "route-high", "HIGH/", "../HIGH", "ＨＩＧＨ",
	} {
		got, err := cds.ParseRoute(bad)
		if got != "" {
			t.Errorf("%q gave the route %q", bad, got)
		}
		wantRefusal(t, err, cds.CodeBadRoute)
	}
}

func badIDs() []string {
	with := func(at int, c string) string { return goodID[:at] + c + goodID[at+1:] }
	return []string{
		"", "x", strings.ToUpper(goodID), goodID[:35], goodID + "0", strings.ReplaceAll(goodID, "-", ""),
		"{" + goodID + "}", "urn:uuid:" + goodID, goodID + " ", goodID + "\n", goodID + ".pkg",
		"00000000-0000-0000-0000-000000000000",
		with(14, "4"), with(14, "8"), with(19, "7"), with(19, "c"), with(0, "g"), with(2, "A"), with(4, "/"),
		with(1, "-"), with(8, "0"), with(13, "0"), with(18, "0"), with(23, "0"), with(35, "\x00"), with(35, ":"),
		with(35, "`"), "../" + goodID[3:], "../../" + goodID[6:], "/tmp/" + goodID[5:], "٠" + goodID[2:],
	}
}

func TestParseTransferID(t *testing.T) {
	for _, good := range []string{
		goodID, "00000000-0000-7000-8000-000000000000", "ffffffff-ffff-7fff-bfff-ffffffffffff",
		"01927f3a-8c11-7abc-adef-0123456789ab", "01927f3a-8c11-7abc-bdef-0123456789ab",
	} {
		got, err := cds.ParseTransferID(good)
		if err != nil || got != good {
			t.Errorf("%q: %q, %v", good, got, err)
		}
	}
	for _, bad := range badIDs() {
		got, err := cds.ParseTransferID(bad)
		if got != "" {
			t.Errorf("%q gave the id %q", bad, got)
		}
		wantRefusal(t, err, cds.CodeBadTransferID)
	}
}

func TestParsePackageName(t *testing.T) {
	got, err := cds.ParsePackageName(goodID + ".pkg")
	if err != nil || got != goodID {
		t.Fatalf("a package name: %q, %v", got, err)
	}
	bad := []string{
		"", ".pkg", goodID, goodID + ".PKG", goodID + ".part", goodID + ".pkg.part", goodID + ".zip", goodID + " .pkg",
		goodID + ".pkg ", "x" + goodID + ".pkg", goodID + "-1.pkg", "." + goodID + ".pkg", goodID + ".pkg.tmp",
		goodID + ".pkg.pkg", "dir/" + goodID + ".pkg", "report.pkg",
	}
	for _, id := range badIDs() {
		bad = append(bad, id+".pkg")
	}
	for _, name := range bad {
		got, err := cds.ParsePackageName(name)
		if got != "" {
			t.Errorf("%q gave the id %q", name, got)
		}
		wantRefusal(t, err, cds.CodeBadName)
	}
}

func TestParseMaxPackageSize(t *testing.T) {
	for text, want := range map[string]uint64{"1": 1, "9": 9, "10": 10, "4096": 4096, "67108864": cds.MaxPackageSizeCeiling} {
		got, err := cds.ParseMaxPackageSize(text)
		if err != nil || got != want {
			t.Errorf("%q: %d, %v", text, got, err)
		}
	}
	for _, bad := range []string{
		"", "0", "00", "01", "004096", "-1", "+4096", "4096 ", " 4096", "4096.0", "4096.5", "4e3", "0x1000", "4_096",
		"4,096", "4096B", "4k", "64MiB", "unlimited", "max", "67108865", "134217728", "4294967297",
		"9223372036854775807", "18446744073709551615", "18446744073709551617", "99999999999999999999999999",
		"４０９６", "4096\n",
	} {
		got, err := cds.ParseMaxPackageSize(bad)
		if got != 0 {
			t.Errorf("%q gave the limit %d", bad, got)
		}
		wantRefusal(t, err, cds.CodeConfigInvalid)
	}
}

func FuzzParseRoute(f *testing.F) {
	for _, seed := range []string{"HIGH", "LOW", "high", "", "HIGH\x00"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		got, err := cds.ParseRoute(text)
		if text == "HIGH" || text == "LOW" {
			if err != nil || string(got) != text {
				t.Fatalf("%q: %q, %v", text, got, err)
			}
			return
		}
		if got != "" {
			t.Fatalf("%q gave the route %q", text, got)
		}
		wantRefusal(t, err, cds.CodeBadRoute)
	})
}

func FuzzParseTransferID(f *testing.F) {
	f.Add(goodID)
	for _, seed := range badIDs() {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		got, err := cds.ParseTransferID(text)
		if wantID.MatchString(text) {
			if err != nil || got != text {
				t.Fatalf("%q: %q, %v", text, got, err)
			}
			return
		}
		if got != "" {
			t.Fatalf("%q gave the id %q", text, got)
		}
		wantRefusal(t, err, cds.CodeBadTransferID)
	})
}

func FuzzParsePackageName(f *testing.F) {
	for _, seed := range []string{goodID + ".pkg", goodID, "report.pkg", "." + goodID + ".pkg", "é.pkg"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, name string) {
		got, err := cds.ParsePackageName(name)
		if wantName.MatchString(name) {
			if err != nil || got+".pkg" != name {
				t.Fatalf("%q: %q, %v", name, got, err)
			}
			return
		}
		if got != "" {
			t.Fatalf("%q gave the id %q", name, got)
		}
		wantRefusal(t, err, cds.CodeBadName)
	})
}

func FuzzParseMaxPackageSize(f *testing.F) {
	for _, seed := range []string{"1", "67108864", "67108865", "0", "01", "-1", "1e3", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		got, err := cds.ParseMaxPackageSize(text)
		want := uint64(0)
		if wantLimit.MatchString(text) {
			n, parseErr := strconv.ParseUint(text, 10, 64)
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			if n <= cds.MaxPackageSizeCeiling {
				want = n
			}
		}
		if want != 0 {
			if err != nil || got != want {
				t.Fatalf("%q: %d, %v", text, got, err)
			}
			return
		}
		if got != 0 {
			t.Fatalf("%q gave the limit %d", text, got)
		}
		wantRefusal(t, err, cds.CodeConfigInvalid)
	})
}
