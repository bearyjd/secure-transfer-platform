package judge

import "testing"

func FuzzParseReady(f *testing.F) {
	for _, seed := range []string{
		`{"ready":true}`, `{"ready":true,"address":"127.0.0.1:1"}`, `{"ready" : true }`, `{"ready":false}`,
		`{"ready":truex}`, `{"a":{"ready":true}}`, `{"ready":true,"ready":true}`, `"ready":true`, `{`, "",
	} {
		f.Add([]byte(seed + "\n"))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		object, err := parseReady(line)
		if err == nil && object["ready"] != true {
			t.Fatalf("%q is read as ready: %v", line, object)
		}
	})
}
