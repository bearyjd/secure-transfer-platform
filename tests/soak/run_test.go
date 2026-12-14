package soak

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// engineFake stands where podman does: it notes the arguments it was given, one
// a line, and writes the report of a passed run.
const engineFake = `#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" >"$FAKE_ARGS"
for a in "$@"; do
	case "$a" in
	-soak.report=*) name="${a##*/}" ;;
	esac
done
printf '{"kind":"summary","verdict":"PASS",}\n' >"$FAKE_REPORTS/$name"
`

// run.sh starts the suite under an init process that reaps orphans. The suite
// kills whole process groups; where the first process of the container is go
// test, what they orphan stays dead and counted against the container's process
// limit, and a long run fails by itself. The script is run for real, with
// stand-ins for make, the image's helpers and the engine, which start nothing.
func TestTheScheduledRunReapsOrphans(t *testing.T) {
	script, err := os.ReadFile("run.sh")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	put := func(name, content string) {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o700); err != nil { //nolint:gosec // A stand-in the script runs.
			t.Fatal(err)
		}
	}
	put("repo/tests/soak/run.sh", string(script))
	put("repo/scripts/dev-image-id.sh", "echo stand-in-image\n")
	put("bin/make", "#!/usr/bin/env bash\n")
	put("bin/python3", "#!/usr/bin/env bash\necho stand-in-inputs\n")
	put("bin/podman", engineFake)

	args, reports := filepath.Join(root, "args"), filepath.Join(root, "reports")
	//nolint:gosec // The suite's own script, copied.
	cmd := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "repo", "tests", "soak", "run.sh"), reports)
	cmd.Env = []string{
		"PATH=" + filepath.Join(root, "bin") + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + filepath.Join(root, "home"), "DEV_CACHE=" + filepath.Join(root, "cache"),
		"ENGINE=" + filepath.Join(root, "bin", "podman"), "FAKE_ARGS=" + args, "FAKE_REPORTS=" + reports,
	}
	if err := os.Mkdir(filepath.Join(root, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run.sh: %v\n%s", err, out)
	}
	data, err := os.ReadFile(args) //nolint:gosec // What the stand-in just wrote.
	if err != nil {
		t.Fatal(err)
	}
	given := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	image := slices.Index(given, "stand-in-image")
	if len(given) == 0 || given[0] != "run" || image < 0 {
		t.Fatalf("the engine was not asked to run the image: %q", given)
	}
	// An option of the engine's comes before the image.
	if !slices.Contains(given[:image], "--init") {
		t.Fatalf("the container has no init process to reap orphans: %q", given[:image])
	}
}
