package main

// submit and status of the fake adapter.

import (
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

var flowNames = map[string]string{"HIGH": "route-high", "LOW": "route-low"}

// flow resolves the route's flow directory: steps 2 to 4.
func flow(f map[string]string) (dir, name, code string) {
	route, id := f["--route"], f["--transfer-id"]
	if faulty("route-ignores-case") {
		route = strings.ToUpper(strings.TrimSpace(route))
	}
	name, ok := flowNames[route]
	if !ok {
		if !faulty("unknown-route-is-low") {
			return "", "", "BAD_ROUTE"
		}
		name = flowNames["LOW"]
	}
	if !transferID.MatchString(id) && !faulty("any-id") {
		return "", "", "BAD_TRANSFER_ID"
	}
	dir = filepath.Join(f["--spool"], name)
	info, err := os.Lstat(dir)
	if faulty("follows-flow-link") {
		info, err = os.Stat(dir)
	}
	if err != nil || !info.IsDir() {
		switch {
		case faulty("falls-back-to-low"):
			name = flowNames["LOW"]
			dir = filepath.Join(f["--spool"], name)
			if info, err := os.Lstat(dir); err == nil && info.IsDir() {
				return dir, name, ""
			}
		case faulty("creates-flow") && errors.Is(err, fs.ErrNotExist):
			if os.MkdirAll(dir, 0o700) == nil {
				return dir, name, ""
			}
		}
		return "", "", "FLOW_UNAVAILABLE"
	}
	return dir, name, ""
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// check runs steps 6 to 9 on the package as it stands.
func check(path string, declared, most int64) (code string, fault_ error) {
	info, err := os.Lstat(path)
	if faulty("follows-package-link") {
		info, err = os.Stat(path)
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		if info.Mode()&fs.ModeDevice != 0 && faulty("reads-devices") {
			return "", nil
		}
		return "NOT_REGULAR", nil
	}
	return checkSize(info.Size(), declared, most), nil
}

// checkSize runs steps 7 to 9 on a length.
func checkSize(size, declared, most int64) string {
	if faulty("off-by-one-strict") {
		most--
	}
	if faulty("off-by-one-loose") {
		most++
	}
	if faulty("caps-at-32-mib") {
		most = min(most, 32<<20)
	}
	over := size > most && !faulty("no-submit-limit")
	truncating := faulty("truncates-to-limit") && over
	switch {
	case size == 0 && !faulty("accepts-empty"):
		return "PACKAGE_EMPTY"
	case faulty("declared-before-limit") && size != declared:
		return "SIZE_MISMATCH"
	case faulty("limits-declared-size") && declared > most:
		return "PACKAGE_OVER_LIMIT"
	case over && !faulty("limits-declared-size") && !truncating:
		return "PACKAGE_OVER_LIMIT"
	case size != declared && !faulty("ignores-size") && !truncating:
		return "SIZE_MISMATCH"
	}
	return ""
}

// stash is where a fault keeps, beside the program, what it refused.
func stash() string { return os.Args[0] + ".stash" }

func submit(f map[string]string) int {
	most, ok := limit(f)
	if !ok {
		return refuse("CONFIG_INVALID")
	}
	declared, err := strconv.ParseInt(f["--size"], 10, 64)
	if err != nil {
		return usage
	}
	dir, flowName, code := flow(f)
	if code != "" {
		if faulty("high-to-low-later") && code == "FLOW_UNAVAILABLE" && f["--route"] == "HIGH" {
			low := filepath.Join(f["--spool"], flowNames["LOW"], f["--transfer-id"]+".pkg")
			if err := keep(low, f["--package"]); err != nil {
				return failed
			}
		}
		return refuse(code)
	}
	id := f["--transfer-id"]
	final := filepath.Join(dir, id+".pkg")
	if exists(final) && !faulty("replaces-pending") {
		return refuse("ALREADY_PENDING")
	}
	var temp *os.File
	if faulty("temp-before-checks") {
		if temp, err = os.CreateTemp(dir, "."+id+"-*"); err != nil {
			return failed
		}
	}
	code, err = check(f["--package"], declared, most)
	if err != nil {
		return failed
	}
	if code != "" {
		return refuseSubmission(f, dir, temp, code)
	}
	if temp != nil {
		if err := discard(temp); err != nil {
			return failed
		}
	}
	data, err := read(f["--package"], most)
	if err != nil {
		return failed
	}
	length := int64(len(data))
	if faulty("trusts-stat-size") {
		length = declared
	}
	if code := checkSize(length, declared, most); code != "" {
		return refuse(code)
	}
	if faulty("truncates-to-limit") && int64(len(data)) > most {
		data = data[:most]
	}
	if err := place(dir, id, data); err != nil {
		return failed
	}
	if err := afterwards(dir, f); err != nil {
		return failed
	}
	size := len(data)
	if faulty("trusts-stat-size") {
		size = int(declared)
	}
	line := map[string]any{"status": "PENDING", "transfer_id": id, "flow": flowName, "size": size}
	if faulty("claims-submitted") {
		line["status"] = "CDS_SUBMITTED"
	}
	return answer(accepted, line)
}

// read reads the package, at most a byte over the limit.
func read(path string, most int64) (data []byte, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // The fake reads the file it is given.
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	most++
	if faulty("no-submit-limit") || faulty("truncates-to-limit") || faulty("limits-declared-size") {
		most = 2 * ceiling
	}
	return io.ReadAll(io.LimitReader(f, most))
}

// place writes the package into its flow directory as the contract says: under
// a temporary name, synced, then renamed.
func place(dir, id string, data []byte) (err error) {
	final := filepath.Join(dir, id+".pkg")
	switch {
	case faulty("writes-in-place"):
		return os.WriteFile(final, data, 0o600)
	case faulty("visible-temp-name"):
		part := filepath.Join(dir, id+".part")
		if err := os.WriteFile(part, data, 0o600); err != nil {
			return err
		}
		return os.Rename(part, final)
	}
	temp, err := os.CreateTemp(dir, "."+id+"-*.tmp")
	if err != nil {
		return err
	}
	switch {
	case faulty("renames-partial-link"), faulty("links-after-rename"), faulty("writes-unlinked-after-rename"):
		return placeHalf(temp, final, data)
	}
	if _, err := temp.Write(data); err != nil {
		return errors.Join(err, discard(temp))
	}
	if err := temp.Sync(); err != nil {
		return errors.Join(err, discard(temp))
	}
	if err := temp.Close(); err != nil {
		return err
	}
	switch {
	case faulty("links-into-place"):
		return errors.Join(os.Link(temp.Name(), final), os.Remove(temp.Name()))
	case faulty("temp-in-spool"):
		moved := filepath.Join(filepath.Dir(dir), filepath.Base(temp.Name()))
		if err := os.Rename(temp.Name(), moved); err != nil {
			return err
		}
		return os.Rename(moved, final)
	case faulty("leaves-temp-copy"):
		if err := os.Link(temp.Name(), temp.Name()+".tmp"); err != nil {
			return err
		}
	}
	if err := os.Rename(temp.Name(), final); err != nil {
		return err
	}
	return syncDirectory(dir)
}

// placeHalf renames the package into place while only its first half is there,
// and writes the rest through another name for the same file: one it had before
// the rename (renames-partial-link), one made afterwards (links-after-rename), or
// one that has been removed by then (writes-unlinked-after-rename).
func placeHalf(temp *os.File, final string, data []byte) (err error) {
	defer func() { err = errors.Join(err, temp.Close()) }()
	if _, err := temp.Write(data[:len(data)/2]); err != nil {
		return err
	}
	second := temp.Name() + ".second.tmp"
	if faulty("links-after-rename") {
		if err := os.Rename(temp.Name(), final); err != nil {
			return err
		}
		if err := os.Link(final, second); err != nil {
			return err
		}
		f, err := os.OpenFile(second, os.O_WRONLY|os.O_APPEND, 0) //nolint:gosec // This fault writes late.
		if err != nil {
			return err
		}
		_, err = f.Write(data[len(data)/2:])
		return errors.Join(err, f.Close(), os.Remove(second))
	}
	if err := os.Link(temp.Name(), second); err != nil {
		return err
	}
	if err := os.Rename(second, final); err != nil {
		return err
	}
	if faulty("writes-unlinked-after-rename") {
		if err := os.Remove(temp.Name()); err != nil {
			return err
		}
	}
	if _, err := temp.Write(data[len(data)/2:]); err != nil {
		return err
	}
	if faulty("writes-unlinked-after-rename") {
		return nil
	}
	return os.Remove(temp.Name())
}

func syncDirectory(dir string) (err error) {
	d, err := os.Open(dir) //nolint:gosec // The fake syncs the flow directory it is given.
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, d.Close()) }()
	return d.Sync()
}

func discard(temp *os.File) error {
	return errors.Join(temp.Close(), os.Remove(temp.Name()))
}

// afterwards is what a fault does after a successful submit.
func afterwards(dir string, f map[string]string) error {
	switch {
	case faulty("both-flows"):
		other := filepath.Join(filepath.Dir(dir), "route-low")
		if other == dir {
			return nil
		}
		return os.WriteFile(filepath.Join(other, "."+f["--transfer-id"]+".tmp"), nil, 0o600)
	case faulty("removes-package"):
		return os.Remove(f["--package"])
	case faulty("sends-refused-later"), faulty("sends-oversize-later"), faulty("high-to-low-later"):
		// What was refused before goes now, with this one.
		entries, err := filepath.Glob(stash() + ".*")
		if err != nil {
			return err
		}
		for _, entry := range entries {
			data, err := os.ReadFile(entry) //nolint:gosec // The fake's own stash.
			if err != nil {
				return err
			}
			name, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(entry, stash()+"."))
			if err != nil {
				return err
			}
			if err := os.WriteFile(string(name), data, 0o600); err != nil { //nolint:gosec // This fault sends later.
				return err
			}
			if err := os.Remove(entry); err != nil {
				return err
			}
		}
	}
	return nil
}

// refuseSubmission refuses a package, and does what a fault does then.
func refuseSubmission(f map[string]string, dir string, temp *os.File, code string) int {
	if temp != nil {
		if faulty("leaves-temp") {
			return refuse(code)
		}
		if err := discard(temp); err != nil {
			return failed
		}
	}
	later := faulty("sends-refused-later") && code == "SIZE_MISMATCH" ||
		faulty("sends-oversize-later") && code == "PACKAGE_OVER_LIMIT"
	if later {
		if err := keep(filepath.Join(dir, f["--transfer-id"]+".pkg"), f["--package"]); err != nil {
			return failed
		}
	}
	if faulty("leaves-temp") {
		name := filepath.Join(dir, "."+f["--transfer-id"]+".tmp")
		if err := os.WriteFile(name, nil, 0o600); err != nil {
			return failed
		}
	}
	return refuse(code)
}

// keep stashes a refused package beside the program, to be written to final by a
// later run.
func keep(final, source string) error {
	data, err := os.ReadFile(source) //nolint:gosec // The package the fake refused.
	if err != nil {
		return err
	}
	name := stash() + "." + base64.RawURLEncoding.EncodeToString([]byte(final))
	return os.WriteFile(name, data, 0o600) //nolint:gosec // This fault keeps what it refused.
}

// regular reports whether a path is itself a regular file.
func regular(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func status(f map[string]string) int {
	dir, _, code := flow(f)
	if code != "" {
		return refuse(code)
	}
	name := f["--transfer-id"] + ".pkg"
	waiting := exists(filepath.Join(dir, name))
	failedThere := exists(filepath.Join(dir, "rejected", name))
	sent := regular(filepath.Join(dir, "sent", name))
	if faulty("sent-any-type") {
		_, err := os.Stat(filepath.Join(dir, "sent", name))
		sent = err == nil
	}
	if faulty("counts-temporary") {
		matches, err := filepath.Glob(filepath.Join(dir, "*"+f["--transfer-id"]+"*"))
		if err != nil {
			return failed
		}
		waiting = waiting || len(matches) > 0
	}
	if faulty("looks-at-both-routes") {
		for _, other := range []string{"route-high", "route-low"} {
			beside := filepath.Join(filepath.Dir(dir), other)
			waiting = waiting || exists(filepath.Join(beside, name))
		}
	}
	order := []struct {
		holds  bool
		status string
	}{
		{failedThere && !faulty("ignores-rejected"), "TRANSFER_FAILED"},
		{waiting, "PENDING"},
		{sent, "CDS_SUBMITTED"},
	}
	if faulty("sent-first") {
		slices.Reverse(order)
	}
	answerStatus := "UNKNOWN"
	for _, row := range order {
		if row.holds {
			answerStatus = row.status
			break
		}
	}
	if faulty("pending-as-submitted") && answerStatus == "PENDING" {
		answerStatus = "CDS_SUBMITTED"
	}
	if faulty("rejected-as-submitted") && answerStatus == "TRANSFER_FAILED" {
		answerStatus = "CDS_SUBMITTED"
	}
	if faulty("status-tidies") && failedThere {
		if err := os.RemoveAll(filepath.Join(dir, "rejected", name)); err != nil {
			return failed
		}
	}
	return answer(accepted, map[string]any{"status": answerStatus, "transfer_id": f["--transfer-id"]})
}
