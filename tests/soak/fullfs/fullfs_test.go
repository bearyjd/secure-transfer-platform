package fullfs_test

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/soak/fullfs"
)

const tmpfs = 0x01021994

// Only a small tmpfs may be filled. The gate has none of its own to give, so
// filling one is exercised by the scheduled run alone (tests/soak/README.md).
func TestOnlyASmallTmpfsIsFillable(t *testing.T) {
	small := fullfs.Volume{Type: tmpfs, BlockSize: 4096, Blocks: 1024, Free: 1024}
	if err := small.Fillable(); err != nil {
		t.Fatalf("a small tmpfs: %v", err)
	}
	largest := small
	largest.Blocks = fullfs.MaxSize / 4096
	if err := largest.Fillable(); err != nil {
		t.Fatalf("the largest tmpfs: %v", err)
	}
	for name, spoil := range map[string]func(v *fullfs.Volume){
		"another file system": func(v *fullfs.Volume) { v.Type = 0xef53 },
		"too large":           func(v *fullfs.Volume) { v.Blocks = fullfs.MaxSize/4096 + 1 },
		"huge":                func(v *fullfs.Volume) { v.Blocks = 1 << 62 },
		"no size":             func(v *fullfs.Volume) { v.Blocks, v.Free = 0, 0 },
		"no block size":       func(v *fullfs.Volume) { v.BlockSize = 0 },
		"nonsense":            func(v *fullfs.Volume) { v.Free = v.Blocks + 1 },
	} {
		v := small
		spoil(&v)
		if err := v.Fillable(); err == nil {
			t.Errorf("%s: fillable", name)
		}
	}
}

func TestFillRefusesWhatIsNoSmallTmpfs(t *testing.T) {
	for _, dir := range []string{"/proc", "/does-not-exist"} {
		release, err := fullfs.Fill(dir, 0)
		if err == nil || release != nil {
			t.Errorf("fill %s: %v", dir, err)
		}
	}
}
