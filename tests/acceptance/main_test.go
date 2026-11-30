package acceptance

import (
	"fmt"
	"os"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/cdssim"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

func TestMain(m *testing.M) {
	code := m.Run()
	for _, cleanup := range []func() error{judge.Cleanup, cdssim.Cleanup} {
		if err := cleanup(); err != nil {
			fmt.Fprintln(os.Stderr, "acceptance:", err)
			os.Exit(1)
		}
	}
	os.Exit(code)
}
