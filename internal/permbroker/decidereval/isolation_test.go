package decidereval

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

// TestProductionMainsOmitDecidereval fails if a production main imports
// this package. The check reads go list output in process. It does not
// treat a zero grep status as success.
func TestProductionMainsOmitDecidereval(t *testing.T) {
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	mains := []string{"./cmd/local-grok-bots", "./cmd/lgb-permhook"}
	tagSets := [][]string{nil, {"-tags", "production"}}
	for _, main := range mains {
		for _, tags := range tagSets {
			args := []string{"list", "-deps"}
			args = append(args, tags...)
			args = append(args, main)
			cmd := exec.Command("go", args...)
			cmd.Dir = root
			out, err := cmd.Output()
			if err != nil {
				msg := ""
				var ee *exec.ExitError
				if errors.As(err, &ee) {
					msg = string(ee.Stderr)
				}
				t.Fatalf("go %s: %v %s", strings.Join(args, " "), err, msg)
			}
			for _, line := range strings.Split(string(out), "\n") {
				if strings.Contains(line, "internal/permbroker/decidereval") {
					t.Fatalf("go %s lists %s", strings.Join(args, " "), strings.TrimSpace(line))
				}
			}
		}
	}
}
