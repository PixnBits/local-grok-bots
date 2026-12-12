package decidereval

import (
	"fmt"
	"strings"
	"testing"
)

// TestHeredocPendingListIsBounded fails if one line can queue more than
// the pending cap. Operators past the cap are ordinary text, so the extra
// body's spaces collapse. One or two real heredocs still keep body spaces.
func TestHeredocPendingListIsBounded(t *testing.T) {
	if normCommand("cat <<EOF\na  b\nEOF") == normCommand("cat <<EOF\na b\nEOF") {
		t.Fatal("heredoc body spaces collapsed")
	}
	if normCommand("cat <<EOF\na  b\nEOF\ncat <<END\nc  d\nEND") == normCommand("cat <<EOF\na b\nEOF\ncat <<END\nc d\nEND") {
		t.Fatal("two heredoc bodies collapsed")
	}
	if strings.Contains(normCommand("echo \"<<EOF\"\nkeep  me"), "keep  me") {
		t.Fatal("quoted heredoc marker kept body spaces")
	}
	const extra = 9 // one past the cap of 8
	var b strings.Builder
	for i := 0; i < extra; i++ {
		fmt.Fprintf(&b, "<<D%d ", i)
	}
	b.WriteByte('\n')
	for i := 0; i < extra-1; i++ {
		fmt.Fprintf(&b, "D%d\n", i)
	}
	b.WriteString("x  y\n")
	fmt.Fprintf(&b, "D%d\n", extra-1)
	if strings.Contains(normCommand(b.String()), "x  y") {
		t.Fatal("heredoc past the pending cap kept body spaces")
	}
}
