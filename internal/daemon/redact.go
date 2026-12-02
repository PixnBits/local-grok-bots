package daemon

import "github.com/PixnBits/local-grok-bots/internal/audit"

func redactValue(v any) any {
	return audit.RedactValue(v)
}

// toolResultBody is the text stored on a tool message, a run_tools row, and
// the tool_result event. An error replaces the successful result first.
func toolResultBody(result string, terr error) string {
	body := result
	if terr != nil {
		body = terr.Error()
	}
	return audit.RedactText(body)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…(truncated)"
}
