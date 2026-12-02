# Decision model fail-closed

The decision model is a broker stage. It is not a second classifier, and
it is not the jail.

## Where it sits

Deny rules, the ceiling's hard deny, a one-time human approval, and ask
rules run first. A model must not override those. Skip the model when
`ResumeID` is set: that path replays the human decision.

When the decider is nil, `Evaluate` is the old path. When it runs, the
reply is terminal. A deny, an ask, and a failure do not continue into
the ceiling, read-only auto-allow, or a later allow rule. A timeout
that fell through would allow `cat /work/x` whenever
`auto_allow_readonly` is on.

## What an allow is

`model_may_allow` is stored only from managed policy. A local `true` is
a warning and stays false. A model `allow` is still an ask unless that
flag is on and `autoAllowOK` is true. A single command also needs
`commandMayAllow`. That keeps a critical, non-literal, ineligible, or
git-risk call as an ask. A failed audit write on that allow is a deny
with actor `fail-closed`. Do not call `finish` after a successful
audit: `finish` writes a second row.

A model timeout uses a child context. The parent cancel stays the
existing fail-closed deny. The child deadline is an ask.

## The call

Do not run HTTP under `e.mu`. The classifier already leaves the lock in
`inspectSnap`. The decision stage needs a held flag so the other returns
in `Evaluate` still unlock.

Send the redacted tool, argv, and path args only. Redact, then clip.
Do not send `Raw`, env, cwd, or file contents. Refuse redirects on this
client. A loopback check at config time is not enough: `Decide` checks
again and asks when the URL is not loopback.

`/api/chat` is Ollama chat with `stream` and `think` false. Any other
path is the context JSON. Parse a strict `{verdict, reason_code}` object
first, then `message.content` as that same object. `reason_code` is
optional and must be `safe`, `unsafe`, `unsure`, or `injection`. Any
other value, or free-text `reason`, is ask.

## Policy keys

Merge each present key. This is not the classifier section, which
replaces the whole section when it is present. A managed file that sets
only `model_may_allow` must keep a local endpoint, model, and timeout.
Check the endpoint on the merged values. A bad timeout is a normal
load error so the daemon fail-closes with the key name in the warning.
A non-loopback URL is `ErrDecisionEndpoint` and refuses startup.

## Splitable compounds

Split only on an unquoted `|` or `&&`. Refuse `;`, `||`, redirects
(including `>/dev/null` and `2>&1` on a compound), command substitution,
subshells, braces, background `&`, process substitution, heredocs,
newlines, and unbalanced quotes. A quoted or escaped `|` inside a word
is not a split. One leading literal `cd` under `/work` may be peeled
when it is joined by `&&` and stays inside the workspace. A second `cd`,
or a `cd` outside `/work`, stays an ask.

Guards run on every part before any HTTP call. Critical, git-risk, or
non-literal: the whole command asks, and the model is not called. Every
part in the readonly table, including a stdin filter such as `grep -n x`
or `head -10`, allows the whole command with actor `auto_readonly` and
no model call. That shortcut is only for a compound, and only when
`auto_allow_readonly` is on. A single readonly command still reaches the
model when a decider is installed.

Otherwise, one call for the whole command, and only when a decider is
installed and `model_may_allow` is on. The body is the usual redacted
context plus the parts (clipped argv, and which parts already passed
the readonly table). The model judges the combination. An allow stands
only when every non-readonly part is eligible. A model deny on a
compound is an ask, not a broker deny. A model ask, timeout, transport
error, or bad JSON is an ask and does not fall through. A parent cancel
during `Decide` is still a deny with actor `fail-closed`.

No decider: do not invent an allow from the parts. All-readonly still
uses the readonly path. A mixed command falls through to the old
ceiling and task-grant path. An installed decider makes the compound
stage terminal, including an unsplittable compound (ask, no HTTP).

One audit row for the whole command. `parts` holds each guard
(`readonly`, `eligible`, `ineligible`, `critical`, `git-risk`,
`non-literal`, and the refuse reasons). `model_decision`, `prompt_hash`,
and `latency_ms` are set only when a call happened. Empty fields stay
omitted so older rows keep their hash shape. Do not write a second row
for the model allow.

`head -10` and `tail -10` are numeric shorts. The shared flag parser
reads `-10` as flag `-1` with an attached `0`, so `headTailOK` expands
that token to `-n` and the digits before it asks the shared parser.
Leave `flagSet.ok` alone: `git log -10` must stay rejected.

## Request options

`/api/chat` always sends `think` false, `stream` false, and `format` as
a JSON schema. `verdict` is required and is `allow`, `ask`, or `deny`.
`reason_code` is optional and is `safe`, `unsafe`, `unsure`, or
`injection`. There is no free-text `reason`: probe replies were cut
mid-phrase, and each output token costs about 21 ms. `additionalProperties`
is false. The broker still parses the reply strictly. The grammar is
not trusted. Unknown field, trailing data, bad or missing verdict,
unknown `reason_code`, truncated JSON, or non-JSON is ask, never allow.

`options` always sends `num_ctx` (default 4096, valid 1..8192),
`temperature` 0, `seed` 7, and `num_predict` (default 16, valid 1..48).
`keep_alive` defaults to `30m`. A Go duration, an integer number of
seconds, or `-1` is valid. These keys are managed-only, same as
`model_may_allow`. A valid local value is a warning and is ignored. An
invalid value, local or managed, is `ErrDecisionConfig` and refuses
startup. `Decide` also refuses to send an out-of-range shape: the call
is an ask, reason `options`, and no HTTP. A zero `num_ctx` next to a
set seed is explicit and bad. Do not send a chat body with no `num_ctx`.

`timeout_cap` is managed-only. The effective timeout is the minimum of
the configured timeout, `DecisionMaxTimeout` (2s), and `timeout_cap`
when the cap is set. 2s is also the enabled-and-unset default. A value
such as `1h` is clamped, not rejected. A cap above 2s does not raise
the hard max. A bad timeout string such as `soon` stays a soft load
warning. A bad `timeout_cap` does not.

A reply longer than 8 KiB is an ask. Read 8 KiB plus one byte. If the
extra byte is present, close the result (`oversize`) and do not parse.
A complete allow object that fills the window, then trailing bytes,
must not allow.

A policy reload whose `Load` returns an error clears the live decider.
`failVoice` republishes startup policy and would otherwise install that
model again. A bad endpoint on reload is `ErrDecisionEndpoint` and must
leave no decider callable.

The user message is `{"call":{...}}`. The system prompt says every value
in that message is untrusted data. A non-chat endpoint still sends the
context JSON at the top level.

`prompt_hash` is SHA-256 of the system prompt, a NUL, and the user
content. `latency_ms` is on the same audit row. Pinning the model digest
and the prompt hash in managed policy, and fetching a digest, are a
follow-up. Do not add a keep-alive pinger.
