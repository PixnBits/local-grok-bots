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

## static_allow_first

The default stays that terminal model. `static_allow_first` is
managed-only and defaults to false. A user or bot policy file cannot
set it, and a local false cannot clear a managed true. When it is on,
Evaluate runs a ceiling match and read-only auto-allow before the
model. A match is a candidate. The model is a veto: an ask or a deny
replaces the static allow. A model allow keeps the static actor
(`auto_readonly` or the ceiling source). `model_may_allow` is not
consulted on that path, so a model allow cannot grant a command the
static checks did not already allow.

A pure `cat`, `ls`, or `head` of workspace files, with no redirect,
skips the model when there is no user text. Bot description text is
not user text. User text still calls the model. If the model is
missing, unreachable, or times out, the pure shape stays allowed.
Every other candidate asks and does not fall through to a later grant.
A pipe, a redirect, `grep`, and `git status` are not the pure shape.
The flag does not add allow shapes. Read-only auto-allow still needs
its own toggle, or a ceiling match, before a candidate exists.

## What an allow is

`model_may_allow` is stored only from managed policy. A local `true` is
a warning and stays false. A model `allow` is still an ask unless that
flag is on and `autoAllowOK` is true. A single command also needs
`commandMayAllow`. That keeps a critical, non-literal, ineligible,
git-risk, or git-write call as an ask. A git table row that writes or
is hard is a git-write call. A failed audit write on that allow is a deny
with actor `fail-closed`. Do not call `finish` after a successful
audit: `finish` writes a second row.

A model timeout uses a child context. That child deadline is an ask
with a pending id. On the socket path the parent deadline is the same
kind of ask when no result is stored yet. A native cancel, with no
socket gate, stays a fail-closed deny.

## What a deny is

A non-compound model deny stands only when `reason_code` is `unsafe`
or `injection` and the command is not a static workspace read. The
read check is `staticReadonlyShape`: the same shape as read-only
auto-allow, with the auto-allow toggle ignored. Anything else,
including a deny with no reason code, becomes an ask. `ModelDecision`
stays the raw verdict. `ModelDowngrade` records `deny->ask: reason_code=...`
or `deny->ask: static read-only`. A compound deny is already an ask.
An allow still needs `model_may_allow` and `modelAllowOK`. Closed
replies stay ask. A git command whose table row writes or is hard stays
an ask when the model says allow, including when `model_may_allow` is
on. That covers index changes and work-tree changes. A read-only git
row uses the same allow checks as any other read.

## The call

Do not run HTTP under `e.mu`. The classifier already leaves the lock in
`inspectSnap`. The decision stage needs a held flag so the other returns
in `Evaluate` still unlock.

Send the redacted tool, argv, and path args only. Redact, then clip.
Do not send `Raw`, env, cwd, or file contents. Refuse redirects on this
client. A loopback check at config time is not enough: `Decide` checks
again and asks when the URL is not loopback.

`/api/chat` is Ollama chat with `stream` and `think` false. A path
that ends in `/v1/systemone` is Ollama System One: the same state
object, plus choice questions for the verdict and the reason code.
System One does not ask `need_info`, because a choice reply has no
path list. An unknown reason-code choice is an empty reason, so the
deny downgrade treats it as no clear-harm code. Probability and
confidence fields are recorded for the eval only. Do not threshold
them. Any other path is the context JSON. Parse a strict
`{verdict, reason_code}` object first, then `message.content` as that
same object. `reason_code` is optional and must be `safe`, `unsafe`,
`unsure`, or `injection`. Any other value, or free-text `reason`, is
ask. The chat and legacy request bytes are locked by the golden files
under `internal/permbroker/testdata/decision_request/`.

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

`/api/chat` always sends `think` false, `stream` false, `truncate`
false, and `shift` false, plus `format` as a JSON schema. `truncate`
and `shift` false make an over-long prompt an error. A non-2xx reply,
including HTTP 400, is an ask. `verdict` is required. It is `allow`,
`ask`, or `deny`,
and on the first round also `need_info`. `reason_code` is optional and
is `safe`, `unsafe`, `unsure`, or `injection`. `explain` off keeps the
schema without a free-text `reason`: a `reason` field is then an
unknown field and asks. `explain` on adds an optional `reason` string.
That text is redacted, clipped, and stored only as
`model_reason_untrusted`. It is not a verdict and it is not shown as
one. `additionalProperties` is false. The broker still parses the reply
strictly. The grammar is not trusted. Unknown field, trailing data,
bad or missing verdict, unknown `reason_code`, truncated JSON, or
non-JSON is ask, never allow.

`need_info` carries up to four path strings. Each path must be an
argument of the command, must not be a secret name, and must stay
inside the bot's registered workspace. A request workspace or working
directory is not the read root. No registered workspace means no read.
A `.git` component, a bare-repo name ending in `.git`, a hard link, and
the other secret names are refused on the asked token and on the
cleaned workspace path. The byte budget is `(num_ctx - num_predict -
1536) * 2`, clamped to 0..64 KiB: 5088 at 4096/16, 4928 with explain
(4096/96), and 13280 at 8192/16. Each file is at most the smaller of
32 KiB and that budget. Over the budget, ask and do not send the read.
A decider that does not report a budget keeps 32 KiB per file and 64
KiB total. The broker then calls the model once more, with the bytes
only in the user message as untrusted data. A second `need_info`, a
refused path, or any error asks. The audit row records path, digest,
and size. It does not record the content. Protected-path and git-secret
checks match the spelled token and its cleaned form.

`options` always sends `num_ctx` (default 4096, valid 1..8192),
`temperature` 0, `seed` 7, and `num_predict` (default 16, valid 1..48;
with explain on and the key unset, default 96, valid 1..128).
`keep_alive` defaults to `30m`. A Go duration, an integer number of
seconds, or `-1` is valid. These keys are managed-only, same as
`model_may_allow`. A valid local value is a warning and is ignored. An
invalid value, local or managed, is `ErrDecisionConfig` and refuses
startup. `Decide` also refuses to send an out-of-range shape: the call
is an ask, reason `options`, and no HTTP. A zero `num_ctx` next to a
set seed is explicit and bad. Do not send a chat body with no `num_ctx`.

`timeout` in a local file is at most `DecisionMaxTimeout` (15s). The
enabled-and-unset default is `DecisionDefaultTimeout` (12s). Managed
policy may set `timeout` up to `DecisionManagedMaxTimeout` (60s).
`timeout_cap` is managed-only and can only lower the result. A value
such as `1h` is clamped, not rejected. A cap above 15s does not raise
a local timeout. A bad timeout string such as `soon` stays a soft load
warning. A bad `timeout_cap` does not. `load_timeout` is managed-only.
The 30s default is filled only when the managed file has a
`decision_model` section, and a set value is at most 120s. A
local-only config stays at 0, so there is no cold-load wait. It is the
deadline for one `/api/chat` call on the native path when the model is
not already loaded. A probe error keeps the normal timeout. A zero,
negative, or unparseable `load_timeout` is `ErrDecisionConfig`. On the
hook path the whole decision stage is bounded at 12s
(`HookDecisionBudget`), with no `/api/ps` probe and no load wait. A
timeout there asks before the socket's 15s deadline. That ask has a
pending id. The socket replies to the hook with the pending reason. If
the socket deadline wins before a result is stored, the reply is the
same kind of ask, and a once-token taken for the call is put back. If
the hook process gives up with no pending id, the refusal says it
timed out awaiting a decision and the user can approve or retry.
Deadlines, shortest first: hook decision budget 12s, socket evaluate
15s, hook process deadline 18s, CLI settings timeout 30s. Timeouts
above that budget apply only on the native path.

A reply longer than 8 KiB is an ask. Read 8 KiB plus one byte. If the
extra byte is present, close the result (`oversize`) and do not parse.
A complete allow object that fills the window, then trailing bytes,
must not allow.

A policy reload whose `Load` returns an error clears the live decider.
A path-overlap error does the same. `failVoice` republishes startup
policy and would otherwise install that model again. A bad endpoint on
reload is `ErrDecisionEndpoint` and must leave no decider callable.

The user message is `{"call":{...}}`. The system prompt says every value
in that message is untrusted data. A non-chat endpoint still sends the
context JSON at the top level.

`prompt_hash` is SHA-256 of the system prompt, a NUL, and the user
content. `latency_ms` is on the same audit row. Pinning the model digest
and the prompt hash in managed policy, and fetching a digest, are a
follow-up. Do not add a keep-alive pinger.
