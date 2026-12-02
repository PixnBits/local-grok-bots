# Decision model

Goal: an optional loopback model may allow, deny, or ask one tool call after static classification and the existing raise path. Off by default. Fail closed. The change is wrong if the model bypasses the jail, skips a deny rule, leaves loopback, or sends env, file contents, or unredacted secrets.

## Decisions

- The jail stays the boundary. The model is a broker decision, not a sandbox.
- `[cli.permission.decision_model]` is separate from `[cli.permission.classifier]`. The classifier still only raises a level.
- Keys merge. A present key replaces that key. A managed file that sets only `model_may_allow` does not clear a local endpoint. `model_may_allow` is ignored in the local file.
- Endpoint rules match the classifier: loopback `http` or `https`, refused when set to anything else, and required when enabled. Default timeout is 2s when enabled and unset, and 2s is the hard max. See the body-cap amendment.
- Order: static table, policy raise, classifier raise, critical path, deny rule, never-allow, one-time human approval, ask rule, decision model, ceiling, read-only auto-allow, allow rules and task grants, ask.
- A model deny or ask is terminal. A failure (timeout, bad JSON, non-loopback, redirect, transport) is an ask and does not fall through to the ceiling or read-only auto-allow.
- A model allow is an allow only when `model_may_allow` is true and the command is a literal, eligible, non-compound call that is not critical and has no git risk, on Linux. Otherwise that allow is an ask.
- A resumed approval and a consumed one-time approval do not call the model.
- The call sees the normalized tool, redacted argv and path args, the level, and short redacted user text and bot description. It does not see env, the raw command, or file contents. `/api/chat` speaks Ollama chat with `stream` false. Any other path speaks the context JSON and expects the decision object.
- Reply is one JSON object: required `verdict` (`allow`, `ask`, or `deny`) and an optional `reason_code` from `safe`, `unsafe`, `unsure`, `injection`, at most 8 KiB. Free-text `reason` is not accepted. The hook reason stays the usual deny or pending text. The audit stores the verdict and the reason code, with `source` `model`.
- A failed audit write does not allow.

## Tests

- Disabled: same verdict as today, and no HTTP call.
- Deny, ask, and allow-downgraded-to-ask.
- Allow when managed `model_may_allow` is on, for an eligible command. A critical command stays an ask.
- Timeout, bad JSON, non-loopback, and a redirect ask, including when read-only auto-allow would have allowed.
- A deny rule and a one-time approval win, and they do not call the model on that path.
- Sent context is redacted and clipped. File contents are absent.

## Out of scope

- Changing the shipped tables or the classifier raise path.
- Letting the model allow a critical, compound, non-literal, or git-risk command.
- Hot-updating the classifier. The decision model is installed on each policy publish.

Lesson: `docs/solutions/decision-model-fail-closed.md`.

## Amendment (2026-12-02): splitable compounds

A model allow may cover one splitable compound. The change is wrong if the broker splits on anything other than an unquoted `|` or `&&`, calls the model more than once, calls it for an unsplittable or guarded command, or lets a model ask, deny, timeout, or bad reply fall through.

- Split only on unquoted `|` and `&&`. A leading literal `cd` under `/work` may be peeled. Anything else stays one command and is an ask, with no model call.
- Guards run on every part first. Critical, git-risk, or non-literal: ask, no model call.
- Every part readonly-safe (stdin filters included): allow, actor `auto_readonly`, no model call.
- Otherwise one model call for the whole command, and only when the decider is installed and managed `model_may_allow` is on. The call sees the redacted context plus the parts. Allow only if every non-readonly part is eligible. Any other reply is an ask.
- No decider: a mixed splitable command is not a new allow. All-readonly still uses the readonly path.
- One audit row. Parts and, when a call happened, the model verdict, prompt hash, and latency ride the existing hash chain.
- `/api/chat` sends a JSON schema `format` (`verdict` required, `reason_code` optional enum, `additionalProperties` false), `temperature` 0, seed 7, `num_ctx` (default 4096, max 8192), `num_predict` (default 16, max 48), and `keep_alive` (default `30m`, `-1` allowed). Out of range fails closed. Unknown field, trailing data, bad or missing verdict, unknown `reason_code`, truncated or non-JSON: ask, never allow. Digest pinning in managed policy is a follow-up. Do not pull or load a model for it. The measured `lgb-decider` digest to pin later is `7c0c100828a97435ad853d2b9d8ef32475b95371e4d003537b86bc4cc7ec96e6`.

## Amendment (2026-12-02): body cap and timeout clamp

A reply longer than 8 KiB is an ask. The read is 8 KiB plus one byte. If that extra byte is present, the body is closed (`oversize`) and is not parsed. A complete allow object padded to the cap, then trailing bytes, must not allow.

`DecisionMaxTimeout` is 2s. That is the enabled-and-unset default and the hard max. A larger `timeout`, including `1h`, is clamped, not rejected. When managed `timeout_cap` is set, the stored timeout is the minimum of the configured timeout, 2s, and the cap. A cap of 10s does not raise the hard max. A cap of 800ms stays 800ms. `timeout_cap` stays managed-only.

A policy reload whose `Load` returns an error, including `ErrDecisionEndpoint`, clears the live decider. `failVoice` republishes startup policy and would otherwise install that model again.
