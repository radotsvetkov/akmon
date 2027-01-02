# Tutorial: Enterprise policy profile rollout

Documented for Akmon `3.1.2`.

Time estimate: 30-45 minutes  
Complexity: Advanced

## Who this is for

Platform and security teams introducing policy governance for AI agents, moving from developer-friendly defaults to production guardrails, and showing a reviewer which policy governed a run.

## What you will have at the end

- A staged rollout flow across `dev`, `staging`, and `prod`.
- An organizational policy pack with deterministic merge behavior.
- A run report that records a hash of the policy in force (`policy_hash`).
- A signed bundle that holds the policy engine's allow or deny result for each call it checked, verifiable offline.

## Prerequisites

1. Repository contains an `.akmon/` directory.
2. You can run headless tasks (`akmon --task ...`).
3. Team agrees on approval and CI gate expectations.
4. A signing key for the evidence handoff, created with `akmon bundle keygen --out signer.pk8 --public-out signer.pub`. Keep the private key secret and publish only the public key.

## Steps

1. Establish a baseline with the built-in `dev` profile.

```bash
akmon policy show-effective --profile dev
akmon --policy-profile dev --task "list API modules and summarize auth boundaries"
```

2. Add an organizational policy pack.

Create `.akmon/policy-packs/org.toml`:

```toml
[tools]
deny = ["shell"]

[network]
deny_domains = ["*"]
```

Name the pack in every run, as below. A pack that you do not name can only deny. See [Where policies apply](../features/policy-profiles.md#where-policies-apply).

Inspect the effective result:

```bash
akmon policy show-effective --profile dev --policy-pack .akmon/policy-packs/org.toml
```

3. Roll into `staging` for CI-like gating.

```bash
akmon policy show-effective --profile staging --policy-pack .akmon/policy-packs/org.toml
akmon --policy-profile staging --policy-pack .akmon/policy-packs/org.toml --yes --output json \
  --task "run non-mutating checks and summarize findings" | tee staging-run.json
```

4. Promote to `prod` and validate the expected denials.

```bash
akmon policy show-effective --profile prod --policy-pack .akmon/policy-packs/org.toml
akmon --policy-profile prod --policy-pack .akmon/policy-packs/org.toml \
  --shell-allow "cargo *" \
  --task "run shell command: cargo test"
```

Expected result: a command path involving `shell` is denied by policy.

5. Confirm an allowed read-heavy workflow still succeeds.

```bash
akmon --policy-profile prod --policy-pack .akmon/policy-packs/org.toml \
  --task "list auth module files and summarize"
```

Merge precedence:
`profile < packs < project-local policy < CLI override`

## Show which policy governed a run

The run report and the legacy evidence file hold a `policy_hash`: a hash of the effective policy.

```bash
SESSION_ID="$(jq -r '.session_id' staging-run.json)"
jq '.replay_metadata.policy_hash' staging-run.json
```

The same effective policy gives the same hash. Compare it across runs to see whether the policy changed.

**The `policy_hash` is not in the signed bundle**, and the run report is not signed. If a reviewer needs the hash, keep `staging-run.json` with the bundle and protect it with your own controls.

The bundle does hold the policy engine's result, `allowed` or `denied`, for each call it checked. Read it with care:

- The id next to a result is coarse: `tool:<name>`, `tool:auto`, `mcp:auto`, `unattended` or `interactive`. It does not name the rule. An allowed call and a call denied by a path rule can both have `tool:auto`.
- **A command refused by the `--shell-allow` list is recorded as `allowed`**, because the policy allowed the `shell` tool. The refusal appears only as the failed result of the tool call.
- A call to a tool that is switched off, such as `shell` without `--shell-allow`, has no permission result at all. It too appears only as a failed call.

So do not conclude from `allowed` that something ran. Check the results too. `tool_calls` in the run report has them as text. `akmon inspect` shows them as binary, so to find refusals in a bundle, unpack it and search:

```bash
mkdir -p unpacked
zstd -dc "${SESSION_ID}.akmon" | tar -xf - -C unpacked
grep -raoE 'command not in allowlist|tool not found' unpacked/objects
```

No output means that neither text was found.

## Hand reviewers a signed bundle

```bash
akmon seal "${SESSION_ID}" --key signer.pk8 --output "${SESSION_ID}.akmon"
agef-verify "${SESSION_ID}.akmon" --verify-key signer.pub --require-signature
```

A reviewer can verify this offline with `akmon bundle verify`, the standalone `agef-verify`, or plain `openssl`; see [Verify evidence on an air-gapped machine](../use-cases/air-gapped-audit.md).

## What the run report and evidence file record

- Policy decision counters (`allow`, `deny`, `prompted`).
- Decision samples and the `policy_hash` of the effective policy.
- Reliability metrics, including denial events in governed runs.

## How a reviewer validates this

1. Compare `akmon policy show-effective` output across profiles to confirm each environment's guardrails.
2. Confirm the expected deny behavior appears for prohibited capabilities.
3. Confirm the recorded `policy_hash` matches the profile approved for the environment, and is stable across runs that should share a policy.
4. Verify the signed bundle with `akmon bundle verify ... --require-signature`.

## Anti-patterns

- Moving directly to `prod` without staging validation.
- Using ad hoc CLI overrides in CI without documenting the governance rationale; an override changes the effective policy and therefore the `policy_hash`.
- Interpreting denial-heavy runs as failures without checking policy intent.
- Distributing an unsigned bundle when the reviewer must establish provenance.

## Troubleshooting

- If policy file parsing fails, validate TOML syntax and paths.
- If the effective view is empty, confirm the selected profile and packs are actually passed.
- If the hash for `staging` or `prod` changed when you upgraded to 3.1.0, that is expected once. See [Policy hash](../features/policy-profiles.md#policy-hash).
- If two runs you expected to share a policy show different `policy_hash` values, an override or project-local policy changed the effective merge; reconcile with the precedence order above.

## See also

- [akmon bundle verify](../reference/bundle-verify.md)
- [akmon seal](../reference/seal.md)
- [Regulated reviewer flow](../concepts/reviewer-flow.md)
- [Compliance crosswalk](../concepts/compliance.md)
