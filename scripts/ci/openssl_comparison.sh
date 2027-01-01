#!/usr/bin/env bash
# Runs the tests that compare Akmon with a real OpenSSL and fails if one of them skipped.
#
# The tests skip themselves when they find no OpenSSL 3 (macOS ships LibreSSL), so a plain
# `cargo test` stays green without comparing anything. Set AKMON_OPENSSL to an OpenSSL 3 binary.
# Extra arguments go to cargo, for example --no-default-features.
set -euo pipefail

: "${AKMON_OPENSSL:?set AKMON_OPENSSL to an OpenSSL 3 binary}"

version="$("$AKMON_OPENSSL" version)"
case "$version" in
  "OpenSSL 3"* | "OpenSSL 4"*) echo "comparing with $version ($AKMON_OPENSSL)" ;;
  *)
    echo "error: $AKMON_OPENSSL is not OpenSSL 3 or later: $version" >&2
    exit 1
    ;;
esac

# Every test that has an OpenSSL part, by the name that the test harness prints.
expected=(
  timestamp::tests::certificates::t_verdicts_agree_with_openssl
  t_prove_openssl_verifies_and_tamper_fails
  t_operator_prove_openssl_verifies_and_tamper_fails
  t_e2e_otel_legacy_trace_to_openssl_proof
  t_tokens_from_a_local_openssl_tsa_verify
)

log="$(mktemp)"
trap 'rm -f "$log"' EXIT

# One thread: with --nocapture, parallel tests would print into each other's result lines.
harness=(--exact --nocapture --test-threads=1 "${expected[@]}")
cargo test -p akmon-bundle --lib "$@" -- "${harness[@]}" 2>&1 | tee "$log"
cargo test -p akmon-cli \
  --test bundle_prove_openssl_integration \
  --test operator_prove_openssl_integration \
  --test e2e_otel_to_openssl_integration \
  --test timestamp_integration \
  "$@" -- "${harness[@]}" 2>&1 | tee -a "$log"

if grep -q "SKIP" "$log"; then
  echo "error: an OpenSSL comparison was skipped" >&2
  exit 1
fi
for name in "${expected[@]}"; do
  if ! grep -qF "test $name ..." "$log"; then
    echo "error: $name did not run; was it renamed?" >&2
    exit 1
  fi
done
echo "all ${#expected[@]} OpenSSL comparisons ran"
