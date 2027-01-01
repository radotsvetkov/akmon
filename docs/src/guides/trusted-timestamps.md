# Trusted timestamps

Documented for Akmon `3.1.1`.

A signature shows **which key** signed a session. It does not show **when**. A trusted timestamp adds the missing part: an independent time-stamping authority (TSA) confirms that the signature existed no later than a given time.

Without one, every time in a bundle is a claim. Event times come from the producer's clock or from the trace, and the manifest's `created_at` and `ended_at` are not signed at all. A key holder could seal a session today and say it happened last month.

Add a timestamp when the date matters: incident records, signed and dated test logs, disputes.

## Add a timestamp

You need two things from the TSA:

- its URL. Akmon has no default TSA. It contacts one only when you pass a URL.
- its CA certificate as a PEM file, here `tsa-ca.pem`. Download it from the TSA, over a channel you trust.

### Two public TSAs we tested

We stamped a bundle with each of these on 1 January 2027, and both `agef-verify` and OpenSSL 3 confirmed the time with the certificate named here. This is not a recommendation. Read the provider's terms first.

| TSA | `--tsa-url` | CA certificate for `--tsa-ca` |
| --- | --- | --- |
| DigiCert ([TSA page](https://knowledge.digicert.com/general-information/rfc3161-compliant-time-stamp-authority-server)) | `http://timestamp.digicert.com` | "DigiCert Trusted Root G4", PEM, from the [root certificate page](https://knowledge.digicert.com/general-information/digicert-trusted-root-authority-certificates) |
| Sectigo ([TSA page](https://www.sectigo.com/resource-library/time-stamping-server)) | `http://timestamp.sectigo.com` | "USERTrust RSA Certification Authority", linked from [Sectigo's list of roots](https://www.sectigo.com/knowledge-base/detail/Sectigo-Public-Intermediates-and-Roots) |

Both endpoints use plain HTTP. That is safe for the timestamp, because the token is signed. It is **not** safe for a CA certificate. Download that over HTTPS, as below, and check its fingerprint. DigiCert prints the fingerprint on its page. Sectigo's page links to the public certificate log crt.sh and prints none, but most operating systems and browsers ship the same root, so you can compare with your own copy.

```bash
# DigiCert
curl -fsS -o tsa-ca.pem https://cacerts.digicert.com/DigiCertTrustedRootG4.crt.pem

# Sectigo
curl -fsS -o tsa-ca.pem 'https://crt.sh/?d=1199354'

# either way, look at what you got
openssl x509 -in tsa-ca.pem -noout -subject -fingerprint -sha256
```

The SHA-256 fingerprints we saw on 1 January 2027:

```text
DigiCert Trusted Root G4
55:2F:7B:DC:F1:A7:AF:9E:6C:E6:72:01:7F:4F:12:AB:F7:72:40:C7:8E:76:1A:C2:03:D1:D9:D2:0A:C8:99:88

USERTrust RSA Certification Authority
E7:93:C9:B0:2F:D8:AA:13:E2:1C:31:22:8A:CC:B0:81:19:64:3B:74:9C:89:89:64:B1:74:6D:46:C3:D4:CB:D2
```

FreeTSA answers too, but Akmon reports its tokens as `unsupported`. See [Tokens Akmon cannot check](#tokens-akmon-cannot-check).

### Seal and stamp

With `TSA_URL` set to the address of your TSA, seal and timestamp in one step:

```bash
akmon seal trace.json --key signer.pk8 --output audit.akmon \
  --tsa-url "$TSA_URL" --tsa-ca tsa-ca.pem
```

Or add one to a bundle you already sealed:

```bash
akmon bundle timestamp audit.akmon --tsa-url "$TSA_URL" --tsa-ca tsa-ca.pem
```

The TSA sees a hash. It does not see the bundle or any content.

If the TSA fails during `akmon seal`, you still get the signed bundle, and the exit code is `4`. Add the timestamp later with `akmon bundle timestamp`.

Timestamp as soon as you seal. The result is "no later than". It says nothing about how much earlier the session ran.

### On a machine without network access

Write the request, carry it to a connected machine, and bring the response back:

```bash
akmon bundle timestamp audit.akmon --query-out audit.tsq

# on a connected machine
curl -sS -H 'Content-Type: application/timestamp-query' \
  --data-binary @audit.tsq -o audit.tsr "$TSA_URL"

# back on the first machine
akmon bundle timestamp audit.akmon --token audit.tsr --tsa-ca tsa-ca.pem
```

## Check a timestamp

The verifier gets the TSA's CA certificate **from the TSA, not from you and not from the bundle**. Then, offline:

```bash
agef-verify audit.akmon --verify-key signer.pub --require-signature \
  --tsa-ca tsa-ca.pem --require-timestamp
```

A good result contains a line like this:

```text
trusted timestamps:
  - signature by key_id=fed8a5be…b665: existed no later than 2027-01-01T15:08:43Z (+/- 1 s), according to the TSA at the supplied CA; revocation not checked
```

`--require-timestamp` makes a missing or unproven timestamp a failure. Without it, a bundle whose timestamps were removed still passes, because nobody can prove that something was there before.

There are no built-in TSA roots. `--tsa-ca` takes CA certificates and can be given more than once. Other certificates in the file are ignored, and a file with no CA certificate is refused. If a token does not carry the TSA's own certificate, pass it with `--tsa-cert`; it is used as a helper and is not trusted by itself.

### Outcomes

| Outcome | Meaning | Effect |
| --- | --- | --- |
| `verified` | The token is valid under a CA you supplied. | Counts if the signature it covers also verified with your `--verify-key`. |
| `untrusted_no_anchor` | You gave no CA, or none that fits this token. | Establishes no time. |
| `unsupported` | The token uses something this build cannot check. | Establishes no time. Check it with OpenSSL. |
| `malformed` | The entry cannot be read. | Establishes no time. |
| `invalid` | The token comes from a CA you trust but fails a check, for example it covers other data. | The run fails (exit `1`). |

In JSON, `timestamps[].accepted` and the top-level `timestamp_verified` say whether a time was established. `gen_time` appears for accepted tokens; for the others the field is called `claimed_gen_time`.

## Cross-check with OpenSSL

You do not have to take Akmon's word for it. You need OpenSSL 3. The `openssl` that ships with macOS is LibreSSL and does not support these options (`brew install openssl@3`).

Export the exact stamped bytes and the token:

```bash
akmon bundle prove-openssl audit.akmon --verify-key signer.pub --out-dir proof
```

This writes `proof/timestamp_1_statement.bin` and `proof/timestamp_1_token.der`, and prints the matching command. It looks like this:

```bash
openssl ts -verify -data proof/timestamp_1_statement.bin \
  -in proof/timestamp_1_token.der -token_in \
  -CAfile tsa-ca.pem -partial_chain -attime 1798816123
```

`Verification: OK` means the TSA's signature over those bytes is good. The other options have a purpose:

- `-token_in`: the file is a bare token, not a full TSA response.
- `-partial_chain`: the CA file published by a public TSA is often a certificate that another CA has signed. OpenSSL rejects it as an anchor without this option.
- `-attime`: the time the token claims, in seconds since 1970. With it the check still works after the TSA's certificate expires. Use the number that `prove-openssl` prints for your bundle.

To read the time itself:

```bash
openssl ts -reply -in proof/timestamp_1_token.der -token_in -text
```

If OpenSSL says `ess cert id not found`, your CA file holds another version of a certificate than the one the token names. This happens with Sectigo when you use its self-signed "Time Stamping Root R46". Use the root from the [table above](#two-public-tsas-we-tested).

If the token does not include the TSA's certificate, the printed command also has `-untrusted tsa-cert.pem`. Get that certificate from the TSA.

Two things OpenSSL does not do here: it does not check revocation, and it does not tie the statement to the bundle's contents. `agef-verify` does the second.

## Tokens Akmon cannot check

`unsupported` is not a verdict on the token. It means this build cannot decide. Common causes:

- an ECDSA P-384 key with SHA-512, or another signature algorithm Akmon does not implement;
- a critical certificate policy or a name constraint Akmon does not evaluate;
- a CA certificate whose extended key usage leaves out time stamping.

**FreeTSA is the example you are most likely to meet.** Its tokens use P-384 with SHA-512, as of January 2027. Akmon reports them as `unsupported`. They can still be used:

1. Store the token **without** `--tsa-ca`. With it, Akmon refuses a token it cannot check.
2. Have the verifier run the command above with OpenSSL 3 (not the LibreSSL that ships with macOS) and FreeTSA's CA certificate.
3. Do not use `--require-timestamp` for that bundle. It fails, because Akmon established no time.

If you want `agef-verify` to confirm the time by itself, use a TSA whose tokens it supports. Akmon's tests check recorded tokens from DigiCert and Sectigo. Try your TSA once with `--tsa-ca` before you rely on it.

## Which TSA to use

- **For trying this out**, use one of the [two we tested](#two-public-tsas-we-tested). Free services give no guarantee that they will be there in ten years.
- **For legal weight in the EU**, use a qualified trust service provider. Under eIDAS (Art. 41), a qualified electronic time stamp is presumed to show the correct date and time. [Implementing Regulation (EU) 2025/1929](https://eur-lex.europa.eu/eli/reg_impl/2025/1929/oj/eng) names the reference standards. Find providers on the EU Trusted List. Akmon does not check whether a TSA is qualified and never says that a timestamp is.

For records you must keep for many years, consider timestamps from two TSAs. One bundle can hold both.

## Keep for later

Archive the TSA's CA certificate, and its signing certificate if the token does not carry it, with a note of where you got them. Verifiers will need them, and TSAs replace certificates regularly.

Akmon does not renew timestamps. If an algorithm is about to become weak, add a new timestamp from a stronger TSA while the old one is still trustworthy.

## What a timestamp shows, and what it does not

- It shows that the signature (or the head) existed no later than the TSA's time. The contents existed by then too, because the head commits to them.
- It does not show when the session ran, or that the event times inside are right.
- It does not show that the session is complete.
- You now also rely on the TSA's key and clock. Akmon does not check whether the TSA's certificate was revoked.

## See also

- [akmon bundle timestamp](../reference/bundle-timestamp.md)
- [akmon bundle prove-openssl](../reference/bundle-prove-openssl.md)
- [What verification proves](../concepts/verifying-evidence.md)
- [Retention and archiving](./retention.md)
