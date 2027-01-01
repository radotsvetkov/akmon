# RFC 3161 fixtures

Public data only. Nothing here comes from a real session.

| File | Origin |
|---|---|
| `data.txt` | the dummy text that the next three tokens cover |
| `digicert.tsr`, `sectigo.tsr`, `freetsa.tsr` | answers of the public TSAs, requested 2027-01-01 with a SHA-256 request over `data.txt` |
| `*-ca.pem` | the top certificate each of those answers carries, used as the trust anchor in tests |
| `identrust-2025.tsr`, `identrust-2025-root.cer`, `sigstage-*` | from [trailofbits/rfc3161-client](https://github.com/trailofbits/rfc3161-client) (`test/fixtures`, Apache-2.0); they cover the text `hello` without a newline |

FreeTSA signs with ECDSA P-384 and SHA-512, which `ring` cannot verify.
