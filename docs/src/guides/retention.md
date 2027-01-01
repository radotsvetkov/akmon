# Retention and archiving

Documented for Akmon `3.1.1`.

A sealed bundle stays verifiable for as long as you keep it. Akmon does not store, retain, or delete anything for you; this page is about keeping the evidence safely.

## How long to keep it

Akmon cannot tell you your retention period. Some reference points:

- **EU AI Act, high-risk systems.** Providers (Art. 19) and deployers (Art. 26(6)) must keep the automatically generated logs under their control for a period **appropriate to the system's intended purpose, and at least six months**. Six months is a floor, not a target. Other Union or national law can set a different period, in particular data protection law. These duties apply from 2 December 2027 for Annex III systems and 2 August 2028 for Annex I systems ([consolidated text](https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27/eng/html)).
- **Data protection.** A `full` capture can contain personal data. The GDPR limits how long you may keep it, and people may have a right to erasure. Decide the period before you store the bundle somewhere it cannot be deleted from.
- **Product liability.** [Directive (EU) 2024/2853](http://data.europa.eu/eli/dir/2024/2853/oj) covers software placed on the market after 9 December 2026. Courts can order a defendant to disclose evidence, and failing to do so can lead to a rebuttable presumption that the product was defective. Liability claims can come years later. Records you keep can also help the other side. Ask your lawyers what period fits.
- **DORA** (financial entities). The ICT logging rules in RTS (EU) 2024/1774 require you to define and apply a retention period for logs. Sector rules and supervisors often expect several years.
- **Incidents.** Keep everything related to a serious incident until the investigation and any reporting are closed. Under the AI Act (Art. 73(6)), a provider must not alter the system in a way that could affect later evaluation of the incident's causes before informing the authorities. Sealing the session records at the time, with a [trusted timestamp](./trusted-timestamps.md), helps show they were preserved. A signature alone does not show when a bundle was sealed.
- **Contracts and audits** may require longer.

Do not delete agent logs on a short default schedule (for example 30 days) just because a tool does so by default. Do not keep them forever by default either. Decide the period with your legal and compliance teams, write it down, and apply it.

## What to archive

For each sealed session:

- the bundle (`audit.akmon`),
- a copy of the signer public key (`audit.akmon.pub`) and any operator public key, for reference only (see below: never verify against the copy stored with the bundle),
- the TSA's CA certificate, with a note of where you got it, if the bundle has a trusted timestamp (the token itself is inside the bundle),
- the `proof/` directory, if you made one,
- a copy of the exact `agef-verify` binary version and its `SHA256SUMS`, so the evidence can be checked years later without depending on a download.

Keep the private signing keys **out** of the archive.

## Write-once storage

Storage that blocks changes and deletion until a date strengthens the evidence. The bundle already shows if it was changed. Write-once storage makes it harder to remove one quietly.

> **Check personal data first.** In a locked mode nobody can delete the object before the date, not even to answer a valid erasure request. For `full` captures that contain personal data, think about a shorter lock, a mode that an authorized person can override, or storing a [redacted](../reference/redact.md) derivative under the long lock. Talk to your data protection officer before you lock anything.

### Amazon S3 Object Lock

```bash
aws s3api create-bucket --bucket acme-akmon-evidence --object-lock-enabled-for-bucket

aws s3api put-object-lock-configuration --bucket acme-akmon-evidence \
  --object-lock-configuration \
  '{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":{"Mode":"GOVERNANCE","Days":365}}}'

aws s3 cp audit.akmon     s3://acme-akmon-evidence/2027/01/audit.akmon
aws s3 cp audit.akmon.pub s3://acme-akmon-evidence/2027/01/audit.akmon.pub
```

The example uses `GOVERNANCE`: users with a special permission can still delete an object. In `COMPLIANCE` mode nobody can, including the account root user, until the period expires. Choose `COMPLIANCE` after you have settled the period and the personal-data question. Outside `us-east-1`, add `--create-bucket-configuration LocationConstraint=<region>` to `create-bucket`.

### Azure Blob Storage immutability policy

```bash
az storage container create --account-name acmeevidence --name akmon-evidence

az storage container immutability-policy create \
  --account-name acmeevidence --container-name akmon-evidence --period 365

# When the period is settled, lock the policy. This cannot be undone. Use the etag returned by the create call:
az storage container immutability-policy lock \
  --account-name acmeevidence --container-name akmon-evidence --if-match "<etag>"

az storage blob upload --account-name acmeevidence --container-name akmon-evidence \
  --name 2027/01/audit.akmon --file audit.akmon
```

A locked time-based retention policy prevents blobs from being modified or deleted until the period ends.

### On-premises

Use WORM-capable storage (an appliance, object store with retention lock, or WORM tape). Setting files read-only or immutable at the file-system level (for example `chattr +i` on Linux) helps against accidents, but an administrator can undo it, so it is weaker evidence.

## Check the archive regularly

Verification is cheap and offline. Re-verify archived bundles on a schedule, and before you hand any of them over. Verify against signer public keys you hold **independently** of the archive, for example in a key register or a separately controlled location:

```bash
# /secure/keys/signer.pub comes from your key register, not from the archive.
# Add --tsa-ca <CA.pem> --require-timestamp if your bundles carry trusted timestamps.
for b in archive/*.akmon; do
  agef-verify "$b" --verify-key /secure/keys/signer.pub --require-signature --format json > "$b.verify.json" \
    || echo "FAILED: $b"
done
```

Do not verify against the `<bundle>.pub` stored next to each bundle. Anyone who can rewrite the archive can replace both the bundle and its `.pub`, and the check would still pass. If you used several signing keys over time, pass each bundle the key your register says was in use for it (`agef-verify` accepts `--verify-key` more than once).

## Keys over time

- Keep a record of which key_id belonged to which team and when it was in use. Verifiers need the right public key years later.
- If a signing key is compromised, stop using it and tell your verifiers. Akmon has no revocation list; a bundle with a [trusted timestamp](./trusted-timestamps.md) from before the compromise can still be relied on, one without cannot be told apart from a forgery.
- Keep the TSA's CA certificates too. They expire and get replaced. Akmon checks a token at the time it states, so a certificate that expired later still works.

## See also

- [Compliance crosswalk](../concepts/compliance.md)
- [Hand evidence to an auditor](./hand-to-auditor.md)
