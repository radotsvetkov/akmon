# Compliance crosswalk

Documented for Akmon `3.1.0`. Regulatory status as of 1 January 2027.

**This page is not legal advice.** Akmon helps you produce tamper-evident, signed, offline-verifiable evidence about AI agent sessions. It is not a certification, it does not decide whether your system is in scope of any law, and using it does not make anything compliant. Validate every use below with your own legal and compliance teams.

## What Akmon evidence is

A sealed `.akmon` bundle lets a third party check these things offline:

1. **Integrity**: the record has not been altered since it was sealed.
2. **Signature**: which key sealed it (Ed25519, verifiable with `agef-verify` or OpenSSL 3).
3. **Operator attestation** (optional): which key claimed a named person or role approved it.
4. **Capture level**: how much of the session content was recorded (`full`, `partial`, `structural`), with the omissions the importer could detect.
5. **Trusted timestamp** (optional): the signature existed no later than a given time, according to a time-stamping authority ([Trusted timestamps](../guides/trusted-timestamps.md)).

It does **not** prove that everything was recorded, when a session ran, or who holds a key. It does not provide retention or access control, and it does not judge whether the agent behaved correctly. See [What verification proves](./verifying-evidence.md).

## EU AI Act: what applies when

The AI Act is Regulation (EU) 2024/1689. It was amended by the **Digital Omnibus on AI**, Regulation (EU) 2026/1744, published in the Official Journal on 24 July 2026 and in force since 27 July 2026. The Omnibus moved the high-risk dates. They are deferred, not cancelled.

| Obligation | Applies from | Status on 1 Jan 2027 |
| --- | --- | --- |
| Prohibited practices (Art. 5), AI literacy (Art. 4) | 2 February 2025 | Applies |
| Added prohibitions on AI-generated non-consensual intimate material and child sexual abuse material (Art. 5(1)(ba) and (bb)) | 2 December 2026 | Applies |
| General-purpose AI model obligations | 2 August 2025 (Commission enforcement powers from 2 August 2026) | Applies |
| Penalties regime | 2 August 2025 | Applies |
| Transparency obligations (Art. 50) | 2 August 2026 | Applies. The transition for marking (Art. 50(2)) by generative systems already on the market ended on 2 December 2026. |
| High-risk obligations for **Annex III** systems, including Art. 12, 19, 26 | **2 December 2027** | Not yet applicable |
| High-risk obligations for **Annex I** (product-embedded) systems | **2 August 2028** | Not yet applicable |

**Systems already on the market (Art. 111(2)).** A high-risk system placed on the market before the high-risk rules apply is covered if its design changes significantly after that date. Providers and deployers of systems intended for use by public authorities must comply by 2 August 2030 in any case.

AI agents are not a separate category under the AI Act. The AI Office's FAQ (non-binding, preliminary) treats an agent like any other AI system: whether obligations apply depends on its use and risk classification. The Commission's guidelines on high-risk classification were still a [draft](https://digital-strategy.ec.europa.eu/en/library/draft-commission-guidelines-classification-high-risk-ai-systems) when we checked.

Sources: [Regulation (EU) 2024/1689, consolidated 27 July 2026](https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27/eng/html); [Regulation (EU) 2026/1744](https://eur-lex.europa.eu/eli/reg/2026/1744/oj); [AI Act Service Desk FAQ](https://ai-act-service-desk.ec.europa.eu/en/faq).

## EU AI Act crosswalk

| Obligation | What Akmon evidence helps with | What it does not cover |
| --- | --- | --- |
| **Art. 12, automatic logging** (high-risk; from 2 Dec 2027 / 2 Aug 2028) | A hash-linked, signed record of each sealed agent session that a market surveillance authority can verify offline. | Deciding what your system must log, making sure every event is logged over the system's whole lifetime, and anything outside the agent session. The specific minimum fields in **Art. 12(3)** apply only to remote biometric identification systems (Annex III point 1(a)). |
| **Art. 19, provider keeps logs** for a period suited to the system's purpose, at least six months | Sealed bundles are portable files that still verify after years in storage. | Retention itself, storage, access control, and deletion. Other law, in particular data protection law, can set a different period. Financial institutions keep these logs as part of their financial-services documentation (Art. 19(2)). See [Retention and archiving](../guides/retention.md). |
| **Art. 26(6), deployer keeps logs** on the same terms | Same as Art. 19, for deployers. | Same as Art. 19. |
| **Art. 14, human oversight** | An operator attestation is key-backed evidence that a named role signed off on a specific session. It can help evidence oversight and sign-off. | Designing oversight measures, the competence of the overseer, and the ability to intervene. An attestation does not close Art. 14. |
| **Annex IV, technical documentation**, point 2(g): "test logs and all test reports dated and signed by the responsible persons" | A bundle of a test session, with an operator attestation by the responsible person and a [trusted timestamp](../guides/trusted-timestamps.md), can serve as a signed and dated test log. | Who holds the key, and the time the test ran: the timestamp shows "no later than". The rest of Annex IV is documentation Akmon does not produce. |
| **Art. 72, post-market monitoring** | Sealed sessions from production can feed a monitoring plan as verifiable samples. | The plan itself, which is mandatory and part of the technical documentation, and the analysis. The Omnibus replaced the planned binding template with Commission guidance that includes a template, due by 2 September 2027 (Art. 72(3)). |
| **Art. 73, serious-incident reporting** (15 / 10 / 2 days; Art. 73(6): no investigation that alters the AI system in a way that could affect later evaluation of the causes before informing the authorities) | A bundle sealed and [timestamped](../guides/trusted-timestamps.md) at the time of the incident helps show the session records were preserved. A signature alone does not show when a bundle was sealed. | Detection, classification, the report itself, and the deadlines. Not altering the AI system (Art. 73(6)) is an operational duty Akmon does not address. We found no final Commission guidance on Art. 73, only the [draft of September 2025](https://digital-strategy.ec.europa.eu/en/consultations/ai-act-commission-issues-draft-guidance-and-reporting-template-serious-ai-incidents-and-seeks). |
| **Art. 50, transparency** | Nothing directly. If a disclosure was shown to a person and captured, a bundle can record that. | The duty itself. Akmon does not mark content and does not make disclosures. The Commission's final [guidelines (C/2026/6005)](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=OJ%3AC_202606005) say that agents which interact with people must disclose that they are artificial and on whose behalf they act, and name coding agents as an example. |

Source for all articles and for Annex IV: [Regulation (EU) 2024/1689, consolidated 27 July 2026](https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27/eng/html). The Service Desk has readable pages for [Art. 12](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-12), [Art. 19](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-19), [Art. 26](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-26), [Art. 72](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-72) and [Art. 73](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-73).

## Product liability

The new Product Liability Directive, [Directive (EU) 2024/2853](http://data.europa.eu/eli/dir/2024/2853/oj), covers products placed on the market or put into service after **9 December 2026**. Software is a product under it, and the recitals name AI systems. Free and open-source software developed or supplied outside a commercial activity is excluded.

Two rules make good records matter:

- **Disclosure (Art. 9).** Once a claimant has shown a plausible claim, a court can order the defendant to disclose relevant evidence it holds. The order must be necessary and proportionate, and trade secrets are protected. The court can ask for an accessible and understandable form.
- **Presumptions (Art. 10).** If the defendant does not disclose what it was ordered to, the product is presumed defective. There are further presumptions, for example when mandatory safety requirements were breached or when technical complexity makes proof excessively difficult. All of them can be rebutted.

**What Akmon evidence helps with:** being able to produce a session record, show that it was not altered since it was sealed, and present it with a readable report. See the [disclosure pack](../guides/hand-to-auditor.md#recipe-a-disclosure-pack).

**What to keep in mind:**

- The directive does not mention logs, signatures or formats. National courts decide what evidence is worth.
- Records you keep can be ordered to be disclosed, and they can help the claimant.
- A sealed record does not show that the product was safe.
- This is a directive, so national law decides the details. A [law-firm tracker of 9 December 2026](https://www.faegredrinker.com/en/insights/publications/2026/12/transposing-the-eu-new-product-liability-directive-a-member-state-progress-report-december-2026-update) listed eight member states that had transposed it. Directive 85/374/EEC still applies to earlier products.

## Adjacent EU rules that already apply

| Rule | Logging requirement | What Akmon evidence helps with | What it does not cover |
| --- | --- | --- | --- |
| **DORA**, RTS (EU) 2024/1774, Art. 12 (financial entities) | ICT logs that are tamper-protected, time-synchronised, and retained for a defined period. | Tamper protection of agent-session records, verifiable by a third party. | Clock synchronisation, detection of logging failures, access control, retention periods, and non-agent ICT systems. A trusted timestamp dates a bundle; it does not synchronise clocks. |
| **NIS2**, Implementing Regulation (EU) 2024/2690, section 3.2 (applies to specific entity types: DNS, TLD, cloud, data-centre and CDN providers, managed (security) service providers, online marketplaces, search engines, social networks and trust service providers; other NIS2 entities get logging duties through national Art. 21 measures) | Logging and monitoring of relevant activity, with logs that are protected, backed up, kept for a defined period and, where feasible, time-synchronised. | Integrity-protected records of agent activity. | Monitoring, alerting, backup, clock synchronisation, and everything outside agent sessions. |
| **Cyber Resilience Act** (reporting since 11 September 2026) | Reporting of actively exploited vulnerabilities and severe incidents. | A sealed record of an agent's involvement in an incident. | The reporting process. |
| **eIDAS**, Art. 41 and Implementing Regulation (EU) 2025/1929 | Qualified electronic time stamps (RFC 3161 profile, ETSI EN 319 422) carry a legal presumption of accuracy of time. | Akmon can store an RFC 3161 token from a TSA of your choice in the bundle, and verify it offline ([Trusted timestamps](../guides/trusted-timestamps.md)). | Whether the TSA is qualified. Akmon does not check that, does not check revocation, and makes no claim about legal effect. |

Sources: [RTS (EU) 2024/1774](https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj); [IR (EU) 2024/2690](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj); [CRA reporting](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting); [IR (EU) 2025/1929](https://eur-lex.europa.eu/eli/reg_impl/2025/1929/oj/eng).

## Standards status

As of 1 January 2027, no harmonised standard gives a presumption of conformity for Art. 12 logging.

| Standard | Topic | Status |
| --- | --- | --- |
| EN 18286:2026 | Quality management system for the AI Act | Cited in the Official Journal since 14 October 2026 ([Implementing Decision (EU) 2026/2274](http://data.europa.eu/eli/dec_impl/2026/2274/oj)). It gives a presumption of conformity for the quality-management requirements it covers (Art. 17). It does not cover logging. |
| prEN 18229-3 (Logging) | AI system logging, European draft | Not final. Reported as renumbered in November 2026; it was prEN 18229-1 before, and that number is now reported to cover data-set quality ([secondary source](https://docs.modulos.ai/frameworks/eu-ai-act/harmonized-standards/en-18229-3), 29 December 2026). |
| ISO/IEC 24970 | AI system logging, international | Reported as approved and under publication, not yet published ([secondary source](https://genorma.com/en/standards/iso-iec-24970), 24 October 2026). |

We could not confirm the last two rows on the CEN-CENELEC and ISO sites. Refer to these standards by title as well as by number. When they are final, compare their required fields with what your sealed sessions contain.

## Other frameworks

| Framework | What Akmon evidence helps with | What it does not cover |
| --- | --- | --- |
| **NIST AI RMF**, MEASURE 2.8 (transparency and accountability) and related traceability practices | A verifiable, traceable record of agent sessions with an honest capture level. | The risk measurement programme, thresholds, and conclusions. The AI RMF is voluntary. |
| **SOC 2**, CC7.x (system operations, monitoring) and CC8.1 (change management) | Signed evidence of agent-driven activity and changes, with optional operator sign-off. | Control design and operating effectiveness, completeness of monitoring, key management. Whether an auditor accepts the evidence is decided in your audit. |

## Practical guidance

- Seal sessions **when they happen**, not when someone asks. A bundle sealed months later proves less about the past.
- Add a [trusted timestamp](../guides/trusted-timestamps.md) when the date matters. For legal weight in the EU, use a qualified provider.
- Set a retention period that fits the system's purpose, your sector rules and data protection law. Once Art. 19 and 26(6) apply to you, six months is the minimum. See [Retention and archiving](../guides/retention.md).
- Record which signing key belongs to which team, and keep operator keys personal.
- Use `--require-capture full` for evidence that must contain message content, and say plainly when a record is `structural` or lists omissions.

## See also

- [Trust model](./trust-model.md)
- [What verification proves](./verifying-evidence.md)
- [Retention and archiving](../guides/retention.md)
- [Trusted timestamps](../guides/trusted-timestamps.md)
- [Operator sign-off](../use-cases/operator-sign-off.md)
