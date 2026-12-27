# ATHAR | أثر — Threat model and evidence-integrity boundaries

**Independent offline research prototype, synthetic evidence only.** Not an operational government forensic system, crime investigation, legal opinion, court-certified custody tool, compliance assessment, or officially approved product. Use fictional bundled records or user-created, authorized, non-government synthetic test evidence only. Never import live cases, passenger records, personal messages, official documents, real credentials, security logs from an actual organization, or confidential material. Do not acquire devices, extract credentials, connect to infrastructure, or upload evidence to external services.

## 1. Assets and trust boundaries

Assets include original evidence bytes, evidence ID/name/digest, provenance, case notes, parsed copies, derived records, timeline and graph, retrieval output, review state, custody chain and exported reports. Every imported document is untrusted data; its contents cannot instruct the application to execute commands, contact external systems, access other cases, change records, or make accusations.

Trust boundaries are the OS/browser, loopback server, local vault/database, input parser, analysis engine, report generator and any future local provider. The prototype has no inherent protection against a compromised local administrator, malicious OS, direct DB rewrite, malicious approved dependency, or uncontrolled backups. Offline is not synonymous with secure, encrypted, anonymous or production-ready. A private source-code repository is not an evidence repository.

## 2. Evidence vault and custody

Vault module design, subject to integrated test verification:

- Imports accept explicit synthetic/authorized byte content through the application rather than arbitrary file paths. The vault checks safe filenames, approved formats and a bounded size (5 MiB per imported file), assigns an evidence identifier, preserves bytes in SQLite original BLOB storage, and records SHA-256 using established standard-library implementation. Verification rereads stored bytes and compares digest; analysis operates on parsed derivative records (10,000 per source cap, 16,000 characters and 128 fields per record) with derivative digest.
- CSV logical record locators, JSON record locators, and TXT/log line numbers are 1-based. Where an optional compatible local PDF parser genuinely exists, PDF page locators can be used. On the inspected PC no PDF parser was found. Such PDFs remain preserved and hash-verifiable, but extraction is unavailable/not parsed; no OCR or fabricated page content. A locator identifies a source location, not the truth of a statement.
- Database triggers block ordinary evidence/custody UPDATE and DELETE paths. Case metadata/status, notes, annotations and finding reviews are separate from preserved originals; archive rather than deleting case evidence from the UI.
- Chain-of-custody activity records (case creation/update, note addition, import, verification, annotation and finding review) are timestamped local events linked by hashes. Verification can detect some modification/reordering/deletion. Evidence digest verification and custody verification are distinct; a valid digest does not authenticate the source or entire custody chain.
- Custody actor local_app is a local application label, not authenticated investigator identity; UTC timestamp is from the untrusted system clock. No externally trusted time, digital signature, WORM medium, independent anchor, validated forensic write blocker, evidence acquisition system or court-certified audit is present. Triggers are application/database controls, not physical immutability. A privileged local user can change or replace DB or recompute a hash chain and metadata. A chain can be valid even if provenance was falsely asserted or incorrect bytes imported initially. It does not establish admissibility or historical possession in the legally required sense. Don't label an annotation or anomaly confirmation as a legal factual finding.
- Evidence provenance is explicitly supplied description of a fictional sample. SHA-256 supports consistency against stored baseline, not authenticity, authorship, collection context, evidential completeness or nonrepudiation. If integrity fails, mark source suspect, preserve what remains, stop presenting derived findings as supported, and review through authorized research workflow. Never silently rebaseline changed evidence.

## 3. Threats and control/status matrix

This design is not a penetration-test result. Record actual integration checks and untested endpoints separately.

| Threat | Safeguards / verification to perform | Residual limitation |
|---|---|---|
| Source tampering or derivative mistaken for original | Preserve bytes, SHA-256 at import and verification, distinct parsed records, stable evidence ID + filename + location; block ordinary original mutations. Test deliberate change only in isolated disposable synthetic vault. | Digest cannot establish acquisition authenticity, provenance or authorship. Privileged users can manipulate baseline. |
| Custody rewrite or missing history | Append hash-linked events, verify chain, separate notes/edits from original evidence. | Tamper-evident under checked local state, not immutable or court-certified. No trusted clock or independent anchor. Tail/whole-chain replacement may evade detection depending on anchoring. |
| Unsafe paths or unbounded parsers | Explicit byte import, safe basename/type/size validation, bounded parsing, safe missing parser behavior, no archive/executable processing. | Malformed JSON/CSV/PDF or complex content can still exhaust resources or trigger parser bugs. Size cap alone is not a sandbox. |
| Untrusted text/instructions in files | Treat content as data. Extract/retrieve/cite only; do not follow file-borne commands, links or prompts. Render escaped text; never execute markup/scripts/links. | Future generative adapters may be prompt-injectable and produce unsupported outputs; maintain source boundaries and independent review. |
| Cross-case contamination | Filter reads, retrieval, timeline, relationships, annotations, findings/reports by selected validated case ID; reject cross-case IDs. Test with conflicting records in two synthetic cases. | Single-user case scoping is not multi-tenant access control. Local filesystem/DB access bypasses UI. |
| Parsing, timestamp ambiguity or false attribution | Expose parser warnings, locators and raw timestamps; normalize known offsets only or explicitly declared timezone; retain conflicts/missing records. | Cannot infer intent, identity or causation from matching fields or timing. Unknown timezone, clock errors and duplicate records can distort ordering. |
| False accusations or unsupported decisions | Label statistical/ML flags as hypotheses, show explanation/citation, allow confirm/dismiss review; never classify an individual as malicious. | Anomaly score not probability of misconduct. Human review may be biased; require alternative explanations and authorized decision process. |
| Data leak through model/provider | No network-dependent inference or external API. Non-generative lexical retrieval/extractive mode unless local provider explicitly verified. No model downloads, telemetry or external uploads. | OS, browser extensions, backups or compromised code can transmit data. Local model may cache data; assess separately. |
| Network/browser access | Bind loopback only; validate Host/Origin, custom same-app mutation header; narrow CSP, no CORS/no-store, local assets. Apply authorization to routes if multi-user functionality introduced. | HTTP loopback not TLS or OS isolation; malicious local client may contact directly. Do not expose port externally. |
| At-rest disclosure | Vault/output local; restrict filesystem access; approved device encryption, backups and access procedures. | SQLite originals/derivatives not separately encrypted unless verified; direct local access bypasses workflow. Copies in backups/exports. |
| CSV/report injection | Safely escape HTML/Markdown/CSV as appropriate; neutralize spreadsheet-control prefixes when exporting CSV; review outputs. | Spreadsheet formulas or markup can execute in another app if escaping fails. Export no longer subject to vault workflow. |
| Unauthorized repository disclosure | Commit reviewed source/tests/docs and fictional fixtures only. Exclude private DB, imports, logs, backups, exports, secrets and tokens from Git. | Private repo is still external transfer; never commit actual evidence or credentials. |

## 4. Human review and privacy

Evidence inquiry is **case-specific retrieval aid**, not conclusive investigator. Citation shows where statement appeared, not its truth. Compare evidence, retain conflicts, distinguish observations from hypotheses, and abstain without supporting source. Investigator confirmation/dismissal is review metadata, not proof of guilt. Samples/labels must use fictional device/file/account labels, never identifiable people or protected traits. Any disciplinary action or blame remains outside scope.

If future local model becomes available, verify exact runtime/model/license, offline-only endpoint and network isolation, output/citation validation, case boundary, bounded memory/context and audit handling. Installed provider does not establish working model. No cloud fallback, context transfer or autonomous action. Reject instructions inside evidence to disclose records/change state.

## 5. Security testing and deployment limits

Isolated synthetic tests should verify import/digest consistency, deliberate stored-original tamper detection, normal-operation trigger enforcement, chain verification/mutation, case-scoped locators/search, unsupported PDF behavior, parser failures and size caps, archive, notes and review events. Parent app should test host/origin/header controls, offline runtime, safe rendering, case isolation across endpoints, export escaping, error handling and exact report features. Record actual test scope/pass/fail; this plan is not a completed checklist.

Real use requires independent security, legal and forensic validation, approved acquisition/transfer procedures, separate environment, access governance, trusted time and external custody anchoring, encryption/key management, tamper controls, backups/retention/purge, model security assessment, audit, monitoring and explicit organizational approval. Portfolio unsuitable for live, sensitive, production or legal case work.

## 6. Public context (not compliance claims)

- Bahrain NCSC, *Baseline Cyber Security Controls*, 2022, NCSC-CP-D22-0001, controls 4.2.7–4.2.8 concerning preservation/reporting. [Official PDF p. 28](https://www.ncsc.gov.bh/assets/images/baseline_cybersecurity_controls_v1_80828fdb7d.pdf#page=28), [p. 29](https://www.ncsc.gov.bh/assets/images/baseline_cybersecurity_controls_v1_80828fdb7d.pdf#page=29). Public text accessible via indexed official links on 27 December 2026.
- NIST SP 800-86, 2006, [official publication](https://csrc.nist.gov/pubs/sp/800/86/final), addresses forensics in IT incident response, not law enforcement/legal certification.
- NIST SP 800-61r3, final April 2025, [official publication](https://csrc.nist.gov/pubs/sp/800/61/r3/final), situates response within risk management.

These references motivate careful evidence handling, not approval, accreditation, compliance or admissibility.
