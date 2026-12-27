# ATHAR | أثر — Five-minute independent NCSC-facing demonstration

**Audience:** researchers and authorized cybersecurity stakeholders.
**Status:** independent research prototype, not officially commissioned, endorsed or certified.
**Purpose:** demonstrate transparent, offline evidence analysis with synthetic training data; never assert a real forensic finding.

## Pre-flight (perform before presentation)

1. Start ATHAR locally with the repository's launch command. Confirm the browser endpoint is loopback (127.0.0.1), the interface runs with local assets, no paid/cloud service or model download is needed, and the build identifies the local **non-generative retrieval** mode. The inspected environment has no verified local generative model or PDF parser.
2. Choose the generated fictional training sample using the application. Do not select actual records or connect to a device or workplace system. The bundled in-memory sample generator creates a case with three fictional sources: **fictional_activity.csv**, **fictional_audit.json**, **fictional_notes.log**, plus an explanatory research note. All account labels, devices, documentation-range addresses, actions and records are invented, not actual people or events.
3. Verify the sample evidence hashes and custody chain before showing results. Do not alter vault contents to demonstrate tampering; a deliberate negative test belongs only in a separate disposable synthetic test vault.
4. Prepare an English and Arabic question, an unanswerable question, an actual laboratory run and locally generated report if implemented. Record the exact seed/count/method and actual output. If any operation fails, show verified partial result and disclose the unavailable feature rather than claiming success.
5. Ensure screenshots/exports contain only the generated fictional case and no credentials, host identifiers, personal files or other cases. Never import a real government document to demonstrate realism.

## 0:00–0:45 — Purpose and boundaries

**Say:** "ATHAR is an independent, offline digital-forensic research workstation. It preserves the exact bytes of authorized synthetic evidence and derives local, source-linked analysis without sending information to external services. The public Bahrain baseline cybersecurity controls discuss evidence preservation and reporting, but this app is not an NCSC system, compliance checker, forensic certification or operational investigation."

**Arabic option:** «أثر منصة بحثية مستقلة للتحليل الجنائي الرقمي محلياً، تستخدم بيانات افتراضية فقط. الهدف هو إظهار طريقة حفظ الأدلة وربط التحليل بمصادره، وليس إثبات وقوع حادثة فعلية أو اتهام أي شخص. المشروع ليس تابعاً للمركز الوطني للأمن السيبراني ولا يمثل اعتماداً رسمياً.»

Show case list and open the labeled generated case. Reference the [public Bahrain controls, 2022, section 4.2](https://www.ncsc.gov.bh/assets/images/baseline_cybersecurity_controls_v1_80828fdb7d.pdf#page=28) as conceptual context, not official approval.

## 0:45–1:35 — Evidence vault and custody

Show the three generated evidence items, source/provenance, file size, SHA-256, parser status and evidence ID. Verify an item's digest against the stored original. Inspect actual custody events for capture and verification; show custody verification if available.

**Say:** "These identifiers and hashes allow us to verify that stored bytes still match the captured baseline. The original and derived searchable records are separate, and normal application editing doesn't replace original evidence. The recorded chain is local and hash-linked, not immutable; its actor is an application label and timestamp not independently trusted. It does not establish authenticity, legal admissibility or an actual investigator's identity."

If asked about PDF: originals can be retained and hashed, but their page content is not parsed on this PC without a compatible verified local parser. No OCR is claimed. No fabricated PDF text.

## 1:35–2:35 — Investigation workspace and traceable inquiry

Run analysis on the selected fictional case. Show the extracted events, chronological timeline and relationship graph if present. Explain that links come from explicit record associations and timestamp handling, not inferred person identity or intent.

Ask a supported retrieval question, such as:
- **English:** "analyst-a login lab-workstation"
- **العربية:** «ما الأدلة المتعلقة بتسجيل الدخول؟» Optionally include the fictional source term "login" as separate keyword if useful.
- **Unanswerable test:** "What was the approved travel budget for the fictional project?" The fixture has no such answer; the tool should disclose insufficient evidence rather than inventing a number.

Inspect the actual returned source filename and one-based record/line locator. Open or display the matching source excerpt if supported. Do not read a prerecorded answer as if generated at the demonstration. A retriever might rank relevant records imperfectly; acknowledge this.

**Say:** "What we know is limited to the statements recorded in the supplied fictional sources. The retrieval tool proposes relevant support and warnings. A valid citation is a reference to evidence, not proof that a statement is true. This is non-generative lexical/extractive analysis on the inspected PC, not a cloud or local LLM."

## 2:35–3:20 — Anomalies and human review

Show statistical or ML analysis for the synthetic records. If the cohort is insufficient for an optional detector, show that limitation rather than forcing a result. Choose an actual surfaced flag for review and add a benign synthetic note if useful; if no flag appears, use the research laboratory's labeled synthetic test dataset rather than inventing one in this case.

**Say:** "An anomaly score is not a verdict. Unusual values and conflicting timestamps may have ordinary explanations such as missing timezone or clock differences. The investigator can annotate or review a supported flag. Observations, hypotheses and investigator confirmation/dismissal remain distinct."

No accusations or culpability claims, even about fictional sample actor labels.

## 3:20–4:15 — Research laboratory

Run supported synthetic benchmark with seed **42** and **80** records (server defaults, unless UI indicates different accepted values). Compare actual conventional rule-based result, statistical result and optional available Isolation Forest/Local Outlier Factor. Read confusion matrix, precision/recall, FPR and evidence retrieval Recall@k/MRR if shown, along with actual runtime and measured Python peak allocated memory.

**Say:** "I compare methods on labeled artificial records, not on negotiated outcomes. Precision and false positives both matter. Runtime and Python allocations are measured for the actual operation, but not complete native/GPU memory. Retrieval metrics test labeled relevant locators. Structural citation validity is not a hallucination or semantic-proof score. Local generative performance is not evaluated because no working local model was verified."

One seed/fixture is illustrative; multiple matched seeds and sensitivity tests are a later evaluation protocol in [RESEARCH.md](RESEARCH.md).

## 4:15–5:00 — Report, reproducibility and limitations

Show a locally generated editable report in English/Arabic if available. Trace an actual reported observation back to source identifier, filename and record or line, review the chain and explicit limitations. Browser print-to-PDF may provide a local PDF if implemented/tested; do not claim native PDF engine or file if not verified. Save only a synthetic report.

**Say:** "The result is a reproducible local research artifact, not a legal finding or validated national investigation. It identifies source-linked observations, uncertainties and review state. Future work includes separate empirical validation under authorization, verified offline model adaptation, and stronger independent evidence custody. All real case decisions require human and institutional approval."

Finish with research question: *Does case-scoped, evidence-grounded offline retrieval and transparent local anomaly analysis improve reviewability and precision on labeled synthetic evidence, under the same data and resource conditions?* The answer depends on tested outputs, not a predetermined improvement claim.

## What to record before presenting

| Item | Record actual observation |
|---|---|
| App version, environment, offline operation and provider | Actual running build; model unavailable if not verified |
| Synthetic case ID / source IDs / hashes / parse status | From the generated case only |
| Integrity/custody checks | Actual result; include limitations |
| Query language, returned source locators, abstention | Actual result; distinguish unsupported claims |
| Anomaly methods and cohort eligibility | Actual result or unavailable |
| Benchmark seed, count, confusion counts, retrieval quality, measured time/Python peak | Generated figures only |
| Report format and language | Verified generated artifact or explicitly untested |

No live case, governmental evidence, identifiable individual, credential, private file or actual device acquisition is used. NCSC references are public research context only.
