# ATHAR | Digital forensic research report

INDEPENDENT SYNTHETIC RESEARCH • NOT AN OPERATIONAL OR LEGAL FINDING

## Case

- ID: cd159085-576a-43de-a15e-fe44ff3ce0bf

- Title: Fictional training case — sample digital evidence

- Status / priority: open / medium

## Executive summary

Observed 23 case evidence records; extracted 23 structured event records. 23 have normalized UTC timestamps and 0 remain unresolved. 1 shared-identifier timestamp discrepancies and 5 numeric screening findings require review. These are observations of recorded content and hypotheses, not established incidents, actors or causes.

Evidence references: fictional_activity.csv · record 1 | fictional_activity.csv · record 2 | fictional_activity.csv · record 3 | fictional_activity.csv · record 4 | fictional_audit.json · record 1 | fictional_audit.json · record 2 | fictional_notes.log · line 1 | fictional_notes.log · line 2 | fictional_performance.csv · record 1 | fictional_performance.csv · record 2

## Evidence inventory and provenance

- fictional_activity.csv · 414 bytes · ATHAR generated fictional training data · parsed

  SHA-256: 6ed315e5042c518e5ecf8184b3b429d1833a7e2e086961171b6eb5d48b5847c5

  ID: 128ed07f-28d9-49b5-bf6a-ed370a9e75bb

- fictional_audit.json · 339 bytes · ATHAR generated fictional training data · parsed

  SHA-256: 0c2731bf4e334cc8ada963f9349c6adebe84b0b3bff7fa37b9d9920d7b35a6c5

  ID: 81915d77-e8df-4a93-81a3-4b11278ccfbe

- fictional_notes.log · 157 bytes · ATHAR generated fictional training data · parsed

  SHA-256: 245a0d5378796bf333763353ec7b0348877fccacef210a605dd536911a0285e1

  ID: 9e396feb-313b-4f10-afea-8377dd5c9a6a

- fictional_performance.csv · 2477 bytes · ATHAR generated fictional training dataset · parsed

  SHA-256: 6b6e1ff53bc47af301ee1adcedef206d8e45ca2512dd6e7c83c3a1ea044e8062

  ID: ee0255d9-d67b-4587-bb7a-b6c3a660f71a

- fictional_clock_discrepancy.json · 253 bytes · ATHAR generated fictional training dataset · parsed

  SHA-256: 0fe24a5306d040713249dd0a10dadb5b2672e0fadaaef57f2e5a8f2e885f742b

  ID: 252a42f7-c2a1-4857-860c-3c4d075a46b1

## Methodology

- Applied methods: rule, statistical, isolation_forest, lof

Case-scoped extraction, explicit UTC normalization, lexical retrieval and numerical cohort screening. No generative model. Statistical flags are not accusations.

## Timeline (UTC if resolved)

- 2027-01-06T05:00:00+00:00 · login · [fictional_activity.csv · record 1]

- 2027-01-06T05:02:00+00:00 · file_open · [fictional_activity.csv · record 2]

- 2027-01-06T05:02:05+00:00 · access_recorded · [fictional_audit.json · record 1]

- 2027-01-06T05:04:00+00:00 · Recorded entry · [fictional_notes.log · line 1]

- 2027-01-06T05:07:00+00:00 · file_save · [fictional_activity.csv · record 3]

- 2027-01-06T05:07:05+00:00 · save_recorded · [fictional_audit.json · record 2]

- 2027-01-06T05:10:00+00:00 · logout · [fictional_activity.csv · record 4]

- 2027-01-06T05:10:00+00:00 · sample_document_review · [fictional_performance.csv · record 1]

- 2027-01-06T05:12:00+00:00 · Recorded entry · [fictional_notes.log · line 2]

- 2027-01-06T05:12:00+00:00 · sample_document_review · [fictional_performance.csv · record 2]

- 2027-01-06T05:14:00+00:00 · sample_document_review · [fictional_performance.csv · record 3]

- 2027-01-06T05:16:00+00:00 · sample_document_review · [fictional_performance.csv · record 4]

- 2027-01-06T05:18:00+00:00 · sample_document_review · [fictional_performance.csv · record 5]

- 2027-01-06T05:20:00+00:00 · sample_document_review · [fictional_performance.csv · record 6]

- 2027-01-06T05:22:00+00:00 · sample_document_review · [fictional_performance.csv · record 7]

- 2027-01-06T05:24:00+00:00 · sample_document_review · [fictional_performance.csv · record 8]

- 2027-01-06T05:26:00+00:00 · sample_document_review · [fictional_performance.csv · record 9]

- 2027-01-06T05:28:00+00:00 · sample_document_review · [fictional_performance.csv · record 10]

- 2027-01-06T05:30:00+00:00 · sample_document_review · [fictional_performance.csv · record 11]

- 2027-01-06T05:32:00+00:00 · sample_document_review · [fictional_performance.csv · record 12]

- 2027-01-06T05:34:00+00:00 · sample_document_review · [fictional_performance.csv · record 13]

- 2027-01-06T05:36:00+00:00 · sample_document_review · [fictional_performance.csv · record 14]

- 2027-01-06T05:55:00+00:00 · sample_document_review · [fictional_clock_discrepancy.json · record 1]

## Observed evidence

- Record contains this excerpt: “{"action":"login","actor":"analyst-a","detail":"fictional successful sign-in","device":"lab-workstation","source_ip":"192.0.2.10","timestamp":"2027-01-06T08:00:00+03:00"}” [fictional_activity.csv · record 1]

- Record contains this excerpt: “{"action":"file_open","actor":"analyst-a","detail":"fictional report A","device":"lab-workstation","source_ip":"192.0.2.10","timestamp":"2027-01-06T08:02:00+03:00"}” [fictional_activity.csv · record 2]

- Record contains this excerpt: “{"action":"file_save","actor":"analyst-b","detail":"fictional report B","device":"lab-storage","source_ip":"192.0.2.20","timestamp":"2027-01-06T08:07:00+03:00"}” [fictional_activity.csv · record 3]

- Record contains this excerpt: “{"action":"logout","actor":"analyst-a","detail":"fictional sign-out","device":"lab-workstation","source_ip":"192.0.2.10","timestamp":"2027-01-06T08:10:00+03:00"}” [fictional_activity.csv · record 4]

- Record contains this excerpt: “{"action":"access_recorded","actor":"analyst-a","detail":"Synthetic audit check","device":"lab-storage","source_ip":"192.0.2.10","timestamp":"2027-01-06T08:02:05+03:00"}” [fictional_audit.json · record 1]

- Record contains this excerpt: “{"action":"save_recorded","actor":"analyst-b","detail":"Synthetic audit check","device":"lab-storage","source_ip":"192.0.2.20","timestamp":"2027-01-06T08:07:05+03:00"}” [fictional_audit.json · record 2]

- Record contains this excerpt: “2027-01-06T08:04:00+03:00 lab-workstation fictional status check completed” [fictional_notes.log · line 1]

- Record contains this excerpt: “2027-01-06T08:12:00+03:00 lab-storage fictional evidence collection note captured” [fictional_notes.log · line 2]

- Record contains this excerpt: “{"account":"training-account","action":"sample_document_review","detail":"Generated response duration, not measured real telemetry","device":"fictional-workstation-A","duration_ms":"31","event_id":"TRAIN-001","status":"complete","timestamp":"2027-01-06T08:10:00+03:00"}” [fictional_performance.csv · record 1]

- Record contains this excerpt: “{"account":"training-account","action":"sample_document_review","detail":"Generated response duration, not measured real telemetry","device":"fictional-workstation-A","duration_ms":"34","event_id":"TRAIN-002","status":"complete","timestamp":"2027-01-06T08:12:00+03:00"}” [fictional_performance.csv · record 2]

- Record contains this excerpt: “{"account":"training-account","action":"sample_document_review","detail":"Generated response duration, not measured real telemetry","device":"fictional-workstation-A","duration_ms":"37","event_id":"TRAIN-003","status":"complete","timestamp":"2027-01-06T08:14:00+03:00"}” [fictional_performance.csv · record 3]

- Record contains this excerpt: “{"account":"training-account","action":"sample_document_review","detail":"Generated response duration, not measured real telemetry","device":"fictional-workstation-A","duration_ms":"40","event_id":"TRAIN-004","status":"complete","timestamp":"2027-01-06T08:16:00+03:00"}” [fictional_performance.csv · record 4]

- Record contains this excerpt: “{"account":"training-account","action":"sample_document_review","detail":"Generated response duration, not measured real telemetry","device":"fictional-workstation-A","duration_ms":"43","event_id":"TRAIN-005","status":"complete","timestamp":"2027-01-06T08:18:00+03:00"}” [fictional_performance.csv · record 5]

- Record contains this excerpt: “{"account":"training-account","action":"sample_document_review","detail":"Generated response duration, not measured real telemetry","device":"fictional-workstation-A","duration_ms":"31","event_id":"TRAIN-006","status":"complete","timestamp":"2027-01-06T08:20:00+03:00"}” [fictional_performance.csv · record 6]

- Record contains this excerpt: “{"account":"training-account","action":"sample_document_review","detail":"Generated response duration, not measured real telemetry","device":"fictional-workstation-A","duration_ms":"34","event_id":"TRAIN-007","status":"complete","timestamp":"2027-01-06T08:22:00+03:00"}” [fictional_performance.csv · record 7]

- Record contains this excerpt: “{"account":"training-account","action":"sample_document_review","detail":"Generated response duration, not measured real telemetry","device":"fictional-workstation-A","duration_ms":"37","event_id":"TRAIN-008","status":"complete","timestamp":"2027-01-06T08:24:00+03:00"}” [fictional_performance.csv · record 8]

- Record contains this excerpt: “{"account":"training-account","action":"sample_document_review","detail":"Generated response duration, not measured real telemetry","device":"fictional-workstation-A","duration_ms":"40","event_id":"TRAIN-009","status":"complete","timestamp":"2027-01-06T08:26:00+03:00"}” [fictional_performance.csv · record 9]

- Record contains this excerpt: “{"account":"training-account","action":"sample_document_review","detail":"Generated response duration, not measured real telemetry","device":"fictional-workstation-A","duration_ms":"43","event_id":"TRAIN-010","status":"complete","timestamp":"2027-01-06T08:28:00+03:00"}” [fictional_performance.csv · record 10]

- Record contains this excerpt: “{"account":"training-account","action":"sample_document_review","detail":"Generated response duration, not measured real telemetry","device":"fictional-workstation-A","duration_ms":"31","event_id":"TRAIN-011","status":"complete","timestamp":"2027-01-06T08:30:00+03:00"}” [fictional_performance.csv · record 11]

- Record contains this excerpt: “{"account":"training-account","action":"sample_document_review","detail":"Generated response duration, not measured real telemetry","device":"fictional-workstation-A","duration_ms":"34","event_id":"TRAIN-012","status":"complete","timestamp":"2027-01-06T08:32:00+03:00"}” [fictional_performance.csv · record 12]

- Record contains this excerpt: “{"account":"training-account","action":"sample_document_review","detail":"Generated response duration, not measured real telemetry","device":"fictional-workstation-A","duration_ms":"900","event_id":"TRAIN-013","status":"complete","timestamp":"2027-01-06T08:34:00+03:00"}” [fictional_performance.csv · record 13]

- Record contains this excerpt: “{"account":"training-account","action":"sample_document_review","detail":"Generated response duration, not measured real telemetry","device":"fictional-workstation-A","duration_ms":"40","event_id":"TRAIN-014","status":"complete","timestamp":"2027-01-06T08:36:00+03:00"}” [fictional_performance.csv · record 14]

- Record contains this excerpt: “{"account":"training-account","action":"sample_document_review","detail":"Independent fictional export with discrepant time; not proof of manipulation.","device":"fictional-workstation-A","event_id":"TRAIN-013","timestamp":"2027-01-06T08:55:00+03:00"}” [fictional_clock_discrepancy.json · record 1]

## Hypotheses

- The timestamp discrepancy could reflect different lifecycle stages, duplicated records, clock variation or inconsistent recording. None is established. [fictional_performance.csv · record 13 | fictional_clock_discrepancy.json · record 1]

- Statistical atypicality may reflect legitimate variation, data quality, sampling or an event requiring review. [fictional_performance.csv · record 13]

- Statistical atypicality may reflect legitimate variation, data quality, sampling or an event requiring review. [fictional_performance.csv · record 5]

- Statistical atypicality may reflect legitimate variation, data quality, sampling or an event requiring review. [fictional_performance.csv · record 10]

- Statistical atypicality may reflect legitimate variation, data quality, sampling or an event requiring review. [fictional_performance.csv · record 13]

- Statistical atypicality may reflect legitimate variation, data quality, sampling or an event requiring review. [fictional_performance.csv · record 13]

## Conflicting observations

- Records sharing explicit event identifier 'TRAIN-013' report 2 distinct UTC instants. [fictional_performance.csv · record 13 | fictional_clock_discrepancy.json · record 1]

## Statistical flags

- isolation_forest marked this numeric observation atypical; field-only cohort n=14, assumed contamination 10%. [fictional_performance.csv · record 13]

- lof marked this numeric observation atypical; field-only cohort n=14, assumed contamination 10%. [fictional_performance.csv · record 5]

- lof marked this numeric observation atypical; field-only cohort n=14, assumed contamination 10%. [fictional_performance.csv · record 10]

- duration_ms met/exceeded fixed illustrative threshold 160; this is a synthetic measurement rule, not an actual SLA or forensic finding. [fictional_performance.csv · record 13]

- duration_ms differs from cohort median using robust median/MAD (fallback scale if zero MAD); cohort n=14. [fictional_performance.csv · record 13]

## Warnings

No recorded items in this section.

## Missing information

No recorded items in this section.

## Investigator notes

- 2026-12-27T20:26:41.750+00:00 · All records generated in memory. Documentation-range addresses, fictional actors and systems. Analyst review only.

## Finding dispositions

No recorded items in this section.

## Timeline annotations

No recorded items in this section.

## Chain of custody verification

Local chain status: verified

Head hash: 17de002f49e0ef722a219debe67936c850158ad63d26eb680065722c01673a3e

Local hash chain has no external anchor or trusted timestamp. A privileged database writer may rewrite or truncate a chain.

## Custody activity

- #1 · 2026-12-27T20:26:41.744+00:00 · case_created · case · SHA-256 d95a15c75729e02ab3840180032939fe9ce4b4f62694db724c597b7ce5308c60

- #2 · 2026-12-27T20:26:41.749+00:00 · evidence_imported · 128ed07f-28d9-49b5-bf6a-ed370a9e75bb · SHA-256 a89aa2abd16bfa8f5d2c94f96767233d842edc984c7c4c721c097c829eef3c0c

- #3 · 2026-12-27T20:26:41.749+00:00 · evidence_imported · 81915d77-e8df-4a93-81a3-4b11278ccfbe · SHA-256 9a8521a14b191435fbb515ad5410bba06da1464b3b71f29da7eeaf52e3f213c2

- #4 · 2026-12-27T20:26:41.749+00:00 · evidence_imported · 9e396feb-313b-4f10-afea-8377dd5c9a6a · SHA-256 5312693b86d7c3e874bd64f161019173d331c4dacfb7a17969d0f882489cc97e

- #5 · 2026-12-27T20:26:41.750+00:00 · note_added · case · SHA-256 ca8b95b7968b6628717f92b5d71142f1c061534c8f8be3314d76f3c6d6fceb1d

- #6 · 2026-12-27T20:26:41.752+00:00 · evidence_imported · ee0255d9-d67b-4587-bb7a-b6c3a660f71a · SHA-256 f9b8785311e4cc7d576f7f5d068b0e0dc8b37999d6b361e9701c4092be81e6f2

- #7 · 2026-12-27T20:26:41.754+00:00 · evidence_imported · 252a42f7-c2a1-4857-860c-3c4d075a46b1 · SHA-256 17de002f49e0ef722a219debe67936c850158ad63d26eb680065722c01673a3e

## Limitations

No ground truth for imported samples; source claims are not independently verified. Local hash verification proves byte consistency, not authenticity. SQLite is not encrypted or court-certified. No cloud, real government data or actual device acquisition.
