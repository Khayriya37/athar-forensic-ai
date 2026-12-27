# Evidence-Grounded Offline Digital Forensic Investigation: Evaluating Retrieval, Anomaly Detection and Explainability on Synthetic Case Evidence

**ATHAR | أثر — Proposed academic manuscript outline**

**Status:** research design only; do not present this as a published or completed study. No empirical findings, institution approval, affiliations, local model performance or evidential conclusions are claimed.

## Proposed abstract (complete only after results)

Offline evidence analysis can reduce reliance on external processing and enable transparent review of forensic findings. This study proposes ATHAR, an independent local digital-forensic research workstation that separates preserved synthetic evidence from derived analytical views. The research compares conventional detection rules, statistical methods, available local machine learning and case-scoped lexical evidence retrieval using labeled artificial records. Where feasible, a separately verified local generative provider may be evaluated under the same evidence and privacy constraints; otherwise the system and research are explicitly non-generative. Evaluation covers evidence-grounding quality, unsupported claims, anomaly detection errors, resource usage, integrity verification and reproducibility. Results and effect sizes are to be computed, not guessed.

## 1. Introduction

- Motivation: local control of investigative data, evidence integrity, explainability and research reproducibility.
- Problem: retrieval and unusual-event flags can help organize evidence, but they do not establish causal truth or criminal attribution.
- Scope: fictional labeled cases and authorized user-created synthetic non-government test files; no real government evidence, live cases, device acquisition or credential extraction.
- Proposed contribution: integrated local case management, hashed evidence vault, evidence-linked extractive analysis, timeline/relationship views, reviewable anomaly flags and research evaluation.
- Distinguish private local processing from real-world evidential authenticity, legal admissibility and immutable custody. No official NCSC or other institutional endorsement.

### Research questions

1. How accurately do rule-based and unsupervised local anomaly methods flag pre-specified unusual synthetic records, and with what false-positive burden?
2. How well does case-specific bilingual retrieval return labeled relevant records while refusing unsupported/cross-case claims?
3. How do evidence citations and explicit uncertainty affect the reviewability of derived observations?
4. What processing time and Python memory allocation are observed across synthetic dataset sizes on the verified hardware?
5. If a suitable local generative model is verified later, does it improve answer completeness against the same case-specific evidence, compared with the non-generative baseline, without increasing unsupported statements?

Questions 1–4 do not require generative AI. Question 5 is deferred until the local provider, model version, licensing, offline constraints and performance can be verified.

## 2. Related work and public guidance

- Conduct structured review of digital forensic evidence integrity, chain-of-custody traceability, explainable anomaly methods, local retrieval, evidence grounding and privacy-preserving research. Record databases, search terms, inclusion criteria and dates. Avoid declaring novelty/gaps without literature review.
- NIST SP 800-86 (2006) describes forensic methods for IT incident response, not law-enforcement certification or legal advice; [official publication](https://csrc.nist.gov/pubs/sp/800/86/final).
- NIST SP 800-61r3 (final 3 April 2025) provides incident-response guidance across cybersecurity risk-management functions; [official publication](https://csrc.nist.gov/pubs/sp/800/61/r3/final).
- Bahrain NCSC public Baseline Cyber Security Controls, 2022, NCSC-CP-D22-0001, subdomain 4.2, addresses incident evidence preservation and reporting. [Official source, p. 28](https://www.ncsc.gov.bh/assets/images/baseline_cybersecurity_controls_v1_80828fdb7d.pdf#page=28), [p. 29](https://www.ncsc.gov.bh/assets/images/baseline_cybersecurity_controls_v1_80828fdb7d.pdf#page=29). ATHAR is relevant to those public concepts but does not certify compliance or implement official procedures.
- Check current standards and requirements before real applications; use original publication titles, not implied endorsement.

## 3. Research system and methods

- Document case/evidence ID model, byte-preserving import, SHA-256 verification and custody log semantics. Describe permitted formats and exact parser capabilities; a preserved PDF is not necessarily extracted or OCR'd.
- Describe parsed derivative storage, original evidence locators (file name, evidence ID and record/line/page where available), source-linked event extraction, ordering, timezone and timestamp ambiguity treatment and relationship-graph rules.
- Define English/Arabic lexical retrieval, concept normalization, answer evidence selection and abstention. Distinguish observed text/fields from interpretations and hypotheses. No identity matching beyond explicit record links. Report unsupported and contradictory evidence explicitly.
- Specify conventional threshold/rule baseline, robust median/MAD statistical outlier procedure, Isolation Forest and Local Outlier Factor with minimum cohort/available dependency conditions, contamination assumptions, features and preprocessing. Label flags as research signals, not determinations of wrongdoing. A confirmed/rejected review decision represents investigator feedback, not externally verified ground truth.
- Use case-scoped retrieval and synthetic ground-truth labels independent of detection output. Specify data generation seeds, train/test or evaluation protocol, cohort size and class distribution. Do not tune thresholds to test labels.
- Compare local generative inference only if a verified model/runtime exists. Otherwise mark **not evaluated**, never substitute another provider or fabricate comparisons. Compare retrieval quality even without a generative model.

## 4. Experiment design

See [RESEARCH.md](RESEARCH.md) for detailed evaluation design, relevant/irrelevant evidence labels, confusion matrix, precision/recall/F1, false-positive rate, case-scoped retrieval Recall@k and MRR, citation support vs structural validity, unsupported claims and abstention, time/memory measurement, controlled seeds and uncertainty.

Pre-register primary endpoints, choose dataset sizes and replications before outcome inspection, then evaluate per anomaly type and language. Compare methods on identical synthetic records and test splits/questions. Save exact environment, versions, source/fixture hashes and raw results. An automated detector's apparent precision on one generated dataset is not real-world forensic validity.

## 5. Results — pending

Populate from verified saved runs only. Suggested structure:

1. Integrity test summary: identical original/copy digest and verification outcome, controlled synthetic tamper test, custody chain status, parser warnings.
2. Detection table: TP/FP/TN/FN, precision, recall, F1, FPR, method availability, cohort and threshold.
3. Retrieval table: Recall@k, MRR, language breakdown, cross-case isolation check, abstention and unsupported claim review.
4. Source-linked qualitative examples: observed record, exact locator, anomaly explanation, investigator note/hypothesis, and remaining uncertainties. No invented source or evidence.
5. Runtime/resource table: measured elapsed time and memory scope; actual environment reported in [ENVIRONMENT.md](ENVIRONMENT.md). Model inference performance must remain not evaluated if local model is unavailable.
6. Uncertainty/sensitivity plots across fixed seeds, cohort sizes, anomaly intensity, missingness and timestamp ambiguity, if actually performed.

No numeric placeholders, invented accuracy, fabricated statements or unsupported real comparisons.

## 6. Discussion and limitations

Discuss conditional effects within the artificial dataset and differences between anomaly labels, hypotheses and evidential conclusions. Synthetic planted outliers and lexical questions may overstate performance compared with heterogeneous real investigations. Retrieval rank, citation existence and claim support are distinct. Anomaly scores are not probabilities of wrongdoing, and a timestamp difference may reflect timezone, clock drift or data-entry differences rather than misconduct. Graph adjacency indicates modeled record associations only.

Local-only execution reduces an external disclosure pathway but cannot establish OS, backup or application security, at-rest encryption, trusted time, immutable custody, courtroom admissibility, or legal compliance. The environment's absence of a verified local model and PDF parser must remain explicit. Future empirical research requires authorization, ethical and legal review, secure handling and independent validation. No live or government records in this prototype.

## 7. Conclusion (pending)

Summarize tested functionality and evidence-supported conditional results only after evaluation. Outline future research in bilingual retrieval, independently validated local model adapters and audited evidence handling. Avoid recommending institutional deployment from a portfolio demonstration.

## Reproducibility appendix

Source/fixture versions, configurations/seeds, labeling procedure, test split, supported formats, record locator semantics, detector availability/thresholds, evaluation scripts, result files, memory measurement scope and completed/untested security checks. Document tools and assistance in accordance with venue requirements.
