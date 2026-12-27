# ATHAR | أثر — Research evaluation and benchmarking methodology

**Scope: synthetic, offline forensic research prototype.** Use only bundled labeled artificial case evidence or investigator-created authorized synthetic non-government samples. No real cases, identities, device acquisition, credentials or actual logs. No results in this document are fabricated. Run actual code for metrics and retain fixture/output provenance.

## 1. Research objectives and methods

ATHAR's baseline is explicitly non-generative. The selected local Python environment has verified scikit-learn 1.4.0 and NumPy 1.26.3; no local generative model was verified (see [ENVIRONMENT.md](ENVIRONMENT.md)). This permits comparison of supported conventional and statistical/ML techniques without external AI. Additional inference must remain disabled/not evaluated until a verified offline provider exists.

| Method family | Actual/expected research role | Caveats |
|---|---|---|
| Conventional rule baseline | Explicit transparent rules on synthetic records/fields | Rules detect defined patterns; cannot establish who caused an event |
| Statistical outliers | Robust median/MAD-based deviation analysis, with degenerate-cohort handling as implemented | Threshold/feature choice affects errors; cohort assumptions matter |
| Isolation Forest (optional sklearn) | Unsupervised anomaly scores for eligible cohorts | Fixed contamination/seed and feature choices must be logged; score not probability of misconduct |
| Local Outlier Factor (optional sklearn) | Local-density analysis on sufficiently large cohorts (engine minimum 8) | Neighborhood size and contamination affect labels; no tiny-cohort use |
| Temporal consistency checks | Identify conflicting or uncertain timestamps from structured evidence; normalize explicit offsets or deliberately specified timezone | Clock error, missing zone and alternate representation can explain inconsistency |
| Bilingual lexical retrieval and extractive summaries | Retrieve case-scoped records by terms/concepts, return source-linked observations and warnings | Lexical relevance not semantic proof or factual correctness; non-generative |
| Local generative inference | **Not evaluated** on inspected environment; hypothetical future local adapter verified before testing | No cloud API, provider substitution, assumed model presence or invented performance |

investigator.py accepts case-scoped parsed vault records with evidence ID, filename, structured fields/text and one-based line, logical record or page locator. Analysis constructs explicit events, timeline, source-linked relationships and observed statements versus hypotheses or missing/conflicting information. Correlations reflect explicit structured/recognized fields; matching an account label is not identity attribution. PDF parsing requires compatible verified local parser; preserving hash for inaccessible PDF content is not interpretation. Never claim a result from unparsed files.

## 2. Synthetic data and labeling

Generate artificial cases with reproducible seeds, fictional account/device/file labels, structured event records and bilingual note text. Use deliberately planted statistical extremes, duplicate/conflicting timestamps, missing fields and ambiguous alternatives. Include *benign* unusual events to test false positives; anomaly labels represent generation mechanism, not culpability or actual cybersecurity incidents.

Maintain expected evidence locators using evidence ID, filename and line/record/page number. For retrieval, create prespecified questions in Arabic and English with:
- case-specific relevant record IDs/locators;
- distractor records with shared terminology;
- absent-answer questions;
- conflicting statements requiring both sources;
- labels occurring in a second case to test isolation.

Keep truth labels separate from detector rules. Don't tune on test labels. Label unanswerable questions based on known absence from parsed corpus, not missed keyword. Distinguish unparsed/unsupported formats from true absence. Bilingual match does not prove equal language performance.

Record versioned fixture source, generator seed, corpus hashes, record count, anomaly count/type, class prevalence, question set, expected locators/cases. Never substitute real examples to increase realism. Imported sample files remain authorized, fictional and local.

## 3. Fair comparison and experiment design

1. Freeze identical synthetic cases/questions and corpus for methods, with the same allowed evidence and comparable workload. Detection and retrieval solve different tasks; do not compare their accuracy directly.
2. Declare baseline, statistical and optional verified ML methods before measuring. Specify features, scaling, thresholds, contamination, cohort boundaries, minimum size and seed. Method unavailable due to dependency/cohort: report explicit unavailable, not zero or silent replacement.
3. Predeclare train/development/test or suitable evaluation design. Tune only on development seeds; hold out final seeds. Unsupervised learning may fit without class labels, but document preprocessing, fitting cohort and test-label separation. In-sample exploratory scores are not out-of-sample generalization.
4. Run deterministic benchmark with saved seed and supported record count using laboratory or benchmark(seed,count) function. Keep config, labels, fixture hashes, outputs, measured values and versions. Compare repeated seeds before stronger claims; use paired seed sets across methods.
5. Use disposable synthetic case for integrity and security negative tests. Never deliberately modify live vault. Detecting known tampering verifies a tested property, not forensic certification.

The repository's automated tests and current laboratory can support exploratory checks. Formal replication, intervals and sensitivity claims depend on actually executing the protocol and retaining observations.

## 4. Metrics and interpretation

### Detection

For declared synthetic truth and predicted flags:
- TP: planted anomaly flagged; FP: non-anomaly flagged; TN: non-anomaly unflagged; FN: planted anomaly missed.
- Accuracy = (TP+TN)/(TP+FP+TN+FN); precision = TP/(TP+FP); recall/sensitivity = TP/(TP+FN).
- F1 = 2 × precision × recall/(precision+recall); false-positive rate = FP/(FP+TN), distinct from 1−precision.
- Report all confusion counts, prevalence, precision, recall and FPR. High accuracy can arise with rare anomalies; don't rely on it.
- If denominator zero, report undefined/not applicable or disclose implemented convention. Never set missing method results to zeros. Use actual engine outputs and independently recompute where possible.
- Distinguish threshold sensitivity, detector availability, contamination assumption, synthetic anomaly severity and features. Confirm/dismiss review is distinct from synthetic truth label.

### Retrieval and evidence grounding

For question q, let G(q) denote prespecified set of relevant synthetic record locators, and R_k(q) the distinct first-k retrieved locators. Recall@k = |R_k(q) intersect G(q)| / |G(q)| for answerable questions. Reciprocal rank = 1/(rank of first relevant result), or 0 where answerable but none matched. MRR averages over declared evaluation questions. Record k/ranking/tie behavior; avoid inflating by duplicate citations. For questions with no relevant record report separate abstention/false-support rates rather than dividing by zero.

Current engine reports actual synthetic Recall@k/MRR and a **structural unsupported-citation measure**. A structurally valid citation resolves to a corresponding in-case record, but does not automatically support the accompanying statement. Missing citation is a measurable defect; present citation not proof of semantic grounding. For rigorous future claim evaluation:
- Define claim unit before scoring; classify attributed observations as supported, contradicted, not evidenced or ambiguous by human review against exact locator.
- Report unsupported claims / total evaluated claims, contradicted claims separately, claim coverage and abstentions. Separate factual source text from hypotheses.
- Test cross-case leakage with second synthetic case using conflicting labels; any out-of-case citation unacceptable even if ranked highly.
- Include Arabic/English breakdown and confidence intervals or counts, not equal-language-quality claim until verified.
- If local model unavailable report not evaluated; do not call structural citation metric a hallucination rate or imply an LLM produced an answer. Human semantic scoring is proposed unless independently performed.

### Efficiency and resource measurement

Use actual elapsed time from monotonic timer over bounded operation, dataset size, method, repetitions and cold/warm context. Benchmark captures peak **Python allocations** via tracemalloc; this does **not** capture full process RSS, NumPy/scikit-learn native buffers or GPU memory. Label scope/units exactly. Add separate process working-set/GPU peaks only if actually measured, and don't compare Python-only peak to full process peak as equivalent. Hardware/software in [ENVIRONMENT.md](ENVIRONMENT.md). No local LLM memory/inference claims without working measured model.

## 5. Replication and uncertainty

A single labeled synthetic run demonstrates functionality only. Prespecify e.g. 30–100 independent generator seeds per dataset-size stratum within runtime limits, paired across methods and saved with configurations. Keep separate pilot/development seeds to debug/tune. Matched seed IDs align synthetic fixtures but not necessarily every model RNG draw; document exact design.

Compute differences per complete independently generated case/dataset; records within case are not independent. Report mean/median, spread, sample size and appropriate uncertainty. For paired mean differences a 95% interval is mean difference ± t critical × SD of differences / sqrt(n), when justified; paired-bootstrap resampling of whole independent fixtures preserves records/questions per draw (record bootstrap seed and repetitions). For rare events, undefined denominators or small samples show instability/individual outcomes. Do not infer significance from unrelated marginal interval overlap. Multiple comparisons need cautious interpretation and prespecified primary endpoints.

Intervals/rankings quantify sampling variability conditional on fictional generation and evaluation, not actual investigator accuracy, legal reliability or operational outcomes.

## 6. Sensitivity and ablation plan

Vary declared synthetic inputs across prespecified lawful ranges, hold seed/other factors fixed where applicable:
- Record count and anomaly prevalence/intensity; small versus populated cohorts and degenerate median/MAD.
- Statistical threshold, contamination and LOF neighborhood only where implementation exposes/configures them; otherwise future study, not working control.
- Missing fields, explicit offsets and unknown timezone; compare normalized with unresolved time, not assumed authoritative time.
- Preserved-but-unparsed PDF/malformed source; inspect warnings and abstention rather than invented content.
- Arabic/English, synonyms and irrelevant same-term records; compare rank and locator coverage.
- Unanswerable/conflicting evidence, cross-case distractors, redundant records and citation boundary cases.
- Evidence extraction versus conventional rule/ML flags as distinct analyses. Later verified local generative adapter versus non-generative retrieval only with same corpus, questions, labels and comparable output criteria.

Show how precision/recall, FPR, coverage, false support and resource use vary; a higher score does not prove better forensic judgment.

## 7. Verification checklist and publication conditions

- Original bytes match import digest and remain unchanged by notes/analysis. Disposable vault for deliberate integrity failure.
- Custody detects tested edits; disclose lack of external trust anchor, signatures and court certification.
- Validate case-specific reads/searches, locators, timeline ambiguity, explicit graph links, parser warnings; mixed-case distractor IDs and absent evidence.
- Review statistical and optional sklearn output and independently recompute confusion matrix, Recall@k/MRR, timing scope and fixture labels. Never mark unavailable method success.
- Verify reviews/annotations and reports include source references, limitations and observation/hypothesis/human decision separation. Confirm actual editable/PDF workflow.
- Test offline execution/no runtime downloads; malformed input, host/origin controls, safe rendering and exports on synthetic environment. Passing tests do not certify security.
- Record actual completed tests and untested components; no fabricated numeric results or claims about real people. See [THREAT_MODEL.md](THREAT_MODEL.md).

External validity requires approved research ethics/legal/security review, independently validated methods and authorized evidence in a separate future environment; none is included here.
