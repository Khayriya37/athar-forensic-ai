# ATHAR local extractive investigation methodology (engine 1.0)

## Purpose, evidence boundary and provenance

ATHAR is an independent investigative research prototype, not a forensic
certification, government affiliation, admissibility determination or tool
that establishes criminal conduct. Synthetic examples and explicitly
authorised local evidence only. No operational government records, credentials,
external data access, network calls, cloud AI, or generative language model
inference are used by this engine. It does not modify evidence originals or
execute consequences. Human review is required. An observation is about
recorded content; it does not prove the alleged event, attribution, truth,
authenticity, authorship, intent or causation.

The local vault supplies a flat case-specific record list: evidence_id,
locator (type line/record/page, 1-based index), filename, text, fields.
The server must enforce case-specific vault ownership before passing records;
the engine rejects explicit conflicting case IDs, duplicate locators and
unsupported locator types. Case ID can be supplied explicitly, or recovered
only when the input records all carry one case ID. If a record does not carry
a case ID, the engine relies on the vault/server for provenance, not arbitrary
external input. CSV record indexes are data records, JSON record indexes
refer to parsed records, TXT/log line numbers are physical line locators,
and PDF/page references exist only when the vault can extract pages.
Exact original files and hashes remain the vault's remit.

Input bounds: 5,000 parsed records/case, 8,000 characters per source text,
100 simple structured fields/record. Nested structures are not flattened by
this engine (the vault may supply structured record fields). A display
projection bounds excerpts, strips control characters and redacts common
credential-keyed fields, credential tokens and email patterns. Original data
is not changed; the redaction is simple pattern-based and not comprehensive
data-loss prevention. Do not submit credential material or actual government
records. Event/fact/anomaly display limits are 1,000, graph 1,800 nodes and
4,000 edges; truncation is declared. Anomaly analysis is limited to the
largest 12 recognised numeric cohorts. These bounds are practical resource
limits for a local prototype, not an assertion of complete forensic coverage.

## Structured event extraction and time

CSV/JSON structured field aliases accept explicit timestamps, actions, device,
account, file/document, event identifier, status and recognised numeric fields.
Common Arabic structured field headings are mapped to canonical fields.
TXT/log lines use a conservative ISO timestamp regex and recognized explicit
key=value tokens. No inferred ownership, identity or causality from arbitrary
free text. Numeric and entity fields are retained only in a bounded display
projection; sensitive credential keys are excluded.

Timestamp with explicit offset is converted to UTC ISO 8601 while original
recorded timestamp and citation remain visible. An explicit record timezone
of UTC, Asia/Bahrain or a fixed offset may normalize a naive timestamp.
An explicit user-selected timezone assumption is recorded separately as
assumed_timezone and flagged for verification. No timezone inference from
location or abbreviations such as AST. An ambiguous/unparseable time, missing
offset, date-only record or unsupported format has no inferred UTC instant
and receives a missing/uncertain warning. Explicit epoch seconds and
milliseconds fields are supported. Normalized timeline sorts known UTC
instants, then unresolved items in source order; unresolved source records
must not be interpreted as chronologically ordered events.

A repeated explicit event ID with distinct *non-assumed* normalized UTC
timestamps is a potential discrepancy, not proof of a clock error or tampering.
Multiple explicit timestamp fields within a parsed record with different UTC
instants are separately flagged because they may simply denote different
lifecycle stages. Unknown or assumed timestamps leave comparison unresolved.
Actual UTC-equivalent offsets are not considered distinct. Hypotheses offer
alternatives (different event stages, duplication, recording inconsistency,
clock variation) and ask for human verification of source field definitions
and provenance. Each observation or hypothesis includes exact evidence
locators.

Graph nodes are document/evidence, event, explicit device/file/account/
document fields, and recorded or normalized timestamp. Edges indicate
record containment, explicit field presence or normalization. Repeated
strings are shared *labels*, not proof of common identity, authorship,
control, causality, ownership or actual infrastructure topology.
Graph labels and IDs are case-scoped; no cross-case matching is performed.

## Bilingual extractive retrieval

The question-answer path is lexical, not generative. It tokenizes literal
English/Arabic words, removes a small stop-word list, normalizes common Arabic
characters and diacritics, and expands a curated bilingual concept dictionary
(device, file, account, login, timestamp, action, duration, etc.). The corpus
uses bounded text and simple parsed fields. A score uses inverse document
frequency and capped term recurrence; related concept terms receive 45% weight
relative to exact terms. Scores are case-relative lexical rankings, not
probabilities or semantic confidence. Results cite exact source locators and
surface direct excerpts (with display redactions), never invent an answer.
If no term matches, ATHAR abstains with an English/Arabic explanation.
Arabic answers use bilingual introductions and preserve source-language
excerpts; no automatic semantic translation of the evidence.

The unsupported-claims metric checks structural existence of each displayed
citation ID in the selected case; it does not validate semantic meaning,
authenticity or expert interpretation. No citation-free causal conclusion is
generated. All findings should be independently evaluated by a reviewer.

## Numeric screening methods and limitations

Recognized numeric fields (counts, duration, size, latency, amount, etc.) form
separate **one-dimensional field cohorts**, not learned context-specific user
profiles. No identity identifiers or timestamps are used as numeric features.
Heterogeneous populations, normal traffic variation, collection artifacts and
context differences may appear atypical. The engine treats flags as hypotheses
requiring review, not established incidents or misconduct.

- **Fixed conventional rule baseline:** the deliberately illustrative,
  declared-a-priori threshold is duration ≥160 milliseconds (or ≥0.160
  seconds when explicitly labelled duration_seconds). It applies to explicit
  unit-labelled fields duration_ms, latency_ms, response_time_ms and
  elapsed_ms; no generic unitless duration is inferred. Any matching
  observation triggers a review flag without fitted data, labels, or a
  minimum cohort. It is a conventional synthetic comparison baseline, not
  an actual SLA, institutional rule, incident indicator or forensic finding.
  If no supported field exists, the method is not evaluated.
- **Statistical robust screening:** at least five records for a field.
  Score = |value−median|/(1.4826 × median absolute deviation); if MAD is
  effectively zero use max(1, 0.1 × |median|) as explicit fallback scale.
  Flag score >3.5. The fallback is conservative but illustrative.
- **Isolation Forest:** when installed scikit-learn imports successfully and
  there are at least eight observations per field, fit 80 trees, random_state=42,
  contamination=.10, n_jobs=1. Use model's -1 flags; expose nonnegative
  negative decision-function score. It is an unsupervised numerical model,
  not a language model or calibrated likelihood.
- **Local Outlier Factor:** same local import/cohort condition.
  Set n_neighbors=min(20,n−1), contamination=.10, n_jobs=1; fit/predict and
  expose outlier offset relative to negative outlier factor. Similarly
  conditional on cohort and contamination assumptions.

The optional models were locally executed on scikit-learn 1.4.0 and NumPy
1.26.3 at development time. No installation or downloads performed.
capabilities() checks import availability on the actual runtime; when a
method is unavailable, insufficiently populated or cannot fit, it reports
that limitation rather than fabricating a finding. Default method is the
stdlib statistical method. The conventional rule is always available; all methods run with method="all" when explicitly
selected; no generative/local language model exists in this prototype.

## Reproducible synthetic benchmark

synthetic_dataset(seed,count) generates 10–500 fictional records with
overlapping numeric duration distributions and unique fictional lexical
reference tokens. Binary latent labels are stored separately in truth, keyed
by evidence citation ID. Labels are not passed to classification. The class
generator assumes 15% nominal positives, some overlapping distributions and
benign nuisance extremes. It is an illustrative dataset, not operational
forensic ground truth. The same records are screened with each available
strategy; TP,TN,FP,FN and percentages accuracy/precision/recall/false positive
rate are calculated after predictions. Undefined denominators return null.
A method without a successful fit is marked not_evaluated, no metrics invented.
Benchmark output records class balance, configuration and engine version.

Synthetic English/Arabic query sets contain explicit unique lexical
references. Evaluate Recall@5 (percent) and mean reciprocal rank (0–1),
include relevant/retrieved citation IDs, and verify no-match abstention.
These retrieval tests do not establish semantic comprehension or independent
expert-level research performance. Unsupported citation count is structural,
not a measure of real-world truth. Performance timing is perf_counter
milliseconds and incremental Python allocation peak measured with tracemalloc
KiB while analyzing cases; neither represents whole-system RSS, GPU use or
hardware-independent speed. Benchmark invocations serialize tracing; other
host activity may still affect measurements.

The generator and screening assumptions are related; no claim of real-world
effectiveness or model superiority is warranted. Compare across multiple
seeds, report class balance and method limitations, and use independent
authorised evidence and human review before making actual forensic findings.

## API and tests

- analyze(evidence,case_id=None,question="",timezone=None,method="statistical")
  returns structured events/timeline, observed facts, hypotheses/conflicts,
  missing information, warnings, anomalies, explicit graph, citations,
  bilingual extractive/count summaries, metrics and optional retrieval.
  analyse is an equivalent alias.
- retrieve(evidence,question,case_id=None,limit=8) returns ranked extracts,
  evidence locators, bilingual no-inference answer, and structural checks.
- capabilities() reports actual installed numerical methods and no LLM.
- benchmark(seed=42,count=80) reports measured synthetic classification,
  retrieval metrics and limitations.

Run from repository root:
python -B -m unittest discover -s tests -p test_investigator.py -v

Eleven automated tests cover case separation, exact evidence locators, timezone
handling without guessing, Arabic field recognition, explicit graph nodes and
edges, conflicting timestamps, bilingual lexical retrieval and abstention,
redaction without modifying input, robust and optional numeric screening,
unavailable-method fallback and benchmark arithmetic/label isolation.
No live systems or data used.
