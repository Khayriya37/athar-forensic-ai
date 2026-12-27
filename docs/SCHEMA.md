# ATHAR — Local SQLite vault schema and evidence workflow

ATHAR is an independent fictional research prototype, not a certified evidence-management or forensic acquisition tool. It does not access devices, government systems, traffic, accounts, actual files by pathname, external services, or protected evidence sources. Only bytes explicitly provided by the caller, marked synthetic or authorised non-government sample material, enter a local vault. The synthetic sample is generated entirely in memory.

## Tables

| Table | Keys and data | Application constraints |
| --- | --- | --- |
| cases | id (UUID), title, description, priority, status, synthetic, created_at, updated_at | Archive rather than delete; reopen archived case explicitly. |
| evidence | id (UUID), case_id FK, filename, source, original BLOB, size, sha256, synthetic, authorized, imported_at, parse_status, parse_note, records_json | Original bytes, captured metadata and derivative records are not edited or deleted by ATHAR; SQLite triggers reject UPDATE and DELETE. |
| notes | id, case_id FK, text, created_at | Notes append; custody records hash of note text. |
| annotations | id, case_id FK, evidence_id FK, locator_json, text, created_at | Locator must exactly match a derivative record in the selected case. |
| findings | case_id + key composite PK, status, note, updated_at | Review flags only; changes preserved in custody history. |
| custody | case_id + sequence composite PK, timestamp, action, evidence_id, actor, detail_json, previous_hash, hash | Append-only by ATHAR; triggers reject UPDATE and DELETE. |

Association: Case 1 → many Evidence, Notes, Annotations, Findings, Custody. Evidence 1 → many Annotations and linked custody entries. All application evidence access requires case ID and evidence ID together; no cross-case record search or ingestion by filename path. Foreign keys are enabled. Case-manager update, ingest, annotation and verification operations are serialized under a re-entrant lock and SQLite transactions. The connection permits threaded HTTP access; original BLOBs are not selected by ordinary record/metadata reads.

## Acquisition and derivative limits

- Basenames only, no pathname/URL, parent traversal, Windows reserved device name, alternate stream, trailing whitespace or control characters.
- CSV, JSON, TXT, LOG, PDF extensions only; maximum 5 MiB per evidence item. Nonempty selected bytes; explicit synthetic or authorized declaration. Synthetic-labelled cases permit only synthetic-labelled evidence.
- SHA-256 computed over exact original bytes before capture. BLOB size and digest retained alongside declared source, capture timestamp and provenance flags.
- CSV parser supports quoted multiline logical records and duplicate/empty headers. Citations use one-based logical data-record index, excluding the header.
- JSON supports top-level arrays or recognized records/events/logs/entries arrays, otherwise one record. Citations use one-based record index. Invalid JSON does not destroy original.
- TXT/LOG decoded UTF-8 (optional BOM) or BOM UTF-16. One-based lines. Binary/invalid encoding marked not_parsed.
- PDF: optional pypdf text extraction only; dependency absent on the tested computer. PDF originals retain hash and bytes as not_parsed. No OCR, embedded-file extraction, execution of PDF actions, links, or decryption. Do not claim PDF content analysis where parsing is unavailable.
- At most 10,000 derivative records, 16,000 characters of derivative text per record, 128 derivative fields, per-field 16,000 serialized characters. Capped derivatives marked partial; consult original. Contents are treated as data, never instructions.
- Parsed record: evidence_id, filename, locator {type: line/record/page, index: positive 1-based integer}, text, fields. Record lookup is case-scoped. No fabricated source location or absent text.

## Case and evidence API

Vault(path=':memory:') is a standard-library SQLite store. Methods:
- create_case(title,description='',priority='medium',status='open',synthetic=False), get_case(case_id), list_cases(query='',include_archived=False), update_case(case_id,**changes), archive_case(case_id), add_note(case_id,text), list_notes(case_id)
- import_evidence(case_id,filename,data,source='User supplied',synthetic=False,authorized=False), list_evidence(case_id), get_evidence(case_id,evidence_id), records(case_id)
- verify_evidence(case_id,evidence_id), custody(case_id), activity(case_id), verify_custody(case_id)
- annotate(case_id,evidence_id,locator,text), list_annotations(case_id), set_finding(case_id,key,status,note=''), list_findings(case_id), sample_case(), close()

Case fields may be title/description/status/priority; a case is not destructively deleted. Findings are unreviewed/confirmed/dismissed by a hypothetical analyst; no status asserts guilt, authenticity, or legally valid finding. The root user interface should distinguish explicitly selected provenance from independently verified provenance.

## Chain of custody

Each case's first entry is case_created, sequence 1, previous_hash 64 zeros. A canonical UTF-8 JSON object of case_id, sequence, timestamp (local UTC clock), action, evidence_id, actor, detail payload and previous_hash is hashed with SHA-256. This digest becomes the next predecessor. Events include case creation/updates (including archive), notes, evidence imports and checks, annotations, and finding review changes. Evidence import captures the BLOB digest, size, provenance, parse status, record count and derivative-record digest. Original evidence verification rehashes bytes, compares size/digest and separately compares derivative-record digest to corresponding import event. It appends a verification event without altering BLOBs. Custody verification recomputes entry digests and sequence/predecessors read-only.

## Integrity limitations

A match shows local byte consistency, not authorship, authenticity, lawful acquisition, secure timestamp, or legal admissibility. This is not a forensic disk imaging tool. The actor label local_app is descriptive, not a cryptographically authenticated identity. The local chain is tamper-evident for changes that do not also rewrite hashes; SQLite triggers prevent modifications through the app. A privileged OS/database editor could bypass triggers, rewrite the entire chain, or truncate its tail. No external anchor, trusted timestamp or digital signature. Separate custody verification and evidence hashing both matter. The SQLite file is not separately encrypted; use OS access controls and device encryption for private storage. Never import confidential, real government or unauthorized evidence.

## Test scope

Run python -B -m unittest discover -s tests -p test_vault.py -v. Tests use disposable memory SQLite or a temporary directory and generated bytes only. They validate workflow transitions, exact BLOB hashing, logical citations, parse fallback, provenance/size/path and case isolation, immutable triggers, intentionally simulated tamper detection in disposable databases, review/annotation history, cross-thread access and persistence.
