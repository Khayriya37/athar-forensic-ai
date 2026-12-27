# ATHAR architecture and API

The UI is served from an exact loopback origin and transmits only local JSON. The local server serializes store mutations and validates Host/Origin plus application-specific request header. Uploads require explicit synthetic declaration and bounded user-selected file bytes; no arbitrary path access. The vault stores original bytes in protected SQLite BLOB rows, separately parsed records, append-only-by-app custody, annotations and findings. Investigator interface takes only selected case records; no external calls or real inference. Reports are editable local text; browser print creates PDF. See SCHEMA.md and THREAT_MODEL.md.

~~~mermaid
flowchart LR
    B[EN AR workstation] -->|Loopback JSON| API[Local service]
    API --> V[SQLite case vault]
    V --> E[Original BLOB SHA256]
    V --> P[Parsed cited records]
    V --> C[App-protected custody]
    API --> I[LocalInvestigator provider]
    P --> I
    I --> R[Retrieval timeline graph and statistical flags]
    R --> H[Human review and report]
    I --> M[Actual synthetic benchmark]
~~~

Endpoints use POST plus X-Athar-Request local header and application/json (except health/bootstrap). Cases: cases, create, sample, case, update, archive, note. Evidence: evidence, get_evidence, import (base64, filename, source and synthetic=true), verify, custody, annotate (locator type/index). Analysis: analyze (method and explicit timezone assumption), retrieve (question), finding (key, status, note), report, benchmark (seed/count). All case-scoped actions require case_id. UI uses DOM textContent rather than HTML evaluation. No general file browser, no remote inference, no external telemetry.

The interface LocalInvestigator in providers.py can be implemented by a future vetted local provider; the only current adapter is deterministic ExtractiveProvider. Any future neural system must enforce the same case boundaries and citation validation, explicitly measure unsupported outputs and uncertainty, and never transmit evidence outside the host.
