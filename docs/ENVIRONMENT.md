# ATHAR | أثر — Verified local development environment

**Read-only check performed on 27 December 2026 on the requested Windows development PC.** Package checks refer to the selected Python interpreter and executable discovery on its PATH. Hardware numbers are measurements at check time, not universal requirements. No account, credential, private model directory, government data, or personal-file contents were examined. No software was installed.

## Hardware

| Component | Observed |
|---|---|
| CPU | Intel Core i7-9750H @ 2.60 GHz, 12 logical threads |
| Architecture | AMD64 (64-bit) |
| Physical RAM | 15.9 GiB |
| GPU | NVIDIA GeForce GTX 1650 |
| Reported GPU memory | 4096 MiB |
| Reported NVIDIA driver | 621.47 |
| Project-volume available space | About 709.4 GiB during inspection |

GPU enumeration was read-only via NVIDIA's GPU status executable. It does **not** establish that a model/runtime is installed, that GPU inference is supported, or that any model will fit in available memory. Actual free GPU memory, performance, thermal limits and acceleration were not bench-tested. The available disk amount is not a promise of future capacity.

## Development and analysis tools

| Component | Observation |
|---|---|
| Python | 3.12.1 |
| scikit-learn | 1.4.0 (engine agent confirmed import) |
| NumPy | 1.26.3 (engine agent confirmed import) |
| pandas | 2.2.0 detected |
| SQLite | Python standard-library SQLite available |
| Node.js / npm | v24.14.1 / 11.12.1 |
| Git | 2.45.2.windows.1 |
| FastAPI, Uvicorn | Not found in selected Python interpreter |
| PDF parsing packages | pypdf, PyPDF2, PyMuPDF (fitz), pdfminer.six, pdfplumber not found |
| PDF/OCR CLIs | pdftotext, tesseract not found on PATH |
| PDF/Word report packages | reportlab, python-docx not found |
| Local inference Python packages | llama-cpp-python, torch, transformers, sentence-transformers, onnxruntime not found |
| Local inference CLIs | Ollama, llama-cli, llama-server not found on PATH |

These checks do not prove no other software exists elsewhere. No local model file, model server, provider endpoint or installed model was verified. ATHAR therefore must not claim a working generative AI system, local LLM benchmark, model-size compatibility or GPU inference. Model adapter support, if later provided, requires a separately verified local runtime/model, offline-only endpoint, bounded resources, license review, safe output handling and independent tests; never substitute a cloud provider.

## Implementation implications

- Prefer bounded local standard-library services and SQLite plus available scikit-learn/NumPy where verified, instead of installing frameworks or requiring downloads. The tool must operate without an internet connection.
- Lexical retrieval, extractive text summaries, deterministic record correlation, temporal checks, statistical rules and supported machine-learning anomaly models provide a functional **non-generative research mode**. They must not be advertised as an LLM or proof of guilt.
- Preserve and hash PDF originals even when no compatible parser is available. If the implementation reports extraction unavailable, do not fabricate page text. Use separately authorized user-created synthetic text exports or a later locally verified parser; link any derivative to provenance. A PDF format check or file hash is not content extraction/OCR.
- Use the actual export formats supported and tested in this build; editable Markdown/HTML or local print-to-PDF can be valid presentation workflow where implemented, but do not falsely claim native PDF library generation or original document interpretation.
- Performance results should specify package versions, CPU/RAM/GPU environment, workload size and measured method. No inference performance values are provided here. Python allocation measurements do not capture full process, native-library or GPU memory.
- The runtime must not fetch model weights, fonts, packages or scripts automatically, send telemetry or upload evidence. Any future offline dependency bundle should be separately reviewed for source, hash, license and integrity.

This document provides the requested environment inspection and justified offline fallback. It is not a hardware recommendation, host penetration test, security accreditation or inventory of personal applications.
