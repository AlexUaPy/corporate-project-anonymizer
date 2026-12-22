# anon — Offline Corporate Project Anonymizer

> **Reversibly anonymize sensitive corporate data before sharing with AI systems.**  
> 100% local. No cloud APIs. No telemetry. No data leaves your machine.

---

## Overview

`anon` is an enterprise-grade CLI tool that recursively scans corporate projects, detects sensitive information, and replaces it with deterministic, semantically-meaningful placeholders — **preserving context for LLMs** while hiding actual corporate data.

The anonymization is **fully reversible**: a mapping file is generated alongside the anonymized project, allowing exact restoration of the original values.

### What Gets Anonymized

| Category | Examples |
|---|---|
| Company names | `AcmeCorp` → `company_001` |
| Emails | `john@company.com` → `user_001@example.com` |
| Internal domains | `api.company.local` → `host_001.local` |
| Internal URLs | `https://jira.company.local/...` → `https://host_001.example.com/...` |
| API keys | `sk_live_xxx` → `api_key_001` |
| Passwords & secrets | `superSecret123` → `secret_001` |
| JWTs | full token → `jwt_token_001` |
| SSH private keys | full key → `[REDACTED]` |
| Private IPs | `192.168.1.50` → `10.0.1.1` |
| Database names | `prod_db` → `db_001` |
| Jira/GitLab tickets | `PROJ-1234` → `PROJ-1` |
| Kubernetes namespaces | `company-prod` → `infra_001` |
| S3 / queue / bucket names | `my-company-bucket` → `infra_002` |

---

## Quick Start

### Install with uv

```bash
# Install uv if you don't have it
curl -LsSf https://astral.sh/uv/install.sh | sh

# Clone the repo
git clone https://github.com/AlexUaPy/corporate-project-anonymizer.git
cd corporate-project-anonymizer

# Install
uv pip install -e .
```

### Basic Usage

```bash
# Anonymize a project
anon anonymize ./my-project ./my-project.anon

# Restore the original
anon restore ./my-project.anon ./my-project.restored

# Scan without modifying (audit mode)
anon scan ./my-project

# Show the mapping table
anon show-mapping ./my-project.anon

# Validate custom rules
anon validate-rules ./configs/rules.yaml
```

---

## Commands

### `anon anonymize <src> <dst>`

Anonymize a project directory.

```bash
anon anonymize ./project ./project.anon \
  --config rules.yaml \
  --workers 8 \
  --verbose
```

| Flag | Description |
|---|---|
| `--config FILE` | Custom rules YAML file |
| `--safe` | Conservative mode: only high-confidence replacements |
| `--interactive` | Preview changes before applying |
| `--workers N` | Parallel workers (default: 4) |
| `--verbose` | Debug output |

**Output:**
- Anonymized project files in `<dst>/`
- Mapping file at `<dst>/.anon_mapping.json`

### `anon restore <src> <dst>`

Restore an anonymized project using its mapping file.

```bash
anon restore ./project.anon ./project.restored
```

### `anon scan <src>`

Audit a project for sensitive data **without modifying anything**.  
Useful in CI pipelines (exits with code 1 if sensitive data is found).

```bash
anon scan ./project --config rules.yaml
```

### `anon validate-rules <file>`

Validate a custom rules YAML config file.

```bash
anon validate-rules ./configs/rules.yaml
```

### `anon show-mapping <src>`

Display the anonymization mapping in a rich table.

```bash
anon show-mapping ./project.anon
anon show-mapping ./project.anon --export mapping.json
```

---

## Custom Rules

Create a `rules.yaml` file to configure organization-specific patterns:

```yaml
company_names:
  - AcmeCorp
  - Acme

domains:
  - company.local
  - corp.internal

usernames:
  - jsmith
  - alice.johnson

custom_regex:
  - pattern: "ACME-[0-9]+"
    replace_template: "TICKET-{id}"
    description: "Internal Jira tickets"

ignore_patterns:
  - "*.min.js"

preserve_values:
  - "public@example.com"
```

See `configs/rules.example.yaml` for the full reference.

---

## File Support

### Text / Code / Config
`.py` `.java` `.kt` `.cs` `.js` `.ts` `.json` `.yaml` `.yml` `.xml`  
`.sql` `.md` `.txt` `.properties` `.env` `Dockerfile` `Jenkinsfile`  
`.sh` `.tf` `.tfvars` `.toml` `.conf` `.ini` `.cfg` and more.

### Documents
- **`.docx`** — Processes paragraphs, tables, headers/footers, metadata
- **`.xlsx`** — Processes all cells across all worksheets
- **`.pdf`** — Extracts text for anonymization, copies original structure

### Binary files
Copied as-is without scanning.

### Ignored (never copied)
`.git/` `node_modules/` `vendor/` `dist/` `build/` `target/` `__pycache__/` `.idea/`

---

## Detection System

Three-layer detection pipeline:

1. **Regex Detector** — 25+ compiled patterns covering emails, IPs, URLs, API keys, JWTs, connection strings, and more.
2. **Entropy Detector** — Shannon entropy analysis to find high-randomness secrets in config files.
3. **Custom Rules Detector** — User-configured company names, domains, usernames, and regex patterns.

---

## Architecture

```
src/anon/
├── domain/              # Core models and interfaces (pure Python, no deps)
│   ├── models.py        # Pydantic domain entities
│   └── interfaces.py    # Protocol definitions (Detector, Anonymizer, etc.)
├── application/
│   └── service.py       # Use-case orchestration (AnonymizationService)
├── infrastructure/
│   └── mapping_store.py # JSON mapping persistence
├── cli/
│   ├── main.py          # Typer CLI entrypoints
│   └── display.py       # Rich display helpers
├── detectors/
│   ├── regex_detector.py    # Regex-based detection
│   ├── entropy_detector.py  # Shannon entropy analysis
│   └── custom_detector.py   # User-configured rules
├── anonymizers/
│   └── text_anonymizer.py   # Replacement engine + TextRestorer
├── document_processors/
│   ├── text_processor.py    # Plain text/code files
│   ├── docx_processor.py    # Word documents
│   ├── xlsx_processor.py    # Excel spreadsheets
│   └── pdf_processor.py     # PDF documents
├── rules/
│   ├── config.py            # Pydantic config models
│   └── loader.py            # YAML config loader/validator
└── utils/
    ├── files.py             # File discovery, ignore rules
    ├── entropy.py           # Shannon entropy utilities
    └── logging.py           # Structured logging (structlog)
```

### Key Design Decisions

- **Clean Architecture**: Domain layer has zero external dependencies. Infrastructure and framework concerns are pushed to the outermost layers.
- **Protocol-based**: All major components (`Detector`, `Anonymizer`, `FileProcessor`, `Restorer`) are defined as `typing.Protocol`, enabling easy extension and testing.
- **Deterministic**: Counters in `MappingDatabase` ensure same input always produces same output.
- **Longest-match-first**: Replacement engine sorts by length descending to handle substring relationships correctly (e.g. `api.company.local` replaced before `company.local`).
- **Parallel by default**: `ThreadPoolExecutor` with configurable worker count for efficient I/O-bound file processing.

---

## Extending

### Adding a New Detector

```python
from anon.domain.models import DetectionMatch, SensitivityCategory
from pathlib import Path

class MyDetector:
    name = "my_detector"

    def detect(self, content: str, file_path: Path) -> list[DetectionMatch]:
        # Your detection logic
        return []
```

Pass it to `AnonymizationService` or subclass the service.

### Adding a New File Processor

Implement the `FileProcessor` protocol and register it in `AnonymizationService._doc_processors`.

---

## Development

```bash
# Install dev dependencies
uv pip install -e ".[dev]"

# Run tests
pytest

# Run with coverage
pytest --cov=anon --cov-report=term-missing

# Lint
ruff check src/ tests/

# Type check
mypy src/
```

---

## Security Notes

- **Never modifies source files** — always writes to a separate destination.
- **Fully offline** — no network calls, no telemetry, no cloud APIs.
- **Never executes project code** — files are read as text/bytes only.
- **Never executes document macros** — document processing uses safe libraries.
- **Mapping file is sensitive** — treat `.anon_mapping.json` with the same security as the original project. It contains all original values.

---

## License

MIT
