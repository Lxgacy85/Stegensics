# Stegensics — CTF Forensics Copilot

Stegensics is a digital forensics assistant for files found in Capture The Flag (CTF) challenges.
It identifies what a file really is, extracts forensic evidence, and later will guide the investigation.

> Current status: **Milestone 1** — backend foundation and the File Identification Engine (basic).
> Frontend, the AI/ML models, the investigation agent and the LLM layer are planned for later milestones.

## What works now

- FastAPI backend with health check.
- File upload with size, empty-file and filename checks.
- File type detection by magic bytes (not by extension).
- MD5, SHA-1 and SHA-256 hashes.
- Basic file metadata.
- Shannon entropy (whole file and per block, with high-entropy regions).
- ASCII and UTF-16LE string extraction.
- Signature analysis: header, footer, appended (trailing) data and embedded file signatures.
- Findings with severity and confidence.
- Structured JSON response.
- SQLite storage of files, investigations, analysis steps and findings.
- Unit and API tests.

## Project layout

```
backend/
  app/
    main.py                  FastAPI app factory
    config.py                Settings from environment
    api/routes_files.py      REST endpoints
    core/                    Shared schemas and errors
    storage/                 SQLite models, database, repository
    services/                Upload and investigation orchestration
    analyzers/identification/  Module A: magic, hashing, entropy, strings, signatures, metadata
  tests/                     Pytest unit and API tests
  pyproject.toml
  .env.example
```

## Setup (Windows, Git Bash)

```bash
git clone https://github.com/Lxgacy85/Stegensics.git
cd Stegensics
python -m venv .venv
source .venv/Scripts/activate
pip install -e "backend[dev]"
```

Optional: copy `backend/.env.example` to `backend/.env` and change values.

## Run the API

```bash
uvicorn app.main:app --reload --app-dir backend
```

Open http://127.0.0.1:8000/docs for the interactive API documentation.

## Run the tests

```bash
pytest backend/tests
```

## API (v1)

| Method | Path | Description |
|---|---|---|
| GET | `/health` | Service status |
| POST | `/api/v1/files` | Upload a file and get the synchronous analysis JSON (201) |
| GET | `/api/v1/files/{file_id}` | Get the stored file record and the latest analysis |

Example upload:

```bash
curl -F "file=@sample.png" http://127.0.0.1:8000/api/v1/files
```

Error format: `{"error": {"code": "file_too_large", "message": "..."}}`.

## Configuration

Settings use the prefix `STEGENSICS_` and are read from the environment or from `backend/.env`.

| Variable | Default | Meaning |
|---|---|---|
| `STEGENSICS_DATA_DIR` | `<project>/data` | Folder for the SQLite database and stored files |
| `STEGENSICS_MAX_UPLOAD_BYTES` | `52428800` (50 MiB) | Maximum upload size |
| `STEGENSICS_MIN_STRING_LENGTH` | `4` | Minimum string length to report |
| `STEGENSICS_MAX_STRINGS` | `200` | Maximum strings returned in the response |
| `STEGENSICS_MAX_STRING_LENGTH` | `256` | Maximum stored length of one string |
| `STEGENSICS_ENTROPY_BLOCK_SIZE` | `4096` | Block size for the entropy profile |
| `STEGENSICS_HIGH_ENTROPY_THRESHOLD` | `7.5` | Entropy value that counts as high |
| `STEGENSICS_MAX_EMBEDDED_HITS` | `32` | Maximum embedded signature hits reported |

## Safety rules

- Uploaded files are never executed.
- Uploaded bytes are stored by SHA-256 content hash under `data/files/`.
- The original filename is sanitized and never used as a path.
- Logs do not contain file contents.

## Limitations (Milestone 1)

- Signature scanning uses a built-in table of common signatures. Unknown formats are reported as "Unknown binary".
- Appended-data detection covers PNG, JPEG, GIF, ZIP, RIFF (WAV/WEBP/AVI) and BMP only.
- Plain text detection is a simple UTF-8 printable-character check.
- No external tools (Binwalk, ExifTool, 7-Zip) are required in this milestone.
- Image, audio, archive, encoding, ML and flag analysis are not implemented yet.
