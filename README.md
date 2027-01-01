# Stegensics — CTF Forensics Copilot

Stegensics is a digital forensics assistant for files found in Capture The Flag (CTF) challenges.
It identifies what a file really is, extracts forensic evidence, and later will guide the investigation.

> Current status: **Phase 3 (in progress)** — backend foundation, File Identification Engine (basic),
> investigation orchestrator, history, recommendations, basic flag detection and
> Module D (image analysis).
> Frontend, the AI/ML models, the full agent loop and the LLM layer are planned for later milestones.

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
- Investigation orchestrator: runs analysis modules as separate steps and keeps a module failure isolated.
- Basic flag detection for common CTF flag prefixes (ASCII and UTF-16LE).
- Recommendations for the next investigation steps.
- Investigation history per file and stored report snapshots.
- Module D (image analysis): image properties, PNG chunk map, PNG/other text metadata,
  LSB chi-square steganography test, and sequential LSB bit-stream extraction with
  signature and flag scanning. The module is skipped for non-image files and its
  failures are isolated.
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
    services/                Upload handling, history and report snapshots
    orchestration/           Investigation orchestrator and recommendation builder
    analyzers/identification/  Module A: magic, hashing, entropy, strings, signatures, metadata
    analyzers/flags/         Module G (basic): flag detection by known prefixes
    analyzers/image/         Module D: image properties, PNG chunks, LSB steganography checks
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
| GET | `/api/v1/files/{file_id}/investigations` | List the investigation history of a file, newest first |
| GET | `/api/v1/investigations/{investigation_id}` | Get one stored investigation snapshot by id |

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
| `STEGENSICS_MAX_FLAG_MATCHES` | `64` | Maximum flag candidates reported by the basic flag scan |
| `STEGENSICS_MAX_IMAGE_PIXELS` | `4000000` | Maximum image pixels used for LSB checks |
| `STEGENSICS_MAX_LSB_EXTRACT_BYTES` | `65536` | Maximum bytes read from the LSB bit stream |

## Safety rules

- Uploaded files are never executed.
- Uploaded bytes are stored by SHA-256 content hash under `data/files/`.
- The original filename is sanitized and never used as a path.
- Logs do not contain file contents.

## Limitations (Phase 3)

- Signature scanning uses a built-in table of common signatures. Unknown formats are reported as "Unknown binary".
- Appended-data detection covers PNG, JPEG, GIF, ZIP, RIFF (WAV/WEBP/AVI) and BMP only.
- Plain text detection is a simple UTF-8 printable-character check.
- No external tools (Binwalk, ExifTool, 7-Zip) are required in this milestone.
- Flag detection uses a fixed list of known CTF flag prefixes. It is a basic scan, not decoding.
  Encoded, split or unusual flag formats are not found yet.
- Recommendations are rule-based. They do not run the suggested modules yet.
- Image analysis (Module D) uses Pillow and NumPy. It analyses the first frame only.
  LSB extraction reads one sequential bit stream (all channels in pixel order, first 64 KiB).
  The chi-square test uses the Wilson-Hilferty approximation and needs at least 1024 pixels.
  It is a heuristic signal, not proof of steganography. Pixel values, bit planes, DCT
  coefficients, palette reordering and trailing pixel data are not modelled yet.
- PSD support through Pillow is partial. Layer data is not analysed.
- Audio, archive, encoding, deep ML modules and the LLM layer are not implemented yet.
- Investigation snapshots from Milestone 1 are still readable, but they have no flags, image report or recommendations.
