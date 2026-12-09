# Security Policy & Architecture — imgint

## 1. Threat Model & Security Properties

`imgint` is designed specifically to analyze files that may be untrusted, corrupted, or hostile.

### 1.1 Process Isolation for Pixel Decoding (ADR-004)
- **Problem**: Image decoding libraries (libwebp, libjpeg, libheif, ImageMagick) have historically suffered from critical remote code execution (RCE) vulnerabilities.
- **Control**: All pixel-level decoding (Pillow / ImageHash / ELA / dominant color / LSB entropy calculation) is strictly executed inside an isolated, resource-capped child subprocess (`imgint.core.sandbox.worker`) with a 64 MP decompression bomb ceiling (`Image.MAX_IMAGE_PIXELS = 64_000_000`) and path-traversal guards on crop output paths.
- **Blast Radius**: The child process runs with a strict allowlisted & scrubbed environment (only essential OS/locale/PATH vars retained, `*KEY*`, `*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*CREDENTIAL*`, and `*PROXY*` variables removed, `PYTHONNOUSERSITE=1`, `PYTHONSAFEPATH=1`, `NO_PROXY=*`), no network access, and strict timeout boundaries. If a decoder crashes, hangs, or encounters an Out-Of-Memory condition, the parent orchestrator intercepts the termination and marks the finding as partial without compromising the evidence store.

### 1.2 Strict Bounds & Allocation Checks (NFR-1.4, NFR-1.5, NFR-1.6)
- Every read operation is bounded by `BoundedReader` with explicit length checks against file boundaries.
- Sizing allocations directly from untrusted image headers is prohibited.
- Structural recursion depth is hard-capped at 16, and unit count is capped at 4096 to prevent zip bombs, recursion loops, and parser memory bombs.
- PNG `zTXt`/`iTXt` (1 MB) and `iCCP` (4 MB) zlib decompression is hard-capped via streaming `zlib.decompressobj`, and Office OpenXML (`.pptx`, `.docx`, `.xlsx`) and `.zip` archives enforce per-entry (16 MB), cumulative (64 MB), and post-read compression-ratio (`100x`) limits plus Windows/POSIX Zip Slip (`..`, drive-letter, absolute, and symlink) rejection.

### 1.3 Safe XML / XMP & HTML/KML/CSV Sanitization (NFR-1.7)
- XMP RDF/XML, SVG, and Office OpenXML parsers reject `<!DOCTYPE`, `<!ENTITY`, `<!ELEMENT`, and `<!ATTLIST` declarations upfront across full payloads including UTF-16 (XXE & Billion Laughs prevention) and enforce a 2 MB XML payload ceiling.
- All HTML dossiers, Leaflet maps, KML, GPX, and Plaso CSV exports apply strict context-aware escaping (`html.escape`, `</script>` neutralization, CDATA `]]>` sanitization, and spreadsheet formula-injection prefixing).

### 1.4 Cryptographic Chain of Custody & Scope Integrity (GR-2.1 - GR-2.8)
- Input files are hashed (SHA-256) on ingest and stored read-only with thread-safe atomic manifest writes; re-ingesting an existing file verifies the stored original hash before proceeding.
- All analytical work is performed on isolated working copies.
- Re-verification of all original hashes is enforced before completion (Exit code 7 on mismatch).
- The audit log is append-only, symlink-protected, verified on initialization, rejects empty/truncated logs, and is cryptographically hash-chained (`sha256(previous_hash + entry)`) with constant-time comparison.
- Authorization scopes require non-empty `scope_hash` integrity validation, enforce constant-time `hmac.compare_digest` verification, reject external `is_self_audit: true` privilege escalation, and enforce refusal rules across all modes and dynamic skills.

### 1.5 Operational Security (OPSEC) (GR-4.1 - GR-4.6)
- **Offline by default**: Zero network calls, telemetry, update checks, or crash reporting; network-requiring skills are blocked unless `--allow-network` is enabled.
- `OllamaClient` enforces HTTP/HTTPS schemes, blocks HTTP redirects (preventing redirect SSRF), verifies loopback DNS resolution, and restricts connections to loopback addresses (`localhost`, `127.0.0.1`, `::1`, `host.docker.internal`) by default.
- Reverse geocoding runs entirely offline against a local bundled dataset (`geonames_offline.json`) and the local Natural Earth Vector SQLite database (opened read-only with thread locking).
- If `--allow-network` is explicitly passed, external IP lookups enforce `ipaddress.is_global` (blocking private, loopback, CGNAT `100.64.0.0/10`, and reserved ranges), disable HTTP redirects, and log lookups to the audit trail.

## 2. Reporting a Vulnerability

Please report security issues responsibly to the maintainers.
