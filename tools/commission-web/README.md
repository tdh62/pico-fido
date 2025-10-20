pico-fido Commission Web Service (prototype)

This is a lightweight cross-platform local web service to apply a picoCommissionProfile to a device. It currently provides a mock UF2 transport and a dry-run mode to preview the binary or UF2 artifact that would be written.

APIs
- GET /health: health check
- GET /api/commission/status: last apply result and device info
- POST /api/commission/apply?dryRun=true: body is the commissionProfile JSON; returns result and artifacts in base64 when dryRun is true

CommissionProfile schema (prototype)
- magic: string, default "PCOM"
- version: uint16, default 1
- device (optional): object with fields: name, serial, aaguid, rpId, pin, countryCode
- options (optional): object
- vendor (optional): object

Binary format (prototype)
A deterministic header + JSON payload:
- bytes 0..3: ASCII magic (PCOM)
- bytes 4..5: uint16 version (big endian)
- bytes 6..7: uint16 flags (0)
- bytes 8..11: uint32 payload length
- bytes 12..end: JSON bytes

Build and Run
- Using Go locally
  - make build
  - ./bin/commission-web
  - Or: make run
- Docker
  - docker build -t commission-web:local tools/commission-web
  - docker run --rm -p 8080:8080 commission-web:local

Examples
- Health: curl -s http://localhost:8080/health
- Status: curl -s http://localhost:8080/api/commission/status
- Apply (dry-run):
  curl -s -X POST 'http://localhost:8080/api/commission/apply?dryRun=true' \
       -H 'Content-Type: application/json' \
       -d '{"device": {"name": "MyKey", "serial": "SN123"}}' | jq .

Notes
- The transport layer is abstracted and currently uses a mock UF2 writer that writes an artifact under ./out/. HID and CDC transports are reserved for future implementation.
- The schema and serialization will be aligned with firmware-side picoCommissionProfile when finalized (e.g. CBOR-based encoding, version/magic values, field parity).
