# Commissioning profile for Pico FIDO (picoCommissionProfile)

This document standardizes how to produce, validate, and apply a commissioning configuration for Pico FIDO devices, and provides a reusable C module and Python helpers for external tools.

Goals
- Single on‑wire/container format with versioning and integrity protection.
- Reuse the device's existing configuration storage (EF_DEV_CONF) and management paths without changing behavior.
- Minimal surface for external tooling: generate TLV bytes and an optional self‑contained blob with magic/version/CRC.

## Where it lives in the codebase
- Core types and functions: src/fido/commission_profile.h, src/fido/commission_profile.c
- Device storage and management:
  - EF_DEV_CONF (0x1122) TLV: src/fido/files.h, src/fido/management.c
  - Read/write APDUs for config: src/fido/management.c (INS_WRITE_CONFIG 0x1C, INS_READ_CONFIG 0x1D)
  - CTAP2 Config and vendor PHY options: src/fido/cbor_config.c, src/fido/cbor_vendor.c

## Data model (struct ↔ JSON ↔ TLV)
We model a small set of configuration fields that map 1:1 to the TLV stored in EF_DEV_CONF. Unknown TLVs are ignored on decode.

C structure (pico_commission_profile_t)
- version: uint16, profile container version (currently 1)
- usb_enabled: optional, uint16: TAG_USB_ENABLED (0x03)
- device_flags: optional, uint8: TAG_DEVICE_FLAGS (0x08)
- config_lock: optional, uint8: TAG_CONFIG_LOCK (0x0A)
- form_factor: optional, uint8: TAG_FORM_FACTOR (0x04)

JSON mapping
- version: number (defaults to 1)
- usb_enabled: number (bitmask of CAPS)
- device_flags: number
- config_lock: number (0/1)
- form_factor: number

CAPS bitmask (see src/fido/management.h)
- CAP_FIDO2 = 0x0200
- CAP_OTP   = 0x0001
- CAP_U2F   = 0x0002
- CAP_OATH  = 0x0020
- CAP_PIV   = 0x0010
- CAP_OPENPGP = 0x0008
- CAP_HSMAUTH = 0x0100

Notes
- TAG_USB_ENABLED can be encoded as 1 or 2 bytes; we serialize as 2 bytes for forward compatibility and accept both on decode.
- TAG_USB_SUPPORTED (0x01), TAG_SERIAL (0x02), TAG_VERSION (0x05) are informational and are not part of the commissioning profile write flow.

## Container format ("commission blob")
External tooling can wrap the TLV payload in a compact container with magic/version and CRC integrity. This blob is NOT required by the device; it is intended for transport and validation by tools.

Layout (little‑endian):
- magic: 0x50434D50 ('PCMP')
- version: uint16 = 0x0001
- reserved: uint16 = 0x0000
- payload_len: uint32 (bytes in TLV payload)
- crc32c: uint32, CRC32C over TLV payload (poly 0xEDB88320, init 0xFFFFFFFF, final XOR 0xFFFFFFFF)
- payload: TLV bytes to be written into EF_DEV_CONF

C API
- pcp_init_defaults()
- pcp_encode_tlv(), pcp_decode_tlv()
- pcp_encode_apdu_payload() – adds a one‑byte length prefix required by the management APDU writer
- pcp_serialize_blob(), pcp_deserialize_blob()
- pcp_crc32c()

## Persistence and load path
- Persistent storage: EF_DEV_CONF (file id 0x1122) in the internal flash filesystem.
- Writer: management APDU cmd INS_WRITE_CONFIG (0x1C) stores raw TLV (without the leading length byte) into EF_DEV_CONF.
- Reader: management APDU cmd INS_READ_CONFIG (0x1D) returns TLV with a leading length byte. At boot and on demand, management.c reads EF_DEV_CONF and reports effective config.

Related subsystems
- Some physical/USB options are configured via CTAP2 Config vendor PHY subcommands (see cbor_config.c), and are orthogonal to EF_DEV_CONF.

## Write channels and protocol details
Currently implemented channels:

1) CCID/ISO7816 APDU (Management app)
- Select AID: A0 00 00 05 27 47 11 17
- INS_WRITE_CONFIG (0x1C):
  - Data: [Lc=1+len] [len (1 byte)] [TLV bytes]
  - SW: 0x9000 on success
- INS_READ_CONFIG (0x1D):
  - Response: [len (1 byte)] [TLV bytes]

2) CTAP2 over USB HID (limited to certain options)
- authenticatorConfig subcommands (with PIN/UV auth) – see src/fido/cbor_config.c
  - 0x03 (extensions): minPinLength etc.
  - 0x1B (PHY): VID/PID, LED GPIO/brightness, options
- Vendor commands – see src/fido/cbor_vendor.c
  - VENDOR_MEMORY (0x06): memory stats
  - VENDOR_PHY (0x05): read PHY options
  - VENDOR_BACKUP/MSE/UNLOCK/EA: unrelated to EF_DEV_CONF

Not implemented channels (documented for completeness, not supported):
- USB CDC serial: no commissioning protocol defined
- UF2 image embedding: not supported
- Direct flash write by host: not supported/recommended; use APDU

## Versioning and compatibility
- Blob header includes a version; v1 contains only TLV payload for EF_DEV_CONF. Future versions may add new fields.
- Unknown TLV tags must be ignored on decode to keep forward compatibility.
- CRC32C covers only the TLV payload. The device does not validate this CRC; it is for tools to ensure integrity in transit.

## Failure, rollback, idempotency
- APDU writer persists TLV atomically to EF_DEV_CONF; if the APDU returns SW=0x9000, the write succeeded.
- Rewriting the same TLV is idempotent. Unknown TLVs are retained if the host includes them; otherwise they are dropped.
- If writing options that affect USB interfaces (e.g., enabling OTP), a reboot may be required; see management.c for how options affect phy_save() on non‑emulation builds.

## Data flow (overview)

External tool (JSON) -> pcp_encode_tlv -> APDU INS_WRITE_CONFIG -> EF_DEV_CONF (Flash)
                                               |-> on boot / read -> management.c -> effective config

       ┌──────────┐     ┌───────────────┐     ┌──────────────┐     ┌───────────────┐
JSON ─▶│ commission│────▶ TLV serializer │────▶ APDU (0x1C)  │────▶│ EF_DEV_CONF    │
       │ profile   │     │ + CRC wrapper │     │ (Mgmt AID)   │     │ (Flash FS)     │
       └──────────┘     └───────────────┘     └──────────────┘     └─────┬─────────┘
                                                                          │
                                                                          ▼
                                                                   management.c reader

## Minimal example (Python)
A helper is provided in tools/commission_profile.py to encode/decode profiles and to dry‑run APDU payload generation.

- Encode JSON to blob and TLV
  $ python3 tools/commission_profile.py encode --json '{"usb_enabled":513, "device_flags":128, "config_lock":0, "form_factor":1}' --out blob.bin --print

- Decode blob back to JSON
  $ python3 tools/commission_profile.py decode --in blob.bin

- Produce APDU payload (length+TLV) for INS_WRITE_CONFIG
  $ python3 tools/commission_profile.py apdu --json @profile.json --out apdu.bin --print

Notes
- The examples do not talk to hardware; use your CCID transport to SELECT the management AID and send INS_WRITE_CONFIG with the generated payload.
- For CTAP2 vendor PHY configuration use tools/pico-fido-tool.py.

## Unit tests
- tests/test_commission_profile.py validates serialization (TLV/container) and CRC32C against known vectors.

