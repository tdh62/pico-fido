/*
 * Pico FIDO Commission Profile
 *
 * This module defines a reusable serialization and validation format for a
 * commissioning profile used to configure Pico FIDO devices. The payload is a
 * TLV matching the EF_DEV_CONF layout (see management.h) and is wrapped in a
 * small binary container with magic, version and CRC32C for integrity.
 */
#ifndef PICO_FIDO_COMMISSION_PROFILE_H
#define PICO_FIDO_COMMISSION_PROFILE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "management.h"

#ifdef __cplusplus
extern "C" {
#endif

// Container header (little-endian):
//   magic       : uint32_t 'PCMP' (0x50434D50)
//   version     : uint16_t currently 1
//   reserved    : uint16_t (0)
//   payload_len : uint32_t length in bytes of TLV payload
//   crc32c      : uint32_t CRC32C of TLV payload
#define PICO_COMMISSION_MAGIC 0x50434D50u
#define PICO_COMMISSION_VERSION 1u

// Commission profile fields mirror the EF_DEV_CONF TLV.
typedef struct pico_commission_profile {
    uint16_t version; // Container/profile version. Defaults to PICO_COMMISSION_VERSION.

    // Optional fields - set the corresponding *_present flag to include on encode.
    bool usb_enabled_present;
    uint16_t usb_enabled; // TAG_USB_ENABLED, 1 or 2 byte value

    bool device_flags_present;
    uint8_t device_flags; // TAG_DEVICE_FLAGS

    bool config_lock_present;
    uint8_t config_lock; // TAG_CONFIG_LOCK (0/1)

    bool form_factor_present;
    uint8_t form_factor; // TAG_FORM_FACTOR
} pico_commission_profile_t;

// Result of blob validation
typedef struct pico_commission_validation_result {
    bool magic_ok;
    bool version_ok;
    bool length_ok;
    bool crc_ok;
} pico_commission_validation_result_t;

// Initialize a profile with defaults (no fields set, version set)
void pcp_init_defaults(pico_commission_profile_t *cp);

// Encode the profile into a TLV buffer (EF_DEV_CONF format). Returns 0 on success.
int pcp_encode_tlv(const pico_commission_profile_t *cp, uint8_t *out, size_t out_max, size_t *out_len);

// Encode an APDU payload for INS_WRITE_CONFIG (adds 1-byte length prefix).
int pcp_encode_apdu_payload(const pico_commission_profile_t *cp, uint8_t *out, size_t out_max, size_t *out_len);

// Parse a TLV buffer into profile fields. Unknown tags are ignored. Returns 0 on success.
int pcp_decode_tlv(const uint8_t *tlv, size_t tlv_len, pico_commission_profile_t *out);

// Serialize a profile into a portable "commission blob" with header + TLV + CRC32C.
int pcp_serialize_blob(const pico_commission_profile_t *cp, uint8_t *out, size_t out_max, size_t *out_len);

// Deserialize and validate a blob into a profile. Validation result is optional.
int pcp_deserialize_blob(const uint8_t *blob, size_t blob_len,
                         pico_commission_profile_t *out,
                         pico_commission_validation_result_t *vres);

// Compute CRC32C (polynomial 0xEDB88320) over a buffer.
uint32_t pcp_crc32c(const uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif // PICO_FIDO_COMMISSION_PROFILE_H
