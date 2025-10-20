/*
 * Pico FIDO Commission Profile Implementation
 */
#include "commission_profile.h"
#include <string.h>

#define POLY 0xEDB88320u

uint32_t pcp_crc32c(const uint8_t *buf, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    while (len--) {
        crc ^= *buf++;
        for (int k = 0; k < 8; k++) {
            crc = (crc >> 1) ^ (POLY & (0 - (crc & 1)));
        }
    }
    return ~crc;
}

void pcp_init_defaults(pico_commission_profile_t *cp) {
    if (!cp) return;
    memset(cp, 0, sizeof(*cp));
    cp->version = PICO_COMMISSION_VERSION;
}

static int put_tlv_u8(uint8_t tag, uint8_t val, uint8_t *out, size_t out_max, size_t *off) {
    if (*off + 2 + 1 > out_max) return -1;
    out[(*off)++] = tag;
    out[(*off)++] = 1;
    out[(*off)++] = val;
    return 0;
}

static int put_tlv_u16(uint8_t tag, uint16_t val, uint8_t *out, size_t out_max, size_t *off) {
    if (*off + 2 + 2 > out_max) return -1;
    out[(*off)++] = tag;
    out[(*off)++] = 2;
    out[(*off)++] = (uint8_t)(val >> 8);
    out[(*off)++] = (uint8_t)(val & 0xFF);
    return 0;
}

int pcp_encode_tlv(const pico_commission_profile_t *cp, uint8_t *out, size_t out_max, size_t *out_len) {
    if (!cp || !out || !out_len) return -1;
    size_t off = 0;

    if (cp->usb_enabled_present) {
        // USB_ENABLED can be 1 or 2 bytes; prefer 2 bytes for forward compatibility
        if (put_tlv_u16(TAG_USB_ENABLED, cp->usb_enabled, out, out_max, &off) != 0) return -1;
    }
    if (cp->device_flags_present) {
        if (put_tlv_u8(TAG_DEVICE_FLAGS, cp->device_flags, out, out_max, &off) != 0) return -1;
    }
    if (cp->config_lock_present) {
        if (put_tlv_u8(TAG_CONFIG_LOCK, cp->config_lock, out, out_max, &off) != 0) return -1;
    }
    if (cp->form_factor_present) {
        if (put_tlv_u8(TAG_FORM_FACTOR, cp->form_factor, out, out_max, &off) != 0) return -1;
    }

    *out_len = off;
    return 0;
}

int pcp_encode_apdu_payload(const pico_commission_profile_t *cp, uint8_t *out, size_t out_max, size_t *out_len) {
    if (!cp || !out || !out_len) return -1;
    if (out_max < 1) return -1;
    size_t tlv_len = 0;
    int r = pcp_encode_tlv(cp, out + 1, out_max - 1, &tlv_len);
    if (r != 0) return r;
    if (tlv_len > 255) return -1; // APDU format uses single byte length in management.c
    out[0] = (uint8_t)tlv_len;
    *out_len = tlv_len + 1;
    return 0;
}

int pcp_decode_tlv(const uint8_t *tlv, size_t tlv_len, pico_commission_profile_t *out) {
    if (!tlv || !out) return -1;
    pcp_init_defaults(out);
    size_t off = 0;
    while (off + 2 <= tlv_len) {
        uint8_t tag = tlv[off++];
        uint8_t len = tlv[off++];
        if (off + len > tlv_len) return -1;
        switch (tag) {
            case TAG_USB_ENABLED: {
                if (len == 1) {
                    out->usb_enabled = tlv[off];
                } else if (len == 2) {
                    out->usb_enabled = ((uint16_t)tlv[off] << 8) | tlv[off + 1];
                } else {
                    // ignore unexpected length
                    off += len;
                    break;
                }
                out->usb_enabled_present = true;
                break;
            }
            case TAG_DEVICE_FLAGS: {
                if (len >= 1) {
                    out->device_flags = tlv[off];
                    out->device_flags_present = true;
                }
                break;
            }
            case TAG_CONFIG_LOCK: {
                if (len >= 1) {
                    out->config_lock = tlv[off];
                    out->config_lock_present = true;
                }
                break;
            }
            case TAG_FORM_FACTOR: {
                if (len >= 1) {
                    out->form_factor = tlv[off];
                    out->form_factor_present = true;
                }
                break;
            }
            default:
                // Unknown tag: ignore
                break;
        }
        off += len;
    }
    return 0;
}

int pcp_serialize_blob(const pico_commission_profile_t *cp, uint8_t *out, size_t out_max, size_t *out_len) {
    if (!cp || !out || !out_len) return -1;
    if (out_max < 16) return -1;
    size_t tlv_len = 0;
    int r = pcp_encode_tlv(cp, out + 16, out_max - 16, &tlv_len);
    if (r != 0) return r;

    uint32_t crc = pcp_crc32c(out + 16, tlv_len);

    // Write header (little-endian)
    uint32_t magic = PICO_COMMISSION_MAGIC;
    uint16_t version = (cp->version ? cp->version : PICO_COMMISSION_VERSION);
    uint16_t reserved = 0;
    uint32_t payload_len = (uint32_t)tlv_len;

    // magic
    out[0] = (uint8_t)(magic & 0xFF);
    out[1] = (uint8_t)((magic >> 8) & 0xFF);
    out[2] = (uint8_t)((magic >> 16) & 0xFF);
    out[3] = (uint8_t)((magic >> 24) & 0xFF);
    // version
    out[4] = (uint8_t)(version & 0xFF);
    out[5] = (uint8_t)((version >> 8) & 0xFF);
    // reserved
    out[6] = (uint8_t)(reserved & 0xFF);
    out[7] = (uint8_t)((reserved >> 8) & 0xFF);
    // payload_len
    out[8] = (uint8_t)(payload_len & 0xFF);
    out[9] = (uint8_t)((payload_len >> 8) & 0xFF);
    out[10] = (uint8_t)((payload_len >> 16) & 0xFF);
    out[11] = (uint8_t)((payload_len >> 24) & 0xFF);
    // crc32c
    out[12] = (uint8_t)(crc & 0xFF);
    out[13] = (uint8_t)((crc >> 8) & 0xFF);
    out[14] = (uint8_t)((crc >> 16) & 0xFF);
    out[15] = (uint8_t)((crc >> 24) & 0xFF);

    *out_len = 16 + tlv_len;
    return 0;
}

int pcp_deserialize_blob(const uint8_t *blob, size_t blob_len,
                         pico_commission_profile_t *out,
                         pico_commission_validation_result_t *vres) {
    if (!blob || blob_len < 16 || !out) return -1;

    uint32_t magic = (uint32_t)blob[0] | ((uint32_t)blob[1] << 8) | ((uint32_t)blob[2] << 16) | ((uint32_t)blob[3] << 24);
    uint16_t version = (uint16_t)blob[4] | ((uint16_t)blob[5] << 8);
    //uint16_t reserved = (uint16_t)blob[6] | ((uint16_t)blob[7] << 8);
    uint32_t payload_len = (uint32_t)blob[8] | ((uint32_t)blob[9] << 8) | ((uint32_t)blob[10] << 16) | ((uint32_t)blob[11] << 24);
    uint32_t crc = (uint32_t)blob[12] | ((uint32_t)blob[13] << 8) | ((uint32_t)blob[14] << 16) | ((uint32_t)blob[15] << 24);

    bool magic_ok = (magic == PICO_COMMISSION_MAGIC);
    bool version_ok = (version == PICO_COMMISSION_VERSION);
    bool length_ok = (16 + payload_len <= blob_len);
    bool crc_ok = false;

    if (length_ok) {
        uint32_t crc_calc = pcp_crc32c(blob + 16, payload_len);
        crc_ok = (crc_calc == crc);
    }

    if (vres) {
        vres->magic_ok = magic_ok;
        vres->version_ok = version_ok;
        vres->length_ok = length_ok;
        vres->crc_ok = crc_ok;
    }

    if (!magic_ok || !version_ok || !length_ok || !crc_ok) return -1;

    // Decode TLV payload
    return pcp_decode_tlv(blob + 16, payload_len, out);
}
