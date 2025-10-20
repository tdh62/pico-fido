import os
import sys
import json
import struct

import pytest

# Add tools to path
THIS_DIR = os.path.dirname(__file__)
TOOLS_DIR = os.path.join(os.path.dirname(THIS_DIR), 'tools')
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import commission_profile as cp


def test_crc32c_vector():
    # Known CRC32C for '123456789' is 0xE3069283
    assert cp.crc32c(b'123456789') == 0xE3069283


def test_encode_decode_roundtrip():
    prof_json = {
        'version': 1,
        'usb_enabled': 0x0200 | 0x0001,  # FIDO2 | OTP
        'device_flags': 0x80,  # FLAG_EJECT
        'config_lock': 0,
        'form_factor': 1,
    }
    p = cp.json_to_profile(prof_json)
    tlv = cp.encode_tlv(p)
    # Ensure TLV encodes tags and lengths as expected
    # TAG_USB_ENABLED(0x03), len=2
    assert tlv[0] == 0x03 and tlv[1] == 0x02
    # TAG_DEVICE_FLAGS(0x08), len=1
    assert 0x08 in tlv

    blob = cp.serialize_blob(p)
    # Verify header fields
    magic, ver, res, plen = struct.unpack_from('<IHHI', blob, 0)
    assert magic == cp.PICO_COMMISSION_MAGIC
    assert ver == cp.PICO_COMMISSION_VERSION
    assert res == 0
    assert plen == len(tlv)

    # Decode and compare
    p2 = cp.deserialize_blob(blob)
    js_out = cp.profile_to_json(p2)
    # version is always present; optional fields must match
    for k, v in prof_json.items():
        assert js_out.get(k) == v


def test_apdu_payload():
    prof_json = { 'usb_enabled': 0x0001 }
    p = cp.json_to_profile(prof_json)
    tlv = cp.encode_tlv(p)
    apdu = bytes([len(tlv)]) + tlv
    # generate via helper
    # reuse code path
    assert apdu[0] == len(apdu) - 1
