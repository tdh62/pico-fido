#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Commissioning profile helper for Pico FIDO
- Encode/decode TLV matching EF_DEV_CONF
- Wrap/unwrap a portable blob with magic/version/CRC32C
- Produce APDU payload for INS_WRITE_CONFIG (length + TLV)
"""
from __future__ import annotations

import argparse
import json
import struct
from dataclasses import dataclass
from typing import Optional, Dict, Any

# Magic 'PCMP' and version 1.
PICO_COMMISSION_MAGIC = 0x50434D50
PICO_COMMISSION_VERSION = 1

# TLV Tags (see src/fido/management.h)
TAG_USB_SUPPORTED = 0x01
TAG_SERIAL = 0x02
TAG_USB_ENABLED = 0x03
TAG_FORM_FACTOR = 0x04
TAG_VERSION = 0x05
TAG_DEVICE_FLAGS = 0x08
TAG_CONFIG_LOCK = 0x0A

@dataclass
class Profile:
    version: int = PICO_COMMISSION_VERSION
    usb_enabled: Optional[int] = None
    device_flags: Optional[int] = None
    config_lock: Optional[int] = None
    form_factor: Optional[int] = None


def crc32c(data: bytes) -> int:
    poly = 0xEDB88320
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (poly & (0 - (crc & 1)))
    return (~crc) & 0xFFFFFFFF


def encode_tlv(p: Profile) -> bytes:
    out = bytearray()
    if p.usb_enabled is not None:
        out += bytes([TAG_USB_ENABLED, 2, (p.usb_enabled >> 8) & 0xFF, p.usb_enabled & 0xFF])
    if p.device_flags is not None:
        out += bytes([TAG_DEVICE_FLAGS, 1, p.device_flags & 0xFF])
    if p.config_lock is not None:
        out += bytes([TAG_CONFIG_LOCK, 1, p.config_lock & 0xFF])
    if p.form_factor is not None:
        out += bytes([TAG_FORM_FACTOR, 1, p.form_factor & 0xFF])
    return bytes(out)


def decode_tlv(data: bytes) -> Profile:
    p = Profile()
    off = 0
    while off + 2 <= len(data):
        tag = data[off]
        ln = data[off + 1]
        off += 2
        if off + ln > len(data):
            raise ValueError("TLV truncated")
        val = data[off:off+ln]
        off += ln
        if tag == TAG_USB_ENABLED:
            if ln == 1:
                p.usb_enabled = val[0]
            elif ln == 2:
                p.usb_enabled = (val[0] << 8) | val[1]
        elif tag == TAG_DEVICE_FLAGS and ln >= 1:
            p.device_flags = val[0]
        elif tag == TAG_CONFIG_LOCK and ln >= 1:
            p.config_lock = val[0]
        elif tag == TAG_FORM_FACTOR and ln >= 1:
            p.form_factor = val[0]
        else:
            # ignore unknown
            pass
    return p


def serialize_blob(p: Profile) -> bytes:
    tlv = encode_tlv(p)
    header = struct.pack('<IHHI', PICO_COMMISSION_MAGIC, PICO_COMMISSION_VERSION, 0, len(tlv))
    cs = struct.pack('<I', crc32c(tlv))
    return header + cs + tlv


def deserialize_blob(data: bytes) -> Profile:
    if len(data) < 16:
        raise ValueError("Blob too short")
    magic, ver, _res, payload_len = struct.unpack_from('<IHHI', data, 0)
    if magic != PICO_COMMISSION_MAGIC:
        raise ValueError("Bad magic")
    if ver != PICO_COMMISSION_VERSION:
        raise ValueError("Bad version")
    crc_stored, = struct.unpack_from('<I', data, 12)
    if 16 + payload_len > len(data):
        raise ValueError("Length mismatch")
    tlv = data[16:16+payload_len]
    if crc32c(tlv) != crc_stored:
        raise ValueError("CRC mismatch")
    return decode_tlv(tlv)


def json_to_profile(js: Dict[str, Any]) -> Profile:
    return Profile(
        version=int(js.get('version', PICO_COMMISSION_VERSION)),
        usb_enabled=js.get('usb_enabled'),
        device_flags=js.get('device_flags'),
        config_lock=js.get('config_lock'),
        form_factor=js.get('form_factor'),
    )


def profile_to_json(p: Profile) -> Dict[str, Any]:
    out: Dict[str, Any] = {'version': p.version}
    if p.usb_enabled is not None:
        out['usb_enabled'] = p.usb_enabled
    if p.device_flags is not None:
        out['device_flags'] = p.device_flags
    if p.config_lock is not None:
        out['config_lock'] = p.config_lock
    if p.form_factor is not None:
        out['form_factor'] = p.form_factor
    return out


def parse_json_arg(arg: str) -> Dict[str, Any]:
    if arg.startswith('@'):
        with open(arg[1:], 'r', encoding='utf-8') as fp:
            return json.load(fp)
    return json.loads(arg)


def cmd_encode(args):
    js = parse_json_arg(args.json)
    p = json_to_profile(js)
    blob = serialize_blob(p)
    if args.out:
        with open(args.out, 'wb') as fp:
            fp.write(blob)
    if args.print or not args.out:
        print(json.dumps(profile_to_json(p), indent=2))
        print(f"blob_len={len(blob)} crc32c=0x{crc32c(encode_tlv(p)):08x}")
        print(f"tlv={encode_tlv(p).hex()}")


def cmd_decode(args):
    with open(args.input, 'rb') as fp:
        data = fp.read()
    p = deserialize_blob(data)
    print(json.dumps(profile_to_json(p), indent=2))


def cmd_apdu(args):
    js = parse_json_arg(args.json)
    p = json_to_profile(js)
    tlv = encode_tlv(p)
    if len(tlv) > 255:
        raise SystemExit("TLV too long for APDU payload (max 255)")
    apdu = bytes([len(tlv)]) + tlv
    if args.out:
        with open(args.out, 'wb') as fp:
            fp.write(apdu)
    if args.print or not args.out:
        print(f"apdu={apdu.hex()}")


def main():
    ap = argparse.ArgumentParser(description='Pico FIDO commissioning profile helper')
    sub = ap.add_subparsers(dest='cmd', required=True)

    ap_enc = sub.add_parser('encode', help='Encode JSON profile to blob')
    ap_enc.add_argument('--json', required=True, help='Inline JSON or @file.json')
    ap_enc.add_argument('--out', help='Output blob file')
    ap_enc.add_argument('--print', action='store_true', help='Print info to stdout')
    ap_enc.set_defaults(func=cmd_encode)

    ap_dec = sub.add_parser('decode', help='Decode blob to JSON')
    ap_dec.add_argument('--input', required=True, help='Input blob file')
    ap_dec.set_defaults(func=cmd_decode)

    ap_apdu = sub.add_parser('apdu', help='Generate APDU payload for INS_WRITE_CONFIG (len+TLV)')
    ap_apdu.add_argument('--json', required=True, help='Inline JSON or @file.json')
    ap_apdu.add_argument('--out', help='Output APDU payload file')
    ap_apdu.add_argument('--print', action='store_true', help='Print info to stdout')
    ap_apdu.set_defaults(func=cmd_apdu)

    args = ap.parse_args()
    args.func(args)


if __name__ == '__main__':
    main()
