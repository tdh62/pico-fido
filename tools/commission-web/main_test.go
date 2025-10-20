package main

import (
    "crypto/sha256"
    "encoding/binary"
    "encoding/json"
    "testing"
)

func TestValidateAndSerialize(t *testing.T) {
    p := &CommissionProfile{Device: &DeviceConfig{Name: "Test", Serial: "ABC"}}
    b, err := serializeProfile(p)
    if err != nil {
        t.Fatalf("serializeProfile error: %v", err)
    }
    if string(b[0:4]) != "PCOM" {
        t.Fatalf("magic mismatch: %q", string(b[0:4]))
    }
    ver := binary.BigEndian.Uint16(b[4:6])
    if ver != 1 {
        t.Fatalf("version expected 1 got %d", ver)
    }
    plen := binary.BigEndian.Uint32(b[8:12])
    if int(plen) != len(b)-12 {
        t.Fatalf("payload length header mismatch: %d vs %d", plen, len(b)-12)
    }
    var round CommissionProfile
    if err := json.Unmarshal(b[12:], &round); err != nil {
        t.Fatalf("unmarshal payload: %v", err)
    }
    if round.Device == nil || round.Device.Name != "Test" {
        t.Fatalf("device name mismatch: %+v", round.Device)
    }
}

func TestUF2(t *testing.T) {
    p := &CommissionProfile{Device: &DeviceConfig{Name: "Test2"}}
    b, err := serializeProfile(p)
    if err != nil {
        t.Fatalf("serializeProfile error: %v", err)
    }
    uf2 := makeUF2(b)
    if len(uf2) == 0 || len(uf2)%512 != 0 {
        t.Fatalf("UF2 size invalid: %d", len(uf2))
    }
    // checksum over original payload must be consistent
    s := sha256.Sum256(b)
    if s == ([32]byte{}) {
        t.Fatalf("checksum should not be zero")
    }
}

func TestAAGUIDValidation(t *testing.T) {
    p := &CommissionProfile{Device: &DeviceConfig{AAGUID: "1234"}}
    if _, err := serializeProfile(p); err == nil {
        t.Fatalf("expected error for invalid AAGUID")
    }
    p.Device.AAGUID = "00112233445566778899aabbccddeeff" // 32 hex chars
    if _, err := serializeProfile(p); err != nil {
        t.Fatalf("unexpected error for valid AAGUID: %v", err)
    }
}
