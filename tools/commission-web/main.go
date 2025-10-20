package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CommissionProfile represents a preliminary DTO for device commissioning.
// NOTE: This is an initial version pending alignment with firmware-side picoCommissionProfile.
// Fields may be adjusted when the exact schema is finalized.
type CommissionProfile struct {
	Magic   string            `json:"magic"`
	Version uint16            `json:"version"`
	Device  *DeviceConfig     `json:"device,omitempty"`
	Options map[string]any    `json:"options,omitempty"`
	Vendor  map[string]any    `json:"vendor,omitempty"`
}

type DeviceConfig struct {
	Name        string `json:"name,omitempty"`
	Serial      string `json:"serial,omitempty"`
	AAGUID      string `json:"aaguid,omitempty"` // uuid string or 16-byte hex
	RPID        string `json:"rpId,omitempty"`
	PIN         string `json:"pin,omitempty"`
	CountryCode string `json:"countryCode,omitempty"`
}

// ApplyOptions controls how the apply operation proceeds.
type ApplyOptions struct {
	Transport string
	DryRun    bool
}

type DeviceInfo struct {
	Serial       string `json:"serial"`
	Firmware     string `json:"firmware"`
	Transport    string `json:"transport"`
	Mocked       bool   `json:"mocked"`
	LastArtifact string `json:"lastArtifact,omitempty"`
}

type ApplyResult struct {
	Success     bool       `json:"success"`
	Error       string     `json:"error,omitempty"`
	ChecksumHex string     `json:"checksumSha256"`
	Size        int        `json:"size"`
	UF2Size     int        `json:"uf2Size,omitempty"`
	ArtifactB64 string     `json:"artifactBase64,omitempty"`
	UF2B64      string     `json:"uf2Base64,omitempty"`
	Timestamp   time.Time  `json:"timestamp"`
	Device      DeviceInfo `json:"device"`
}

// In-memory status store
var (
	statusMu    sync.Mutex
	lastStatus  *ApplyResult
	lastProfile *CommissionProfile
)

// validateAndDefault validates the profile and fills in default values where needed.
func validateAndDefault(p *CommissionProfile) error {
	if p.Magic == "" {
		p.Magic = "PCOM"
	}
	if p.Magic != "PCOM" { // placeholder magic, to be aligned with firmware
		return fmt.Errorf("invalid magic: %s", p.Magic)
	}
	if p.Version == 0 {
		p.Version = 1
	}
	if p.Device != nil {
		if p.Device.AAGUID != "" {
			// Basic sanity for UUID format or 32/16 bytes hex
			a := strings.ReplaceAll(strings.ToLower(p.Device.AAGUID), "-", "")
			if !(len(a) == 32) {
				return errors.New("aaguid must be 16 bytes (32 hex chars) or UUID format")
			}
		}
	}
	return nil
}

// serializeProfile creates a deterministic binary using a simple header + JSON payload.
// Header layout (big-endian):
//   0-3: Magic ASCII (e.g., 'PCOM')
//   4-5: Version (uint16)
//   6-7: Flags (uint16) - reserved 0
//   8-11: Payload length (uint32)
//   12-...: JSON payload bytes (UTF-8)
func serializeProfile(p *CommissionProfile) ([]byte, error) {
	if err := validateAndDefault(p); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 12+len(payload))
	copy(buf[0:4], []byte(p.Magic))
	binary.BigEndian.PutUint16(buf[4:6], p.Version)
	binary.BigEndian.PutUint16(buf[6:8], 0)
	binary.BigEndian.PutUint32(buf[8:12], uint32(len(payload)))
	copy(buf[12:], payload)
	return buf, nil
}

// UF2 block constants
const (
	uf2MagicStart0 = 0x0A324655
	uf2MagicStart1 = 0x9E5D5157
	uf2MagicEnd    = 0x0AB16F30
	uf2BlockSize   = 512
	uf2PayloadSize = 476
)

// makeUF2 creates a UF2 image containing the given payload split across blocks.
// This UF2 is intended as an artifact for testing/dry-run and may not be directly flashable
// to a device until the target address and board ID are finalized.
func makeUF2(payload []byte) []byte {
	if len(payload) == 0 {
		return nil
	}
	numBlocks := (len(payload) + uf2PayloadSize - 1) / uf2PayloadSize
	out := make([]byte, 0, numBlocks*uf2BlockSize)
	for i := 0; i < numBlocks; i++ {
		start := i * uf2PayloadSize
		end := start + uf2PayloadSize
		if end > len(payload) {
			end = len(payload)
		}
		chunk := payload[start:end]
		blk := make([]byte, uf2BlockSize)
		binary.LittleEndian.PutUint32(blk[0:4], uf2MagicStart0)
		binary.LittleEndian.PutUint32(blk[4:8], uf2MagicStart1)
		binary.LittleEndian.PutUint32(blk[8:12], 0)              // flags
		binary.LittleEndian.PutUint32(blk[12:16], uint32(0x0))   // target addr (placeholder)
		binary.LittleEndian.PutUint32(blk[16:20], uint32(len(chunk)))
		binary.LittleEndian.PutUint32(blk[20:24], uint32(i))     // block no
		binary.LittleEndian.PutUint32(blk[24:28], uint32(numBlocks))
		binary.LittleEndian.PutUint32(blk[28:32], uint32(len(payload))) // file size
		// bytes 32..47 reserved/boardID left as zero
		copy(blk[32+16:], chunk) // data starts at offset 32+16=48 per UF2 spec
		binary.LittleEndian.PutUint32(blk[uf2BlockSize-4:uf2BlockSize], uf2MagicEnd)
		out = append(out, blk...)
	}
	return out
}

// Transport abstraction and a mock UF2 transport

type Transport interface {
	Kind() string
	Enumerate() ([]DeviceInfo, error)
	Apply(payload []byte) (string, error) // returns artifact/location
}

type MockUF2Transport struct{}

func (m *MockUF2Transport) Kind() string { return "uf2" }
func (m *MockUF2Transport) Enumerate() ([]DeviceInfo, error) {
	return []DeviceInfo{{
		Serial:    "MOCK123456",
		Firmware:  "0.0.1",
		Transport: m.Kind(),
		Mocked:    true,
	}}, nil
}
func (m *MockUF2Transport) Apply(payload []byte) (string, error) {
	// simulate writing to a UF2 mass-storage device by creating a local file
	if err := os.MkdirAll("out", 0o755); err != nil {
		return "", err
	}
	fname := fmt.Sprintf("out/commission_%d.uf2", time.Now().Unix())
	uf2 := makeUF2(payload)
	if err := os.WriteFile(fname, uf2, 0o644); err != nil {
		return "", err
	}
	return fname, nil
}

// Server handlers
func handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func handleStatus(w http.ResponseWriter, r *http.Request) {
	statusMu.Lock()
	defer statusMu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if lastStatus == nil {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ready":true,"last":null}`))
		return
	}
	enc := json.NewEncoder(w)
	w.WriteHeader(http.StatusOK)
	_ = enc.Encode(map[string]any{
		"ready": true,
		"last":  lastStatus,
		"profile": lastProfile,
	})
}

func parseDryRunParam(r *http.Request) bool {
	q := r.URL.Query().Get("dryRun")
	if q == "" {
		return false
	}
	b, _ := strconv.ParseBool(q)
	return b
}

func handleApply(transport Transport) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		dryRun := parseDryRunParam(r)
		var profile CommissionProfile
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&profile); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid JSON: " + err.Error()})
			return
		}
		payload, err := serializeProfile(&profile)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		sum := sha256.Sum256(payload)
		checksumHex := fmt.Sprintf("%x", sum[:])
		uf2 := makeUF2(payload)
		res := &ApplyResult{
			Success:     true,
			ChecksumHex: checksumHex,
			Size:        len(payload),
			UF2Size:     len(uf2),
			Timestamp:   time.Now(),
		}
		devs, _ := transport.Enumerate()
		if len(devs) > 0 {
			res.Device = devs[0]
		}

		if dryRun {
			res.ArtifactB64 = base64.StdEncoding.EncodeToString(payload)
			if len(uf2) > 0 {
				res.UF2B64 = base64.StdEncoding.EncodeToString(uf2)
			}
		} else {
			loc, err := transport.Apply(payload)
			if err != nil {
				res.Success = false
				res.Error = err.Error()
			} else {
				res.Device.LastArtifact = loc
			}
		}

		statusMu.Lock()
		lastStatus = res
		lp := profile
		lastProfile = &lp
		statusMu.Unlock()

		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(res)
	}
}

func main() {
	mux := http.NewServeMux()
	transport := &MockUF2Transport{}
	mux.HandleFunc("/health", handleHealth)
	mux.HandleFunc("/api/commission/status", handleStatus)
	mux.HandleFunc("/api/commission/apply", handleApply(transport))
	addr := ":8080"
	log.Printf("commission-web listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
