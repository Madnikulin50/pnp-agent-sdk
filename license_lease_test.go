package sdk

// Тесты проверки permit на агенте (specs/010 US3, contracts/agent-permit.md
// §4, §6): паритет с платформенными векторами, матрица отказов middleware,
// потоковый режим без чтения тела, env-валидация, probe, APIError.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/go-chi/chi/v5"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// issuePermit — выпуск permit тестовым ключом (формат платформы).
func issuePermit(t *testing.T, secret, handle, method, path, ns string, contentLength int64, body []byte, now time.Time) string {
	t.Helper()
	key := DeriveLeaseKey(secret)

	st := contentLength < 0 || contentLength > LicenseLeaseMaxBodyBytes
	bh := ""
	if !st {
		sum := sha256.Sum256(body)
		bh = hex.EncodeToString(sum[:])
	}
	var jtiBytes [16]byte
	if _, err := rand.Read(jtiBytes[:]); err != nil {
		t.Fatal(err)
	}

	payload, _ := json.Marshal(map[string]any{
		"v": 1, "h": handle, "m": method, "p": path, "ns": ns, "bh": bh, "st": st,
		"iat": now.Unix(), "exp": now.Unix() + 120, "jti": hex.EncodeToString(jtiBytes[:]),
	})
	payloadB64 := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("LICLEASE1." + payloadB64))
	return "LICLEASE1." + payloadB64 + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestDeriveLeaseKeyVector(t *testing.T) {
	b, err := os.ReadFile("testdata/license_contract_vectors.json")
	if err != nil {
		t.Skip("vectors not present")
	}
	var doc struct {
		Lease struct {
			SharedSecret  string `json:"sharedSecretForTests"`
			DerivedKeyHex string `json:"derivedKeyHex"`
		} `json:"lease"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(DeriveLeaseKey(doc.Lease.SharedSecret)) != doc.Lease.DerivedKeyHex {
		t.Fatal("KDF mismatch with platform vector")
	}
}

func TestRequireLicenseLeaseMatrix(t *testing.T) {
	secret := "agent-test-secret"
	body := []byte(`{"operation":"backup"}`)
	now := time.Now().UTC()

	cases := []struct {
		name    string
		mutate  func(r *http.Request, permit string)
		wantErr string // "" → handler вызван
	}{
		{"no header", func(r *http.Request, _ string) {}, "license_lease_required"},
		{"valid", func(r *http.Request, permit string) { r.Header.Set(LicenseLeaseHeader, permit) }, ""},
		{"wrong path", func(r *http.Request, permit string) {
			r.Header.Set(LicenseLeaseHeader, permit)
			r.URL.Path = "/other"
		}, "license_lease_invalid"},
		{"mutated body", func(r *http.Request, permit string) {
			r.Header.Set(LicenseLeaseHeader, permit)
			r.Body = io.NopCloser(strings.NewReader(`{"operation":"evil"}`))
			r.ContentLength = int64(len(`{"operation":"evil"}`))
		}, "license_lease_invalid"},
		{"wrong method", func(r *http.Request, permit string) {
			r.Header.Set(LicenseLeaseHeader, permit)
			r.Method = http.MethodPut
		}, "license_lease_invalid"},
		{"wrong handle", func(r *http.Request, _ string) {
			p := issuePermit(t, secret, "other", "POST", "/api/jobs", "", int64(len(body)), body, now)
			r.Header.Set(LicenseLeaseHeader, p)
		}, "license_lease_invalid"},
		{"foreign secret", func(r *http.Request, _ string) {
			p := issuePermit(t, "foreign-secret", "backup", "POST", "/api/jobs", "", int64(len(body)), body, now)
			r.Header.Set(LicenseLeaseHeader, p)
		}, "license_lease_invalid"},
		{"expired", func(r *http.Request, _ string) {
			p := issuePermit(t, secret, "backup", "POST", "/api/jobs", "", int64(len(body)), body, now.Add(-10*time.Minute))
			r.Header.Set(LicenseLeaseHeader, p)
		}, "license_lease_invalid"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := LeaseOptions{Required: true, Secret: secret}
			mw := RequireLicenseLease(opts, "backup")

			called := false
			handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			}))

			permit := issuePermit(t, secret, "backup", "POST", "/api/jobs", "", int64(len(body)), body, now)
			req := httptest.NewRequest(http.MethodPost, "/api/jobs", bytes.NewReader(body))
			req.ContentLength = int64(len(body))
			tc.mutate(req, permit)

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			if tc.wantErr == "" {
				if !called {
					t.Fatal("handler must be called")
				}
				return
			}
			if called {
				t.Fatal("handler must NOT be called")
			}
			if rr.Code != http.StatusForbidden {
				t.Fatalf("status: %d body=%s", rr.Code, rr.Body.String())
			}
			if !strings.Contains(rr.Body.String(), tc.wantErr) {
				t.Fatalf("body: %s", rr.Body.String())
			}
		})
	}
}

func TestRequireLicenseLeaseReplay(t *testing.T) {
	secret := "replay-secret"
	body := []byte(`{}`)
	permit := issuePermit(t, secret, "backup", "POST", "/api/jobs", "", int64(len(body)), body, time.Now().UTC())

	opts := LeaseOptions{Required: true, Secret: secret}
	handler := RequireLicenseLease(opts, "backup")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	do := func() int {
		req := httptest.NewRequest(http.MethodPost, "/api/jobs", bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		req.Header.Set(LicenseLeaseHeader, permit)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr.Code
	}

	if do() != http.StatusOK {
		t.Fatal("first use must pass")
	}
	if do() != http.StatusForbidden {
		t.Fatal("replay must fail")
	}
}

type panicReader struct{}

func (panicReader) Read([]byte) (int, error) { panic("stream body must not be read") }

func TestRequireLicenseLeaseStreamNoRead(t *testing.T) {
	secret := "stream-secret"
	permit := issuePermit(t, secret, "backup", "POST", "/api/upload", "", -1, nil, time.Now().UTC())

	opts := LeaseOptions{Required: true, Secret: secret}
	called := false
	handler := RequireLicenseLease(opts, "backup")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/upload", panicReader{})
	req.ContentLength = -1
	req.Header.Set(LicenseLeaseHeader, permit)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if !called || rr.Code != http.StatusOK {
		t.Fatalf("stream permit must pass without reading body: code=%d called=%v", rr.Code, called)
	}
}

func TestLeaseOptionsFromEnvValidation(t *testing.T) {
	t.Setenv("AGENT_LICENSE_REQUIRED", "yes")
	t.Setenv("AGENT_SHARED_SECRET", "x")
	opts := LeaseOptionsFromEnv("h")
	if opts.invalidEnv == "" || !opts.Required {
		t.Fatalf("invalid env must be marked: %+v", opts)
	}
	if err := ValidateLicenseLeaseEnv(opts); err == nil {
		t.Fatal("invalid env must fail validation")
	}

	t.Setenv("AGENT_LICENSE_REQUIRED", "true")
	t.Setenv("AGENT_SHARED_SECRET", "")
	t.Setenv("LICENSE_LEASE_SECRET", "")
	opts = LeaseOptionsFromEnv("h")
	if err := ValidateLicenseLeaseEnv(opts); !errors.Is(err, errLeaseNotConfigured) {
		t.Fatalf("empty secret with required: %v", err)
	}

	t.Setenv("AGENT_LICENSE_REQUIRED", "")
	if err := ValidateLicenseLeaseEnv(LeaseOptionsFromEnv("h")); err != nil {
		t.Fatalf("off must pass: %v", err)
	}
}

func TestMountLicenseLeaseProbe(t *testing.T) {
	secret := "probe-secret"
	opts := LeaseOptions{Required: false, Secret: secret}

	mux := chi.NewRouter()
	MountLicenseLeaseProbe(mux, "/license-lease/verify", opts, "backup")

	// Валидный permit → 200 {"ok":true}.
	body := []byte(`{}`)
	permit := issuePermit(t, secret, "backup", "POST", "/license-lease/verify", "", int64(len(body)), body, time.Now().UTC())
	req := httptest.NewRequest(http.MethodPost, "/license-lease/verify", bytes.NewReader(body))
	req.Header.Set(LicenseLeaseHeader, permit)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ok":true`) {
		t.Fatalf("probe ok: %d %s", rr.Code, rr.Body.String())
	}

	// Без permit → 403 license_lease_required.
	req = httptest.NewRequest(http.MethodPost, "/license-lease/verify", bytes.NewReader(body))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "license_lease_required") {
		t.Fatalf("probe missing: %d %s", rr.Code, rr.Body.String())
	}

	// Без секрета → 503.
	t.Setenv("AGENT_SHARED_SECRET", "")
	t.Setenv("LICENSE_LEASE_SECRET", "")
	noSecret := LeaseOptions{Required: false, Secret: ""}
	mux2 := chi.NewRouter()
	MountLicenseLeaseProbe(mux2, "/license-lease/verify", noSecret, "backup")
	req = httptest.NewRequest(http.MethodPost, "/license-lease/verify", bytes.NewReader(body))
	req.Header.Set(LicenseLeaseHeader, permit)
	rr = httptest.NewRecorder()
	mux2.ServeHTTP(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("probe no secret: %d", rr.Code)
	}
}

func TestAPIErrorEnvelope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"error":{"message":"namespace is not licensed","meta":{"code":"namespace_not_licensed"}}}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "", 0)
	_, err := c.Request(context.Background(), http.MethodGet, "/namespace/101/record", nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got %T (%v)", err, err)
	}
	if apiErr.Code != "namespace_not_licensed" {
		t.Fatalf("code: %q", apiErr.Code)
	}
}
