package sdk

// Проверка разрешений вызова (permit, LICLEASE1) на стороне агента
// (specs/010-namespace-agent-licensing US3, contracts/agent-permit.md §4, §6).
// Зеркало платформенного пакета pkg/license: тот же формат, KDF и порядок
// проверок. Самостоятельный код — SDK не импортирует платформу.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/go-chi/chi/v5"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	// LicenseLeaseHeader — заголовок передачи permit.
	LicenseLeaseHeader = "X-License-Lease"

	// LicenseLeaseMaxBodyBytes — предел буферизации тела при SHA-256.
	LicenseLeaseMaxBodyBytes = 8 << 20

	leaseTokenPrefix = "LICLEASE1"
	leaseKDFContext  = "lowcode-license-lease:v1"
	maxLeaseTokenLen = 4096

	// leaseTTLWindow — максимум EXP-IAT (схема).
	leaseTTLWindow = 600
	// leaseSkew — допуск перекоса часов сервер↔агент.
	leaseSkew = 30 * time.Second
)

var (
	errLeaseNotConfigured = errors.New("license_lease_not_configured")

	// seenJTI — одноразовость jti в памяти процесса (проверяется последним).
	seenJTIMu sync.Mutex
	seenJTI   = map[string]time.Time{}
)

// LeaseOptions — конфигурация требования permit агента.
type LeaseOptions struct {
	// Required — обязательность permit на защищённых маршрутах.
	Required bool
	// Secret — сырой секрет (LICENSE_LEASE_SECRET или AGENT_SHARED_SECRET).
	Secret string
	// invalidEnv — некорректное непустое значение env (fail fast).
	invalidEnv string
}

// LeaseOptionsFromEnv читает конфигурацию из окружения агента.
func LeaseOptionsFromEnv(handle string) LeaseOptions {
	raw := strings.TrimSpace(os.Getenv("AGENT_LICENSE_REQUIRED"))
	required := false
	invalid := ""
	switch strings.ToLower(raw) {
	case "", "false", "0":
	case "true", "1":
		required = true
	default:
		invalid = raw
		required = true // опечатка не отключает защиту молча
	}

	secret := strings.TrimSpace(os.Getenv("LICENSE_LEASE_SECRET"))
	if secret == "" {
		secret = strings.TrimSpace(os.Getenv("AGENT_SHARED_SECRET"))
	}

	return LeaseOptions{Required: required, Secret: secret, invalidEnv: invalid}
}

// ValidateLicenseLeaseEnv fail-fast: ошибка конфигурации до старта HTTP.
func ValidateLicenseLeaseEnv(opts LeaseOptions) error {
	if opts.invalidEnv != "" {
		return fmt.Errorf("AGENT_LICENSE_REQUIRED: invalid value %q (use true/false/1/0)", opts.invalidEnv)
	}
	if opts.Required && strings.TrimSpace(opts.Secret) == "" {
		return errLeaseNotConfigured
	}
	return nil
}

// DeriveLeaseKey — HMAC-SHA256(key=UTF8(secret), msg=UTF8(context)).
func DeriveLeaseKey(secret string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(leaseKDFContext))
	return mac.Sum(nil)
}

type leaseClaims struct {
	V   int    `json:"v"`
	H   string `json:"h"`
	M   string `json:"m"`
	P   string `json:"p"`
	NS  string `json:"ns"`
	BH  string `json:"bh"`
	ST  bool   `json:"st"`
	IAT int64  `json:"iat"`
	EXP int64  `json:"exp"`
	JTI string `json:"jti"`
}

// leaseVerifyState — замыкание проверки с секретом и handle агента.
type leaseVerifyState struct {
	key    []byte
	handle string
}

func newLeaseVerifyState(opts LeaseOptions, handle string) *leaseVerifyState {
	return &leaseVerifyState{key: DeriveLeaseKey(opts.Secret), handle: strings.ToLower(strings.TrimSpace(handle))}
}

// cleanupSeenJTI вытесняет просроченные jti (вызывается периодически).
func cleanupSeenJTI(now time.Time) {
	seenJTIMu.Lock()
	defer seenJTIMu.Unlock()
	for jti, exp := range seenJTI {
		if now.After(exp) {
			delete(seenJTI, jti)
		}
	}
}

// verifyHeader разбирает и проверяет заголовок (формат, подпись, схема, срок).
func (v *leaseVerifyState) verifyHeader(r *http.Request, force bool) (*leaseClaims, string, error) {
	values := r.Header.Values(LicenseLeaseHeader)
	if len(values) != 1 {
		return nil, "missing", fmt.Errorf("expected exactly one %s header", LicenseLeaseHeader)
	}
	token := values[0]
	if token == "" || len(token) > maxLeaseTokenLen {
		return nil, "malformed", errors.New("invalid permit length")
	}
	for _, ch := range token {
		if unicode.IsSpace(ch) {
			return nil, "malformed", errors.New("permit contains whitespace")
		}
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != leaseTokenPrefix {
		return nil, "malformed", errors.New("invalid permit format")
	}

	mac := hmac.New(sha256.New, v.key)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || !hmac.Equal(mac.Sum(nil), sig) {
		return nil, "signature", errors.New("permit signature mismatch")
	}

	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return nil, "malformed", errors.New("invalid permit payload")
	}
	var c leaseClaims
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, "malformed", errors.New("invalid permit payload JSON")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, "malformed", errors.New("trailing data in permit")
	}

	if c.V != 1 || c.H == "" || c.M == "" || !strings.HasPrefix(c.P, "/") ||
		(c.ST && c.BH != "") || (!c.ST && len(c.BH) != 64) ||
		c.IAT <= 0 || c.EXP <= c.IAT || c.EXP-c.IAT > leaseTTLWindow || len(c.JTI) != 32 {
		return nil, "malformed", errors.New("permit schema invalid")
	}

	now := time.Now().UTC()
	if now.Before(time.Unix(c.IAT, 0).Add(-leaseSkew)) {
		return nil, "not_yet_valid", errors.New("permit not yet valid")
	}
	if now.After(time.Unix(c.EXP, 0).Add(leaseSkew)) {
		return nil, "expired", errors.New("permit expired")
	}

	return &c, "", nil
}

// writeLeaseError — единый отказ middleware до обработчика.
func writeLeaseError(w http.ResponseWriter, reason string, status int) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	msg := "license_lease_invalid"
	if status == http.StatusServiceUnavailable {
		msg = "license_lease_not_configured"
	} else if reason == "missing" {
		msg = "license_lease_required"
	}
	body := map[string]string{"error": msg}
	if reason != "" && reason != "missing" {
		body["reason"] = reason
	}
	b, _ := json.Marshal(body)
	_, _ = w.Write(b)
}

// RequireLicenseLease — middleware проверки permit для защищённых маршрутов.
func RequireLicenseLease(opts LeaseOptions, handle string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !opts.Required && opts.invalidEnv == "" {
				next.ServeHTTP(w, r)
				return
			}
			if opts.invalidEnv != "" || strings.TrimSpace(opts.Secret) == "" {
				writeLeaseError(w, "", http.StatusServiceUnavailable)
				return
			}

			v := newLeaseVerifyState(opts, handle)
			claims, reason, err := v.verifyHeader(r, false)
			if err != nil {
				writeLeaseError(w, reason, http.StatusForbidden)
				return
			}

			// handle: сравнение с фактическим handle сервиса.
			if !strings.EqualFold(claims.H, v.handle) {
				writeLeaseError(w, "handle", http.StatusForbidden)
				return
			}

			// method + path (EscapedPath, пустой → "/").
			reqPath := r.URL.EscapedPath()
			if reqPath == "" {
				reqPath = "/"
			}
			if !strings.EqualFold(claims.M, r.Method) || claims.P != reqPath {
				writeLeaseError(w, "route", http.StatusForbidden)
				return
			}

			// namespace: для stream тело НЕ читается (проверка по query и
			// claim.NS); для non-stream — query и JSON-body согласованы.
			if claims.ST {
				qNS := r.URL.Query()["namespaceID"]
				for _, qv := range qNS {
					qv = strings.TrimSpace(qv)
					if qv == "" {
						continue
					}
					if claims.NS != qv {
						writeLeaseError(w, "namespace", http.StatusForbidden)
						return
					}
				}
				if claims.NS != "" && len(qNS) == 0 {
					writeLeaseError(w, "namespace", http.StatusForbidden)
					return
				}
			} else {
				bodyNS, hasBodyNS, bodyErr := leaseNamespaceIDFromBody(r)
				if bodyErr != nil {
					writeLeaseError(w, "namespace", http.StatusForbidden)
					return
				}
				qNS := r.URL.Query()["namespaceID"]
				for _, qv := range qNS {
					qv = strings.TrimSpace(qv)
					if qv == "" {
						continue
					}
					if hasBodyNS && qv != bodyNS {
						writeLeaseError(w, "namespace", http.StatusForbidden)
						return
					}
				}
				claimNS := claims.NS
				if hasBodyNS {
					if claimNS != bodyNS {
						writeLeaseError(w, "namespace", http.StatusForbidden)
						return
					}
				} else if len(qNS) > 0 && strings.TrimSpace(qNS[0]) != "" {
					if claimNS != strings.TrimSpace(qNS[0]) {
						writeLeaseError(w, "namespace", http.StatusForbidden)
						return
					}
				} else if claimNS != "" {
					writeLeaseError(w, "namespace", http.StatusForbidden)
					return
				}
			}

			// body: stream — не читаем; non-stream — SHA-256 и восстановление.
			if !claims.ST {
				raw, err := io.ReadAll(io.LimitReader(r.Body, LicenseLeaseMaxBodyBytes+1))
				if err != nil {
					writeLeaseError(w, "body", http.StatusForbidden)
					return
				}
				_ = r.Body.Close()
				if int64(len(raw)) > LicenseLeaseMaxBodyBytes {
					writeLeaseError(w, "body", http.StatusForbidden)
					return
				}
				sum := sha256.Sum256(raw)
				if hex.EncodeToString(sum[:]) != claims.BH {
					writeLeaseError(w, "body", http.StatusForbidden)
					return
				}
				r.Body = io.NopCloser(strings.NewReader(string(raw)))
				r.ContentLength = int64(len(raw))
				r.GetBody = func() (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(string(raw))), nil
				}
			}

			// jti одноразовость — последней проверки (anti-poisoning).
			cleanupSeenJTI(time.Now().UTC())
			seenJTIMu.Lock()
			if _, seen := seenJTI[claims.JTI]; seen {
				seenJTIMu.Unlock()
				writeLeaseError(w, "replay", http.StatusForbidden)
				return
			}
			seenJTI[claims.JTI] = time.Unix(claims.EXP, 0)
			seenJTIMu.Unlock()

			next.ServeHTTP(w, r)
		})
	}
}

// leaseNamespaceIDFromBody читает namespaceID из JSON-тела (число/строка).
func leaseNamespaceIDFromBody(r *http.Request) (string, bool, error) {
	if r.Body == nil {
		return "", false, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, LicenseLeaseMaxBodyBytes+1))
	if err != nil {
		return "", false, err
	}
	_ = r.Body.Close()

	var obj struct {
		NamespaceID json.RawMessage `json:"namespaceID"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil || len(obj.NamespaceID) == 0 {
		r.Body = io.NopCloser(strings.NewReader(string(raw)))
		return "", false, nil
	}

	s := strings.TrimSpace(string(obj.NamespaceID))
	if s == "" || s == "null" {
		r.Body = io.NopCloser(strings.NewReader(string(raw)))
		return "", false, nil
	}
	var ns string
	if s[0] == '"' {
		if err := json.Unmarshal(obj.NamespaceID, &ns); err != nil {
			r.Body = io.NopCloser(strings.NewReader(string(raw)))
			return "", false, nil
		}
	} else {
		ns = s
	}
	ns = strings.TrimSpace(ns)
	if ns == "" || ns == "0" {
		r.Body = io.NopCloser(strings.NewReader(string(raw)))
		return "", false, nil
	}
	r.Body = io.NopCloser(strings.NewReader(string(raw)))
	return ns, true, nil
}

// MountLicenseLeaseProbe — probe-обработчик POST <base>/license-lease/verify.
// Отвечает тем же middleware (ForceVerify): 200 {"ok":true} при валидном
// permit, 403 с reason при отказе, 503 без секрета.
func MountLicenseLeaseProbe(r chi.Router, pattern string, opts LeaseOptions, handle string) {
	r.Post(pattern, func(w http.ResponseWriter, req *http.Request) {
		forced := opts
		forced.Required = true
		if strings.TrimSpace(forced.Secret) == "" {
			writeLeaseError(w, "", http.StatusServiceUnavailable)
			return
		}
		h := RequireLicenseLease(forced, handle)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		h.ServeHTTP(w, req)
	})
}

var _ = rand.Read
