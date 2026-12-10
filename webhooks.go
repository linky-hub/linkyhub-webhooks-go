// Package webhooks verifies Linky Hub webhook deliveries (Standard Webhooks).
//
//	wh, err := webhooks.New(os.Getenv("LINKYHUB_WEBHOOK_SECRET"))
//	body, _ := io.ReadAll(r.Body)
//	var event webhooks.Event
//	if err := wh.Verify(body, r.Header, &event); err != nil {
//		http.Error(w, "bad signature", http.StatusBadRequest)
//		return
//	}
package webhooks

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Version of this package.
const Version = "0.1.0"

// Tolerance is how far webhook-timestamp may be from now.
const Tolerance = 5 * time.Minute

// ErrVerification is wrapped by every error that means "drop this delivery".
var ErrVerification = errors.New("webhooks: verification failed")

// Event is the delivery envelope.
type Event struct {
	ID             string          `json:"id"`
	Type           string          `json:"type"`
	Timestamp      int64           `json:"timestamp"` // epoch milliseconds
	InstanceID     string          `json:"instance_id"`
	Actor          json.RawMessage `json:"actor"`
	IdempotencyKey string          `json:"idempotency_key"`
	Data           json.RawMessage `json:"data"`
	Creator        *struct {
		ID string `json:"id"`
	} `json:"creator"`
}

// Webhook verifies deliveries signed with one secret.
type Webhook struct {
	key []byte
	now func() time.Time
}

// New takes the signing secret (whsec_...).
func New(secret string) (*Webhook, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil || len(key) == 0 {
		return nil, errors.New("webhooks: secret is not valid base64")
	}
	return &Webhook{key: key, now: time.Now}, nil
}

func fail(msg string) error { return errors.Join(ErrVerification, errors.New(msg)) }

// Verify checks the signature and timestamp of the raw body, then decodes it into v (if not nil).
func (wh *Webhook) Verify(payload []byte, header http.Header, v any) error {
	id, ts, sigs := header.Get("webhook-id"), header.Get("webhook-timestamp"), header.Get("webhook-signature")
	if id == "" || ts == "" || sigs == "" {
		return fail("missing webhook-id, webhook-timestamp or webhook-signature header")
	}
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return fail("invalid webhook-timestamp")
	}
	if math.Abs(float64(wh.now().Unix()-t)) > Tolerance.Seconds() {
		return fail("timestamp outside the 5-minute tolerance")
	}
	mac := hmac.New(sha256.New, wh.key)
	mac.Write([]byte(id + "." + ts + "."))
	mac.Write(payload)
	expected := []byte(base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	for _, sig := range strings.Split(sigs, " ") {
		version, value, ok := strings.Cut(sig, ",")
		if ok && version == "v1" && hmac.Equal([]byte(value), expected) {
			if v == nil {
				return nil
			}
			return json.Unmarshal(payload, v)
		}
	}
	return fail("no matching signature")
}
