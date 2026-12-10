package webhooks

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"
)

type vectors struct {
	Secret string `json:"secret"`
	Cases  []struct {
		Name, ID, Timestamp, Body, Signature string
		Now                                  int64
		Valid                                bool
	} `json:"cases"`
}

func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/webhook-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs vectors
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}
	for _, c := range vs.Cases {
		t.Run(c.Name, func(t *testing.T) {
			wh, err := New(vs.Secret)
			if err != nil {
				t.Fatal(err)
			}
			wh.now = func() time.Time { return time.Unix(c.Now, 0) }
			h := http.Header{}
			h.Set("Webhook-Id", c.ID)
			h.Set("Webhook-Timestamp", c.Timestamp)
			if c.Signature != "" {
				h.Set("Webhook-Signature", c.Signature)
			}
			var ev Event
			err = wh.Verify([]byte(c.Body), h, &ev)
			if c.Valid {
				if err != nil || ev.Type != "order.paid" || ev.Creator.ID != "user_1" {
					t.Fatalf("want valid, got %v %+v", err, ev)
				}
			} else if !errors.Is(err, ErrVerification) {
				t.Fatalf("want ErrVerification, got %v", err)
			}
		})
	}
}

func TestBadSecret(t *testing.T) {
	if _, err := New("whsec_not base64!"); err == nil {
		t.Fatal("want error")
	}
}
