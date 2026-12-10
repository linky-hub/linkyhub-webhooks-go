# Linky Hub webhooks for Go

Verify [Linky Hub](https://linkyhub.net) webhook deliveries. Linky Hub signs with [Standard Webhooks](https://www.standardwebhooks.com): this package checks the `webhook-signature` (HMAC-SHA256), rejects timestamps more than 5 minutes off, and accepts either signature while a secret is being rotated. Standard library only.

```bash
go get github.com/linky-hub/linkyhub-webhooks-go
```

```go
import webhooks "github.com/linky-hub/linkyhub-webhooks-go"

wh, err := webhooks.New(os.Getenv("LINKYHUB_WEBHOOK_SECRET")) // whsec_...
if err != nil {
	log.Fatal(err)
}

http.HandleFunc("/webhooks/linkyhub", func(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)) // the raw body, not re-encoded JSON
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	var event webhooks.Event
	if err := wh.Verify(body, r.Header, &event); err != nil {
		http.Error(w, "invalid signature", http.StatusBadRequest)
		return
	}
	// Deliveries can repeat: skip an event.ID you have already handled.
	switch event.Type {
	case "order.paid":
		var data struct{ OrderID string `json:"orderId"` }
		json.Unmarshal(event.Data, &data)
		go fulfil(data.OrderID, event.Creator.ID)
	}
	w.WriteHeader(http.StatusOK)
})
```

`Verify` returns an error wrapping `webhooks.ErrVerification` for any delivery to drop. The envelope is `{id, type, timestamp, instance_id, actor, idempotency_key, data, creator: {id}}`; `Creator` is nil for `webhook.test`. See [Webhooks](https://linkyhub.net/docs/webhooks).

To call the API, use the SDK: [`linkyhub-go`](https://github.com/linky-hub/linkyhub-go).

## Tests

`testdata/webhook-vectors.json` holds test vectors shared by the Python, Go, PHP and Ruby packages. `go test ./...`

## License

MIT
