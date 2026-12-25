package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type fake func(*http.Request) string

func (f fake) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(f(r))), Request: r}, nil
}

func TestMinorUnits(t *testing.T) {
	for in, want := range map[string]int64{"1": 100, "12.5": 1250, "0.05": 5} {
		if got, err := minorUnits(in); err != nil || got != want {
			t.Errorf("%q = %d %v, want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0", "-1", "1.234", "1.", ".5", "1,00", "1e3"} {
		if _, err := minorUnits(in); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}

func TestConnectPayAndWebhooks(t *testing.T) {
	var sent string
	a := newApp()
	a.http = &http.Client{Transport: fake(func(r *http.Request) string {
		switch {
		case r.Method == "POST" && r.URL.Path == "/transfers":
			b, _ := io.ReadAll(r.Body)
			sent = string(b)
			return `{"data":{"id":"t1","unique_reference":"ref-1","status":"pending"}}`
		case strings.HasPrefix(r.URL.Path, "/payment-details/"):
			return `{"data":{"id":"d1","counterparty_id":"c1","currency":"GBP","payment_method":"bank-transfer"}}`
		}
		return `{"data":{"data":[]}}`
	})}
	h := a.routes()
	do := func(method, path, origin string, form url.Values, c *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if c != nil {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	const key, secret = "nv_live_sk_TESTKEY", "nv_wsk_TESTSECRET"
	w := do("POST", "/connect", "", url.Values{"key": {key}, "secret": {secret}}, nil)
	if w.Code != 303 || len(w.Result().Cookies()) != 1 {
		t.Fatalf("connect: %d %s", w.Code, w.Body)
	}
	cookie := w.Result().Cookies()[0]
	if !cookie.HttpOnly || strings.Contains(cookie.Value, "TESTKEY") {
		t.Fatal("the key is readable from the cookie")
	}

	pay := url.Values{"account": {"a1"}, "detail": {"d1"}, "amount": {"1.50"}, "reference": {"ref-1"}}
	if got := do("POST", "/pay", "https://evil.example", pay, cookie).Code; got != 403 {
		t.Fatalf("cross-site pay: %d", got)
	}
	body := do("POST", "/pay", "", pay, cookie).Body.String()
	if !strings.Contains(body, "Transfer ref-1 is pending") || !strings.Contains(sent, `"amount":150`) || strings.Contains(body, key) {
		t.Fatalf("pay sent %s", sent)
	}

	event := `{"event":"outflows.completed","data":{"id":"tx_signed"}}`
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(stamp + "." + event))
	for _, d := range []struct{ body, signature string }{
		{event, hex.EncodeToString(mac.Sum(nil))},
		{`{"event":"outflows.completed","data":{"id":"tx_forged"}}`, strings.Repeat("0", 64)},
	} {
		r := httptest.NewRequest("POST", "/webhooks", strings.NewReader(d.body))
		r.Header.Set("x-nuvion-event-timestamp", stamp)
		r.Header.Set("x-nuvion-event-signature", d.signature)
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	body = do("GET", "/", "", nil, cookie).Body.String()
	if !strings.Contains(body, "tx_signed") || strings.Contains(body, "tx_forged") {
		t.Fatal("only the signed event should show")
	}
}
