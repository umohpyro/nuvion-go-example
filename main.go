// Command nuvion-go-example is a small payout desk on the Nuvion sandbox, built with github.com/umohpyro/nuvion-go.
package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	nuvion "github.com/umohpyro/nuvion-go"
)

//go:embed page.html
var pageHTML string

var page = template.Must(template.New("page").Funcs(template.FuncMap{"money": money}).Parse(pageHTML))

const cookieName = "session"

// session is what the browser holds, sealed: the server stores no keys.
type session struct {
	Key    string `json:"k"`
	Secret string `json:"s"` // webhook signing secret, optional
}

type delivery struct {
	at     time.Time
	header http.Header
	body   []byte
}

type app struct {
	seal cipher.AEAD
	http *http.Client // nil outside tests

	mu    sync.Mutex
	inbox []delivery
}

type view struct {
	Connected  bool
	Secret     bool
	Error      string
	Notice     string
	Accounts   []nuvion.Account
	Recipients []nuvion.Counterparty
	Recipient  string
	Details    []nuvion.PaymentDetail
	Reference  string
	Transfers  []nuvion.Transfer
	Events     []seen
	HookURL    string
}

type seen struct {
	At, Name, ID string
}

func newApp() *app {
	// shortcut: the sealing key lives as long as the process, so a restart signs everyone out.
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		log.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		log.Fatal(err)
	}
	seal, err := cipher.NewGCM(block)
	if err != nil {
		log.Fatal(err)
	}
	return &app{seal: seal}
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.home)
	mux.HandleFunc("POST /connect", a.connect)
	mux.HandleFunc("POST /disconnect", a.disconnect)
	mux.HandleFunc("POST /recipient", a.recipient)
	mux.HandleFunc("POST /pay", a.pay)
	mux.HandleFunc("POST /webhooks", a.receive)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		// Forms only come from this site. Nuvion's webhook posts carry no cookie and are checked by signature.
		if r.Method == http.MethodPost && r.URL.Path != "/webhooks" && !sameOrigin(r) {
			http.Error(w, "cross-site request refused", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		mux.ServeHTTP(w, r)
	})
}

func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true // the SameSite=Strict cookie still applies
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host == r.Host
}

func (a *app) client(key string) (*nuvion.Client, error) {
	return nuvion.New(nuvion.Config{APIKey: key, Environment: nuvion.Sandbox, HTTPClient: a.http})
}

func (a *app) setSession(w http.ResponseWriter, r *http.Request, s session) {
	plain, _ := json.Marshal(s)
	nonce := make([]byte, a.seal.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		log.Fatal(err)
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: base64.RawURLEncoding.EncodeToString(a.seal.Seal(nonce, nonce, plain, nil)),
		Path: "/", MaxAge: 8 * 60 * 60, HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
	})
}

func (a *app) session(r *http.Request) (s session, ok bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return s, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	n := a.seal.NonceSize()
	if err != nil || len(raw) < n {
		return s, false
	}
	plain, err := a.seal.Open(nil, raw[:n], raw[n:], nil)
	if err != nil || json.Unmarshal(plain, &s) != nil {
		return s, false
	}
	return s, true
}

func (a *app) connect(w http.ResponseWriter, r *http.Request) {
	s := session{Key: strings.TrimSpace(r.FormValue("key")), Secret: strings.TrimSpace(r.FormValue("secret"))}
	n, err := a.client(s.Key)
	if err == nil {
		_, err = n.Accounts.List(r.Context(), nuvion.Params{"limit": 1})
	}
	if err != nil {
		render(w, view{Error: err.Error()})
		return
	}
	a.setSession(w, r, s)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *app) disconnect(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// signedIn runs next with a client for the visitor's key, or shows the connect form.
func (a *app) signedIn(w http.ResponseWriter, r *http.Request, next func(*nuvion.Client, session)) {
	s, ok := a.session(r)
	if !ok {
		render(w, view{})
		return
	}
	n, err := a.client(s.Key)
	if err != nil {
		render(w, view{Error: err.Error()})
		return
	}
	next(n, s)
}

func (a *app) home(w http.ResponseWriter, r *http.Request) {
	a.signedIn(w, r, func(n *nuvion.Client, s session) {
		a.dashboard(r.Context(), w, r, n, s, view{Recipient: r.URL.Query().Get("recipient")})
	})
}

func (a *app) dashboard(ctx context.Context, w http.ResponseWriter, r *http.Request, n *nuvion.Client, s session, v view) {
	v.Connected, v.Secret = true, s.Secret != ""
	v.HookURL = "https://" + r.Host + "/webhooks"
	fail := func(err error) {
		if v.Error == "" {
			v.Error = err.Error()
		}
	}
	if accounts, err := n.Accounts.List(ctx, nuvion.Params{"limit": 20}); err != nil {
		fail(err)
	} else {
		v.Accounts = accounts.Data
	}
	if parties, err := n.Counterparties.List(ctx, nuvion.Params{"limit": 50}); err != nil {
		fail(err)
	} else {
		v.Recipients = parties.Data
	}
	if v.Recipient != "" {
		if details, err := n.Counterparties.PaymentDetails(ctx, v.Recipient, nil); err != nil {
			fail(err)
		} else {
			v.Details = details.Data
		}
		// Made when the form is shown, so sending the same form twice cannot pay twice.
		v.Reference = "gopay-" + random()
	}
	if transfers, err := n.Transfers.List(ctx, nuvion.Params{"limit": 10}); err != nil {
		fail(err)
	} else {
		v.Transfers = transfers.Data
	}
	v.Events = a.events(s.Secret)
	render(w, v)
}

// recipient adds a test GBP bank recipient, for a sandbox that has none.
func (a *app) recipient(w http.ResponseWriter, r *http.Request) {
	a.signedIn(w, r, func(n *nuvion.Client, s session) {
		ctx := r.Context()
		party, err := n.Counterparties.Create(ctx, &nuvion.CounterpartyParams{
			Type: "individual", Nickname: "Jane Smith (test)",
			Profile: map[string]any{
				"first_name": "Jane", "last_name": "Smith", "relationship": "vendor", "email": "jane@example.com",
				"address": map[string]any{"line1": "1 Canada Square", "city": "London", "state_or_province": "London",
					"postal_code": "E14 5AB", "country": "GB"},
			},
		})
		if err == nil {
			_, err = n.PaymentDetails.Create(ctx, &nuvion.PaymentDetailParams{
				CounterpartyID: party.ID, PaymentMethod: "bank-transfer", Currency: "GBP", AccountHolderName: "Jane Smith",
				Country: "GB", SortCode: "200000", AccountNumber: "55779911", BankName: "Barclays",
			})
		}
		if err != nil {
			a.dashboard(ctx, w, r, n, s, view{Error: err.Error()})
			return
		}
		http.Redirect(w, r, "/?recipient="+url.QueryEscape(party.ID), http.StatusSeeOther)
	})
}

func (a *app) pay(w http.ResponseWriter, r *http.Request) {
	a.signedIn(w, r, func(n *nuvion.Client, s session) {
		ctx := r.Context()
		v := view{}
		t, err := send(ctx, n, r.FormValue("account"), r.FormValue("detail"), r.FormValue("amount"), r.FormValue("reference"))
		var unknown *nuvion.TransferOutcomeUnknownError
		switch {
		case errors.As(err, &unknown):
			v.Error = "Nuvion did not confirm the transfer " + unknown.UniqueReference + ". Check the list below before trying again."
		case err != nil:
			v.Error = err.Error()
		default:
			v.Notice = fmt.Sprintf("Transfer %s is %s. %s", t.UniqueReference, t.Status, t.StatusReason)
		}
		a.dashboard(ctx, w, r, n, s, v)
	})
}

func send(ctx context.Context, n *nuvion.Client, accountID, detailID, amount, reference string) (*nuvion.Transfer, error) {
	minor, err := minorUnits(amount)
	if err != nil {
		return nil, err
	}
	// The rail, currency and recipient come from Nuvion's record, not from the form.
	d, err := n.PaymentDetails.Get(ctx, detailID, nil)
	if err != nil {
		return nil, err
	}
	return n.Transfers.Send(ctx, &nuvion.TransferParams{
		AccountID: accountID, CounterpartyID: d.CounterpartyID, PaymentDetailID: d.ID, Amount: minor,
		Currency: d.Currency, PaymentType: d.PaymentMethod, Narration: "Go payout desk", UniqueReference: reference,
	})
}

// minorUnits turns "12.50" into 1250 without going through a float.
// shortcut: assumes two decimal places, read the currency's exponent before offering one that differs.
func minorUnits(s string) (int64, error) {
	bad := errors.New("enter an amount such as 10 or 12.50")
	whole, frac, dot := strings.Cut(strings.TrimSpace(s), ".")
	if whole == "" || len(whole) > 12 || (dot && frac == "") || len(frac) > 2 {
		return 0, bad
	}
	n, err := strconv.ParseUint(whole+(frac + "00")[:2], 10, 63)
	if err != nil || n == 0 {
		return 0, bad
	}
	return int64(n), nil
}

func money(minor int64) string {
	sign := ""
	if minor < 0 {
		sign, minor = "-", -minor
	}
	return fmt.Sprintf("%s%d.%02d", sign, minor/100, minor%100)
}

// receive keeps the latest deliveries as they came. They are verified when shown, with the viewer's own secret, so
// nobody sees another account's events.
// shortcut: 200 in memory shared by everyone, use a database for a real receiver.
func (a *app) receive(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil || r.Header.Get("x-nuvion-event-signature") == "" {
		http.Error(w, "not a Nuvion event", http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.inbox = append(a.inbox, delivery{at: time.Now(), header: r.Header.Clone(), body: body})
	if len(a.inbox) > 200 {
		a.inbox = a.inbox[1:]
	}
}

func (a *app) events(secret string) []seen {
	if secret == "" {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []seen
	for i := len(a.inbox) - 1; i >= 0 && len(out) < 20; i-- {
		d := a.inbox[i]
		// Checked against the time it arrived, so an old replay never shows.
		event, err := nuvion.VerifyWebhook(d.body, d.header, secret, nuvion.VerifyOptions{Now: d.at})
		if err != nil {
			continue
		}
		id, _ := event.Data["id"].(string)
		out = append(out, seen{At: d.at.UTC().Format("15:04:05 UTC"), Name: event.Event, ID: id})
	}
	return out
}

func random() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		log.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func render(w http.ResponseWriter, v view) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := page.Execute(w, v); err != nil {
		log.Println(err)
	}
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	server := &http.Server{
		Addr: ":" + port, Handler: newApp().routes(),
		ReadTimeout: 15 * time.Second, WriteTimeout: 2 * time.Minute, IdleTimeout: time.Minute,
	}
	log.Println("listening on http://localhost:" + port)
	log.Fatal(server.ListenAndServe())
}
