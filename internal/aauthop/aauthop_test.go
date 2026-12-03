package aauthop

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"testing"
	"time"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/aauth-dev/aauth-go/agentprovider"
)

func fakeToken(exp time.Time) string {
	payload, _ := json.Marshal(map[string]any{"sub": "aauth:hermes@ap.example", "exp": exp.Unix()})
	return "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

func testAgent(t *testing.T, now *time.Time) (*Agent, *int) {
	t.Helper()
	durable, _ := aauth.GenerateKey(aauth.AlgEd25519)
	a, err := New("https://ap.example", durable, []string{"https://notes.example/mcp"})
	if err != nil {
		t.Fatal(err)
	}
	fetches := 0
	a.Now = func() time.Time { return *now }
	a.refresh = func(context.Context) (*agentprovider.TokenResponse, error) {
		fetches++
		// expires_in deliberately wrong: the exp claim wins
		return &agentprovider.TokenResponse{AgentToken: fakeToken(now.Add(time.Hour)) + fmt.Sprint(fetches), ExpiresIn: 999999}, nil
	}
	return a, &fetches
}

func TestTokenCacheUsesExpOnTheWallClock(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	a, fetches := testAgent(t, &now)
	first, _ := a.Token(context.Background())
	again, _ := a.Token(context.Background())
	if first != again || *fetches != 1 {
		t.Fatalf("cached token not reused (fetches %d)", *fetches)
	}
	now = now.Add(time.Hour - RefreshMargin + time.Second) // e.g. the laptop slept
	third, _ := a.Token(context.Background())
	if third == first || *fetches != 2 {
		t.Fatalf("token not refreshed near expiry (fetches %d)", *fetches)
	}
	a.Invalidate()
	_, _ = a.Token(context.Background())
	if *fetches != 3 {
		t.Fatal("Invalidate did not force a refresh")
	}
}

func TestSignRequestOnlyForItsServers(t *testing.T) {
	now := time.Now()
	a, _ := testAgent(t, &now)
	for _, u := range []string{"https://evil.example/mcp", "http://notes.example/mcp",
		"https://notes.example/admin", "https://notes.example:8443/mcp"} {
		if _, err := a.SignRequest(context.Background(), "POST", u, nil, []byte("{}")); err != ErrNotAllowed {
			t.Errorf("%s: err %v, want ErrNotAllowed", u, err)
		}
	}
	h, err := a.SignRequest(context.Background(), "POST", "https://notes.example/mcp/x",
		map[string]string{"Content-Type": "application/json", "Signature": "forged"}, []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range OwnHeaders {
		if h[k] == "" || h[k] == "forged" {
			t.Errorf("header %s = %q", k, h[k])
		}
	}
}

func TestChallengeDecisions(t *testing.T) {
	now := time.Now()
	a, fetches := testAgent(t, &now)
	url := "https://notes.example/mcp"
	cases := []struct {
		headers map[string]string
		action  string
	}{
		{map[string]string{"AAuth-Requirement": "requirement=agent-token"}, "retry"},
		{map[string]string{"Signature-Error": "error=expired_jwt"}, "retry"},
		{map[string]string{"Signature-Error": "error=clock_skew"}, "retry"},
		{map[string]string{"Signature-Error": `error=invalid_input, required_input=("mcp-session-id")`}, "retry"},
		{map[string]string{"Signature-Error": "error=invalid_signature"}, "fail"},
		{map[string]string{"AAuth-Requirement": `requirement=auth-token; resource-token="r.t.x"`}, "fail"},
		{map[string]string{}, "fail"},
	}
	for _, c := range cases {
		if got, reason := a.Challenge(url, 401, c.headers); got != c.action {
			t.Errorf("%v: %s (%s), want %s", c.headers, got, reason, c.action)
		}
	}
	if got := a.extraFor(mustURL(url)); len(got) != 1 || got[0] != "mcp-session-id" {
		t.Errorf("invalid_input did not add the component: %v", got)
	}
	_, _ = a.Token(context.Background())
	a.Challenge(url, 401, map[string]string{"Signature-Error": "error=revoked_jwt"})
	_, _ = a.Token(context.Background())
	if *fetches != 2 {
		t.Errorf("revoked_jwt did not drop the token (fetches %d)", *fetches)
	}
	if got, _ := a.Challenge("https://evil.example/", 401, nil); got != "fail" {
		t.Error("challenge for a foreign server was answered")
	}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}
