package sfv

import "testing"

func TestParseChallenges(t *testing.T) {
	d, err := ParseDictionary(`error=invalid_input, required_input=("mcp-session-id" "@query")`)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := d.Get("error")
	if e.(Item).Value != Token("invalid_input") {
		t.Fatalf("error = %v", e)
	}
	r, _ := d.Get("required_input")
	if got := Strings(r); len(got) != 2 || got[0] != "mcp-session-id" || got[1] != "@query" {
		t.Fatalf("required_input = %v", got)
	}

	d, err = ParseDictionary(`requirement=auth-token; resource-token="a.b.c";n=5, flag`)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := d.Get("requirement")
	it := req.(Item)
	if it.Value != Token("auth-token") {
		t.Fatal(it.Value)
	}
	if v, _ := it.Params.Get("resource-token"); v != "a.b.c" {
		t.Fatal(v)
	}
	if v, _ := it.Params.Get("n"); v != int64(5) {
		t.Fatal(v)
	}
	if f, _ := d.Get("flag"); f.(Item).Value != true {
		t.Fatal("bare key is not true")
	}
}

func TestParseErrors(t *testing.T) {
	for _, bad := range []string{`a=`, `a="x`, `A=1`, `a=(1`, `a=1,`, `a=1 b=2`, `a=:not base64!:`} {
		if _, err := ParseDictionary(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestString(t *testing.T) {
	if s, _ := String(`a"b\c`); s != `"a\"b\\c"` {
		t.Fatal(s)
	}
	if _, err := String("tab\there"); err == nil {
		t.Fatal("accepted a control character")
	}
	d, _ := ParseDictionary(`k=` + MustString(`a"b\c`))
	if v, _ := d.Get("k"); v.(Item).Value != `a"b\c` {
		t.Fatal("string round trip")
	}
}
