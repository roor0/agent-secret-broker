package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestListKeysSkipsSopsMetadata(t *testing.T) {
	in := []byte(`
cloudflare:
    account_id: ENC[AES256_GCM,data:x,type:str]
    tokens:
        - ENC[AES256_GCM,data:y,type:str]
span: ENC[AES256_GCM,data:z,type:str]
sops:
    age:
        - recipient: age1abc
`)
	got, err := listKeys(in)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"cloudflare.account_id", "cloudflare.tokens.0", "span"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestLookupLeafRefusesGroups(t *testing.T) {
	var doc any
	json.Unmarshal([]byte(`{"cloudflare":{"a":"1","b":"2"},"list":["x"],"n":42}`), &doc)
	if v, err := lookupLeaf(doc, ".cloudflare.a"); err != nil || v != "1" {
		t.Fatalf("leaf: %q %v", v, err)
	}
	if v, _ := lookupLeaf(doc, "list.0"); v != "x" {
		t.Fatalf("list index: %q", v)
	}
	if v, _ := lookupLeaf(doc, "n"); v != "42" {
		t.Fatalf("number: %q", v)
	}
	_, err := lookupLeaf(doc, "cloudflare")
	if err == nil || !strings.Contains(err.Error(), "cloudflare.a, cloudflare.b") {
		t.Fatalf("group should be refused with children listed, got %v", err)
	}
	if _, err := lookupLeaf(doc, "nope"); err == nil {
		t.Fatal("missing key should error")
	}
}

func TestRedactorAcrossWrites(t *testing.T) {
	var out bytes.Buffer
	r := newRedactor(&out, map[string]string{"cf.token": "SECRETVALUE123", "short": "ab"})
	for _, chunk := range []string{"token=SECR", "ETVAL", "UE123 done\n", "ab stays\n", "trailing SEC"} {
		r.Write([]byte(chunk))
	}
	if !strings.HasSuffix(out.String(), "trailing ") {
		t.Fatalf("only the possible secret prefix should be held back: %q", out.String())
	}
	r.Flush()
	want := "token=***cf.token*** done\nab stays\ntrailing SEC"
	if out.String() != want {
		t.Fatalf("got %q want %q", out.String(), want)
	}
}

func TestRedactorDoesNotDelayUnrelatedOutput(t *testing.T) {
	var out bytes.Buffer
	r := newRedactor(&out, map[string]string{"k": "SECRETVALUE"})
	r.Write([]byte("hello world\n"))
	if out.String() != "hello world\n" {
		t.Fatalf("unrelated output was held: %q", out.String())
	}
}

func TestRepoSlug(t *testing.T) {
	for in, want := range map[string]string{
		"git@github.com:example/infra.git":  "example/infra",
		"https://github.com/example/tools":  "example/tools",
		"https://github.com/owner/repo.git": "owner/repo",
	} {
		if got := repoSlug(in); got != want {
			t.Errorf("%s: got %q want %q", in, got, want)
		}
	}
}

func TestRedactorOverlappingSecrets(t *testing.T) {
	values := map[string]string{"short": "tok-", "long": "tok-SUPER", "overlap": "PERSONAL", "repeat": "aaaa"}
	for in, want := range map[string]string{
		"x tok-SUPER y":    "x ***long*** y",
		"x tok-other y":    "x ***short***other y",
		"x tok-SUPERSONAL": "x ***long***",
		"aaaaaa b":         "***repeat*** b",
		"tok-SUPE":         "***short***SUPE",
		"tok-tok-":         "***short******short***",
	} {
		for size := 1; size <= len(in); size++ {
			var out bytes.Buffer
			r := newRedactor(&out, values)
			for i := 0; i < len(in); i += size {
				r.Write([]byte(in[i:min(i+size, len(in))]))
			}
			r.Flush()
			if out.String() != want {
				t.Errorf("%q in chunks of %d: got %q want %q", in, size, out.String(), want)
			}
		}
	}
}

func TestGetRefusesUnknownMode(t *testing.T) {
	d := &daemon{}
	for _, mode := range []string{"", "other"} {
		if resp := d.get(peer{}, Request{Keys: []string{"k"}, Mode: mode}); !strings.Contains(resp.Error, "unknown mode") {
			t.Errorf("mode %q: got %+v", mode, resp)
		}
	}
}

func TestLoadStateMigratesExposures(t *testing.T) {
	root := t.TempDir()
	os.Mkdir(filepath.Join(root, "state"), 0o700)
	os.WriteFile(filepath.Join(root, "state", "exposures.json"), []byte(`{"v#k":{"vault":"v","key":"k","mac":"m","requests":["r-1"]}}`), 0o600)
	d := &daemon{root: root, exposed: map[string]*exposure{}}
	if err := d.loadState(); err != nil {
		t.Fatal(err)
	}
	if len(d.exposed) != 1 || d.exposed[exposureID("v", "k", "m")] == nil {
		t.Fatalf("got %v", d.exposed)
	}
}

func testDaemon(t *testing.T) *daemon {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"state", "log"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	sops := filepath.Join(root, "sops")
	if err := os.WriteFile(sops, []byte("#!/bin/sh\nfor f; do :; done\nexec /bin/cat \"$f\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return &daemon{root: root, cfg: daemonConfig{Sops: sops, RequestIdleHours: 1}, requests: map[string]*openRequest{}, exposed: map[string]*exposure{}}
}

func TestExposureLifecycle(t *testing.T) {
	d := testDaemon(t)
	if err := d.loadState(); err != nil {
		t.Fatal(err)
	}
	old, rotated := `{"k":"value-one"}`, `{"k":"value-two"}`
	read := func(doc, mode string) {
		t.Helper()
		if r := d.get(peer{}, Request{Vault: "v", Ciphertext: doc, Keys: []string{"k"}, Mode: mode, Reason: "testing exposure"}); !r.OK {
			t.Fatal(r.Error)
		}
	}
	check := func(vault, doc string, exposed, stale int) {
		t.Helper()
		r := d.checkExposed(peer{}, Request{Vault: vault, Ciphertext: doc})
		if !r.OK || len(r.Exposed) != exposed || len(r.NotCurrent) != stale {
			t.Fatalf("got %+v, want %d exposed and %d stale", r, exposed, stale)
		}
	}
	read(old, "exec")
	check("v", old, 0, 0)
	read(old, "print")
	check("v", old, 1, 0)
	check("elsewhere", old, 1, 0)
	check("v", rotated, 0, 1)
	check("elsewhere", rotated, 0, 0)
	check("v", `{"other":"x"}`, 0, 1)
	d.exposed = map[string]*exposure{}
	if err := d.loadState(); err != nil {
		t.Fatal(err)
	}
	check("v", old, 1, 0)
	read(rotated, "print")
	check("v", old, 1, 0)
	check("v", rotated, 1, 0)
}

func TestLoadStateSetsAsideCorruptExposures(t *testing.T) {
	for _, body := range []string{"", "{broken"} {
		d := testDaemon(t)
		f := filepath.Join(d.root, "state", "exposures.json")
		os.WriteFile(f, []byte(body), 0o600)
		if err := d.loadState(); err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		if saved, _ := filepath.Glob(f + ".corrupt-*"); len(saved) != 1 {
			t.Errorf("%q: the bad file should be kept, got %v", body, saved)
		}
	}
}
