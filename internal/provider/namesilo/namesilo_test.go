package namesilo

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rebmit/ds-updater/internal/provider"
)

func newTestClient(t *testing.T, srv *httptest.Server, cfg Config) *Client {
	t.Helper()
	cfg.Type = "namesilo"
	cfg.BaseURL = srv.URL
	client, err := New("ns", cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	client.httpClient.Transport = srv.Client().Transport
	return client
}

func TestClientListAddDelete(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("secret-api-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotAddQuery, gotDelQuery map[string]string

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("key") != "secret-api-key" {
			t.Errorf("unexpected api key %q", q.Get("key"))
		}
		if q.Get("version") != "1" || q.Get("type") != "xml" {
			t.Errorf("unexpected version/type: %v", q)
		}
		op := strings.TrimPrefix(r.URL.Path, "/")

		switch op {
		case "dnsSecListRecords":
			_, _ = w.Write([]byte(`<namesilo><reply><code>300</code><detail>success</detail>
<ds_record><digest>abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789</digest><digest_type>2</digest_type><algorithm>13</algorithm><key_tag>12345</key_tag></ds_record>
</reply></namesilo>`))
		case "dnsSecAddRecord":
			gotAddQuery = map[string]string{
				"domain":     q.Get("domain"),
				"digest":     q.Get("digest"),
				"keyTag":     q.Get("keyTag"),
				"digestType": q.Get("digestType"),
				"alg":        q.Get("alg"),
			}
			_, _ = w.Write([]byte(`<namesilo><reply><code>300</code><detail>success</detail></reply></namesilo>`))
		case "dnsSecDeleteRecord":
			gotDelQuery = map[string]string{
				"domain":     q.Get("domain"),
				"digest":     q.Get("digest"),
				"keyTag":     q.Get("keyTag"),
				"digestType": q.Get("digestType"),
				"alg":        q.Get("alg"),
			}
			_, _ = w.Write([]byte(`<namesilo><reply><code>300</code><detail>success</detail></reply></namesilo>`))
		default:
			t.Errorf("unexpected operation %q", op)
			http.Error(w, "bad op", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, Config{APIKeyPath: keyFile})

	ctx := context.Background()
	list, err := client.ListDS(ctx, "example.com.")
	if err != nil {
		t.Fatalf("ListDS: %v", err)
	}
	if len(list) != 1 || list[0].KeyTag != 12345 || list[0].Algorithm != 13 || list[0].DigestType != 2 || list[0].Digest != "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789" {
		t.Fatalf("unexpected list result: %+v", list)
	}

	rec := provider.DSRecord{
		KeyTag:     54321,
		Algorithm:  13,
		DigestType: 2,
		Digest:     "deadbeef",
	}
	if err := client.AddDS(ctx, "EXAMPLE.COM.", rec); err != nil {
		t.Fatalf("AddDS: %v", err)
	}
	if gotAddQuery["domain"] != "example.com" || gotAddQuery["digest"] != "DEADBEEF" || gotAddQuery["keyTag"] != "54321" || gotAddQuery["digestType"] != "2" || gotAddQuery["alg"] != "13" {
		t.Fatalf("unexpected AddDS query: %+v", gotAddQuery)
	}

	if err := client.DeleteDS(ctx, "example.com", rec); err != nil {
		t.Fatalf("DeleteDS: %v", err)
	}
	if gotDelQuery["domain"] != "example.com" || gotDelQuery["digest"] != "DEADBEEF" || gotDelQuery["keyTag"] != "54321" {
		t.Fatalf("unexpected DeleteDS query: %+v", gotDelQuery)
	}
}

func TestListDSXMLVariantsAndErrors(t *testing.T) {
	t.Setenv("TEST_NS_KEY", "top-secret+key/123")

	t.Run("xml attributes format", func(t *testing.T) {
		sha256Hex := strings.Repeat("cd", 32)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`<namesilo><reply><code>300</code><detail>success</detail>
<ds_record digest="` + sha256Hex + `" digest_type="2" algorithm="13" key_tag="4242"/>
</reply></namesilo>`))
		}))
		defer srv.Close()

		client := newTestClient(t, srv, Config{APIKeyEnv: "TEST_NS_KEY"})
		list, err := client.ListDS(context.Background(), "example.com")
		if err != nil {
			t.Fatalf("ListDS: %v", err)
		}
		if len(list) != 1 || list[0].KeyTag != 4242 || list[0].Algorithm != 13 || list[0].DigestType != 2 || list[0].Digest != strings.ToUpper(sha256Hex) {
			t.Fatalf("unexpected list: %+v", list)
		}
	})

	t.Run("wrapped ds_records with alg tag and dedup", func(t *testing.T) {
		sha256Hex := strings.Repeat("ab", 32)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`<namesilo><reply><code>300</code><detail>success</detail>
<ds_record><digest>` + sha256Hex + `</digest><digest_type>2</digest_type><alg>13</alg><key_tag>2371</key_tag></ds_record>
<ds_records>
  <ds_record><digest>` + strings.ToUpper(sha256Hex) + `</digest><digest_type>2</digest_type><alg>13</alg><key_tag>2371</key_tag></ds_record>
</ds_records>
</reply></namesilo>`))
		}))
		defer srv.Close()

		client := newTestClient(t, srv, Config{APIKeyEnv: "TEST_NS_KEY"})
		list, err := client.ListDS(context.Background(), "example.com")
		if err != nil {
			t.Fatalf("ListDS: %v", err)
		}
		if len(list) != 1 || list[0].KeyTag != 2371 || list[0].Algorithm != 13 || list[0].Digest != strings.ToUpper(sha256Hex) {
			t.Fatalf("unexpected list: %+v", list)
		}
	})

	t.Run("missing key_tag rejected", func(t *testing.T) {
		sha256Hex := strings.Repeat("ab", 32)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`<namesilo><reply><code>300</code><detail>success</detail>
<ds_record><digest>` + sha256Hex + `</digest><digest_type>2</digest_type><algorithm>13</algorithm></ds_record>
</reply></namesilo>`))
		}))
		defer srv.Close()

		client := newTestClient(t, srv, Config{APIKeyEnv: "TEST_NS_KEY"})
		if _, err := client.ListDS(context.Background(), "example.com"); err == nil {
			t.Fatal("expected error for missing key_tag")
		}
	})

	t.Run("wrong digest length rejected", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`<namesilo><reply><code>300</code><detail>success</detail>
<ds_record><digest>abcdef0123456789</digest><digest_type>2</digest_type><algorithm>13</algorithm><key_tag>12345</key_tag></ds_record>
</reply></namesilo>`))
		}))
		defer srv.Close()

		client := newTestClient(t, srv, Config{APIKeyEnv: "TEST_NS_KEY"})
		if _, err := client.ListDS(context.Background(), "example.com"); err == nil {
			t.Fatal("expected error for wrong SHA-256 digest length")
		}
	})

	t.Run("empty list", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`<namesilo><reply><code>300</code><detail>success</detail></reply></namesilo>`))
		}))
		defer srv.Close()

		client := newTestClient(t, srv, Config{APIKeyEnv: "TEST_NS_KEY"})
		list, err := client.ListDS(context.Background(), "example.com")
		if err != nil || len(list) != 0 {
			t.Fatalf("expected empty list, got list=%+v err=%v", list, err)
		}
	})

	t.Run("malformed ds_record rejected", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`<namesilo><reply><code>300</code><detail>success</detail>
<ds_record><digest>not-hex!</digest><digest_type>2</digest_type><algorithm>13</algorithm><key_tag>12345</key_tag></ds_record>
</reply></namesilo>`))
		}))
		defer srv.Close()

		client := newTestClient(t, srv, Config{APIKeyEnv: "TEST_NS_KEY"})
		if _, err := client.ListDS(context.Background(), "example.com"); err == nil {
			t.Fatal("expected error for malformed digest")
		}
	})

	t.Run("non-200 HTTP status", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		client := newTestClient(t, srv, Config{APIKeyEnv: "TEST_NS_KEY"})
		if _, err := client.ListDS(context.Background(), "example.com"); err == nil {
			t.Fatal("expected error for HTTP 503")
		}
	})

	t.Run("redirect blocked without leaking secret", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://attacker.example/steal", http.StatusFound)
		}))
		defer srv.Close()

		client := newTestClient(t, srv, Config{APIKeyEnv: "TEST_NS_KEY"})
		_, err := client.ListDS(context.Background(), "example.com")
		if err == nil {
			t.Fatal("expected redirect error")
		}
		if strings.Contains(err.Error(), "top-secret") || strings.Contains(err.Error(), url.QueryEscape("top-secret+key/123")) {
			t.Fatalf("error leaked secret: %v", err)
		}
	})
}

func TestClientAPIError(t *testing.T) {
	t.Setenv("TEST_NS_KEY", "top-secret-key")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<namesilo><reply><code>110</code><detail>Invalid API Key</detail></reply></namesilo>`))
	}))
	defer srv.Close()

	client := newTestClient(t, srv, Config{APIKeyEnv: "TEST_NS_KEY"})
	_, err := client.ListDS(context.Background(), "example.com")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if strings.Contains(err.Error(), "top-secret-key") {
		t.Fatalf("error leaked secret: %v", err)
	}
}

func TestAPIKeyPathPermissions(t *testing.T) {
	dir := t.TempDir()
	worldReadable := filepath.Join(dir, "world")
	if err := os.WriteFile(worldReadable, []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(worldReadable, 0o644); err != nil {
		t.Fatal(err)
	}
	groupWritable := filepath.Join(dir, "group-rw")
	if err := os.WriteFile(groupWritable, []byte("secret\n"), 0o660); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(groupWritable, 0o660); err != nil {
		t.Fatal(err)
	}
	groupReadable := filepath.Join(dir, "group-r")
	if err := os.WriteFile(groupReadable, []byte("secret\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	oversized := filepath.Join(dir, "oversized")
	if err := os.WriteFile(oversized, []byte(strings.Repeat("a", 4097)), 0o600); err != nil {
		t.Fatal(err)
	}

	c1, err := New("ns", Config{Type: "namesilo", APIKeyPath: worldReadable})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := c1.loadAPIKey(); err == nil {
		t.Fatal("expected error for world-readable apiKeyPath")
	}

	cGW, err := New("ns", Config{Type: "namesilo", APIKeyPath: groupWritable})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := cGW.loadAPIKey(); err == nil {
		t.Fatal("expected error for group-writable 0660 apiKeyPath")
	}

	c2, err := New("ns", Config{Type: "namesilo", APIKeyPath: groupReadable})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if key, err := c2.loadAPIKey(); err != nil || key != "secret" {
		t.Fatalf("expected group-readable 0640 file to be accepted, got key=%q err=%v", key, err)
	}

	cBig, err := New("ns", Config{Type: "namesilo", APIKeyPath: oversized})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := cBig.loadAPIKey(); err == nil {
		t.Fatal("expected error for oversized apiKeyPath")
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New("ns", Config{Type: "namesilo"}); err == nil {
		t.Fatal("expected error when neither apiKeyPath nor apiKeyEnv is set")
	}
	if _, err := New("ns", Config{Type: "namesilo", APIKeyPath: "/a", APIKeyEnv: "B"}); err == nil {
		t.Fatal("expected error when both apiKeyPath and apiKeyEnv are set")
	}
	if _, err := New("ns", Config{Type: "namesilo", APIKeyEnv: "KEY", BaseURL: "http://example.com/api"}); err == nil {
		t.Fatal("expected error for non-HTTPS baseUrl")
	}
}

func TestRedactErrorEscapedSecret(t *testing.T) {
	secret := "a+b/c=d"
	err := errors.New("Get \"https://api.example/?key=" + url.QueryEscape(secret) + "\": dial failed")
	redacted := redactError(err, secret)
	if strings.Contains(redacted.Error(), secret) || strings.Contains(redacted.Error(), url.QueryEscape(secret)) {
		t.Fatalf("escaped secret was not redacted: %v", redacted)
	}
}
