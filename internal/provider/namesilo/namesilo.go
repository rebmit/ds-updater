// Package namesilo implements the NameSilo registrar API v1 provider for
// managing DNSSEC DS records.
package namesilo

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/rebmit/ds-updater/internal/provider"
)

const (
	// DefaultBaseURL is the production NameSilo API v1 base URL.
	DefaultBaseURL = "https://www.namesilo.com/api"
	// DefaultTimeout is the default HTTP request timeout for NameSilo API calls.
	DefaultTimeout = 30 * time.Second
)

func init() {
	provider.Register("namesilo", func(name string, raw json.RawMessage) (provider.Provider, error) {
		var cfg Config
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("namesilo %q: decode config: %w", name, err)
		}
		var trailing any
		if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("namesilo %q: unexpected trailing data in config", name)
		}
		return New(name, cfg)
	})
}

// Config configures a NameSilo provider instance.
type Config struct {
	Type       string `json:"type"`
	APIKeyPath string `json:"apiKeyPath,omitempty"`
	APIKeyEnv  string `json:"apiKeyEnv,omitempty"`
	BaseURL    string `json:"baseUrl,omitempty"`
	Timeout    string `json:"timeout,omitempty"`
}

// Client implements provider.Provider against the NameSilo API v1.
type Client struct {
	name       string
	apiKeyPath string
	apiKeyEnv  string
	baseURL    string
	httpClient *http.Client
}

// New validates cfg and returns a NameSilo provider client.
func New(name string, cfg Config) (*Client, error) {
	if (cfg.APIKeyPath == "") == (cfg.APIKeyEnv == "") {
		return nil, fmt.Errorf("namesilo %q: exactly one of apiKeyPath or apiKeyEnv must be set", name)
	}
	baseURL := strings.TrimRight(cfg.BaseURL, "/")
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	parsedURL, err := url.Parse(baseURL)
	if err != nil || parsedURL.Scheme != "https" || parsedURL.Host == "" {
		return nil, fmt.Errorf("namesilo %q: invalid baseUrl %q (must use https://)", name, baseURL)
	}

	timeout := DefaultTimeout
	if cfg.Timeout != "" {
		d, err := time.ParseDuration(cfg.Timeout)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("namesilo %q: invalid timeout %q", name, cfg.Timeout)
		}
		timeout = d
	}

	return &Client{
		name:       name,
		apiKeyPath: cfg.APIKeyPath,
		apiKeyEnv:  cfg.APIKeyEnv,
		baseURL:    baseURL,
		httpClient: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("HTTP redirects are not allowed")
			},
		},
	}, nil
}

// Name returns the configured provider instance name.
func (c *Client) Name() string {
	return c.name
}

func (c *Client) loadAPIKey() (string, error) {
	if c.apiKeyPath != "" {
		f, err := os.Open(c.apiKeyPath)
		if err != nil {
			return "", fmt.Errorf("namesilo %q: open apiKeyPath: %w", c.name, err)
		}
		defer f.Close()

		info, err := f.Stat()
		if err != nil {
			return "", fmt.Errorf("namesilo %q: stat apiKeyPath: %w", c.name, err)
		}
		if info.Mode().Perm()&0o027 != 0 {
			return "", fmt.Errorf("namesilo %q: apiKeyPath has overly permissive mode %04o (must not be group-writable or world-accessible)", c.name, info.Mode().Perm())
		}
		data, err := io.ReadAll(io.LimitReader(f, 4097))
		if err != nil {
			return "", fmt.Errorf("namesilo %q: read apiKeyPath: %w", c.name, err)
		}
		if len(data) > 4096 {
			return "", fmt.Errorf("namesilo %q: apiKeyPath exceeds maximum allowed size", c.name)
		}
		key := strings.TrimSpace(string(data))
		if key == "" {
			return "", fmt.Errorf("namesilo %q: apiKeyPath is empty", c.name)
		}
		return key, nil
	}
	key := strings.TrimSpace(os.Getenv(c.apiKeyEnv))
	if key == "" {
		return "", fmt.Errorf("namesilo %q: environment variable %q is empty or unset", c.name, c.apiKeyEnv)
	}
	return key, nil
}

type apiResponse struct {
	XMLName xml.Name `xml:"namesilo"`
	Reply   apiReply `xml:"reply"`
}

type apiReply struct {
	Code           int           `xml:"code"`
	Detail         string        `xml:"detail"`
	DSRecords      []xmlDSRecord `xml:"ds_record"`
	WrappedRecords []xmlDSRecord `xml:"ds_records>ds_record"`
}

type xmlDSRecord struct {
	// Child elements
	Digest      string  `xml:"digest"`
	DigestType  uint8   `xml:"digest_type"`
	DigestTypeC uint8   `xml:"digestType"`
	Algorithm   uint8   `xml:"algorithm"`
	Alg         uint8   `xml:"alg"`
	KeyTag      *uint16 `xml:"key_tag"`
	KeyTagC     *uint16 `xml:"keyTag"`

	// XML attributes (NameSilo API v1 returns attributes on <ds_record .../>)
	AttrDigest      string  `xml:"digest,attr"`
	AttrDigestType  uint8   `xml:"digest_type,attr"`
	AttrDigestTypeC uint8   `xml:"digestType,attr"`
	AttrAlgorithm   uint8   `xml:"algorithm,attr"`
	AttrAlg         uint8   `xml:"alg,attr"`
	AttrKeyTag      *uint16 `xml:"key_tag,attr"`
	AttrKeyTagC     *uint16 `xml:"keyTag,attr"`
}

func (r xmlDSRecord) fields() (keyTag *uint16, alg uint8, digestType uint8, digest string) {
	for _, kt := range []*uint16{r.KeyTag, r.KeyTagC, r.AttrKeyTag, r.AttrKeyTagC} {
		if kt != nil {
			keyTag = kt
			break
		}
	}
	for _, a := range []uint8{r.Algorithm, r.Alg, r.AttrAlgorithm, r.AttrAlg} {
		if a != 0 {
			alg = a
			break
		}
	}
	for _, dt := range []uint8{r.DigestType, r.DigestTypeC, r.AttrDigestType, r.AttrDigestTypeC} {
		if dt != 0 {
			digestType = dt
			break
		}
	}
	for _, d := range []string{r.Digest, r.AttrDigest} {
		if s := strings.ToUpper(strings.TrimSpace(d)); s != "" {
			digest = s
			break
		}
	}
	return keyTag, alg, digestType, digest
}

// ListDS returns all DS records registered at NameSilo for domain.
func (c *Client) ListDS(ctx context.Context, domain string) ([]provider.DSRecord, error) {
	reply, err := c.call(ctx, "dnsSecListRecords", normalizeDomain(domain), nil)
	if err != nil {
		return nil, err
	}
	raw := make([]xmlDSRecord, 0, len(reply.DSRecords)+len(reply.WrappedRecords))
	raw = append(raw, reply.DSRecords...)
	raw = append(raw, reply.WrappedRecords...)

	seen := make(map[provider.DSKey]struct{}, len(raw))
	out := make([]provider.DSRecord, 0, len(raw))
	for i, r := range raw {
		keyTag, alg, digestType, digest := r.fields()
		if keyTag == nil || alg == 0 || digestType == 0 || digest == "" {
			return nil, fmt.Errorf("namesilo dnsSecListRecords(%s): malformed ds_record[%d] (keyTagPresent=%t alg=%d digestType=%d digestLen=%d)", normalizeDomain(domain), i, keyTag != nil, alg, digestType, len(digest))
		}
		decoded, err := hex.DecodeString(digest)
		if err != nil {
			return nil, fmt.Errorf("namesilo dnsSecListRecords(%s): malformed ds_record[%d] digest: %w", normalizeDomain(domain), i, err)
		}
		if expectedLen := expectedDigestLen(digestType); expectedLen > 0 && len(decoded) != expectedLen {
			return nil, fmt.Errorf("namesilo dnsSecListRecords(%s): malformed ds_record[%d] digest length %d for digestType %d (want %d)", normalizeDomain(domain), i, len(decoded), digestType, expectedLen)
		}
		rec := provider.DSRecord{
			KeyTag:     *keyTag,
			Algorithm:  alg,
			DigestType: digestType,
			Digest:     digest,
		}
		if _, dup := seen[rec.Key()]; dup {
			continue
		}
		seen[rec.Key()] = struct{}{}
		out = append(out, rec)
	}
	return out, nil
}

func expectedDigestLen(digestType uint8) int {
	switch digestType {
	case 1: // SHA-1
		return 20
	case 2: // SHA-256
		return 32
	case 4: // SHA-384
		return 48
	default:
		return 0
	}
}

// AddDS submits a new DS record to NameSilo for domain.
func (c *Client) AddDS(ctx context.Context, domain string, record provider.DSRecord) error {
	r := record.Normalized()
	params := url.Values{}
	params.Set("digest", r.Digest)
	params.Set("keyTag", strconv.FormatUint(uint64(r.KeyTag), 10))
	params.Set("digestType", strconv.FormatUint(uint64(r.DigestType), 10))
	params.Set("alg", strconv.FormatUint(uint64(r.Algorithm), 10))
	_, err := c.call(ctx, "dnsSecAddRecord", normalizeDomain(domain), params)
	return err
}

// DeleteDS deletes an existing DS record from NameSilo for domain.
func (c *Client) DeleteDS(ctx context.Context, domain string, record provider.DSRecord) error {
	r := record.Normalized()
	params := url.Values{}
	params.Set("digest", r.Digest)
	params.Set("keyTag", strconv.FormatUint(uint64(r.KeyTag), 10))
	params.Set("digestType", strconv.FormatUint(uint64(r.DigestType), 10))
	params.Set("alg", strconv.FormatUint(uint64(r.Algorithm), 10))
	_, err := c.call(ctx, "dnsSecDeleteRecord", normalizeDomain(domain), params)
	return err
}

func (c *Client) call(ctx context.Context, op, domain string, extra url.Values) (*apiReply, error) {
	apiKey, err := c.loadAPIKey()
	if err != nil {
		return nil, err
	}

	q := url.Values{}
	q.Set("version", "1")
	q.Set("type", "xml")
	q.Set("key", apiKey)
	q.Set("domain", domain)
	for k, vals := range extra {
		for _, v := range vals {
			q.Add(k, v)
		}
	}

	endpoint := fmt.Sprintf("%s/%s?%s", c.baseURL, op, q.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("namesilo %s(%s): build request: %w", op, domain, redactError(err, apiKey))
	}
	req.Header.Set("User-Agent", "ds-updater/0.1")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("namesilo %s(%s): http request: %w", op, domain, redactError(err, apiKey))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("namesilo %s(%s): read body: %w", op, domain, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("namesilo %s(%s): unexpected HTTP status %d", op, domain, resp.StatusCode)
	}

	var parsed apiResponse
	if err := xml.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("namesilo %s(%s): decode XML: %w", op, domain, err)
	}
	if parsed.Reply.Code != 300 {
		return nil, fmt.Errorf("namesilo %s(%s): API error code %d: %s", op, domain, parsed.Reply.Code, strings.TrimSpace(parsed.Reply.Detail))
	}
	return &parsed.Reply, nil
}

func normalizeDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

func redactError(err error, secret string) error {
	if err == nil || secret == "" {
		return err
	}
	msg := err.Error()
	replaced := false
	for _, variant := range []string{secret, url.QueryEscape(secret), url.PathEscape(secret)} {
		if variant != "" && strings.Contains(msg, variant) {
			msg = strings.ReplaceAll(msg, variant, "[REDACTED]")
			replaced = true
		}
	}
	if !replaced {
		return err
	}
	return errors.New(msg)
}
