package atlas

import (
	"context"
	"crypto/md5" // #nosec G501 -- MD5 is required by HTTP Digest authentication (RFC 7616); not used as a cryptographic primitive.
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const BaseURL = "https://cloud.mongodb.com"

var defaultHTTPClient = &http.Client{Timeout: 30 * time.Second}

// API is the MongoDB Atlas API operation subset used by scorers and validators.
type API interface {
	ListOrgs(ctx context.Context) ([]OrgMembership, error)
	ListProjects(ctx context.Context) ([]ProjectMembership, error)
}

// OrgMembership describes a single organization the key can access.
type OrgMembership struct {
	OrgID string
	Roles []string // e.g. "ORG_OWNER", "ORG_MEMBER", "ORG_READ_ONLY"
}

// ProjectMembership describes a single project (group) the key can access.
type ProjectMembership struct {
	GroupID string
	Name    string
	Roles   []string // e.g. "GROUP_OWNER", "GROUP_READ_ONLY", "GROUP_DATA_ACCESS_READ_ONLY"
}

// ClientFactory creates an Atlas API client. Inject a fake in tests.
type ClientFactory func(ctx context.Context, authType string, credentials map[string]string) (API, error)

// DefaultClientFactory creates a Client with the default HTTP client.
func DefaultClientFactory(_ context.Context, authType string, creds map[string]string) (API, error) {
	switch authType {
	case "digest":
		pub, ok1 := creds["publicKey"]
		priv, ok2 := creds["privateKey"]
		if !ok1 || !ok2 || pub == "" || priv == "" {
			return nil, fmt.Errorf("atlas digest: missing publicKey or privateKey")
		}
		return NewDigestClient(pub, priv, nil), nil
	case "bearer":
		tok, ok := creds["token"]
		if !ok || tok == "" {
			return nil, fmt.Errorf("atlas bearer: missing token")
		}
		return NewBearerClient(tok, nil), nil
	default:
		return nil, fmt.Errorf("atlas: unknown authType %q", authType)
	}
}

// Client implements API over HTTP with digest or bearer authentication.
type Client struct {
	httpClient *http.Client
	authType   string
	publicKey  string // digest only
	privateKey string // digest only
	token      string // bearer only
}

// NewDigestClient creates a client that authenticates with an Atlas API key pair.
func NewDigestClient(publicKey, privateKey string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = defaultHTTPClient
	}
	return &Client{
		httpClient: httpClient,
		authType:   "digest",
		publicKey:  publicKey,
		privateKey: privateKey,
	}
}

// NewBearerClient creates a client that authenticates with a service account token.
func NewBearerClient(token string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = defaultHTTPClient
	}
	return &Client{
		httpClient: httpClient,
		authType:   "bearer",
		token:      token,
	}
}

func (c *Client) get(ctx context.Context, path string, dest interface{}) error {
	url := BaseURL + path
	switch c.authType {
	case "bearer":
		return c.bearerGet(ctx, url, dest)
	case "digest":
		return c.digestGet(ctx, url, dest)
	default:
		return fmt.Errorf("atlas: unknown authType %q", c.authType)
	}
}

func (c *Client) bearerGet(ctx context.Context, url string, dest interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/vnd.atlas.2023-02-01+json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("atlas: HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(dest)
}

func (c *Client) digestGet(ctx context.Context, url string, dest interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.atlas.2023-02-01+json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("atlas digest: expected 401 on first request, got %d", resp.StatusCode)
	}

	wwwAuth := resp.Header.Get("WWW-Authenticate")
	authHeader, err := BuildDigestAuthHeader(c.publicKey, c.privateKey, http.MethodGet, url, wwwAuth)
	if err != nil {
		return fmt.Errorf("atlas digest: %w", err)
	}

	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req2.Header.Set("Authorization", authHeader)
	req2.Header.Set("Accept", "application/vnd.atlas.2023-02-01+json")
	resp2, err := c.httpClient.Do(req2)
	if err != nil {
		return err
	}
	defer resp2.Body.Close()
	if resp2.StatusCode < 200 || resp2.StatusCode >= 300 {
		return fmt.Errorf("atlas: HTTP %d", resp2.StatusCode)
	}
	return json.NewDecoder(resp2.Body).Decode(dest)
}

// BuildDigestAuthHeader constructs a Digest Authorization header value.
// Implements RFC 7616 MD5 variant (Atlas uses MD5).
func BuildDigestAuthHeader(username, password, method, uri, wwwAuthenticate string) (string, error) {
	params := parseDigestChallenge(wwwAuthenticate)
	realm, ok1 := params["realm"]
	nonce, ok2 := params["nonce"]
	if !ok1 || !ok2 {
		return "", fmt.Errorf("missing realm or nonce in WWW-Authenticate")
	}

	qop := params["qop"]
	opaque := params["opaque"]

	digestURI := uri
	if idx := strings.Index(uri, "://"); idx >= 0 {
		rest := uri[idx+3:]
		if slash := strings.Index(rest, "/"); slash >= 0 {
			digestURI = rest[slash:]
		}
	}

	ha1 := md5hex(username + ":" + realm + ":" + password) // #nosec G401
	ha2 := md5hex(method + ":" + digestURI)                // #nosec G401

	var response, nc, cnonce string
	if qop == "auth" {
		nc = "00000001"
		cnonce = hex.EncodeToString([]byte("titusscorer"))                                     // deterministic; fine for one-shot use
		response = md5hex(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2) // #nosec G401
	} else {
		response = md5hex(ha1 + ":" + nonce + ":" + ha2) // #nosec G401
	}

	var sb strings.Builder
	sb.WriteString(`Digest username="`)
	sb.WriteString(username)
	sb.WriteString(`", realm="`)
	sb.WriteString(realm)
	sb.WriteString(`", nonce="`)
	sb.WriteString(nonce)
	sb.WriteString(`", uri="`)
	sb.WriteString(digestURI)
	sb.WriteString(`", response="`)
	sb.WriteString(response)
	sb.WriteString(`"`)
	if qop == "auth" {
		sb.WriteString(`, qop=auth, nc=`)
		sb.WriteString(nc)
		sb.WriteString(`, cnonce="`)
		sb.WriteString(cnonce)
		sb.WriteString(`"`)
	}
	if opaque != "" {
		sb.WriteString(`, opaque="`)
		sb.WriteString(opaque)
		sb.WriteString(`"`)
	}
	return sb.String(), nil
}

func md5hex(s string) string {
	h := md5.Sum([]byte(s)) // #nosec G401
	return hex.EncodeToString(h[:])
}

func parseDigestChallenge(header string) map[string]string {
	result := make(map[string]string)
	body := header
	if len(header) > 7 && strings.EqualFold(header[:7], "Digest ") {
		body = header[7:]
	}
	for _, part := range strings.Split(body, ",") {
		part = strings.TrimSpace(part)
		eq := strings.IndexByte(part, '=')
		if eq < 0 {
			continue
		}
		k := strings.TrimSpace(part[:eq])
		v := strings.TrimSpace(part[eq+1:])
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		result[k] = v
	}
	return result
}

type orgsResponse struct {
	Results []struct {
		ID    string `json:"id"`
		Roles []struct {
			RoleName string `json:"roleName"`
		} `json:"roles"`
	} `json:"results"`
}

type groupsResponse struct {
	Results []struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		Roles []struct {
			RoleName string `json:"roleName"`
		} `json:"roles"`
	} `json:"results"`
}

func (c *Client) ListOrgs(ctx context.Context) ([]OrgMembership, error) {
	var raw orgsResponse
	if err := c.get(ctx, "/api/atlas/v2/orgs", &raw); err != nil {
		return nil, err
	}
	out := make([]OrgMembership, 0, len(raw.Results))
	for _, r := range raw.Results {
		roles := make([]string, 0, len(r.Roles))
		for _, ro := range r.Roles {
			roles = append(roles, ro.RoleName)
		}
		out = append(out, OrgMembership{OrgID: r.ID, Roles: roles})
	}
	return out, nil
}

func (c *Client) ListProjects(ctx context.Context) ([]ProjectMembership, error) {
	var raw groupsResponse
	if err := c.get(ctx, "/api/atlas/v2/groups", &raw); err != nil {
		return nil, err
	}
	out := make([]ProjectMembership, 0, len(raw.Results))
	for _, r := range raw.Results {
		roles := make([]string, 0, len(r.Roles))
		for _, ro := range r.Roles {
			roles = append(roles, ro.RoleName)
		}
		out = append(out, ProjectMembership{GroupID: r.ID, Name: r.Name, Roles: roles})
	}
	return out, nil
}
