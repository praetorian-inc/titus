package validator

import (
	"bytes"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
)

// uniqueEndpoint returns the sole distinct URL in the snippet, or "" if there
// is no safe choice. A URL can straddle the boundary of the matched credential.
func uniqueEndpoint(snippet types.Snippet, pattern *regexp.Regexp) string {
	text := slices.Concat(snippet.Before, snippet.Matching, snippet.After)
	var endpoint []byte
	for {
		loc := pattern.FindIndex(text)
		if loc == nil {
			return string(endpoint)
		}
		next := text[loc[0]:loc[1]]
		if endpoint != nil && !bytes.Equal(endpoint, next) {
			return ""
		}
		endpoint = next
		text = text[loc[1]:]
	}
}

// A 3xx is not a verdict on the credential. Never forward a service's API-key
// header to the redirect target, even when the caller's client follows redirects.
func endpointClient(c *http.Client) *http.Client {
	client := &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if c != nil {
		client.Transport, client.Timeout, client.Jar = c.Transport, c.Timeout, c.Jar
	}
	return client
}
