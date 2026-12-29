package validator

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// MongoDBValidator validates MongoDB connection strings by attempting a Ping.
type MongoDBValidator struct {
	timeout time.Duration
	dialer  options.ContextDialer
}

func NewMongoDBValidator() *MongoDBValidator {
	const timeout = 5 * time.Second
	return &MongoDBValidator{timeout: timeout, dialer: databaseDialer(timeout)}
}

func (v *MongoDBValidator) Name() string { return "mongodb" }

func (v *MongoDBValidator) CanValidate(ruleID string) bool {
	switch ruleID {
	case "np.mongodb.1", "kingfisher.mongodb.3":
		return true
	}
	return false
}

func (v *MongoDBValidator) Validate(ctx context.Context, match *types.Match) (*types.ValidationResult, error) {
	uri := v.extractURI(match)
	if uri == "" {
		return types.NewValidationResult(types.StatusUndetermined, 0, "cannot validate: no connection string found"), nil
	}

	if !safeMongoURI(uri) {
		return types.NewValidationResult(types.StatusUndetermined, 0, "unsupported MongoDB options, credentials or localhost target"), nil
	}

	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()

	opts := options.Client().ApplyURI(uri).SetTimeout(v.timeout).SetDialer(v.dialer).
		SetConnectTimeout(v.timeout).SetServerSelectionTimeout(v.timeout).SetDisableOCSPEndpointCheck(true)
	if opts.Validate() != nil || opts.Auth == nil || opts.Auth.Username == "" || opts.Auth.Password == "" {
		return types.NewValidationResult(types.StatusUndetermined, 0, "invalid MongoDB connection string"), nil
	}
	client, err := mongo.Connect(opts)
	if err != nil {
		return types.NewValidationResult(types.StatusUndetermined, 0, "cannot initialize MongoDB client"), nil
	}
	defer func() { _ = client.Disconnect(ctx) }()

	if err := client.Ping(ctx, nil); err != nil {
		return v.analyzeError(err)
	}
	return types.NewValidationResult(types.StatusValid, 1.0, "valid MongoDB credentials"), nil
}

func (v *MongoDBValidator) extractURI(match *types.Match) string {
	// Neither rule captures the entire URI. np.mongodb.1 consumes the
	// delimiter after the first host, while Kingfisher stops before options.
	raw := string(match.Snippet.Matching)
	var uri, tail string
	if len(match.Groups) > 0 && (strings.HasPrefix(string(match.Groups[0]), "mongodb://") ||
		strings.HasPrefix(string(match.Groups[0]), "mongodb+srv://")) {
		uri = string(match.Groups[0])
	} else {
		user, pass, host := match.NamedGroups["username"], match.NamedGroups["password"], match.NamedGroups["host"]
		if len(user) == 0 || len(pass) == 0 || len(host) == 0 {
			return ""
		}
		scheme := "mongodb://"
		if strings.HasPrefix(raw, "mongodb+srv://") {
			scheme = "mongodb+srv://"
		}
		// Captures are already percent-encoded.
		uri = scheme + string(user) + ":" + string(pass) + "@" + string(host)
		if raw == "" {
			return uri
		}
		var ok bool
		tail, ok = strings.CutPrefix(raw, uri)
		if !ok {
			return ""
		}
	}
	tail += string(match.Snippet.After)
	if tail == "" || !strings.ContainsRune("/?,", rune(tail[0])) {
		return uri
	}
	if end := strings.IndexAny(tail, " \t\r\n\"'`<>)}]"); end >= 0 {
		tail = tail[:end]
	}
	return uri + tail
}

// ApplyURI can read certificate files and configure external authentication
// providers. Only pass options needed for a password-based connection.
func safeMongoURI(uri string) bool {
	scheme, rest, ok := strings.Cut(uri, "://")
	if !ok || (scheme != "mongodb" && scheme != "mongodb+srv") {
		return false
	}
	path, query, _ := strings.Cut(rest, "?")
	authority, _, _ := strings.Cut(path, "/")
	userinfo, hosts, ok := strings.Cut(authority, "@")
	if !ok || !strings.Contains(userinfo, ":") || strings.ContainsAny(hosts, "%@") {
		return false
	}
	for seed := range strings.SplitSeq(hosts, ",") {
		u, err := url.Parse("//" + seed)
		if err != nil || u.Hostname() == "" || isLocalhost(strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")) {
			return false
		}
	}
	opts, err := url.ParseQuery(query)
	if err != nil {
		return false
	}
	for key, values := range opts {
		switch strings.ToLower(key) {
		case "authsource", "replicaset", "retrywrites", "retryreads", "w", "wtimeoutms", "readpreference", "appname", "directconnection":
		case "tls", "ssl":
			if len(values) != 1 || (values[0] != "true" && (values[0] != "false" || scheme == "mongodb+srv")) {
				return false
			}
		case "authmechanism":
			if len(values) != 1 || (values[0] != "SCRAM-SHA-1" && values[0] != "SCRAM-SHA-256") {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (v *MongoDBValidator) analyzeError(err error) (*types.ValidationResult, error) {
	// Only an explicit AuthenticationFailed response is a rejection. Never
	// return driver diagnostics: they may contain credentials or server text.
	var serverErr mongo.ServerError
	if (errors.As(err, &serverErr) && serverErr.HasErrorCode(18)) || strings.Contains(err.Error(), "(AuthenticationFailed)") {
		return types.NewValidationResult(types.StatusInvalid, 1.0, "MongoDB credentials rejected"), nil
	}
	return types.NewValidationResult(types.StatusUndetermined, 0.5, "MongoDB connection failed"), nil
}
