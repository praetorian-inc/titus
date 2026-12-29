package validator

import (
	"context"
	"fmt"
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
}

func NewMongoDBValidator() *MongoDBValidator {
	return &MongoDBValidator{timeout: 5 * time.Second}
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

	host := v.hostFromURI(uri)
	if isLocalhost(host) {
		return types.NewValidationResult(types.StatusUndetermined, 0, "skipping localhost address — cannot validate"), nil
	}

	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()

	client, err := mongo.Connect(options.Client().ApplyURI(uri).SetTimeout(v.timeout))
	if err != nil {
		return types.NewValidationResult(types.StatusUndetermined, 0, fmt.Sprintf("cannot validate: %v", err)), nil
	}
	defer func() { _ = client.Disconnect(ctx) }()

	if err := client.Ping(ctx, nil); err != nil {
		return v.analyzeError(err)
	}
	return types.NewValidationResult(types.StatusValid, 1.0, fmt.Sprintf("valid MongoDB credentials at %s", host)), nil
}

func (v *MongoDBValidator) extractURI(match *types.Match) string {
	// kingfisher.mongodb.3 captures the full URI as group 0.
	if len(match.Groups) > 0 {
		uri := string(match.Groups[0])
		if strings.HasPrefix(uri, "mongodb://") || strings.HasPrefix(uri, "mongodb+srv://") {
			return uri
		}
	}
	// np.mongodb.1 uses named groups.
	if match.NamedGroups != nil {
		pw, hasPW := match.NamedGroups["password"]
		user, hasUser := match.NamedGroups["username"]
		host, hasHost := match.NamedGroups["host"]
		if hasPW && hasUser && hasHost && len(pw) > 0 && len(user) > 0 && len(host) > 0 {
			return fmt.Sprintf("mongodb://%s:%s@%s/",
				url.PathEscape(string(user)),
				url.PathEscape(string(pw)),
				string(host),
			)
		}
	}
	return ""
}

func (v *MongoDBValidator) hostFromURI(uri string) string {
	// Strip scheme and credentials to find the host.
	after, ok := strings.CutPrefix(uri, "mongodb+srv://")
	if !ok {
		after, _ = strings.CutPrefix(uri, "mongodb://")
	}
	if i := strings.Index(after, "@"); i >= 0 {
		after = after[i+1:]
	}
	if i := strings.IndexAny(after, "/?"); i >= 0 {
		after = after[:i]
	}
	// Take the first host from a replica set list.
	if i := strings.Index(after, ","); i >= 0 {
		after = after[:i]
	}
	if h, _, ok := strings.Cut(after, ":"); ok {
		return h
	}
	return after
}

func (v *MongoDBValidator) analyzeError(err error) (*types.ValidationResult, error) {
	msg := err.Error()
	if strings.Contains(msg, "authentication failed") || strings.Contains(msg, "Authentication failed") || strings.Contains(msg, "auth error") {
		return types.NewValidationResult(types.StatusInvalid, 1.0, fmt.Sprintf("credentials rejected: %v", err)), nil
	}
	return types.NewValidationResult(types.StatusUndetermined, 0.5, fmt.Sprintf("connection failed: %v", err)), nil
}
