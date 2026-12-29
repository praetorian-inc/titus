package validator

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/praetorian-inc/titus/pkg/types"
)

var redisDebugPort = regexp.MustCompile(`(?i)^,\s*port\s*=\s*(\d{1,5})\b`)

// RedisValidator validates Redis connection credentials by sending an AUTH
// command over the RESP wire protocol. No external Redis client is needed.
type RedisValidator struct {
	timeout time.Duration
	dial    func(ctx context.Context, network, addr string, useTLS bool) (net.Conn, error) // overridden in tests
}

func NewRedisValidator() *RedisValidator {
	return &RedisValidator{timeout: 5 * time.Second}
}

func (v *RedisValidator) Name() string { return "redis" }

func (v *RedisValidator) CanValidate(ruleID string) bool {
	return ruleID == "np.redis.1" || ruleID == "np.redis.2"
}

func (v *RedisValidator) Validate(ctx context.Context, match *types.Match) (*types.ValidationResult, error) {
	password, host, port, useTLS, err := v.extractCredentials(match)
	if err != nil {
		return types.NewValidationResult(types.StatusUndetermined, 0, fmt.Sprintf("cannot validate: %v", err)), nil
	}

	if isLocalhost(host) {
		return types.NewValidationResult(types.StatusUndetermined, 0, "skipping localhost address — cannot validate"), nil
	}

	addr := net.JoinHostPort(host, port)
	username := v.extractUsername(match)
	if match.RuleID == "np.redis.1" {
		username, err = url.PathUnescape(username)
		if err != nil {
			return types.NewValidationResult(types.StatusUndetermined, 0, "invalid Redis username encoding"), nil
		}
		password, err = url.PathUnescape(password)
		if err != nil {
			return types.NewValidationResult(types.StatusUndetermined, 0, "invalid Redis password encoding"), nil
		}
	}

	reply, err := v.authRedis(ctx, addr, username, password, useTLS)
	if err != nil {
		return types.NewValidationResult(types.StatusUndetermined, 0.5, "Redis connection or protocol error"), nil
	}

	if reply == "+OK" {
		return types.NewValidationResult(types.StatusValid, 1.0, fmt.Sprintf("valid Redis credentials at %s", addr)), nil
	}
	if strings.HasPrefix(reply, "-WRONGPASS ") || strings.HasPrefix(reply, "-ERR invalid password") {
		return types.NewValidationResult(types.StatusInvalid, 1.0, "Redis credentials rejected"), nil
	}
	return types.NewValidationResult(types.StatusUndetermined, 0.5, "unexpected Redis AUTH response"), nil
}

func (v *RedisValidator) extractCredentials(match *types.Match) (password, host, port string, useTLS bool, err error) {
	if match.NamedGroups == nil {
		return "", "", "", false, fmt.Errorf("no named capture groups")
	}
	pw, ok := match.NamedGroups["password"]
	if !ok || len(pw) == 0 {
		return "", "", "", false, fmt.Errorf("password not found")
	}
	h, ok := match.NamedGroups["host"]
	if !ok || len(h) == 0 {
		return "", "", "", false, fmt.Errorf("host not found")
	}
	port = "6379"
	if p, ok := match.NamedGroups["port"]; ok && len(p) > 0 {
		port = string(p)
	} else if match.RuleID == "np.redis.2" {
		// The Python rule ends at the hostname, just before the port.
		if p := redisDebugPort.FindSubmatch(match.Snippet.After); p != nil {
			port = string(p[1])
		}
	}
	snippet := strings.ToLower(string(match.Snippet.Matching))
	useTLS = strings.HasPrefix(snippet, "rediss://") || strings.Contains(snippet, "redis.connection.sslconnection(")
	return string(pw), string(h), port, useTLS, nil
}

func (v *RedisValidator) extractUsername(match *types.Match) string {
	if u, ok := match.NamedGroups["username"]; ok && len(u) > 0 {
		return string(u)
	}
	return ""
}

// authRedis opens a TCP (or TLS) connection and sends a RESP AUTH command.
func (v *RedisValidator) authRedis(ctx context.Context, addr, username, password string, useTLS bool) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	var conn net.Conn
	var err error
	if v.dial != nil {
		conn, err = v.dial(ctx, "tcp", addr, useTLS)
	} else {
		dialer := databaseDialer(v.timeout)
		if useTLS {
			conn, err = (&tls.Dialer{NetDialer: dialer}).DialContext(ctx, "tcp", addr)
		} else {
			conn, err = dialer.DialContext(ctx, "tcp", addr)
		}
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	// Build AUTH command in RESP format.
	var cmd string
	if username != "" {
		cmd = fmt.Sprintf("*3\r\n$4\r\nAUTH\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n", len(username), username, len(password), password)
	} else {
		cmd = fmt.Sprintf("*2\r\n$4\r\nAUTH\r\n$%d\r\n%s\r\n", len(password), password)
	}
	if _, err := conn.Write([]byte(cmd)); err != nil {
		return "", fmt.Errorf("write AUTH: %w", err)
	}

	line, err := bufio.NewReader(conn).ReadSlice('\n')
	if err != nil {
		return "", fmt.Errorf("read reply: %w", err)
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}
