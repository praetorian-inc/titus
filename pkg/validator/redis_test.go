package validator

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedisValidator_CanValidate(t *testing.T) {
	v := NewRedisValidator()
	assert.True(t, v.CanValidate("np.redis.1"))
	assert.True(t, v.CanValidate("np.redis.2"))
	assert.False(t, v.CanValidate("np.postgres.1"))
	assert.False(t, v.CanValidate(""))
}

func TestRedisValidator_Name(t *testing.T) {
	assert.Equal(t, "redis", NewRedisValidator().Name())
}

func TestRedisValidator_MissingCredentials(t *testing.T) {
	v := NewRedisValidator()
	for _, ng := range []map[string][]byte{
		nil,
		{"host": []byte("h")},
		{"password": []byte("p")},
	} {
		result, err := v.Validate(context.Background(), &types.Match{NamedGroups: ng})
		require.NoError(t, err)
		assert.Equal(t, types.StatusUndetermined, result.Status)
	}
}

func TestRedisValidator_SkipsLocalhost(t *testing.T) {
	v := NewRedisValidator()
	for _, host := range []string{"localhost", "127.0.0.1", "::1"} {
		result, err := v.Validate(context.Background(), &types.Match{
			NamedGroups: map[string][]byte{"password": []byte("secret"), "host": []byte(host)},
		})
		require.NoError(t, err)
		assert.Equal(t, types.StatusUndetermined, result.Status)
		assert.Contains(t, result.Message, "localhost")
	}
}

// fakeRedis accepts one connection, consumes all available input, and replies.
func fakeRedis(t *testing.T, reply string) (addr string, done func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 1024)
		_, _ = conn.Read(buf)
		_, _ = fmt.Fprintf(conn, "%s\r\n", reply)
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func testRedisValidator(t *testing.T, reply string) (*RedisValidator, string) {
	t.Helper()
	addr, done := fakeRedis(t, reply)
	t.Cleanup(done)
	v := NewRedisValidator()
	v.dial = func(_ context.Context, _, _ string, _ bool) (net.Conn, error) {
		return net.Dial("tcp", addr)
	}
	return v, addr
}

func TestRedisValidator_ValidCredentials(t *testing.T) {
	v, _ := testRedisValidator(t, "+OK")
	result, err := v.Validate(context.Background(), &types.Match{
		NamedGroups: map[string][]byte{"password": []byte("good"), "host": []byte("redis.example.com")},
		Snippet:     types.Snippet{Matching: []byte("redis://")},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusValid, result.Status)
}

func TestRedisValidator_InvalidCredentials(t *testing.T) {
	v, _ := testRedisValidator(t, "-ERR invalid password")
	result, err := v.Validate(context.Background(), &types.Match{
		NamedGroups: map[string][]byte{"password": []byte("bad"), "host": []byte("redis.example.com")},
		Snippet:     types.Snippet{Matching: []byte("redis://")},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusInvalid, result.Status)
}

func TestRedisValidator_ConnectionRefused(t *testing.T) {
	v := NewRedisValidator()
	v.dial = func(context.Context, string, string, bool) (net.Conn, error) {
		return nil, fmt.Errorf("connection refused")
	}
	result, err := v.Validate(context.Background(), &types.Match{
		NamedGroups: map[string][]byte{"password": []byte("x"), "host": []byte("192.0.2.1"), "port": []byte("1")},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
}

func TestRedisValidator_AUTH(t *testing.T) {
	for _, tc := range []struct {
		rule, prefix, after, user, password, addr, auth string
	}{
		{"np.redis.1", "REDISS://", "", "u%40", "a%20b+c", "cache.test:6379", "*3\r\n$4\r\nAUTH\r\n$2\r\nu@\r\n$5\r\na b+c\r\n"},
		{"np.redis.2", "redis.connection.SSLConnection(", ",port=10000,db=0)", "", "a+b", "cache.test:10000", "*2\r\n$4\r\nAUTH\r\n$3\r\na+b\r\n"},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			v := NewRedisValidator()
			v.dial = func(_ context.Context, _, addr string, secure bool) (net.Conn, error) {
				require.Equal(t, tc.addr, addr)
				require.True(t, secure)
				client, server := net.Pipe()
				go func() {
					defer func() { _ = server.Close() }()
					buf := make([]byte, len(tc.auth))
					_, err := io.ReadFull(server, buf)
					assert.NoError(t, err)
					assert.Equal(t, tc.auth, string(buf))
					_, _ = io.WriteString(server, "-WRONGPASS rejected "+tc.password+"\r\n")
				}()
				return client, nil
			}
			result, err := v.Validate(context.Background(), &types.Match{
				RuleID: tc.rule,
				NamedGroups: map[string][]byte{
					"username": []byte(tc.user), "password": []byte(tc.password), "host": []byte("cache.test"),
				},
				Snippet: types.Snippet{Matching: []byte(tc.prefix), After: []byte(tc.after)},
			})
			require.NoError(t, err)
			require.Equal(t, types.StatusInvalid, result.Status)
			require.NotContains(t, result.Message, tc.password)
		})
	}
}

func TestRedisValidator_BoundedReplyAndCacheIsolation(t *testing.T) {
	v, _ := testRedisValidator(t, "+OK")
	engine := NewEngine(1, v)
	hit := &types.Match{RuleID: "np.redis.1", NamedGroups: map[string][]byte{
		"host": []byte("first.test"), "password": []byte("shared"),
	}}
	first, err := engine.ValidateMatch(context.Background(), hit)
	require.NoError(t, err)
	require.Equal(t, types.StatusValid, first.Status)
	other, _ := testRedisValidator(t, strings.Repeat("x", 8192))
	v.dial = other.dial
	hit.NamedGroups["host"] = []byte("second.test")
	second, err := engine.ValidateMatch(context.Background(), hit)
	require.NoError(t, err)
	require.Equal(t, types.StatusUndetermined, second.Status)
}
