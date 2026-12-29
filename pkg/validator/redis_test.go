package validator

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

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
		Snippet:     types.Snippet{Matching: []byte("redis://x:good@redis.example.com:6379")},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusValid, result.Status)
}

func TestRedisValidator_InvalidCredentials(t *testing.T) {
	v, _ := testRedisValidator(t, "-ERR invalid password")
	result, err := v.Validate(context.Background(), &types.Match{
		NamedGroups: map[string][]byte{"password": []byte("bad"), "host": []byte("redis.example.com")},
		Snippet:     types.Snippet{Matching: []byte("redis://x:bad@redis.example.com:6379")},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusInvalid, result.Status)
}

func TestRedisValidator_ConnectionRefused(t *testing.T) {
	v := NewRedisValidator()
	v.timeout = 1 * time.Second
	result, err := v.Validate(context.Background(), &types.Match{
		NamedGroups: map[string][]byte{"password": []byte("x"), "host": []byte("192.0.2.1"), "port": []byte("1")},
		Snippet:     types.Snippet{Matching: []byte("redis://x@192.0.2.1:1")},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
}
