package validator

import (
	"context"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMongoDBValidator_CanValidate(t *testing.T) {
	v := NewMongoDBValidator()
	assert.True(t, v.CanValidate("np.mongodb.1"))
	assert.True(t, v.CanValidate("kingfisher.mongodb.3"))
	assert.False(t, v.CanValidate("kingfisher.mongodb.1"))
	assert.False(t, v.CanValidate("kingfisher.mongodb.2"))
	assert.False(t, v.CanValidate("kingfisher.mongodb.4"))
	assert.False(t, v.CanValidate("np.redis.1"))
	assert.False(t, v.CanValidate(""))
}

func TestMongoDBValidator_Name(t *testing.T) {
	assert.Equal(t, "mongodb", NewMongoDBValidator().Name())
}

func TestMongoDBValidator_ExtractURI_NamedGroups(t *testing.T) {
	v := NewMongoDBValidator()
	uri := v.extractURI(&types.Match{
		NamedGroups: map[string][]byte{
			"username": []byte("admin"),
			"password": []byte("s3cret"),
			"host":     []byte("cluster0.example.mongodb.net"),
		},
	})
	assert.Equal(t, "mongodb://admin:s3cret@cluster0.example.mongodb.net/", uri)
}

func TestMongoDBValidator_ExtractURI_FullCapture(t *testing.T) {
	v := NewMongoDBValidator()
	raw := "mongodb+srv://user:pass@cluster0.mongodb.net/test"
	uri := v.extractURI(&types.Match{
		Groups: [][]byte{[]byte(raw)},
	})
	assert.Equal(t, raw, uri)
}

func TestMongoDBValidator_ExtractURI_PreservesCapturedValues(t *testing.T) {
	v := NewMongoDBValidator()
	uri := v.extractURI(&types.Match{
		NamedGroups: map[string][]byte{
			"username": []byte("admin"),
			"password": []byte("D1fficultP%40ssw0rd"),
			"host":     []byte("cluster0.mongodb.net"),
		},
	})
	assert.Contains(t, uri, "D1fficultP%40ssw0rd")
}

func TestMongoDBValidator_ExtractURI_MissingFields(t *testing.T) {
	v := NewMongoDBValidator()
	for _, ng := range []map[string][]byte{
		nil,
		{"username": []byte("u"), "host": []byte("h")},
		{"password": []byte("p"), "host": []byte("h")},
		{"username": []byte("u"), "password": []byte("p")},
	} {
		assert.Empty(t, v.extractURI(&types.Match{NamedGroups: ng}))
	}
}

func TestMongoDBValidator_SkipsLocalhost(t *testing.T) {
	v := NewMongoDBValidator()
	for _, host := range []string{"localhost", "127.0.0.1"} {
		result, err := v.Validate(context.Background(), &types.Match{
			NamedGroups: map[string][]byte{
				"username": []byte("u"), "password": []byte("p"), "host": []byte(host),
			},
		})
		require.NoError(t, err)
		assert.Equal(t, types.StatusUndetermined, result.Status)
		assert.Contains(t, result.Message, "localhost")
	}
}

func TestMongoDBValidator_NoURI(t *testing.T) {
	v := NewMongoDBValidator()
	result, err := v.Validate(context.Background(), &types.Match{})
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
	assert.Contains(t, result.Message, "no connection string")
}

func TestMongoDBValidator_ConnectionError(t *testing.T) {
	v := NewMongoDBValidator()
	result, err := v.Validate(context.Background(), &types.Match{
		NamedGroups: map[string][]byte{
			"username": []byte("user"),
			"password": []byte("pass"),
			"host":     []byte("nonexistent.example.com"),
		},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
}

func TestMongoDBValidator_HostFromURI(t *testing.T) {
	v := NewMongoDBValidator()
	tests := []struct {
		uri  string
		want string
	}{
		{"mongodb://user:pass@db.example.com:27017/test", "db.example.com"},
		{"mongodb+srv://user:pass@cluster0.mongodb.net/", "cluster0.mongodb.net"},
		{"mongodb://user:pass@host1.com:27017,host2.com:27017/", "host1.com"},
		{"mongodb://user:pass@single/", "single"},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, v.hostFromURI(tt.uri), tt.uri)
	}
}
