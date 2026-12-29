package validator

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/praetorian-inc/titus/pkg/matcher"
	"github.com/praetorian-inc/titus/pkg/rule"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/mongo"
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
	assert.Equal(t, "mongodb://"+url.UserPassword("admin", "s3cret").String()+"@cluster0.example.mongodb.net", uri)
}

func TestMongoDBValidator_ExtractURI_FullCapture(t *testing.T) {
	v := NewMongoDBValidator()
	raw := "mongodb+srv://" + url.UserPassword("user", "pass").String() + "@cluster0.mongodb.net/test"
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

func TestMongoDBValidator_MatchedURIs(t *testing.T) {
	for _, tc := range []struct{ file, ruleID, scheme, target string }{
		{"mongo", "np.mongodb.1", "mongodb+srv", "cluster.test/records?authSource=admin&replicaSet=myRepl"},
		{"mongo", "np.mongodb.1", "mongodb", "one.test:27017,two.test:27018/?replicaSet=myRepl"},
		{"mongo", "np.mongodb.1", "mongodb", "db.test:27017"},
		{"mongodb", "kingfisher.mongodb.3", "mongodb+srv", "cluster.test/test?retryWrites=true&w=majority"},
	} {
		t.Run(tc.target, func(t *testing.T) {
			rules, err := rule.NewLoader().LoadRulesFromFileMulti("../rule/rules/" + tc.file + ".yml")
			require.NoError(t, err)
			var selected []*types.Rule
			for _, r := range rules {
				if r.ID == tc.ruleID {
					selected = append(selected, r)
				}
			}
			require.Len(t, selected, 1)
			m, err := matcher.New(matcher.Config{Rules: selected, ContextLines: 2})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, m.Close()) })
			uri := tc.scheme + "://" + url.UserPassword("admin", "D1fficultP@ssw0rd").String() + "@" + tc.target
			hits, err := m.Match([]byte(`uri: "` + uri + `"`))
			require.NoError(t, err)
			require.Len(t, hits, 1)
			got := NewMongoDBValidator().extractURI(hits[0])
			require.Equal(t, uri, got)
			require.True(t, safeMongoURI(got))
		})
	}
}

func TestMongoDBValidator_RejectsUnsafeURIs(t *testing.T) {
	credentials := url.UserPassword("test", "password").String() + "@"
	for _, target := range []string{
		"db.test,localhost:27017", "db.test,[::1]:27017", "%2Ftmp%2Fdb.sock",
		"db.test/?tlsCAFile=/tmp/ca", "db.test/?tlsInsecure=true",
		"db.test/?authMechanism=MONGODB-AWS", "db.test/?tls=false",
	} {
		require.False(t, safeMongoURI("mongodb+srv://"+credentials+target), target)
	}
	require.False(t, safeMongoURI("mongodb://db.test/"))
}

func TestMongoDBValidator_ClassifiesErrorsWithoutEchoingCredentials(t *testing.T) {
	v := NewMongoDBValidator()
	for _, tc := range []struct {
		err  error
		want types.ValidationStatus
	}{
		{mongo.CommandError{Code: 18, Message: "sensitive"}, types.StatusInvalid},
		{errors.New("auth error: sensitive"), types.StatusUndetermined},
		{errors.New("connection failed: sensitive"), types.StatusUndetermined},
	} {
		result, err := v.analyzeError(tc.err)
		require.NoError(t, err)
		require.Equal(t, tc.want, result.Status)
		require.False(t, strings.Contains(result.Message, "sensitive"))
	}
}
