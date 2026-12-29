package validator

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestS3Validator_Name(t *testing.T) {
	v := NewS3Validator()
	assert.Equal(t, "s3", v.Name())
}

func TestS3Validator_CanValidate(t *testing.T) {
	v := NewS3Validator()

	assert.True(t, v.CanValidate("np.s3.1"))
	assert.True(t, v.CanValidate("np.s3.2"))
	assert.False(t, v.CanValidate("np.aws.1"))
	assert.False(t, v.CanValidate(""))
}

func TestS3Validator_MissingBucketURL(t *testing.T) {
	v := NewS3Validator()

	result, err := v.Validate(context.Background(), &types.Match{
		RuleID:      "np.s3.1",
		NamedGroups: map[string][]byte{},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
	assert.Contains(t, result.Message, "no bucket URL")
}

func TestS3Validator_PublicBucket(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	v := NewS3ValidatorWithClient(srv.Client())
	result, err := v.Validate(context.Background(), &types.Match{
		RuleID: "np.s3.1",
		NamedGroups: map[string][]byte{
			"bucket_url": []byte(srv.Listener.Addr().String()),
		},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusValid, result.Status)
	assert.Equal(t, 1.0, result.Confidence)
	assert.Contains(t, result.Message, "publicly accessible")
}

func TestS3Validator_ForbiddenBucket(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	v := NewS3ValidatorWithClient(srv.Client())
	result, err := v.Validate(context.Background(), &types.Match{
		RuleID: "np.s3.1",
		NamedGroups: map[string][]byte{
			"bucket_url": []byte(srv.Listener.Addr().String()),
		},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusValid, result.Status)
	assert.Equal(t, 0.5, result.Confidence)
	assert.Contains(t, result.Message, "access is denied")
}

func TestS3Validator_NotFoundBucket(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	v := NewS3ValidatorWithClient(srv.Client())
	result, err := v.Validate(context.Background(), &types.Match{
		RuleID: "np.s3.2",
		NamedGroups: map[string][]byte{
			"bucket_url": []byte(srv.Listener.Addr().String()),
		},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusInvalid, result.Status)
	assert.Contains(t, result.Message, "does not exist")
}

func TestS3Validator_ConnectionError(t *testing.T) {
	v := NewS3Validator()

	result, err := v.Validate(context.Background(), &types.Match{
		RuleID: "np.s3.1",
		NamedGroups: map[string][]byte{
			"bucket_url": []byte("192.0.2.1:1"),
		},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
	assert.Contains(t, result.Message, "request failed")
}
