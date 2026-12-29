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

func testBucketServer(t *testing.T, status int) (*httptest.Server, *http.Client) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodHead, r.Method)
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv, srv.Client()
}

func TestBucketValidator_Identity(t *testing.T) {
	s3 := NewS3Validator()
	gcs := NewGCSValidator()

	assert.Equal(t, "s3", s3.Name())
	assert.Equal(t, "gcs", gcs.Name())

	assert.True(t, s3.CanValidate("np.s3.1"))
	assert.True(t, s3.CanValidate("np.s3.2"))
	assert.False(t, s3.CanValidate("np.gcs.1"))

	assert.True(t, gcs.CanValidate("np.gcs.1"))
	assert.True(t, gcs.CanValidate("np.gcs.2"))
	assert.False(t, gcs.CanValidate("np.s3.1"))
}

func TestBucketValidator_MissingURL(t *testing.T) {
	for _, v := range []*BucketValidator{NewS3Validator(), NewGCSValidator()} {
		result, err := v.Validate(context.Background(), &types.Match{})
		require.NoError(t, err)
		assert.Equal(t, types.StatusUndetermined, result.Status)
	}
}

func TestBucketValidator_PublicBucket(t *testing.T) {
	srv, client := testBucketServer(t, http.StatusOK)
	v := NewBucketValidatorWithClient("s3", []string{"np.s3.1"}, "S3", srv.Listener.Addr().String(), client)

	result, err := v.Validate(context.Background(), &types.Match{
		RuleID:      "np.s3.1",
		NamedGroups: map[string][]byte{"bucket_url": []byte(srv.Listener.Addr().String() + "/my-bucket")},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusValid, result.Status)
	assert.Contains(t, result.Message, "publicly accessible")
}

func TestBucketValidator_NotFound(t *testing.T) {
	srv, client := testBucketServer(t, http.StatusNotFound)
	v := NewBucketValidatorWithClient("s3", []string{"np.s3.2"}, "S3", srv.Listener.Addr().String(), client)

	result, err := v.Validate(context.Background(), &types.Match{
		RuleID:      "np.s3.2",
		NamedGroups: map[string][]byte{"bucket_url": []byte(srv.Listener.Addr().String() + "/gone-bucket")},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusInvalid, result.Status)
}

func TestBucketValidator_ForbiddenIsUndetermined(t *testing.T) {
	srv, client := testBucketServer(t, http.StatusForbidden)
	v := NewBucketValidatorWithClient("s3", []string{"np.s3.1"}, "S3", srv.Listener.Addr().String(), client)

	result, err := v.Validate(context.Background(), &types.Match{
		RuleID:      "np.s3.1",
		NamedGroups: map[string][]byte{"bucket_url": []byte(srv.Listener.Addr().String() + "/private-bucket")},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
}

func TestBucketValidator_UnexpectedStatus(t *testing.T) {
	srv, client := testBucketServer(t, http.StatusMovedPermanently)
	v := NewBucketValidatorWithClient("s3", []string{"np.s3.1"}, "S3", srv.Listener.Addr().String(), client)

	result, err := v.Validate(context.Background(), &types.Match{
		RuleID:      "np.s3.1",
		NamedGroups: map[string][]byte{"bucket_url": []byte(srv.Listener.Addr().String() + "/redirect-bucket")},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
	assert.Contains(t, result.Message, "301")
}

func TestBucketValidator_ConnectionError(t *testing.T) {
	srv, client := testBucketServer(t, http.StatusOK)
	srv.Close()

	v := NewBucketValidatorWithClient("gcs", []string{"np.gcs.1"}, "GCS", srv.Listener.Addr().String(), client)
	result, err := v.Validate(context.Background(), &types.Match{
		RuleID: "np.gcs.1",
		Groups: [][]byte{[]byte(srv.Listener.Addr().String() + "/dead-bucket")},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusUndetermined, result.Status)
}

func TestBucketValidator_GCSFallsBackToGroups(t *testing.T) {
	srv, client := testBucketServer(t, http.StatusOK)
	v := NewBucketValidatorWithClient("gcs", []string{"np.gcs.2"}, "GCS", srv.Listener.Addr().String(), client)

	result, err := v.Validate(context.Background(), &types.Match{
		RuleID: "np.gcs.2",
		Groups: [][]byte{[]byte(srv.Listener.Addr().String() + "/my-gcs-bucket")},
	})
	require.NoError(t, err)
	assert.Equal(t, types.StatusValid, result.Status)
}

func TestBucketValidator_PathStyleURL(t *testing.T) {
	s3 := newBucketValidator("s3", nil, "S3", "s3.amazonaws.com", nil)
	gcs := newBucketValidator("gcs", nil, "GCS", "storage.googleapis.com", nil)

	tests := []struct {
		v     *BucketValidator
		input string
		want  string
	}{
		{s3, "my-bucket.s3.amazonaws.com", "https://s3.amazonaws.com/my-bucket"},
		{s3, "dotted.name.s3.amazonaws.com", "https://s3.amazonaws.com/dotted.name"},
		{s3, "s3.amazonaws.com/path-bucket", "https://s3.amazonaws.com/path-bucket"},
		{s3, "my-bucket.s3-us-east-2.amazonaws.com", "https://s3-us-east-2.amazonaws.com/my-bucket"},
		{s3, "dotted.name.s3-eu-west-1.amazonaws.com", "https://s3-eu-west-1.amazonaws.com/dotted.name"},
		{s3, "s3-us-west-2.amazonaws.com/regional-path", "https://s3-us-west-2.amazonaws.com/regional-path"},
		{s3, "team.data.s3-us-gov-west-1.amazonaws.com", "https://s3-us-gov-west-1.amazonaws.com/team.data"},
		{s3, "s3.amazonaws.com@127.0.0.1/private", ""},
		{s3, "s3.amazonaws.com/../private", ""},
		{s3, "name.s3.amazonaws.com.evil.invalid", ""},
		{s3, "name.ec2.amazonaws.com", ""},
		{gcs, "storage.googleapis.com.evil.invalid/private", ""},
		{gcs, "s3.amazonaws.com/wrong-service", ""},
		{gcs, "team.data.storage.googleapis.com", "https://storage.googleapis.com/team.data"},
		{gcs, "my-bucket.storage.googleapis.com", "https://storage.googleapis.com/my-bucket"},
		{gcs, "storage.googleapis.com/gcs-path", "https://storage.googleapis.com/gcs-path"},
	}
	for _, tt := range tests {
		got := tt.v.pathStyleURL(tt.input)
		if got != tt.want {
			t.Errorf("pathStyleURL(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}
