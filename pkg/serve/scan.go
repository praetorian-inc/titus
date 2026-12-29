package serve

import (
	"bytes"
	"context"
	"errors"
	"sync"

	"github.com/praetorian-inc/titus/pkg/accessibility"
	"github.com/praetorian-inc/titus/pkg/matcher"
	"github.com/praetorian-inc/titus/pkg/scanner"
	"github.com/praetorian-inc/titus/pkg/scoring"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/praetorian-inc/titus/pkg/validator"
)

// Only the scorer definitions are shared. Engine caches and statistics live
// for one request, including all workers in a path or Git scan.
var builtinScorers = sync.OnceValues(scoring.AllBuiltinScorers)

type scanRequest struct {
	core      *scanner.Core
	validator *validator.Engine
	session   *matcher.Session
	scorer    *scoring.Engine
	private   bool
}

func (s *Server) newScan(opts ScanOptions) (scanRequest, error) {
	r := scanRequest{core: s.core, session: &matcher.Session{}}
	if opts.Validate {
		if s.validator == nil {
			return r, errors.New("validator not configured")
		}
		r.validator = s.validator
		r.session.CanValidate = s.validator.CanValidate
	}
	if opts.Accessibility != "" && (!opts.Score || (opts.Accessibility != "public" && opts.Accessibility != "private")) {
		return r, errors.New("accessibility requires score:true and must be public or private")
	}
	if opts.Score {
		scorers, err := builtinScorers()
		if err != nil {
			return r, err
		}
		r.scorer = scoring.NewEngine(scorers, scoring.EngineConfig{})
		r.private = opts.Accessibility == "private"
	}
	return r, nil
}

func (r *scanRequest) text(ctx context.Context, content, source string) (scanner.ScanResult, error) {
	data := []byte(content)
	return r.blob(ctx, data, types.ComputeBlobID(data), source)
}

func (r *scanRequest) blob(ctx context.Context, data []byte, id types.BlobID, source string) (scanner.ScanResult, error) {
	result := scanner.ScanResult{Source: source}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	hits, err := r.core.ScanIsolated(data, id, r.session)
	if err != nil {
		return result, err
	}
	result.Matches = hits
	types.PopulateSourcePositions(data, hits)
	if len(hits) == 0 || (r.validator == nil && r.scorer == nil) {
		return result, ctx.Err()
	}

	// A finding can occur next to different endpoints or credentials. Reuse
	// a verdict only for an identical rule, finding and surrounding snippet.
	var previous map[string]*types.Match
	if r.validator != nil && len(hits) > 1 {
		previous = make(map[string]*types.Match)
	}
	if r.scorer != nil {
		result.Scores = make(map[string]*types.Score)
	}
	for _, hit := range hits {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		fid := hit.FindingID
		if r.validator != nil {
			prior := previous[fid]
			if prior != nil && prior.RuleID == hit.RuleID &&
				bytes.Equal(prior.Snippet.Before, hit.Snippet.Before) &&
				bytes.Equal(prior.Snippet.Matching, hit.Snippet.Matching) &&
				bytes.Equal(prior.Snippet.After, hit.Snippet.After) {
				hit.ValidationResult = prior.ValidationResult
			} else {
				hit.ValidationResult, err = r.validator.ValidateUncached(ctx, hit)
				if err != nil {
					return result, err
				}
				if previous != nil {
					previous[fid] = hit
				}
			}
		}
		if r.scorer != nil && result.Scores[fid] == nil {
			finding := types.Finding{ID: fid, RuleID: hit.RuleID, Groups: hit.Groups}
			score := r.scorer.Score(ctx, &finding, []*types.Match{hit}, r.core.Rule(hit.RuleID))
			if r.private {
				accessibility.Apply(score)
			}
			result.Scores[fid] = score
		}
	}
	return result, ctx.Err()
}
