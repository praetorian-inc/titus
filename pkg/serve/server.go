package serve

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"runtime"
	"sync"
	"sync/atomic"

	"golang.org/x/sync/errgroup"

	"github.com/praetorian-inc/titus/pkg/enum"
	"github.com/praetorian-inc/titus/pkg/scanner"
	"github.com/praetorian-inc/titus/pkg/types"
	"github.com/praetorian-inc/titus/pkg/validator"
)

// Version is the server protocol version
const Version = "1.0.0"

// Server manages the streaming scanner
type Server struct {
	core      *scanner.Core
	validator *validator.Engine
	encoder   *json.Encoder
	decoder   *json.Decoder
	encoderMu sync.Mutex
}

// NewServer creates a new streaming server
func NewServer(core *scanner.Core, in io.Reader, out io.Writer) *Server {
	return &Server{
		core:    core,
		encoder: json.NewEncoder(out),
		decoder: json.NewDecoder(bufio.NewReader(in)),
	}
}

// SetValidator sets the validator engine
func (s *Server) SetValidator(v *validator.Engine) {
	s.validator = v
}

// Run starts the server main loop
func (s *Server) Run(ctx context.Context) error {
	// Send ready signal
	s.sendReady()

	// Use buffered channels for incoming requests
	reqChan := make(chan Request, 1)
	errChan := make(chan error, 1)

	go func() {
		for {
			var req Request
			if err := s.decoder.Decode(&req); err != nil {
				errChan <- err
				return
			}
			select {
			case reqChan <- req:
			case <-ctx.Done():
				return
			}
		}
	}()

	// Process requests until stdin closes or context cancels
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errChan:
			// Drain any pending requests before handling EOF
			for {
				select {
				case req := <-reqChan:
					if s.processRequest(ctx, req) {
						return nil
					}
				default:
					// No more pending requests
					if err == io.EOF {
						return nil
					}
					s.sendError("decode", err.Error())
					return nil
				}
			}
		case req := <-reqChan:
			if s.processRequest(ctx, req) {
				return nil
			}
		}
	}
}

// processRequest handles a single request and returns true if the server should exit
func (s *Server) processRequest(ctx context.Context, req Request) bool {
	switch req.Type {
	case "scan":
		s.handleScan(ctx, req.Payload)
	case "scan_batch":
		s.handleScanBatch(ctx, req.Payload)
	case "validate":
		s.handleValidate(ctx, req.Payload)
	case "scan_path":
		s.handleScanPath(ctx, req.Payload)
	case "scan_git":
		s.handleScanGit(ctx, req.Payload)
	case "close":
		return true
	default:
		s.sendError("unknown", "unknown request type: "+req.Type)
	}
	return false
}

func (s *Server) sendReady() {
	data, _ := json.Marshal(ReadyData{Version: Version})
	_ = s.encoder.Encode(Response{
		Success: true,
		Type:    "ready",
		Data:    data,
	})
}

// Encode the result with its envelope in one pass. Response.Data stays a
// RawMessage for readers, without marshaling and revalidating it on writes.
func (s *Server) sendScanResult(kind string, result any) error {
	s.encoderMu.Lock()
	defer s.encoderMu.Unlock()
	return s.encoder.Encode(struct {
		Success bool   `json:"success"`
		Type    string `json:"type"`
		Data    any    `json:"data"`
	}{Success: true, Type: kind, Data: result})
}

func (s *Server) handleScan(ctx context.Context, payload json.RawMessage) {
	var p ScanPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		s.sendError("scan", err.Error())
		return
	}

	scan, err := s.newScan(p.ScanOptions)
	if err != nil {
		s.sendError("scan", err.Error())
		return
	}
	result, err := scan.text(ctx, p.Content, p.Source)
	if err != nil {
		s.sendError("scan", err.Error())
		return
	}

	_ = s.sendScanResult("scan", result)
}

func (s *Server) handleScanBatch(ctx context.Context, payload json.RawMessage) {
	var p ScanBatchPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		s.sendError("scan_batch", err.Error())
		return
	}

	scan, err := s.newScan(p.ScanOptions)
	if err != nil {
		s.sendError("scan_batch", err.Error())
		return
	}

	result := scanner.BatchScanResult{Results: make([]scanner.ScanResult, len(p.Items))}
	for i, item := range p.Items {
		r, err := scan.text(ctx, item.Content, item.Source)
		if err != nil {
			s.sendError("scan_batch", err.Error())
			return
		}
		result.Results[i] = r
		result.Total += len(r.Matches)
	}
	_ = s.sendScanResult("scan_batch", result)
}

func (s *Server) handleValidate(ctx context.Context, payload json.RawMessage) {
	var p ValidatePayload
	if err := json.Unmarshal(payload, &p); err != nil {
		s.sendError("validate", err.Error())
		return
	}

	// Check if validator is available
	if s.validator == nil {
		s.sendError("validate", "validator not configured")
		return
	}

	// Create a types.Match from the payload
	match := &types.Match{
		RuleID:      p.RuleID,
		NamedGroups: make(map[string][]byte),
	}

	// Convert string named groups to byte slices
	for key, value := range p.NamedGroups {
		match.NamedGroups[key] = []byte(value)
	}

	// Add the secret to named groups if not already present
	if _, exists := match.NamedGroups["secret"]; !exists {
		match.NamedGroups["secret"] = []byte(p.Secret)
	}

	// Validate the match
	validationResult, err := s.validator.ValidateUncached(ctx, match)
	if err != nil {
		s.sendError("validate", err.Error())
		return
	}

	// Convert ValidationResult to ValidateResult
	result := ValidateResult{
		Status:     string(validationResult.Status),
		Confidence: validationResult.Confidence,
		Message:    validationResult.Message,
		Details:    validationResult.Details,
	}

	data, _ := json.Marshal(result)
	_ = s.encoder.Encode(Response{
		Success: true,
		Type:    "validate",
		Data:    data,
	})
}

func (s *Server) handleScanPath(ctx context.Context, payload json.RawMessage) {
	var p ScanPathPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		s.sendError("scan_path", err.Error())
		return
	}

	maxFileSize := int64(10 * 1024 * 1024)
	if p.MaxFileSize > 0 {
		maxFileSize = p.MaxFileSize
	}

	enumerator := enum.NewFilesystemEnumerator(enum.Config{
		Root:            p.Path,
		MaxFileSize:     maxFileSize,
		ExtractArchives: p.ExtractArchives,
		ExtractLimits:   enum.DefaultExtractionLimits(),
		IgnoreFile:      p.IgnoreFile,
	})

	s.streamEnumeration(ctx, enumerator, "scan_path", p.ScanOptions)
}

func (s *Server) handleScanGit(ctx context.Context, payload json.RawMessage) {
	var p ScanGitPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		s.sendError("scan_git", err.Error())
		return
	}

	maxFileSize := int64(10 * 1024 * 1024)
	if p.MaxFileSize > 0 {
		maxFileSize = p.MaxFileSize
	}

	enumerator := enum.NewGitEnumerator(enum.Config{
		Root:        p.Path,
		MaxFileSize: maxFileSize,
	})
	enumerator.WalkAll = p.WalkAll

	s.streamEnumeration(ctx, enumerator, "scan_git", p.ScanOptions)
}

// streamBlobJob is a unit of work for streamEnumeration's worker pool.
type streamBlobJob struct {
	content []byte
	blobID  types.BlobID
	prov    types.Provenance
}

func (s *Server) streamEnumeration(ctx context.Context, enumerator enum.Enumerator, prefix string, opts ScanOptions) {
	scan, err := s.newScan(opts)
	if err != nil {
		s.sendError(prefix, err.Error())
		return
	}
	var totalMatches atomic.Int64
	var totalBlobs atomic.Int64

	numWorkers := runtime.GOMAXPROCS(0)
	jobs := make(chan streamBlobJob, 2*numWorkers)
	g, gctx := errgroup.WithContext(ctx)

	// Producer: enumerate blobs and push them to the workers.
	g.Go(func() error {
		defer close(jobs)
		return enumerator.Enumerate(gctx, func(content []byte, blobID types.BlobID, prov types.Provenance) error {
			totalBlobs.Add(1)
			select {
			case jobs <- streamBlobJob{content: content, blobID: blobID, prov: prov}:
				return nil
			case <-gctx.Done():
				return gctx.Err()
			}
		})
	})

	// Consumers: scan each blob and stream matching results.
	for range numWorkers {
		g.Go(func() error {
			for job := range jobs {
				r, err := scan.blob(gctx, job.content, job.blobID, job.prov.Path())
				if err != nil {
					return err
				}
				if len(r.Matches) == 0 {
					continue
				}

				totalMatches.Add(int64(len(r.Matches)))
				result := ScanBlobResult{
					Source:  r.Source,
					Kind:    job.prov.Kind(),
					Matches: r.Matches,
					Scores:  r.Scores,
				}
				if err := s.sendScanResult(prefix+"_result", result); err != nil {
					return err
				}
			}
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		s.sendError(prefix, err.Error())
		return
	}

	_ = s.sendScanResult(prefix+"_done", ScanDoneData{
		TotalMatches: int(totalMatches.Load()),
		TotalBlobs:   int(totalBlobs.Load()),
	})
}

func (s *Server) sendError(reqType, msg string) {
	s.encoderMu.Lock()
	defer s.encoderMu.Unlock()
	_ = s.encoder.Encode(Response{
		Success: false,
		Type:    reqType,
		Error:   msg,
	})
}
