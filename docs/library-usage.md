# Using Titus as a Library

Titus can be imported as a Go library to add secrets detection to your own applications.

## Installation

```bash
go get github.com/praetorian-inc/titus
```

## Quick Start

```go
package main

import (
    "fmt"
    "log"

    "github.com/praetorian-inc/titus"
)

func main() {
    // Create a scanner with the default builtin rules.
    scanner, err := titus.NewScanner()
    if err != nil {
        log.Fatal(err)
    }
    defer scanner.Close()

    // Scan a string for secrets
    content := `
        # Config file
        region = us-east-1
        aws_access_key_id = AKIADEADBEEFDEADBEEF
        output = json
        max_retries = 3
    `

    matches, err := scanner.ScanString(content)
    if err != nil {
        log.Fatal(err)
    }

    // Process results
    fmt.Printf("Found %d potential secrets:\n", len(matches))
    for _, match := range matches {
        fmt.Printf("  - %s (rule: %s) at line %d\n",
            match.RuleName,
            match.RuleID,
            match.Location.Source.Start.Line,
        )
    }
}
```

## Features

### Basic Scanning

```go
// Scan a string
stringMatches, err := scanner.ScanString(content)

// Scan raw bytes
byteMatches, err := scanner.ScanBytes(data)

// Scan a file
fileMatches, err := scanner.ScanFile("/path/to/config.json")
```

### With Secret Validation

Enable validation only for authorized inputs. Validators can send credentials to their source APIs:

```go
scanner, err := titus.NewScanner(titus.WithValidation())
if err != nil {
    log.Fatal(err)
}
defer scanner.Close()

matches, err := scanner.ScanString(content)
if err != nil {
    log.Fatal(err)
}

for _, match := range matches {
    if match.ValidationResult != nil {
        switch match.ValidationResult.Status {
        case titus.StatusValid:
            fmt.Printf("ACTIVE SECRET: %s\n", match.RuleName)
        case titus.StatusInvalid:
            fmt.Printf("Credential rejected: %s\n", match.RuleName)
        case titus.StatusUndetermined:
            fmt.Printf("Could not verify: %s\n", match.RuleName)
        }
    }
}
```

### Custom Rules

`LoadRulesFromFile` accepts one or more rules in a YAML `rules` list. For
example, save the following as `custom-rules.yaml`:

```yaml
rules:
  - name: Widget production token
    id: widget.prod
    pattern: '\b(?P<token>widget_prod_[A-Za-z0-9]{16})\b'
    base_score: 80
  - name: Widget development token
    id: widget.dev
    pattern: '\b(?P<token>widget_dev_[A-Za-z0-9]{16})\b'
    base_score: 40
```

```go
rules, err := titus.LoadRulesFromFile("custom-rules.yaml")
if err != nil {
    log.Fatal(err)
}

scanner, err := titus.NewScanner(titus.WithRules(rules))
if err != nil {
    log.Fatal(err)
}
defer scanner.Close()
```

To exclude documented placeholders without suppressing lookalikes, list them
under `pattern_requirements.ignore_if_equals` in the rule YAML. Unlike
`ignore_if_contains`, this matches the entire secret capture, case-sensitively.
For structured placeholders, `ignore_if_matches` accepts a Go regular expression
matched against the entire capture. For example, `(?i)example[0-9]*` excludes
`Example123` but leaves `myExample123` detectable. The loader compiles it once.
For a published PEM fixture, `ignore_if_pem_sha256` takes one hex SHA-256
digest of the decoded PEM payload, not the text, path, or public key.
An undecodable block or a different payload is not excluded by this check.

To check an identifier without changing which field is the secret, select
a named capture on that requirement. For example:

```yaml
pattern: '(?P<key_id>[A-Z0-9]+):(?P<secret_key>[a-zA-Z0-9]+)'
secret_group: secret_key
pattern_requirements:
  ignore_if_contains: {capture: key_id, values: [EXAMPLE]}
  min_digits: {capture: key_id, value: 2}
  min_lowercase: 2
```

Use `values` for lists and `value` for scalars. Names are case-sensitive.
An unknown target fails loading; an optional target that did not participate
rejects the match. Plain requirements and `min_entropy` still use the secret
(`secret_group` is required for multiple named captures without `token`).
`special_chars` configures `min_special_chars`. An untargeted PEM digest still
checks the complete match.

**Built-in capture audit (LAB-6543).** No detection changes. Of 544 rules,
16 have multiple captures and a `pattern_requirements` section:

- `kingfisher.credentials.1` and `kingfisher.rabbitmq.1` check `password`;
  `kingfisher.discord.1`, `kingfisher.docker.1` and `kingfisher.readme.1`
  check `webhook_token`, `B64` and `RDMVAL`, respectively.
- `np.redis.1` and `.2` check `password`. Host, delimiter and assignment
  exclusions such as `localhost`, `:password@` and `password=None` cannot
  check the surrounding text there. Conversely, `kingfisher.jdbc.1`–`.4`
  check the whole `token` URL, so a placeholder in the host can suppress a
  real password.
- With positional captures, `kingfisher.uri.1` can test the port rather
  than the URL. `kingfisher.privkey.1` and `.2` can test an optional `BLOCK`
  suffix rather than key material. Their character checks merit separate
  rule review; the PEM digest in `.2` is unaffected.
- `kingfisher.zuplo.1` and `kingfisher.confluent.3` only declare `checksum`
  metadata, not a check implemented by this filter.

### Filter Builtin Rules

`NewScanner()` skips builtins marked `noisy: true`, including card-number rules.
Use `titus.NewScanner(titus.WithNoisyRules())` to opt in. `LoadBuiltinRules()`
returns the complete catalog, and `WithRules` runs exactly the rules you select:

```go
rules, err := titus.LoadBuiltinRules()
if err != nil {
    log.Fatal(err)
}

// Filter to only AWS-related rules
var awsRules []*titus.Rule
for _, r := range rules {
    if strings.HasPrefix(r.ID, "np.aws") {
        awsRules = append(awsRules, r)
    }
}

scanner, err := titus.NewScanner(titus.WithRules(awsRules))
```

### Configuration Options

```go
scanner, err := titus.NewScanner(
    titus.WithContextLines(5),           // Lines of context around matches (default: 2)
    titus.WithValidation(),               // Enable secret validation
    titus.WithValidationWorkers(8),       // Concurrent validation workers (default: 4)
    titus.WithRules(customRules),         // Custom detection rules
)
```

## Working with Matches

`Location.Offset` is a zero-based, half-open byte range. `Location.Source` uses
one-based lines and byte columns. Treat snippets and captured values as sensitive.

```go
for _, match := range matches {
    // Rule information
    fmt.Printf("Rule ID: %s\n", match.RuleID)       // e.g., "np.aws.1"
    fmt.Printf("Rule Name: %s\n", match.RuleName)   // e.g., "AWS API Key"

    // Location in source
    fmt.Printf("Line: %d, Column: %d\n",
        match.Location.Source.Start.Line,
        match.Location.Source.Start.Column,
    )
    fmt.Printf("Byte offset: %d-%d\n",
        match.Location.Offset.Start,
        match.Location.Offset.End,
    )

    // Validation result (if validation enabled)
    if match.ValidationResult != nil {
        fmt.Printf("Validation: %s (%s)\n",
            match.ValidationResult.Status,
            match.ValidationResult.Message,
        )
    }
}
```

## Context and Cancellation

The context bounds validation work. It does not interrupt local pattern matching:

```go
ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
defer cancel()

matches, err := scanner.ScanStringWithContext(ctx, largeContent)
if err != nil {
    if ctx.Err() != nil {
        log.Println("Scan timed out")
    }
    return err
}
```

## Concurrency

Native builds use the portable matcher or Vectorscan, which manages its own scratch pool.
Reuse scanners across files. Wait for outstanding scans to finish before closing a scanner.

### Pattern 1: Multiple Scanner Instances

Create a scanner per goroutine:

```go
var wg sync.WaitGroup
for _, file := range files {
    wg.Add(1)
    go func(path string) {
        defer wg.Done()

        scanner, _ := titus.NewScanner()
        defer scanner.Close()

        matches, _ := scanner.ScanFile(path)
        processMatches(matches)
    }(file)
}
wg.Wait()
```

### Pattern 2: Worker Pool with Scanner Pool

For high-throughput scanning, use a pool of scanners:

```go
type ScannerPool struct {
    scanners chan *titus.Scanner
}

func NewScannerPool(size int) (*ScannerPool, error) {
    pool := &ScannerPool{
        scanners: make(chan *titus.Scanner, size),
    }
    for i := 0; i < size; i++ {
        s, err := titus.NewScanner()
        if err != nil {
            return nil, err
        }
        pool.scanners <- s
    }
    return pool, nil
}

func (p *ScannerPool) Scan(content string) ([]*titus.Match, error) {
    scanner := <-p.scanners
    defer func() { p.scanners <- scanner }()
    return scanner.ScanString(content)
}
```

### Pattern 3: Sequential Scanning (Single Scanner)

A single scanner is safe for sequential scans:

```go
scanner, _ := titus.NewScanner()
defer scanner.Close()

for _, file := range files {
    matches, _ := scanner.ScanFile(file)
    processMatches(matches)
}
```

## Complete Example

Here's a complete example that scans a directory for secrets:

```go
package main

import (
    "fmt"
    "log"
    "os"
    "path/filepath"

    "github.com/praetorian-inc/titus"
)

func main() {
    // Scan regular files locally without sending credentials to validation APIs.
    scanner, err := titus.NewScanner(
        titus.WithContextLines(3),
    )
    if err != nil {
        log.Fatal(err)
    }
    defer scanner.Close()

    fmt.Printf("Loaded %d detection rules\n", scanner.RuleCount())

    // Walk directory and scan files
    root := "./src"
    var totalSecrets int

    err = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
        if err != nil {
            return err
        }

        // Skip directories, symlinks and special files.
        if !info.Mode().IsRegular() {
            return nil
        }

        matches, err := scanner.ScanFile(path)
        if err != nil {
            return err
        }

        for _, match := range matches {
            totalSecrets++
            status := "unknown"
            if match.ValidationResult != nil {
                status = string(match.ValidationResult.Status)
            }

            fmt.Printf("[%s] %s:%d - %s\n",
                status,
                path,
                match.Location.Source.Start.Line,
                match.RuleName,
            )
        }

        return nil
    })

    if err != nil {
        log.Fatal(err)
    }

    fmt.Printf("\nTotal secrets found: %d\n", totalSecrets)
}
```

## Performance Tips

1. **Reuse the scanner**: Creating a scanner loads all rules into memory. Create one scanner and reuse it.

2. **Avoid full-buffer copies**: If you already have a byte slice, pass it to `ScanBytes` rather than converting it to a string and back.

3. **Disable validation for discovery**: Validation makes API calls which can be slow. Use `ScanString` without validation for initial discovery, then validate only interesting finds.

4. **Filter rules**: If you only care about specific secret types, filter the rules to reduce matching overhead:

```go
rules, _ := titus.LoadBuiltinRules()
var cloudRules []*titus.Rule
for _, r := range rules {
    if strings.Contains(r.ID, "aws") ||
       strings.Contains(r.ID, "azure") ||
       strings.Contains(r.ID, "gcp") {
        cloudRules = append(cloudRules, r)
    }
}
scanner, _ := titus.NewScanner(titus.WithRules(cloudRules))
```

## API Reference

### Main Functions

| Function | Description |
|----------|-------------|
| `NewScanner(opts...)` | Create a new scanner with options |
| `LoadBuiltinRules()` | Load all builtin detection rules |
| `LoadRulesFromFile(path)` | Load all rules from one YAML file |

### Scanner Methods

| Method | Description |
|--------|-------------|
| `ScanString(content)` | Scan a string for secrets |
| `ScanBytes(content)` | Scan raw bytes for secrets |
| `ScanFile(path)` | Read and scan a file |
| `ScanStringWithContext(ctx, content)` | Scan a string with a validation context |
| `ScanBytesWithContext(ctx, content)` | Scan bytes with a validation context |
| `ScanStringWithFindings(ctx, content)` | Scan a string and group matches into findings |
| `ScanBytesWithFindings(ctx, content)` | Scan bytes and group matches into findings |
| `ScanFileWithFindings(ctx, path)` | Scan a file and group matches into findings |
| `Close()` | Release scanner resources |
| `RuleCount()` | Number of loaded rules |
| `Rules()` | Get loaded rules |
| `ValidationEnabled()` | Check if validation is on |

### Options

| Option | Description |
|--------|-------------|
| `WithRules(rules)` | Use custom detection rules |
| `WithNoisyRules()` | Include noisy builtins, which are off by default |
| `WithContextLines(n)` | Lines of context around matches |
| `WithValidation()` | Enable secret validation |
| `WithValidationWorkers(n)` | Concurrent validation workers |
| `WithScoring()` | Compute severity on findings |
| `WithScopeEnabled(true)` | Allow dynamic scoring calls when scoring is enabled |
