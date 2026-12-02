package stow

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type StoredObject struct {
	Data    []byte
	Version string
}

type PutConditionKind int

const (
	PutAlways PutConditionKind = iota
	PutIfAbsent
	PutIfMatch
)

type PutCondition struct {
	Kind    PutConditionKind
	Version string
}

type StorageDriver interface {
	Get(ctx context.Context, path string) (*StoredObject, error)
	Put(ctx context.Context, path string, data []byte, cond PutCondition) (string, error)
	Delete(ctx context.Context, path string) error
	List(ctx context.Context, prefix string) ([]string, error)
}

func buildDriver(cfg BackendConfig) (StorageDriver, error) {
	switch cfg.Type {
	case "local":
		return newLocalDriver(cfg.Root)
	case "s3":
		pathStyle := true
		if cfg.PathStyle != nil {
			pathStyle = *cfg.PathStyle
		}
		return newS3Driver(cfg.Endpoint, cfg.Region, cfg.Bucket, cfg.AccessKeyID, cfg.SecretAccessKey, cfg.Prefix, pathStyle)
	case "github":
		branch := cfg.Branch
		if branch == "" {
			branch = "main"
		}
		return newGitHubDriver(cfg.Owner, cfg.Repo, branch, cfg.Token, cfg.Prefix, "")
	default:
		return nil, fmt.Errorf("%w: unsupported backend type %q", ErrInvalidArgument, cfg.Type)
	}
}

// --- LocalDir Driver ---

type localDriver struct {
	root string
}

func newLocalDriver(root string) (*localDriver, error) {
	if strings.TrimSpace(root) == "" {
		return nil, fmt.Errorf("%w: local root must not be empty", ErrInvalidArgument)
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	return &localDriver{root: root}, nil
}

func (d *localDriver) resolve(rel string) (string, error) {
	clean := strings.TrimPrefix(rel, "/")
	if clean == "" {
		return "", fmt.Errorf("%w: empty path", ErrInvalidArgument)
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == ".." || seg == "." {
			return "", fmt.Errorf("%w: unsafe path %q", ErrInvalidArgument, rel)
		}
	}
	return filepath.Join(d.root, filepath.FromSlash(clean)), nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (d *localDriver) Get(_ context.Context, path string) (*StoredObject, error) {
	full, err := d.resolve(path)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(full)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &StoredObject{Data: data, Version: sha256Hex(data)}, nil
}

func (d *localDriver) Put(_ context.Context, path string, data []byte, cond PutCondition) (string, error) {
	full, err := d.resolve(path)
	if err != nil {
		return "", err
	}
	switch cond.Kind {
	case PutIfAbsent:
		if _, err := os.Stat(full); err == nil {
			return "", ErrPreconditionFailed
		}
	case PutIfMatch:
		existing, err := os.ReadFile(full)
		if err != nil {
			return "", ErrPreconditionFailed
		}
		if sha256Hex(existing) != cond.Version {
			return "", ErrPreconditionFailed
		}
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return "", err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", full, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, full); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return sha256Hex(data), nil
}

func (d *localDriver) Delete(_ context.Context, path string) error {
	full, err := d.resolve(path)
	if err != nil {
		return err
	}
	if err := os.Remove(full); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (d *localDriver) List(_ context.Context, prefix string) ([]string, error) {
	norm := strings.TrimPrefix(prefix, "/")
	var out []string
	err := filepath.WalkDir(d.root, func(p string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(d.root, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if strings.HasPrefix(relSlash, norm) && !strings.Contains(relSlash, ".tmp.") {
			out = append(out, relSlash)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

// --- S3 / Cloudflare R2 Driver (pure net/http + AWS SigV4) ---

type s3Driver struct {
	endpoint  string
	region    string
	bucket    string
	accessKey string
	secretKey string
	prefix    string
	pathStyle bool
	client    *http.Client
}

func newS3Driver(endpoint, region, bucket, accessKey, secretKey, prefix string, pathStyle bool) (*s3Driver, error) {
	if strings.TrimSpace(endpoint) == "" || strings.TrimSpace(bucket) == "" {
		return nil, fmt.Errorf("%w: s3 endpoint and bucket must not be empty", ErrInvalidArgument)
	}
	if strings.TrimSpace(region) == "" {
		region = "auto"
	}
	return &s3Driver{
		endpoint:  strings.TrimRight(endpoint, "/"),
		region:    region,
		bucket:    bucket,
		accessKey: accessKey,
		secretKey: secretKey,
		prefix:    strings.Trim(prefix, "/"),
		pathStyle: pathStyle,
		client:    &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (d *s3Driver) fullKey(p string) string {
	k := strings.TrimPrefix(p, "/")
	if d.prefix == "" {
		return k
	}
	return d.prefix + "/" + k
}

func (d *s3Driver) stripPrefix(k string) string {
	if d.prefix == "" {
		return k
	}
	return strings.TrimPrefix(k, d.prefix+"/")
}

func (d *s3Driver) buildURL(key string, query map[string]string) (fullURL, host, canonicalURI, canonicalQuery string, err error) {
	u, err := url.Parse(d.endpoint)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", "", "", "", fmt.Errorf("%w: invalid s3 endpoint %q", ErrInvalidArgument, d.endpoint)
	}
	basePath := strings.TrimRight(u.Path, "/")
	if d.pathStyle {
		host = u.Host
		if key != "" {
			canonicalURI = fmt.Sprintf("%s/%s/%s", basePath, awsEncodeSeg(d.bucket), awsEncodePath(key))
		} else {
			canonicalURI = fmt.Sprintf("%s/%s", basePath, awsEncodeSeg(d.bucket))
		}
	} else {
		host = d.bucket + "." + u.Host
		if key != "" {
			canonicalURI = fmt.Sprintf("%s/%s", basePath, awsEncodePath(key))
		} else if basePath == "" {
			canonicalURI = "/"
		} else {
			canonicalURI = basePath
		}
	}
	var qPairs []string
	for k, v := range query {
		qPairs = append(qPairs, awsEncodeSeg(k)+"="+awsEncodeSeg(v))
	}
	sort.Strings(qPairs)
	canonicalQuery = strings.Join(qPairs, "&")
	fullURL = fmt.Sprintf("%s://%s%s", u.Scheme, host, canonicalURI)
	if canonicalQuery != "" {
		fullURL += "?" + canonicalQuery
	}
	return fullURL, host, canonicalURI, canonicalQuery, nil
}

func (d *s3Driver) signRequest(req *http.Request, host, canonicalURI, canonicalQuery string, payload []byte) {
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := sha256Hex(payload)

	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)

	hdrMap := map[string]string{
		"host":                 host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	for k, vals := range req.Header {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "user-agent" {
			continue
		}
		hdrMap[lk] = strings.TrimSpace(strings.Join(vals, ","))
	}
	var keys []string
	for k := range hdrMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonHdrs strings.Builder
	for _, k := range keys {
		canonHdrs.WriteString(k)
		canonHdrs.WriteByte(':')
		canonHdrs.WriteString(hdrMap[k])
		canonHdrs.WriteByte('\n')
	}
	signedHdrs := strings.Join(keys, ";")
	canonReq := fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%s", req.Method, canonicalURI, canonicalQuery, canonHdrs.String(), signedHdrs, payloadHash)
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, d.region)
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, scope, sha256Hex([]byte(canonReq)))

	kDate := hmacSHA256([]byte("AWS4"+d.secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(d.region))
	kService := hmacSHA256(kRegion, []byte("s3"))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	sig := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))

	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", d.accessKey, scope, signedHdrs, sig))
}

func (d *s3Driver) Get(ctx context.Context, path string) (*StoredObject, error) {
	fullURL, host, uri, q, err := d.buildURL(d.fullKey(path), nil)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, err
	}
	d.signRequest(req, host, uri, q, nil)
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("stow: s3 GET %d: %s", resp.StatusCode, string(body))
	}
	return &StoredObject{Data: body, Version: strings.Trim(resp.Header.Get("ETag"), `"`)}, nil
}

func (d *s3Driver) Put(ctx context.Context, path string, data []byte, cond PutCondition) (string, error) {
	fullURL, host, uri, q, err := d.buildURL(d.fullKey(path), nil)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, fullURL, bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	switch cond.Kind {
	case PutIfAbsent:
		req.Header.Set("If-None-Match", "*")
	case PutIfMatch:
		req.Header.Set("If-Match", `"`+strings.Trim(cond.Version, `"`)+`"`)
	}
	d.signRequest(req, host, uri, q, data)
	resp, err := d.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusPreconditionFailed || resp.StatusCode == http.StatusConflict {
		return "", ErrPreconditionFailed
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("stow: s3 PUT %d: %s", resp.StatusCode, string(body))
	}
	return strings.Trim(resp.Header.Get("ETag"), `"`), nil
}

func (d *s3Driver) Delete(ctx context.Context, path string) error {
	fullURL, host, uri, q, err := d.buildURL(d.fullKey(path), nil)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, fullURL, nil)
	if err != nil {
		return err
	}
	d.signRequest(req, host, uri, q, nil)
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	body, _ := io.ReadAll(resp.Body)
	return fmt.Errorf("stow: s3 DELETE %d: %s", resp.StatusCode, string(body))
}

func (d *s3Driver) List(ctx context.Context, prefix string) ([]string, error) {
	type listResult struct {
		IsTruncated           bool   `xml:"IsTruncated"`
		NextContinuationToken string `xml:"NextContinuationToken"`
		Contents              []struct {
			Key string `xml:"Key"`
		} `xml:"Contents"`
	}

	fullPrefix := d.fullKey(prefix)
	var out []string
	var token string
	for {
		qMap := map[string]string{"list-type": "2", "prefix": fullPrefix}
		if token != "" {
			qMap["continuation-token"] = token
		}
		fullURL, host, uri, q, err := d.buildURL("", qMap)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
		if err != nil {
			return nil, err
		}
		d.signRequest(req, host, uri, q, nil)
		resp, err := d.client.Do(req)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("stow: s3 LIST %d: %s", resp.StatusCode, string(body))
		}
		var parsed listResult
		if err := xml.Unmarshal(body, &parsed); err != nil {
			return nil, err
		}
		for _, c := range parsed.Contents {
			out = append(out, d.stripPrefix(c.Key))
		}
		if !parsed.IsTruncated || parsed.NextContinuationToken == "" {
			break
		}
		token = parsed.NextContinuationToken
	}
	sort.Strings(out)
	return out, nil
}

func hmacSHA256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

func awsEncodeSeg(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func awsEncodePath(p string) string {
	parts := strings.Split(p, "/")
	for i := range parts {
		parts[i] = awsEncodeSeg(parts[i])
	}
	return strings.Join(parts, "/")
}

// --- GitHub Contents API Driver ---

type githubDriver struct {
	owner   string
	repo    string
	branch  string
	token   string
	prefix  string
	apiBase string
	client  *http.Client
}

func newGitHubDriver(owner, repo, branch, token, prefix, apiBase string) (*githubDriver, error) {
	if strings.TrimSpace(owner) == "" || strings.TrimSpace(repo) == "" || strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("%w: github owner, repo, and token must not be empty", ErrInvalidArgument)
	}
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}
	return &githubDriver{
		owner:   owner,
		repo:    repo,
		branch:  branch,
		token:   token,
		prefix:  strings.Trim(prefix, "/"),
		apiBase: strings.TrimRight(apiBase, "/"),
		client:  &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (d *githubDriver) fullPath(p string) string {
	k := strings.TrimPrefix(p, "/")
	if d.prefix == "" {
		return k
	}
	return d.prefix + "/" + k
}

func (d *githubDriver) stripPrefix(p string) string {
	if d.prefix == "" {
		return p
	}
	return strings.TrimPrefix(p, d.prefix+"/")
}

func (d *githubDriver) contentsURL(full string) string {
	return fmt.Sprintf("%s/repos/%s/%s/contents/%s", d.apiBase, d.owner, d.repo, full)
}

func (d *githubDriver) setHeaders(req *http.Request) {
	req.Header.Set("Authorization", "Bearer "+d.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "stow-sdk")
}

func (d *githubDriver) Get(ctx context.Context, path string) (*StoredObject, error) {
	full := d.fullPath(path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.contentsURL(full)+"?ref="+url.QueryEscape(d.branch), nil)
	if err != nil {
		return nil, err
	}
	d.setHeaders(req)
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("stow: github GET %d: %s", resp.StatusCode, string(body))
	}
	var parsed struct {
		SHA     string `json:"sha"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	cleaned := strings.ReplaceAll(strings.ReplaceAll(parsed.Content, "\n", ""), "\r", "")
	data, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, err
	}
	return &StoredObject{Data: data, Version: parsed.SHA}, nil
}

func (d *githubDriver) Put(ctx context.Context, path string, data []byte, cond PutCondition) (string, error) {
	full := d.fullPath(path)
	var sha string
	switch cond.Kind {
	case PutIfMatch:
		sha = cond.Version
	case PutIfAbsent:
		existing, err := d.Get(ctx, path)
		if err != nil {
			return "", err
		}
		if existing != nil {
			return "", ErrPreconditionFailed
		}
	case PutAlways:
		existing, err := d.Get(ctx, path)
		if err != nil {
			return "", err
		}
		if existing != nil {
			sha = existing.Version
		}
	}

	payload := map[string]any{
		"message": "stow: update " + full,
		"content": base64.StdEncoding.EncodeToString(data),
		"branch":  d.branch,
	}
	if sha != "" {
		payload["sha"] = sha
	}
	rawBody, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, d.contentsURL(full), bytes.NewReader(rawBody))
	if err != nil {
		return "", err
	}
	d.setHeaders(req)
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusUnprocessableEntity {
		return "", ErrPreconditionFailed
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("stow: github PUT %d: %s", resp.StatusCode, string(body))
	}
	var parsed struct {
		Content struct {
			SHA string `json:"sha"`
		} `json:"content"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", err
	}
	return parsed.Content.SHA, nil
}

func (d *githubDriver) Delete(ctx context.Context, path string) error {
	existing, err := d.Get(ctx, path)
	if err != nil || existing == nil {
		return err
	}
	full := d.fullPath(path)
	rawBody, _ := json.Marshal(map[string]any{
		"message": "stow: delete " + full,
		"sha":     existing.Version,
		"branch":  d.branch,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, d.contentsURL(full), bytes.NewReader(rawBody))
	if err != nil {
		return err
	}
	d.setHeaders(req)
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	body, _ := io.ReadAll(resp.Body)
	return fmt.Errorf("stow: github DELETE %d: %s", resp.StatusCode, string(body))
}

func (d *githubDriver) List(ctx context.Context, prefix string) ([]string, error) {
	fullPrefix := d.fullPath(prefix)
	u := fmt.Sprintf("%s/repos/%s/%s/git/trees/%s?recursive=1", d.apiBase, d.owner, d.repo, url.PathEscape(d.branch))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	d.setHeaders(req)
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusConflict {
		return nil, nil
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("stow: github LIST %d: %s", resp.StatusCode, string(body))
	}
	var parsed struct {
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"tree"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	var out []string
	for _, e := range parsed.Tree {
		if e.Type == "blob" && strings.HasPrefix(e.Path, fullPrefix) {
			out = append(out, d.stripPrefix(e.Path))
		}
	}
	sort.Strings(out)
	return out, nil
}
