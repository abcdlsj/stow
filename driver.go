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
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type StoredObject struct {
	Data    []byte
	Version string
}

// ObjectMeta is lightweight metadata returned by StorageDriver.ListMeta for
// zero-download incremental sync change detection.
type ObjectMeta struct {
	Path    string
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
	Head(ctx context.Context, path string) (version string, exists bool, err error)
	Put(ctx context.Context, path string, data []byte, cond PutCondition) (string, error)
	Delete(ctx context.Context, path string) error
	List(ctx context.Context, prefix string) ([]string, error)
	ListMeta(ctx context.Context, prefix string) ([]ObjectMeta, error)
}

// Layer wraps a StorageDriver with composable middleware (retry, cache, metrics, etc.).
type Layer func(next StorageDriver) StorageDriver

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

func newPooledHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConns = 64
	tr.MaxIdleConnsPerHost = 32
	tr.IdleConnTimeout = 90 * time.Second
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: tr,
	}
}

// --- RetryLayer & CacheLayer ---

// RetryLayer retries transient transport errors with exponential backoff.
func RetryLayer(maxRetries int, baseDelay time.Duration) Layer {
	if maxRetries < 0 {
		maxRetries = 0
	}
	return func(next StorageDriver) StorageDriver {
		return &retryDriver{next: next, maxRetries: maxRetries, baseDelay: baseDelay}
	}
}

type retryDriver struct {
	next       StorageDriver
	maxRetries int
	baseDelay  time.Duration
}

func isRetryableErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrPreconditionFailed) || errors.Is(err, ErrInvalidArgument) ||
		errors.Is(err, ErrInvalidScope) || errors.Is(err, ErrKeyRequired) ||
		errors.Is(err, ErrInvalidKey) || errors.Is(err, ErrCrypto) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	return true
}

func (r *retryDriver) retry(ctx context.Context, fn func() error) error {
	var err error
	for attempt := 0; attempt <= r.maxRetries; attempt++ {
		if err = fn(); err == nil || !isRetryableErr(err) || attempt == r.maxRetries {
			return err
		}
		delay := r.baseDelay << min(attempt, 10)
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	return err
}

func (r *retryDriver) Get(ctx context.Context, path string) (*StoredObject, error) {
	var out *StoredObject
	err := r.retry(ctx, func() error {
		var e error
		out, e = r.next.Get(ctx, path)
		return e
	})
	return out, err
}

func (r *retryDriver) Head(ctx context.Context, path string) (string, bool, error) {
	var ver string
	var ok bool
	err := r.retry(ctx, func() error {
		var e error
		ver, ok, e = r.next.Head(ctx, path)
		return e
	})
	return ver, ok, err
}

func (r *retryDriver) Put(ctx context.Context, path string, data []byte, cond PutCondition) (string, error) {
	var ver string
	err := r.retry(ctx, func() error {
		var e error
		ver, e = r.next.Put(ctx, path, data, cond)
		return e
	})
	return ver, err
}

func (r *retryDriver) Delete(ctx context.Context, path string) error {
	return r.retry(ctx, func() error { return r.next.Delete(ctx, path) })
}

func (r *retryDriver) List(ctx context.Context, prefix string) ([]string, error) {
	var out []string
	err := r.retry(ctx, func() error {
		var e error
		out, e = r.next.List(ctx, prefix)
		return e
	})
	return out, err
}

func (r *retryDriver) ListMeta(ctx context.Context, prefix string) ([]ObjectMeta, error) {
	var out []ObjectMeta
	err := r.retry(ctx, func() error {
		var e error
		out, e = r.next.ListMeta(ctx, prefix)
		return e
	})
	return out, err
}

// CacheLayer adds a bounded in-memory read-through / write-through object cache.
func CacheLayer(maxEntries int) Layer {
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	return func(next StorageDriver) StorageDriver {
		return &cacheDriver{
			next:       next,
			maxEntries: maxEntries,
			entries:    make(map[string]StoredObject),
		}
	}
}

type cacheDriver struct {
	next       StorageDriver
	maxEntries int
	mu         sync.RWMutex
	entries    map[string]StoredObject
}

func (c *cacheDriver) store(path string, obj StoredObject) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= c.maxEntries {
		if _, exists := c.entries[path]; !exists {
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
	}
	cp := make([]byte, len(obj.Data))
	copy(cp, obj.Data)
	c.entries[path] = StoredObject{Data: cp, Version: obj.Version}
}

func (c *cacheDriver) Get(ctx context.Context, path string) (*StoredObject, error) {
	c.mu.RLock()
	if hit, ok := c.entries[path]; ok {
		cp := make([]byte, len(hit.Data))
		copy(cp, hit.Data)
		c.mu.RUnlock()
		return &StoredObject{Data: cp, Version: hit.Version}, nil
	}
	c.mu.RUnlock()

	obj, err := c.next.Get(ctx, path)
	if err != nil || obj == nil {
		return obj, err
	}
	c.store(path, *obj)
	return obj, nil
}

func (c *cacheDriver) Head(ctx context.Context, path string) (string, bool, error) {
	c.mu.RLock()
	if hit, ok := c.entries[path]; ok {
		c.mu.RUnlock()
		return hit.Version, true, nil
	}
	c.mu.RUnlock()
	return c.next.Head(ctx, path)
}

func (c *cacheDriver) Put(ctx context.Context, path string, data []byte, cond PutCondition) (string, error) {
	ver, err := c.next.Put(ctx, path, data, cond)
	if err != nil {
		c.mu.Lock()
		delete(c.entries, path)
		c.mu.Unlock()
		return "", err
	}
	c.store(path, StoredObject{Data: data, Version: ver})
	return ver, nil
}

func (c *cacheDriver) Delete(ctx context.Context, path string) error {
	if err := c.next.Delete(ctx, path); err != nil {
		return err
	}
	c.mu.Lock()
	delete(c.entries, path)
	c.mu.Unlock()
	return nil
}

func (c *cacheDriver) List(ctx context.Context, prefix string) ([]string, error) {
	return c.next.List(ctx, prefix)
}

func (c *cacheDriver) ListMeta(ctx context.Context, prefix string) ([]ObjectMeta, error) {
	return c.next.ListMeta(ctx, prefix)
}

// --- LocalDir Driver (cross-process flock + fsync atomic durability) ---

const lockFileName = ".stow.lock"

var (
	localDriverMu sync.Mutex
	tmpFileSeq    atomic.Uint64
)

func atomicWriteDurable(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	seq := tmpFileSeq.Add(1)
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.tmp.%d.%d", filepath.Base(target), os.Getpid(), seq))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

type localDriver struct {
	root     string
	lockPath string
}

func newLocalDriver(root string) (*localDriver, error) {
	if strings.TrimSpace(root) == "" {
		return nil, fmt.Errorf("%w: local root must not be empty", ErrInvalidArgument)
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	return &localDriver{
		root:     root,
		lockPath: filepath.Join(root, lockFileName),
	}, nil
}

func (d *localDriver) resolve(rel string) (string, error) {
	clean := strings.TrimPrefix(rel, "/")
	if clean == "" || strings.ContainsRune(clean, 0) {
		return "", fmt.Errorf("%w: unsafe path %q", ErrInvalidArgument, rel)
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == ".." || seg == "." || seg == lockFileName {
			return "", fmt.Errorf("%w: unsafe path %q", ErrInvalidArgument, rel)
		}
	}
	return filepath.Join(d.root, filepath.FromSlash(clean)), nil
}

func (d *localDriver) acquireLock() (func(), error) {
	localDriverMu.Lock()
	f, err := os.OpenFile(d.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		localDriverMu.Unlock()
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		localDriverMu.Unlock()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
		localDriverMu.Unlock()
	}, nil
}

func (d *localDriver) walkStartDir(normPrefix string) string {
	if normPrefix == "" {
		return d.root
	}
	trimmed := strings.TrimRight(normPrefix, "/")
	direct := filepath.Join(d.root, filepath.FromSlash(trimmed))
	if st, err := os.Stat(direct); err == nil && st.IsDir() {
		return direct
	}
	if idx := strings.LastIndexByte(trimmed, '/'); idx > 0 {
		parent := filepath.Join(d.root, filepath.FromSlash(trimmed[:idx]))
		if st, err := os.Stat(parent); err == nil && st.IsDir() {
			return parent
		}
	}
	return d.root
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

func (d *localDriver) Head(_ context.Context, path string) (string, bool, error) {
	full, err := d.resolve(path)
	if err != nil {
		return "", false, err
	}
	data, err := os.ReadFile(full)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return sha256Hex(data), true, nil
}

func (d *localDriver) Put(_ context.Context, path string, data []byte, cond PutCondition) (string, error) {
	full, err := d.resolve(path)
	if err != nil {
		return "", err
	}
	unlock, err := d.acquireLock()
	if err != nil {
		return "", err
	}
	defer unlock()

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
	if err := atomicWriteDurable(full, data, 0o600); err != nil {
		return "", err
	}
	return sha256Hex(data), nil
}

func (d *localDriver) Delete(_ context.Context, path string) error {
	full, err := d.resolve(path)
	if err != nil {
		return err
	}
	unlock, err := d.acquireLock()
	if err != nil {
		return err
	}
	defer unlock()

	if err := os.Remove(full); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (d *localDriver) List(_ context.Context, prefix string) ([]string, error) {
	norm := strings.TrimPrefix(prefix, "/")
	start := d.walkStartDir(norm)
	var out []string
	err := filepath.WalkDir(start, func(p string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		name := entry.Name()
		if name == lockFileName || strings.Contains(name, ".tmp.") {
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(d.root, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if strings.HasPrefix(relSlash, norm) {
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

func (d *localDriver) ListMeta(ctx context.Context, prefix string) ([]ObjectMeta, error) {
	paths, err := d.List(ctx, prefix)
	if err != nil {
		return nil, err
	}
	out := make([]ObjectMeta, 0, len(paths))
	for _, rel := range paths {
		full := filepath.Join(d.root, filepath.FromSlash(rel))
		data, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		out = append(out, ObjectMeta{Path: rel, Version: sha256Hex(data)})
	}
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
		client:    newPooledHTTPClient(),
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

	if len(query) > 0 {
		keys := make([]string, 0, len(query))
		for k := range query {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, awsEncodeSeg(k)+"="+awsEncodeSeg(query[k]))
		}
		canonicalQuery = strings.Join(parts, "&")
	}

	fullURL = fmt.Sprintf("%s://%s%s", u.Scheme, host, canonicalURI)
	if canonicalQuery != "" {
		fullURL += "?" + canonicalQuery
	}
	return fullURL, host, canonicalURI, canonicalQuery, nil
}

func (d *s3Driver) sign(req *http.Request, host, canonicalURI, canonicalQuery string, payload []byte, extra map[string]string) {
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := sha256Hex(payload)

	headers := map[string]string{
		"host":                 host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	for k, v := range extra {
		headers[strings.ToLower(k)] = strings.TrimSpace(v)
	}

	hKeys := make([]string, 0, len(headers))
	for k := range headers {
		hKeys = append(hKeys, k)
	}
	sort.Strings(hKeys)

	var canonHeaders strings.Builder
	for _, k := range hKeys {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(headers[k])
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(hKeys, ";")

	canonicalReq := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, d.region)
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, scope, sha256Hex([]byte(canonicalReq)))

	kDate := hmacSHA256([]byte("AWS4"+d.secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(d.region))
	kService := hmacSHA256(kRegion, []byte("s3"))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	sig := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))

	auth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", d.accessKey, scope, signedHeaders, sig)
	for k, v := range headers {
		if k != "host" {
			req.Header.Set(k, v)
		}
	}
	req.Host = host
	req.Header.Set("Authorization", auth)
}

func (d *s3Driver) Get(ctx context.Context, path string) (*StoredObject, error) {
	u, host, uri, q, err := d.buildURL(d.fullKey(path), nil)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	d.sign(req, host, uri, q, nil, nil)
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

func (d *s3Driver) Head(ctx context.Context, path string) (string, bool, error) {
	u, host, uri, q, err := d.buildURL(d.fullKey(path), nil)
	if err != nil {
		return "", false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
	if err != nil {
		return "", false, err
	}
	d.sign(req, host, uri, q, nil, nil)
	resp, err := d.client.Do(req)
	if err != nil {
		return "", false, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode == http.StatusNotFound {
		return "", false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", false, fmt.Errorf("stow: s3 HEAD %d", resp.StatusCode)
	}
	return strings.Trim(resp.Header.Get("ETag"), `"`), true, nil
}

func (d *s3Driver) Put(ctx context.Context, path string, data []byte, cond PutCondition) (string, error) {
	u, host, uri, q, err := d.buildURL(d.fullKey(path), nil)
	if err != nil {
		return "", err
	}
	extra := map[string]string{"content-type": "application/octet-stream"}
	switch cond.Kind {
	case PutIfAbsent:
		extra["if-none-match"] = "*"
	case PutIfMatch:
		extra["if-match"] = fmt.Sprintf(`"%s"`, strings.Trim(cond.Version, `"`))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	d.sign(req, host, uri, q, data, extra)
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
	u, host, uri, q, err := d.buildURL(d.fullKey(path), nil)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u, nil)
	if err != nil {
		return err
	}
	d.sign(req, host, uri, q, nil, nil)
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
	metas, err := d.ListMeta(ctx, prefix)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(metas))
	for i, m := range metas {
		out[i] = m.Path
	}
	return out, nil
}

func (d *s3Driver) ListMeta(ctx context.Context, prefix string) ([]ObjectMeta, error) {
	fullPrefix := d.fullKey(prefix)
	var out []ObjectMeta
	var token string
	for {
		qMap := map[string]string{"list-type": "2", "prefix": fullPrefix}
		if token != "" {
			qMap["continuation-token"] = token
		}
		u, host, uri, q, err := d.buildURL("", qMap)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		d.sign(req, host, uri, q, nil, nil)
		resp, err := d.client.Do(req)
		if err != nil {
			return nil, err
		}
		body, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("stow: s3 LIST %d: %s", resp.StatusCode, string(body))
		}
		var parsed struct {
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
			Contents              []struct {
				Key  string `xml:"Key"`
				ETag string `xml:"ETag"`
			} `xml:"Contents"`
		}
		if err := xml.Unmarshal(body, &parsed); err != nil {
			return nil, err
		}
		for _, item := range parsed.Contents {
			out = append(out, ObjectMeta{
				Path:    d.stripPrefix(item.Key),
				Version: strings.Trim(item.ETag, `"`),
			})
		}
		if !parsed.IsTruncated || parsed.NextContinuationToken == "" {
			break
		}
		token = parsed.NextContinuationToken
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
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
		client:  newPooledHTTPClient(),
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

func (d *githubDriver) Head(ctx context.Context, path string) (string, bool, error) {
	obj, err := d.Get(ctx, path)
	if err != nil || obj == nil {
		return "", false, err
	}
	return obj.Version, true, nil
}

func (d *githubDriver) Put(ctx context.Context, path string, data []byte, cond PutCondition) (string, error) {
	full := d.fullPath(path)
	var sha string
	switch cond.Kind {
	case PutIfMatch:
		sha = cond.Version
	case PutIfAbsent:
		// GitHub Contents API natively rejects creation when file exists without sha (422).
		sha = ""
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
	metas, err := d.ListMeta(ctx, prefix)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(metas))
	for i, m := range metas {
		out[i] = m.Path
	}
	return out, nil
}

func (d *githubDriver) ListMeta(ctx context.Context, prefix string) ([]ObjectMeta, error) {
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
			SHA  string `json:"sha"`
		} `json:"tree"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	var out []ObjectMeta
	for _, e := range parsed.Tree {
		if e.Type == "blob" && strings.HasPrefix(e.Path, fullPrefix) {
			out = append(out, ObjectMeta{
				Path:    d.stripPrefix(e.Path),
				Version: e.SHA,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}
