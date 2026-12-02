package stow

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type GitHubDeviceChallenge struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

type DevicePollResult struct {
	Pending     bool
	SlowDown    bool
	AccessToken string
}

// StartGitHubDeviceFlow initiates GitHub OAuth Device Flow (`repo` scope).
func StartGitHubDeviceFlow(ctx context.Context, clientID string) (*GitHubDeviceChallenge, error) {
	body, _ := json.Marshal(map[string]string{
		"client_id": clientID,
		"scope":     "repo",
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://github.com/login/device/code", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "stow-sdk")

	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("stow: github device flow %d: %s", resp.StatusCode, string(raw))
	}
	var ch GitHubDeviceChallenge
	if err := json.Unmarshal(raw, &ch); err != nil {
		return nil, err
	}
	return &ch, nil
}

// PollGitHubDeviceToken checks once whether the user completed browser authorization.
func PollGitHubDeviceToken(ctx context.Context, clientID, deviceCode string) (*DevicePollResult, error) {
	body, _ := json.Marshal(map[string]string{
		"client_id":   clientID,
		"device_code": deviceCode,
		"grant_type":  "urn:ietf:params:oauth:grant-type:device_code",
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://github.com/login/oauth/access_token", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "stow-sdk")

	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("stow: github token poll %d: %s", resp.StatusCode, string(raw))
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	if parsed.AccessToken != "" {
		return &DevicePollResult{AccessToken: parsed.AccessToken}, nil
	}
	switch parsed.Error {
	case "authorization_pending":
		return &DevicePollResult{Pending: true}, nil
	case "slow_down":
		return &DevicePollResult{Pending: true, SlowDown: true}, nil
	default:
		return nil, fmt.Errorf("stow: github device flow error: %s", parsed.Error)
	}
}

// ProvisionGitHubVault resolves the authenticated GitHub user, auto-creates a private
// repository if missing, and optionally saves the shared VaultProfile.
func ProvisionGitHubVault(ctx context.Context, token, repoName, passphrase string, saveDefault bool) (*VaultProfile, error) {
	client := &http.Client{Timeout: 20 * time.Second}
	doJSON := func(method, u string, payload any) (int, []byte, error) {
		var r io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			r = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(ctx, method, u, r)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", "stow-sdk")
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw, nil
	}

	status, raw, err := doJSON(http.MethodGet, "https://api.github.com/user", nil)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("stow: github user %d: %s", status, string(raw))
	}
	var user struct {
		Login string `json:"login"`
	}
	if err := json.Unmarshal(raw, &user); err != nil {
		return nil, err
	}

	branch := "main"
	checkStatus, checkRaw, err := doJSON(http.MethodGet, fmt.Sprintf("https://api.github.com/repos/%s/%s", user.Login, repoName), nil)
	if err != nil {
		return nil, err
	}
	if checkStatus == http.StatusNotFound {
		cStatus, cRaw, err := doJSON(http.MethodPost, "https://api.github.com/user/repos", map[string]any{
			"name":        repoName,
			"private":     true,
			"auto_init":   true,
			"description": "Private Stow sync vault (auto-provisioned)",
		})
		if err != nil {
			return nil, err
		}
		if cStatus < 200 || cStatus >= 300 {
			return nil, fmt.Errorf("stow: github create repo %d: %s", cStatus, string(cRaw))
		}
		var created struct {
			DefaultBranch string `json:"default_branch"`
		}
		if json.Unmarshal(cRaw, &created) == nil && created.DefaultBranch != "" {
			branch = created.DefaultBranch
		}
	} else {
		var existing struct {
			DefaultBranch string `json:"default_branch"`
		}
		if json.Unmarshal(checkRaw, &existing) == nil && existing.DefaultBranch != "" {
			branch = existing.DefaultBranch
		}
	}

	enc := EncryptionNone()
	if passphrase != "" {
		enc, _, err = EncryptionFromPassphrase(passphrase)
		if err != nil {
			return nil, err
		}
	}
	prof := NewVaultProfile(BackendConfig{
		Type:   "github",
		Owner:  user.Login,
		Repo:   repoName,
		Branch: branch,
		Token:  token,
	}, enc)
	if saveDefault {
		if _, err := prof.SaveDefault(); err != nil {
			return nil, err
		}
	}
	return prof, nil
}

// CloudflareR2TokenURL returns a pre-filled Cloudflare dashboard link for creating an R2 API token.
func CloudflareR2TokenURL() string {
	return "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22workers_r2%22%2C%22type%22%3A%22edit%22%7D%5D&name=Stow+Sync+Vault"
}

// ProvisionCloudflareR2 auto-discovers account_id, creates the R2 bucket if absent,
// and saves a ready-to-use VaultProfile.
func ProvisionCloudflareR2(ctx context.Context, cfAPIToken, bucketName, r2AccessKey, r2SecretKey, passphrase string, saveDefault bool) (*VaultProfile, error) {
	client := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.cloudflare.com/client/v4/accounts?per_page=1", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+cfAPIToken)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("stow: cloudflare accounts %d: %s", resp.StatusCode, string(raw))
	}
	var accResp struct {
		Success bool `json:"success"`
		Result  []struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &accResp); err != nil {
		return nil, err
	}
	if !accResp.Success || len(accResp.Result) == 0 {
		return nil, fmt.Errorf("stow: cloudflare token returned no accessible accounts")
	}
	accountID := accResp.Result[0].ID

	bBody, _ := json.Marshal(map[string]string{"name": bucketName})
	bReq, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("https://api.cloudflare.com/client/v4/accounts/%s/r2/buckets", accountID), bytes.NewReader(bBody))
	if err != nil {
		return nil, err
	}
	bReq.Header.Set("Authorization", "Bearer "+cfAPIToken)
	bReq.Header.Set("Content-Type", "application/json")
	bResp, err := client.Do(bReq)
	if err != nil {
		return nil, err
	}
	bRaw, _ := io.ReadAll(bResp.Body)
	bResp.Body.Close()
	if bResp.StatusCode != http.StatusConflict && (bResp.StatusCode < 200 || bResp.StatusCode >= 300) {
		return nil, fmt.Errorf("stow: cloudflare create bucket %d: %s", bResp.StatusCode, string(bRaw))
	}

	enc := EncryptionNone()
	if passphrase != "" {
		enc, _, err = EncryptionFromPassphrase(passphrase)
		if err != nil {
			return nil, err
		}
	}
	pathStyle := true
	prof := NewVaultProfile(BackendConfig{
		Type:            "s3",
		Endpoint:        fmt.Sprintf("https://%s.r2.cloudflarestorage.com", accountID),
		Region:          "auto",
		Bucket:          bucketName,
		AccessKeyID:     r2AccessKey,
		SecretAccessKey: r2SecretKey,
		PathStyle:       &pathStyle,
	}, enc)
	if saveDefault {
		if _, err := prof.SaveDefault(); err != nil {
			return nil, err
		}
	}
	return prof, nil
}

// InitLocalVault creates a local-directory VaultProfile (for local-folder sync or tests).
func InitLocalVault(root, passphrase string, saveDefault bool) (*VaultProfile, error) {
	enc := EncryptionNone()
	var err error
	if passphrase != "" {
		enc, _, err = EncryptionFromPassphrase(passphrase)
		if err != nil {
			return nil, err
		}
	}
	prof := NewVaultProfile(BackendConfig{Type: "local", Root: root}, enc)
	if saveDefault {
		if _, err := prof.SaveDefault(); err != nil {
			return nil, err
		}
	}
	return prof, nil
}
