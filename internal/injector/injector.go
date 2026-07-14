// Package injector decrypts credentials and injects them into outgoing requests.
package injector

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/GoGoDrClaw/cred-proxy/internal/crypto"
	"github.com/GoGoDrClaw/cred-proxy/internal/model"
	"github.com/GoGoDrClaw/cred-proxy/internal/oauth"
	"github.com/hashicorp/vault-client-go"
)

// Injector decrypts secrets and modifies outgoing requests to include
// the appropriate credentials.
type Injector struct {
	vault      *vault.Client
	transitKey string
	oauthCache *oauth.Cache
}

// New creates an Injector.
func New(vc *vault.Client, transitKey string, oauthCache *oauth.Cache) *Injector {
	return &Injector{
		vault:      vc,
		transitKey: transitKey,
		oauthCache: oauthCache,
	}
}

// Inject decrypts the secret's credential and applies it to outReq.
// outReq is the request that will be sent to the upstream API.
func (inj *Injector) Inject(ctx context.Context, s *model.Secret, outReq *http.Request) error {
	plaintext, err := crypto.Decrypt(ctx, inj.vault, inj.transitKey, s.EncryptedValue, s.EncryptedDEK)
	if err != nil {
		return fmt.Errorf("decrypt credential: %w", err)
	}
	defer zeroBytes(plaintext)

	switch s.CredType {
	case model.CredTypeBearer:
		return injectBearer(plaintext, s.InjectConfig, outReq)
	case model.CredTypeBasic:
		return injectBasic(plaintext, outReq)
	case model.CredTypeAPIKey:
		return injectAPIKey(plaintext, s.InjectConfig, outReq)
	case model.CredTypeQuery:
		return injectQuery(plaintext, s.InjectConfig, outReq)
	case model.CredTypeCookie:
		return injectCookie(plaintext, s.InjectConfig, outReq)
	case model.CredTypeOAuth2:
		return inj.injectOAuth2(ctx, plaintext, s, outReq)
	case model.CredTypeCustom:
		return injectCustom(plaintext, outReq)
	default:
		return fmt.Errorf("unknown cred_type %q", s.CredType)
	}
}

func injectBearer(plaintext []byte, cfg model.InjectConfig, r *http.Request) error {
	var cred model.BearerCredential
	if err := json.Unmarshal(plaintext, &cred); err != nil {
		return fmt.Errorf("unmarshal bearer credential: %w", err)
	}
	if cfg.Template != "" {
		r.Header.Set("Authorization", strings.ReplaceAll(cfg.Template, "{token}", cred.Token))
	} else {
		r.Header.Set("Authorization", "Bearer "+cred.Token)
	}
	return nil
}

func injectBasic(plaintext []byte, r *http.Request) error {
	var cred model.BasicCredential
	if err := json.Unmarshal(plaintext, &cred); err != nil {
		return fmt.Errorf("unmarshal basic credential: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(cred.Username + ":" + cred.Password))
	r.Header.Set("Authorization", "Basic "+encoded)
	return nil
}

func injectAPIKey(plaintext []byte, cfg model.InjectConfig, r *http.Request) error {
	var cred model.APIKeyCredential
	if err := json.Unmarshal(plaintext, &cred); err != nil {
		return fmt.Errorf("unmarshal apikey credential: %w", err)
	}
	headerName := cfg.HeaderName
	if headerName == "" {
		headerName = "X-Api-Key"
	}
	r.Header.Set(headerName, cred.Key)
	return nil
}

func injectQuery(plaintext []byte, cfg model.InjectConfig, r *http.Request) error {
	var cred model.QueryCredential
	if err := json.Unmarshal(plaintext, &cred); err != nil {
		return fmt.Errorf("unmarshal query credential: %w", err)
	}
	paramName := cfg.QueryParam
	if paramName == "" {
		paramName = "api_key"
	}
	q := r.URL.Query()
	q.Set(paramName, cred.Value)
	r.URL.RawQuery = q.Encode()
	return nil
}

func injectCookie(plaintext []byte, cfg model.InjectConfig, r *http.Request) error {
	var cred model.CookieCredential
	if err := json.Unmarshal(plaintext, &cred); err != nil {
		return fmt.Errorf("unmarshal cookie credential: %w", err)
	}
	name := cfg.CookieName
	if name == "" {
		name = "session"
	}
	existing := r.Header.Get("Cookie")
	cookie := name + "=" + cred.Value
	if existing != "" {
		cookie = existing + "; " + cookie
	}
	r.Header.Set("Cookie", cookie)
	return nil
}

func (inj *Injector) injectOAuth2(ctx context.Context, plaintext []byte, s *model.Secret, r *http.Request) error {
	var cred model.OAuth2Credential
	if err := json.Unmarshal(plaintext, &cred); err != nil {
		return fmt.Errorf("unmarshal oauth2 credential: %w", err)
	}
	token, err := inj.oauthCache.Token(ctx, s.ID, &cred)
	if err != nil {
		return fmt.Errorf("get oauth2 token: %w", err)
	}
	r.Header.Set("Authorization", "Bearer "+token)
	return nil
}

func injectCustom(plaintext []byte, r *http.Request) error {
	var cred model.CustomCredential
	if err := json.Unmarshal(plaintext, &cred); err != nil {
		return fmt.Errorf("unmarshal custom credential: %w", err)
	}
	for k, v := range cred.Headers {
		r.Header.Set(k, v)
	}
	return nil
}

// zeroBytes overwrites a byte slice with zeros to reduce the window during
// which plaintext credentials are in memory.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
