// Package ca mints single-use step-ca provisioning tokens.
//
// The token is bound to exactly one subject and SAN set, so step-ca will sign
// that name and nothing else. This is what makes the naming hierarchy
// enforceable: without it you would have to set disableCustomSANs=false on a
// cloud provisioner, at which point any instance could request any name.
package ca

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// tokenClaims is step-ca's expected JWK provisioner token payload.
type tokenClaims struct {
	Audience  string   `json:"aud"`
	Issuer    string   `json:"iss"`
	Subject   string   `json:"sub"`
	SANs      []string `json:"sans,omitempty"`
	IssuedAt  int64    `json:"iat"`
	NotBefore int64    `json:"nbf"`
	Expiry    int64    `json:"exp"`
	JWTID     string   `json:"jti"`
}

// Minter signs step-ca provisioning tokens.
type Minter struct {
	signer      jose.Signer
	audience    string
	provisioner string
	ttl         time.Duration
}

// NewMinter loads a JWK private key from disk.
//
// keyPath must be an unencrypted JWK containing the private half of a key
// registered as a JWK provisioner in step-ca's ca.json. Deliver it as a Nomad
// template from your secrets store, never bake it into an image, and give the
// provisioner the tightest possible certificate template.
//
// caURL is the CA base URL; audience becomes caURL + "/1.0/sign".
func NewMinter(keyPath, caURL, provisioner string, ttl time.Duration) (*Minter, error) {
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("reading provisioner key: %w", err)
	}

	var jwk jose.JSONWebKey
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return nil, fmt.Errorf("parsing provisioner key: %w", err)
	}
	if !jwk.Valid() || jwk.IsPublic() {
		return nil, fmt.Errorf("provisioner key must be a valid private JWK")
	}

	alg := jose.SignatureAlgorithm(jwk.Algorithm)
	if alg == "" {
		alg = jose.ES256
	}

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: alg, Key: &jwk},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		return nil, fmt.Errorf("building signer: %w", err)
	}

	if ttl <= 0 {
		ttl = 5 * time.Minute
	}

	return &Minter{
		signer:      signer,
		audience:    fmt.Sprintf("%s/1.0/sign", trimSlash(caURL)),
		provisioner: provisioner,
		ttl:         ttl,
	}, nil
}

// Mint returns a token authorising a certificate for exactly fqdn.
//
// The token TTL should be short — long enough for a node to finish booting,
// no longer. step-ca enforces single use by jti, so a leaked token that has
// already been redeemed is inert.
func (m *Minter) Mint(fqdn string, extraSANs ...string) (string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generating nonce: %w", err)
	}

	now := time.Now()
	sans := append([]string{fqdn}, extraSANs...)

	claims := tokenClaims{
		Audience:  m.audience,
		Issuer:    m.provisioner,
		Subject:   fqdn,
		SANs:      sans,
		IssuedAt:  now.Unix(),
		NotBefore: now.Unix(),
		Expiry:    now.Add(m.ttl).Unix(),
		// Random, not sortable: step-ca uses jti solely for replay rejection,
		// so unpredictability is the property that matters here.
		JWTID: hex.EncodeToString(nonce),
	}

	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("encoding claims: %w", err)
	}

	sig, err := m.signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("signing token: %w", err)
	}
	return sig.CompactSerialize()
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}
