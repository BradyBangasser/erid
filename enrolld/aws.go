package attest

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/smallstep/pkcs7"
)

// awsDocument mirrors the fields of the EC2 instance identity document that
// we care about. AWS emits more; we ignore the rest deliberately.
type awsDocument struct {
	AccountID        string    `json:"accountId"`
	Region           string    `json:"region"`
	AvailabilityZone string    `json:"availabilityZone"`
	InstanceID       string    `json:"instanceId"`
	PendingTime      time.Time `json:"pendingTime"`
}

// AWS verifies EC2 instance identity documents.
//
// Use the /latest/dynamic/instance-identity/rsa2048 IMDS endpoint, not
// /pkcs7. The latter is signed with DSA, which the Go standard library will
// not verify.
//
// Note on replay: an instance identity document is static for the lifetime of
// the instance and is readable by anything that can reach IMDS on that host,
// including a compromised container with host network access. It is a proof of
// origin, not a proof of freshness. MaxLaunchAge bounds the window in which a
// captured document is useful; single-use enrollment in the store closes the
// rest. Set IMDS hop limit to 1 on your instances.
type AWS struct {
	// certsByRegion holds the AWS public certificate for each region.
	certsByRegion map[string]*x509.Certificate
	// MaxLaunchAge rejects documents whose instance launched longer ago than
	// this. Zero disables the check, which is not recommended.
	MaxLaunchAge time.Duration
	// AllowedAccounts, when non-empty, restricts enrollment to these AWS
	// account IDs.
	AllowedAccounts map[string]bool
}

// NewAWS loads AWS regional public certificates from a directory. Each file
// must be PEM and named "<region>.pem", e.g. "us-east-1.pem". Download them
// from the AWS documentation for the regions you operate in; they differ
// between commercial, GovCloud and China partitions.
func NewAWS(certDir string, maxLaunchAge time.Duration, allowedAccounts []string) (*AWS, error) {
	entries, err := os.ReadDir(certDir)
	if err != nil {
		return nil, fmt.Errorf("reading aws cert dir: %w", err)
	}

	certs := make(map[string]*x509.Certificate)
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".pem") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(certDir, name))
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", name, err)
		}
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, fmt.Errorf("%s: not valid PEM", name)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		certs[strings.TrimSuffix(name, ".pem")] = cert
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no AWS certificates found in %s", certDir)
	}

	allowed := make(map[string]bool, len(allowedAccounts))
	for _, a := range allowedAccounts {
		if a != "" {
			allowed[a] = true
		}
	}

	return &AWS{
		certsByRegion:   certs,
		MaxLaunchAge:    maxLaunchAge,
		AllowedAccounts: allowed,
	}, nil
}

// Platform implements Verifier.
func (a *AWS) Platform() string { return "aws" }

// Verify implements Verifier. att.Blob is the base64 PKCS7 blob exactly as
// IMDS returns it (no PEM armour, newlines tolerated). SourceIP is unused:
// the AWS signature is the proof.
func (a *AWS) Verify(_ context.Context, att Attestation) (*Identity, error) {
	clean := strings.Join(strings.Fields(string(att.Blob)), "")
	der, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, ErrInvalidAttestation
	}

	p7, err := pkcs7.Parse(der)
	if err != nil {
		return nil, ErrInvalidAttestation
	}

	// Parse the payload first so we know which regional certificate to trust.
	// The content is not yet trusted at this point; it is only used to select
	// a key, and verification below is what makes it authoritative.
	var doc awsDocument
	if err := json.Unmarshal(p7.Content, &doc); err != nil {
		return nil, ErrInvalidAttestation
	}

	cert, ok := a.certsByRegion[doc.Region]
	if !ok {
		return nil, fmt.Errorf("%w: no certificate for region %q", ErrInvalidAttestation, doc.Region)
	}

	// AWS ships a detached signature; supply the certificate ourselves rather
	// than trusting one embedded in the blob.
	p7.Certificates = []*x509.Certificate{cert}
	if err := p7.Verify(); err != nil {
		return nil, ErrInvalidAttestation
	}

	if doc.InstanceID == "" || doc.AccountID == "" {
		return nil, ErrInvalidAttestation
	}
	if len(a.AllowedAccounts) > 0 && !a.AllowedAccounts[doc.AccountID] {
		return nil, fmt.Errorf("%w: account %s not permitted", ErrInvalidAttestation, doc.AccountID)
	}
	if a.MaxLaunchAge > 0 && time.Since(doc.PendingTime) > a.MaxLaunchAge {
		return nil, ErrStaleAttestation
	}

	return &Identity{
		Platform:   "aws",
		Region:     doc.Region,
		Zone:       doc.AvailabilityZone,
		InstanceID: doc.InstanceID,
		Account:    doc.AccountID,
		LaunchedAt: doc.PendingTime,
	}, nil
}
