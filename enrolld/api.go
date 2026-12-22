// Package api serves the enrollment HTTP endpoints.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/hlog"
)

// Server wires the pieces together.
type Server struct {
	Attest  *Registry
	Naming  *Allocator
	Store   Store
	Minter  *Minter
	Proxies *TrustedProxies
	// Datacenter maps verified platform and region onto a Consul datacenter.
	Datacenter func(platform, region string) string
	Log        zerolog.Logger
}

type enrollRequest struct {
	Platform    string `json:"platform"`
	Role        string `json:"role"`
	Attestation string `json:"attestation"`
}

type enrollResponse struct {
	FQDN       string `json:"fqdn"`
	Role       string `json:"role"`
	Platform   string `json:"platform"`
	Region     string `json:"region"`
	Zone       string `json:"zone,omitempty"`
	Country    string `json:"country,omitempty"`
	Datacenter string `json:"datacenter"`
	InstanceID string `json:"instance_id"`
	CAToken    string `json:"ca_token"`
	Reenrolled bool   `json:"reenrolled"`
}

type errorResponse struct {
	Error string `json:"error"`
}

// Routes returns the handler with middleware applied.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/enroll", s.handleEnroll)
	mux.HandleFunc("DELETE /v1/enroll/{platform}/{instance_id}", s.handleRelease)
	mux.HandleFunc("GET /v1/nodes", s.handleList)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	h := hlog.NewHandler(s.Log)(
		hlog.RequestIDHandler("req_id", "X-Request-Id")(
			hlog.AccessHandler(func(r *http.Request, status, size int, dur time.Duration) {
				hlog.FromRequest(r).Info().
					Str("method", r.Method).
					Str("path", r.URL.Path).
					Int("status", status).
					Dur("duration", dur).
					Msg("request")
			})(mux),
		),
	)
	return h
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// fail logs the real reason and returns a deliberately vague message. Callers
// presenting bad attestations learn only that it failed, never why.
func fail(w http.ResponseWriter, log *zerolog.Logger, status int, err error, public string) {
	log.Warn().Err(err).Int("status", status).Msg("request rejected")
	writeJSON(w, status, errorResponse{Error: public})
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	log := hlog.FromRequest(r)
	ctx := r.Context()

	var req enrollRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		fail(w, log, http.StatusBadRequest, err, "malformed request")
		return
	}
	if req.Platform == "" || req.Role == "" || req.Attestation == "" {
		fail(w, log, http.StatusBadRequest,
			errors.New("missing field"), "platform, role and attestation are required")
		return
	}

	// 1. Verify. Nothing below this line trusts anything the caller said
	//    except the requested role, which is checked against the allowlist.
	srcIP := s.Proxies.ClientIP(r)
	id, err := s.Attest.Verify(ctx, req.Platform, Attestation{
		Blob:     []byte(req.Attestation),
		SourceIP: srcIP,
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrUnsupportedPlatform):
			fail(w, log, http.StatusBadRequest, err, "unsupported platform")
		case errors.Is(err, ErrStaleAttestation):
			fail(w, log, http.StatusUnauthorized, err, "attestation expired")
		case errors.Is(err, ErrInvalidAttestation):
			fail(w, log, http.StatusUnauthorized, err, "attestation rejected")
		default:
			fail(w, log, http.StatusServiceUnavailable, err, "verification unavailable")
		}
		return
	}

	log.Info().
		Str("platform", id.Platform).
		Str("region", id.Region).
		Str("country", id.Country).
		Str("instance_id", id.InstanceID).
		Str("account", id.Account).
		Str("role", req.Role).
		Str("source_ip", srcIP.String()).
		Msg("attestation verified")

	// 2. Idempotent path: this instance already has a name. Reissue a token
	//    for it rather than allocating a second name. Nodes hit this whenever
	//    they reboot or a cert renewal races a restart.
	if existing, err := s.Store.ByInstance(ctx, id.Platform, id.InstanceID); err == nil {
		if existing.Role != strings.ToLower(req.Role) {
			// Role is immutable. A changed role means either a
			// misconfiguration or an instance ID being reused.
			fail(w, log, http.StatusConflict,
				errors.New("role change attempted"), "instance already enrolled with a different role")
			return
		}
		if err := s.Store.Touch(ctx, id.Platform, id.InstanceID); err != nil {
			log.Warn().Err(err).Msg("touch failed")
		}
		s.issue(w, log, existing, true)
		return
	} else if !errors.Is(err, ErrNotFound) {
		fail(w, log, http.StatusServiceUnavailable, err, "store unavailable")
		return
	}

	// 3. Allocate. Candidates widen the short ID on genuine collision.
	candidates, err := s.Naming.Candidates(req.Role, id.Platform, id.Region, id.InstanceID)
	if err != nil {
		fail(w, log, http.StatusBadRequest, err, "cannot derive a name for that role")
		return
	}

	now := time.Now().UTC()
	for _, fqdn := range candidates {
		rec := &Record{
			FQDN:       fqdn,
			Role:       strings.ToLower(req.Role),
			Platform:   id.Platform,
			Region:     id.Region,
			Zone:       id.Zone,
			Country:    id.Country,
			InstanceID: id.InstanceID,
			Account:    id.Account,
			Datacenter: s.Datacenter(id.Platform, id.Region),
			EnrolledAt: now,
			LastSeenAt: now,
		}
		ok, err := s.Store.Claim(ctx, rec)
		if err != nil {
			fail(w, log, http.StatusServiceUnavailable, err, "store unavailable")
			return
		}
		if ok {
			log.Info().Str("fqdn", fqdn).Msg("name allocated")
			s.issue(w, log, rec, false)
			return
		}
		log.Warn().Str("fqdn", fqdn).Msg("name collision, widening short id")
	}

	fail(w, log, http.StatusConflict,
		errors.New("all candidates taken"), "could not allocate a name")
}

// issue mints the CA token and writes the response.
func (s *Server) issue(w http.ResponseWriter, log *zerolog.Logger, rec *Record, reenrolled bool) {
	token, err := s.Minter.Mint(rec.FQDN)
	if err != nil {
		fail(w, log, http.StatusInternalServerError, err, "could not issue certificate token")
		return
	}
	writeJSON(w, http.StatusOK, enrollResponse{
		FQDN:       rec.FQDN,
		Role:       rec.Role,
		Platform:   rec.Platform,
		Region:     rec.Region,
		Zone:       rec.Zone,
		Country:    rec.Country,
		Datacenter: rec.Datacenter,
		InstanceID: rec.InstanceID,
		CAToken:    token,
		Reenrolled: reenrolled,
	})
}

// handleRelease frees a name on scale-in. This endpoint is for operators and
// the autoscaler, not for nodes, and must be protected by mTLS at the ingress.
func (s *Server) handleRelease(w http.ResponseWriter, r *http.Request) {
	log := hlog.FromRequest(r)
	platform := r.PathValue("platform")
	instanceID := r.PathValue("instance_id")

	err := s.Store.Release(r.Context(), platform, instanceID)
	switch {
	case errors.Is(err, ErrNotFound):
		// Deregistration must be idempotent: the autoscaler will retry, and a
		// second delete is a success, not an error.
		w.WriteHeader(http.StatusNoContent)
	case err != nil:
		fail(w, log, http.StatusServiceUnavailable, err, "store unavailable")
	default:
		log.Info().Str("platform", platform).Str("instance_id", instanceID).Msg("released")
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	log := hlog.FromRequest(r)
	recs, err := s.Store.List(r.Context())
	if err != nil {
		fail(w, log, http.StatusServiceUnavailable, err, "store unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": recs, "count": len(recs)})
}

// Shutdown is a convenience for main's graceful stop.
func Shutdown(ctx context.Context, srv *http.Server) error {
	return srv.Shutdown(ctx)
}
