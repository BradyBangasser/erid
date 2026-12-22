# enrolld

Verifies platform instance identity, allocates canonical DNS names, and issues
single-use step-ca tokens scoped to exactly those names.

```
{role}-{shortid}.{region}.{platform}.infra.bangasser.dev
worker-a3f9c2.us-east-1.aws.infra.bangasser.dev
worker-7b2e11.fsn1.hetzner.infra.bangasser.dev
```

| Platform | Proof | Strength |
|---|---|---|
| `gcp` | Google-signed JWT, audience-bound, expiring | Strongest |
| `aws` | AWS-signed identity document | Strong; static, so no freshness |
| `hetzner` | Cloud API lookup + source address match | Moderate; no signature exists |
| `onprem` | Per-site pre-shared HMAC key | Weakest; key holder can claim any ID |

## Why it mints CA tokens

step-ca has native `aws`/`gcp`/`azure` provisioners that verify the same
documents. They constrain SANs to what the platform reports, so using a custom
naming hierarchy with them requires `disableCustomSANs: false` — at which point
any instance can request any name and the hierarchy stops being enforceable.

enrolld instead verifies the attestation itself and mints a JWK token bound to
one subject and SAN set. step-ca will sign that name and nothing else. The cost
is that enrolld holds a provisioner key; scope that provisioner's certificate
template as tightly as possible.

## API

```
POST   /v1/enroll                              -> 200 {fqdn, ca_token, datacenter, ...}
DELETE /v1/enroll/{platform}/{instance_id}     -> 204
GET    /v1/nodes                               -> 200 {nodes: [...], count: n}
GET    /healthz                                -> 200
```

`POST /v1/enroll` is idempotent per instance: a node that reboots or retries
gets its existing name back with a fresh token, not a second allocation.
`DELETE` is idempotent too, because the autoscaler will retry.

Role is immutable once enrolled. A role change returns 409 — that is either a
misconfiguration or a reused instance ID, and both deserve a human.

## Node side

**AWS.** Use the `rsa2048` endpoint, not `pkcs7`; the latter is DSA-signed and
Go will not verify it.

```bash
TOK=$(curl -sX PUT http://169.254.169.254/latest/api/token \
  -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')
ATT=$(curl -s -H "X-aws-ec2-metadata-token: $TOK" \
  http://169.254.169.254/latest/dynamic/instance-identity/rsa2048)

curl -sX POST https://enroll.internal/v1/enroll \
  -d "$(jq -n --arg a "$ATT" '{platform:"aws",role:"worker",attestation:$a}')"
```

**GCP.** `format=full` is required; without it the `compute_engine` claims are
absent and verification fails.

```bash
ATT=$(curl -s -H 'Metadata-Flavor: Google' \
  "http://metadata/computeMetadata/v1/instance/service-accounts/default/identity?audience=https://enroll.internal&format=full")
```

**Hetzner.** The metadata service is unsigned, so the server ID alone proves
nothing. Send it anyway — enrolld checks it against the Cloud API and requires
the request to arrive from that server's address.

```bash
ID=$(curl -s http://169.254.169.254/hetzner/v1/metadata/instance-id)
curl -sX POST https://enroll.bangasser.dev/v1/enroll \
  -d "$(jq -n --arg i "$ID" \
       '{platform:"hetzner",role:"worker",attestation:({instance_id:$i}|tostring)}')"
```

**On-prem.** HMAC-SHA256 over `SigningString(site, instance_id, issued_at)`
with the per-site key. See `internal/attest/onprem.go`. Hetzner Robot
(dedicated servers) has no Cloud API record and belongs here, not under
`hetzner`.

Then set the hostname and redeem the token:

```bash
FQDN=$(jq -r .fqdn  <<<"$RESP")
CATOK=$(jq -r .ca_token <<<"$RESP")
hostnamectl set-hostname "$FQDN"
step ca certificate "$FQDN" /etc/ssl/node.crt /etc/ssl/node.key --token "$CATOK"
```

## Running

```bash
enrolld serve \
  --suffix infra.bangasser.dev \
  --roles server,worker,ingress \
  --ca-url https://ca.internal \
  --ca-provisioner enrolld \
  --ca-key-path /secrets/provisioner.jwk \
  --aws-cert-dir /etc/enrolld/aws \
  --aws-accounts 123456789012 \
  --gcp-audience https://enroll.internal \
  --hetzner-token "$HCLOUD_TOKEN" \
  --hetzner-labels enroll=true \
  --trusted-proxies 10.1.0.0/24 \
  --consul-addr 127.0.0.1:8500
```

Every flag has an `ENROLLD_*` environment equivalent. Only the platforms you
configure are enabled — omit `--gcp-audience` and GCP enrollment is off rather
than broken.

AWS regional certificates go in `--aws-cert-dir` as `<region>.pem`, one per
region you operate in. They differ between commercial, GovCloud and China
partitions.

## Security notes

**Do not expose `DELETE` or `GET /v1/nodes` to nodes.** Put them behind mTLS at
the ingress. Only `POST /v1/enroll` should be reachable by an unenrolled host.

**Hetzner nodes must enroll before joining the tailnet.** There is no signed
identity document — Hetzner has no instance IAM — so the only available proof
is control of the server's public address. Once Tailscale is up the source
address is a tailnet IP and the check cannot work. Hetzner nodes therefore
enroll over the public path first, then join the tailnet with the name they
were given.

**Set `--trusted-proxies` if enrolld runs behind Traefik.** X-Forwarded-For is
attacker-controlled. Without a trusted-proxy list the header is ignored
entirely (safe but wrong behind a proxy, since every request then appears to
come from the ingress); with one, only the ingress may set it. Getting this
wrong turns the Hetzner check into "trust whatever the caller claims".

**AWS documents prove origin, not freshness.** An instance identity document is
static for the instance's lifetime and readable by anything that can reach IMDS
on that host. `--aws-max-age` bounds the useful window; set the IMDS hop limit
to 1 so containers cannot read it. GCP's JWT carries an expiry and audience, so
it does not have this problem.

**On-prem is weaker than cloud attestation** and cannot be made equivalent
without hardware attestation. Anyone with a site key can enroll an arbitrary
instance ID at that site. Use one key per site, never a global key.

**No ULIDs here, deliberately.** Every identifier is either derived
deterministically from verified identity (the short ID, so retries converge) or
must be unpredictable rather than sortable (the step-ca `jti`, which exists
only for replay rejection). Request IDs come from zerolog's `hlog`. If you later
add an append-only audit log, that is where a ULID would earn its place.

## Build

```bash
go mod tidy
go build ./cmd/enrolld
go test ./...
```
