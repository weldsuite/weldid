# Deploying WeldID

WeldID runs as one Deployment of the `weldid` image, installed with the Helm
chart in `deploy/helm/weldid`, next to the `weldsuite` chart: on WeldSuite's EU
clusters (Hetzner, Flux) and on self-hosted installs. It needs Postgres, an SMTP
relay and an ingress controller; Valkey and the Prometheus Operator are
optional.

| What | Where |
|---|---|
| Image | `ghcr.io/weldsuite/weldid:X.Y.Z` (linux/amd64, linux/arm64; distroless, uid 65532) |
| Chart | `oci://ghcr.io/weldsuite/charts/weldid` version `X.Y.Z` (appVersion `X.Y.Z`) |
| Built by | `.github/workflows/release.yml`, on a tag `vX.Y.Z` |
| Config | `weldid.toml`, rendered by the chart from its values into a ConfigMap |
| Secrets | `WELDID_*` environment variables, from Secrets you create (the chart creates none) |

The image's command defaults to `weldid serve --config /etc/weldid/weldid.toml`.
The chart also runs `weldid check-config` and `weldid migrate` as a Helm hook
before every install and upgrade.

## Listeners

| Port | Name | Serves | Exposed |
|---|---|---|---|
| 8080 | `http` | OIDC, sign-in pages, account pages, admin API, for both issuers. Answers `421` to any `Host` but `publicUrl`'s | Through the Ingress, on `publicUrl`'s host |
| 9090 | `ops` | `/healthz`, `/readyz`, `/metrics` | Never; probes and Prometheus only |

The issuers are `publicUrl` (platform) and `publicUrl/staff` (staff), on the
same host.

## Secrets

Every secret is an environment variable read from a key of an existing Secret
(`secrets` in `values.yaml`). By default all of them come from one Secret,
`weldid-env`, under the variable's own name; each entry can name another Secret
and key.

| Variable | Value | Required |
|---|---|---|
| `WELDID_DATABASE_URL` | `postgres://weldid:<password>@<host>:5432/weldid?sslmode=require` | yes |
| `WELDID_MASTER_KEY` | 32 random bytes, base64 (`openssl rand -base64 32`). Seals the signing keys' private halves (and later TOTP and federation secrets). **Back it up outside the cluster**: lose it and WeldID can't use any key it has made | yes |
| `WELDID_SMTP_URL` | `smtp://user:password@host:587` (STARTTLS, required) or `smtps://user:password@host:465`. A relay inside the cluster without TLS (a Service name, `*.svc`, `*.cluster.local`, localhost) takes `?tls=none` | yes |
| `WELDID_VALKEY_URL` | `redis://default:<password>@host:6379`, with `secrets.valkeyUrl.enabled: true`. Without it each replica counts rate limits on its own | no |
| `WELDID_CLIENT_SECRET_<ID>` | The secret of each `client_secret_basic` or `client_secret_post` client. `<ID>` is the client id upper-cased with every character outside `A-Z0-9` as `_` (`weldsuite-admin` → `WELDID_CLIENT_SECRET_WELDSUITE_ADMIN`). At least 32 random characters (`openssl rand -hex 32`) | per client |
| `WELDID_SOCIAL_<ISSUER>_<PROVIDER>_SECRET` | The client secret WeldID has at Google or Microsoft (`WELDID_SOCIAL_PLATFORM_GOOGLE_SECRET`), see [Social sign-in](#social-sign-in) | per Google or Microsoft provider |
| `WELDID_SOCIAL_<ISSUER>_APPLE_KEY` | The Sign in with Apple key: the whole `.p8` file (a PKCS#8 PEM, `-----BEGIN PRIVATE KEY-----` …) | per Apple provider |

`private_key_jwt` clients have no secret here: their public keys are in the
values (`jwks`), and the private key stays with the client.

## First start

Decide these before the first `helm install`. The first one can't be undone.

1. **`passkeys.rpId`.** The WebAuthn relying party id: `publicUrl`'s host or a
   parent domain of it. Every passkey is bound to it for good; changing it later
   breaks every passkey for every user. Take the registrable domain
   (`weldsuite.eu` for `https://auth.weldsuite.eu`), so the public URL can move
   to another subdomain later. The chart refuses an upgrade that changes it
   (it compares with the running ConfigMap's
   `weldid.weldsuite.org/passkeys-rp-id` annotation, which also makes a change
   visible in Flux and `helm diff`).
2. **`WELDID_MASTER_KEY`.** Generate it once, store it in the secret store *and*
   in the password manager. Never rotate it by replacing the value.
3. **`publicUrl`.** `https://<host>`, no path. It becomes the issuer URL every
   client and every token names; changing it later means reconfiguring every
   client and signing everyone out.
4. **DNS and TLS.** The host points at the ingress; cert-manager (or your own
   certificate in `ingress.tls.secretName`) serves it.
5. **The SMTP relay** accepts `mail.from` as a sender. Sign-up and password
   resets stop at the code without it.
6. **The clients** ("Clients" below): web, mobile, desktop, backend, admin
   console, Grafana. Their secrets in the Secret before the install. MCP
   clients register themselves where "MCP clients" is turned on.
7. **After the first start**: `kubectl -n weldid logs deploy/weldid` shows the
   signing key it created; `curl https://<host>/.well-known/openid-configuration`
   and `curl https://<host>/staff/.well-known/openid-configuration` answer.

## Install with Helm

```bash
kubectl create namespace weldid
kubectl label namespace weldid pod-security.kubernetes.io/enforce=restricted

# The master key: put a copy in your password manager before going on.
openssl rand -base64 32 > weldid-master-key

kubectl -n weldid create secret generic weldid-env \
  --from-literal=WELDID_DATABASE_URL='postgres://weldid:…@db.example.com:5432/weldid?sslmode=require' \
  --from-literal=WELDID_MASTER_KEY="$(cat weldid-master-key)" \
  --from-literal=WELDID_SMTP_URL='smtp://weldid:…@smtp.example.com:587?tls=required'
rm weldid-master-key

cat > weldid-values.yaml <<'YAML'
publicUrl: https://auth.example.com
passkeys:
  rpId: example.com          # never changes after this install
mail:
  from: Example <no-reply@example.com>
branding:
  productName: Example
ingress:
  className: traefik
  clusterIssuer: letsencrypt
clients: []                  # see "Clients"
YAML

helm install weldid oci://ghcr.io/weldsuite/charts/weldid --version X.Y.Z \
  --namespace weldid -f weldid-values.yaml --timeout 15m
```

Upgrades: `helm upgrade` with the same values. The migration Job runs first; a
failed migration or an invalid config fails the upgrade and leaves the running
pods alone (`kubectl -n weldid logs job/weldid-migrate -c check-config` or
`-c migrate`).

## Install with Flux (the EU clusters)

WeldID takes Zitadel's place: its own namespace, its own CloudNativePG cluster,
secrets from the cluster's secret store through External Secrets, the chart
from `oci://ghcr.io/weldsuite/charts`, and `auth.${DOMAIN}`. The files below
mirror where Zitadel's live in `weldsuite/rust/deploy/flux`. While Zitadel still
holds `auth.${DOMAIN}` (a cluster that hasn't cut over), give WeldID another
host, e.g. `id.${DOMAIN}`; with `rpId` set to the parent domain, moving it to
`auth.${DOMAIN}` at the cutover keeps every passkey.

### 1. Namespace (`infrastructure/controllers/namespaces.yaml`)

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: weldid
  labels:
    pod-security.kubernetes.io/enforce: restricted
```

Add `weldid` to the `ClusterSecretStore`'s `conditions[].namespaces`
(`secrets/store.yaml`), so the ExternalSecrets below may read from it.

### 2. Secrets (`secrets/weldid.yaml`, `secrets/store.example.yaml`)

The store's new entry (listed in `store.example.yaml`, so
`seed-secrets.mjs` fills it and `--check` passes):

```yaml
weldsuite/weldid:
  # Seals WeldID's signing keys. Losing it makes every key WeldID made
  # unusable: keep it in the password manager too. Never replace it.
  MASTER_KEY: CHANGE_ME_BASE64_32_BYTES
  # The weldid role's password on weldid-db.
  DB_PASSWORD: CHANGE_ME
```

The client secrets stay where the clients read them today: the admin
console's in `weldsuite/server` (`ADMIN_OIDC_CLIENT_SECRET`), Grafana's in
`weldsuite/grafana` (`OIDC_CLIENT_SECRET`). WeldID reads the same values, so
each secret has one source. With WeldID the client ids are fixed
(`weldsuite-admin`, `grafana`) instead of Zitadel's generated ones.

```yaml
# --- weldid: the database owner CloudNativePG creates at initdb.
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: weldid-db-owner
  namespace: weldid
spec:
  refreshInterval: 1h
  secretStoreRef: { kind: ClusterSecretStore, name: weldsuite }
  target:
    name: weldid-db-owner
    template:
      type: kubernetes.io/basic-auth
      engineVersion: v2
      data:
        username: weldid
        password: '{{ .PASSWORD }}'
  data:
    - secretKey: PASSWORD
      remoteRef: { key: weldsuite/weldid, property: DB_PASSWORD }
---
# The server's environment (secrets.existingSecret in the chart's values).
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: weldid-env
  namespace: weldid
spec:
  refreshInterval: 1h
  secretStoreRef: { kind: ClusterSecretStore, name: weldsuite }
  target:
    name: weldid-env
    template:
      type: Opaque
      engineVersion: v2
      data:
        WELDID_DATABASE_URL: 'postgres://weldid:{{ .DB_PASSWORD }}@weldid-db-rw.weldid.svc:5432/weldid?sslmode=require'
        WELDID_MASTER_KEY: '{{ .MASTER_KEY }}'
        # The MTA's system pool (submission, inside the cluster), as Zitadel
        # and the platform's system mail use it. Plain inside the cluster:
        # the MTA's STARTTLS certificate names the mail domain, not this
        # Service, so WeldID's required STARTTLS would fail to verify it.
        WELDID_SMTP_URL: 'smtp://system:{{ .SMTP_PASSWORD }}@weldsuite-mta.weldsuite-mail.svc:587?tls=none'
        WELDID_VALKEY_URL: 'redis://default:{{ .VALKEY_PASSWORD }}@valkey.weldsuite.svc:6379'
        WELDID_CLIENT_SECRET_WELDSUITE_ADMIN: '{{ .ADMIN_CLIENT_SECRET }}'
        WELDID_CLIENT_SECRET_GRAFANA: '{{ .GRAFANA_CLIENT_SECRET }}'
  data:
    - secretKey: DB_PASSWORD
      remoteRef: { key: weldsuite/weldid, property: DB_PASSWORD }
    - secretKey: MASTER_KEY
      remoteRef: { key: weldsuite/weldid, property: MASTER_KEY }
    - secretKey: SMTP_PASSWORD
      remoteRef: { key: weldsuite/mta, property: MTA_SUBMISSION_PASSWORD_SYSTEM }
    - secretKey: VALKEY_PASSWORD
      remoteRef: { key: weldsuite/valkey, property: PASSWORD }
    - secretKey: ADMIN_CLIENT_SECRET
      remoteRef: { key: weldsuite/server, property: ADMIN_OIDC_CLIENT_SECRET }
    - secretKey: GRAFANA_CLIENT_SECRET
      remoteRef: { key: weldsuite/grafana, property: OIDC_CLIENT_SECRET }
---
# weldid-db's backups go to the same bucket as Postgres's.
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: postgres-backup-s3
  namespace: weldid
spec:
  refreshInterval: 1h
  secretStoreRef: { kind: ClusterSecretStore, name: weldsuite }
  target:
    name: postgres-backup-s3
  data:
    - secretKey: ACCESS_KEY_ID
      remoteRef: { key: weldsuite/backup-s3, property: ACCESS_KEY_ID }
    - secretKey: ACCESS_SECRET_KEY
      remoteRef: { key: weldsuite/backup-s3, property: ACCESS_SECRET_KEY }
```

The SMTP password comes from the `mta` component's entry, so a cluster without
the MTA points `WELDID_SMTP_URL` at its own relay instead.

### 3. Database (`infrastructure/configs/base/postgres.yaml`, `backups.yaml`)

```yaml
# WeldID's own database (namespace weldid, next to WeldID). The owner runs
# the migrations (`weldid migrate`); no superuser access.
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata:
  name: weldid-db
  namespace: weldid
spec:
  instances: 2
  imageName: ghcr.io/cloudnative-pg/postgresql:17.8-standard-trixie
  primaryUpdateStrategy: unsupervised
  postgresql:
    synchronous:
      method: any
      number: 1
      dataDurability: required
  bootstrap:
    initdb:
      database: weldid
      owner: weldid
      secret:
        name: weldid-db-owner
  storage:
    storageClass: openebs-hostpath
    size: 10Gi
  affinity:
    enablePodAntiAffinity: true
    podAntiAffinityType: required
    topologyKey: topology.kubernetes.io/zone
    nodeSelector:
      node.weldsuite.org/pool: postgres
    tolerations:
      - key: node.weldsuite.org/postgres
        operator: Equal
        value: "true"
        effect: NoSchedule
  plugins:
    - name: barman-cloud.cloudnative-pg.io
      isWALArchiver: true
      parameters:
        barmanObjectName: weldid-backups
---
apiVersion: barmancloud.cnpg.io/v1
kind: ObjectStore
metadata:
  name: weldid-backups
  namespace: weldid
spec:
  retentionPolicy: 30d
  configuration:
    destinationPath: s3://${BACKUP_S3_BUCKET}/weldid-db
    endpointURL: ${BACKUP_S3_ENDPOINT}
    s3Credentials:
      accessKeyId:
        name: postgres-backup-s3
        key: ACCESS_KEY_ID
      secretAccessKey:
        name: postgres-backup-s3
        key: ACCESS_SECRET_KEY
    wal:
      compression: gzip
    data:
      compression: gzip
---
apiVersion: postgresql.cnpg.io/v1
kind: ScheduledBackup
metadata:
  name: weldid-nightly
  namespace: weldid
spec:
  schedule: "0 45 3 * * *"
  backupOwnerReference: self
  method: plugin
  pluginConfiguration:
    name: barman-cloud.cloudnative-pg.io
  cluster:
    name: weldid-db
```

Add `weldid` to the `postgres` PodMonitor's `namespaceSelector.matchNames`
(`infrastructure/monitoring-config/monitors.yaml`) so weldid-db is scraped and
alerted on like the others. A restore of weldid-db without `WELDID_MASTER_KEY`
gives back users and sessions but no usable signing key.

### 4. The release (`infrastructure/sources`, `infrastructure/services`)

```yaml
# sources/helm-repositories.yaml: the chart's releases (release.yml in
# weldsuite/weldid). Public, like the image.
apiVersion: source.toolkit.fluxcd.io/v1
kind: HelmRepository
metadata:
  name: weldid
  namespace: flux-system
spec:
  type: oci
  interval: 10m
  url: oci://ghcr.io/weldsuite/charts
---
# services/releases.yaml
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: weldid
  namespace: weldid
spec:
  interval: 1h
  # Covers the migration Job (deadline 10 minutes) and the rollout.
  timeout: 15m
  chart:
    spec:
      chart: weldid
      version: "${WELDID_VERSION}"
      sourceRef:
        kind: HelmRepository
        name: weldid
        namespace: flux-system
  install:
    remediation:
      retries: 3
  upgrade:
    remediation:
      retries: 3
      remediateLastFailure: true
  valuesFrom:
    - kind: ConfigMap
      name: weldid-values
```

`services/kustomization.yaml` generates `weldid-values` from
`values/weldid.yaml`, as it does `zitadel-values`; `WELDID_VERSION` goes in the
cluster's settings next to `WELDSUITE_VERSION`. The values:

```yaml
# WeldID: sign-in for the Kubernetes editions (ADR SEC-019), on its own
# CloudNativePG cluster (weldid/weldid-db). TLS ends at Traefik.
publicUrl: https://auth.${DOMAIN}
passkeys:
  # The registrable domain. NEVER change it after the first start.
  rpId: ${WELDID_RP_ID}
mail:
  from: WeldSuite <notifications@mail.${DOMAIN}>
branding:
  productName: WeldSuite
ingress:
  className: traefik
  clusterIssuer: letsencrypt
secrets:
  valkeyUrl:
    enabled: true
serviceMonitor:
  enabled: true
clients: []   # the block in "Clients" below
```

`WELDID_RP_ID` is a cluster setting too (`weldsuite.eu` on EU production), so
it is written down once per cluster and can't drift with the values file. The
chart's ServiceMonitor is picked up as is: the cluster's Prometheus selects
every ServiceMonitor. NetworkPolicies stay off on these clusters: Flannel
doesn't enforce them.

At the cutover, the platform and the server move to WeldID (the weldsuite
chart's `config.auth.oidc.issuer: https://auth.${DOMAIN}` and audience
`weldsuite-api`, the admin console's issuer `https://auth.${DOMAIN}/staff`,
Grafana's URLs below), and the `zitadel` HelmRelease, values, `zitadel-db`,
its backups and its ExternalSecrets go.

## Clients

The clients the Zitadel apps are today (`weldsuite/rust/deploy/hetzner/README.md`,
step 7, "The admin console" and "Monitoring, alerts and logs"), with the same
redirect URIs. `${DOMAIN}` is the cluster's domain (Flux substitutes it; with
plain Helm, write it out).

```yaml
clients:
  # The platform SPA: public, PKCE (lib/auth/oidc/session.ts: redirect
  # <origin>/auth/sso-callback, post-logout <origin>/).
  - id: weldsuite-web
    issuer: platform
    kind: public
    redirectUris:
      - https://app.${DOMAIN}/auth/sso-callback
    postLogoutRedirectUris:
      - https://app.${DOMAIN}/
    grantTypes: [authorization_code, refresh_token]
    scopes: [openid, profile, email, offline_access]
    audience: [weldsuite-api]
    firstParty: true

  # The mobile apps: one public native client, PKCE, one redirect per app
  # (<scheme>://sso-callback, the route the apps already use). Their own
  # refresh lifetimes keep a phone signed in for 90 days without use and a
  # year at most, past the browser session's 7 and 30 days; signing the
  # session out on the account page still signs the app out.
  # No "Create an account" on their sign-in page: Apple refuses an app that
  # registers businesses (App Store guideline 3.1.1). An app with a button
  # for it (Android) asks for prompt=create, which still works.
  - id: weldsuite-mobile
    issuer: platform
    kind: public
    redirectUris:
      - weldagent://sso-callback
      - weldbooks://sso-callback
      - weldcalendar://sso-callback
      - weldchat://sso-callback
      - weldcrm://sso-callback
      - welddesk://sso-callback
      - weldflow://sso-callback
      - weldhr://sso-callback
      - weldmail://sso-callback
      - weldmeet://sso-callback
      - weldsocial://sso-callback
      - weldstash://sso-callback
    grantTypes: [authorization_code, refresh_token]
    scopes: [openid, profile, email, offline_access]
    audience: [weldsuite-api]
    firstParty: true
    refreshIdleDays: 90
    refreshAbsoluteDays: 365
    signUpLink: false

  # The desktop app: a public native client, PKCE, signing in through the
  # system browser to a loopback redirect (RFC 8252). The registered URI has
  # no port: WeldID accepts any port on 127.0.0.1 for it, and nothing else
  # (not another path, not `localhost`, not https).
  - id: weldsuite-desktop
    issuer: platform
    kind: public
    redirectUris:
      - http://127.0.0.1/callback
    grantTypes: [authorization_code, refresh_token]
    scopes: [openid, profile, email, offline_access]
    audience: [weldsuite-api]
    firstParty: true

  # The weldsuite server: the admin API (users, sessions, the event feed the
  # identity sync reads, the workspaces' SSO connections, the workspace an
  # MCP client is for) with
  # client_credentials and private_key_jwt. Its private key is in
  # weldsuite-env; only the public key is here.
  - id: weldsuite-backend
    issuer: platform
    kind: confidential
    authMethod: private_key_jwt
    jwks:
      keys:
        - kty: EC
          crv: P-256
          alg: ES256
          use: sig
          kid: weldsuite-backend-1
          x: "<base64url x>"
          "y": "<base64url y>"   # quoted: YAML reads a bare y as true
    grantTypes: [client_credentials]
    scopes: [weldid:users.read, weldid:users.write, weldid:sessions, weldid:events.read, weldid:sso, weldid:tenants]
    audience: [weldid-admin]

  # The staff admin console (admin.${DOMAIN}, ADR FE-018): confidential, client
  # secret (WELDID_CLIENT_SECRET_WELDSUITE_ADMIN = the console's
  # ADMIN_OIDC_CLIENT_SECRET), on the staff issuer.
  - id: weldsuite-admin
    issuer: staff
    kind: confidential
    authMethod: client_secret_basic
    redirectUris:
      - https://admin.${DOMAIN}/auth/callback
    postLogoutRedirectUris:
      - https://admin.${DOMAIN}/sign-in?signed_out=1
    grantTypes: [authorization_code, refresh_token]
    scopes: [openid, profile, email]
    firstParty: true

  # Grafana (grafana.${DOMAIN}): generic_oauth on the staff issuer, PKCE and a
  # client secret (WELDID_CLIENT_SECRET_GRAFANA = grafana-oidc's).
  - id: grafana
    issuer: staff
    kind: confidential
    authMethod: client_secret_basic
    redirectUris:
      - https://grafana.${DOMAIN}/login/generic_oauth
    postLogoutRedirectUris:
      - https://grafana.${DOMAIN}/login
    grantTypes: [authorization_code]
    scopes: [openid, profile, email]
    firstParty: true
```

The `jwks` can also be given as a JSON string (`jwks: '{"keys":[…]}'`), which
avoids YAML's `y` trap; the chart refuses a JWK whose `y` arrived as `true`.

**The backend's key pair.** Make it once; the private key goes into the
weldsuite server's secret (its WeldID client settings, ADR SEC-019), the public
half into the values above:

```bash
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out weldsuite-backend.pem
# x and y, base64url, for the JWK:
openssl ec -in weldsuite-backend.pem -pubout -outform DER 2>/dev/null | tail -c 64 \
  | head -c 32 | basenc --base64url | tr -d '='    # x
openssl ec -in weldsuite-backend.pem -pubout -outform DER 2>/dev/null | tail -c 32 \
  | basenc --base64url | tr -d '='                 # y
```

To rotate it, add the new key to `keys` next to the old one, switch the server
to it, then remove the old one.

**Grafana's side** (`kube-prometheus-stack.yaml`, `grafana.ini`):

```yaml
auth:
  signout_redirect_url: https://auth.${DOMAIN}/staff/oauth/logout?client_id=grafana&post_logout_redirect_uri=https%3A%2F%2Fgrafana.${DOMAIN}%2Flogin
auth.generic_oauth:
  enabled: true
  name: WeldSuite Staff
  client_id: grafana          # the secret stays in grafana-oidc
  use_pkce: true
  auth_style: InHeader        # client_secret_basic
  auth_url: https://auth.${DOMAIN}/staff/oauth/authorize
  token_url: https://auth.${DOMAIN}/staff/oauth/token
  api_url: https://auth.${DOMAIN}/staff/oauth/userinfo
  scopes: openid profile email
```

Who gets Admin in Grafana is meant to come from a roles claim on the staff
issuer (`plans/weldid-auth-server.md` in weldsuite-documentation, "Grafana"),
which WeldID doesn't issue yet. Until it does, keep a `role_attribute_path` that
falls back to `Viewer` (today's does), and use the break-glass admin for
administration.

## MCP clients

WeldSuite's MCP server publishes OAuth protected-resource metadata that points
at the platform issuer, so MCP clients (Claude, Claude Code, Cursor, …) come to
WeldID to sign the person in. They aren't in the values above: they register
themselves, in one of two ways the MCP authorization spec names. Both are off
until the install turns them on, both work on the platform issuer only (the
staff issuer never takes them), and every person is asked for consent before a
client gets a code ("Connected apps" in the account lists and disconnects
them).

```yaml
registration:
  # Client ID metadata documents, the spec's preferred way: the client id is
  # an https URL serving the client's metadata, which WeldID fetches (public
  # addresses only, 8 KiB, cached for up to 10 minutes). Needs
  # networkPolicy.egress.internet when NetworkPolicies are on.
  metadataDocuments: true
  # RFC 7591 registration at https://auth.${DOMAIN}/register, the spec's
  # fallback for clients without a metadata document. Rate-limited per IP;
  # a registration nobody used for unusedDays is deleted.
  dynamic: true
  unusedDays: 30
  # What these clients may ask for, and the `aud` of their access tokens:
  # the API the MCP server accepts.
  scopes: [openid, profile, email, offline_access]
  audience: [weldsuite-api]
  # RFC 8707: MCP clients send `resource` (the MCP server's URL) on the
  # authorization and token requests. An entry ending in / covers every URL
  # under it; any other resource is answered invalid_target.
  resources:
    - https://mcp.${DOMAIN}/
  # Which workspace a connection is for: after consent, an authorization
  # request with a resource goes to this WeldSuite page (with ?challenge=...
  # added), which asks the person and records the workspace through the admin
  # API (scope weldid:tenants, which weldsuite-backend needs). The access
  # tokens of the grant then carry it as `tenant`. Empty: no such step.
  tenantSelectionUrl: https://app.${DOMAIN}/auth/mcp-workspace
```

Such a client is always public (PKCE, no secret), gets the code and refresh
grants only (a metadata document may also prove its id with `private_key_jwt`,
its keys at a `jwks_uri` on the document's own origin, as ChatGPT's does;
WeldID fetches that key set the same way, at most 64 KiB), and redirects to
https or to a loopback address (custom schemes are refused: anyone can claim
one). WeldID never fetches a client's logo; the
consent page shows the app's initials, the host it sends the person back to,
and that the app named itself.

The rendered table is `[registration.platform]` in weldid.toml (`dynamic`,
`metadata_documents`, `scopes`, `audience`, `unused_days`, `resources`,
`tenant_selection_url`); `[registration.staff]` is refused. The selection page
is the relying party's (WeldID only sends the browser there and back), so
WeldID never learns a workspace's name; see ARCHITECTURE.md ("Tenant
selection").

## New addresses

People without an email address can choose one at sign-up, on a mail domain of
the install's own. WeldSuite's server hands the addresses out; WeldID shows
the pages and asks it (ARCHITECTURE.md, "New addresses"). Off by default, on
the platform issuer only.

```yaml
newAddresses:
  domain: mail.${DOMAIN}
  # WeldSuite's address API. Called over https at a public address, so it
  # needs networkPolicy.egress.internet when NetworkPolicies are on.
  url: https://app.${DOMAIN}/api/weldid/new-addresses
```

There is no secret to share: WeldID signs each call with the platform
issuer's key and WeldSuite checks it as it checks sessions. Turn it on in
WeldSuite first (`WELDMAIL_PERSONAL_DOMAIN`, the same domain), and only once
the domain receives and sends mail. Turning it off here closes `/recover`
too, so the people who chose an address can't use their recovery code; to
only stop handing out new ones, take the plans they are for off sale in
WeldSuite.

## Social sign-in

Google, Microsoft and Apple on an issuer's Linked accounts page
(`P/account/linked`). The sign-in and sign-up pages have no provider buttons. Each provider is a `social` entry in the values (a
`[[social]]` table in `weldid.toml`). **A provider listed is enabled** on its
issuer; a provider left out is off, and removing one turns it off at once,
sign-ins already under way included (their callbacks are refused). None are
listed by default.

Whether an install offers these US providers at all is the operator's choice
(ADR OPS-012): an EU install that should not send anyone to Google, Microsoft or
Apple lists none. They need HTTPS to the internet
(`networkPolicy.egress.internet.enabled`, on by default; the chart refuses
social providers with it off). WeldID calls their discovery, token and JWKS
endpoints through its outbound client, which refuses private and internal
addresses (rule 11).

```yaml
social:
  - issuer: platform
    provider: google
    clientId: 123456789012-abc.apps.googleusercontent.com
  - issuer: platform
    provider: microsoft
    clientId: 6731de76-14a6-49ae-97bc-6eba6914391e
    tenant: common          # common | organizations | consumers | a tenant id
  - issuer: platform
    provider: apple
    clientId: org.example.weldid   # the Services ID
    teamId: ABCDE12345
    keyId: KEY1234567
```

The secrets go into `weldid-env` (or the Secret and key each entry's `secret`
names), see [Secrets](#secrets). The callback (redirect URI) to register at
each provider is `<publicUrl>[/staff]/federation/<provider>/callback`, for
example `https://auth.${DOMAIN}/federation/google/callback`.

- **Google** (Google Cloud console, "Google Auth Platform"): an OAuth client
  of type *Web application*, with the callback as an authorised redirect URI.
  Scopes `openid email profile`. Its client id and secret go above.
- **Microsoft** (Microsoft Entra admin center, "App registrations"): a *Web*
  platform with the callback as redirect URI, and a client secret. Pick who
  can sign in with `tenant`: `common` (work, school and personal accounts),
  `organizations`, `consumers`, or one tenant's id. Microsoft never vouches for
  an email address, so a first sign-in always proves the address with a code
  WeldID emails.
- **Apple** (Apple Developer, "Certificates, Identifiers & Profiles"): a
  *Services ID* (the `clientId`) with Sign in with Apple on, the callback as a
  return URL and `publicUrl`'s host as a domain; and a *Sign in with Apple
  key*, whose id is `keyId` and whose `.p8` file is the secret. WeldID signs
  Apple's client secret from it per request; nothing expires every six
  months. Apple returns the sign-in by a cross-site POST (`form_post`), which
  is why the binding cookie of an Apple sign-in is `SameSite=None`.

`weldid check-config` (the migration Job runs it first) refuses a provider
without its secret, an Apple key that isn't an EC P-256 PKCS#8 PEM, and a
tenant or team id of the wrong shape.

**Linking.** WeldID links an outside account to a user by the provider's own
id of the person, never by email. Someone who signs in with a provider for an
address that already has an account signs in to that account first (password
or code, then any second factor), and the provider is connected after that;
people connect and disconnect providers on their Linked accounts page. See
ARCHITECTURE.md ("Federation") and THREAT-MODEL.md.

## Enterprise SSO

A workspace can sign its people in through its own identity provider (Entra
ID, Okta, Google Workspace, Keycloak, any OpenID Connect provider; SAML comes
later). Nothing in the values turns it on: workspace admins set it up in
WeldSuite's SSO settings, and WeldSuite's backend manages the connections
through the admin API (`/admin/v1/tenants/{tenantRef}/sso/…`, scope
`weldid:sso`, which the `weldsuite-backend` client above needs). Platform
issuer only; the staff issuer has no SSO.

What the operator provides:

- **HTTPS to the internet** (`networkPolicy.egress.internet.enabled`, on by
  default): WeldID calls each IdP's discovery, token and JWKS endpoints through
  its outbound client, which refuses private and internal addresses after DNS
  (rule 11). An IdP inside the cluster or the company network can't be used.
- **DNS.** WeldID proves each email domain with a TXT record
  `_weldsuite-sso.<domain>` = `weldsuite-sso-verification=<token>` (the record
  WeldSuite Global uses, ADR SEC-010). It asks the pod's resolver
  (`/etc/resolv.conf`: the cluster DNS) with fully qualified names, so search
  domains never answer. Point the cluster's upstream at a DNSSEC-validating
  resolver: a spoofed answer is how a domain could be proven by someone who
  doesn't own it (THREAT-MODEL.md, "Enterprise SSO"). The pod needs DNS
  egress, which the chart's NetworkPolicy always allows.

What a workspace admin does (through WeldSuite):

1. Creates a connection: display name, the IdP's issuer URL, the client id
   and secret WeldID has at the IdP, extra scopes if any. The redirect URI to
   register at the IdP is in the answer (`redirectUri`):
   `<publicUrl>/sso/<connection id>/callback`.
2. Adds the company's email domains and publishes the TXT record of each;
   WeldID checks it on request and every hour after. Public mailbox domains
   (gmail.com, outlook.com, …) and public suffixes (co.uk) are refused. A
   domain is verified for one connection at a time, across all workspaces.
3. Enables the connection. From then on an address of a verified domain gets
   "Continue with <display name>" at the email step of sign-in.
4. Optionally enforces SSO: those addresses then sign in through the IdP
   only (no password, code, passkey or social sign-in), existing sessions
   included at their next request or refresh.

The IdP must send `email` in its ID token, and vouch for it
(`email_verified: true`); for an IdP that sends no `email_verified` (Entra ID)
the connection can trust its emails (`trustEmails`). Either way WeldID refuses
an address that isn't on one of the connection's verified domains. Entra ID:
add the optional claim `email` to the ID token of the app registration.

**When an IdP breaks** (expired secret, deleted app registration) and SSO is
enforced, nobody of those domains can sign in. The way back is an admin
action: `PATCH …/connections/{id}` with `{"enforceSso": false}` (people sign in
with their password or a code again; accounts SSO created have no password
and use "Forgot password" or a code) or `{"enabled": false}`. WeldSuite's
staff can do this for a workspace that is locked out.

A verified domain whose record disappears is suspended after 72 hours
without it (a DNS migration gets that long); suspended, it routes nowhere,
enforces nothing, and another workspace may prove it. The record coming back
verifies it again. Every change and every check that changes a domain's
status is in the audit trail (`sso_*` kinds), and every refused SSO sign-in
is `sso_failed` with its reason.

## security.txt

Every install serves `/.well-known/security.txt` (RFC 9116), so a
researcher finds where to report a weakness. Without settings it names
WeldID's own private vulnerability reporting and its SECURITY.md. List your
own security contact first, so reports about your install (its
configuration, its infrastructure) reach you; a weakness in WeldID itself
reaches us through you or directly.

```yaml
securityTxt:
  contacts:
    - mailto:security@example.com
    - https://github.com/weldsuite/weldid/security/advisories/new
  policy: https://example.com/security
```

The rendered table is `[security_txt]` (`contacts`, `policy`). `Expires` is
always 180 days ahead and `Canonical` comes from `publicUrl`.

## Verifying a release

The image and the chart are signed keylessly by the release workflow (Sigstore:
Fulcio certificate for the workflow's GitHub identity, logged in Rekor). The
image also carries an SPDX SBOM as a signed attestation, and BuildKit's
provenance.

```bash
ID='https://github.com/weldsuite/weldid/.github/workflows/release.yml@refs/tags/vX.Y.Z'
ISSUER=https://token.actions.githubusercontent.com

cosign verify ghcr.io/weldsuite/weldid:X.Y.Z \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER"
cosign verify-attestation ghcr.io/weldsuite/weldid:X.Y.Z --type spdxjson \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" \
  | jq -r .payload | base64 -d | jq '.predicate.packages | length'
cosign verify ghcr.io/weldsuite/charts/weldid:X.Y.Z \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER"
```

To run exactly the signed image, set `image.digest` to the digest the release
summary prints.

## Operations

| Task | How |
|---|---|
| Is it up | `kubectl -n weldid get pods`; `/readyz` on port 9090 (database reachable, keys loaded) |
| Check the config | `kubectl -n weldid exec deploy/weldid -- weldid check-config --config /etc/weldid/weldid.toml` |
| Rotate the signing key now | `kubectl -n weldid exec deploy/weldid -- weldid keys rotate --config /etc/weldid/weldid.toml` (it also rotates by itself every 90 days) |
| A failed upgrade | `kubectl -n weldid logs job/weldid-migrate -c check-config`, then `-c migrate`; the running pods are untouched |
| Change a client | Edit `clients` and upgrade; the server reads them at start, the config checksum rolls the pods |
| Scale | `replicaCount`; with more than one replica, turn Valkey on so rate limits are shared |

The ops port is never behind the ingress. With `networkPolicy.enabled` (a CNI
that enforces it), only the ingress controller's namespace reaches 8080, only
the monitoring namespace reaches 9090, and the pods reach DNS, Postgres,
Valkey, SMTP and, while `networkPolicy.egress.internet.enabled` is on, HTTPS on
public addresses (for social and enterprise identity providers).
