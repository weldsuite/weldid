{{/*
weldid.toml (ARCHITECTURE.md, "Configuration"), rendered from the values.
The server parses and validates it again (`weldid check-config`, which the
migration Job runs first); the checks here catch what the chart can see before
anything is applied.
*/}}

{{/*
A client's JWKS (private_key_jwt): a map, or the same document as a JSON
string. Checked for the YAML trap: an unquoted `y:` (an EC key's coordinate)
is the boolean true in YAML 1.1, so the key arrives named "true".
Takes (list where jwks).
*/}}
{{- define "weldid.jwks" -}}
{{- $where := index . 0 -}}
{{- $jwks := index . 1 -}}
{{- if kindIs "string" $jwks -}}
{{- $jwks = fromJson $jwks -}}
{{- if hasKey $jwks "Error" -}}
{{- fail (printf "%s.jwks is not valid JSON: %v" $where (get $jwks "Error")) -}}
{{- end -}}
{{- end -}}
{{- if not (and (kindIs "map" $jwks) (kindIs "slice" (get $jwks "keys"))) -}}
{{- fail (printf "%s.jwks must be a JWKS document, { keys: [...] } (a map or a JSON string)" $where) -}}
{{- end -}}
{{- if not (get $jwks "keys") -}}
{{- fail (printf "%s.jwks has no keys" $where) -}}
{{- end -}}
{{- range (get $jwks "keys") -}}
{{- if not (kindIs "map" .) -}}
{{- fail (printf "%s.jwks: every entry of keys must be a JWK (a map)" $where) -}}
{{- end -}}
{{- if hasKey . "true" -}}
{{- fail (printf "%s.jwks: a key is named \"true\": YAML reads an unquoted y: as a boolean. Quote it (\"y\": ...) or give jwks as a JSON string" $where) -}}
{{- end -}}
{{- end -}}
{{- include "weldid.tomlValue" $jwks -}}
{{- end }}

{{- define "weldid.clientTable" -}}
{{- $c := . -}}
{{- $where := printf "clients[%s]" ($c.id | default "?") -}}
{{- if not (regexMatch "^[A-Za-z0-9._-]{1,128}$" (toString $c.id)) -}}
{{- fail (printf "%s: id must be 1 to 128 of A-Z a-z 0-9 . _ -" $where) -}}
{{- end -}}
{{- $issuer := required (printf "%s: issuer is required (platform or staff)" $where) $c.issuer -}}
{{- $kind := required (printf "%s: kind is required (public or confidential)" $where) $c.kind -}}
{{- $grants := required (printf "%s: grantTypes is required" $where) $c.grantTypes -}}
{{- $method := $c.authMethod | default "" -}}
{{- if and (has "refresh_token" $grants) (not (has "authorization_code" $grants)) -}}
{{- fail (printf "%s: refresh_token needs authorization_code" $where) -}}
{{- end -}}
{{- if and (not (has "authorization_code" $grants)) (or $c.redirectUris $c.postLogoutRedirectUris) -}}
{{- fail (printf "%s: redirect URIs are only for authorization_code clients" $where) -}}
{{- end -}}
{{- if eq $kind "public" -}}
{{- if $method -}}
{{- fail (printf "%s: a public client has no authMethod" $where) -}}
{{- end -}}
{{- if has "client_credentials" $grants -}}
{{- fail (printf "%s: a public client can't use client_credentials" $where) -}}
{{- end -}}
{{- if and (hasKey $c "requirePkce") (not $c.requirePkce) -}}
{{- fail (printf "%s: a public client always requires PKCE (requirePkce can't be false)" $where) -}}
{{- end -}}
{{- else if eq $kind "confidential" -}}
{{- if not (has $method (list "private_key_jwt" "client_secret_basic")) -}}
{{- fail (printf "%s: a confidential client needs authMethod private_key_jwt or client_secret_basic" $where) -}}
{{- end -}}
{{- if and (eq $method "private_key_jwt") (not $c.jwks) -}}
{{- fail (printf "%s: private_key_jwt needs jwks, the client's public keys" $where) -}}
{{- end -}}
{{- end -}}
{{- if and $c.jwks (ne $method "private_key_jwt") -}}
{{- fail (printf "%s: jwks is only for authMethod private_key_jwt" $where) -}}
{{- end -}}
{{- if and (has "authorization_code" $grants) (not $c.redirectUris) -}}
{{- fail (printf "%s: authorization_code needs redirectUris" $where) -}}
{{- end -}}
{{- $ownRefresh := or (hasKey $c "refreshIdleDays") (hasKey $c "refreshAbsoluteDays") -}}
{{- if and $ownRefresh (not (and (hasKey $c "refreshIdleDays") (hasKey $c "refreshAbsoluteDays"))) -}}
{{- fail (printf "%s: refreshIdleDays and refreshAbsoluteDays go together" $where) -}}
{{- end -}}
{{- if and $ownRefresh (ne $kind "public") -}}
{{- fail (printf "%s: refreshIdleDays and refreshAbsoluteDays are only for native apps: a public client with custom-scheme or loopback redirect URIs" $where) -}}
{{- end -}}
{{- range $grants -}}
{{- $_ := include "weldid.oneOf" (list (printf "%s.grantTypes" $where) . (list "authorization_code" "refresh_token" "client_credentials")) -}}
{{- end }}
[[clients]]
issuer = {{ include "weldid.oneOf" (list (printf "%s.issuer" $where) $issuer (list "platform" "staff")) }}
id = {{ include "weldid.tomlString" $c.id }}
kind = {{ include "weldid.oneOf" (list (printf "%s.kind" $where) $kind (list "public" "confidential")) }}
{{- with $method }}
auth_method = {{ include "weldid.tomlString" . }}
{{- end }}
{{- with $c.jwks }}
jwks = {{ include "weldid.jwks" (list $where .) }}
{{- end }}
{{- with $c.redirectUris }}
redirect_uris = {{ include "weldid.strings" (list (printf "%s.redirectUris" $where) .) }}
{{- end }}
{{- with $c.postLogoutRedirectUris }}
post_logout_redirect_uris = {{ include "weldid.strings" (list (printf "%s.postLogoutRedirectUris" $where) .) }}
{{- end }}
grant_types = {{ include "weldid.strings" (list (printf "%s.grantTypes" $where) $grants) }}
{{- with $c.scopes }}
scopes = {{ include "weldid.strings" (list (printf "%s.scopes" $where) .) }}
{{- end }}
{{- with $c.audience }}
audience = {{ include "weldid.strings" (list (printf "%s.audience" $where) .) }}
{{- end }}
{{- if hasKey $c "firstParty" }}
first_party = {{ include "weldid.bool" (list (printf "%s.firstParty" $where) $c.firstParty) }}
{{- end }}
{{- if hasKey $c "requirePkce" }}
require_pkce = {{ include "weldid.bool" (list (printf "%s.requirePkce" $where) $c.requirePkce) }}
{{- end }}
{{- with $c.idTokenAlg }}
id_token_alg = {{ include "weldid.oneOf" (list (printf "%s.idTokenAlg" $where) . (list "RS256" "ES256")) }}
{{- end }}
{{- if $ownRefresh }}
refresh_idle_days = {{ include "weldid.int" (list (printf "%s.refreshIdleDays" $where) $c.refreshIdleDays) }}
refresh_absolute_days = {{ include "weldid.int" (list (printf "%s.refreshAbsoluteDays" $where) $c.refreshAbsoluteDays) }}
{{- end }}
{{- if hasKey $c "signUpLink" }}
sign_up_link = {{ include "weldid.bool" (list (printf "%s.signUpLink" $where) $c.signUpLink) }}
{{- end }}
{{- range $k, $v := $c.extra }}
{{- if not (kindIs "invalid" $v) }}
{{ include "weldid.tomlKey" $k }} = {{ include "weldid.tomlValue" $v }}
{{- end }}
{{- end }}
{{- end }}

{{/*
A social sign-in provider ([[social]]): Google, Microsoft or Apple on one
issuer. Its secret is an environment variable (weldid.socialSecretEnv).
*/}}
{{- define "weldid.socialTable" -}}
{{- $s := . -}}
{{- $where := printf "social[%s/%s]" (toString ($s.issuer | default "?")) (toString ($s.provider | default "?")) -}}
{{- $issuer := required (printf "%s: issuer is required (platform or staff)" $where) $s.issuer -}}
{{- $provider := required (printf "%s: provider is required (google, microsoft or apple)" $where) $s.provider -}}
{{- $clientId := required (printf "%s: clientId is required (Apple: the Services ID)" $where) $s.clientId -}}
{{- if and $s.tenant (ne $provider "microsoft") -}}
{{- fail (printf "%s: tenant is for Microsoft only" $where) -}}
{{- end -}}
{{- if eq $provider "apple" -}}
{{- range $name := list "teamId" "keyId" -}}
{{- if not (regexMatch "^[A-Z0-9]{10}$" (toString (index $s $name | default ""))) -}}
{{- fail (printf "%s: %s is required for Apple, 10 characters of A-Z and 0-9" $where $name) -}}
{{- end -}}
{{- end -}}
{{- else if or $s.teamId $s.keyId -}}
{{- fail (printf "%s: teamId and keyId are for Apple only" $where) -}}
{{- end }}
[[social]]
issuer = {{ include "weldid.oneOf" (list (printf "%s.issuer" $where) $issuer (list "platform" "staff")) }}
provider = {{ include "weldid.oneOf" (list (printf "%s.provider" $where) $provider (list "google" "microsoft" "apple")) }}
client_id = {{ include "weldid.tomlString" $clientId }}
{{- with $s.tenant }}
tenant = {{ include "weldid.tomlString" . }}
{{- end }}
{{- if eq $provider "apple" }}
team_id = {{ include "weldid.tomlString" $s.teamId }}
key_id = {{ include "weldid.tomlString" $s.keyId }}
{{- end }}
{{- end }}

{{- define "weldid.config" -}}
{{- $v := .Values -}}
{{- /* One social provider per issuer and provider. */ -}}
{{- $socialSeen := dict -}}
{{- range $v.social -}}
{{- $key := printf "%s/%s" (toString (.issuer | default "?")) (toString (.provider | default "?")) -}}
{{- if hasKey $socialSeen $key -}}
{{- fail (printf "social: %s is listed twice" $key) -}}
{{- end -}}
{{- $_ := set $socialSeen $key true -}}
{{- end -}}
{{- if and $v.social $v.networkPolicy.enabled (not $v.networkPolicy.egress.internet.enabled) -}}
{{- fail "social providers need HTTPS to the internet: set networkPolicy.egress.internet.enabled (their discovery, token and JWKS endpoints), or remove them from social" -}}
{{- end -}}
{{- if and $v.registration $v.registration.metadataDocuments $v.networkPolicy.enabled (not $v.networkPolicy.egress.internet.enabled) -}}
{{- fail "registration.metadataDocuments fetches each MCP client's https:// metadata document: set networkPolicy.egress.internet.enabled, or turn it off" -}}
{{- end -}}
{{- with $v.newAddresses -}}
{{- if ne (empty .domain) (empty .url) -}}
{{- fail "newAddresses: set both domain and url, or neither" -}}
{{- end -}}
{{- if and .url $v.networkPolicy.enabled (not $v.networkPolicy.egress.internet.enabled) -}}
{{- fail "newAddresses calls the mail service's address API over https: set networkPolicy.egress.internet.enabled, or leave newAddresses empty" -}}
{{- end -}}
{{- end -}}
{{- /* One client per issuer and id; one secret variable per client_secret_basic client. */ -}}
{{- $seen := dict -}}
{{- $envs := dict -}}
{{- range $v.clients -}}
{{- $id := required "every entry of clients needs an id" .id -}}
{{- $key := printf "%s/%s" (.issuer | default "?") $id -}}
{{- if hasKey $seen $key -}}
{{- fail (printf "clients: %s is listed twice" $key) -}}
{{- end -}}
{{- $_ := set $seen $key true -}}
{{- if eq (.authMethod | default "") "client_secret_basic" -}}
{{- $env := include "weldid.clientSecretEnv" . -}}
{{- if hasKey $envs $env -}}
{{- fail (printf "clients: %s and %s both read their secret from %s; give them ids that differ in more than case and punctuation" (get $envs $env) $key $env) -}}
{{- end -}}
{{- $_ := set $envs $env $key -}}
{{- end -}}
{{- end -}}
# weldid.toml, rendered by the weldid Helm chart from its values (release
# {{ .Release.Name }}). Changed in the cluster, it is replaced by the next
# upgrade. Secrets are not in here: they are the WELDID_* environment
# variables.
public_url = {{ include "weldid.tomlString" (include "weldid.publicUrl" .) }}
listen = "0.0.0.0:8080"
ops_listen = "0.0.0.0:9090"
trusted_proxy_hops = {{ include "weldid.int" (list "trustedProxyHops" $v.trustedProxyHops) }}

[branding]
product_name = {{ include "weldid.tomlString" (required "branding.productName is required" $v.branding.productName) }}
{{- with $v.branding.accent }}
{{- if not (regexMatch "^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$" .) }}
{{- fail (printf "branding.accent must be a #rgb or #rrggbb colour, got %q" .) }}
{{- end }}
accent = {{ include "weldid.tomlString" . }}
{{- end }}
{{- with $v.branding.logoPath }}
logo_path = {{ include "weldid.tomlString" . }}
{{- end }}

[mail]
from = {{ include "weldid.tomlString" (required "mail.from is required, e.g. \"WeldSuite <no-reply@mail.example.com>\"" $v.mail.from) }}

[passkeys]
# Never change it: every registered passkey is bound to it.
rp_id = {{ include "weldid.tomlString" (include "weldid.rpId" .) }}

[sessions]
idle_days = {{ include "weldid.int" (list "sessions.idleDays" $v.sessions.idleDays) }}
absolute_days = {{ include "weldid.int" (list "sessions.absoluteDays" $v.sessions.absoluteDays) }}

[tokens]
access_token_minutes = {{ include "weldid.int" (list "tokens.accessTokenMinutes" $v.tokens.accessTokenMinutes) }}
refresh_idle_days = {{ include "weldid.int" (list "tokens.refreshIdleDays" $v.tokens.refreshIdleDays) }}
refresh_absolute_days = {{ include "weldid.int" (list "tokens.refreshAbsoluteDays" $v.tokens.refreshAbsoluteDays) }}
{{- if not (kindIs "invalid" $v.tokens.refreshLostReplyMinutes) }}
refresh_lost_reply_minutes = {{ include "weldid.int" (list "tokens.refreshLostReplyMinutes" $v.tokens.refreshLostReplyMinutes) }}
{{- end }}
{{- range $name := list "platform" "staff" }}
{{- $i := index $v.issuers $name | default dict }}

[issuers.{{ $name }}]
self_registration = {{ include "weldid.bool" (list (printf "issuers.%s.selfRegistration" $name) $i.selfRegistration) }}
mfa = {{ include "weldid.oneOf" (list (printf "issuers.%s.mfa" $name) $i.mfa (list "optional" "required")) }}
password_min_length = {{ include "weldid.int" (list (printf "issuers.%s.passwordMinLength" $name) $i.passwordMinLength) }}
{{- end }}
{{- range $v.clients }}

{{ include "weldid.clientTable" . | trim }}
{{- end }}
{{- range $v.social }}

{{ include "weldid.socialTable" . | trim }}
{{- end }}
{{- with $v.registration }}

[registration.platform]
dynamic = {{ include "weldid.bool" (list "registration.dynamic" .dynamic) }}
metadata_documents = {{ include "weldid.bool" (list "registration.metadataDocuments" .metadataDocuments) }}
scopes = {{ include "weldid.strings" (list "registration.scopes" .scopes) }}
audience = {{ include "weldid.strings" (list "registration.audience" .audience) }}
unused_days = {{ include "weldid.int" (list "registration.unusedDays" .unusedDays) }}
{{- with .resources }}
resources = {{ include "weldid.strings" (list "registration.resources" .) }}
{{- end }}
{{- with .tenantSelectionUrl }}
tenant_selection_url = {{ include "weldid.tomlString" . }}
{{- end }}
{{- end }}
{{- with $v.newAddresses }}
{{- if .domain }}

[new_addresses]
domain = {{ include "weldid.tomlString" .domain }}
url = {{ include "weldid.tomlString" .url }}
{{- end }}
{{- end }}
{{- with $v.securityTxt }}
{{- if or .contacts .policy }}

[security_txt]
{{- with .contacts }}
contacts = {{ include "weldid.strings" (list "securityTxt.contacts" .) }}
{{- end }}
{{- with .policy }}
policy = {{ include "weldid.tomlString" . }}
{{- end }}
{{- end }}
{{- end }}
{{- with $v.extraConfig }}

{{ . | trim }}
{{- end }}
{{- end }}
