{{- define "weldid.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "weldid.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "weldid.version" -}}
{{- .Values.image.tag | default .Chart.AppVersion }}
{{- end }}

{{- define "weldid.commonLabels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/name: {{ include "weldid.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ include "weldid.version" . | replace "+" "_" | trunc 63 | trimSuffix "-" | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: weldsuite
{{- end }}

{{- define "weldid.labels" -}}
{{ include "weldid.commonLabels" . }}
app.kubernetes.io/component: server
{{- end }}

{{- define "weldid.selectorLabels" -}}
app.kubernetes.io/name: {{ include "weldid.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: server
{{- end }}

{{- define "weldid.migrateLabels" -}}
{{ include "weldid.commonLabels" . }}
app.kubernetes.io/component: migrate
{{- end }}

{{- define "weldid.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "weldid.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "weldid.configName" -}}
{{- printf "%s-config" (include "weldid.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "weldid.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (include "weldid.version" .) }}
{{- end }}
{{- end }}

{{/* The annotation that carries passkeys.rpId on the ConfigMap. */}}
{{- define "weldid.rpIdAnnotation" -}}
weldid.weldsuite.org/passkeys-rp-id
{{- end }}

{{/*
publicUrl, checked: https, a host, nothing after it (no path, query,
fragment or trailing slash). The __Host- session cookies need https and the
root path.
*/}}
{{- define "weldid.publicUrl" -}}
{{- $raw := required "publicUrl is required, e.g. https://auth.example.com" .Values.publicUrl }}
{{- $u := urlParse $raw }}
{{- if ne $u.scheme "https" }}
{{- fail (printf "publicUrl must be an https URL, got %q" $raw) }}
{{- end }}
{{- if or (not $u.hostname) $u.path $u.query $u.fragment $u.userinfo }}
{{- fail (printf "publicUrl must be a bare origin, https://<host>, with no path or trailing slash, got %q" $raw) }}
{{- end }}
{{- /* Issuer URLs are compared as exact strings: one spelling only. */}}
{{- if or (ne $raw (lower $raw)) (hasSuffix ":443" $raw) }}
{{- fail (printf "publicUrl must be in canonical form (lower case, no :443), got %q" $raw) }}
{{- end }}
{{- $raw }}
{{- end }}

{{/* The public host (no port): the ingress host. */}}
{{- define "weldid.host" -}}
{{- (urlParse (include "weldid.publicUrl" .)).hostname }}
{{- end }}

{{/* passkeys.rpId, checked: the public host or a parent domain of it. */}}
{{- define "weldid.rpId" -}}
{{- $rp := required "passkeys.rpId is required (and can never change after the first start; see values.yaml)" .Values.passkeys.rpId }}
{{- $host := include "weldid.host" . }}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$" $rp) }}
{{- fail (printf "passkeys.rpId must be a lower-case domain name (no scheme, port or path), got %q" $rp) }}
{{- end }}
{{- if not (or (eq $rp $host) (hasSuffix (printf ".%s" $rp) $host)) }}
{{- fail (printf "passkeys.rpId %q must be publicUrl's host %q or a parent domain of it" $rp $host) }}
{{- end }}
{{- $rp }}
{{- end }}

{{/* A whole number from values (YAML numbers may arrive as float64). Takes (list "name" value). */}}
{{- define "weldid.int" -}}
{{- $name := index . 0 }}
{{- $v := index . 1 }}
{{- if not (or (kindIs "float64" $v) (kindIs "int64" $v) (kindIs "int" $v)) }}
{{- fail (printf "%s must be a number, got %v (%s)" $name $v (kindOf $v)) }}
{{- end }}
{{- if or (ne (float64 $v) (floor $v)) (lt (float64 $v) 0.0) }}
{{- fail (printf "%s must be a whole number of zero or more, got %v" $name $v) }}
{{- end }}
{{- int64 $v }}
{{- end }}

{{/* A boolean from values. Takes (list "name" value). */}}
{{- define "weldid.bool" -}}
{{- $name := index . 0 }}
{{- $v := index . 1 }}
{{- if not (kindIs "bool" $v) }}
{{- fail (printf "%s must be true or false, got %v" $name $v) }}
{{- end }}
{{- ternary "true" "false" $v }}
{{- end }}

{{/*
A TOML basic string. JSON's string escapes are a subset of TOML's, so toJson
is always correct; Go's JSON also escapes the characters < > & as unicode escapes,
which are put back when the string holds no backslash (then every such escape came
from that escaping), so "Name <a@b>" and query strings stay readable.
*/}}
{{- define "weldid.tomlString" -}}
{{- $s := toString . -}}
{{- if contains "\\" $s -}}
{{- $s | toJson -}}
{{- else -}}
{{- $s | toJson | replace "\\u003c" "<" | replace "\\u003e" ">" | replace "\\u0026" "&" -}}
{{- end -}}
{{- end }}

{{/* A TOML key: bare when it can be, else quoted. */}}
{{- define "weldid.tomlKey" -}}
{{- if regexMatch "^[A-Za-z0-9_-]+$" . -}}
{{- . -}}
{{- else -}}
{{- include "weldid.tomlString" . -}}
{{- end -}}
{{- end }}

{{/* One of a list of words. Takes (list "name" value (list allowed...)). */}}
{{- define "weldid.oneOf" -}}
{{- $name := index . 0 }}
{{- $v := index . 1 }}
{{- $allowed := index . 2 }}
{{- if not (has $v $allowed) }}
{{- fail (printf "%s must be one of %s, got %q" $name (join ", " $allowed) (toString $v)) }}
{{- end }}
{{- include "weldid.tomlString" $v }}
{{- end }}

{{/* A list of strings as a TOML array. Takes (list "name" value). */}}
{{- define "weldid.strings" -}}
{{- $name := index . 0 }}
{{- $v := index . 1 }}
{{- if not (kindIs "slice" $v) }}
{{- fail (printf "%s must be a list, got %v" $name $v) }}
{{- end }}
{{- $parts := list }}
{{- range $v }}
{{- if not (kindIs "string" .) }}
{{- fail (printf "%s must be a list of strings, got %v" $name $v) }}
{{- end }}
{{- $parts = append $parts (include "weldid.tomlString" .) }}
{{- end }}
{{- printf "[%s]" (join ", " $parts) }}
{{- end }}

{{/*
Any value as a TOML value: strings, booleans, numbers (whole numbers as
integers), lists as arrays and maps as one-line inline tables. Null entries
in a map are left out.
*/}}
{{- define "weldid.tomlValue" -}}
{{- if kindIs "map" . -}}
{{- $parts := list -}}
{{- range $k, $x := . -}}
{{- if not (kindIs "invalid" $x) -}}
{{- $parts = append $parts (printf "%s = %s" (include "weldid.tomlKey" $k) (include "weldid.tomlValue" $x)) -}}
{{- end -}}
{{- end -}}
{ {{- join ", " $parts -}} }
{{- else if kindIs "slice" . -}}
{{- $parts := list -}}
{{- range . -}}
{{- $parts = append $parts (include "weldid.tomlValue" .) -}}
{{- end -}}
[ {{- join ", " $parts -}} ]
{{- else if kindIs "string" . -}}
{{- include "weldid.tomlString" . -}}
{{- else if kindIs "bool" . -}}
{{- ternary "true" "false" . -}}
{{- else if or (kindIs "float64" .) (kindIs "int64" .) (kindIs "int" .) -}}
{{- if eq (float64 .) (floor .) -}}{{- int64 . -}}{{- else -}}{{- . -}}{{- end -}}
{{- else -}}
{{- fail (printf "can't write %v (%s) into weldid.toml" . (kindOf .)) -}}
{{- end -}}
{{- end }}

{{/* The environment variable a client_secret_basic client's secret is read from. */}}
{{- define "weldid.clientSecretEnv" -}}
{{- printf "WELDID_CLIENT_SECRET_%s" (regexReplaceAll "[^A-Z0-9]" (upper .id) "_") }}
{{- end }}

{{/*
The environment variable a social provider's secret is read from:
WELDID_SOCIAL_<ISSUER>_<PROVIDER>_SECRET (Google, Microsoft: the client
secret), WELDID_SOCIAL_<ISSUER>_APPLE_KEY (Apple: the .p8 key).
*/}}
{{- define "weldid.socialSecretEnv" -}}
{{- printf "WELDID_SOCIAL_%s_%s_%s" (upper (toString .issuer)) (upper (toString .provider)) (ternary "KEY" "SECRET" (eq (toString .provider) "apple")) }}
{{- end }}

{{/* Secret name of a `secrets` entry. Takes (list $ entry "name"). */}}
{{- define "weldid.secretName" -}}
{{- $root := index . 0 }}
{{- $entry := index . 1 }}
{{- $name := index . 2 }}
{{- required (printf "secrets.%s.existingSecret or secrets.existingSecret is required" $name) ($entry.existingSecret | default $root.Values.secrets.existingSecret) }}
{{- end }}

{{/*
The environment of every container that runs the binary (the server, and
the migration Job): the secrets from their Secrets, then RUST_LOG and
extraEnv.
*/}}
{{- define "weldid.env" -}}
{{- $s := .Values.secrets -}}
- name: WELDID_DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ include "weldid.secretName" (list . $s.databaseUrl "databaseUrl") }}
      key: {{ required "secrets.databaseUrl.key is required" $s.databaseUrl.key }}
- name: WELDID_MASTER_KEY
  valueFrom:
    secretKeyRef:
      name: {{ include "weldid.secretName" (list . $s.masterKey "masterKey") }}
      key: {{ required "secrets.masterKey.key is required" $s.masterKey.key }}
- name: WELDID_SMTP_URL
  valueFrom:
    secretKeyRef:
      name: {{ include "weldid.secretName" (list . $s.smtpUrl "smtpUrl") }}
      key: {{ required "secrets.smtpUrl.key is required" $s.smtpUrl.key }}
{{- if $s.valkeyUrl.enabled }}
- name: WELDID_VALKEY_URL
  valueFrom:
    secretKeyRef:
      name: {{ include "weldid.secretName" (list . $s.valkeyUrl "valkeyUrl") }}
      key: {{ required "secrets.valkeyUrl.key is required" $s.valkeyUrl.key }}
{{- end }}
{{- range .Values.clients }}
{{- if eq (.authMethod | default "") "client_secret_basic" }}
{{- $env := include "weldid.clientSecretEnv" . }}
{{- $ref := .secret | default dict }}
- name: {{ $env }}
  valueFrom:
    secretKeyRef:
      name: {{ $ref.existingSecret | default $.Values.secrets.existingSecret | required (printf "clients %s: secret.existingSecret or secrets.existingSecret is required" .id) }}
      key: {{ $ref.key | default $env }}
{{- end }}
{{- end }}
{{- range .Values.social }}
{{- $env := include "weldid.socialSecretEnv" . }}
{{- $ref := .secret | default dict }}
- name: {{ $env }}
  valueFrom:
    secretKeyRef:
      name: {{ $ref.existingSecret | default $.Values.secrets.existingSecret | required (printf "social %s/%s: secret.existingSecret or secrets.existingSecret is required" (toString .issuer) (toString .provider)) }}
      key: {{ $ref.key | default $env }}
{{- end }}
- name: RUST_LOG
  value: {{ .Values.logLevel | quote }}
{{- with .Values.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{/* The volumes every pod that runs the binary mounts. Takes (list $ configMapName). */}}
{{- define "weldid.volumes" -}}
- name: config
  configMap:
    name: {{ index . 1 }}
- name: tmp
  emptyDir:
    sizeLimit: 64Mi
{{- end }}

{{- define "weldid.volumeMounts" -}}
- name: config
  mountPath: /etc/weldid
  readOnly: true
- name: tmp
  mountPath: /tmp
{{- end }}
