{{- define "octovault.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end }}

{{- define "octovault.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name (include "octovault.name" .) | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{/*
octovault.serviceaccount the ServiceAccount name. Every template (the ServiceAccount, the Deployment, the
RoleBindings, the Pod Identity check) must use this helper so they cannot disagree. Empty falls back to the
fullname, which the Deployment and RoleBindings have always used.
*/}}
{{- define "octovault.serviceaccount" -}}
{{- default (include "octovault.fullname" .) .Values.serviceAccount.name -}}
{{- end }}


{{- define "octovault.labels" -}}
app.kubernetes.io/name: {{ include "octovault.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Return the image tag.
If .Values.image.tag is set, use it.
Otherwise, fall back to .Chart.AppVersion.
*/}}
{{- define "octovault.imageTag" -}}
{{- default .Chart.AppVersion .Values.image.tag -}}
{{- end }}

{{/*
octovault.podSecurityContext and octovault.securityContext render the pod and container securityContext as YAML.
The value from values.yaml is used when its key is present (Helm has already merged it with the chart defaults, so
single fields are overridden, or removed with null). When the key is missing (helm upgrade --reuse-values from a
release that predates the setting, or the whole block set to null) they fall back to the restricted defaults
below, which must stay in sync with values.yaml, so an upgrade never drops the hardening.
*/}}
{{- define "octovault.podSecurityContext" -}}
{{- if hasKey .Values "podSecurityContext" -}}
{{- toYaml (.Values.podSecurityContext | default dict) -}}
{{- else -}}
runAsNonRoot: true
seccompProfile:
  type: RuntimeDefault
{{- end -}}
{{- end }}

{{- define "octovault.securityContext" -}}
{{- if hasKey .Values "securityContext" -}}
{{- toYaml (.Values.securityContext | default dict) -}}
{{- else -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop:
    - ALL
{{- end -}}
{{- end }}

{{/*
octovault.intEnvFrom renders key from the map as an integer env value (a string; octovault.env quotes it), or
default when the key is missing (e.g. helm upgrade --reuse-values from a release that predates the setting; a
null in values also removes the key). values.schema.json allows only whole numbers and digit strings here.
Numbers go through int64, so a large number does not render as 2e+06. A value that is present is passed through
as is, so 0 or "" still reaches the controller and lets a --max-workers flag in extraArgs take over.
Usage: include "octovault.intEnvFrom" (list .Values.controller.env "MAX_WORKERS" 1)
*/}}
{{- define "octovault.intEnvFrom" -}}
{{- $env := index . 0 | default dict -}}
{{- $v := index . 2 -}}
{{- if hasKey $env (index . 1) }}{{ $v = index $env (index . 1) }}{{ end -}}
{{- if kindIs "string" $v }}{{ $v }}{{ else }}{{ int64 $v }}{{ end -}}
{{- end }}

{{/*
octovault.bool reads a flag like the controller does: a real bool, or the string "true"/"false" in any case
(e.g. from --set-string; values.schema.json rejects anything else). A missing value or "" is false. Go templates
treat every non-empty string as true, so such a flag must not be tested with a bare if.
Returns "true" or "". Usage: include "octovault.bool" .Values.x
*/}}
{{- define "octovault.bool" -}}
{{- if eq (lower (trim (toString .))) "true" }}true{{ end -}}
{{- end }}

{{/*
octovault.ncp renders .Values.controller.ncp as YAML when NCP is enabled, and nothing otherwise, so callers can
use (include "octovault.ncp" .) | fromYaml with "with". A missing ncp block (helm upgrade --reuse-values from a
release that predates it) counts as disabled. The flags come out as real bools. Settings that cannot work fail
rendering here instead of making the controller exit at startup:
  - not exactly one credential source;
  - an extraEnv key that decides the credential source: an NCLOUD_* key would make the controller pick static
    keys over the source chosen here (or conflict with the key files), and NCP_USE_SERVER_ROLE would let it fall
    back to the Server Role when Pod Identity is not injected. Other NCP_* keys in extraEnv simply override the
    chart's value, like any other extraEnv entry (see octovault.env);
  - a volume named ncp-keys in extraVolumes/extraVolumeMounts, which would clash with the key Secret volume.
*/}}
{{- define "octovault.ncp" -}}
{{- $ncp := deepCopy (.Values.controller.ncp | default dict) -}}
{{- if include "octovault.bool" $ncp.enabled -}}
{{- $_ := set $ncp "enabled" true -}}
{{- $_ = set $ncp "podIdentity" (eq (include "octovault.bool" $ncp.podIdentity) "true") -}}
{{- $_ = set $ncp "useServerRole" (eq (include "octovault.bool" $ncp.useServerRole) "true") -}}
{{- $creds := $ncp.credentials | default dict -}}
{{- $sources := 0 -}}
{{- if $creds.existingSecret }}{{ $sources = add1 $sources }}{{ end -}}
{{- if $ncp.podIdentity }}{{ $sources = add1 $sources }}{{ end -}}
{{- if $ncp.useServerRole }}{{ $sources = add1 $sources }}{{ end -}}
{{- if ne $sources 1 -}}
{{- fail "controller.ncp.enabled needs exactly one credential source: credentials.existingSecret, podIdentity or useServerRole" -}}
{{- end -}}
{{- range $.Values.controller.extraEnv -}}
{{- if or (hasPrefix "NCLOUD_" .name) (eq .name "NCP_USE_SERVER_ROLE") -}}
{{- fail (printf "controller.extraEnv sets %s while controller.ncp.enabled is true; choose the NCP credential source only through controller.ncp" .name) -}}
{{- end -}}
{{- end -}}
{{- range concat ($.Values.controller.extraVolumes | default list) ($.Values.controller.extraVolumeMounts | default list) -}}
{{- if eq .name "ncp-keys" -}}
{{- fail "controller.extraVolumes/extraVolumeMounts use the name ncp-keys, which controller.ncp uses for the key Secret; rename it" -}}
{{- end -}}
{{- end -}}
{{- toYaml $ncp -}}
{{- end -}}
{{- end }}

{{/*
octovault.ncpKeySecret the Secret holding the NCP static keys, or nothing.
*/}}
{{- define "octovault.ncpKeySecret" -}}
{{- with (include "octovault.ncp" .) | fromYaml -}}
{{- with .credentials }}{{ .existingSecret | default "" }}{{ end -}}
{{- end -}}
{{- end }}

{{/*
octovault.ncpPodIdentity "true" when the pod should get the nks.ncloud.com/pod-identity label, or nothing.
NKS limits namespace + ServiceAccount name to 38 characters; a longer pair would never get credentials.
*/}}
{{- define "octovault.ncpPodIdentity" -}}
{{- with (include "octovault.ncp" .) | fromYaml -}}
{{- if .podIdentity -}}
{{- $sa := include "octovault.serviceaccount" $ -}}
{{- if gt (add (len $.Release.Namespace) (len $sa)) 38 -}}
{{- fail (printf "controller.ncp.podIdentity: namespace %q + ServiceAccount %q is longer than the 38 characters NKS Pod Identity allows; set a shorter serviceAccount.name (e.g. octovault)" $.Release.Namespace $sa) -}}
{{- end -}}
true
{{- end -}}
{{- end -}}
{{- end }}

{{/*
octovault.envValue a value as an env string: nothing for a missing value, else its string form (false -> "false").
*/}}
{{- define "octovault.envValue" -}}
{{- if not (kindIs "invalid" .) }}{{ toString . }}{{ end -}}
{{- end }}

{{/*
octovault.env renders the manager container's env as a YAML list, built as one ordered map keyed by name:
first the chart-managed variables (controller.env, controller.ncp), then controller.extraEnv in its order.
Setting a name that is already in the map replaces that entry and moves it to the new position, so every name
is rendered exactly once and extraEnv wins over the chart (name/value or name/valueFrom). Keeping extraEnv in
its own order after the chart's variables keeps $(VAR) references between them working.
A missing controller.env key (helm upgrade --reuse-values from a release that predates it) renders the chart
default for integer settings and "" for the others, as before.
*/}}
{{- define "octovault.env" -}}
{{- $env := .Values.controller.env | default dict -}}
{{- $vars := list
  (dict "name" "MAX_WORKERS" "value" (include "octovault.intEnvFrom" (list $env "MAX_WORKERS" 1)))
-}}
{{- range list "GIT_CRED_TTL" "GIT_API_URL" "GIT_REF" "GIT_REVISION_FROM_COMMIT" "GIT_SCHEMA_FILE" "AWS_REGION" "AWS_SM_TTL" "AWS_PS_TTL" -}}
{{- $vars = append $vars (dict "name" . "value" (include "octovault.envValue" (index $env .))) -}}
{{- end -}}
{{- $vars = append $vars (dict "name" "AWS_CACHE_MAX_ENTRIES" "value" (include "octovault.intEnvFrom" (list $env "AWS_CACHE_MAX_ENTRIES" 1024))) -}}
{{- /* NCP off: no NCP variable at all (the controller's default is off too). */ -}}
{{- with (include "octovault.ncp" .) | fromYaml -}}
{{- $vars = append $vars (dict "name" "NCP_SM_ENABLED" "value" "true") -}}
{{- $vars = append $vars (dict "name" "NCP_SM_TTL" "value" (include "octovault.envValue" (.ttl | default "1m"))) -}}
{{- $vars = append $vars (dict "name" "NCP_CACHE_MAX_ENTRIES" "value" (include "octovault.intEnvFrom" (list . "cacheMaxEntries" 1024))) -}}
{{- if .useServerRole -}}
{{- $vars = append $vars (dict "name" "NCP_USE_SERVER_ROLE" "value" "true") -}}
{{- end -}}
{{- with .credentials -}}
{{- if .existingSecret -}}
{{- $dir := .mountPath | default "/var/run/secrets/ncp" -}}
{{- $vars = append $vars (dict "name" "NCLOUD_ACCESS_KEY_ID_FILE" "value" (printf "%s/%s" $dir (.accessKeyKey | default "accessKey"))) -}}
{{- $vars = append $vars (dict "name" "NCLOUD_SECRET_KEY_FILE" "value" (printf "%s/%s" $dir (.secretKeyKey | default "secretKey"))) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- /* Tenant boundaries: rendered only when on, so the default env is unchanged and a missing block
       (helm upgrade --reuse-values from an older release) keeps the controller default (off). */ -}}
{{- with .Values.controller.tenancy -}}
{{- if include "octovault.bool" .requireAllowedNamespaces -}}
{{- $vars = append $vars (dict "name" "REQUIRE_ALLOWED_NAMESPACES" "value" "true") -}}
{{- end -}}
{{- if include "octovault.bool" .requireExternalSecretAllowlist -}}
{{- $vars = append $vars (dict "name" "REQUIRE_EXTERNAL_SECRET_ALLOWLIST" "value" "true") -}}
{{- end -}}
{{- end -}}
{{- range .Values.controller.extraEnv -}}
{{- $e := deepCopy . -}}
{{- if hasKey $e "value" -}}
{{- $_ := set $e "value" (include "octovault.envValue" $e.value) -}}
{{- end -}}
{{- $vars = append $vars $e -}}
{{- end -}}
{{- $out := list -}}
{{- range $e := $vars -}}
{{- $kept := list -}}
{{- range $out -}}
{{- if ne (toString .name) (toString $e.name) }}{{ $kept = append $kept . }}{{ end -}}
{{- end -}}
{{- $out = append $kept $e -}}
{{- end -}}
{{- toYaml $out -}}
{{- end }}
