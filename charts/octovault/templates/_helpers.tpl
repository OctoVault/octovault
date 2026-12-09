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
app.kubernetes.io/name: {{ include "octovault.name" . | quote }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Return the image tag.
If .Values.image.tag is set, use it.
Otherwise use "v" + .Chart.AppVersion: release tags (and so the pushed image tags) are v<version>, and appVersion is
<version> without the "v". The release workflow checks that appVersion matches the tag, so this is the one place that
ties the chart to its image.
A numeric tag (a values file reads image.tag: 20241207 as a float64) renders as written, not as 2.0241207e+07.
*/}}
{{- define "octovault.imageTag" -}}
{{- include "octovault.envValue" (.Values.image.tag | default (printf "v%s" (trimPrefix "v" .Chart.AppVersion))) -}}
{{- end }}

{{/*
octovault.podSecurityContextDefaults and octovault.securityContextDefaults hold the restricted defaults. values.yaml
repeats them so users can see and override single fields; test/chart checks that the two stay the same.
*/}}
{{- define "octovault.podSecurityContextDefaults" -}}
runAsNonRoot: true
seccompProfile:
  type: RuntimeDefault
{{- end }}

{{- define "octovault.securityContextDefaults" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop:
    - ALL
{{- end }}

{{/*
octovault.securityContext renders a securityContext body as YAML, or nothing. Takes (list name value defaults):
- value missing or null: the defaults. Helm drops a key set to null, and helm upgrade --reuse-values from a release
  that predates the setting has no key, so neither can be told apart from "never set". Both keep the hardening.
- value is a map: used as given. Helm has already merged it with the defaults in values.yaml, so single fields are
  overridden, or removed with null. enabled: false renders no securityContext at all (platforms such as OpenShift
  that assign their own). enabled itself is not rendered.
- anything else fails rendering, so a typo never leaves the pod without hardening.
The map is rendered with toYaml directly: no include/fromYaml round trip, which turns bad input into an "Error" key.
*/}}
{{- define "octovault.securityContext" -}}
{{- $name := index . 0 -}}
{{- $value := index . 1 -}}
{{- if kindIs "invalid" $value -}}
{{- $value = index . 2 | fromYaml -}}
{{- end -}}
{{- if not (kindIs "map" $value) -}}
{{- fail (printf "%s must be a map, got %v (%s)" $name $value (kindOf $value)) -}}
{{- end -}}
{{- $enabled := true -}}
{{- if hasKey $value "enabled" -}}
{{- $enabled = get $value "enabled" -}}
{{- if not (kindIs "bool" $enabled) -}}
{{- fail (printf "%s.enabled must be true or false, got %v (%s)" $name $enabled (kindOf $enabled)) -}}
{{- end -}}
{{- end -}}
{{- $body := omit $value "enabled" -}}
{{- if and $enabled $body -}}
{{- toYaml $body -}}
{{- end -}}
{{- end }}

{{/*
octovault.flag renders a "--name=value" container arg, quoted. Takes (list name value valuesPath). A null value (the
key set to null) fails rendering instead of reaching the controller as "--name=<nil>". These keys have been in
values.yaml since the first chart version, so helm upgrade --reuse-values always has them.
*/}}
{{- define "octovault.flag" -}}
{{- $value := index . 1 -}}
{{- if kindIs "invalid" $value -}}
{{- fail (printf "%s must be set" (index . 2)) -}}
{{- end -}}
{{- printf "%s=%v" (index . 0) $value | quote -}}
{{- end }}

{{/*
octovault.intEnv renders an integer setting as an env value (a string; octovault.env quotes it).
Numbers go through int64, so an unquoted large number does not render as 2e+06.
Strings are passed through untouched, so an invalid value reaches the controller as written
and is reported there, instead of being turned into "0". Other values (1.5, true) fail rendering
instead of silently becoming 1 or 0: that is a value the template itself would change, so only the template can
catch it. The range (positive, at most 100000 for cache sizes) is the controller's rule (internal/config):
values.schema.json repeats it for early feedback, and test/chart checks that both agree.
Call it through octovault.intEnvFrom, which handles a missing key.
*/}}
{{- define "octovault.intEnv" -}}
{{- if kindIs "string" . -}}
{{- . -}}
{{- else if or (kindIs "int" .) (kindIs "int64" .) (and (kindIs "float64" .) (eq (float64 .) (float64 (int64 .)))) -}}
{{- int64 . -}}
{{- else -}}
{{- fail (printf "integer setting has a non-integer value %v (%s); use a whole number" . (kindOf .)) -}}
{{- end -}}
{{- end }}

{{/*
octovault.intEnvFrom renders key from the env map with octovault.intEnv, or default when the key is missing
(e.g. helm upgrade --reuse-values from a release that predates the setting; a null in values also removes
the key). A value that is present is passed through as is, so "" reaches the controller and selects its default.
Usage: include "octovault.intEnvFrom" (list .Values.controller.env "MAX_WORKERS" 1)
*/}}
{{- define "octovault.intEnvFrom" -}}
{{- $env := index . 0 | default dict -}}
{{- $key := index . 1 -}}
{{- if hasKey $env $key -}}
{{- include "octovault.intEnv" (index $env $key) -}}
{{- else -}}
{{- include "octovault.intEnv" (index . 2) -}}
{{- end -}}
{{- end }}

{{/*
octovault.bool reads a flag strictly: a real bool, or the string "true"/"false" (any case, e.g. from
--set-string). A missing value or "" is false. Anything else fails rendering, because Go templates treat every
non-empty string as true, so "false" or "no" would turn the setting on. The value always renders as "true" or
"false", which the controller (internal/config, strconv.ParseBool) reads the same way. values.schema.json reports
the same values earlier, but it can be skipped (helm --skip-schema-validation), so this check is the last line of
defense.
Returns "true" or "". Usage: include "octovault.bool" (list .Values.x "x")
*/}}
{{- define "octovault.bool" -}}
{{- $v := index . 0 -}}
{{- $name := index . 1 -}}
{{- if kindIs "bool" $v -}}
{{- if $v }}true{{ end -}}
{{- else if kindIs "invalid" $v -}}
{{- else if and (kindIs "string" $v) (has (lower (trim $v)) (list "true" "false" "")) -}}
{{- if eq (lower (trim $v)) "true" }}true{{ end -}}
{{- else -}}
{{- fail (printf "%s must be true or false, got %v (%s)" $name $v (kindOf $v)) -}}
{{- end -}}
{{- end }}

{{/*
octovault.ncp renders .Values.controller.ncp as YAML when NCP is enabled, and nothing otherwise, so callers can
use (include "octovault.ncp" .) | fromYaml with "with". A missing ncp block (helm upgrade --reuse-values from a
release that predates it) counts as disabled. The flags come out as real bools. Settings that cannot work fail
rendering here instead of making the controller exit at startup:
  - not exactly one credential source;
  - an extraEnv key that decides whether NCP is on or which credential source it uses: NCP_SM_ENABLED would turn
    off what controller.ncp turned on (the key Secret and pod label would stay, with NCP off), an NCLOUD_* key
    would make the controller pick static keys over the source chosen here (or conflict with the key files), and
    NCP_USE_SERVER_ROLE would let it fall back to the Server Role when Pod Identity is not injected. Other NCP_*
    keys in extraEnv simply override the chart's value, like any other extraEnv entry (see octovault.env);
  - a volume named ncp-keys in extraVolumes/extraVolumeMounts, which would clash with the key Secret volume.
*/}}
{{- define "octovault.ncp" -}}
{{- $ncp := deepCopy (.Values.controller.ncp | default dict) -}}
{{- if include "octovault.bool" (list $ncp.enabled "controller.ncp.enabled") -}}
{{- $_ := set $ncp "enabled" true -}}
{{- $_ = set $ncp "podIdentity" (eq (include "octovault.bool" (list $ncp.podIdentity "controller.ncp.podIdentity")) "true") -}}
{{- $_ = set $ncp "useServerRole" (eq (include "octovault.bool" (list $ncp.useServerRole "controller.ncp.useServerRole")) "true") -}}
{{- $creds := $ncp.credentials | default dict -}}
{{- $sources := 0 -}}
{{- if $creds.existingSecret }}{{ $sources = add1 $sources }}{{ end -}}
{{- if $ncp.podIdentity }}{{ $sources = add1 $sources }}{{ end -}}
{{- if $ncp.useServerRole }}{{ $sources = add1 $sources }}{{ end -}}
{{- if ne $sources 1 -}}
{{- fail "controller.ncp.enabled needs exactly one credential source: credentials.existingSecret, podIdentity or useServerRole" -}}
{{- end -}}
{{- include "octovault.validateExtraEnv" $ -}}
{{- range $.Values.controller.extraEnv -}}
{{- if or (hasPrefix "NCLOUD_" .name) (has .name (list "NCP_SM_ENABLED" "NCP_USE_SERVER_ROLE")) -}}
{{- fail (printf "controller.extraEnv sets %s while controller.ncp.enabled is true; turn NCP on/off and choose its credential source only through controller.ncp" .name) -}}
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
octovault.validateExtraEnv fails rendering on a controller.extraEnv entry the API server would reject or that would
silently do something else: not a map, a name that is missing or not a string, a key other than name/value/valueFrom
(e.g. a misspelled valuefrom), or both value and valueFrom. It runs before anything reads extraEnv (octovault.ncp,
octovault.env), so a bad entry gets this message instead of a raw template error.
*/}}
{{- define "octovault.validateExtraEnv" -}}
{{- range $i, $e := .Values.controller.extraEnv | default list -}}
{{- if not (kindIs "map" $e) -}}
{{- fail (printf "controller.extraEnv entries need a name (name/value or name/valueFrom): entry %d is %v (%s)" $i $e (kindOf $e)) -}}
{{- end -}}
{{- if not (and (kindIs "string" $e.name) $e.name) -}}
{{- fail (printf "controller.extraEnv entries need a name (a non-empty string): entry %d has name %v (%s)" $i $e.name (kindOf $e.name)) -}}
{{- end -}}
{{- range $k, $_ := $e -}}
{{- if not (has $k (list "name" "value" "valueFrom")) -}}
{{- fail (printf "controller.extraEnv entry %s has the unknown key %q; use name with value or valueFrom" $e.name $k) -}}
{{- end -}}
{{- end -}}
{{- if and (not (kindIs "invalid" $e.value)) (not (kindIs "invalid" $e.valueFrom)) -}}
{{- fail (printf "controller.extraEnv entry %s sets both value and valueFrom; set only one" $e.name) -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
octovault.envValue a value as an env string: nothing for a missing value, a whole number through int64 (YAML reads
numbers as float64, and toString would render 2000000 as 2e+06), else its string form (false -> "false").
*/}}
{{- define "octovault.envValue" -}}
{{- if and (kindIs "float64" .) (eq (float64 .) (float64 (int64 .))) -}}
{{- int64 . -}}
{{- else if not (kindIs "invalid" .) -}}
{{- toString . -}}
{{- end -}}
{{- end }}

{{/*
octovault.duration checks a duration setting the way the controller reads it (internal/config: time.ParseDuration,
greater than zero) and renders it trimmed; empty renders nothing (the controller default). Arguments: (list value
name). The schema checks the form, but a pattern cannot check that the sum is greater than zero and fits in a
time.Duration (at most 2562047h47m16.854775807s). Without this check 0s or 99999999999h would render and the
controller would not start. Like Go, each part is truncated to whole nanoseconds before it is added, so 0.5ns0.5ns is
zero. The sum is computed in float64, which cannot tell the last few hundred nanoseconds apart, so it must stay below
9.2233720368e18ns: about 55ms under the limit. A TTL in those last 55ms of 292 years is rejected though the
controller would take it.
*/}}
{{- define "octovault.duration" -}}
{{- $name := index . 1 -}}
{{- $s := trim (include "octovault.envValue" (index . 0)) -}}
{{- if $s -}}
{{- $num := "([0-9]+(\\.[0-9]*)?|\\.[0-9]+)" -}}
{{- $seg := printf "%s(ns|us|µs|μs|ms|s|m|h)" $num -}}
{{- if not (regexMatch (printf "^(%s)+$" $seg) $s) -}}
{{- fail (printf "%s %q is not a duration such as 90s or 10m" $name $s) -}}
{{- end -}}
{{- $unit := dict "ns" 1.0 "us" 1e3 "µs" 1e3 "μs" 1e3 "ms" 1e6 "s" 1e9 "m" 6e10 "h" 3.6e12 -}}
{{- $ns := 0.0 -}}
{{- range regexFindAll $seg $s -1 -}}
{{- $n := regexFind (printf "^%s" $num) . -}}
{{- $ns = addf $ns (floor (mulf (float64 $n) (index $unit (trimPrefix $n .)))) -}}
{{- end -}}
{{- if lt $ns 1.0 -}}
{{- fail (printf "%s %q must be greater than zero" $name $s) -}}
{{- end -}}
{{- if ge $ns 9.2233720368e18 -}}
{{- fail (printf "%s %q is longer than a duration can be (at most 2562047h)" $name $s) -}}
{{- end -}}
{{- $s -}}
{{- end -}}
{{- end }}

{{/*
octovault.env renders the manager container's env as a YAML list, each name exactly once:
1. The chart-managed variables (controller.env; controller.ncp; controller.tenancy), then controller.extraEnv in
   its order. controller.env takes only the keys listed below (see the check at the top).
2. A name that is already in the list is replaced where it is (the first position wins, the last value wins), so an
   extraEnv override stays where the chart put the variable and earlier references to it keep seeing it.
3. Kubernetes expands $(VAR) only from variables defined earlier in the list. The list is ordered so that every
   reference to a variable in the list comes after that variable (a stable topological sort: without references the
   order of steps 1-2 is kept). A reference cycle fails rendering. $$(VAR) is an escape and is not a reference.
A missing controller.env key (helm upgrade --reuse-values from a release that predates it) renders the chart
default for integer settings and "" for the others, as before.
*/}}
{{- define "octovault.env" -}}
{{- include "octovault.validateExtraEnv" . -}}
{{- $env := .Values.controller.env | default dict -}}
{{- $strings := list "GIT_CRED_TTL" "GIT_API_URL" "GIT_REF" "GIT_REVISION_FROM_COMMIT" "AWS_REGION" "AWS_SM_TTL" "AWS_PS_TTL" -}}
{{- $known := concat (list "MAX_WORKERS") $strings (list "AWS_CACHE_MAX_ENTRIES") -}}
{{- /* 컨트롤러 설정마다 값을 넣는 곳은 하나다. controller.env 는 위 키만 받고, 테넌트 경계는 controller.tenancy,
       NCP 는 controller.ncp, 그 밖의 변수는 controller.extraEnv 로 넣는다. controller.env 가 아무 키나 받으면
       extraEnv 에만 붙은 검사(octovault.ncp 의 자격증명 출처 검사 등)를 그 길로 비켜 갈 수 있다. 모르는 키는
       조용히 버리지 않고 넣을 곳을 알려 주며 실패한다(버리면 켰다고 믿은 설정이 꺼진 채 배포된다).
       GIT_SCHEMA_FILE 은 컨트롤러가 더는 읽지 않는 키다. 이전 릴리스의 values 를 그대로 쓰는 업그레이드
       (helm upgrade --reuse-values)가 깨지지 않게 받기만 하고 렌더링하지 않는다. */ -}}
{{- range $name := keys $env | sortAlpha -}}
{{- if not (or (has $name $known) (eq $name "GIT_SCHEMA_FILE")) -}}
{{- $owner := "controller.extraEnv" -}}
{{- if has $name (list "REQUIRE_ALLOWED_NAMESPACES" "REQUIRE_EXTERNAL_SECRET_ALLOWLIST") -}}
{{- $owner = "controller.tenancy" -}}
{{- else if or (hasPrefix "NCP_" $name) (hasPrefix "NCLOUD_" $name) -}}
{{- $owner = "controller.ncp" -}}
{{- end -}}
{{- fail (printf "controller.env has the unknown key %q; set it through %s (controller.env takes only %s)" $name $owner (join ", " $known)) -}}
{{- end -}}
{{- end -}}
{{- $maxWorkers := include "octovault.intEnvFrom" (list $env "MAX_WORKERS" 1) -}}
{{- if eq (trim $maxWorkers) "0" -}}
{{- /* 이전 차트에서 0 은 extraArgs 의 --max-workers 를 쓰라는 뜻이었다. 이제 명시한 --max-workers 는 MAX_WORKERS 보다
       앞서므로 0 이 필요 없고, 컨트롤러는 0 을 거부한다. 시작하지 못하는 Pod 대신 여기서 알린다. */ -}}
{{- fail "controller.env.MAX_WORKERS is 0, which no longer defers to --max-workers: a --max-workers flag in controller.extraArgs now takes precedence on its own. Set MAX_WORKERS to a positive number, or \"\" for the controller default (1)" -}}
{{- end -}}
{{- $vars := list (dict "name" "MAX_WORKERS" "value" $maxWorkers) -}}
{{- range $strings -}}
{{- $value := include "octovault.envValue" (index $env .) -}}
{{- if has . (list "GIT_CRED_TTL" "AWS_SM_TTL" "AWS_PS_TTL") -}}
{{- $value = include "octovault.duration" (list (index $env .) (printf "controller.env.%s" .)) -}}
{{- else if eq . "GIT_REF" -}}
{{- /* 스키마의 pattern 은 문자열만 본다. 숫자로 쓴 값은 렌더링한 뒤에야 모양이 정해지므로(1e25 -> 1e+25) 컨트롤러와 같은
       규칙(internal/config GitRefPattern)으로 여기서 다시 본다. */ -}}
{{- if not (regexMatch "^[A-Za-z0-9._/-]*$" (trim $value)) -}}
{{- fail (printf "controller.env.GIT_REF %q is not a git ref of letters, digits, '.', '_', '/' and '-'; quote it if it is a number" $value) -}}
{{- end -}}
{{- else if eq . "GIT_REVISION_FROM_COMMIT" -}}
{{- /* 템플릿에서는 비어 있지 않은 문자열이 모두 참이라 "false" 가 켜짐이 된다. octovault.bool 로 읽어 "true"/"false" 로만 렌더링한다. */ -}}
{{- $value = ternary "true" "false" (eq (include "octovault.bool" (list (index $env .) "controller.env.GIT_REVISION_FROM_COMMIT")) "true") -}}
{{- end -}}
{{- $vars = append $vars (dict "name" . "value" $value) -}}
{{- end -}}
{{- $vars = append $vars (dict "name" "AWS_CACHE_MAX_ENTRIES" "value" (include "octovault.intEnvFrom" (list $env "AWS_CACHE_MAX_ENTRIES" 1024))) -}}
{{- /* NCP off: no NCP variable at all (the controller's default is off too). */ -}}
{{- with (include "octovault.ncp" .) | fromYaml -}}
{{- $vars = append $vars (dict "name" "NCP_SM_ENABLED" "value" "true") -}}
{{- $vars = append $vars (dict "name" "NCP_SM_TTL" "value" (include "octovault.duration" (list (.ttl | default "1m") "controller.ncp.ttl"))) -}}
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
{{- /* 오타 난 키(requireAllowedNamespace 등)는 아무것도 렌더링하지 않아 경계가 조용히 꺼진 채로 남으므로 거부한다. */ -}}
{{- range $key, $_ := . -}}
{{- if not (has $key (list "requireAllowedNamespaces" "requireExternalSecretAllowlist")) -}}
{{- fail (printf "controller.tenancy has the unknown key %q; use requireAllowedNamespaces or requireExternalSecretAllowlist" $key) -}}
{{- end -}}
{{- end -}}
{{- if include "octovault.bool" (list .requireAllowedNamespaces "controller.tenancy.requireAllowedNamespaces") -}}
{{- $vars = append $vars (dict "name" "REQUIRE_ALLOWED_NAMESPACES" "value" "true") -}}
{{- end -}}
{{- if include "octovault.bool" (list .requireExternalSecretAllowlist "controller.tenancy.requireExternalSecretAllowlist") -}}
{{- $vars = append $vars (dict "name" "REQUIRE_EXTERNAL_SECRET_ALLOWLIST" "value" "true") -}}
{{- end -}}
{{- end -}}
{{- range .Values.controller.extraEnv -}}
{{- $e := dict "name" .name -}}
{{- if not (kindIs "invalid" .value) -}}
{{- $_ := set $e "value" (include "octovault.envValue" .value) -}}
{{- else if not (kindIs "invalid" .valueFrom) -}}
{{- $_ := set $e "valueFrom" (deepCopy .valueFrom) -}}
{{- end -}}
{{- $vars = append $vars $e -}}
{{- end -}}
{{- /* 2. 이름당 하나: 처음 나온 위치에 마지막 값. */ -}}
{{- $order := list -}}
{{- $byName := dict -}}
{{- range $vars -}}
{{- if not (hasKey $byName .name) }}{{ $order = append $order .name }}{{ end -}}
{{- $_ := set $byName .name . -}}
{{- end -}}
{{- /* 3. $(VAR) 참조가 항상 앞에 정의된 변수를 보도록 안정 위상 정렬. $deps 는 위치별로 참조하는 위치 목록. */ -}}
{{- $index := dict -}}
{{- range $i, $name := $order }}{{ $_ := set $index $name $i }}{{ end -}}
{{- $deps := list -}}
{{- range $order -}}
{{- $name := . -}}
{{- $d := list -}}
{{- $value := (index $byName $name).value -}}
{{- if kindIs "string" $value -}}
{{- range regexFindAll "\\$+\\([-._a-zA-Z][-._a-zA-Z0-9]*\\)" $value -1 -}}
{{- $ref := regexReplaceAll "^\\$+\\((.*)\\)$" . "${1}" -}}
{{- if and (eq (mod (len (regexFind "^\\$+" .)) 2) 1) (hasKey $index $ref) (ne $ref $name) -}}
{{- $d = append $d (index $index $ref) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $deps = append $deps $d -}}
{{- end -}}
{{- $done := dict -}}
{{- $out := list -}}
{{- range until (len $order) -}}
{{- $pick := -1 -}}
{{- range $i, $name := $order -}}
{{- if and (lt $pick 0) (not (hasKey $done $name)) -}}
{{- $ready := true -}}
{{- range index $deps $i }}{{ if not (hasKey $done (index $order .)) }}{{ $ready = false }}{{ end }}{{ end -}}
{{- if $ready }}{{ $pick = $i }}{{ end -}}
{{- end -}}
{{- end -}}
{{- if lt $pick 0 -}}
{{- $left := list -}}
{{- range $order }}{{ if not (hasKey $done .) }}{{ $left = append $left . }}{{ end }}{{ end -}}
{{- fail (printf "controller env: the $(VAR) references among %s form a cycle, so Kubernetes cannot expand them" (join ", " $left)) -}}
{{- end -}}
{{- $name := index $order $pick -}}
{{- $_ := set $done $name true -}}
{{- $out = append $out (index $byName $name) -}}
{{- end -}}
{{- toYaml $out -}}
{{- end }}

{{/*
octovault.probePort the port of the health probe endpoint (/healthz, /readyz).

controller.probes.port is an integer. Earlier charts took controller.probes.healthz as a bind address (":8081") and
derived the container port by stripping the colon, which turned any other form ("0.0.0.0:8081") into port 0. That key
is still accepted in the ":<port>" form, since helm upgrade --reuse-values keeps it, but it may not disagree with
controller.probes.port.
*/}}
{{- define "octovault.probePort" -}}
{{- $probes := .Values.controller.probes | default dict -}}
{{- $legacy := "" -}}
{{- if $probes.healthz -}}
{{- $legacy = toString $probes.healthz -}}
{{- if not (regexMatch "^:[0-9]+$" $legacy) -}}
{{- fail (printf "controller.probes.healthz %q is not supported; set controller.probes.port (an integer) instead" $legacy) -}}
{{- end -}}
{{- end -}}
{{- $port := 8081 -}}
{{- if hasKey $probes "port" -}}
{{- $port = $probes.port -}}
{{- if kindIs "invalid" $port -}}
{{- fail "controller.probes.port must be set" -}}
{{- end -}}
{{- if not (or (kindIs "int" $port) (kindIs "int64" $port) (and (kindIs "float64" $port) (eq (float64 $port) (float64 (int64 $port))))) -}}
{{- fail (printf "controller.probes.port must be an integer, got %v" $port) -}}
{{- end -}}
{{- $port = int64 $port -}}
{{- if $legacy -}}
{{- if ne $legacy (printf ":%d" $port) -}}
{{- fail (printf "controller.probes.healthz %q is replaced by controller.probes.port (%d); set only controller.probes.port" $legacy $port) -}}
{{- end -}}
{{- end -}}
{{- else if $legacy -}}
{{- $port = int64 (trimPrefix ":" $legacy) -}}
{{- end -}}
{{- if or (lt (int64 $port) 1) (gt (int64 $port) 65535) -}}
{{- fail (printf "controller.probes.port must be between 1 and 65535, got %d" (int64 $port)) -}}
{{- end -}}
{{- int64 $port -}}
{{- end }}

{{/*
octovault.logging the controller's log level and format (zap). Missing keys (helm upgrade --reuse-values from an
earlier chart) fall back to the controller's defaults, info and json.
*/}}
{{- define "octovault.logLevel" -}}
{{- $logging := .Values.controller.logging | default dict -}}
{{- $level := toString ($logging.level | default "info") -}}
{{- if not (or (has $level (list "debug" "info" "error")) (regexMatch "^[1-9][0-9]*$" $level)) -}}
{{- fail (printf "controller.logging.level must be debug, info, error or a positive integer, got %q" $level) -}}
{{- end -}}
{{- $level -}}
{{- end }}

{{- define "octovault.logFormat" -}}
{{- $logging := .Values.controller.logging | default dict -}}
{{- $format := toString ($logging.format | default "json") -}}
{{- if not (has $format (list "json" "console")) -}}
{{- fail (printf "controller.logging.format must be json or console, got %q" $format) -}}
{{- end -}}
{{- $format -}}
{{- end }}
