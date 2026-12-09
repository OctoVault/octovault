# OctoVault

![OctoVault](docs/assets/logo.png)

OctoVault is a Kubernetes operator that pulls config/secrets from **GitHub** (per repo + path, on an optional **git ref**) and materializes them as native **ConfigMaps** or **Secrets**.  
It also supports external secret sources referenced from your Git-backed `values.yaml`:
- **Key Value** pairs
- **AWS Secrets Manager** (JSON key extraction, stage-aware, cached)
- **AWS Systems Manager Parameter Store** (String/SecureString/StringList, JSON key extraction, cached)

- **CRDs**
    - `OctoRepository` **(cluster-scoped)** — stores GitHub owner/organization and a reference to a namespaced credentials `Secret`. Any namespace can reuse it.
    - `OctoVault` **(namespaced)** — points at a repo/path (and optional `gitRef`), validates & applies data into a target `ConfigMap`/`Secret`.

- **Status you can trust**: `Phase` (`Pending`/`Synced`/`Failed`), `ObservedRevision` (blob SHA of `values.yaml`; commit SHA with `GIT_REVISION_FROM_COMMIT=true`), `ResolvedType` (`ConfigMap|Secret`), `LastSyncedTime`, and a `Ready` condition.

---

## How it works

1. Create a **GitHub credentials Secret** (PAT) in some namespace (e.g., `octovault-system`, `my-app`).
2. Create a **cluster-scoped** `OctoRepository` pointing at `github.com/<owner>` and referencing that Secret **with namespace+name**.
3. In your workload namespace, create an **OctoVault** referencing the `OctoRepository` by name, plus `repository`, `path` to `values.yaml`, and optional `gitRef` (branch/tag/SHA).
4. The operator:
    - fetches `values.yaml` via GitHub API (one request per poll, conditional via `ETag`),
    - **optionally** pulls individual keys from **AWS Secrets Manager** (`type: AwsSecretManager`), **AWS SSM Parameter Store** (`type: AwsParameterStore`) or **NCP Secret Manager** (`type: NcpSecretManager`, see [NCP Secret Manager](#ncp-secret-manager)),
    - validates and applies as a **ConfigMap** or **Secret**,
    - records status and emits Events.

It keeps the target resource in sync on a timer (`spec.pollInterval`), and also reacts right away when the
target `ConfigMap`/`Secret` is deleted, when anyone else writes its data, removing keys included (`data`, or
`binaryData` on a `ConfigMap`; seen in the target's `managedFields`), when OctoVault's own labels/annotations on it
are changed (including the ownership mark `octovault.it/owner-uid`, see [Permissions & security](#permissions--security)), or
when `octovault.it/adopt: "true"` is added. Labels and annotations that others add are left alone and do not
trigger a reconcile, so labels injected by mutating webhooks or policy engines don't cause a reconcile loop.
Something that keeps rewriting the target's data will still trigger a reconcile
(and a conditional GitHub request) every time it does so; don't point another controller at the same data. If `metadata.type` switches between `ConfigMap` and
`Secret`, the previous object (if this `OctoVault` owns it) is deleted.
The one exception to "right away": while the credential's token is rate limited (`RateLimited`), nothing is
fetched, so a deleted target is recreated only after the limit resets.

Polling is designed to stay well inside GitHub's PAT rate limit: each poll issues a
single `contents` request, sent as a conditional request with `If-None-Match`. GitHub
does not count `304 Not Modified` responses against the primary rate limit, so an
unchanged `values.yaml` costs nothing. See [Rate limits](#rate-limits).

###

```mermaid
%% Reference map: how OctoVault and OctoRepository relate

graph LR
  subgraph NS_X["Namespace: team-a"]
    S["Secret: my-org-credentials<br/>label: octovault.it/repository=true"]
  end

  subgraph Cluster["Cluster Scope"]
    OR["OctoRepository: my-org-credentials<br/>scope: Cluster<br/>spec.credentialsRef:<br/>name: my-org-credentials<br/>namespace: team-a<br/>spec.organization: github.com/my-org"]
  end

  subgraph NS_Y["Namespace: app-ns"]
    OV["OctoVault: app-config<br/>spec.octoRepositoryRef.name: my-org-credentials<br/>spec.repository: my-org/my-repo<br/>spec.path: path/to/values.yaml<br/>spec.gitRef: main<br/>spec.targetName: app-config"]
    CM["ConfigMap / Secret<br/>managed-by: octovault<br/>labels:<br/>octovault.it/owner-ns=app-ns<br/>octovault.it/owner-name=app-config<br/>annotation:<br/>octovault.it/owner=app-ns/app-config"]
  end

  OR -- references --> S
  OV -- references by name --> OR
  OV -- reconciles --> CM
```

```mermaid
%% Reconciliation flow from create to applied output

sequenceDiagram
  participant U as User
  participant API as Kubernetes API
  participant ORC as OctoRepositoryReconciler
  participant OVC as OctoVaultReconciler
  participant GH as GitHub API

  U->>API: apply Secret (my-org-credentials)<br/>labels: octovault.it/repository=true
  U->>API: apply OctoRepository (Cluster) "my-org-credentials"<br/>spec.credentialsRef=team-a/my-org-credentials
  ORC->>API: get Secret (team-a/my-org-credentials)
  ORC->>API: update OctoRepository.status = Synced / Ready

  U->>API: apply OctoVault (app-ns/app-config)<br/>spec.octoRepositoryRef.name=my-org-credentials<br/>spec.repository=my-org/my-repo<br/>spec.path=values.yaml<br/>(opt) spec.gitRef=main
  OVC->>API: get OctoRepository (Cluster)
  OVC->>API: get Secret (team-a/my-org-credentials)
  OVC->>GH: fetch values.yaml at ref (gitRef or default)
  OVC->>API: create/update ConfigMap or Secret (app-ns)<br/>labels: managed-by=octovault, owner-ns/owner-name<br/>annotation: owner=ns/name
  OVC->>API: update OctoVault.status<br/>phase=Synced, resolvedType=ConfigMap|Secret,<br/>observedRevision=<blob SHA>, lastSyncedTime=now
```

---

## CRDs

### OctoRepository (cluster-scoped)

One per GitHub owner/org for the whole cluster. Credentials live in a namespaced `Secret`; the `OctoRepository` is cluster-scoped so any namespace can reuse it.

Example:
```yaml
apiVersion: octovault.it/v1alpha1
kind: OctoRepository
metadata:
  name: my-org
spec:
  organization: "github.com/my-org"
  credentialsRef:
    namespace: octovault-system
    name: my-org-credentials
  allowedNamespaces:                 # optional; empty = any namespace (unless --require-allowed-namespaces)
    - team-a
    - team-b
  externalSecrets:                   # optional; see "External secret allowlist" below
    awsSecretsManager:
      - pattern: "team-a/*"
        namespaces: [team-a]
      - pattern: "shared/**"
        namespaces: ["*"]
    awsParameterStore:
      - pattern: "/team-a/**"
        namespaces: [team-a]
    ncpSecretManager:
      - pattern: "team-b-*"
        namespaces: [team-b]
```
`externalSecrets` limits which external secrets the `values.yaml` files read through this `OctoRepository` may reference, and from which namespaces; see [External secret allowlist](#external-secret-allowlist).

`allowedNamespaces` limits which namespaces' `OctoVault`s may use this `OctoRepository`. Leaving it empty (or unset) allows every namespace, unless the controller runs with `--require-allowed-namespaces` (see [Permissions & security](#permissions--security)): then an empty list allows no namespace. Entries are exact namespace names, plus `"*"`, which allows every namespace in either mode; there are no other wildcards, prefixes or label selectors. Once the CRDs from this release are applied, the API server rejects any entry that is not a namespace name or `"*"`, such as `team-*`. With an older CRD (for example after a `helm upgrade`, which does not update `crds/`) such an entry is accepted and treated as a literal namespace name that matches nothing, so the namespaces it was meant to cover fail with `NamespaceNotAllowed`. The token can read every repository it has access to, so set this in multi-tenant clusters. An `OctoVault` in an unlisted namespace fails with reason `NamespaceNotAllowed`. Because an older
`OctoRepository` CRD would silently drop the field (and so allow every namespace), the controller checks the
installed CRDs at startup and refuses to start until they are updated (`kubectl apply -f charts/octovault/crds/`;
see the schema revision under [Upgrading](#upgrading)).
It re-checks every minute while running and exits if an older CRD has been applied since, so the restart is refused
the same way.
Removing a namespace from the list stops further syncs, but does not delete targets that were already
synced there: they keep the last data fetched with this token. Delete those `OctoVault`s (or their
targets) if the data must not remain in that namespace.

Credentials `Secret`:
```yaml
apiVersion: v1
kind: Secret
metadata:
  name: my-org-credentials
  namespace: octovault-system
  labels:
    octovault.it/repository: "true"  # required: allows OctoRepositories to use this Secret
type: Opaque
stringData:
  username: "octovault"            # optional (defaults to "octovault")
  password: "<GITHUB_PAT>"         # required
  # passwordEncoding: base64     # optional: base64 if password is base64 text, plain (the default) otherwise
```

- Label: `octovault.it/repository: "true"` — required. The controller can read every Secret, and an `OctoRepository` is cluster-scoped, so without this opt-in anyone allowed to create an `OctoRepository` could point it at a token Secret they cannot read and have its private repositories copied into their namespace. A Secret without the label is reported as `CredentialsNotFound`. A change to a labelled Secret's data (a rotated token, say) re-verifies the `OctoRepository`s that reference it right away, and re-syncs the `OctoVault`s that use those `OctoRepository`s without waiting for their poll. Metadata-only edits to the Secret do not. Leading and trailing whitespace (such as the newline `kubectl create secret --from-file` keeps) is removed from the token.
- The `OctoRepository` must be created explicitly; the operator does not create one from the Secret.
- `status.syncedSecretName` is only the name of the credentials Secret used by the last successful access check (`spec.credentialsRef.name`); it holds no namespace. On its own it therefore does not say which Secret was verified: after `spec.credentialsRef.namespace` changes, the value looks the same whether the last successful check used the Secret in the old namespace or the one in the new namespace. A failure leaves it unchanged, so after a failure it can name a Secret the spec no longer points at; the `Ready` condition shows the current result.

### OctoVault (namespaced)

Fetches and applies one `values.yaml` as a `ConfigMap` or `Secret` in the **same** namespace.
```yaml
apiVersion: octovault.it/v1alpha1
kind: OctoVault
metadata:
  name: app-config
  namespace: demo
spec:
  octoRepositoryRef:
    name: my-org                      # cluster-scoped OctoRepository
  repository: "my-org/my-repo"        # owner/repo; owner must match the OctoRepository organization
  path: "config/environments/prod.yaml"
  gitRef: "release-2025-09"           # optional (branch/tag/SHA)
  targetName: "app-config"            # ConfigMap/Secret name
  pollInterval: "5m"                  # s/m/h duration, e.g. 90s, 5m, 1h30m (default 5m, minimum 30s; 0s/0m means the default)
```
Status (abbrev.):
```yaml
status:
  phase: Synced
  # blob SHA of values.yaml — changes iff the file content changes.
  # Set GIT_REVISION_FROM_COMMIT=true to record the commit SHA instead
  # (costs one extra GitHub request per poll).
  observedRevision: 5b32c1f...
  resolvedType: ConfigMap
  # when the current result (revision, target, external refs, Ready) was first recorded;
  # polls that find the same result do not move it
  lastSyncedTime: 2025-09-01T03:20:10Z
  conditions:
    - type: Ready
      status: "True"
      reason: "Synced"
      message: "values applied"
```

#### Reconciling on demand

An `OctoVault` or `OctoRepository` is reconciled again when its spec changes and every `pollInterval`. To
reconcile one now, without changing the spec, set the `reconcile.octovault.it/requestedAt` annotation to a new
value:
```sh
kubectl annotate octovault -n demo app-config reconcile.octovault.it/requestedAt="$(date +%s)" --overwrite
kubectl annotate octorepository my-org reconcile.octovault.it/requestedAt="$(date +%s)" --overwrite
```
The value handled last is recorded in `status.lastHandledReconcileAt`, together with the result of the
reconcile that handled it, so a script can wait until it matches what it wrote and then read `Ready`. A reconcile
that is retried within seconds without a result (another request is using the same token, or the target was
changed during the write) leaves the value unchanged until a later reconcile records one. A request that finds nothing changed records only that, without a `Synced` event. A manual reconcile re-reads Git, but external source values and repository access checks are
still served from their caches until those expire (`AWS_SM_TTL`, `AWS_PS_TTL`,
`NCP_SM_TTL`, `GIT_CRED_TTL`).
### `values.yaml` format

`values.yaml` must be under 1MB: GitHub's contents API does not return larger files inline, and the resulting
`ConfigMap`/`Secret` is limited to 1MiB anyway.

Only the keys shown below are accepted, spelled exactly as shown (keys are case-sensitive). An unknown key (a
typo such as `jsonKye` or `jsonkey`, or a field this version does not support), a key repeated in the same
mapping, or more than one YAML document with content (separated by `---`) fails the sync with `ParseFailed`,
instead of being dropped silently. Empty documents are fine. Overriding a key brought in with a merge key
(`<<: *base`) is allowed; define the anchor inside `spec.data` (for example on the first item), since an
extra top-level key that only holds an anchor is an unknown key. Values are read as YAML 1.2:
unquoted `on`, `yes` or `n` stay as written.

#### ConfigMap
```yaml
metadata:
  type: ConfigMap
  annotations:
    foo: bar
  labels:
    john: doe
spec:
  data:
    - key: FOO
      value: "bar"
```
- If `metadata.type` is `ConfigMap`, values become `.data[string]`.
- Only `Text` (default) type is supported. An item with any other `type` (an external secret source) fails the
  sync with `UnsupportedDataType`, because a `ConfigMap` is not meant to hold secrets. The NCP-only field
  `stage` fails it with `InvalidData`.
- **OctoVault writes its targets with Server-Side Apply (field manager `octovault`).** System keys are always set even if they are not declared in `values.yaml`. Labels and annotations declared in `values.yaml` are owned by OctoVault: a key removed from `values.yaml` is removed from the target on the next sync, unless another field manager also manages that key (for example Argo CD or Helm applying the same common label with the same value). Server-Side Apply then shares the ownership, and the key stays on the target until that manager drops it too. Labels and annotations added by anyone else (other controllers, mutating webhooks, `kubectl label`) are left alone. `data` always matches `values.yaml` exactly: data keys not declared there (and `binaryData` on a `ConfigMap`) are removed. Targets written by earlier releases, which replaced all labels and annotations with `Update`, are taken over on the first sync after the upgrade. If another tool rewrote a whole target (for example a Velero restore or `kubectl replace` of a dumped target), OctoVault takes over only the fields `values.yaml` declares and leaves that tool's other labels and annotations alone. When the target is unchanged, OctoVault sends no write request. Keys in the `octovault.it` domain (`octovault.it/...`, `*.octovault.it/...`) are reserved for the controller and are ignored if set in `values.yaml`.

#### Secret
```yaml
metadata:
  type: Secret
  annotations:
    foo: bar
  labels:
    john: doe
spec:
  data:
    - key: FOO
      value: "bar"                  # type omitted → Text
      # type: Text

    - key: SM_FOO
      type: AwsSecretManager        # pull from AWS Secrets Manager
      name: "prod/app/token"        # secret id/name/arn acceptable
      jsonKey: "foo.bar"            # optional dot-path into JSON. Omit for whole value.

    - key: PS_FOO                   # from AWS SSM Parameter Store
      type: AwsParameterStore
      name: "/prod/app/param"       # parameter name (supporting path-style)
      withDecryption: true          # optional, default true; false returns SecureString ciphertext
      jsonKey: "nested.key"         # optional dot-path into JSON. Omit for whole value.

    - key: DB_PASSWORD              # from NCP Secret Manager (see "NCP Secret Manager")
      type: NcpSecretManager
      name: "db-pass"               # secret name (3-15 chars) or secret ID (64 hex chars)
      jsonKey: "password"           # optional; NCP values are flat JSON key-value pairs
      stage: active                 # optional: active (default) | previous | pending
```

- If `metadata.type` is `Secret`, values become `.data[bytes]` (`Opaque`).
- Only Secret types `Text` (default), `AwsSecretManager`, `AwsParameterStore`, and `NcpSecretManager` are supported.
- Each type accepts only its own fields; any other field fails the sync with `InvalidData` instead of being
  ignored. A value of only spaces counts as not set.

  | type | fields |
  |---|---|
  | `Text` (default) | `value` |
  | `AwsSecretManager` | `name`, `jsonKey` |
  | `AwsParameterStore` | `name`, `jsonKey`, `withDecryption` |
  | `NcpSecretManager` | `name`, `jsonKey`, `stage` |

- `jsonKey` is the same for every type: it first looks for a top-level key with exactly that name (so
  `db.password` works as a key), then follows the dot path (`db.password` → `{"db":{"password":...}}`).
  A string is written without its quotes; any other value (number, `true`/`false`, object, array) exactly as it
  is written in the JSON, keys, order and spacing included. A `null` value fails like a missing key.

> Notes
>
> **AwsSecretManager**
> 
> -	Auth via your controller ServiceAccount (IRSA/web-identity/etc.).
> 
> -	jsonKey extracts a nested field from a JSON SecretString; non-string nodes are written as they appear in it.
> 
> -	The provider surfaces VersionId and VersionStages internally and caches results with a TTL.
> 
> **AwsParameterStore**
> 
> - Supports String, SecureString, and StringList.
> 
> -	withDecryption defaults to true. Set it to false only if you want the encrypted SecureString value.
> 
> -	If the parameter value is JSON, you may extract a field via jsonKey. Non-string nodes are written as they appear in it.
> 
> -	StringList is returned as-is (comma-separated); OctoVault does not split it automatically.
>
> **NcpSecretManager**
>
> -	`status.externalRefs[].versionID` is the time the secret last changed in NCP (`updateDate`, RFC 3339).
>   NCP has no per-value version ID, so this is what shows a rotation, even one that keeps the same value.
>   It also changes when only the description (memo) is edited.
>

---

## Install

### Helm

The chart (`charts/octovault`) includes CRDs in its `crds/` folder; Helm will install them automatically (Helm ≥3.2).

```
helm upgrade --install --create-namespace --namespace=octovault-system \
  --values values.yaml octovault-system oci://ghcr.io/octovault/octovault
```

The chart ships a `values.schema.json`, so `helm install`, `upgrade`, `template` and `lint` reject values of the
wrong type or range (e.g. `replicaCount: "2"`, `rbac.create: "false"` as a string, `controller.metrics.port: 0`,
`MAX_WORKERS: four`). No key is required, so `--reuse-values` from an older release still renders the defaults
for settings that release lacks. The NCP flags and `GIT_REVISION_FROM_COMMIT` also accept `"true"`/`"false"`
strings (e.g. from `--set-string`); other booleans must be real booleans. String settings that are often numeric
(`image.tag`, `GIT_REF`) accept numbers too. The TTLs must be Go durations with a unit (`90s`, `10m`, `1h30m`):
the controller does not read a bare number such as `60`, so the schema does not accept one either. The schema
follows the controller's own rules (`internal/config`), and the chart tests read the rendered environment with the
controller's code to keep the two in step. The `GIT_API_URL` pattern repeats Go's `net/url` rules, so the tests
also compare it with the controller on generated values, under the Go version the controller image is built with. The schema only
reports mistakes early: the templates keep their own checks for what they would otherwise render wrongly, and the
controller rejects the rest at startup (with `--skip-schema-validation`, a bad `GIT_API_URL` stops the controller
with an error that names it).

Common values:
```yaml
image:
  repository: ghcr.io/octovault/octovault-operator
  tag: ""             # default v<appVersion>: the image released with this chart
replicaCount: 1         # more than 1 needs leaderElection.enabled (rendering fails otherwise)
terminationGracePeriodSeconds: 30  # must exceed the controller's 25s graceful shutdown
controller:
  probes:
    port: 8081          # /healthz and /readyz
  logging:
    level: info         # debug | info | error | a positive integer (more verbose)
    format: json        # json | console
  metrics:
    enabled: true
    secure: true
    port: 8443
  enableHTTP2: false
  env:
    GIT_CRED_TTL: "10m"  # PAT verification cache TTL / OctoRepository recheck period
    GIT_API_URL: ""      # default https://api.github.com
    GIT_REF: "main"      # global default ref (fallback); set "" to use each repository's default branch
    GIT_REVISION_FROM_COMMIT: "false"  # true adds one /commits request per poll
    AWS_REGION: ""       # empty → AWS SDK default chain (IRSA)
    AWS_SM_TTL: "3m"     # AWS SM cache TTL. Default 1m
    AWS_PS_TTL: "3m"     # AWS Parameter Store cache TTL. Default 1m
    AWS_CACHE_MAX_ENTRIES: "1024"  # entries per AWS cache. Default 1024
```
### Verifying the release image

The release workflow (`.github/workflows/release.yml`) scans the manager binary in the image, signs the image
by digest with keyless [cosign](https://docs.sigstore.dev/cosign/verifying/verify/) (the signature is recorded in
the Rekor transparency log) and attaches an SBOM and SLSA provenance. Verify the digest you deploy:

```
image=ghcr.io/octovault/octovault-operator
digest="$(docker buildx imagetools inspect "$image:v1.2.3" --format '{{.Manifest.Digest}}')"
cosign verify "$image@$digest" \
  --certificate-identity-regexp '^https://github\.com/OctoVault/octovault/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The identity accepts only signatures made by `release.yml` in this repository running for a release tag; an image
signed by a fork, another workflow or a branch build fails. The SBOM (SPDX) and the provenance (build arguments,
source commit, builder) are per platform:

```
docker buildx imagetools inspect "$image@$digest" --format '{{ json (index .SBOM "linux/amd64").SPDX }}'
docker buildx imagetools inspect "$image@$digest" --format '{{ json (index .Provenance "linux/amd64").SLSA }}'
```

An image built for a tag before the workflow signed images (for example an earlier prerelease) is signed when it
is promoted to a release, so `cosign verify` works for it too, but it has no SBOM or provenance; rebuild under a
new tag if you need them.

Images pushed with `make docker-push` or `make docker-buildx` are not scanned, signed or attested; only the
release workflow publishes to `ghcr.io/octovault/octovault-operator`.

### Upgrading

Breaking changes to check before upgrading:

- **A `jsonKey` that selects an object, array, number or boolean is written as it appears in the source.** Earlier
  versions re-encoded such values, which sorted object keys, removed spacing and escaped `&`, `<` and `>`. The
  first sync after the upgrade therefore rewrites such keys once (and restarts workloads that roll on that
  change). Strings are unchanged.

- **`passwordEncoding` in a credentials Secret accepts only `base64`, `plain` or nothing.** Case and surrounding
  whitespace are ignored. Earlier versions treated every value other than exactly `base64` as plain, so a value such
  as `none` or `raw` worked by accident, and `Base64` (or `base64` with a trailing newline from `--from-file`)
  sent the base64 text itself to GitHub. Such Secrets now report `SecretInvalidPasswordEncoding` (an unknown value)
  or are decoded (`Base64`); remove the field or set it to `plain` if the token is not base64.

- **The CRDs must be upgraded first (schema revision 5).** Revision 5 checks references by the name rules of what
  they point at, and bounds the GitHub owner and every list:
  - `OctoRepository`: `spec.credentialsRef.namespace` must be a namespace name (DNS-1123 label: lowercase
    letters, digits and `-`, at most 63 characters) and `spec.credentialsRef.name` a Secret name (DNS-1123
    subdomain: also `.`, at most 253). The owner in `spec.organization` is at most 39 characters, GitHub's limit
    for user and organization names. `spec.allowedNamespaces` and each rule's `namespaces` under
    `spec.externalSecrets` hold at most 1024 entries (use `"*"` for more), and each `spec.externalSecrets`
    provider list (`awsSecretsManager`, `awsParameterStore`, `ncpSecretManager`) at most 256.
  - `OctoVault`: `spec.octoRepositoryRef.name` must be an `OctoRepository` name (DNS-1123 subdomain, at most 253)
    and the owner in `spec.repository` (`owner/repo`) at most 39 characters.

  Fix or delete the objects that break these rules **before** applying the new CRDs. On clusters without CRD
  validation ratcheting (Kubernetes before 1.30, or with the `CRDValidationRatcheting` feature gate off) every
  update of such an object is rejected, even one that only changes a label, until the field is fixed. That
  includes the controller's finalizer removal, so deleting such an `OctoVault` hangs in `Terminating`. With
  ratcheting, updates that leave the offending field unchanged still pass. Such a reference or owner could never
  be found anyway, except that a `credentialsRef` with stray spaces used to match through a trimmed index; it is
  now reported as a missing Secret, so remove the spaces. This lists every object to fix and the fields to change
  (needs `jq`; it prints nothing when there is nothing to fix):

  ```bash
  kubectl get octorepositories.octovault.it -o json | jq -r '
    def dns_label: length <= 63 and test("^[a-z0-9]([-a-z0-9]*[a-z0-9])?$");
    def dns_subdomain: length <= 253 and test("^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$");
    .items[] | .metadata.name as $n | .spec as $s | [
      if ($s.credentialsRef.namespace | dns_label) then empty else "credentialsRef.namespace" end,
      if ($s.credentialsRef.name | dns_subdomain) then empty else "credentialsRef.name" end,
      if ($s.organization | ltrimstr("github.com/") | length) > 39 then "organization" else empty end,
      if ($s.allowedNamespaces // [] | length) > 1024 then "allowedNamespaces" else empty end,
      ($s.externalSecrets // {} | to_entries[] | .key as $p
        | (if (.value // [] | length) > 256 then "externalSecrets.\($p)" else empty end),
          (.value // [] | .[] | select((.namespaces | length) > 1024) | "externalSecrets.\($p)[\(.pattern)].namespaces"))
    ] | select(length > 0) | "OctoRepository \($n): \(join(", "))"'

  kubectl get octovaults.octovault.it -A -o json | jq -r '
    def dns_subdomain: length <= 253 and test("^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$");
    .items[] | "\(.metadata.namespace)/\(.metadata.name)" as $n | .spec as $s | [
      if ($s.octoRepositoryRef.name | dns_subdomain) then empty else "octoRepositoryRef.name" end,
      if ($s.repository | contains("/")) and ($s.repository | split("/")[0] | length) > 39
        then "repository" else empty end
    ] | select(length > 0) | "OctoVault \($n): \(join(", "))"'
  ```

  Revision 5 also adds `Ready` and `Reason` columns (the `Ready` condition's status and reason) to
  `kubectl get octovaults` and `kubectl get octorepositories`, before `Age`, and an `External` column to
  `kubectl get octovaults -o wide` (the external references and their versions, `status.externalRefsSummary`);
  the other columns are unchanged. The columns need nothing from existing objects.

  The controller refuses to start (and a running one exits) while either installed CRD carries a revision below
  `octovault.it/schema-revision: "5"` or none; a newer revision is accepted. Apply `charts/octovault/crds/`
  before the new controller.

- **Go code that imports `api/v1alpha1`:** `OctoVaultStatus` and `OctoRepositoryStatus` now embed
  `ReconcileStatus`, which holds `Message`, `Conditions` and `LastHandledReconcileAt`. Reading and assigning
  `status.Conditions` still compiles, but composite literals must set these fields through the embedded struct
  (`OctoVaultStatus{ReconcileStatus: v1alpha1.ReconcileStatus{Message: "..."}}`). The JSON and the CRD schema are
  unchanged.

- **`GIT_API_URL` must be an `https` URL.** The value was used as written, so a URL without a scheme
  (`ghe.example.com/api/v3`) left every `OctoVault` retrying a network error, and `http://` sent the token in plain
  text. The controller now refuses to start unless it is an `https` URL with a host and no credentials, query or
  fragment (a trailing `/` is ignored), and the chart schema rejects the same values.

- **The CRDs must be upgraded first (schema revision 4).** Revision 4 rejects at admission what could never sync:
  a `spec.targetName` that is not a valid ConfigMap/Secret name (DNS-1123 subdomain: lowercase letters, digits,
  `-` and `.`, at most 253 characters) and a `spec.pollInterval` too large to be a duration. `status.conditions`
  is now a map keyed by `type`. With CRD validation ratcheting, existing objects keep working: Kubernetes only
  checks the new rules on fields that change. On clusters without it (Kubernetes before 1.30, or with the
  `CRDValidationRatcheting` feature gate off) every update of an object that breaks them is rejected, even one
  that only changes a label, including the controller's finalizer removal; such an object could never sync, so fix
  or delete it before applying the new CRDs. The controller refuses to start until both CRDs carry `octovault.it/schema-revision: "4"`; apply
  `charts/octovault/crds/` before the new controller.

- **Invalid environment settings stop the controller.** A value that could not be read used to fall back to the
  default without notice (`AWS_SM_TTL=30` ran with `1m`, `MAX_WORKERS=four` with `1`, an oversized cache size was
  capped); the controller now refuses to start and names each bad variable. `controller.env` takes only the keys
  in the chart's `values.yaml`: any other key used to be dropped without notice (so
  `controller.env.REQUIRE_ALLOWED_NAMESPACES=true` deployed with the boundary off) and now fails rendering, naming
  where it goes instead (`controller.tenancy`, `controller.ncp` or `controller.extraEnv`).
- **An explicit `--max-workers` now takes precedence over `MAX_WORKERS`.** `MAX_WORKERS` used to win, so the
  chart documented `MAX_WORKERS: 0` as the way to let `--max-workers` in `controller.extraArgs` apply, but the
  controller rejects `0` and did not start. Now a `--max-workers` given on the command line wins on its own
  (flag, then `MAX_WORKERS`, then the default `1`), and `MAX_WORKERS: 0` fails rendering with a message: remove it,
  or set a positive number or `""`. A bare number for a TTL (`AWS_SM_TTL: 60`) and a cache size over 100000 are
  rejected by the schema too, since the controller would refuse them at startup.
- **`GIT_SCHEMA_FILE` is removed.** It never did anything: no schema validator was ever wired in, so the file was
  not fetched. The chart no longer has `controller.env.GIT_SCHEMA_FILE`, and the `ValidateFailed` reason is gone.
- **External items reject fields their type does not use.** `withDecryption` on an `AwsSecretManager` or
  `NcpSecretManager` item, `value` on an external item, and `name`, `jsonKey`, `stage` or `withDecryption` on a
  `Text` item were ignored; they now fail the sync with `InvalidData` (see the table under OctoVault).
- **`jsonKey` follows one rule for every type.** The AWS types now look for a top-level key with the exact name
  before following the dot path, as `NcpSecretManager` did: `db.password` on `{"db.password":"a","db":{"password":"b"}}`
  now yields `a`. A `null` value fails with the provider's jsonKey reason instead of writing the text `null`.
- **An external secret referenced by ARN needs an `arn:` allowlist pattern.** Name patterns were matched against
  the ARN text, so `*` allowed `arn:aws:secretsmanager:<region>:<any account>:secret:<name>`: a secret in another
  account shared through a resource policy. Name patterns now match only names (which AWS resolves in the
  controller's own account); add an `arn:` entry for items written as ARNs, including Parameter Store
  `/aws/reference/secretsmanager/...` references written as parameter ARNs. `**` alone still allows everything.
- **`**` alone now also allows NCP secret IDs.** An `ncpSecretManager` entry with `pattern: "**"` used to allow
  every secret by name but deny items that reference a secret by its 64-character ID. It now allows those too, as it
  already allowed AWS ARNs. This widens what such an entry grants: if an `OctoRepository` relies on `**` while
  expecting IDs to need an exact entry, replace `**` with explicit patterns and IDs before upgrading.
- **Logs are JSON by default.** The controller ran zap in development mode (console text, debug level,
  stack traces on warnings). It now logs JSON at info level; set `controller.logging.format: console` or
  `level: debug` (chart), or pass `--zap-encoder`/`--zap-log-level`, to change it.
- **`controller.probes.healthz` is replaced by `controller.probes.port`** (an integer). The old key is still
  accepted as `":<port>"` (so `helm upgrade --reuse-values` keeps working) but rendering fails for any other
  form, which used to produce `containerPort: 0`, or when it disagrees with `controller.probes.port`.
- **`replicaCount` above 1 requires `leaderElection.enabled`.** Without it every replica reconciled the same
  objects and overwrote each other's targets; rendering now fails instead.
- **Every target's `reconcile.octovault.it/data-hash` annotation is rewritten once.** The hash now puts each key's
  and value's length in front of it: before, two different `data` maps could hash the same when a value held a
  NUL byte. The first sync after the upgrade patches the annotation on each target (one write per target; the
  values do not change). If the commit lookup fails during that sync, the revision label shows `unresolved`
  until the next successful lookup, as for any data change.

- **Events are written through `events.k8s.io/v1`.** The controller's ClusterRole now grants `create`/`patch`
  on `events.k8s.io` events instead of core `events`. If you manage RBAC yourself (not the chart or
  `config/rbac`), grant it before upgrading, or events are dropped. `kubectl describe` and
  `kubectl events` show them as before.

- **`spec.targetNamespace` is deprecated.** Targets are always created in the OctoVault's namespace. The
  field still accepts an empty value or that namespace; any other value fails with `InvalidTargetNamespace`
  before anything is fetched. Remove it from your manifests.

- **Temporary failures set `Ready=Unknown`.** Network errors, timeouts, 5xx and rate limits used to set
  `Ready=False` and phase `Failed`; they now set `Ready=Unknown` and leave the phase. Alerts on
  `Ready=False` fire only for failures that need a fix. The OctoRepository no longer emits a `Synced` event
  alongside `Accessible`; watch `Accessible` instead. A failure to clean up the previous target after a type
  or `targetName` change follows the same rule (it used to be `Failed` until the next poll). An AWS lookup
  that never reached AWS because the controller has no credential source (no IRSA, EKS Pod Identity, keys or
  profile, so the SDK falls back to the node's IMDS) or no region is a configuration error and sets `Ready=False`
  (it used to show a temporary "network error"). When a configured source fails, the message is
  `could not get AWS credentials: <cause>`: STS throttling, `5xx` or `IDPCommunicationError` and an EKS Pod
  Identity Agent that does not answer (for example while it restarts) or answers `429`/`5xx` are temporary;
  `AccessDenied`, `InvalidIdentityToken` and an unreadable token file are configuration errors. An NCP Pod
  Identity or Server Role endpoint that does not answer is temporary. A Pod Identity token the endpoint rejects (`4xx`, for example a ServiceAccount
  not linked to a Service Role), a token file that cannot be read, or an answer without credentials is a
  configuration error and sets `Ready=False`; it used to stay `Ready=Unknown`. Setting only one of
  `NCLOUD_POD_IDENTITY_TOKEN_FILE` and `NCLOUD_POD_IDENTITY_API_ENDPOINT` now stops the controller at start-up.
- **An endpoint whose TLS certificate cannot be verified, or whose host name does not exist, is a configuration
  error.** GitHub, AWS and NCP requests that fail this way set `Ready=False` (`FetchFailed`, `AccessCheckFailed`, …)
  with the message `TLS certificate verification failed` or `host not found`. They used to be a temporary "network
  error", so a GitHub Enterprise Server CA that was never mounted or a mistyped `GIT_API_URL` host left the object
  `Ready=Unknown` without end. A DNS server that does not answer is still temporary.
- **A repository that moved to another owner is no longer synced.** GitHub redirects the old address of a
  transferred repository to the new one, and the controller follows GitHub API redirects within the API origin.
  It now checks the repository each response is for: if it belongs to an owner other than the
  `OctoRepository`'s organization, the `OctoVault` fails with `RepositoryOwnerMismatch` and the target keeps the
  last values synced from the organization. Renaming the organization itself counts as a move, because the old
  name can be registered again by someone else. A repository renamed within the same owner is still followed, but
  every poll then costs a full request, since the conditional request (`If-None-Match`) is not carried across the
  redirect. Point `spec.repository` at the new name, or at an `OctoRepository` for the new owner.
- **The access check falls back to the user probe only on a `404`.** A `401` or `403` from
  `/orgs/<owner>/repos` is now reported as `AccessDenied`. It used to fall through to `/users/<owner>/repos`, which
  lists an organization's public repositories with a `200`, so a token the organization refuses (for example
  one not authorized for its SAML SSO) showed `Accessible`.
- **AWS and NCP status messages carry the service's error code, not its message.** AWS's message can name the
  controller's IAM role and a session that changes on every credential refresh; it is in the controller log.

- **Credentials Secrets must carry `octovault.it/repository: "true"`.** Earlier releases read any Secret an
  `OctoRepository` pointed at, which let anyone allowed to create an `OctoRepository` use a token Secret they
  could not read. Unlabelled Secrets are now reported as `CredentialsNotFound`, the reason the `OctoRepository`
  also uses where it used to say `SecretNotFound`. Label each Secret before upgrading:
  ```sh
  kubectl get octorepositories -o jsonpath='{range .items[*]}{.spec.credentialsRef.namespace} {.spec.credentialsRef.name}{"\n"}{end}' \
    | sort -u | while read -r ns name; do kubectl label secret -n "$ns" "$name" octovault.it/repository=true --overwrite; done
  ```

- **The CRDs must be upgraded first (schema revision 3).** Revision 3 adds `status.lastHandledReconcileAt`
  (see [Reconciling on demand](#reconciling-on-demand)) and removes `OctoRepository.status.lastCheckedTime`,
  which was never set; use the `Ready` condition's `lastTransitionTime`. The controller refuses to start until both CRDs carry
  `octovault.it/schema-revision: "3"`; apply `charts/octovault/crds/` before the new controller.

- **`status.appliedDataHash` is removed, and the CRDs must be upgraded first (schema revision 2).** It was an
  unsalted SHA-256 of the target's values, readable by anyone allowed to read the `OctoVault`, which revealed
  short or guessable `Secret` values without access to the `Secret`. The hash stays on the target itself
  (`reconcile.octovault.it/data-hash`), where only readers of the target see it. Tools that read the status
  field should compare `status.observedRevision` instead. The controller refuses to start until both CRDs
  carry `octovault.it/schema-revision: "2"`; apply `charts/octovault/crds/` (Helm does not upgrade CRDs)
  before the new controller.

- **`spec.repository` owners must match the `OctoRepository` organization.** Earlier versions ignored the
  owner part of `owner/repo` and silently read `<organization>/<repo>`. An `OctoVault` whose owner differs
  now fails with reason `RepositoryOwnerMismatch`; fix the owner or drop it (a bare `repo` still resolves
  against the organization).

- **`.` and `..` are no longer accepted in `spec.path`, `spec.repository` or `spec.organization`.** GitHub
  normalizes those segments in the request path, so `path: ../../../other-org/repo/contents/values.yaml` used
  to read a file from another repository with the `OctoRepository` token, bypassing the owner check above.
  The CRDs now reject such values (as well as empty path segments like `a//values.yaml`, an owner that starts
  with `.`, and a repository named `.` or `..`). Objects created before the CRD update fail with reason
  `InvalidRepositoryReference` until fixed. The controller also checks that the file GitHub returns has the
  path it asked for, and fails the sync if it does not. Apply the new CRDs (see Manual CRDs below);
  `helm upgrade` does not update them.

- **Credentials from Secret annotations are no longer read.** Earlier versions let an `OctoVault` take the
  token from the `octovault.it/password` annotation, and the encoding from `octovault.it/passwordEncoding`,
  when the Secret's data had no `password`. Move both into the Secret's data (`password`, `passwordEncoding`).
  Otherwise the `OctoVault` fails with `SecretMissingPassword`, or with `SecretLegacyAnnotation` if the token
  was moved but `passwordEncoding: base64` is still only in the annotation (any other annotation value is
  ignored, since only `base64` changes how the token is read); both messages say what to move.
- **Existing objects not created by OctoVault are no longer overwritten.** Earlier versions overwrote any
  `ConfigMap`/`Secret` with the target name. An `OctoVault` whose target was not created by it now fails with
  `TargetNotOwned`. To find them:

  ```bash
  kubectl get octovault -A -o json | jq -r '.items[]
    | select(any(.status.conditions[]?; .type=="Ready" and .reason=="TargetNotOwned"))
    | "\(.metadata.namespace)/\(.metadata.name) -> \(.spec.targetName)"'
  ```

  Rename the target, delete the existing object, or annotate it with `octovault.it/adopt: "true"` to let the
  `OctoVault` take it over.

- **Numbers extracted with `jsonKey` keep their original form.** Values used to pass through a float64, so
  large integers lost digits (`12345678901234567890` became `12345678901234567000`) and other forms were
  normalized (`1e3` became `1000`). Numbers now keep their original digits and spelling. When `jsonKey`
  points at a number, it is copied exactly as written; when it points at an object or array, that value is
  re-encoded as compact JSON (whitespace dropped, object keys sorted) with its numbers left as written. The
  resulting Secret value can change on the first sync after upgrading.
- **`values.yaml` is parsed strictly.** Earlier versions dropped any key they did not know (so a typo like
  `jsonKye` silently read the whole value), kept the last of two repeated keys, matched keys case-insensitively
  and ignored everything after a `---`. Now an unknown key, a repeated key, a key in a different case
  (`jsonkey`, `Metadata`) or a second document with content fails with `ParseFailed`; the message names the key and line,
  and the existing target is left as it is. Before upgrading, remove extra keys (including top-level ones next
  to `metadata` and `spec`; move an anchor kept in such a key into `spec.data`) and repeated keys, and fix the
  case of keys. To find affected objects after upgrading:

  ```bash
  kubectl get octovault -A -o json | jq -r '.items[]
    | select(any(.status.conditions[]?; .type=="Ready" and .reason=="ParseFailed"))
    | "\(.metadata.namespace)/\(.metadata.name): \(.status.conditions[] | select(.type=="Ready") | .message)"'
  ```

- **Unquoted `on`, `off`, `yes`, `no`, `y`, `n` in string fields are kept as written.** They used to be read
  as YAML 1.1 booleans, so `value: on` synced `true` and `name: n` looked up a secret named `false`. Such a
  value can change on the first sync after upgrading.

- **`stage` on non-NCP items now fails the sync.** `values.yaml` used to be parsed leniently, so a
  `stage:` on a `Text`, `AwsSecretManager` or `AwsParameterStore` item used to be ignored silently. Those items
  now fail with `InvalidData` ("stage is only supported for NcpSecretManager"): someone who wrote
  `stage: previous` on an AWS item expects the previous value and would otherwise get the current one. Remove the
  field.
- **`ConfigMap` output rejects external source types.** The `ConfigMap` path used to ignore `type`, so an
  `AwsSecretManager`/`AwsParameterStore` item was written as an empty value and the sync reported `Synced`.
  It now fails with `UnsupportedDataType`. Switch `metadata.type` to `Secret` or drop the item.
- **CRDs must be updated by hand.** Helm installs CRDs from the chart's `crds/` folder only on first install
  and never upgrades them. Apply the new CRDs before upgrading the chart, otherwise newer fields and
  values (for example `pollInterval: 90s` or `allowedNamespaces`) are rejected or dropped by the old schema.
  Both CRDs carry an `octovault.it/schema-revision` annotation, raised whenever their schema changes. The
  controller refuses to start (and exits if one is downgraded while it runs) while either installed CRD has a
  lower revision than it needs, or none, because an older schema silently drops newer fields (an unknown
  `allowedNamespaces` or `externalSecrets` lifts its restriction) and skips newer validation. CRDs from
  releases before this check have no revision, so apply the CRDs of this release before upgrading the controller.
  A newer CRD with an older controller is accepted, so rolling the controller back does not need the old CRDs:

  ```bash
  kubectl apply -f charts/octovault/crds/
  ```

  The new CRD only accepts namespace names and `"*"` in `allowedNamespaces`. Fix entries that are neither
  (for example `team-*`, which never matched anything) before applying it: on clusters without CRD validation
  ratcheting (Kubernetes before 1.30, or with the `CRDValidationRatcheting` feature gate off) every update of
  such an `OctoRepository` is rejected, even one that only changes a label, until the entry is fixed.
- **`"*"` in `allowedNamespaces` needs this release.** Earlier releases read `"*"` as a literal namespace
  name. Before rolling back, replace `"*"` with the namespace names, or every `OctoVault` using that
  `OctoRepository` fails with `NamespaceNotAllowed` on the older controller.

- **Targets no longer carry an `ownerReference`.** Earlier versions made each target a dependent of its
  `OctoVault`. On the first reconcile after the upgrade, before anything is fetched and even if the sync
  then fails, every target the `OctoVault` created (found through its owner labels, including ones left
  under a previous `targetName`) is migrated: the `ownerReference` is removed and `octovault.it/owner-uid`
  is set. A foreground deletion issued before the upgraded controller has reconciled an `OctoVault` can
  still remove its targets.
- **Targets left under a previous `targetName` are released.** Earlier releases kept them owned by the
  `OctoVault` until it was deleted, so no other `OctoVault` could adopt them. After the upgrade, the next
  successful sync releases them (see [Permissions & security](#permissions--security)). Targets that a
  pre-release build released kept the marks naming their `OctoVault` (the `octovault.it/owner-ns`,
  `octovault.it/owner-name` and `reconcile.octovault.it/owner` labels and the `octovault.it/owner`
  annotation), so their changes kept waking it; on its first reconcile after the upgrade the `OctoVault` that
  released them removes those marks (one write per such target; `retained-from` and `retained-from-uid` stay).
  Targets left behind by an `OctoVault` deleted before the upgrade (by that build, or by an earlier release,
  which leaves only `retained-from`) keep the same marks, since their `OctoVault` is gone. They no longer wake
  anything: a target's changes wake an `OctoVault` only if it owns the target, not because the marks name it.
  An `OctoVault` with that name in that namespace (one recreated by a Helm/Argo reinstall, say) removes the
  marks on its first reconcile, so its owner labels select only its own targets. It does not take the targets
  over: that still needs `adopt`. To clear the marks where no such `OctoVault` exists, remove the three labels
  (`kubectl label <kind>/<name> octovault.it/owner-ns- octovault.it/owner-name- reconcile.octovault.it/owner-`)
  and the annotation (`kubectl annotate <kind>/<name> octovault.it/owner-`).

  **Rolling back and forward again.** Rolling back to an earlier release works: that release does not check
  ownership, so it keeps syncing the targets. But it rewrites each target's annotations and drops
  `octovault.it/owner-uid`, and it does not put the `ownerReference` back. Its status writes also drop
  `status.targetUID`. After upgrading again those targets carry no ownership marker, so their `OctoVault`s
  fail with `TargetNotOwned`. Mark them for adoption once, as someone allowed to edit them. Only mark targets
  whose `octovault.it/owner` names an `OctoVault` that exists, that were not left behind by a deleted one
  (`octovault.it/retained-from`), and that were created after that `OctoVault`. An `adopt` on a target left
  behind stays unused, and later lets anyone who creates an `OctoVault` with that `targetName` take the target
  over. The creation-time check matters because the earlier release only writes `retained-from` when it
  removes an `ownerReference`, which upgraded targets no longer have: a target whose `OctoVault` was deleted
  and recreated under the same name during the rollback carries no marker, but it is older than the
  `OctoVault` that now has the name.

  ```bash
  live=$(kubectl get octovault -A -o json \
    | jq -c '[.items[] | {key: "\(.metadata.namespace)/\(.metadata.name)", value: .metadata.creationTimestamp}] | from_entries')
  kubectl get configmap,secret -A -l app.kubernetes.io/managed-by=octovault -o json \
    | jq -r --argjson live "$live" '.items[]
        | (.metadata.annotations // {}) as $a
        | select(($a["octovault.it/owner-uid"] // "") == "" and $a["octovault.it/retained-from"] == null)
        | select($live[$a["octovault.it/owner"] // ""] as $ovCreated
                 | $ovCreated != null and .metadata.creationTimestamp >= $ovCreated)
        | "\(.metadata.namespace) \(.kind | ascii_downcase)/\(.metadata.name)"' \
    | while read -r ns obj; do kubectl annotate -n "$ns" "$obj" octovault.it/adopt=true --overwrite; done
  ```

  The filter errs on the safe side and also skips some targets that belong to their `OctoVault`: targets older
  than it (one it adopted, or one rewritten after a Helm reinstall on the earlier release), and, for
  `OctoVault` names longer than 63 characters, every target, because `octovault.it/owner` then holds a
  shortened name (see below). Their data is not overwritten; the `OctoVault` just stays `TargetNotOwned`.
  After running the script, list the `OctoVault`s that are still `TargetNotOwned` (the jq command under
  "Existing objects not created by OctoVault" above), check each target by hand, and add
  `octovault.it/adopt: "true"` to the ones that are theirs.

### Manual CRDs

If you prefer manual steps:
```bash
kubectl apply -f config/crd/bases/      # CRDs
# then deploy controller manifests or Helm
```

### Uninstalling

Delete every `OctoVault` **while the controller is still running**, and wait until they are gone. Each
`OctoVault` carries the `octovault.it/finalizer` finalizer, which the controller removes after it releases the
object's targets. If the controller goes first, the `OctoVault`s stay in `Terminating`, and so do the deletion of
their namespaces and of the CRDs. Deleting an `OctoVault` does not delete its `ConfigMap`s and `Secret`s: they stay
behind, released, with `octovault.it/retained-from` (see Permissions & security). Delete them yourself if you no
longer need them.

With Helm:
```bash
kubectl delete octovaults.octovault.it --all --all-namespaces --wait --timeout=5m
helm uninstall octovault-system -n octovault-system
# Helm installs the CRDs from the chart's crds/ directory and never deletes them. Deleting them deletes every
# OctoRepository:
kubectl delete crd octovaults.octovault.it octorepositories.octovault.it
```

With the kustomize manifests, `make undeploy` (and `make uninstall` for CRDs installed with `make install`)
deletes the `OctoVault`s first and waits up to `UNINSTALL_TIMEOUT` (default `5m`). If they are not gone by
then, for example because the controller is not running, it stops without deleting the controller or the CRDs.

If the controller is already gone, start it again and delete the `OctoVault`s. Removing the finalizer by hand
(`kubectl patch ... --type=merge -p '{"metadata":{"finalizers":null}}'`) also ends the deletion, but leaves the
targets marked as owned by an `OctoVault` that no longer exists. A new `OctoVault` will not write to them until
you add `octovault.it/adopt: "true"`.

---

## Configuration & environment

| Env var                      | Purpose                                                       | Default                  |
|------------------------------|---------------------------------------------------------------|--------------------------|
| `GIT_CRED_TTL`           | How long a PAT access check is trusted, and the `OctoRepository` recheck period. At most one GitHub probe per period. A successful check is not trusted while the token is rate limited or after any request with it got `401`. | `10m`                    |
| `GIT_API_URL`            | GitHub API base (`https://api.github.com` or a GHES `https` URL such as `https://ghe.example.com/api/v3`) | `https://api.github.com` |
| `GIT_REF`                | **Global** default git ref if `OctoVault.spec.gitRef` is empty, with the same rule (letters, digits, `.`, `_`, `/`, `-`); the controller does not start with another value. Unset or empty: each repository's default branch. | Controller: *(none)*; Helm chart: `main` (set `""` for the default branch) |
| `GIT_REVISION_FROM_COMMIT` | Record `observedRevision` as the latest commit SHA. Costs **one extra request per poll**; when `false`, the blob SHA from the `contents` response is used instead. If the commit lookup fails, the fetched values are still synced and the blob SHA is never used in its place: when the applied data is unchanged the previous revision is kept (the target is not rewritten), otherwise the revision is recorded as `unresolved` until a later lookup succeeds. Either way `Ready` stays `True` with reason `RevisionUnresolved`. | `false`                  |
| `AWS_REGION`             | Region override for AWS SM (empty → SDK default/IRSA)         | *(auto)*                 |
| `AWS_SM_TTL`             | AWS SM cache TTL (Go duration)                                | `1m`                     |
| `AWS_PS_TTL`             | AWS Parameter Store cache TTL (Go duration)                   | `1m`                     |
| `AWS_CACHE_MAX_ENTRIES`  | Entries per AWS lookup cache (one per provider). Each distinct secret/parameter is one entry; Parameter Store counts each `withDecryption` setting separately. Raise it if `octovault_external_cache_evictions_total` keeps growing. At most 100000. | `1024` |
| `NCP_SM_ENABLED`         | Enable NCP Secret Manager. When off, nothing is sent to NCP and the other `NCP_*` settings are not read. When on, an invalid NCP configuration stops the controller at startup. A value that is not a boolean is an error, not "off". | `false` |
| `NCP_SM_TTL`             | NCP cache TTL (Go duration), for values and for the name → ID map. | `1m` |
| `NCP_CACHE_MAX_ENTRIES`  | Entries in the NCP value cache. At most 100000. | `1024` |
| `NCLOUD_ACCESS_KEY_ID` / `NCLOUD_SECRET_KEY` | NCP static keys from environment variables. | *(none)* |
| `NCLOUD_ACCESS_KEY_ID_FILE` / `NCLOUD_SECRET_KEY_FILE` | NCP static keys from files (a mounted `Secret`); re-read when the files change. Setting both these and the variables above is an error. | *(none)* |
| `NCP_USE_SERVER_ROLE`    | Use the VPC server's Server Role when no other NCP credential source is set. | `false` |
| `REQUIRE_EXTERNAL_SECRET_ALLOWLIST` | Same as the `--require-external-secret-allowlist` flag: an external secret is fetched only if the `OctoRepository`'s `spec.externalSecrets` has an entry for its provider that matches the name and applies to the `OctoVault`'s namespace. Either the flag or this variable turns it on; a value that is not a boolean stops the controller at startup. The Helm chart sets it from `controller.tenancy.requireExternalSecretAllowlist`. | `false` |
| `REQUIRE_ALLOWED_NAMESPACES` | Same as the `--require-allowed-namespaces` flag: an `OctoRepository` with an empty `allowedNamespaces` may not be used from any namespace. Either the flag or this variable turns it on; neither can turn off what the other turned on. A value that is not a boolean stops the controller at startup. The Helm chart sets it from `controller.tenancy.requireAllowedNamespaces`. | `false` |
| `MAX_WORKERS`            | Concurrent reconciles per controller. A `--max-workers` flag given on the command line takes precedence. GitHub requests that use the same token are still sent one at a time; a reconcile waits at most 2 seconds for that token's turn, then is retried about 5 seconds later with its status unchanged, so extra workers are not all held behind one token (see [Rate limits](#rate-limits)). | `1` |

All of these are read once at startup. An empty value means "not set". A value that cannot be read (a duration
without a unit such as `30`, `0s`, a number that is not a positive integer or is over the cap, a boolean such as
`yes`) stops the controller with an error naming every bad variable, instead of falling back to the default.

With the chart, each setting has one place: `controller.env` takes only the keys listed in its `values.yaml`,
tenant boundaries come from `controller.tenancy`, NCP from `controller.ncp`, and any other variable from
`controller.extraEnv`. Any other `controller.env` key fails rendering; otherwise it would be a second way to set a
variable that skips the checks on `controller.extraEnv` (such as the NCP credential-source check). `controller.extraEnv` entries
(`name` with `value` or `valueFrom`) are added after them in their order; an entry with a name that is already
set replaces it in place, so every variable is rendered once (e.g. read `GIT_REF` from a ConfigMap with
`valueFrom`). The chart orders the list so that every `$(VAR)` reference comes after the variable it names, as
Kubernetes requires; a reference cycle fails rendering.

---

## NCP Secret Manager

`type: NcpSecretManager` reads a secret from [NCP (Naver Cloud Platform) Secret Manager](https://guide.ncloud-docs.com/docs/secretmanager-overview).
It is off by default.

### Enable it with the chart

```yaml
controller:
  ncp:
    enabled: true
    credentials:
      existingSecret: octovault-ncp-keys   # keys: accessKey, secretKey
```

```bash
kubectl -n octovault-system create secret generic octovault-ncp-keys \
  --from-literal=accessKey=<access key> --from-literal=secretKey=<secret key>
```

The chart checks what the controller would reject at startup and fails to render instead: the flags must be
`true` or `false`, `controller.extraEnv` must not set `NCP_SM_ENABLED`, `NCLOUD_*` or `NCP_USE_SERVER_ROLE` (they would
turn NCP off or change the credential source chosen here), the volume name `ncp-keys` must not be reused, and there must be
**exactly one** credential source. Other `NCP_*` keys in `controller.extraEnv` override the chart's value.

| Source | Chart value | Notes |
|---|---|---|
| Static keys in a `Secret` | `credentials.existingSecret` | Mounted as a volume (not `subPath`), so a rotated key is picked up without a restart. Recommended. |
| NKS Pod Identity | `podIdentity: true` | Adds the `nks.ncloud.com/pod-identity: "true"` pod label; link the ServiceAccount to a Service Role in NCP. Needs Kubernetes 1.36+ and the NKS Pod Identity Webhook add-on. NKS limits namespace + ServiceAccount name to 38 characters, so the default `octovault-system` / `octovault-controller-manager` pair is too long: set `serviceAccount.name` (e.g. `octovault`). **Not yet verified end to end.** |
| Server Role | `useServerRole: true` | VPC servers only. Opt-in because the metadata address and path are the same as AWS EC2 IMDS: on by default, an EKS node's AWS credentials could be taken for NCP keys. |

The controller uses the first configured source in that order and never falls back to the next one when a
source fails, so it cannot switch credentials silently.

### Endpoint

Only `https://ocapi-kr.ncloud.com/secretmanager` (Korea region, region-isolated KMS key, the default for new
secrets) is supported. Secrets encrypted with a global KMS key and other regions are not. The endpoint cannot be
configured, and `values.yaml` never takes a URL: the request signature does not cover the host, so a signed
request sent to another host could be replayed to NCP within 5 minutes to read the secret.

### Names and IDs

`name` takes a secret name (3-15 characters) or a secret ID (64 hex characters); they are told apart by length.
A name is resolved with the list API, read to the end (at most 50 pages of 20), and the name → ID map is cached
for `NCP_SM_TTL`, so a newly created secret can be found by name after up to one TTL. Once half the TTL has
passed, a lookup re-reads the map in the background and does not wait for it; if that re-read fails, the previous
map is used until the TTL ends. If two secrets share a
name, the item fails and asks for the ID. Names are case-sensitive. If the ID found for a name no longer
exists (the secret was deleted and recreated under the same name), the name is looked up again once. A failed
list call is not retried for 30 seconds (or `NCP_SM_TTL` if shorter). With more than 1,000 secrets, use IDs.

### Permissions

Grant the key or role `View/getSecretValue` and `View/getSecretDetail` (the detail supplies the version shown
in `status.externalRefs`). Add `View/getSecretList` if any item uses a name instead of an ID.

### Rotating static keys

1. Create a new access key for the sub account in NCP. Keep the old key active.
2. Update the `Secret`: `kubectl -n octovault-system create secret generic octovault-ncp-keys --from-literal=accessKey=<new> --from-literal=secretKey=<new> --dry-run=client -o yaml | kubectl apply -f -`.
3. Wait for the kubelet to update the mounted files (up to about a minute plus its cache TTL). The controller re-reads
   the files when they change; no restart is needed. Check that NCP items keep syncing (`kubectl get octovault -A`).
4. Deactivate, then delete, the old key in NCP.

If the old key is deleted before the controller picks up the new one, NCP items fail with
`NcpSecretFetchFailed` (authentication failed) until it does.

### Status reasons

| Reason | Meaning |
|---|---|
| `NcpNotConfigured` | The controller runs without NCP (`NCP_SM_ENABLED` is not `true`). |
| `NcpSecretFetchFailed` | NCP returned an error, or the name was not found. The message carries the NCP error code and a hint (permission, authentication, a secret scheduled for deletion, a possible global-key secret). |
| `NcpSecretJSONKeyError` | `jsonKey` was not found in the value. |
| `InvalidData` | Missing `name`, an unknown `stage`, or a field the item's type does not accept. |
| `ExternalSecretNotAllowed` | The `OctoRepository`'s `spec.externalSecrets.ncpSecretManager` does not allow the `name` for the `OctoVault`'s namespace (see [External secret allowlist](#external-secret-allowlist)). |

---

## Rate limits

A GitHub PAT is limited to **5,000 REST requests per hour**, and every `OctoVault`
referencing the same `OctoRepository` shares that single budget. Requests that return
`404` count against it; only `304 Not Modified` responses from conditional requests do not.

**Request accounting per poll**

| Source | Requests | Notes |
|---|---|---|
| `OctoVault` — fetch `values.yaml` | 1 | `0` charged when unchanged (`304` via `If-None-Match`) |
| `OctoVault` — commit revision | 0 | `1` with `GIT_REVISION_FROM_COMMIT=true` |
| `OctoRepository` — PAT access probe | ≤1 per `GIT_CRED_TTL` | Cached; `2` on the first check of a personal (non-org) account |

At the defaults (`pollInterval: 5m`, `GIT_CRED_TTL: 10m`), a single `OctoVault` costs
**at most 12 requests/hour**, and effectively far fewer once `values.yaml` stops changing.

Requests that use the same token are sent one at a time, as GitHub recommends to avoid secondary rate limits.
A request keeps its turn until its response body has been read, and its timeout (15 seconds for a fetch, 10 seconds
for an access probe) starts only once it has its turn, so time spent waiting is never reported as a GitHub timeout.
A request that does not get its turn within 2 seconds is not sent: the `OctoVault` or `OctoRepository` keeps its
status and is retried about 5 seconds later, and `octovault_github_requests_suppressed_total{reason="token_busy"}`
counts it. The bound keeps a worker from waiting behind one token's queue while reconciles for other tokens wait for a
free worker; requests with different tokens never share a queue.

**When a limit is hit**

The controller reads `X-RateLimit-Remaining`, `X-RateLimit-Reset` and `Retry-After`,
distinguishes a primary limit from a secondary one, and requeues only after the reported
reset instead of continuing to poll. A successful response that reports `X-RateLimit-Remaining: 0` for
the `core` resource also stops requests with that token until the reset, instead of spending one more
request to get the `403`. The `Ready` condition becomes `Unknown` with reason `RateLimited` and the phase is
left as it was (distinct from `AccessDenied`, `Ready=False`, which means the token genuinely lacks access). A probe that
fails for a reason unrelated to the token — a network error, a timeout, a `408` or a GitHub `5xx` —
is reported as `AccessCheckFailed` and retried after a minute. That result is cached for the
minute and shared by every `OctoRepository` using the same owner and token, so an outage does not
multiply probes. A TLS certificate the controller cannot verify or a host name that does not exist is also
`AccessCheckFailed`, but with `Ready=False`: waiting does not fix it. Other unexpected statuses (`400`, `410`,
`422`, …) do not change on retry and are reported as `AccessDenied`. The user probe (`/users/<owner>/repos`) is
sent only when the organization probe answers `404`. A `401` or `403` is reported as `AccessDenied` as it is;
for an organization that enforces SAML SSO the message says to authorize the token for it.

**If you still exhaust the limit**, in order of effect:

1. Raise `spec.pollInterval` — cost is inversely proportional to it (doubling the interval halves the requests).
2. Keep `GIT_REVISION_FROM_COMMIT=false` (the default).
3. Raise `GIT_CRED_TTL`.
4. Split `OctoVault` resources across several `OctoRepository` objects with different PATs —
   the limit is per token, so this multiplies the available budget.
5. Consider a GitHub App installation token (15,000/hour) instead of a PAT.

---

## Permissions & security

- **Namespace access to `OctoRepository` credentials.** By default an `OctoRepository` with no `allowedNamespaces` can be used by an `OctoVault` in any namespace, so anyone who can create an `OctoVault` can read every repository its token can. To fail closed instead, run the controller with `--require-allowed-namespaces` (or `REQUIRE_ALLOWED_NAMESPACES=true`): an empty list then allows no namespace, and each `OctoRepository` must list its namespaces, or `"*"` to allow all of them on purpose. Existing `OctoRepository`s with an empty list stop syncing (reason `NamespaceNotAllowed`, with a message naming the flag) until a list is added, so add the lists before turning it on. Turning it on only stops future syncs: targets that earlier syncs created in namespaces that are now not allowed are not deleted and stay readable there. Delete them by hand if access must be revoked. With the Helm chart, set `controller.tenancy.requireAllowedNamespaces: true`.
- **GitHub PAT** in a K8s `Secret`.
    - Scopes:
        - public repos only → PAT optional,
        - private repo read → `repo`,
        - sometimes `read:org` as org policy requires.
    - The `OctoRepository` check confirms the token is valid and the owner is visible; access to each repository shows up in the `OctoVault` that fetches from it. A classic PAT whose scopes are listed but do not include `repo` is reported with reason `AccessibleLimitedToPublic` and a Warning event, since it can only read public repositories. Fine-grained PATs and GitHub App tokens are never flagged (they have no scopes), and neither is a classic PAT with no scopes at all, because GitHub's response for it looks the same. The result is cached with the access check for `GIT_CRED_TTL` (10m by default), so after adding the `repo` scope to the same token the warning clears within that period; putting a new token in the Secret is re-checked immediately.
    - The token is read from the Secret's `data.password` only (annotations are not accepted).
- **AWS SM** via IRSA/web-identity. Grant `secretsmanager:GetSecretValue` for referenced secrets, plus `kms:Decrypt` on the key if a secret uses a customer-managed KMS key.
- **NCP Secret Manager** via static keys, NKS Pod Identity or Server Role. See [NCP Secret Manager](#ncp-secret-manager) for the permissions and key rotation.
- **Cached values** from AWS and NCP stay in the controller's memory only until they expire (`AWS_SM_TTL`,
  `AWS_PS_TTL`, `NCP_SM_TTL`). An expired value is removed within a quarter of its TTL (at most a minute), even
  when no `OctoVault` reads it again.
- **AWS PS** via IRSA/web-identity. Grant `ssm:GetParameter` for referenced parameters, plus `kms:Decrypt` on the key for `SecureString` parameters encrypted with a customer-managed KMS key and read with `withDecryption: true` (the default `aws/ssm` key needs no extra grant).
- **External secrets are read with the controller's identity (confused deputy).** The controller fetches
  `AwsSecretManager`, `AwsParameterStore` and `NcpSecretManager` items with its own IAM role or NCP key, not
  with the permissions of whoever wrote the item. So anyone who can edit a `values.yaml` that an `OctoVault`
  reads, in any repository whose `OctoRepository` is allowed into a namespace, can copy into that namespace
  any secret the controller's identity can read, including other teams' secrets. Use both of these:
    - **Least-privilege IAM/NCP permissions.** Grant the controller only the secrets and parameters
      `OctoVault`s are meant to use (for AWS, scope `secretsmanager:GetSecretValue` and `ssm:GetParameter` to
      resource ARNs or prefixes rather than `*`). This bounds what any `values.yaml` can reach.
    - **A per-`OctoRepository` allowlist** ([External secret allowlist](#external-secret-allowlist)), which
      narrows what the `values.yaml` files fetched with that `OctoRepository` can reach. Each entry names the
      namespaces it applies to, so namespaces that share an `OctoRepository` can be limited to their own
      secrets. It does not tell apart the repositories that `OctoVault`s in the same namespace fetch from:
      anyone who can edit a `values.yaml` read by an `OctoVault` in a namespace can reach every secret allowed
      for that namespace.
- The Helm chart runs the controller under the "restricted" Pod Security Standard by default: non-root,
  `RuntimeDefault` seccomp, read-only root filesystem, no privilege escalation and all capabilities dropped
  (`podSecurityContext` / `securityContext` in the chart values). Override single fields there, remove
  one with `null` (e.g. `--set securityContext.readOnlyRootFilesystem=null`), or render no securityContext at
  all with `enabled: false` (for platforms that assign their own, such as an OpenShift SCC). A missing or `null`
  block falls back to the restricted defaults. When upgrading with a custom image (`image.repository`/`tag`),
  the image must run as a numeric non-root UID and write only to mounted volumes; otherwise relax the matching
  field (`--set podSecurityContext.runAsNonRoot=null` for a root image,
  `--set securityContext.readOnlyRootFilesystem=null` for one that writes to its filesystem).
- Operator writes into the target namespace. Targets are marked with the owning `OctoVault`'s UID
  (`octovault.it/owner-uid`) plus owner labels, **not** with `ownerReferences`, so Kubernetes garbage
  collection never deletes them: deleting an `OctoVault` keeps its targets with any deletion mode, including
  foreground deletion (`kubectl delete --cascade=foreground`, Argo CD app deletion). Delete the targets
  yourself if you no longer need them. (Targets therefore don't show up under the `OctoVault` in owner-tree
  tools such as `kubectl tree`.)
- An existing `ConfigMap`/`Secret` with the target name that this `OctoVault` does not own is never overwritten; the `OctoVault` fails with reason `TargetNotOwned` instead.
  If `octovault.it/owner-uid` is removed from a target (for example by re-applying an old manifest, or by a
  tool that rewrites all annotations), the `OctoVault` still recognizes the object it last wrote through
  `status.targetUID` and writes the annotation back, as long as the owner labels (`octovault.it/owner-ns`,
  `octovault.it/owner-name`) still point at it. A different object with the same name is not owned, and an
  `OctoVault` that reports `TargetNotOwned` (for example after another one adopted the target) forgets it.
  Exception: an existing target not managed by another controller is adopted if it carries `octovault.it/adopt: "true"`.
  Changing `spec.targetName` treats the target under the previous name the same way: once the new target is
  written, the old one is kept but released (`octovault.it/owner-uid`, the `octovault.it/owner-ns`,
  `octovault.it/owner-name` and `reconcile.octovault.it/owner` labels and the `octovault.it/owner` annotation
  removed, `app.kubernetes.io/managed-by` kept, `retained-from` and `retained-from-uid` set), so it no longer follows `values.yaml`, its changes no longer
  wake the `OctoVault` that released it, and another `OctoVault` can adopt it. Delete
  it yourself if nothing uses it. Changing `targetName` back takes the target over again without `adopt`, as
  long as no other `OctoVault` adopted it in the meantime; the match is by UID, so a recreated `OctoVault`
  with the same name still needs `adopt`.
  If the release fails, the `OctoVault` reports `StaleTargetCleanupFailed` and retries.
  Deleting an `OctoVault` leaves its targets behind (with `octovault.it/retained-from: <ns>/<name>`); to have a
  recreated `OctoVault` (e.g. after a Helm/Argo reinstall) manage them again, add that annotation to each
  target, or delete the targets. Targets are never adopted by name alone: otherwise anyone allowed to create an
  `OctoVault` could overwrite a retained `Secret` they cannot edit. The annotation is consumed on adoption, and
  it cannot be set through `values.yaml`. `adopt: "true"` does not name an `OctoVault`: any `OctoVault` in the
  same namespace whose `targetName` matches can take the target, so only add it once the intended `OctoVault`
  exists. A target that OctoVault created (labelled `app.kubernetes.io/managed-by: octovault`) is adopted within
  a moment of the annotation being added; any other object at the `OctoVault`'s next poll, or right away after
  setting `reconcile.octovault.it/requestedAt` on the `OctoVault`. For `OctoVault` names longer than 63 characters the `<name>` part of
  `octovault.it/owner` (and the `octovault.it/owner-name` label) is shortened to its first 31 characters plus a
  hash.

### External secret allowlist

`OctoRepository.spec.externalSecrets` lists, per provider, the names that `values.yaml` items fetched with that
`OctoRepository` may reference, and the namespaces of the `OctoVault`s that may reference them:

```yaml
spec:
  allowedNamespaces: [team-a, team-b]
  externalSecrets:
    awsSecretsManager:
      - pattern: "team-a/*"
        namespaces: [team-a]
      - pattern: "team-b/*"
        namespaces: [team-b]
      - pattern: "shared/**"
        namespaces: ["*"]        # every namespace in allowedNamespaces
    awsParameterStore:
      - pattern: "/team-a/**"
        namespaces: [team-a]
    ncpSecretManager:
      - pattern: "team-b-*"
        namespaces: [team-b]
```

- An item is allowed if an entry in its provider's list applies to the `OctoVault`'s namespace (`namespaces`
  holds that namespace or `"*"`) and its `pattern` matches the item's `name`. Above, an `OctoVault` in
  `team-b` cannot read `team-a/db`: the `team-a/*` entry does not apply to it. A namespace that no entry
  of a non-empty list applies to gets nothing from that provider (in the example, `team-b` can read no
  Parameter Store parameter and `team-a` no NCP secret).
- `namespaces` is required and must not be empty, so an entry is never opened to every namespace by
  omission. Its items are exact namespace names or `"*"`, which means every namespace the
  `OctoRepository`'s `allowedNamespaces` lets in; the CRD rejects anything else, such as `team-*`. Each
  `pattern` may appear only once per list: list all its namespaces in one entry.
- The check runs before anything is fetched: a denied item never reaches AWS or NCP. The `OctoVault` fails
  with reason `ExternalSecretNotAllowed`; the message names the data key, the provider, the namespace and the
  `OctoRepository` field, but not the patterns.
- Patterns are matched against the item's `name` exactly as written (leading and trailing spaces removed),
  case-sensitively:
    - a pattern ending in `**` matches every name that starts with the text before it, compared literally
      (`shared/**` matches `shared/db` and `shared/a/b`; `**` alone matches everything);
    - any other pattern is matched segment by segment, split at `/`: the pattern and the name must have the
      same number of segments, and each segment is a Go [`path.Match`](https://pkg.go.dev/path#Match) glob
      (`*` any run of characters, `?` one character, `[...]` a character class). Nothing in a pattern
      matches `/` (`team-a/*` matches `team-a/db` but not `team-a/x/y`, and `team-a[^x]db` does not match
      `team-a/db`).

  The CRD rejects `**` anywhere but the end, and glob characters before a trailing `**`. A malformed glob
  (such as an unclosed `[`) matches nothing.
- The value is matched as written, not resolved: an AWS item referenced by ARN needs a pattern for the ARN
  (for example `arn:aws:secretsmanager:ap-northeast-2:123456789012:secret:team-a/*`). An ARN can point at
  another account, so it is matched only by a pattern that starts with `arn:` (or by `**` alone, which
  allows everything): name patterns such as `*` or `team-a/**` never match an ARN. In an `arn:` pattern the
  partition, service, region and account are matched field by field, so `*` there never spans into another field,
  and the resource (`secret:team-a/db-AbCdEf`) like a name, split only at `/`: `*` in the resource crosses `:`
  but not `/` (`secret:*` matches `secret:db-AbCdEf` but not `secret:team-a/db-AbCdEf`). An NCP item matches
  on whatever `name` holds, a secret name or a 64-character secret ID. Allowing an NCP secret by name does
  not allow the same secret by ID, and globs never match an ID (an ID is hex, so a name glob could match
  someone else's ID): list each ID exactly if items use it, or use `**` alone, which allows every ID too.
- An `AwsParameterStore` item that reads a Secrets Manager secret through
  `/aws/reference/secretsmanager/<secret-id>` (also written as a parameter ARN) is checked against
  `awsSecretsManager`, with `<secret-id>` as the name, not against `awsParameterStore`. Written as a parameter
  ARN, it is checked as the Secrets Manager ARN in the same account and region
  (`arn:aws:secretsmanager:<region>:<account>:secret:<secret-id>`), so it needs an `arn:` pattern.
- Entries are per namespace, not per repository: `OctoVault`s in the same namespace get the same entries
  whichever repository they fetch from. Use separate namespaces (or separate `OctoRepository`s) for tenants
  that must not reach each other's secrets.
- An absent or empty list allows every name for that provider, so existing `OctoRepository`s keep working.
  Run the controller with `--require-external-secret-allowlist` (or `REQUIRE_EXTERNAL_SECRET_ALLOWLIST=true`)
  to fail closed: a provider without a list then allows nothing, and an entry with `pattern: "**"` and
  `namespaces: ["*"]` allows everything on purpose.
  Add the lists before turning it on. With the Helm chart, set `controller.tenancy.requireExternalSecretAllowlist: true`.
- Removing a pattern stops further syncs of the items it allowed, but values already written to targets stay
  until those items are removed or the targets deleted.

---

## Observability

- Conditions and rich Status on both CRDs. The `Ready` condition is:
  - `True`: the last reconcile succeeded.
  - `False` (phase `Failed`): something must be fixed (values.yaml, the spec, a missing secret, a token or
    cloud identity that GitHub, AWS or NCP denies, an endpoint whose TLS certificate cannot be verified or whose
    host name does not exist).
  - `Unknown`: a temporary failure (a GitHub rate limit, a 5xx or 429 from GitHub or an external source, a
    network error or timeout, an NCP `401` just after its key changed, a Kubernetes API error, including a `403`
    because the controller's RBAC is missing). The phase and `observedGeneration` stay as they were, since the target still holds
    the last synced values, and the controller retries on its own. Errors the controller does not classify are
    reported this way with reason `ReconcileError` instead of only in the logs.

  Every `Ready` reason is an exported constant in [`api/v1alpha1/reasons.go`](api/v1alpha1/reasons.go) (listed
  under [Ready reasons](#ready-reasons)), and
  `status.phase` is limited to `Pending`, `Synced` and `Failed`.
- Kubernetes Events when the result changes: `Synced` (OctoVault) or `Accessible` (OctoRepository), and a
  Warning with the `Ready` reason when a reconcile fails. A failure that repeats unchanged is not reported again.
  Three Warnings on an `OctoVault` leave `Ready` as it is (also constants in `reasons.go`):
  `ReleaseTargetsFailed` (it is being deleted, and deletion waits until its targets can be released),
  `InvalidPollInterval` (`spec.pollInterval` is not a usable duration, so it polls at the default interval)
  and `ReservedKeysIgnored` (`values.yaml` metadata uses `octovault.it` keys, which were ignored).
- Prometheus metrics endpoint (HTTP/HTTPS) with optional authz. With `controller.metrics.secure: true` (the
  default), scrapes must present a ServiceAccount token: bind the chart's `<fullname>-metrics-reader`
  ClusterRole (`octovault-metrics-reader` with the default `fullnameOverride`) to your Prometheus
  ServiceAccount, for example by listing it in `metrics.readerSubjects` so the chart creates the binding. The
  chart's ServiceMonitor sends the token.
- Secure metrics are served over TLS, so Prometheus must also trust the certificate:
  - **Your own certificate (recommended):** put `tls.crt`/`tls.key` in a Secret and set
    `metrics.existingSecret`; the controller then serves it (`--metrics-cert-path`). Earlier chart
    versions mounted this Secret but never used it, so if you already set `metrics.existingSecret`, make
    sure the Secret really has `tls.crt` and `tls.key`: the controller now exits at startup if it cannot
    load them. Point
    `prometheus.serviceMonitor.tlsConfig` at the issuing CA and set `serverName` to the metrics Service
    (`<fullname>-metrics.<namespace>.svc`).
  - **Default self-signed certificate:** without `metrics.existingSecret` the controller generates a
    self-signed certificate, which Prometheus rejects ("x509: certificate signed by unknown authority")
    unless you set `prometheus.serviceMonitor.tlsConfig.insecureSkipVerify: true`. That skips server
    verification while still sending the ServiceAccount token, so prefer your own certificate outside
    test clusters.

### Ready reasons

`Ready` is `False` for a failure that needs a fix and `Unknown` for one a retry can clear, so some reasons can be
either, depending on the cause (`FetchFailed` is `False` for a `404` and `Unknown` for a `503`).

| Reason | Kind | Ready | Meaning |
|---|---|---|---|
| `Synced` | OctoVault | True | `values.yaml` is applied to the target |
| `RevisionUnresolved` | OctoVault | True | Applied, but the commit lookup (`GIT_REVISION_FROM_COMMIT`) failed |
| `Accessible` | OctoRepository | True | The token is valid and the owner is visible |
| `AccessibleLimitedToPublic` | OctoRepository | True | Accessible, but a classic PAT without `repo` scope reads only public repositories |
| `ReconcileError` | both | Unknown | An error no other reason covers, usually a Kubernetes API call |
| `RateLimited` | both | Unknown | The token hit a GitHub rate limit; retried after the reset |
| `CredentialsNotFound` | both | False | The credentials Secret is missing or lacks `octovault.it/repository: "true"` |
| `SecretMissingPassword` | both | False | The credentials Secret has no `password` |
| `SecretLegacyAnnotation` | both | False | `passwordEncoding` is still only in the old annotation |
| `SecretInvalidPassword` | both | False | The token contains control characters |
| `SecretInvalidPasswordEncoding` | both | False | `passwordEncoding` is neither `base64` nor `plain` (case and surrounding whitespace are ignored), or it is `base64` and the token is not valid base64 |
| `InvalidOrganization` | OctoRepository | False | `spec.organization` is not `github.com/<owner>` |
| `AccessDenied` | OctoRepository | False | GitHub rejected the token or the owner is not visible |
| `AccessCheckFailed` | OctoRepository | Unknown or False | GitHub could not be asked: `Unknown` for a network error, timeout, `408` or `5xx`; `False` when the TLS certificate cannot be verified or the host does not exist |
| `CheckerNotConfigured` | OctoRepository | – | Deprecated and no longer set; the constant is kept for Go code that refers to it |
| `OctoRepositoryNotFound` | OctoVault | False | No `OctoRepository` named by `spec.octoRepositoryRef` |
| `NamespaceNotAllowed` | OctoVault | False | The `OctoRepository`'s `allowedNamespaces` does not include this namespace |
| `InvalidRepositoryReference` | OctoVault | False | `spec.repository` or `spec.path` is not valid |
| `RepositoryOwnerMismatch` | OctoVault | False | The owner in `spec.repository` is not the `OctoRepository`'s organization, or the repository moved to another owner |
| `FetchFailed` | OctoVault | False or Unknown | `values.yaml` could not be fetched |
| `ParseFailed` | OctoVault | False | `values.yaml` is not valid (see [`values.yaml` format](#valuesyaml-format)) |
| `InvalidType` | OctoVault | False | `metadata.type` is neither `ConfigMap` nor `Secret` |
| `InvalidData` | OctoVault | False | A `spec.data` item is invalid (empty or repeated key, a field its type does not take) |
| `UnsupportedDataType` | OctoVault | False | An external source type in a `ConfigMap` |
| `InvalidTargetNamespace` | OctoVault | False | `spec.targetNamespace` is not the `OctoVault`'s namespace |
| `TargetNotOwned` | OctoVault | False | An object with the target name exists and is not this `OctoVault`'s |
| `ApplyFailed` | OctoVault | False or Unknown | The target could not be written (`False` when the API server rejects it as invalid). A write conflict (the target changed meanwhile) is retried quietly three times before it is reported |
| `StaleTargetCleanupFailed` | OctoVault | False or Unknown | Applied, but the previous target (type or `targetName` change) was not cleaned up. Write conflicts are retried quietly first, as for `ApplyFailed` |
| `ExternalSecretNotAllowed` | OctoVault | False | `spec.externalSecrets` does not allow the item (see [External secret allowlist](#external-secret-allowlist)) |
| `AwsNotConfigured` | OctoVault | False | An `AwsSecretManager` item, but the controller has no AWS configuration |
| `AwsSecretFetchFailed` | OctoVault | False or Unknown | AWS Secrets Manager lookup failed |
| `AWSSecretJSONKeyError` | OctoVault | False | `jsonKey` not found in the Secrets Manager value |
| `ExternalSourceUnavailable` | OctoVault | False | An `AwsParameterStore` item, but the controller has no AWS configuration |
| `ExternalSourceFetchFailed` | OctoVault | False or Unknown | AWS Parameter Store lookup failed |
| `ExternalJSONExtractFailed` | OctoVault | False | `jsonKey` not found in the Parameter Store value |
| `NcpNotConfigured` | OctoVault | False | An `NcpSecretManager` item, but NCP is not enabled (see [Status reasons](#status-reasons)) |
| `NcpSecretFetchFailed` | OctoVault | False or Unknown | NCP Secret Manager lookup failed |
| `NcpSecretJSONKeyError` | OctoVault | False | `jsonKey` not found in the NCP value |

### Status metrics

The controller does not export each object's state as a metric. kube-state-metrics reads it from the API server, the
way Flux moved from its controller-side `gotk_reconcile_condition` to `gotk_resource_info` from kube-state-metrics
(Flux 2.1). The chart ships the kube-state-metrics
[CustomResourceState](https://github.com/kubernetes/kube-state-metrics/blob/main/docs/metrics/extend/customresourcestate-metrics.md)
config and the permission it needs; it is off by default:

```yaml
# OctoVault chart values
metrics:
  kubeStateMetrics:
    enabled: true
    namespace: monitoring              # kube-state-metrics' namespace; it mounts the ConfigMap from there
    subjects:                          # optional: bind the list/watch ClusterRole to kube-state-metrics
      - kind: ServiceAccount
        name: kube-prometheus-stack-kube-state-metrics
        namespace: monitoring
```

```yaml
# kube-prometheus-stack values (or the kube-state-metrics chart's, without the top-level key)
kube-state-metrics:
  customResourceState:
    enabled: true
    create: false                      # use the ConfigMap the OctoVault chart renders
    name: octovault-kube-state-metrics # <fullname>-kube-state-metrics
    key: config.yaml
```

Without `subjects`, grant the permission in kube-state-metrics' chart instead, as Flux's
[monitoring example](https://github.com/fluxcd/flux2-monitoring-example) does:

```yaml
kube-state-metrics:
  rbac:
    extraRules:
      - apiGroups: ["octovault.it"]
        resources: ["octovaults", "octorepositories"]
        verbs: ["list", "watch"]
```

kube-state-metrics reads one CustomResourceState config. If yours already has one (Flux's, say), copy the
`spec.resources` entries from the rendered ConfigMap (`helm template ... --set metrics.kubeStateMetrics.enabled=true
-s templates/kube-state-metrics.yaml`) into its `customResourceState.config` instead of setting `create: false`.

| Metric | Type | Meaning |
|---|---|---|
| `octovault_resource_info{customresource_kind="OctoVault",namespace,name,ready,reason,phase,resolved_type,octorepository}` | info | One series per `OctoVault`, value `1`: its `Ready` condition's `status` (`ready`: `True`, `False` or `Unknown`) and `reason`, `status.phase`, `status.resolvedType` and `spec.octoRepositoryRef.name` |
| `octovault_resource_info{customresource_kind="OctoRepository",name,ready,reason,phase}` | info | One series per `OctoRepository` (cluster-scoped, so no `namespace`) |

kube-state-metrics also adds `customresource_group` and `customresource_version`. An object that has no `Ready`
condition yet has no `ready` or `reason` label, and a deleted object's series disappears with it.
`status.observedRevision` is not a label: it changes with every commit, and each value would start a new series.
`namespace` is the object's namespace when the scrape keeps kube-state-metrics' labels (`honorLabels: true`, as
kube-prometheus-stack configures it); otherwise Prometheus renames it to `exported_namespace`.

Failures that a retry cannot fix (`ParseFailed`, `TargetNotOwned`, `AccessDenied`, ...) are retried at the poll
interval rather than returned as reconcile errors, so controller-runtime's `controller_runtime_reconcile_errors_total`
does not count them; this metric shows them. A change of `reason` or `phase` replaces the object's series, so
aggregate those labels away in alerts, or `for:` starts over whenever the reason changes:

```yaml
- alert: OctoVaultNotReady
  # Needs fixing: values.yaml, the spec, a missing secret, GitHub/AWS/NCP access. See the Reason column of kubectl get.
  expr: max by (customresource_kind, namespace, name) (octovault_resource_info{ready="False"}) == 1
  for: 10m
- alert: OctoVaultNotChecked
  # GitHub or an external source could not be reached for several poll intervals.
  expr: max by (customresource_kind, namespace, name) (octovault_resource_info{ready="Unknown"}) == 1
  for: 30m
```

### GitHub rate-limit metrics

| Metric | Type | Meaning |
|---|---|---|
| `octovault_github_rate_limit_remaining{resource,credential}` | gauge | `X-RateLimit-Remaining` as last seen, per credential fingerprint, until the window resets |
| `octovault_github_rate_limit_total{resource,credential}` | gauge | `X-RateLimit-Limit` |
| `octovault_github_rate_limit_reset_timestamp_seconds{resource,credential}` | gauge | Unix time at which the window resets |
| `octovault_github_rate_limit_label_collisions` | gauge | Usage values not reported because another token has the same `credential` fingerprint; that label then shows the token with the fewest remaining requests |
| `octovault_github_requests_total{kind,code}` | counter | Requests issued, by endpoint kind and status code |
| `octovault_github_conditional_hits_total{kind}` | counter | `304` responses — these do **not** consume rate limit |
| `octovault_github_rate_limited_total{kind}` | counter | Requests rejected by a primary or secondary rate limit |
| `octovault_github_requests_suppressed_total{kind,reason}` | counter | Requests not sent because the token is still rate limited (`rate_limited`), was rejected with `401` (`rejected_token`), or had earlier requests still in progress for more than 2 seconds (`token_busy`) |
| `octovault_github_credential_check_cache_total{result}` | counter | PAT verification cache `hit`/`miss` |

`credential` is a short non-reversible fingerprint of the token, never the token itself. The three gauges are
reported only until the window's reset time (or for an hour when GitHub sent no reset time), so a rotated token's
last value does not stay behind and keep an alert firing.

A healthy deployment shows `conditional_hits_total` growing at roughly the same rate as
`requests_total`, and `rate_limit_remaining` staying flat. The controller remembers the `ETag` of up to 1024 files and
32 MiB of their content; past that, the least recently used file is fetched again without `If-None-Match` on its next
poll. Alert on
`octovault_github_rate_limit_remaining` dropping toward zero, or on any increase in
`octovault_github_rate_limited_total`.

### External source metrics

| Metric | Type | Meaning |
|---|---|---|
| `octovault_external_requests_total{provider,operation,result}` | counter | Requests that reached AWS or NCP, by `operation` (`get`: read one secret's value; `list`: read the NCP secret list to find a secret by name) and `result`: `ok`, `temporary` (network, timeout, `5xx`, throttling; retried with backoff) or `permanent` (not found, access denied, bad configuration; retried each poll) |
| `octovault_external_request_duration_seconds{provider,operation}` | histogram | Duration of those requests |
| `octovault_external_lookups_denied_total{provider}` | counter | Lookups an OctoRepository allowlist refused. No request is sent, so they are not in the two request metrics above. Neither are lookups that fail before sending because the controller has no AWS credentials or region, or no NCP key; those show in the `OctoVault`'s Ready reason and the logs |
| `octovault_external_cache_evictions_total{provider}` | counter | Entries evicted from an external source lookup cache because it was full. `provider` is `AwsSecretsManager`, `AwsParameterStore` or `NcpSecretManager` |
| `octovault_aws_cache_evictions_total{provider}` | counter | **Deprecated.** Same values for the AWS providers, kept for existing dashboards and alerts. Use `octovault_external_cache_evictions_total` |

A request is one provider operation the lookup cache runs, which may take several HTTP calls: AWS SDK
retries, the detail and value calls of an NCP `get`, every page of an NCP `list`. Lookups answered from
the cache are not requests and are not counted, so the error ratio and latency describe the provider
itself. An NCP lookup by name runs a `list` only when the secret list is not cached (it is kept for the
TTL and re-read in the background after half of it), then a `get` for the value.

A steadily growing `octovault_external_cache_evictions_total` means more distinct references than
`AWS_CACHE_MAX_ENTRIES` (or `NCP_CACHE_MAX_ENTRIES`) allows, so lookups keep missing the cache.
Raise the limit.

---

## Development

Repo layout:

    api/v1alpha1/                 # CRD Go types, Ready reasons (reasons.go), schema revision
    cmd/                          # manager: flags, startup CRD check, wiring
    internal/config/              # environment settings and flags (the chart tests read them with the same code)
    internal/controller/          # reconcilers
    internal/github/              # GitHub fetcher, access checker, per-token rate-limit gate
    internal/extsrc/              # external secret source interface, registry, jsonKey extraction
    internal/aws/                 # AWS Secrets Manager and Parameter Store providers (awssource, awserr)
    internal/ncp/                 # NCP Secret Manager provider, credentials, request signing
    internal/ttlcache/            # TTL lookup cache used by the providers and the access checker
    internal/lru/                 # bounded LRU cache
    internal/apierr/              # temporary/permanent classification of external API errors
    internal/redirect/            # redirect policy for external API clients
    internal/metrics/             # Prometheus metrics
    charts/octovault/             # Helm chart (includes CRDs; `make helm-sync-crds` refreshes them)
    test/chart/                   # chart tests (helm template)
    test/ci/                      # workflow, Makefile and Go version checks
    test/docs/                    # README's reasons, env vars and metrics checked against the code
    test/e2e/                     # end-to-end tests on Kind (`make test-e2e`)

Make targets:

    make manifests     # generate CRDs/RBAC
    make generate      # deepcopy, etc.
    make build         # manager binary
    make run           # run locally against current kubeconfig
    make test          # unit tests via envtest
    make lint          # golangci-lint (version pinned in the Makefile)
    make vulncheck     # govulncheck: known vulnerabilities reachable from the code
    make build-installer

The Go toolchain is pinned by the `toolchain` line in `go.mod`; with the default `GOTOOLCHAIN=auto` any
Go 1.21+ fetches it, and CI and the image build use the same version. The Dockerfile's `golang` tag must match it
(`TestDockerfileGoMatchesToolchain`). To move to a new Go, change the `toolchain` line and the Dockerfile's `golang` tag and digest in the same PR.

`make test` runs every package's tests except `test/e2e`, with the race detector and envtest; `test/chart` needs
`helm` in `PATH` (it is skipped without it, except in CI).

---

## Contributing

Issues and PRs are welcome. Please run `make lint` and `make test` before opening a PR. For larger changes, open an issue to discuss design/UX first.

### dev-whoan [![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-orange?logo=buy-me-a-coffee)](https://www.buymeacoffee.com/dev.whoan)

- [GitHub](https://github.com/dev-whoan)

---
