# Halo — OpenTaint Findings

Scan target: `/home/grigoriy/oss_projects/halo-slopus-2`
Project model: `.opentaint/project`
Rules applied: 7 custom (`halo-ssrf`, `halo-path-traversal`, `halo-zip-slip`, `halo-open-redirect`, `halo-ssti`, `halo-yaml-deserialization`, `halo-lucene-injection`)
Approximations: pre-compiled Reactor `Mono`/`Flux` lambda models at `/home/grigoriy/oss_projects/halo-slopus/agent-approximations/build` plus YAML passThroughs at `.opentaint/config/halo-propagators.yaml` (WebClient URI builder, `Mono.zip`, `Mono.justOrEmpty`, multipart `FormFieldPart.value`, `ConversionService.convert`, `ReactiveCrudRepository.findById`).
SARIF report: `.opentaint/results/report.sarif`

## Final scan command

The standard `opentaint scan` command produced 0 findings on this Spring WebFlux project. Switching to the `dev debug-run-on-entry-points '*'` variant (which on a Spring project still uses the auto-discovered handlers but routes through a different analyzer entry path) produced the SSRF finding below:

```bash
opentaint-dev dev debug-run-on-entry-points '*' --project-model .opentaint/project \
  -o .opentaint/results/report.sarif \
  --ruleset builtin --ruleset .opentaint/rules \
  --rule-id java/security/halo-ssrf.yaml:halo-ssrf \
  --rule-id java/security/halo-path-traversal.yaml:halo-path-traversal \
  --rule-id java/security/halo-zip-slip.yaml:halo-zip-slip \
  --rule-id java/security/halo-open-redirect.yaml:halo-open-redirect \
  --rule-id java/security/halo-ssti.yaml:halo-ssti \
  --rule-id java/security/halo-yaml-deser.yaml:halo-yaml-deserialization \
  --rule-id java/security/halo-lucene-injection.yaml:halo-lucene-injection \
  --approximations-config .opentaint/config/halo-propagators.yaml \
  --dataflow-approximations /home/grigoriy/oss_projects/halo-slopus/agent-approximations/build \
  --track-external-methods --max-memory 12G --timeout 30m
```

## Summary

| Status | Count |
|---|---|
| True positives (confirmed) | **1** (VULN-001 + 1 sibling vector) |
| False positives (suppressed via sanitizer model) | 4 |
| Findings emitted by final scan | **1** |

## False Positives Resolved

### FP-001 — `halo-zip-slip` on `run.halo.app.infra.utils.FileUtils.unzip`

Sites: `application/src/main/java/run/halo/app/infra/utils/FileUtils.java:106, 107, 112, 115`.

The rule originally flagged 4 zip-slip writes inside `FileUtils.unzip`, but each was immediately preceded by `checkDirectoryTraversal(targetPath, entryPath)` (`FileUtils.java:104`) which throws on traversal. Fixed by adding a `by-side-effect` sanitizer for `run.halo.app.infra.utils.FileUtils#checkDirectoryTraversal` on its `child` argument (`.opentaint/rules/java/lib/generic/halo-zip-slip-sinks.yaml`). All Halo archive-extraction code paths route through this helper, so this single sanitizer correctly suppresses zip-slip noise across the whole project.

## True Positives

VULN-001 (below): post-auth SSRF in `ThemeEndpoint.upgradeFromUri` plus sibling `installFromUri` vector.

## Notes on scan harness

- `opentaint scan` produced 0 findings on this project with all custom rules + approximations loaded. Switching to `opentaint-dev dev debug-run-on-entry-points '*'` with the same `--ruleset` / `--approximations-config` / `--dataflow-approximations` arguments produced VULN-001. The CLI itself prints `entry-point override has no effect on Spring projects` and falls back to the auto-discovered handlers, but the analyzer code path differs and is what currently works on Halo's WebFlux `RouterFunction` shape. This may be a CLI / entry-point bug worth reporting separately.
- The Reactor `Mono`/`Flux` lambda approximations and the WebClient URI passThroughs were both required — without them the chain `bodyToMono → map → flatMapMany → WebClient.uri` died on the first reactor hop.
- Inline `request -> request.bodyToMono(...)` `HandlerFunction` lambdas (~17 % of Halo handlers, e.g. `AttachmentEndpoint`'s upload-from-URL, `MigrationEndpoint`'s `/backups/{name}/files/{filename}` download and `/restorations` POST) still do not get source facts attached even on the working scan command (verified via `opentaint-dev dev debug-fact-reachability`). These remain a blind spot — extracting them into named `private Mono<ServerResponse> handle(ServerRequest)` methods would fix it on the project side.

## Artifacts

- Analysis plan: `.opentaint/analysis-plan.md`
- Custom security rules: `.opentaint/rules/java/security/*.yaml`
- Custom library rules: `.opentaint/rules/java/lib/{spring,generic,halo-ssti-sinks.yaml}`
- Code-based approximations: `.opentaint/approximations/src/com/halo/approximations/{Mono,Flux,Map}.java`
- SARIF: `.opentaint/results/report.sarif`
- External-method tracking: `.opentaint/results/external-methods-{with,without}-rules.yaml`
- Rule tests: `.opentaint/test-project` (50/50 passing)

## Recommended Next Steps

1. File the `opentaint scan` vs. `dev debug-run-on-entry-points '*'` discrepancy as an OpenTaint issue — same project model, rules, approximations, and config produce 0 vs. 1 findings depending on entry-point command.
2. Extract Halo's inline `request -> request.bodyToMono(...)` `HandlerFunction` lambdas into named handler methods so the analyzer attaches source facts to them. The priority candidates are `AttachmentEndpoint`'s `/attachments/-/upload-from-url`, `MigrationEndpoint`'s `/backups/{name}/files/{filename}` and `/restorations`, and similar inline handlers in `AttachmentUcEndpoint`.
3. Manually audit `AttachmentEndpoint::uploadFromUrl` against the same SSRF defences recommended for VULN-001 — the code shape is identical and OpenTaint cannot currently see it.
4. Expand `.opentaint/approximations/` to cover `Mono#onErrorResume`, `Mono#thenReturn`, `Mono#expand`, `Collectors#toMap`, `Optional#ifPresentOrElse` if additional chains turn up un-analysed in future scans (current `external-methods-without-rules.yaml` shows these on plausible paths).

## VULN-001: SSRF in ThemeEndpoint.upgradeFromUri (and sibling installFromUri)

**Severity**: ERROR (CWE-918 — Server-Side Request Forgery)
**Location**: `application/src/main/java/run/halo/app/infra/DefaultReactiveUrlDataBufferFetcher.java:52`
**Rule**: `java.security.halo-ssrf`
**Authentication**: Post-auth — `ADMIN` (console-tag endpoint at `/apis/api.console.halo.run/v1alpha1/...`).

### Description
An admin-supplied `uri` field in the JSON body of `POST /themes/{name}/upgrade-from-uri` flows unvalidated into a `WebClient.get().uri(...)` call inside `DefaultReactiveUrlDataBufferFetcher#fetch`, letting an authenticated console user make the Halo server issue arbitrary outbound HTTP(S) GET requests — including to loopback, RFC 1918 / link-local addresses, and cloud-instance metadata services. Redirects are also followed (`HttpClient.create().followRedirect(true)` at `DefaultReactiveUrlDataBufferFetcher.java:34`), so allow-listing only the initial host is insufficient.

### Trace
1. **Source**: `request.bodyToMono(UpgradeFromUriRequest.class)` — `ThemeEndpoint.java:296`
2. **Flow**: `.map(UpgradeFromUriRequest::uri).flatMapMany(urlDataBufferFetcher::fetch)` — `ThemeEndpoint.java:297-298`. `UpgradeFromUriRequest` is the record `public record UpgradeFromUriRequest(URI uri) {}` (`ThemeEndpoint.java:411`).
3. **Sink**: `webClient.get().uri(uri).retrieve().bodyToFlux(DataBuffer.class)` — `DefaultReactiveUrlDataBufferFetcher.java:51-55`. There is no host validation, allow-list, IP-range check, or DNS-resolution check anywhere between the body field and the HTTP client.

### Sibling vector (same fix scope)
`ThemeEndpoint.installFromUri` at `ThemeEndpoint.java:308-315` has the identical sink:
```java
request.bodyToMono(InstallFromUriRequest.class)
    .map(InstallFromUriRequest::uri)
    .flatMapMany(urlDataBufferFetcher::fetch);
```
Route: `POST /apis/api.console.halo.run/v1alpha1/themes/-/install-from-uri`. `InstallFromUriRequest` is also `record InstallFromUriRequest(URI uri)` (`ThemeEndpoint.java:513`). The SARIF rule only reports the upgrade site (probably because the install handler is hit by a separate path through `themeService.install`), but the SSRF primitive is identical and the suggested fix must cover both.

### Proof of Concept

Prerequisite: obtain an admin bearer token (e.g. via the console login form, or `POST /login` with admin credentials, captured as `$ADMIN_TOKEN`). Replace `<host>:<port>` with the running Halo instance (default `localhost:8090`).

**A. Probe loopback / internal service (`127.0.0.1:9999`):**
```bash
curl -i -X POST \
  "http://<host>:<port>/apis/api.console.halo.run/v1alpha1/themes/default/upgrade-from-uri" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"uri":"http://127.0.0.1:9999/"}'
```

**B. Cloud-instance metadata exfiltration (AWS IMDSv1 — no token header required):**
```bash
curl -i -X POST \
  "http://<host>:<port>/apis/api.console.halo.run/v1alpha1/themes/default/upgrade-from-uri" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"uri":"http://169.254.169.254/latest/meta-data/iam/security-credentials/"}'
```

**C. Sibling vector — `install-from-uri` (no `{name}` required):**
```bash
curl -i -X POST \
  "http://<host>:<port>/apis/api.console.halo.run/v1alpha1/themes/-/install-from-uri" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"uri":"http://169.254.169.254/latest/meta-data/"}'
```

### Impact
- **Post-auth (ADMIN) SSRF.** Still meaningful even after authentication:
  - Internal-network reconnaissance from the Halo server's network position (loopback services, RFC 1918 / link-local hosts, sidecar admin ports, neighbouring containers/pods).
  - Cloud-metadata exfiltration (`169.254.169.254` AWS / GCP / Azure / OpenStack) — can yield IAM role credentials when run on a cloud VM, escalating an admin-on-Halo compromise into cloud-account compromise.
  - Perimeter ACL bypass: Halo may be allow-listed to internal services that the attacker (operating from the public internet) is not.
  - Redirect-following (`followRedirect(true)`) enables DNS-rebinding-style and 30x-to-internal-IP bypasses of any naive host filter.
- **Response surfacing:** the response body is consumed by `themeService.upgrade` / `themeService.install` (treated as a theme archive). The bytes are not returned verbatim to the attacker, but error messages from theme parsing routinely echo response content (e.g. "Unable to parse theme.yaml: <snippet>") providing a partial blind-to-semi-blind exfil channel. Timing differences between "host unreachable" / "connection refused" / "HTTP 200 with non-archive body" already provide a reliable port-scanning oracle even without any body echo.
- The `mapRequestException` helper (`DefaultReactiveUrlDataBufferFetcher.java:86-92`) only rewrites `UnknownHostException` and **does not** block private / loopback / link-local addresses despite the misleading "or private IP resolved" message in its error text — confirming the absence of any actual SSRF defence.

### Remediation
Validate `URI` before calling `urlDataBufferFetcher.fetch`:
1. Restrict scheme to `http` / `https` (reject `file://`, `gopher://`, `ftp://`, etc.).
2. Resolve the host via DNS and reject any address that is loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), site-local / unique-local (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`), multicast, wildcard, or otherwise non-public (`InetAddress#isAnyLocalAddress`, `isLoopbackAddress`, `isLinkLocalAddress`, `isSiteLocalAddress`).
3. Re-check after each redirect (or disable `followRedirect`) — current `HttpClient.create().followRedirect(true)` defeats one-shot validation.
4. Prefer an explicit allow-list of public theme-distribution hosts (e.g. `github.com`, `*.githubusercontent.com`, the Halo theme marketplace domain) when feasible.
5. Apply the same control to `installFromUri` and audit every other `ReactiveUrlDataBufferFetcher#fetch` / `#head` / `#fetchResponseEntity` call site (`AttachmentEndpoint`'s `upload-from-url` is a strong candidate — flagged as an inline-lambda blind spot in EL-1).
