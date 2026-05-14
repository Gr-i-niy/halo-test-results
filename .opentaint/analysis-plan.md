# Halo — OpenTaint Analysis Plan

Halo is a Spring Boot 3 / Java 21 CMS on Spring WebFlux (reactive). All HTTP
entry points are exposed via **`RouterFunction<ServerResponse>` beans** — there
are **no `@RestController` / `@Controller` classes** in `application/` or
`api/`. The OpenTaint Spring discovery must therefore enumerate router-function
lambda/method-ref handlers, not just `@*Mapping` methods.

Module layout:
- `application/` — runtime, endpoints, theme rendering, security, attachments
- `api/` — shared SPI / extension model
- `platform/plugin` — plugin loader / SPI bridge
- `ui/` — Vue admin UI (out of scope)

## 1. HTTP entry points

~81 router-function classes under `application/src/main/java`. They form four
logical surfaces:

### 1.1 Console (admin) — `core/endpoint/console/`
`PostEndpoint`, `SinglePageEndpoint`, `CommentEndpoint`, `ReplyEndpoint`,
`UserEndpoint`, `ConsoleUserEndpoint`, `AuthProviderEndpoint`,
`AttachmentConsoleEndpoint`, `TagEndpoint`, `PluginEndpoint`,
`SystemConfigEndpoint`, `StatsEndpoint`, `TrackerEndpoint`,
`CustomEndpointsBuilder`.

### 1.2 User-center (uc) — `core/endpoint/uc/`
Authenticated regular-user surface (lower priv than console — often the
better target):
`UcPostEndpoint`, `UcSnapshotEndpoint`, `UcUserPreferenceEndpoint`,
`AttachmentUcEndpoint`, `PatEndpoint`, `UserConnectionEndpoint`,
`AnnotationSettingEndpoint`.

### 1.3 Theme (public, anonymous) — `core/endpoint/theme/`
Internet-facing read surface — highest reach:
`PostQueryEndpoint`, `SinglePageQueryEndpoint`, `CategoryQueryEndpoint`,
`TagQueryEndpoint`, `MenuQueryEndpoint`, `CommentFinderEndpoint`,
`SiteStatsQueryEndpoint`, `PluginQueryEndpoint`, `ThumbnailEndpoint`.

### 1.4 Other top-level / infra endpoints
- `core/attachment/endpoint/AttachmentEndpoint` — multipart upload **and
  upload-from-URL** (SSRF candidate).
- `core/attachment/endpoint/PolicyEndpoint` — storage policy CRUD.
- `migration/MigrationEndpoint` — backup download (path-variable
  `{name}/files/{filename}` ⇒ path traversal) + restore upload
  (zip-slip).
- `theme/endpoint/ThemeEndpoint` — theme install / rendering (SSTI).
- `notification/endpoint/*` — `SubscriptionRouter`,
  `EmailConfigValidationEndpoint`, `UserNotificationEndpoint`,
  `UserNotificationPreferencesEndpoint`, `ConsoleNotifierEndpoint`,
  `UserNotifierEndpoint`.
- `security/preauth/*` — **anonymous** auth flows:
  `PreAuthLoginEndpoint`, `PreAuthSignUpEndpoint`,
  `PreAuthEmailPasswordResetEndpoint`, `SystemSetupEndpoint`.
- `infra/ui/ProxyFilter` — admin UI traffic proxy (SSRF / open-redirect).

### 1.5 WebFilters / cross-cutting (redirect-related)
`SecurityWebFiltersConfigurer`, `CsrfConfigurer`,
`HaloRedirectAuthenticationSuccessHandler`, `RedirectAccessDeniedHandler`,
`HaloServerRequestCache`, `InitializeRedirectionWebFilter`,
`LocaleChangeWebFilter`.

### 1.6 Theme routing (template rendering)
`theme/router/factories/*` (Index/Archive/Tag/Category/SinglePage) → through
`DefaultViewNameResolver` / `HaloTemplateEngine` — SSTI / template-path
injection sink area.

## 2. Non-HTTP entry points

- Reactive `@EventListener` + Kubernetes-style **reconcilers** consume custom-
  resource state that ultimately originates from HTTP. Treat as
  intra-system propagators, not external sources.
- `@Scheduled` (stats / count updaters / thumbnail cleanup) — not external
  sources.
- Plugin loader (`platform/plugin`, `core/reconciler/PluginReconciler`) is
  a supply-chain trust boundary, not a taint source.
- `main(...)` is `run.halo.app.Application` — Spring Boot bootstrap only.

## 3. Vulnerability classes likely present

The runtime stack is **WebFlux + R2DBC + Thymeleaf-reactive + Lucene + JSoup +
SnakeYAML + Spring Security OAuth2** (`gradle/libs.versions.toml`).

| Rank | Class | Where to look | Notes |
|---|---|---|---|
| P0 | **SSRF** | `AttachmentEndpoint.UploadFromUrlRequest` (`java.net.URL`), `infra/ui/ProxyFilter`, `infra/DefaultReactiveUrlDataBufferFetcher`, `core/user/service/impl/DefaultAttachmentService` (WebClient), `notification/endpoint/EmailConfigValidationEndpoint` (SMTP host), OIDC discovery URLs in `security/authentication/*` | URL/URI flowing into `WebClient.get().uri(...)`, `HttpClient.execute`, `RestTemplate`. Halo specifically exposes upload-from-URL. |
| P0 | **Path traversal** | `migration/MigrationEndpoint` (`{name}` & `{filename}` → `BackupFile.getPath`), `attachment/endpoint/LocalAttachmentUploadHandler`, `attachment/thumbnail/DefaultLocalThumbnailService`, `theme/DefaultViewNameResolver`, `theme/DefaultTemplateNameResolver`, `infra/utils/FileUtils` | Path-var / filename / themeName concatenated into `Paths.get` / `Path.resolve` / `Files.*`. |
| P0 | **Zip Slip / arbitrary write** | `infra/utils/FileUtils` (sole `Zip*` user) — used by theme install, migration restore, plugin install | `ZipEntry.getName()` → `outDir.resolve(entryName)` without `startsWith` check. |
| P1 | **SSTI in themes** | `theme/engine/HaloTemplateEngine`, `theme/HaloViewResolver`, `theme/DefaultViewNameResolver`, `theme/dialect/HaloProcessorDialect`, `notification/DefaultNotificationTemplateRender` | Thymeleaf template names / fragment expressions driven by request; admin can also upload themes. |
| P1 | **Open redirect** | `security/HaloRedirectAuthenticationSuccessHandler`, `RedirectAccessDeniedHandler`, `HaloServerRequestCache`, `InitializeRedirectionWebFilter`, `preauth/PreAuthLoginEndpoint`, `infra/utils/HttpSecurityUtils` | `redirect_uri` / saved-request URL → `setLocation(URI)` / `Location` header. |
| P1 | **Stored XSS via theme rendering** | `console/CommentEndpoint`, `ReplyEndpoint`, `PostEndpoint`; theme dialect | JSoup-cleaner bypasses in user content rendered with `th:utext`. |
| P1 | **YAML deserialization** | `infra/utils/YamlUnstructuredLoader`, `infra/utils/SystemConfigUtils`, plugin/theme manifest loaders | SnakeYAML `new Yaml()` on multipart bytes (theme upload, plugin upload, config import). Check `SafeConstructor` usage. |
| P1 | **IDOR / authz bypass** | `uc/*Endpoint` (regular user acting on attachments/snapshots/preferences keyed by name/id); `console/*Endpoint` operating on other users | Flag handlers where body/path string is dereferenced as resource name without an ownership predicate. |
| P2 | **Lucene injection** | `search/lucene/LuceneSearchEngine` (only `QueryParser` user; takes user keyword) | DoS / wildcard abuse, not RCE — still a real source→sink. |
| P2 | **SQL/R2DBC injection** | No `JdbcTemplate` / `@Query` use observed (Halo uses an in-house extension store on R2DBC). Sweep `DatabaseClient.sql(...)` / `R2dbcEntityTemplate`. |
| P2 | **XXE** | No `DocumentBuilderFactory` / `SAXParserFactory` / `TransformerFactory` use in app+api source — likely only in dependencies. |
| P3 | **Command injection** | No `Runtime.exec` / `ProcessBuilder` use found — effectively N/A. |
| P3 | **Insecure crypto / JWT** | `security/authentication/impl/RsaKeyService`, TOTP — review separately, not a taint target. |

## 4. Data sources

WebFlux `ServerRequest`:
`.pathVariable(...)`, `.queryParam(...)`, `.queryParams()`,
`.headers().firstHeader(...)`, `.bodyToMono(X.class)`, `.bodyToFlux(...)`,
`.multipartData()`, `.formData()`, `.cookies()`.

Plus: DTO `record` fields reached via `bodyToMono`
(`UploadFromUrlRequest`, comment/reply/post DTOs, plugin/theme manifests);
OAuth2/OIDC token claims (semi-trusted); extension custom-resource fields
propagated through `ReactiveExtensionClient`.

## 5. Sinks of interest

- **Filesystem**: `Path#resolve`, `Files.write`, `Files.copy`,
  `Files.newInputStream/OutputStream`, `FileInputStream`/`FileOutputStream`,
  `ZipFile`/`ZipInputStream#getNextEntry`.
- **HTTP egress (SSRF)**: `WebClient.get().uri(...)`, `WebClient.post()…`,
  `HttpClient.execute`, `RestTemplate.*`, `URL#openConnection`,
  `URI.create`.
- **Templating (SSTI / XSS)**: `TemplateEngine.process(...)`,
  `IEngineContext.setVariable`, `ViewResolver.resolveViewName(name, ...)`,
  Thymeleaf `th:utext` / fragment-expression assembly.
- **Redirect**: `ServerHttpResponse.getHeaders().setLocation`,
  `ServerResponse.temporaryRedirect(URI)`, `permanentRedirect(URI)`.
- **Search**: `QueryParser#parse`, `StandardQueryParser#parse`.
- **Deserialization**: `org.yaml.snakeyaml.Yaml#load[All]`,
  `ObjectMapper.readValue` with polymorphic types.
- **R2DBC**: `DatabaseClient.sql(...)`, `Statement#bind`.

## 6. Prioritized rule-creation backlog

Each item = one OpenTaint rule (or rule family).

1. **SSRF — WebClient/RestTemplate URI sinks** with sources =
   `ServerRequest.bodyToMono(X)` URL/URI/String fields, `pathVariable`,
   `queryParam`. Critical case: `UploadFromUrlRequest.url` →
   `AttachmentService` download.
2. **Path traversal — `Path#resolve` / `Files.*` sinks** with sources =
   `pathVariable` + body DTO `String name/filename/path`. Critical case:
   `MigrationEndpoint /backups/{name}/files/{filename}`.
3. **Zip Slip** — `ZipEntry.getName()` → `Path#resolve` → `Files.copy` /
   `Files.write` without `startsWith(targetDir)`. Applies to theme install,
   plugin install, migration restore.
4. **SSTI** — request body/query/extension `String` →
   `TemplateEngine.process(name, ctx)` `name` or context variable rendered
   via `th:utext`. Includes `DefaultViewNameResolver.resolveViewName`.
5. **Open redirect** — request `redirect_uri` / `Referer` / saved-request URL
   → `ServerResponse.temporaryRedirect` / `getHeaders().setLocation`
   without allow-list validation.
6. **YAML deserialization** — multipart bytes → `Yaml#load` /
   `YamlUnstructuredLoader#load`. Focus on theme/plugin upload paths.
7. **Stored XSS via comment / post body** — `CommentRequest.raw` /
   `Reply.content` → persistence → theme rendering with `th:utext`. May
   need a sanitizer model for JSoup-cleaner taint-killing.
8. **Lucene query injection** — request `keyword` → `QueryParser.parse`.
9. **IDOR sweep (structural)** — in `uc/*Endpoint` handler, body/path-var
   string used as Extension `metadata.name` lookup with no subsequent
   ownership check against `SecurityContextHolder`/`username`.
10. **R2DBC string-concat SQL** — `DatabaseClient.sql(...)` argument built
    from request data without `bind(...)`. Sweep — likely few hits.

## 7. Notes for the analyzer

- The Spring auto-discovery **must** enumerate `RouterFunction` lambda /
  method-ref handlers built via `RouterFunctions.route().GET(...) /
  .POST(...)`. If discovery is annotation-only, the whole surface is
  invisible — validate with
  `opentaint-dev debug-run-on-entry-points` against the bean classes in §1
  before any full scan.
- DTOs are mostly `record`s with `@Schema` — confirm the source model treats
  record accessor methods as taint-propagating.
- Thumbnail / attachment paths use `ApplicationContext`-supplied roots; model
  the root as constant, taint only the request-derived segments.
