# CLAUDE.md

**inStacks UserAccess** — a dependency-light PHP 8 library for user/group management over a flat-file JSON store (`instacks/filedb`),
exposed as a **SCIM 2.0** REST API (RFC 7643/7644) with session (password or passkey), HTTP-Basic and Bearer auth. Composer
package, PSR-4 `InStacks\UserAccess\` → `src/`; embedded in a host app, not run standalone. `src/` holds the entities (`User`,
`Group`, `Passkey`), their providers, `SCIM` (router + handlers, the main entry point), the auth classes (`SessionAuth`, `HeaderAuth`,
`BearerAuth`, `PasskeyAuth`), `DocumentStore`/`StoredDocument`, `SCIMException`, `LoginThrottle`, `Lock`, `AuditLog`, `Sanitizer` and
`Utils`; `demo/api` wires them together, `demo/ui` is a Bootstrap 5 admin UI. Passkeys rely on `web-auth/webauthn-lib` (the standalone library of
webauthn-framework, ~30 packages with Symfony's serializer stack), which is therefore **optional**: `suggest` + `require-dev`,
with a `conflict` pinning an installed copy to ^5.3.18 (earlier releases carry security advisories). Open work: **TODO.md**;
breaking changes per major version: **UPGRADE.md**.

## Build & test

PHP >=8.4 (PHPUnit 13 and the locked Symfony 8 components need >=8.4.1), Composer 2. Run all three before finishing; CI
adds `php -l` over `src/` and `demo/`.

```bash
composer install && composer test   # phpunit
composer phpstan                    # level max over src/, no baseline, no ignores
composer phpcs                      # coding standard (composer phpcbf autofixes)
```

## Architecture

- **Entities vs providers.** Entities are plain objects with `get*/set*`, validation *in the setters*, and SCIM (de)serialization
  (`toSCIM`/`fromSCIM`/`get|setAttributes`). Providers are singletons over a `FileDB` rooted at `$config['directory']`, exposing
  `exists/read/create/readAll/find/update/delete/deleteAll`. Depend on the interface, not the concrete class.
- **Persistence.** One JSON document per entity; UUID ids (routes match a strict UUID regex), lowercased and trimmed before lookup.
  `_id`/`_created`/`_modified` are FileDB metadata — the *array keys* in `get|setAttributes()` are the on-disk contract, so don't
  rename them. `setAttributes()` takes a stored document (through `StoredDocument`, which types each attribute), `fromSCIM()` a
  parsed request; neither accepts the other's shape.
- **`DocumentStore` is the only user of FileDB.** FileDB replaces a file in one step. The store reads the files one by one, because
  damage may show only once the entity is restored, and skips and logs a damaged one. `isDamaged()` tells whether one was skipped:
  a provider must then refuse to hand out a unique name (`EXCEPTION_STORE_DAMAGED`), because that file may hold it.
- **Read, change and write in one lock.** Every mutating provider method runs inside `Lock::exclusive()`, a reentrant `flock` mutex
  over a `.lock` file in every data directory (FileDB's own `.filedb.lock` covers a single write only); reads are unlocked. A caller
  that reads first takes the lock around both, as `SCIM::changeUser()` does. Uniqueness and the last-administrator rule are checked
  inside it, in the providers. Rely on reentrancy for cross-provider sequences — `UserProvider::delete` also strips the user from
  every group and deletes their passkeys (only when `GroupProvider::hasInstance()`/`PasskeyProvider::hasInstance()`, so it never
  creates a store the host did not configure).
- **Custom user attributes.** An open `customAttributes` map beside the fixed fields; names must match
  `Sanitizer::REGEX_ATTRIBUTE_NAME`, fit `ATTRIBUTE_NAME_MAX_LENGTH` and avoid `User::RESERVED_ATTRIBUTE_NAMES` (else a custom
  `passwordHash` rides into `setAttributes()`). Values are a scalar, `null` or a flat list, looked up case-insensitively, carried
  over SCIM in the `User::CUSTOM_SCHEMA` extension object, and not filterable.
- **SCIM layer.** `bramus/router` maps the user, group, discovery and `/scim/Me` routes to handlers. A refusal is a `SCIMException`
  thrown by `throwError()`; `runRouter()` alone turns it into a response. Validation of the body lives in `parseUserPayload`,
  `parseGroupPayload` and `parsePatchPayload`: known members and schemas only. Pagination and a single `attribute eq "value"`
  filter over `USER_FILTERS`/`GROUP_FILTERS` work; sort and bulk do not. `emitEntity()` sends the `ETag`, `assertUnchanged()`
  honors `If-Match` and has to run under the lock of the write.
- **Auth.** `enforceAuthentication` is the third constructor arg, **default true** — needs an admin session user, admin Basic
  credentials, or a Bearer token (`setBearerTokens()`, SHA-256 hashed, `hash_equals`, deliberately unthrottled). Admin = membership
  in `Administrators`, auto-created by `GroupProvider`; it can be neither renamed nor deleted (403), nor lose its last active member
  (409). Lockout is `LoginThrottle`, keyed by user id (the typed identifier if nobody has it) + `REMOTE_ADDR`, stored in
  `<users>/.throttle` and shared by session and Basic. Unknown and inactive accounts cost one password hash like any other
  (`User::verifyPasswordOfNobody()`). HTTPS enforcement (`setHttpsPolicy()`) and audit logging (`setAuditLogDirectory()`,
  `SessionAuth::setAuditLog()`) are opt-in — add a `writeAudit()` call to any new mutation and `recordSignIn()` to any new way to
  sign in, without what was typed.
- **Sessions** hold the user *id* and a fingerprint of the password hash; every request re-reads the user (`$refreshTime` relaxes
  that) and ends the session if the user is gone, inactive or has another password. Code that changes the signed-in user's own
  password calls `SessionAuth::renew()`. Session id and CSRF token change on sign-in and sign-out (`changeUser()`). Everything that
  acts on the session needs the CSRF token: an argument of `login()`, `loginWithPasskey()` and `confirmPassword()`, the
  `X-CSRF-Token` header for SCIM. Basic and Bearer do not.
- **Passkeys.** `PasskeyAuth` wraps webauthn-lib's ceremonies; `SessionAuth::loginWithPasskey()` turns a verified assertion
  into the same session a password login opens (deliberately unthrottled, like Bearer). The relying-party id and allowed
  origins are constructor config and must never come from the `Host` header. Challenges are single-use, kept in
  `$_SESSION[PasskeyAuth::SESSION_KEY]` (one slot per ceremony type) and taken out *before* verification. Sign-in is
  username-less (no `allowCredentials`), so registration requires a resident key; user verification is required in both
  ceremonies. Every verification failure surfaces as `EXCEPTION_PASSKEY_VERIFICATION_FAILED` with the real reason in
  `error_log`. `Passkey` stores binary values as canonical unpadded base64url (`Utils::base64UrlEncode/Decode`) and converts
  to webauthn-lib's `CredentialRecord` only at the ceremony boundary, so the on-disk keys stay independent of the library.
  `getRegistrationOptions()` requires a recent authentication (`SessionAuth::isRecentlyAuthenticated()`, stamped in
  `UA_AUTHENTICATED` by password/passkey sign-in and `confirmPassword()`, cleared on logout, never renewed by the session
  refresh); the window is configurable but the check cannot be disabled. `deletePasskey($owner, $id, $actor)` serves both
  self-service and administrators; authorizing the actor is the caller's job (the demo's `/admin/users/{id}/passkeys` routes
  check `isAdmin()`). Nothing passkey-related is exposed over SCIM. Because webauthn-lib is
  optional, only `PasskeyAuth` (and the `Passkey` record converters it calls) may touch `Webauthn\`/Symfony classes; everything
  else, `Passkey`/`PasskeyProvider` included, must load and run without them. `PasskeyAuth::isAvailable()` reports whether the
  package is installed and the constructor throws when it isn't; the demo checks the former and goes password-only. The
  demo builds `PasskeyAuth` lazily (`passkeyAuth()`), since constructing it loads the serializer stack — keep it off
  routes that don't need it.

## Coding standards

Plain, framework-light PHP targeting the 8.4 floor. No `declare(strict_types=1)` anywhere — that change must be tree-wide or not at
all. Entities keep explicit getters/setters; constructor property promotion and `readonly` are not used for them.

**Syntax, naming, types.** Declare visibility on every constant. No leading `\` in `use` statements — `src/` is clean, but older
files in `tests/` and `demo/` still carry them. Don't fully-qualify global function calls. Strict `===`/`!==`.
`elseif`, not `else if`. Opening brace on its own line for functions; empty singleton bodies stay `{}` on the following line. No
blank line after a class's opening brace. Single quotes unless interpolating or the string embeds a `'`. camelCase for variables and
parameters; a leading underscore means "FileDB metadata" (`$_id`/`$_created`/`$_modified`) and nothing else. Return booleans
directly. Declare return, parameter and property types on everything — the tree is fully typed. Use `mixed` for polymorphic SCIM
values, and lowercase type names. Data from outside gets its type where it comes in: `Sanitizer::require*()` for request values,
`Utils::getServerVariable()` for `$_SERVER`, `StoredDocument` for files. Never satisfy PHPStan with an ignore.

**Errors — two layers, don't mix them.** Domain code throws `\Exception` with a stable `EXCEPTION_*` string as the message; `SCIM`
converts it to a SCIM error body. A provider never emits HTTP; a handler never lets an `EXCEPTION_*` code reach the client. Every new
`EXCEPTION_*` needs an arm in both `messageForException()` and `statusForException()`: what is not listed there is a fault of the
server and answered with a 500. Run entity + provider calls in a handler through `convertExceptions()`, and check a target exists
before `read()`ing it. Emit all SCIM bodies through `emitScim()`.

**Comments.** `//` above the declaration, explaining *why*. Docblocks only carry what PHP's own types cannot express (array shapes,
element types, templates), between the comment and the declaration, without prose. Never commit commented-out code.

**Tests.** One `testXxx` method per behavior, named for the behavior. `assertSame` for scalars, expected value first. Pick the kind
by target: persistence/membership → integration test against real FileDB in `tests/data/*`, opening *and* closing with
`deleteAll()`; SCIM handler behavior → mocked providers plus output assertions, never a real provider, except where the point is
what ends up in the store (locking, PATCH, versions). `PasskeyAuthTest` plays the
authenticator itself (OpenSSL P-256 keys, hand-encoded CBOR) so every ceremony runs through webauthn-lib's real verification —
extend it rather than mocking the library. Restore `$_SERVER`/`$_SESSION` in `tearDown()` (and reset the `SessionAuth`
singleton if the test built one), and use a `REMOTE_ADDR` of its own where sign-ins fail, as the lockout is stored. Tests stay in
the global namespace.

**Demo JS** (`demo/ui/js/useraccess.js`; `color-modes.js` is vendored from the Bootstrap docs — don't restyle it or take style cues
from it). Real class methods, not fields assigned function expressions. `async`/`await` with `try`/`catch`, not `.then()` chains —
`login()` shows the shape. simple-datatables renders cells as HTML unless told otherwise: spread `UserAccess.TABLE_OPTIONS` into every
table, and never insert user input as markup (`DemoTest` checks both). `const`/`let`, never `var`, and never redeclare a name with a new type. `===`/`!==`. No `? true : false`.
Use the cached element fields the class already defines. The file predates the standards and breaks every one of those lines:
rewrite target, not a model.

**Layout, and what tooling enforces.** One class per file, filename identical to the class, PSR-4 under `src/`; tests are
`tests/<Class>Test.php`. `demo/` is example code — `php -l` only, and its hardcoded seed password must never be copied into library
code. `phpcs.xml.dist` covers `src/` **and** `tests/`: no tabs, LF endings, no BOM, no trailing whitespace on non-blank lines, file
ends in a newline, long-form open tags, lowercase keywords, lowercase `true`/`false`/`null`, and short array syntax — so none of
those are restated above. It stays narrow on purpose: the no-leading-`\` import rule and the class-brace rule are also
`phpcbf`-fixable, but enforcing them would reformat `tests/` wholesale, so they remain review-time guidance. Gaps: **4-space indent
is convention, not enforced** (only tabs are rejected); **`demo/` is outside phpcs and phpstan**; and **there is no ESLint or
Prettier**, so nothing checks `demo/ui/js/` — which is why both JS files lack a final newline.

## Gotchas

- **Provider lookups ignore case** and surrounding whitespace, which is wrong for base64url credential ids: `PasskeyProvider::find()`
  asks `DocumentStore::find()` for a case-sensitive comparison.
- Ids that arrive from a client become FileDB file names: check them against `Sanitizer::REGEX_UUID` (the SCIM routes do it in
  their regex, `PasskeyAuth::deletePasskey()` does it explicitly) before they reach a provider.
- `passwordHash` is stored by `getAttributes()` but stripped from `toSCIM()` — don't leak it in new responses. Passwords are 8–72
  bytes without NUL (`User::validatePassword`; 72 is bcrypt's byte limit); `setPasswordHash` is exempt.
- **`active` on write:** an omitted `active` stays unset, so create uses the entity default (`true`) and a `PUT` preserves the
  current value. Don't reintroduce a blanket `active=false`.
- Location URLs derive from `$_SERVER`, so `toSCIM()` output is request-dependent — expect empties in unit contexts.
  `Utils::isHttps()` honors `X-Forwarded-Proto`/`X-Forwarded-SSL` only after `Utils::setTrustForwardedHeaders(true)`, which a host
  behind a TLS-terminating proxy calls to keep those URLs and the secure cookie flag right.
- **Deployment:** keep the data directory outside the web root. Providers call `Utils::protectDirectory()` (deny-all `.htaccess` +
  empty `index.html`) as best-effort defense in depth; nginx ignores it, so add `location ~ /data/ { deny all; return 404; }`. Data
  dirs are gitignored — never commit generated data or `vendor/`.
- **Dist archives ship runtime code only.** `.gitattributes` export-ignores everything but `src/`, `composer.json`, `README.md`
  and `LICENSE.md`, so `demo/` (and its seed password) never lands in a consumer's `vendor/`. A new root file or directory that
  is not runtime code needs an `export-ignore` line there; check with `git archive HEAD | tar -t`.
- **`composer.json` has an explicit `version`** (and `package.json` the same one). Bump it (and refresh the lock's content-hash with
  `composer update --lock`) in the commit that precedes each tag; a mismatch with the tag makes Composer ignore that tag.
