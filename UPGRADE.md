# Upgrading

## 2.x to 3.0

Version 3.0 keeps the stored files: point it at the same directories and everything is there. The PHP API, the
session and some answers of the SCIM API changed. Nothing below has a compatibility switch.

### In short

1. Require `instacks/useraccess` instead of `voltcms/useraccess`, and replace the namespace `VoltCMS\UserAccess` with
   `InStacks\UserAccess`. See [Package and namespace](#package-and-namespace).
2. Pass the CSRF token to `login()`, `loginWithPasskey()` and `confirmPassword()`, and send it as `X-CSRF-Token` with
   every changing SCIM request that relies on the session. Fetch it anew after signing in and out.
3. Behind a proxy that terminates TLS, call `Utils::setTrustForwardedHeaders(true)`.
4. Call `SessionAuth::renew()` after the signed-in user changed their own password.
5. SCIM clients that use custom attributes need the new [schema identifier](#scim-api).
6. Everybody has to sign in once more after the update.
7. Search your code for the names under [Removed](#removed) and [Changed signatures](#changed-signatures).

### Package and namespace

- The package is `instacks/useraccess`. Remove `voltcms/useraccess`, and its entry under `repositories` in your
  `composer.json` if there is one, then run `composer require instacks/useraccess`.
- The namespace is `InStacks\UserAccess`. The names of the classes are the same.
- The store library is `instacks/filedb` 3 with the namespace `InStacks\FileDB`. Only code that uses it directly is
  affected.

### Before you update

- **Duplicates.** Names and addresses have to be unique now (see [Users and groups](#users-and-groups)). Two
  users who already share a name or an address stay readable and editable, but neither of them can sign in with it.
- **An active administrator.** The rule that one has to remain does not create one.
- **Data directories must be writable** for the locks, the lockout counters and new files: `.lock`,
  `.filedb.lock` and `.throttle` (in the user directory). Leave them out of backups. The old files in the temporary
  directory of the system (`voltcms_useraccess*`) can be deleted; a lockout that is under way starts over.
- **Passkeys** need `web-auth/webauthn-lib` 5.3.18 or later.

### Removed

| Removed | Instead |
|---------|---------|
| `RestApp` | was never functional; use `SCIM` |
| `Utils::setHeader()` | `header()` |
| `SessionAuth::setCsrfTokenHeader()` | `getCsrfToken()`; a request with `X-CSRF-Token: fetch` still gets it as a header |
| `SessionAuth::UA_ATTEMPTS`, also in `getLoginInfo()` | `LoginThrottle` counts |
| `SessionAuth::HTTP_REFERER`, `SessionAuth::SESSION_REFRESH_TIME` | |
| `LoginThrottle::reset()` | `registerSuccess()` |
| Second parameter of `SCIM::getUser()` and `SCIM::getGroup()` | |
| Parameter of `User::toSCIM()` and `Group::toSCIM()` | `getVersion()`, `getModified()` |

### Changed signatures

| Method | Change |
|--------|--------|
| `SessionAuth::login()`, `loginWithPasskey()`, `confirmPassword()` | `$csrfToken` is required; a missing or wrong one is a 403 and has no other effect |
| `SessionAuth::getInstance()` | typed parameters; `$refreshTime` defaults to 0; new last parameter `$throttle` |
| `SessionAuth::isMemberOfGroup()`, `enforceMemberOfGroup()` | take a `string` |
| `HeaderAuth::checkBasicAuthentication()` | `$throttle` is required, use `$sessionAuth->getThrottle()`; new parameter `$auditLog` |
| `LoginThrottle::__construct()` | `$directory` is required |
| `LoginThrottle::key()` | new parameter `$user`; pass the user once it is known |
| `Utils::protectPage()` | new fourth parameter `$loggedInNotMemberOfGroup`, before the redirects |
| `Utils`, all methods | typed parameters |
| `*ProviderInterface` | `delete()` and `deleteAll()` return `void`, `getInstance()` returns `self` |

A user provider of your own has no directory for the lockout, so pass a `LoginThrottle` to
`SessionAuth::getInstance()`.

### Sessions

- A session is bound to the user id and the password. It ends when the user changes the password, is deactivated or
  deleted, and survives a new user name. Sessions of version 2 are not recognized.
- By default each request reads the user again. Pass a `$refreshTime` in seconds for the old behavior (it was 60).
- Session id and CSRF token change on sign-in and on sign-out.
- A user name may contain an `@`. An identifier with one is looked up as a user name first, then as an address.
- `isMemberOfGroup()` works for group names in any script.

### Transport and lockout

- `X-Forwarded-Proto` and `X-Forwarded-SSL` are ignored unless `Utils::setTrustForwardedHeaders(true)` was called, and
  port 443 alone no longer counts as HTTPS. Without the call, `setHttpsPolicy(true)` refuses every request that
  arrives through a TLS proxy.
- The lockout counts by account: user name and e-mail address share a counter, as do session and HTTP Basic. HTTP Basic
  follows the `$maxLoginAttempts` given to `SessionAuth::getInstance()`.
- HTTP Basic refuses inactive users.
- `Utils::protectPage()` honors "not a member of the group", answers a signed-in visitor without access with a 403
  instead of a 401, and passes the requested path on as one encoded `ref` parameter.

### Users and groups

- Lookups (`find()`, `exists()`, `read()`) compare the whole value. `*` is no wildcard, and an id has to be a UUID.
- User names consist of 1 to 254 characters out of `A-Z a-z 0-9 _ - . + @` (before: only the first character was checked).
  A stored name with others still works for signing in, but has to be changed with the next `PUT` of the user.
- `create()` and `update()` refuse a user name or an e-mail address somebody else has as either of the two, and a
  group name that is taken; `create()` also a user without a name.
- `update()` returns the entity as read back from the store.
- `Administrators` cannot be renamed or deleted (`EXCEPTION_BUILTIN_GROUP`). Its last active member cannot be removed,
  deactivated or deleted (`EXCEPTION_LAST_ADMIN`).
- `UserProvider::delete()` leaves the groups alone when no `GroupProvider` was set up.
- An unreadable file is skipped and logged. Until it is repaired or removed, new names are refused with
  `EXCEPTION_STORE_DAMAGED`.
- `setAttributes()` only takes a stored document, not `password`, `name` or `emails`. `fromSCIM()` only takes the
  attributes of a SCIM request, with their exact types, and neither `_id` nor `passwordHash`.
- New exception codes: `EXCEPTION_BUILTIN_GROUP`, `EXCEPTION_LAST_ADMIN`, `EXCEPTION_STORE_DAMAGED`,
  `EXCEPTION_INVALID_TYPE`.

### SCIM API

- **Handlers do not exit.** Called directly, a `SCIM` handler throws a `SCIMException` for a refusal. `runRouter()` answers
  it and returns, so code after it runs.
- **Error bodies** carry `status` as a string (RFC 7644 §3.12). Wrong types and malformed bodies are a 400, a duplicate is a
  409, the last administrator a 409, the built-in group a 403. A fault that is not the client's is a 500.
- **CSRF.** A `POST`, `PUT`, `PATCH` or `DELETE` authorized by the session needs the `X-CSRF-Token` header, otherwise 403.
- **Custom attributes.** `User::CUSTOM_SCHEMA` is `urn:ietf:params:scim:schemas:extension:useraccess:3.0:User` instead of
  `urn:ietf:params:scim:schemas:extension:voltcms:2.0:User`: in requests, in responses, in the paths of a `PATCH` and under
  `/scim/Schemas`. A request with the old identifier is a 400. Stored attributes are not affected.
- **Schemas.** Only the core schemas, `User::CUSTOM_SCHEMA` and the enterprise extension may be declared.
- **Filters.** Only `id`, `userName`, `displayName`, `name.familyName`, `name.givenName`, `emails`, `emails.value` and
  `active` for users, `id` and `displayName` for groups. A filtered list has at most 200 entries per page.
- **Entities.** `emails` is left out when there is no address, and `primary` is a boolean. `meta.version` and the `ETag` header are
  a weak entity tag (`W/"…"`).
- **Conditional requests.** `If-Match` leads to a 412 and `If-None-Match` to a 304.
- **PATCH.** `members[value eq "…"]` removes one member; any other filter is a 400 instead of being ignored. An operation without a
  path takes an object of attributes, for `add` as well. The body is checked before the id.

### Audit log

- Entries for sign-ins are new: `auth.login` and `auth.confirm`, with `outcome` `failure` and a `reason` when refused.
  `SCIM` records refused HTTP Basic and Bearer credentials, `SessionAuth::setAuditLog()` everything about the session.
- `actor` is `unknown` when the attempt named nobody.
