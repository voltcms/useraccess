<?php

namespace InStacks\UserAccess;

use Bramus\Router\Router;
use Exception;
use Throwable;

class SCIM
{
    public const MAX_FILTER_RESULTS = 200;
    // What a list may be filtered by: the SCIM attribute name in lower case and
    // the attribute the provider stores it under. Anything not listed is
    // refused, so a filter cannot be used to probe managed fields.
    private const USER_FILTERS = [
        'id' => 'id',
        'username' => 'userName',
        'displayname' => 'displayName',
        'name.familyname' => 'familyName',
        'name.givenname' => 'givenName',
        'emails' => 'email',
        'emails.value' => 'email',
        'email' => 'email',
        'active' => 'active',
    ];
    // User attributes of RFC 7643 §4.1 by type. Most are accepted but not
    // stored; User::fromSCIM() decides which are.
    private const USER_STRINGS = [
        'externalId', 'displayName', 'nickName', 'profileUrl', 'title', 'userType',
        'preferredLanguage', 'locale', 'timezone', 'password',
    ];
    private const USER_LISTS = [
        'emails', 'phoneNumbers', 'ims', 'photos', 'addresses', 'groups', 'entitlements',
        'roles', 'x509Certificates',
    ];
    private const GROUP_FILTERS = ['id' => 'id', 'displayname' => 'displayName'];

    private UserProviderInterface $userProvider;
    private GroupProviderInterface $groupProvider;
    private SessionAuth $sessionAuth;
    private BearerAuth $bearerAuth;
    private Router $router;
    private bool $enforceAuthentication;
    private ?User $loggedInUser = null;
    private bool $requireHttps = false;
    private int $hstsMaxAge = 0;
    private bool $hstsIncludeSubDomains = true;
    private AuditLog $auditLog;
    private string $auditActor = 'anonymous';
    private string $auditActorType = 'none';

    // $enforceAuthentication defaults to TRUE (secure by default): unless a
    // caller explicitly opts out, the router requires a logged-in admin
    // session or valid HTTP Basic admin credentials for every request.
    public function __construct(UserProviderInterface $userProvider, GroupProviderInterface $groupProvider, bool $enforceAuthentication = true)
    {
        $this->userProvider = $userProvider;
        $this->groupProvider = $groupProvider;
        $this->sessionAuth = SessionAuth::getInstance($this->userProvider, $this->groupProvider);
        $this->bearerAuth = new BearerAuth();
        $this->auditLog = new AuditLog();
        $this->router = new Router();
        $this->enforceAuthentication = $enforceAuthentication;
    }

    // Enables audit logging of administrative actions (create/update/patch/
    // delete of users and groups) and of failed HTTP Basic and Bearer sign-ins to
    // an append-only JSON-Lines file in $directory. Off by default. The directory
    // holds usernames and actor IPs, so keep it outside the web root.
    public function setAuditLogDirectory(string $directory): void
    {
        $this->auditLog = new AuditLog($directory);
    }

    // Injects a preconfigured AuditLog (custom sink or tests).
    public function setAuditLog(AuditLog $auditLog): void
    {
        $this->auditLog = $auditLog;
    }

    // Configures OAuth 2.0 Bearer-token authentication. A request that presents
    // any of these tokens as `Authorization: Bearer <token>` is authorized as
    // the provisioning service (admin), which is how IdPs such as Okta and
    // Entra/Azure AD provision over SCIM. Tokens are held only as hashes. This
    // is opt-in and additive: session and HTTP Basic auth keep working.
    /** @param array<string> $tokens */
    public function setBearerTokens(array $tokens): void
    {
        $this->bearerAuth->setTokens($tokens);
    }

    // Enables HTTPS enforcement for the router. When on, plaintext HTTP requests
    // are refused (so Basic-auth credentials and session cookies can never travel
    // in the clear) and, over HTTPS, an HSTS header is sent. Off by default
    // because TLS topology is deployment-specific (proxies, localhost, internal
    // networks) and the local demo runs over http; production should call this.
    public function setHttpsPolicy(bool $requireHttps = true, int $hstsMaxAge = 31536000, bool $hstsIncludeSubDomains = true): void
    {
        $this->requireHttps = $requireHttps;
        $this->hstsMaxAge = max(0, $hstsMaxAge);
        $this->hstsIncludeSubDomains = $hstsIncludeSubDomains;
    }

    // Answers the current request. Every refusal arrives here as a
    // SCIMException; anything else is a fault of ours, whose detail goes to the
    // log and never to the client.
    public function runRouter(): void
    {
        $this->installErrorHandling();
        $bufferLevel = ob_get_level();
        try {
            $this->enforceTransportSecurity();
            $this->authorize();
            $this->registerRoutes();
            $this->router->run();
        } catch (SCIMException $e) {
            $this->emitError($e->getStatus(), $e->getMessage(), $bufferLevel);
        } catch (Throwable $e) {
            error_log('SCIM uncaught exception: ' . $e);
            $this->emitError(500, 'An internal server error occurred.', $bufferLevel);
        }
    }

    // Requires an administrator (session or HTTP Basic) or a valid Bearer
    // token, unless the host switched enforcement off.
    private function authorize(): void
    {
        if (!$this->enforceAuthentication) {
            return;
        }
        $this->loggedInUser = $this->sessionAuth->getLoggedInUser();
        $method = 'session';
        if (!$this->loggedInUser) {
            $this->loggedInUser = HeaderAuth::checkBasicAuthentication($this->userProvider, $this->sessionAuth->getThrottle(), $this->auditLog);
            $method = 'basic';
        }
        if ($this->loggedInUser) {
            // Session or HTTP Basic identified a user: require admin rights.
            if (!$this->loggedInUser->isAdmin()) {
                $this->throwError(403, 'Forbidden');
            }
            // A browser attaches the session cookie by itself, also to a request
            // another site makes, so a change needs the token only our own page
            // knows. Basic and Bearer credentials are put there by the client.
            if ($method === 'session' && !in_array(Utils::getServerVariable('REQUEST_METHOD'), ['GET', 'HEAD', 'OPTIONS'], true)
                && !$this->sessionAuth->isValidCsrfToken(Utils::getServerVariable(SessionAuth::HTTP_X_CSRF_TOKEN))) {
                $this->throwError(403, 'The X-CSRF-Token header is missing or does not match the session.');
            }
            $this->auditActor = $this->loggedInUser->getUserName();
            $this->auditActorType = $method;
        } elseif ($this->bearerAuth->authenticate()) {
            // A valid Bearer token authorizes the request as the
            // provisioning service (admin) without a per-user lookup.
            $this->auditActor = 'bearer-token';
            $this->auditActorType = 'bearer';
        } else {
            if (BearerAuth::extractToken() !== null) {
                $this->auditLog->recordSignIn('bearer', null, 'credentials');
            }
            $this->throwError(401, 'Unauthorized');
        }
    }

    private function registerRoutes(): void
    {
        $this->router->set404(function () {
            $this->throwError(404, 'Not Found');
        });

        // Users
        $this->router->get('/scim/users', function () {
            $this->listUsers($_GET);
        });
        $this->router->post('/scim/users', function () {
            $this->createUser($this->requestBody());
        });
        $this->router->get('/scim/users/([a-f0-9]{8}\-[a-f0-9]{4}\-[a-f0-9]{4}\-[a-f0-9]{4}\-[a-f0-9]{12})', function (string $id) {
            $this->getUser($id);
        });
        $this->router->put('/scim/users/([a-f0-9]{8}\-[a-f0-9]{4}\-[a-f0-9]{4}\-[a-f0-9]{4}\-[a-f0-9]{12})', function (string $id) {
            $this->putUser($this->requestBody(), $id);
        });
        $this->router->patch('/scim/users/([a-f0-9]{8}\-[a-f0-9]{4}\-[a-f0-9]{4}\-[a-f0-9]{4}\-[a-f0-9]{12})', function (string $id) {
            $this->patchUser($this->requestBody(), $id);
        });
        $this->router->delete('/scim/users/([a-f0-9]{8}\-[a-f0-9]{4}\-[a-f0-9]{4}\-[a-f0-9]{4}\-[a-f0-9]{12})', function (string $id) {
            $this->deleteUser($id);
        });

        // Groups
        $this->router->get('/scim/groups', function () {
            $this->listGroups($_GET);
        });
        $this->router->post('/scim/groups', function () {
            $this->createGroup($this->requestBody());
        });
        $this->router->get('/scim/groups/([a-f0-9]{8}\-[a-f0-9]{4}\-[a-f0-9]{4}\-[a-f0-9]{4}\-[a-f0-9]{12})', function (string $id) {
            $this->getGroup($id);
        });
        $this->router->put('/scim/groups/([a-f0-9]{8}\-[a-f0-9]{4}\-[a-f0-9]{4}\-[a-f0-9]{4}\-[a-f0-9]{12})', function (string $id) {
            $this->putGroup($this->requestBody(), $id);
        });
        $this->router->patch('/scim/groups/([a-f0-9]{8}\-[a-f0-9]{4}\-[a-f0-9]{4}\-[a-f0-9]{4}\-[a-f0-9]{12})', function (string $id) {
            $this->patchGroup($this->requestBody(), $id);
        });
        $this->router->delete('/scim/groups/([a-f0-9]{8}\-[a-f0-9]{4}\-[a-f0-9]{4}\-[a-f0-9]{4}\-[a-f0-9]{12})', function (string $id) {
            $this->deleteGroup($id);
        });

        // Discovery / meta (RFC 7644 §4). Both the plural (legacy) and singular
        // (RFC) ServiceProviderConfig paths are served.
        $this->router->get('/scim/ServiceProviderConfigs', function () {
            $this->showServiceProviderConfig();
        });
        $this->router->get('/scim/ServiceProviderConfig', function () {
            $this->showServiceProviderConfig();
        });
        $this->router->get('/scim/ResourceTypes', function () {
            $this->showResourceTypes(null);
        });
        $this->router->get('/scim/ResourceTypes/([A-Za-z]+)', function (string $id) {
            $this->showResourceTypes($id);
        });
        $this->router->get('/scim/Schemas', function () {
            $this->showSchemas(null);
        });
        $this->router->get('/scim/Schemas/(.+)', function (string $id) {
            $this->showSchemas($id);
        });

        // The resource representing the authenticated subject (RFC 7644 §3.11).
        $this->router->get('/scim/Me', function () {
            $this->showMe();
        });

        // Bulk and sort remain unsupported (advertised as such in
        // ServiceProviderConfig); filtering supports a single `attribute eq
        // "value"` expression.
    }

    private function requestBody(): string
    {
        return (string) file_get_contents('php://input');
    }

    public function createUser(string $requestBody): void
    {
        $attributes = $this->parseUserPayload(json_decode($requestBody, true));
        $user = new User();
        // fromSCIM runs the entity setters, which validate (email format,
        // username charset, password policy) and throw EXCEPTION_* codes, so it
        // belongs inside the conversion as much as the provider call does.
        $user = $this->convertExceptions('user.create', function () use ($user, $attributes): User {
            $user->fromSCIM($attributes);
            return $this->userProvider->create($user);
        });
        $this->writeAudit('user.create', 'User', $user->getId(), $user->getUserName());
        $this->emitEntity($user, 201);
    }

    public function getUser(string $userID): void
    {
        $this->emitRequested($this->requireUser($userID));
    }

    /** @param array<mixed> $options */
    public function listUsers(array $options): void
    {
        $users = $this->findByFilter($this->userProvider, self::USER_FILTERS, $options);
        $payload = $this->buildListResponse($users, $options);
        $this->emitScim($payload);
    }

    public function putUser(string $requestBody, string $userID): void
    {
        $attributes = $this->parseUserPayload(json_decode($requestBody, true));
        $this->changeUser('user.update', $userID, function (User $user) use ($attributes): void {
            $user->fromSCIM($attributes);
        });
    }

    public function patchUser(string $requestBody, string $userID): void
    {
        $operations = $this->parsePatchPayload(json_decode($requestBody, true));
        $this->changeUser('user.patch', $userID, function (User $user) use ($operations): void {
            foreach ($operations as ['op' => $op, 'path' => $path, 'value' => $value]) {
                switch ($op) {
                    case 'add':
                    case 'replace':
                        $this->applyUserAddReplace($user, $op, $path, $value);
                        break;
                    case 'remove':
                        $this->applyUserRemove($user, $path);
                        break;
                    default:
                        $this->throwError(400, "Unsupported PATCH operation '" . htmlentities($op, ENT_QUOTES) . "'.");
                }
            }
        });
    }

    // Reads the user, lets $change alter it and writes it back, all under one
    // lock: a change another request makes in between would otherwise be lost.
    /** @param callable(User): void $change */
    private function changeUser(string $action, string $userID, callable $change): void
    {
        $user = $this->convertExceptions($action, fn(): User => Lock::exclusive(function () use ($userID, $change): User {
            $user = $this->requireUser($userID);
            $this->assertUnchanged($user);
            $change($user);
            return $this->userProvider->update($user);
        }));
        // Another password ends the user's sessions, except for the one the
        // change came from.
        if ($user->getId() === $this->sessionAuth->getLoggedInUser()?->getId()) {
            $this->sessionAuth->renew();
        }
        $this->writeAudit($action, 'User', $user->getId(), $user->getUserName());
        $this->emitEntity($user);
    }

    // Checks that the user exists before reading it, so that an unknown id is a
    // 404 with a message of its own.
    private function requireUser(string $userID): User
    {
        if (!$this->userProvider->exists('id', $userID)) {
            $this->throwError(404, 'Selected user does not exist.');
        }
        return $this->userProvider->read('id', $userID);
    }

    public function deleteUser(string $userID): void
    {
        $user = $this->convertExceptions('user.delete', fn(): User => Lock::exclusive(function () use ($userID): User {
            $user = $this->requireUser($userID);
            $this->assertUnchanged($user);
            $this->userProvider->delete($userID);
            return $user;
        }));
        $this->writeAudit('user.delete', 'User', $userID, $user->getUserName());
        header('Content-Type: application/scim+json', true, 204);
    }

    // Checks the shape of a POST or PUT body and returns what fromSCIM() may
    // see of it. An attribute sent as null counts as left out (RFC 7643 §2.5).
    /** @return array<string, mixed> */
    private function parseUserPayload(mixed $payload): array
    {
        $payload = $this->requireObject($payload);
        foreach ($this->requireSchema($payload, User::SCHEMA) as $schema) {
            if ($schema === User::SCHEMA) {
                continue;
            }
            // Only extensions this library knows. A declared schema also names a
            // member of the body, so accepting any string here would let a
            // client declare its way to an arbitrary attribute.
            if (!in_array($schema, [User::CUSTOM_SCHEMA, User::ENTERPRISE_SCHEMA], true)) {
                $this->throwError(400, 'The request declares a schema that is not supported.');
            }
            // An empty object is a body — it is how a client clears an extension
            // (e.g. dropping every custom attribute on a PUT). Only a missing,
            // null or empty-string body is malformed.
            if (($payload[$schema] ?? '') === '') {
                $this->throwError(400, "The schema '" . $schema . "' was defined in the request, but it did not have a body set.");
            }
        }
        foreach (array_keys($payload) as $name) {
            if (!in_array($name, ['schemas', 'id', 'meta', 'userName', 'name', 'active', User::CUSTOM_SCHEMA, User::ENTERPRISE_SCHEMA, ...self::USER_STRINGS, ...self::USER_LISTS], true)) {
                $this->throwError(400, "The '" . htmlentities((string) $name, ENT_QUOTES) . "' field must not be present in the request.");
            }
        }
        $payload = array_filter($payload, fn(mixed $value): bool => $value !== null);
        if (($payload['userName'] ?? '') === '') {
            $this->throwError(400, "The 'userName' field was not present in the request.");
        }
        foreach (['userName', ...self::USER_STRINGS] as $name) {
            if (array_key_exists($name, $payload) && !is_string($payload[$name])) {
                $this->throwError(400, "The '" . $name . "' field sent in the request must be a string.");
            }
        }
        // Some clients send "" for a complex attribute they have nothing for.
        foreach (['name', 'active', ...self::USER_LISTS] as $name) {
            if (($payload[$name] ?? null) === '') {
                unset($payload[$name]);
            }
        }
        if (array_key_exists('name', $payload)) {
            $payload['name'] = $this->parseName($payload['name']);
        }
        // Do NOT force a value when 'active' was left out: on create the entity
        // defaults to active=true, and a PUT keeps the current value.
        if (array_key_exists('active', $payload) && !in_array($payload['active'], [true, false, 0, 1], true)) {
            $this->throwError(400, "The 'active' field was sent incorrectly in the request.");
        }
        foreach (self::USER_LISTS as $name) {
            $list = $payload[$name] ?? [];
            if (!is_array($list) || !array_is_list($list)) {
                $this->throwError(400, "The '" . $name . "' field was sent incorrectly in the request.");
            }
            foreach ($list as $entry) {
                if (!is_array($entry)) {
                    $this->throwError(400, "The '" . $name . "' field was sent incorrectly in the request.");
                }
                if ($name === 'emails' && !is_string($entry['value'] ?? null)) {
                    $this->throwError(400, "Every entry of the 'emails' field needs a 'value' that is a string.");
                }
            }
        }
        // Host-defined attributes travel in the CUSTOM_SCHEMA extension object.
        // It is accepted whether or not the client also declared the URN in
        // 'schemas' — the entity validates the individual names and values.
        $extension = $payload[User::CUSTOM_SCHEMA] ?? [];
        if (!is_array($extension) || (count($extension) > 0 && array_is_list($extension))) {
            $this->throwError(400, "The '" . User::CUSTOM_SCHEMA . "' extension must be an object of attribute name/value pairs.");
        }
        return $payload;
    }

    /** @return array<string, string> */
    private function parseName(mixed $name): array
    {
        if (!is_array($name)) {
            $this->throwError(400, "The 'name' field was sent incorrectly in the request.");
        }
        $parts = [];
        foreach ($name as $key => $value) {
            if ($value === null) {
                continue;
            }
            if (!in_array($key, ['formatted', 'familyName', 'givenName', 'middleName', 'honorificPrefix', 'honorificSuffix'], true)) {
                $this->throwError(400, "An unexpected field, '" . htmlentities((string) $key, ENT_QUOTES) . "', was found under the 'name' field in the request.");
            }
            if (!is_string($value)) {
                $this->throwError(400, "The field '" . $key . "' contains a value that is not string.");
            }
            $parts[$key] = $value;
        }
        return $parts;
    }

    // A SCIM request body is a JSON object. json_decode() returns null for
    // malformed JSON and a scalar for a body that is just a number or a string.
    /** @return array<string, mixed> */
    private function requireObject(mixed $payload): array
    {
        if (!is_array($payload) || $payload === [] || array_is_list($payload)) {
            $this->throwError(400, 'Incorrect request was sent to the SCIM server.');
        }
        /** @var array<string, mixed> $payload */
        return $payload;
    }

    // Returns the schemas the body declares, $required among them.
    /**
     * @param array<string, mixed> $payload
     * @return list<string>
     */
    private function requireSchema(array $payload, string $required): array
    {
        $schemas = $payload['schemas'] ?? null;
        if (!is_array($schemas) || !in_array($required, $schemas, true) || array_filter($schemas, is_string(...)) !== $schemas) {
            $this->throwError(400, "The 'schemas' field of the request must be a list that contains '" . $required . "'.");
        }
        return array_values(array_filter($schemas, is_string(...)));
    }

    public function createGroup(string $requestBody): void
    {
        $attributes = $this->parseGroupPayload(json_decode($requestBody, true));
        // Locked from the look at the members on, so none of them is deleted
        // before the group is stored.
        $group = $this->convertExceptions('group.create', fn(): Group => Lock::exclusive(function () use ($attributes): Group {
            $group = new Group();
            $group->fromSCIM($attributes);
            return $this->groupProvider->create($group);
        }));
        $this->writeAudit('group.create', 'Group', $group->getId(), $group->getDisplayName());
        $this->emitEntity($group, 201);
    }

    public function getGroup(string $groupID): void
    {
        $this->emitRequested($this->requireGroup($groupID));
    }

    /** @param array<mixed> $options */
    public function listGroups(array $options): void
    {
        $groups = $this->findByFilter($this->groupProvider, self::GROUP_FILTERS, $options);
        $payload = $this->buildListResponse($groups, $options);
        $this->emitScim($payload);
    }

    public function patchGroup(string $requestBody, string $groupID): void
    {
        $operations = $this->parsePatchPayload(json_decode($requestBody, true));
        $this->changeGroup('group.patch', $groupID, function (Group $group) use ($operations): void {
            foreach ($operations as ['op' => $op, 'path' => $path, 'value' => $value]) {
                $this->applyGroupOperation($group, $op, $path, $value);
            }
        });
    }

    public function putGroup(string $requestBody, string $groupID): void
    {
        $attributes = $this->parseGroupPayload(json_decode($requestBody, true));
        $this->changeGroup('group.update', $groupID, function (Group $group) use ($attributes): void {
            $group->fromSCIM($attributes);
        });
    }

    // Like changeUser().
    /** @param callable(Group): void $change */
    private function changeGroup(string $action, string $groupID, callable $change): void
    {
        $group = $this->convertExceptions($action, fn(): Group => Lock::exclusive(function () use ($groupID, $change): Group {
            $group = $this->requireGroup($groupID);
            $this->assertUnchanged($group);
            $change($group);
            return $this->groupProvider->update($group);
        }));
        $this->writeAudit($action, 'Group', $group->getId(), $group->getDisplayName());
        $this->emitEntity($group);
    }

    private function requireGroup(string $groupID): Group
    {
        if (!$this->groupProvider->exists('id', $groupID)) {
            $this->throwError(404, 'Selected group does not exist.');
        }
        return $this->groupProvider->read('id', $groupID);
    }

    public function deleteGroup(string $groupID): void
    {
        $group = $this->convertExceptions('group.delete', fn(): Group => Lock::exclusive(function () use ($groupID): Group {
            $group = $this->requireGroup($groupID);
            $this->assertUnchanged($group);
            $this->groupProvider->delete($groupID);
            return $group;
        }));
        $this->writeAudit('group.delete', 'Group', $groupID, $group->getDisplayName());
        header('Content-Type: application/scim+json', true, 204);
    }

    /** @return array<string, mixed> */
    private function parseGroupPayload(mixed $payload): array
    {
        $payload = $this->requireObject($payload);
        $this->requireSchema($payload, Group::SCHEMA);
        if (!is_string($payload['displayName'] ?? null) || trim($payload['displayName']) === '') {
            $this->throwError(400, 'No displayName was provided in the request.');
        }
        // Refused rather than read as "no members", which would empty the group.
        $members = $payload['members'] ?? [];
        if (!is_array($members) || !array_is_list($members)) {
            $this->throwError(400, "The 'members' field was sent incorrectly in the request.");
        }
        return array_filter($payload, fn(mixed $value): bool => $value !== null);
    }

    public function showServiceProviderConfig(): void
    {
        $payload = [];
        $payload['schemas'] = ['urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig'];
        $payload['patch'] = ['supported' => true];
        $payload['bulk'] = ['supported' => false, 'maxOperations' => 0, 'maxPayloadSize' => 0];
        $payload['filter'] = ['supported' => true, 'maxResults' => self::MAX_FILTER_RESULTS];
        $payload['changePassword'] = ['supported' => true];
        $payload['sort'] = ['supported' => false];
        $payload['etag'] = ['supported' => true];
        $payload['authenticationSchemes'] = [];
        if ($this->bearerAuth->isConfigured()) {
            $payload['authenticationSchemes'][] = ['name' => 'OAuth Bearer Token', 'description' => 'Authentication scheme using the OAuth Bearer Token standard', 'type' => 'oauthbearertoken'];
        }
        $payload['authenticationSchemes'][] = ['name' => 'HTTP Basic', 'description' => 'Authentication Scheme using the Http Basic Standard', 'type' => 'httpbasic'];
        $payload['meta'] = ['resourceType' => 'ServiceProviderConfig', 'location' => Utils::getBaseUrl() . 'scim/ServiceProviderConfig'];
        $this->emitScim($payload);
    }

    // Returns the resource for the authenticated subject (RFC 7644 §3.11). Only
    // meaningful for a user-authenticated request (session / HTTP Basic); a
    // Bearer service token has no user to resolve, so /Me is a 404 there.
    public function showMe(): void
    {
        if (!$this->loggedInUser) {
            $this->throwError(404, 'No authenticated user is associated with this request.');
        }
        $this->emitRequested($this->loggedInUser);
    }

    // Discovery: the resource types this provider exposes (RFC 7644 §4).
    public function showResourceTypes(?string $id): void
    {
        $types = [
            'User' => [
                'schemas' => ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'],
                'id' => 'User',
                'name' => 'User',
                'endpoint' => '/scim/users',
                'description' => 'User Account',
                'schema' => User::SCHEMA,
                'schemaExtensions' => [['schema' => User::CUSTOM_SCHEMA, 'required' => false]],
                'meta' => ['resourceType' => 'ResourceType', 'location' => Utils::getBaseUrl() . 'scim/ResourceTypes/User'],
            ],
            'Group' => [
                'schemas' => ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'],
                'id' => 'Group',
                'name' => 'Group',
                'endpoint' => '/scim/groups',
                'description' => 'Group',
                'schema' => Group::SCHEMA,
                'meta' => ['resourceType' => 'ResourceType', 'location' => Utils::getBaseUrl() . 'scim/ResourceTypes/Group'],
            ],
        ];
        if ($id !== null) {
            if (!array_key_exists($id, $types)) {
                $this->throwError(404, "ResourceType '" . htmlentities((string) $id, ENT_QUOTES) . "' does not exist.");
            }
            $this->emitScim($types[$id]);
            return;
        }
        $this->emitScim($this->listResponse(array_values($types)));
    }

    // Discovery: the schema definitions for the User and Group resources
    // (RFC 7643 §7). A compact-but-valid representation of the attributes this
    // implementation actually supports.
    public function showSchemas(?string $id): void
    {
        $schemas = [
            User::SCHEMA => [
                'schemas' => ['urn:ietf:params:scim:schemas:core:2.0:Schema'],
                'id' => User::SCHEMA,
                'name' => 'User',
                'description' => 'User Account',
                'attributes' => [
                    $this->attributeDef('userName', 'string', ['required' => true, 'uniqueness' => 'server']),
                    $this->attributeDef('name', 'complex', ['subAttributes' => [
                        $this->attributeDef('givenName', 'string'),
                        $this->attributeDef('familyName', 'string'),
                    ]]),
                    $this->attributeDef('displayName', 'string'),
                    $this->attributeDef('active', 'boolean'),
                    $this->attributeDef('emails', 'complex', ['multiValued' => true, 'subAttributes' => [
                        $this->attributeDef('value', 'string'),
                        $this->attributeDef('type', 'string'),
                        $this->attributeDef('primary', 'boolean'),
                    ]]),
                    $this->attributeDef('password', 'string', ['mutability' => 'writeOnly', 'returned' => 'never']),
                ],
                'meta' => ['resourceType' => 'Schema', 'location' => Utils::getBaseUrl() . 'scim/Schemas/' . User::SCHEMA],
            ],
            User::CUSTOM_SCHEMA => [
                'schemas' => ['urn:ietf:params:scim:schemas:core:2.0:Schema'],
                'id' => User::CUSTOM_SCHEMA,
                'name' => 'CustomUserAttributes',
                // The attribute set is chosen by the deployment, not by this
                // library, so the definition is deliberately open: it states the
                // value types that are accepted rather than a fixed attribute
                // list a client could rely on.
                'description' => 'Host-defined attributes stored on a user. Attribute names are chosen by the deployment; each value is a string, number, boolean, null, or a flat list of those.',
                'attributes' => [],
                'meta' => ['resourceType' => 'Schema', 'location' => Utils::getBaseUrl() . 'scim/Schemas/' . User::CUSTOM_SCHEMA],
            ],
            Group::SCHEMA => [
                'schemas' => ['urn:ietf:params:scim:schemas:core:2.0:Schema'],
                'id' => Group::SCHEMA,
                'name' => 'Group',
                'description' => 'Group',
                'attributes' => [
                    $this->attributeDef('displayName', 'string', ['required' => true]),
                    $this->attributeDef('members', 'complex', ['multiValued' => true, 'subAttributes' => [
                        $this->attributeDef('value', 'string'),
                        $this->attributeDef('display', 'string'),
                        $this->attributeDef('$ref', 'reference'),
                    ]]),
                ],
                'meta' => ['resourceType' => 'Schema', 'location' => Utils::getBaseUrl() . 'scim/Schemas/' . Group::SCHEMA],
            ],
        ];
        if ($id !== null) {
            if (!array_key_exists($id, $schemas)) {
                $this->throwError(404, "Schema '" . htmlentities((string) $id, ENT_QUOTES) . "' does not exist.");
            }
            $this->emitScim($schemas[$id]);
            return;
        }
        $this->emitScim($this->listResponse(array_values($schemas)));
    }

    // Builds a single SCIM attribute definition with sensible defaults.
    /**
     * @param array<string, mixed> $overrides
     * @return array<string, mixed>
     */
    private function attributeDef(string $name, string $type, array $overrides = []): array
    {
        return array_merge([
            'name' => $name,
            'type' => $type,
            'multiValued' => false,
            'required' => false,
            'caseExact' => false,
            'mutability' => 'readWrite',
            'returned' => 'default',
            'uniqueness' => 'none',
        ], $overrides);
    }

    // Wraps a set of resources in a SCIM ListResponse (used by discovery
    // endpoints, which are not paginated).
    /**
     * @param list<array<string, mixed>> $resources
     * @return array<string, mixed>
     */
    private function listResponse(array $resources): array
    {
        return [
            'schemas' => ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
            'totalResults' => count($resources),
            'startIndex' => 1,
            'itemsPerPage' => count($resources),
            'Resources' => $resources,
        ];
    }

    // Emits a SCIM JSON body with the RFC 7644 `application/scim+json` content
    // type.
    /** @param array<string, mixed> $payload */
    private function emitScim(array $payload, int $status = 200): void
    {
        $body = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
        header('Content-Type: application/scim+json', true, $status);
        echo $body;
    }

    // Emits a user or group with its version, which the client can send back to
    // avoid reading it again or overwriting somebody else's change.
    private function emitEntity(User|Group $entity, int $status = 200): void
    {
        $payload = $entity->toSCIM();
        header('ETag: ' . $entity->getVersion());
        header('Last-Modified: ' . gmdate('D, d M Y H:i:s', $entity->getModified()) . ' GMT');
        if ($status === 201) {
            header('Location: ' . $entity->getLocation());
        }
        $this->emitScim($payload, $status);
    }

    // The answer to a GET: just a 304 when the client has this version already.
    private function emitRequested(User|Group $entity): void
    {
        $known = Utils::getServerVariable('HTTP_IF_NONE_MATCH');
        if ($known !== '' && self::matchesVersion($known, $entity)) {
            header('ETag: ' . $entity->getVersion(), true, 304);
            return;
        }
        $this->emitEntity($entity);
    }

    // Refuses a change that was made for another version (RFC 7644 §3.14). Has
    // to run under the lock that also covers the write.
    private function assertUnchanged(User|Group $entity): void
    {
        $expected = Utils::getServerVariable('HTTP_IF_MATCH');
        if ($expected !== '' && !self::matchesVersion($expected, $entity)) {
            $this->throwError(412, 'The resource has changed since it was read.');
        }
    }

    // Whether a list of entity tags, or '*', covers the entity. The tags are
    // compared without the 'W/' that marks them as weak.
    private static function matchesVersion(string $tags, User|Group $entity): bool
    {
        $version = substr($entity->getVersion(), strlen('W/'));
        foreach (explode(',', $tags) as $tag) {
            $tag = trim($tag);
            if ($tag === '*' || preg_replace('/^W\//', '', $tag) === $version) {
                return true;
            }
        }
        return false;
    }

    // Runs an optional `attribute eq "value"` filter against a provider, or
    // returns all entries when no filter is supplied. $filters maps the
    // attributes the client may name to the ones they are stored under.
    /**
     * @param array<string, string> $filters
     * @param array<mixed> $options
     * @return list<User>|list<Group>
     */
    private function findByFilter(UserProviderInterface|GroupProviderInterface $provider, array $filters, array $options): array
    {
        $filter = $options['filter'] ?? '';
        if ($filter === '') {
            return $provider->readAll();
        }
        if (!is_string($filter) || !preg_match('/^\s*(\S+)\s+eq\s+(\S.*?)\s*$/is', $filter, $matches)) {
            $this->throwError(400, "Only the 'attribute eq \"value\"' filter is supported.");
        }
        $attribute = $filters[strtolower($matches[1])] ?? null;
        if ($attribute === null) {
            $this->throwError(400, 'Filtering by that attribute is not supported.');
        }
        // A comparison value is a JSON literal (RFC 7644 §3.4.2.2). A single
        // bare word is accepted as well; anything longer is an expression this
        // filter does not support.
        $value = str_starts_with($matches[2], '"') ? json_decode($matches[2]) : $matches[2];
        if (!is_string($value) || (!str_starts_with($matches[2], '"') && preg_match('/[\s"]/', $value))) {
            $this->throwError(400, 'The filter value is not a valid string.');
        }
        if ($attribute === 'active') {
            $active = $this->convertExceptions('filter', fn(): bool => Sanitizer::requireBoolean($value));
            return array_values(array_filter($provider->readAll(), fn($entry): bool => $entry instanceof User && $entry->isActive() === $active));
        }
        return $provider->find($attribute, $value);
    }

    // Builds a SCIM ListResponse, applying 1-based `startIndex` and `count`
    // pagination from the query options. `totalResults` always reflects the
    // full (filtered) result count before pagination. A filtered list returns at
    // most MAX_FILTER_RESULTS at a time, as ServiceProviderConfig announces; the
    // client fetches the rest with startIndex.
    /**
     * @param list<User>|list<Group> $entries
     * @param array<mixed> $options
     * @return array<string, mixed>
     */
    private function buildListResponse(array $entries, array $options): array
    {
        $total = count($entries);
        $startIndex = 1;
        if (is_numeric($options['startIndex'] ?? null)) {
            $startIndex = max(1, (int) $options['startIndex']);
        }
        $count = is_numeric($options['count'] ?? null) ? max(0, (int) $options['count']) : null;
        if (($options['filter'] ?? '') !== '') {
            $count = min($count ?? self::MAX_FILTER_RESULTS, self::MAX_FILTER_RESULTS);
        }
        $resources = [];
        foreach (array_slice($entries, $startIndex - 1, $count) as $entry) {
            $resources[] = $entry->toSCIM();
        }
        return [
            'schemas' => ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
            'totalResults' => $total,
            'startIndex' => $startIndex,
            'itemsPerPage' => count($resources),
            'Resources' => $resources,
        ];
    }

    // Validates a SCIM PatchOp body and returns its operations, each with a
    // lower-case 'op', a 'path' ('' for none) and a 'value'.
    /** @return list<array{op: string, path: string, value: mixed}> */
    private function parsePatchPayload(mixed $payload): array
    {
        $payload = $this->requireObject($payload);
        $this->requireSchema($payload, 'urn:ietf:params:scim:api:messages:2.0:PatchOp');
        $operations = $payload['Operations'] ?? null;
        if (!is_array($operations) || $operations === []) {
            $this->throwError(400, 'The PATCH request did not contain any Operations.');
        }
        $parsed = [];
        foreach ($operations as $operation) {
            if (!is_array($operation) || !is_string($operation['op'] ?? null)) {
                $this->throwError(400, "Each PATCH operation must define an 'op'.");
            }
            $path = $operation['path'] ?? '';
            if (!is_string($path)) {
                $this->throwError(400, "The 'path' of a PATCH operation must be a string.");
            }
            $parsed[] = ['op' => strtolower($operation['op']), 'path' => trim($path), 'value' => $operation['value'] ?? null];
        }
        return $parsed;
    }

    private function applyUserAddReplace(User $user, string $op, string $path, mixed $value): void
    {
        if ($path !== '') {
            $this->setUserAttribute($user, $op, $path, $value);
            return;
        }
        foreach ($this->attributesWithoutPath($value) as $attributePath => $attributeValue) {
            $this->setUserAttribute($user, $op, $attributePath, $attributeValue);
        }
    }

    // The value of an add or replace without a path: an object of attributes.
    // Clients often send the whole resource back, so what only the server sets,
    // or what is not stored at all, is left out rather than refused.
    /** @return array<string, mixed> */
    private function attributesWithoutPath(mixed $value): array
    {
        if (!is_array($value) || ($value !== [] && array_is_list($value))) {
            $this->throwError(400, 'A PATCH add/replace without a path requires an object value.');
        }
        /** @var array<string, mixed> $value */
        return array_filter($value, fn(string $name): bool => !in_array(strtolower($name), ['schemas', 'id', 'externalid', 'meta'], true), ARRAY_FILTER_USE_KEY);
    }

    // A PATCH path in lower case, as attribute names are case-insensitive, and
    // without the URN of the core schema, which a client may put in front.
    private static function normalizePath(string $path, string $schema): string
    {
        $path = strtolower($path);
        $prefix = strtolower($schema) . ':';
        return str_starts_with($path, $prefix) ? substr($path, strlen($prefix)) : $path;
    }

    // The attribute of a user a PATCH path means, or null. The one e-mail
    // address is reported as a list with a single entry, so the paths that
    // select this entry mean the address, too.
    private static function userAttribute(string $path): ?string
    {
        $path = self::normalizePath($path, User::SCHEMA);
        if (preg_match('/^emails(\[\s*(type\s+eq\s+"work"|primary\s+eq\s+true)\s*\])?(\.value)?$/D', $path) || $path === 'email') {
            return 'email';
        }
        return match ($path) {
            'username', 'displayname', 'name', 'active', 'password' => $path,
            'name.familyname', 'familyname' => 'familyname',
            'name.givenname', 'givenname' => 'givenname',
            default => null,
        };
    }

    private function applyUserRemove(User $user, string $path): void
    {
        if ($this->isCustomAttributeRoot($path)) {
            $user->clearCustomAttributes();
            return;
        }
        $customName = $this->customAttributeName($path);
        if ($customName !== null) {
            $user->removeCustomAttribute($customName);
            return;
        }
        switch (self::userAttribute($path)) {
            case 'displayname':
                $user->setDisplayName('');
                break;
            case 'name':
                $user->setFamilyName('');
                $user->setGivenName('');
                break;
            case 'familyname':
                $user->setFamilyName('');
                break;
            case 'givenname':
                $user->setGivenName('');
                break;
            case 'email':
                $user->setEmail('');
                break;
            case 'active':
                $user->setActive(false);
                break;
            default:
                $this->throwError(400, "The attribute '" . htmlentities($path, ENT_QUOTES) . "' cannot be removed via PATCH.");
        }
    }

    private function setUserAttribute(User $user, string $op, string $path, mixed $value): void
    {
        // The whole custom-attribute set. 'add' merges into what is already
        // stored, 'replace' swaps the set wholesale (RFC 7644 §3.5.2).
        if ($this->isCustomAttributeRoot($path)) {
            if (!is_array($value)) {
                $this->throwError(400, 'A PATCH of the custom attribute extension requires an object value.');
            }
            if ($op === 'add') {
                foreach ($value as $name => $attributeValue) {
                    $user->setCustomAttribute((string) $name, $attributeValue);
                }
            } else {
                $user->setCustomAttributes($value);
            }
            return;
        }
        $customName = $this->customAttributeName($path);
        if ($customName !== null) {
            $user->setCustomAttribute($customName, $value);
            return;
        }
        switch (self::userAttribute($path)) {
            case 'username':
                $user->setUserName(Sanitizer::requireString($value));
                break;
            case 'displayname':
                $user->setDisplayName(Sanitizer::requireString($value));
                break;
            case 'name':
                foreach ($this->parseName($value) as $part => $partValue) {
                    if ($part === 'familyName') {
                        $user->setFamilyName($partValue);
                    } elseif ($part === 'givenName') {
                        $user->setGivenName($partValue);
                    }
                }
                break;
            case 'familyname':
                $user->setFamilyName(Sanitizer::requireString($value));
                break;
            case 'givenname':
                $user->setGivenName(Sanitizer::requireString($value));
                break;
            case 'active':
                $user->setActive(Sanitizer::requireBoolean($value));
                break;
            case 'password':
                $user->setPassword(Sanitizer::requireString($value));
                break;
            case 'email':
                $user->setEmail(User::emailFromSCIM($value));
                break;
            default:
                $this->throwError(400, "The attribute '" . htmlentities($path, ENT_QUOTES) . "' cannot be modified via PATCH.");
        }
    }

    // True when a PATCH path addresses the custom attribute set as a whole:
    // either the bare extension URN, or the storage-shaped 'customAttributes'
    // alias that mirrors the other flat paths this handler accepts.
    private function isCustomAttributeRoot(string $path): bool
    {
        return strcasecmp($path, User::CUSTOM_SCHEMA) === 0 || strcasecmp($path, 'customAttributes') === 0;
    }

    // Extracts the attribute name from a path that addresses a single custom
    // attribute — the fully qualified '<urn>:<name>' form of RFC 7644 §3.5.2, or
    // the 'customAttributes.<name>' alias. Returns null for any other path.
    private function customAttributeName(string $path): ?string
    {
        foreach ([User::CUSTOM_SCHEMA . ':', 'customAttributes.'] as $prefix) {
            if (strncasecmp($path, $prefix, strlen($prefix)) === 0) {
                $name = substr($path, strlen($prefix));
                return $name === '' ? null : $name;
            }
        }
        return null;
    }

    private function applyGroupOperation(Group $group, string $op, string $path, mixed $value): void
    {
        if (!in_array($op, ['add', 'replace', 'remove'], true)) {
            $this->throwError(400, "Unsupported PATCH operation '" . htmlentities($op, ENT_QUOTES) . "'.");
        }
        $attribute = self::normalizePath($path, Group::SCHEMA);
        if ($attribute === '' && $op !== 'remove') {
            foreach ($this->attributesWithoutPath($value) as $name => $attributeValue) {
                if ($name === '') {
                    $this->throwError(400, 'An attribute name was empty.');
                }
                $this->applyGroupOperation($group, $op, $name, $attributeValue);
            }
        } elseif ($attribute === 'displayname' && $op !== 'remove') {
            $this->setGroupDisplayName($group, $value);
        } elseif ($attribute === 'members') {
            $this->patchMembers($group, $op, $value);
        } elseif ($op === 'remove' && preg_match('/^members\[\s*value\s+eq\s+"([^"]*)"\s*\]$/D', $attribute, $matches)) {
            $group->removeMember($matches[1]);
        } else {
            // Among them any other members[...] filter: taking it for "all
            // members" would empty the group.
            $this->throwError(400, "The operation '" . $op . "' is not supported for '" . htmlentities($path, ENT_QUOTES) . "'.");
        }
    }

    private function patchMembers(Group $group, string $op, mixed $value): void
    {
        if ($op === 'remove' && $value === null) {
            $group->setMembers([]);
            return;
        }
        $members = Group::memberIdsFromSCIM($value);
        if ($op === 'replace') {
            $group->setMembers($members);
            return;
        }
        foreach ($members as $member) {
            $op === 'add' ? $group->addMember($member) : $group->removeMember($member);
        }
    }

    private function setGroupDisplayName(Group $group, mixed $value): void
    {
        if (!is_string($value) || trim($value) === '') {
            $this->throwError(400, "The 'displayName' value is invalid.");
        }
        $group->setDisplayName($value);
    }

    // Runs entity and provider calls for a handler and converts the EXCEPTION_*
    // codes they throw into a refusal the client may see. A SCIMException is
    // one already and passes through.
    /**
     * @template T
     * @param callable(): T $callback
     * @return T
     */
    private function convertExceptions(string $action, callable $callback): mixed
    {
        try {
            return $callback();
        } catch (SCIMException $e) {
            throw $e;
        } catch (Exception $e) {
            error_log($action . ' failed: ' . $e->getMessage());
            $this->throwError($this->statusForException($e->getMessage()), $this->messageForException($e->getMessage()));
        }
    }

    // Maps a domain exception code (thrown by entities/providers) to an HTTP
    // status. Only the codes listed here are the client's doing; anything else,
    // an unwritable data directory for instance, is a server fault.
    private function statusForException(string $code): int
    {
        switch ($code) {
            case 'EXCEPTION_INVALID_TYPE':
            case 'EXCEPTION_INVALID_EMAIL':
            case 'EXCEPTION_INVALID_USER_NAME':
            case 'EXCEPTION_INVALID_PASSWORD':
            case 'EXCEPTION_INVALID_ATTRIBUTE_NAME':
            case 'EXCEPTION_RESERVED_ATTRIBUTE_NAME':
            case 'EXCEPTION_INVALID_ATTRIBUTE_VALUE':
            case 'EXCEPTION_EMPTY_ID':
            case 'EXCEPTION_INVALID_PASSKEY':
            case 'EXCEPTION_INVALID_PASSKEY_NAME':
            case 'EXCEPTION_PASSKEY_CEREMONY_MISSING':
            case 'EXCEPTION_PASSKEY_VERIFICATION_FAILED':
                return 400;
            case 'EXCEPTION_PASSKEY_REAUTHENTICATION_REQUIRED':
                return 401;
            case 'EXCEPTION_BUILTIN_GROUP':
                return 403;
            case 'EXCEPTION_ENTRY_NOT_EXIST':
                return 404;
            case 'EXCEPTION_LAST_ADMIN':
            case 'EXCEPTION_DUPLICATE_EMAIL':
            case 'EXCEPTION_USER_ALREADY_EXIST':
            case 'EXCEPTION_GROUP_ALREADY_EXIST':
            case 'EXCEPTION_PASSKEY_ALREADY_EXIST':
                return 409;
            default:
                return 500;
        }
    }

    // Refuses the request. runRouter() answers with the SCIM error body.
    public function throwError(int $statusCode, string $description): never
    {
        throw new SCIMException($statusCode, $description);
    }

    // Emits a SCIM error body (RFC 7644 §3.12). Output buffered since
    // $bufferLevel, such as the router's buffer for a HEAD request or a body
    // that was cut short, is dropped first.
    private function emitError(int $statusCode, string $description, int $bufferLevel): void
    {
        while (ob_get_level() > $bufferLevel) {
            ob_end_clean();
        }
        $this->emitScim([
            'schemas' => ['urn:ietf:params:scim:api:messages:2.0:Error'],
            'detail' => $description,
            'status' => (string) $statusCode,
        ], $statusCode);
    }

    // Refuses plaintext HTTP when HTTPS is required, and sends HSTS over HTTPS.
    // Runs before authentication so credentials are never processed over a
    // plaintext connection.
    private function enforceTransportSecurity(): void
    {
        $https = Utils::isHttps();
        if ($this->requireHttps && !$https) {
            $this->throwError(403, 'HTTPS is required. This request was refused because it was made over plaintext HTTP.');
        }
        if ($https && $this->hstsMaxAge > 0) {
            $header = 'Strict-Transport-Security: max-age=' . $this->hstsMaxAge;
            if ($this->hstsIncludeSubDomains) {
                $header .= '; includeSubDomains';
            }
            header($header);
        }
    }

    // Records a successful administrative mutation to the audit log (no-op when
    // auditing is disabled). Captures the authenticated actor, its auth method,
    // the client IP, and the affected resource.
    private function writeAudit(string $action, string $targetType, ?string $targetId, ?string $target): void
    {
        if (!$this->auditLog->isEnabled()) {
            return;
        }
        $this->auditLog->record([
            'actor' => $this->auditActor,
            'actorType' => $this->auditActorType,
            'ip' => $_SERVER['REMOTE_ADDR'] ?? '',
            'action' => $action,
            'targetType' => $targetType,
            'targetId' => $targetId,
            'target' => $target,
            'outcome' => 'success',
        ]);
    }

    // Maps a domain/validation exception code to a client-safe message so PATCH
    // and PUT error responses never echo raw EXCEPTION_* codes.
    private function messageForException(string $code): string
    {
        switch ($code) {
            case 'EXCEPTION_USER_ALREADY_EXIST':
                return 'A user with that username already exists.';
            case 'EXCEPTION_GROUP_ALREADY_EXIST':
                return 'A group with that display name already exists.';
            case 'EXCEPTION_BUILTIN_GROUP':
                return 'The ' . GroupProvider::ADMINISTRATORS . ' group cannot be renamed or deleted.';
            case 'EXCEPTION_LAST_ADMIN':
                return 'At least one active administrator is required.';
            case 'EXCEPTION_DUPLICATE_EMAIL':
                return 'A user with that email already exists.';
            case 'EXCEPTION_STORE_DAMAGED':
                return 'A stored file is unreadable, so it is unknown which names are taken. The error log of the server names the file.';
            case 'EXCEPTION_INVALID_TYPE':
                return 'An attribute value is missing or has the wrong type.';
            case 'EXCEPTION_INVALID_EMAIL':
                return "The 'emails' value is not a valid email address.";
            case 'EXCEPTION_INVALID_USER_NAME':
                return "The 'userName' value contains invalid characters.";
            case 'EXCEPTION_INVALID_PASSWORD':
                return "The 'password' must be between " . User::PASSWORD_MIN_LENGTH . ' and ' . User::PASSWORD_MAX_LENGTH . ' characters.';
            case 'EXCEPTION_INVALID_ATTRIBUTE_NAME':
                return 'A custom attribute name must start with a letter, may contain only letters, digits, hyphens and underscores, and may be at most ' . Sanitizer::ATTRIBUTE_NAME_MAX_LENGTH . ' characters long.';
            case 'EXCEPTION_RESERVED_ATTRIBUTE_NAME':
                return 'That custom attribute name is reserved by a core user attribute.';
            case 'EXCEPTION_INVALID_ATTRIBUTE_VALUE':
                return 'A custom attribute value must be a string, number, boolean, null, or a flat list of those.';
            case 'EXCEPTION_ENTRY_NOT_EXIST':
                return 'The requested resource does not exist.';
            case 'EXCEPTION_EMPTY_ID':
                return 'A required id value was empty.';
            case 'EXCEPTION_INVALID_PASSKEY':
                return 'The passkey data is malformed.';
            case 'EXCEPTION_INVALID_PASSKEY_NAME':
                return 'A passkey name may be at most ' . Passkey::NAME_MAX_LENGTH . ' characters long and may not contain control characters.';
            case 'EXCEPTION_PASSKEY_ALREADY_EXIST':
                return 'That passkey is already registered.';
            case 'EXCEPTION_PASSKEY_CEREMONY_MISSING':
                return 'No passkey request is pending, or it has expired. Start again.';
            case 'EXCEPTION_PASSKEY_VERIFICATION_FAILED':
                return 'The passkey could not be verified.';
            case 'EXCEPTION_PASSKEY_REAUTHENTICATION_REQUIRED':
                return 'Confirm your password (or sign in again) before adding a passkey.';
            default:
                return 'The request could not be completed.';
        }
    }

    // A fatal error cannot be caught, so runRouter() would never see it: keep PHP
    // from printing it to the client (it goes to the log) and answer with a
    // clean SCIM 500 instead.
    private function installErrorHandling(): void
    {
        ini_set('display_errors', '0');
        ini_set('log_errors', '1');

        register_shutdown_function(function () {
            $error = error_get_last();
            $fatal = [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR];
            if ($error !== null && in_array($error['type'], $fatal, true) && !headers_sent()) {
                error_log('SCIM fatal error: ' . $error['message'] . ' in ' . $error['file'] . ':' . $error['line']);
                $this->emitError(500, 'An internal server error occurred.', ob_get_level());
            }
        });
    }

}
