<?php

namespace InStacks\UserAccess;

use Exception;

class SessionAuth
{
    public const HTTP_X_CSRF_TOKEN = 'HTTP_X_CSRF_TOKEN';
    public const UA_AUTH = 'UA_AUTH';
    // Whose session it is. The name and e-mail address beside it are only for
    // display: both can change hands, the id cannot.
    public const UA_USERID = 'UA_USERID';
    public const UA_USERNAME = 'UA_USERNAME';
    public const UA_DISPLAYNAME = 'UA_DISPLAYNAME';
    public const UA_EMAIL = 'UA_EMAIL';
    public const UA_REFRESH = 'UA_REFRESH';
    public const UA_CSRF = 'X-CSRF-Token';
    // When the signed-in user last proved who they are (a password or passkey
    // sign-in, or confirmPassword()), as ['userId' => ..., 'time' => ...].
    // Sensitive actions such as adding a passkey require it to be recent; the
    // periodic session refresh does not renew it.
    public const UA_AUTHENTICATED = 'UA_AUTHENTICATED';
    // User::getPasswordFingerprint() at the time of the sign-in.
    public const UA_FINGERPRINT = 'UA_FINGERPRINT';

    private static ?SessionAuth $instance = null;

    private UserProviderInterface $userProvider;
    private ?User $loggedInUser = null;
    private int $maxLoginAttempts = 10;
    private int $refreshTime = 0;
    private ?LoginThrottle $throttle = null;
    private ?AuditLog $auditLog = null;

    // $throttle counts failed sign-ins, for HTTP Basic as well. Without one the
    // counts are kept in the directory of the user store, with a lockout after
    // $maxLoginAttempts failures. Every request checks that the user still
    // exists, is active and has the same password; a $refreshTime above 0 lets
    // isLoggedIn() rely on the last check for that many seconds. The group
    // provider is only asked for so that the host sets it up first: membership
    // checks go through its singleton.
    public static function getInstance(UserProviderInterface $userProvider, GroupProviderInterface $groupProvider, int $maxLoginAttempts = 10, int $refreshTime = 0, ?LoginThrottle $throttle = null): SessionAuth
    {
        if (self::$instance === null) {
            self::$instance = new self($userProvider);
            self::$instance->maxLoginAttempts = $maxLoginAttempts;
            self::$instance->refreshTime = $refreshTime;
            self::$instance->throttle = $throttle;
            self::$instance->startSession();
        }
        return self::$instance;
    }

    private function __construct(UserProviderInterface $userProvider)
    {
        $this->userProvider = $userProvider;
    }

    private function __clone(): void
    {}

    public function __wakeup(): void
    {
        throw new Exception('Cannot unserialize SessionAuth');
    }

    // The lockout SessionAuth applies, for the other ways to sign in. Set up on
    // first use, as most requests carry no password.
    public function getThrottle(): LoginThrottle
    {
        return $this->throttle ??= LoginThrottle::forUserProvider($this->userProvider, $this->maxLoginAttempts);
    }

    // Records every sign-in to a session, successful or not. Off unless set.
    public function setAuditLog(AuditLog $auditLog): void
    {
        $this->auditLog = $auditLog;
    }

    private function startSession(): void
    {
        if (session_status() === PHP_SESSION_NONE) {
            $sessionSettings = [
                'httponly' => true,
                'samesite' => 'Strict',
                'secure' => Utils::isHttps(),
            ];
            session_set_cookie_params($sessionSettings);
            // Strict mode: an id the server did not issue is replaced.
            session_start(['use_strict_mode' => true]);
        }
        if (session_status() === PHP_SESSION_ACTIVE) {
            if (!array_key_exists(self::UA_AUTH, $_SESSION)) {
                $_SESSION[self::UA_AUTH] = false;
            }
            if (!array_key_exists(self::UA_USERID, $_SESSION)) {
                $_SESSION[self::UA_USERID] = '';
            }
            if (!array_key_exists(self::UA_USERNAME, $_SESSION)) {
                $_SESSION[self::UA_USERNAME] = '';
            }
            if (!array_key_exists(self::UA_DISPLAYNAME, $_SESSION)) {
                $_SESSION[self::UA_DISPLAYNAME] = '';
            }
            if (!array_key_exists(self::UA_EMAIL, $_SESSION)) {
                $_SESSION[self::UA_EMAIL] = '';
            }
            if (!array_key_exists(self::UA_CSRF, $_SESSION)) {
                $_SESSION[self::UA_CSRF] = bin2hex(random_bytes(32));
            }
            if (Utils::getServerVariable(self::HTTP_X_CSRF_TOKEN) === 'fetch') {
                $this->setHeader(self::UA_CSRF, $this->getCsrfToken());
            }
            if (!array_key_exists(self::UA_REFRESH, $_SESSION)) {
                $_SESSION[self::UA_REFRESH] = 0;
            }

            if ($this->isLoggedIn() && $_SESSION[self::UA_REFRESH] <= time() - $this->refreshTime) {
                $this->refresh();
            }
        }
    }

    // Reads the signed-in user anew. The session ends when the user is gone or
    // inactive, or has another password than the one it was opened with.
    private function refresh(): void
    {
        $user = $this->readUser();
        if ($user !== null && !hash_equals($user->getPasswordFingerprint(), self::sessionValue(self::UA_FINGERPRINT))) {
            $user = null;
        }
        $this->setSessionInfo($user);
    }

    private function readUser(): ?User
    {
        $id = self::sessionValue(self::UA_USERID);
        if ($id === '' || !$this->userProvider->exists('id', $id)) {
            return null;
        }
        $user = $this->userProvider->read('id', $id);
        return $user->isActive() ? $user : null;
    }

    // Keeps this session after its own user changed their password, which ends
    // all the others. Call it after storing the change, in a request that had
    // the user from getLoggedInUser() before.
    public function renew(): void
    {
        if ($this->loggedInUser === null) {
            return;
        }
        $previous = self::sessionValue(self::UA_FINGERPRINT);
        $this->setSessionInfo($this->readUser());
        if (self::sessionValue(self::UA_FINGERPRINT) !== $previous) {
            $this->replaceSessionId();
        }
    }

    private function replaceSessionId(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE && !headers_sent()) {
            session_regenerate_id(true);
        }
    }

    // Opens a session for $user, or ends it when that is null. Id and CSRF token
    // change with it, so nothing known from before is worth anything after.
    private function changeUser(?User $user): void
    {
        $this->replaceSessionId();
        $_SESSION[self::UA_CSRF] = bin2hex(random_bytes(32));
        $this->setSessionInfo($user);
        if ($user !== null) {
            $this->markAuthenticated($user);
        }
    }

    // Who a sign-in names: a user name, which may itself contain an '@', or
    // else an e-mail address.
    private function findUser(string $identifier): ?User
    {
        $users = $this->userProvider->find('userName', $identifier);
        if ($users === [] && str_contains($identifier, '@')) {
            $users = $this->userProvider->find('email', $identifier);
        }
        return count($users) === 1 ? $users[0] : null;
    }

    private function setSessionInfo(?User $user): void
    {
        if ($user !== null) {
            $_SESSION[self::UA_AUTH] = true;
            $_SESSION[self::UA_USERID] = $user->getId();
            $_SESSION[self::UA_USERNAME] = $user->getUserName();
            $_SESSION[self::UA_DISPLAYNAME] = $user->getDisplayName();
            $_SESSION[self::UA_EMAIL] = $user->getEmail();
            $_SESSION[self::UA_FINGERPRINT] = $user->getPasswordFingerprint();
        } else {
            $_SESSION[self::UA_AUTH] = false;
            $_SESSION[self::UA_USERID] = '';
            $_SESSION[self::UA_USERNAME] = '';
            $_SESSION[self::UA_DISPLAYNAME] = '';
            $_SESSION[self::UA_EMAIL] = '';
            unset($_SESSION[self::UA_AUTHENTICATED], $_SESSION[self::UA_FINGERPRINT]);
        }
        $_SESSION[self::UA_REFRESH] = time();
        $this->loggedInUser = $user;
    }

    // Signs in with a user name or e-mail address. False with 401 when that
    // fails and with 429 when there were too many failures. Without the
    // session's CSRF token it answers 403 and does nothing: the request may not
    // come from our own page, so it neither ends the session nor counts as a
    // failed attempt.
    public function login(string $userName, string $password, ?string $csrfToken): bool
    {
        if (!$this->isValidCsrfToken($csrfToken)) {
            http_response_code(403);
            return false;
        }
        $result = false;
        $attempted = false;
        $locked = false;
        $userName = trim(strtolower($userName));
        $password = trim($password);
        $user = $userName === '' ? null : $this->findUser($userName);
        $throttleKey = $this->getThrottle()->key($userName, $user);
        if (!empty($userName) && !empty($password)) {
            if ($this->getThrottle()->isLocked($throttleKey)) {
                // Too many recent failures for this identifier + IP. Refuse
                // without checking the password (shared storage means this
                // holds even for a request that dropped the session cookie).
                $locked = true;
            } else {
                $attempted = true;
                // Every refusal costs one password check, whatever its reason.
                if ($user === null) {
                    User::verifyPasswordOfNobody($password);
                } elseif ($user->verifyPassword($password) && $user->isActive() && $this->getThrottle()->registerSuccess($throttleKey)) {
                    $this->changeUser($user);
                    $result = true;
                }
            }
        }
        if (!$result) {
            if ($attempted) {
                $this->getThrottle()->registerFailure($throttleKey);
            }
            $this->setSessionInfo(null);
            http_response_code($locked ? 429 : 401);
        }
        $this->auditLog?->recordSignIn('session', $user, $result ? null : ($locked ? 'locked' : 'credentials'));
        return $result;
    }

    // Signs in with a passkey: $passkeyAuth verifies the assertion from
    // navigator.credentials.get() against the challenge it issued, and the
    // passkey's user gets the same session a password login opens. A failure
    // logs the session out and answers 401 like login() does, but neither
    // counts against the password attempt limit nor is throttled: there is no
    // secret to guess (see PasskeyAuth). Treats the CSRF token as login() does.
    public function loginWithPasskey(PasskeyAuth $passkeyAuth, string $response, ?string $csrfToken): bool
    {
        if (!$this->isValidCsrfToken($csrfToken)) {
            http_response_code(403);
            return false;
        }
        $user = null;
        try {
            $user = $passkeyAuth->authenticate($response);
        } catch (Exception $e) {
            error_log('Passkey login failed: ' . $e->getMessage());
        }
        if ($user === null) {
            $this->setSessionInfo(null);
            $this->auditLog?->recordSignIn('passkey', null, 'credentials');
            http_response_code(401);
            return false;
        }
        $this->changeUser($user);
        $this->auditLog?->recordSignIn('passkey', $user);
        return true;
    }

    // Re-checks the signed-in user's password without changing the session, so
    // a sensitive action can demand proof that whoever holds the session still
    // knows it. Shares login()'s lockout for that user name; answers 401 (429
    // when locked out) on failure but leaves the user signed in. Treats the CSRF
    // token as login() does.
    public function confirmPassword(string $password, ?string $csrfToken): bool
    {
        if (!$this->isValidCsrfToken($csrfToken)) {
            http_response_code(403);
            return false;
        }
        $user = $this->getLoggedInUser();
        if ($user === null || !$user->isActive()) {
            http_response_code(401);
            return false;
        }
        $throttleKey = $this->getThrottle()->key($user->getUserName(), $user);
        if ($this->getThrottle()->isLocked($throttleKey)) {
            $this->auditLog?->recordSignIn('session', $user, 'locked', 'auth.confirm');
            http_response_code(429);
            return false;
        }
        if ($user->verifyPassword($password) && $this->getThrottle()->registerSuccess($throttleKey)) {
            $this->markAuthenticated($user);
            $this->auditLog?->recordSignIn('session', $user, null, 'auth.confirm');
            return true;
        }
        $this->getThrottle()->registerFailure($throttleKey);
        $this->auditLog?->recordSignIn('session', $user, 'credentials', 'auth.confirm');
        http_response_code(401);
        return false;
    }

    // Whether $user proved who they are in this session within the last
    // $maxAge seconds. Static so that PasskeyAuth, which has no SessionAuth
    // instance, can gate passkey registration on it.
    public static function isRecentlyAuthenticated(User $user, int $maxAge): bool
    {
        $authenticated = $_SESSION[self::UA_AUTHENTICATED] ?? null;
        return is_array($authenticated)
            && $user->getId() !== ''
            && ($authenticated['userId'] ?? null) === $user->getId()
            && ($authenticated['time'] ?? 0) >= time() - $maxAge;
    }

    private function markAuthenticated(User $user): void
    {
        $_SESSION[self::UA_AUTHENTICATED] = ['userId' => $user->getId(), 'time' => time()];
    }

    // The session's CSRF token, for the page to send back with every request
    // that changes something: to login() and the like as an argument, to the
    // SCIM API in the X-CSRF-Token header.
    public function getCsrfToken(): string
    {
        return self::sessionValue(self::UA_CSRF);
    }

    // For the host's own routes that act on the session.
    public function isValidCsrfToken(?string $csrfToken): bool
    {
        return $this->getCsrfToken() !== '' && hash_equals($this->getCsrfToken(), (string) $csrfToken);
    }

    public function isLoggedIn(): bool
    {
        return ($_SESSION[self::UA_AUTH] ?? false) === true;
    }

    public function enforceLoggedIn(): void
    {
        if (!$this->isLoggedIn()) {
            http_response_code(401);
            $this->echoJsonLoginInfo();
            exit();
        }
    }

    /** @return array<string, mixed> */
    public function getLoginInfo(): array
    {
        return [
            self::UA_AUTH => $_SESSION[self::UA_AUTH],
            self::UA_USERNAME => $_SESSION[self::UA_USERNAME],
            self::UA_REFRESH => $_SESSION[self::UA_REFRESH],
        ];
    }

    public function echoJsonLoginInfo(): string
    {
        $this->setHeader('Content-Type', 'application/json');
        echo json_encode($this->getLoginInfo());
        exit();
    }

    // What else the host keeps in the session is its own to clear.
    public function logout(): void
    {
        if ($this->isLoggedIn()) {
            $this->changeUser(null);
        }
    }

    // A string kept in the session, '' when it is missing.
    private static function sessionValue(string $key): string
    {
        $value = $_SESSION[$key] ?? '';
        return is_string($value) ? $value : '';
    }

    private function setHeader(string $key, string $value): void
    {
        header($key . ': ' . $value);
    }

    public function getLoggedInUser(): ?User
    {
        if ($this->isLoggedIn() && $this->loggedInUser === null) {
            $this->refresh();
        }
        return $this->loggedInUser;
    }

    public function isMemberOfGroup(string $requiredGroup): bool
    {
        $loggedInUser = $this->getLoggedInUser();
        return trim($requiredGroup) !== '' && $loggedInUser !== null && $loggedInUser->isMemberOf($requiredGroup);
    }

    public function enforceMemberOfGroup(string $requiredGroup): void
    {
        $this->enforceLoggedIn();
        if (!$this->isMemberOfGroup($requiredGroup)) {
            http_response_code(401);
            $this->echoJsonLoginInfo();
            exit();
        }
    }

}
