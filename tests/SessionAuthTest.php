<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\GroupProvider;
use InStacks\UserAccess\SessionAuth;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProvider;

// Recent-authentication tracking and confirmPassword(), which together gate
// sensitive actions such as adding a passkey.
class SessionAuthTest extends TestCase
{
    private const MAX_LOGIN_ATTEMPTS = 3;

    private UserProvider $userProvider;
    private SessionAuth $sessionAuth;
    private User $user;
    private ?array $sessionBackup;
    private array $serverBackup;

    protected function setUp(): void
    {
        $this->sessionBackup = $_SESSION ?? null;
        $_SESSION = [];
        $this->serverBackup = $_SERVER;
        // A client address of its own keeps each test clear of the lockouts the
        // others leave behind.
        $_SERVER['REMOTE_ADDR'] = 'test-' . uniqid();
        $this->userProvider = UserProvider::getInstance(['directory' => 'tests/data/users']);
        $groupProvider = GroupProvider::getInstance(['directory' => 'tests/data/groups']);
        $this->userProvider->deleteAll();
        $user = new User();
        $user->setUserName('confirmuser');
        $user->setPassword('password');
        $this->user = $this->userProvider->create($user);
        // A low attempt limit keeps the lockout test short.
        self::resetSessionAuth();
        $this->sessionAuth = SessionAuth::getInstance($this->userProvider, $groupProvider, self::MAX_LOGIN_ATTEMPTS);
        $this->sessionAuth->login('confirmuser', 'password', $this->sessionAuth->getCsrfToken());
    }

    protected function tearDown(): void
    {
        $this->userProvider->deleteAll();
        self::resetSessionAuth();
        $_SESSION = $this->sessionBackup ?? [];
        $_SERVER = $this->serverBackup;
    }

    private static function resetSessionAuth(): void
    {
        $instance = new ReflectionProperty(SessionAuth::class, 'instance');
        $instance->setValue(null, null);
    }

    // Starts over as the next request of the same browser session would.
    private function nextRequest(): SessionAuth
    {
        self::resetSessionAuth();
        $this->sessionAuth = SessionAuth::getInstance($this->userProvider, GroupProvider::getInstance(), self::MAX_LOGIN_ATTEMPTS);
        return $this->sessionAuth;
    }

    private function createUser(string $userName, string $email = ''): User
    {
        $user = new User();
        $user->setUserName($userName);
        $user->setEmail($email);
        $user->setPassword('password');
        return $this->userProvider->create($user);
    }

    public function testSessionFollowsTheUserThroughARename(): void
    {
        $this->user->setUserName('renamed');
        $this->userProvider->update($this->user);
        $this->createUser('confirmuser');

        $this->assertSame($this->user->getId(), $this->nextRequest()->getLoggedInUser()?->getId());
        // The periodic refresh has to agree, and pick up the new name.
        $_SESSION[SessionAuth::UA_REFRESH] = 0;
        $this->assertSame($this->user->getId(), $this->nextRequest()->getLoggedInUser()?->getId());
        $this->assertSame('renamed', $_SESSION[SessionAuth::UA_USERNAME]);
    }

    public function testSessionEndsWhenTheUserIsGoneEvenIfTheNameIsTakenAgain(): void
    {
        $this->userProvider->delete($this->user->getId());
        $this->createUser('confirmuser');
        $_SESSION[SessionAuth::UA_REFRESH] = 0;

        $this->assertFalse($this->nextRequest()->isLoggedIn());
    }

    public function testAUserNameWithAnAtSignCanSignIn(): void
    {
        $user = $this->createUser('someone@intranet');

        $this->assertTrue($this->sessionAuth->login('someone@intranet', 'password', $this->sessionAuth->getCsrfToken()));
        $this->assertSame($user->getId(), $this->sessionAuth->getLoggedInUser()?->getId());
    }

    public function testAnEmailAddressStillSignsIn(): void
    {
        $user = $this->createUser('mailuser', 'mail@example.com');

        $this->assertTrue($this->sessionAuth->login('Mail@Example.com', 'password', $this->sessionAuth->getCsrfToken()));
        $this->assertSame($user->getId(), $this->sessionAuth->getLoggedInUser()?->getId());
    }

    private function secondsFor(string $userName): float
    {
        $start = microtime(true);
        $this->sessionAuth->login($userName, 'wrong-password', $this->sessionAuth->getCsrfToken());
        return microtime(true) - $start;
    }

    // Refusing a sign-in has to cost a password check whether or not there is a
    // password to check, or the answer time tells which accounts exist. The
    // check takes a large part of a second and nothing else here comes close,
    // so half of it is a safe threshold.
    public function testRefusingASignInTakesAsLongForEveryAccount(): void
    {
        $this->createUser('inactive');
        $inactive = $this->userProvider->read('userName', 'inactive');
        $inactive->setActive(false);
        $this->userProvider->update($inactive);
        $noPassword = new User();
        $noPassword->setUserName('nopassword');
        $this->userProvider->create($noPassword);
        $known = $this->secondsFor('confirmuser');

        $this->assertGreaterThan($known / 2, $this->secondsFor('nobody'));
        $this->assertGreaterThan($known / 2, $this->secondsFor('inactive'));
        $this->assertGreaterThan($known / 2, $this->secondsFor('nopassword'));
    }

    public function testSignInCountsAsARecentAuthentication(): void
    {
        $this->assertTrue(SessionAuth::isRecentlyAuthenticated($this->user, 60));
    }

    public function testRecentAuthenticationExpires(): void
    {
        $_SESSION[SessionAuth::UA_AUTHENTICATED]['time'] = time() - 61;

        $this->assertFalse(SessionAuth::isRecentlyAuthenticated($this->user, 60));
    }

    public function testLogoutForgetsTheAuthentication(): void
    {
        $this->sessionAuth->logout();

        $this->assertFalse(SessionAuth::isRecentlyAuthenticated($this->user, 60));
    }

    public function testConfirmPasswordRenewsTheAuthentication(): void
    {
        $_SESSION[SessionAuth::UA_AUTHENTICATED]['time'] = time() - 600;

        $this->assertTrue($this->sessionAuth->confirmPassword('password', $this->sessionAuth->getCsrfToken()));
        $this->assertTrue(SessionAuth::isRecentlyAuthenticated($this->user, 60));
    }

    public function testWrongPasswordIsRejectedButKeepsTheSession(): void
    {
        $_SESSION[SessionAuth::UA_AUTHENTICATED]['time'] = time() - 600;

        $this->assertFalse($this->sessionAuth->confirmPassword('wrong-password', $this->sessionAuth->getCsrfToken()));
        $this->assertTrue($this->sessionAuth->isLoggedIn());
        $this->assertFalse(SessionAuth::isRecentlyAuthenticated($this->user, 60));
    }

    public function testConfirmPasswordChecksTheCsrfToken(): void
    {
        $this->assertFalse($this->sessionAuth->confirmPassword('password', 'not-the-token'));
    }

    public function testConfirmPasswordNeedsASignedInUser(): void
    {
        $this->sessionAuth->logout();

        $this->assertFalse($this->sessionAuth->confirmPassword('password', $this->sessionAuth->getCsrfToken()));
    }

    public function testConfirmPasswordSharesTheLoginLockout(): void
    {
        for ($i = 0; $i < self::MAX_LOGIN_ATTEMPTS; $i++) {
            $this->sessionAuth->confirmPassword('wrong-password', $this->sessionAuth->getCsrfToken());
        }

        // Locked out: even the right password is refused, so confirmPassword()
        // cannot be used to guess around login()'s limit.
        $this->assertFalse($this->sessionAuth->confirmPassword('password', $this->sessionAuth->getCsrfToken()));
        $this->assertSame(429, http_response_code());
    }

    public function testTheSessionDescribesTheSignedInUser(): void
    {
        $this->assertSame([true, 'confirmuser'], [$_SESSION[SessionAuth::UA_AUTH], $_SESSION[SessionAuth::UA_USERNAME]]);
        $this->assertSame('confirmuser', $this->sessionAuth->getLoginInfo()[SessionAuth::UA_USERNAME]);
        $this->sessionAuth->logout();

        $this->assertSame([false, ''], [$_SESSION[SessionAuth::UA_AUTH], $_SESSION[SessionAuth::UA_USERNAME]]);
        $this->assertNull($this->sessionAuth->getLoggedInUser());
    }

    public function testAFailedSignInSignsNobodyIn(): void
    {
        foreach ([['confirmuser', 'wrong-password'], ['nobody', 'password'], ['nobody@example.com', 'password'], ['', ''], ['confirmuser', '']] as [$userName, $password]) {
            $this->assertFalse($this->sessionAuth->login($userName, $password, $this->sessionAuth->getCsrfToken()));
            $this->assertFalse($this->sessionAuth->isLoggedIn());
            $this->assertSame(401, http_response_code());
        }
    }

    public function testGroupMembershipNeedsASignedInUser(): void
    {
        $this->assertFalse($this->sessionAuth->isMemberOfGroup(GroupProvider::ADMINISTRATORS));
        $this->sessionAuth->logout();

        $this->assertFalse($this->sessionAuth->isMemberOfGroup(GroupProvider::ADMINISTRATORS));
    }

}
