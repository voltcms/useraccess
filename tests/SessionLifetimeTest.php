<?php

use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\GroupProvider;
use InStacks\UserAccess\SCIM;
use InStacks\UserAccess\SessionAuth;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProvider;

// When a session ends, and when it gets a new id or token.
class SessionLifetimeTest extends TestCase
{
    private UserProvider $userProvider;
    private GroupProvider $groupProvider;
    private SessionAuth $sessionAuth;
    private User $user;
    private array $serverBackup;

    protected function setUp(): void
    {
        $this->serverBackup = $_SERVER;
        $_SESSION = [];
        $_SERVER['REMOTE_ADDR'] = 'test-' . uniqid();
        $_SERVER['HTTP_HOST'] = 'example.test';
        $_SERVER['SCRIPT_NAME'] = '/index.php';
        $this->userProvider = UserProvider::getInstance(['directory' => 'tests/data/users']);
        $this->groupProvider = GroupProvider::getInstance(['directory' => 'tests/data/groups']);
        $this->userProvider->deleteAll();
        $this->groupProvider->deleteAll();
        $user = new User();
        $user->setUserName('someone');
        $user->setPassword('password');
        $this->user = $this->userProvider->create($user);
        $administrators = $this->groupProvider->read('displayName', GroupProvider::ADMINISTRATORS);
        $administrators->addMember($this->user->getId());
        $this->groupProvider->update($administrators);
        $this->nextRequest();
    }

    protected function tearDown(): void
    {
        $this->groupProvider->deleteAll();
        $this->userProvider->deleteAll();
        (new ReflectionProperty(SessionAuth::class, 'instance'))->setValue(null, null);
        $_SERVER = $this->serverBackup;
        $_SESSION = [];
        http_response_code(200);
    }

    // Starts over as the next request of the same browser session would.
    private function nextRequest(int $refreshTime = 0): SessionAuth
    {
        (new ReflectionProperty(SessionAuth::class, 'instance'))->setValue(null, null);
        return $this->sessionAuth = SessionAuth::getInstance($this->userProvider, $this->groupProvider, refreshTime: $refreshTime);
    }

    private function signIn(): void
    {
        $this->assertTrue($this->sessionAuth->login('someone', 'password', $this->sessionAuth->getCsrfToken()));
    }

    private function changePassword(): void
    {
        $user = $this->userProvider->read('id', $this->user->getId());
        $user->setPassword('new-password');
        $this->userProvider->update($user);
    }

    public function testAPasswordChangeEndsTheOtherSessions(): void
    {
        $this->signIn();
        $this->changePassword();

        $this->assertFalse($this->nextRequest()->isLoggedIn());
        $this->assertNull($this->sessionAuth->getLoggedInUser());
    }

    public function testAnotherChangeToTheUserDoesNot(): void
    {
        $this->signIn();
        $this->user->setDisplayName('Someone');
        $this->userProvider->update($this->user);

        $this->assertSame('Someone', $this->nextRequest()->getLoggedInUser()?->getDisplayName());
    }

    public function testDeactivationEndsTheSession(): void
    {
        $other = new User();
        $other->setUserName('other');
        $other->setPassword('password');
        $other = $this->userProvider->create($other);
        $this->assertTrue($this->sessionAuth->login('other', 'password', $this->sessionAuth->getCsrfToken()));
        $other->setActive(false);
        $this->userProvider->update($other);

        $this->assertFalse($this->nextRequest()->isLoggedIn());
    }

    // The user object is read anyway, so it is checked even while the refresh
    // is not due.
    public function testNoUserIsHandedOutForAnEndedSession(): void
    {
        $this->signIn();
        $this->changePassword();

        $this->assertNull($this->nextRequest(3600)->getLoggedInUser());
        $this->assertFalse($this->sessionAuth->isLoggedIn());
    }

    public function testTheSessionThatChangesThePasswordCanGoOn(): void
    {
        $this->signIn();
        $this->nextRequest();
        $this->changePassword();
        $this->sessionAuth->renew();

        $this->assertTrue($this->nextRequest()->isLoggedIn());
    }

    public function testRenewDoesNotReviveASession(): void
    {
        $this->sessionAuth->renew();

        $this->assertFalse($this->nextRequest()->isLoggedIn());
    }

    public function testChangingTheOwnPasswordOverScimKeepsTheSession(): void
    {
        $this->signIn();
        $_SERVER['REQUEST_METHOD'] = 'PUT';
        $_SERVER['REQUEST_URI'] = '/scim/users/' . $this->user->getId();
        $_SERVER['HTTP_X_CSRF_TOKEN'] = $this->sessionAuth->getCsrfToken();
        $scim = new class ($this->userProvider, $this->groupProvider) extends SCIM {
            public function putUser(string $requestBody, string $userID): void
            {
                parent::putUser(json_encode(['schemas' => [User::SCHEMA], 'userName' => 'someone', 'password' => 'new-password']), $userID);
            }
        };
        ob_start();
        $scim->runRouter();
        ob_end_clean();

        $this->assertTrue($this->userProvider->read('id', $this->user->getId())->verifyPassword('new-password'));
        $this->assertTrue($this->nextRequest()->isLoggedIn());
    }

    public function testSigningInAndOutReplacesTheCsrfToken(): void
    {
        $anonymous = $this->sessionAuth->getCsrfToken();
        $this->signIn();
        $signedIn = $this->sessionAuth->getCsrfToken();
        $this->sessionAuth->logout();

        $this->assertCount(3, array_unique([$anonymous, $signedIn, $this->sessionAuth->getCsrfToken()]));
        $this->assertFalse($this->sessionAuth->isLoggedIn());
    }

    #[RunInSeparateProcess]
    public function testSigningInAndOutReplacesTheSessionId(): void
    {
        // Without output so far, setUp() has started a real session.
        $this->assertSame(PHP_SESSION_ACTIVE, session_status());
        $anonymous = session_id();
        $this->signIn();
        $signedIn = session_id();
        $this->sessionAuth->logout();
        $signedOut = session_id();
        session_destroy();

        $this->assertCount(3, array_unique([$anonymous, $signedIn, $signedOut]));
    }

}
