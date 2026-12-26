<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\Group;
use InStacks\UserAccess\GroupProvider;
use InStacks\UserAccess\HeaderAuth;
use InStacks\UserAccess\LoginThrottle;
use InStacks\UserAccess\SessionAuth;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProvider;

// A lookup finds the entry it names and nothing else, and every spelling of an
// account counts toward the same lockout.
class LookupTest extends TestCase
{
    private const MAX_LOGIN_ATTEMPTS = 3;

    private UserProvider $userProvider;
    private GroupProvider $groupProvider;
    private User $user;
    private array $serverBackup;
    private ?array $sessionBackup;

    protected function setUp(): void
    {
        $this->serverBackup = $_SERVER;
        $this->sessionBackup = $_SESSION ?? null;
        $_SESSION = [];
        // A fresh client address per test, so no lockout is left over.
        $_SERVER['REMOTE_ADDR'] = 'test-' . uniqid();
        $this->userProvider = UserProvider::getInstance(['directory' => 'tests/data/users']);
        $this->groupProvider = GroupProvider::getInstance(['directory' => 'tests/data/groups']);
        $this->userProvider->deleteAll();
        $this->groupProvider->deleteAll();
        $user = new User();
        $user->setUserName('boss');
        $user->setEmail('boss@example.com');
        $user->setPassword('password');
        $this->user = $this->userProvider->create($user);
        self::resetSessionAuth();
    }

    protected function tearDown(): void
    {
        $this->userProvider->deleteAll();
        $this->groupProvider->deleteAll();
        self::resetSessionAuth();
        $_SESSION = $this->sessionBackup ?? [];
        $_SERVER = $this->serverBackup;
    }

    private static function resetSessionAuth(): void
    {
        $instance = new ReflectionProperty(SessionAuth::class, 'instance');
        $instance->setValue(null, null);
    }

    public function testUserLookupDoesNotExpandWildcards(): void
    {
        foreach (['bos*', '*oss', '*os*', '*'] as $value) {
            $this->assertFalse($this->userProvider->exists('userName', $value), $value);
            $this->assertSame([], $this->userProvider->find('userName', $value), $value);
        }
        $this->assertSame([], $this->userProvider->find('email', 'boss@*'));
    }

    public function testUserLookupIgnoresCase(): void
    {
        $this->assertSame($this->user->getId(), $this->userProvider->read('userName', 'BOSS')->getId());
        $this->assertSame($this->user->getId(), $this->userProvider->read('email', 'Boss@Example.com')->getId());
    }

    public function testUserCanBeFoundById(): void
    {
        $this->assertCount(1, $this->userProvider->find('id', $this->user->getId()));
        $this->assertCount(1, $this->userProvider->find('id', strtoupper($this->user->getId())));
        $this->assertSame([], $this->userProvider->find('id', '11111111-1111-1111-1111-111111111111'));
    }

    public function testAnIdThatIsNotAUuidNeverReachesTheFileSystem(): void
    {
        $this->assertFalse($this->userProvider->exists('id', '../users/' . $this->user->getId()));
        $this->assertFalse($this->userProvider->exists('id', ''));
    }

    public function testGroupLookupDoesNotExpandWildcards(): void
    {
        $this->assertFalse($this->groupProvider->exists('displayName', 'Admin*'));
        $this->assertSame([], $this->groupProvider->find('displayName', '*'));
        $this->assertTrue($this->groupProvider->exists('displayName', 'administrators'));
    }

    public function testAGroupNamedLikeAFalsyValueCanBeFound(): void
    {
        $group = new Group();
        $group->setDisplayName('0');
        $this->groupProvider->create($group);

        $this->assertTrue($this->groupProvider->exists('displayName', '0'));
    }

    public function testSignInNeedsTheExactUserName(): void
    {
        $sessionAuth = SessionAuth::getInstance($this->userProvider, $this->groupProvider, self::MAX_LOGIN_ATTEMPTS);

        $this->assertFalse($sessionAuth->login('bos*', 'password', $sessionAuth->getCsrfToken()));
        $this->assertTrue($sessionAuth->login('boss', 'password', $sessionAuth->getCsrfToken()));
    }

    public function testUserNameAndEmailShareOneLockout(): void
    {
        $sessionAuth = SessionAuth::getInstance($this->userProvider, $this->groupProvider, self::MAX_LOGIN_ATTEMPTS);
        $sessionAuth->login('boss', 'wrong-password', $sessionAuth->getCsrfToken());
        $sessionAuth->login('boss@example.com', 'wrong-password', $sessionAuth->getCsrfToken());
        $sessionAuth->login('BOSS@example.com', 'wrong-password', $sessionAuth->getCsrfToken());

        $this->assertFalse($sessionAuth->login('boss', 'password', $sessionAuth->getCsrfToken()));
        $this->assertSame(429, http_response_code());
    }

    public function testBasicAndSessionSignInShareOneLockout(): void
    {
        $sessionAuth = SessionAuth::getInstance($this->userProvider, $this->groupProvider, self::MAX_LOGIN_ATTEMPTS);
        for ($i = 0; $i < self::MAX_LOGIN_ATTEMPTS; $i++) {
            $sessionAuth->login('boss@example.com', 'wrong-password', $sessionAuth->getCsrfToken());
        }
        $_SERVER['HTTP_AUTHORIZATION'] = 'Basic ' . base64_encode('boss:password');

        $this->assertNull(HeaderAuth::checkBasicAuthentication($this->userProvider, $sessionAuth->getThrottle()));
    }

    public function testBasicSignInNeedsTheExactUserName(): void
    {
        $_SERVER['HTTP_AUTHORIZATION'] = 'Basic ' . base64_encode('bos*:password');

        $this->assertNull(HeaderAuth::checkBasicAuthentication($this->userProvider, new LoginThrottle('tests/data/throttle')));
    }

}
