<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\GroupProvider;
use InStacks\UserAccess\LoginThrottle;
use InStacks\UserAccess\SCIM;
use InStacks\UserAccess\SessionAuth;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProvider;
use InStacks\UserAccess\UserProviderInterface;

class LoginThrottleTest extends TestCase
{
    private const DIRECTORY = 'tests/data/throttle';

    private array $serverBackup;
    private UserProvider $userProvider;
    private GroupProvider $groupProvider;

    protected function setUp(): void
    {
        $this->serverBackup = $_SERVER;
        $_SESSION = [];
        $_SERVER['REMOTE_ADDR'] = 'test-' . uniqid();
        $this->userProvider = UserProvider::getInstance(['directory' => 'tests/data/users']);
        $this->groupProvider = GroupProvider::getInstance(['directory' => 'tests/data/groups']);
        $this->userProvider->deleteAll();
        $this->groupProvider->deleteAll();
        self::resetSessionAuth();
        self::emptyDirectory();
    }

    protected function tearDown(): void
    {
        $this->groupProvider->deleteAll();
        $this->userProvider->deleteAll();
        self::resetSessionAuth();
        self::emptyDirectory();
        $_SERVER = $this->serverBackup;
        $_SESSION = [];
        http_response_code(200);
    }

    private static function resetSessionAuth(): void
    {
        (new ReflectionProperty(SessionAuth::class, 'instance'))->setValue(null, null);
    }

    private static function records(string $directory = self::DIRECTORY): array
    {
        return glob($directory . '/*.json');
    }

    private static function emptyDirectory(): void
    {
        array_map(unlink(...), self::records());
    }

    // The answer to an administrator's request with HTTP Basic.
    private function basicStatus(string $password): int
    {
        $_SERVER['HTTP_AUTHORIZATION'] = 'Basic ' . base64_encode('throttled:' . $password);
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/scim/users';
        $_SERVER['SCRIPT_NAME'] = '/index.php';
        $_SERVER['HTTP_HOST'] = 'example.test';
        ob_start();
        (new SCIM($this->userProvider, $this->groupProvider))->runRouter();
        $body = json_decode((string) ob_get_clean(), true);
        return (int) ($body['status'] ?? 200);
    }

    public function testRecordsAreKeptBesideTheUsersByDefault(): void
    {
        $sessionAuth = SessionAuth::getInstance($this->userProvider, $this->groupProvider);
        $before = count(self::records('tests/data/users/.throttle'));
        $sessionAuth->login('nobody', 'wrong-password', $sessionAuth->getCsrfToken());

        $this->assertCount($before + 1, self::records('tests/data/users/.throttle'));
        $this->assertSame([], $this->userProvider->readAll());
    }

    public function testTheThrottleCanBeConfigured(): void
    {
        $sessionAuth = SessionAuth::getInstance($this->userProvider, $this->groupProvider, throttle: new LoginThrottle(self::DIRECTORY, 1));
        $sessionAuth->login('nobody', 'wrong-password', $sessionAuth->getCsrfToken());
        $this->assertCount(1, self::records());
        $sessionAuth->login('nobody', 'wrong-password', $sessionAuth->getCsrfToken());

        $this->assertSame(429, http_response_code());
    }

    public function testBasicHonorsTheConfiguredLimit(): void
    {
        $user = new User();
        $user->setUserName('throttled');
        $user->setPassword('password');
        $user = $this->userProvider->create($user);
        $administrators = $this->groupProvider->read('displayName', GroupProvider::ADMINISTRATORS);
        $administrators->addMember($user->getId());
        $this->groupProvider->update($administrators);
        SessionAuth::getInstance($this->userProvider, $this->groupProvider, 2);

        $this->assertSame(200, $this->basicStatus('password'));
        $this->assertSame(401, $this->basicStatus('wrong-password'));
        $this->assertSame(401, $this->basicStatus('wrong-password'));
        $this->assertSame(401, $this->basicStatus('password'));
    }

    public function testAProviderWithoutADirectoryNeedsAThrottle(): void
    {
        $this->expectExceptionMessage('needs a LoginThrottle');
        LoginThrottle::forUserProvider($this->createStub(UserProviderInterface::class));
    }

    public function testParallelFailuresAreAllCounted(): void
    {
        $code = 'require "vendor/autoload.php"; $throttle = new InStacks\UserAccess\LoginThrottle($argv[1], 1000);'
            . ' for ($i = 0; $i < 50; $i++) { $throttle->registerFailure("key"); }';
        $processes = [];
        for ($i = 0; $i < 4; $i++) {
            $processes[] = proc_open([PHP_BINARY, '-r', $code, '--', self::DIRECTORY], [], $pipes);
        }
        array_map(proc_close(...), $processes);

        $this->assertFalse((new LoginThrottle(self::DIRECTORY, 201))->isLocked('key'));
        $this->assertTrue((new LoginThrottle(self::DIRECTORY, 200))->isLocked('key'));
    }

    // Passwords sent at the same time are all checked before the first failure
    // counts, so the limit is asked again before one of them is let in.
    public function testASuccessComesTooLateOnceTheLimitIsReached(): void
    {
        $throttle = new LoginThrottle(self::DIRECTORY, 2);
        $throttle->registerFailure('key');
        $this->assertTrue($throttle->registerSuccess('key'));
        $this->assertFalse($throttle->isLocked('key'));
        $throttle->registerFailure('key');
        $throttle->registerFailure('key');

        $this->assertFalse($throttle->registerSuccess('key'));
        $this->assertTrue($throttle->isLocked('key'));
    }

    public function testALockoutEndsAfterTheWindow(): void
    {
        $throttle = new LoginThrottle(self::DIRECTORY, 1, 60);
        $throttle->registerFailure('key');
        $this->assertTrue($throttle->isLocked('key'));
        file_put_contents(self::records()[0], json_encode(['count' => 1, 'last' => time() - 60]));

        $this->assertFalse($throttle->isLocked('key'));
    }

    public function testExpiredRecordsAreRemoved(): void
    {
        $throttle = new LoginThrottle(self::DIRECTORY, 1, 60);
        $throttle->registerFailure('old');
        touch(self::records()[0], time() - 61);
        $throttle->registerFailure('new');
        $throttle->purge();

        $this->assertCount(1, self::records());
        $this->assertTrue($throttle->isLocked('new'));
    }

    // The lockout is LoginThrottle's alone: a counter in the session would never
    // run out as long as the browser keeps the session.
    public function testASessionCanSignInAgainAfterTheLockoutEnded(): void
    {
        $user = new User();
        $user->setUserName('throttled');
        $user->setPassword('password');
        $this->userProvider->create($user);
        $sessionAuth = SessionAuth::getInstance($this->userProvider, $this->groupProvider, throttle: new LoginThrottle(self::DIRECTORY, 2));
        for ($i = 0; $i < 12; $i++) {
            $sessionAuth->login('throttled', 'wrong-password', $sessionAuth->getCsrfToken());
        }
        $this->assertSame(429, http_response_code());
        self::emptyDirectory();

        $this->assertTrue($sessionAuth->login('throttled', 'password', $sessionAuth->getCsrfToken()));
    }

}
