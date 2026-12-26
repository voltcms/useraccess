<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\AuditLog;
use InStacks\UserAccess\GroupProvider;
use InStacks\UserAccess\LoginThrottle;
use InStacks\UserAccess\SCIM;
use InStacks\UserAccess\SessionAuth;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProvider;

class SignInAuditTest extends TestCase
{
    private const DIRECTORY = 'tests/data/audit';

    private array $serverBackup;
    private UserProvider $userProvider;
    private GroupProvider $groupProvider;
    private SessionAuth $sessionAuth;
    private AuditLog $auditLog;
    private string $userId;

    protected function setUp(): void
    {
        $this->serverBackup = $_SERVER;
        $_SESSION = [];
        $_SERVER['REMOTE_ADDR'] = 'test-' . uniqid();
        $_SERVER['HTTP_HOST'] = 'example.test';
        $_SERVER['SCRIPT_NAME'] = '/index.php';
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/scim/users';
        $this->userProvider = UserProvider::getInstance(['directory' => 'tests/data/users']);
        $this->groupProvider = GroupProvider::getInstance(['directory' => 'tests/data/groups']);
        $this->userProvider->deleteAll();
        $this->groupProvider->deleteAll();
        $user = new User();
        $user->setUserName('someone');
        $user->setEmail('someone@example.com');
        $user->setPassword('password');
        $this->userId = $this->userProvider->create($user)->getId();
        $this->auditLog = new AuditLog(self::DIRECTORY);
        @unlink((string) $this->auditLog->getFile());
        (new ReflectionProperty(SessionAuth::class, 'instance'))->setValue(null, null);
        $this->sessionAuth = SessionAuth::getInstance($this->userProvider, $this->groupProvider, throttle: new LoginThrottle('tests/data/throttle', 2));
        $this->sessionAuth->setAuditLog($this->auditLog);
    }

    protected function tearDown(): void
    {
        @unlink((string) $this->auditLog->getFile());
        $this->groupProvider->deleteAll();
        $this->userProvider->deleteAll();
        (new ReflectionProperty(SessionAuth::class, 'instance'))->setValue(null, null);
        $_SERVER = $this->serverBackup;
        $_SESSION = [];
        http_response_code(200);
    }

    // The fields of each entry that tell one sign-in from another.
    private function entries(): array
    {
        $entries = [];
        foreach (@file((string) $this->auditLog->getFile()) ?: [] as $line) {
            $entry = json_decode($line, true);
            $this->assertSame($_SERVER['REMOTE_ADDR'], $entry['ip']);
            $entries[] = [$entry['action'], $entry['actorType'], $entry['actor'], $entry['outcome'], $entry['reason'] ?? null];
        }
        return $entries;
    }

    private function signIn(string $userName, string $password): void
    {
        $this->sessionAuth->login($userName, $password, $this->sessionAuth->getCsrfToken());
    }

    // Sends a request with this Authorization header to the SCIM router.
    private function request(string $authorization): void
    {
        $_SERVER['HTTP_AUTHORIZATION'] = $authorization;
        $scim = new SCIM($this->userProvider, $this->groupProvider);
        $scim->setAuditLog($this->auditLog);
        $scim->setBearerTokens(['right-token']);
        ob_start();
        $scim->runRouter();
        ob_end_clean();
    }

    public function testSessionSignInsAreRecorded(): void
    {
        $this->signIn('someone', 'password');
        $this->signIn('someone@example.com', 'wrong-password');
        $this->signIn('someone', 'wrong-password');
        $this->signIn('someone', 'password');

        $this->assertSame([
            ['auth.login', 'session', 'someone', 'success', null],
            ['auth.login', 'session', 'someone', 'failure', 'credentials'],
            ['auth.login', 'session', 'someone', 'failure', 'credentials'],
            ['auth.login', 'session', 'someone', 'failure', 'locked'],
        ], $this->entries());
    }

    public function testAFailedPasswordConfirmationIsRecorded(): void
    {
        $this->signIn('someone', 'password');
        $this->sessionAuth->confirmPassword('wrong-password', $this->sessionAuth->getCsrfToken());

        $this->assertSame(['auth.confirm', 'session', 'someone', 'failure', 'credentials'], $this->entries()[1]);
    }

    public function testFailedBasicAndBearerSignInsAreRecorded(): void
    {
        $this->request('Basic ' . base64_encode('someone:wrong-password'));
        $this->request('Basic ' . base64_encode('someone:wrong-password'));
        $this->request('Basic ' . base64_encode('someone:password'));
        $this->request('Bearer wrong-token');

        $this->assertSame([
            ['auth.login', 'basic', 'someone', 'failure', 'credentials'],
            ['auth.login', 'basic', 'someone', 'failure', 'credentials'],
            ['auth.login', 'basic', 'someone', 'failure', 'locked'],
            ['auth.login', 'bearer', 'unknown', 'failure', 'credentials'],
        ], $this->entries());
    }

    // These requests come by the hundred; what they change is recorded.
    public function testSuccessfulApiRequestsAreNotRecorded(): void
    {
        $this->request('Basic ' . base64_encode('someone:password'));
        $this->request('Bearer right-token');

        $this->assertSame([], $this->entries());
    }

    // People type their password into the wrong field.
    public function testNothingThatWasTypedIsRecorded(): void
    {
        $this->signIn('my-secret-1', 'my-secret-2');
        $this->request('Basic ' . base64_encode('my-secret-1:my-secret-2'));
        $this->request('Bearer my-secret-3');

        $this->assertSame(['unknown', 'unknown', 'unknown'], array_column($this->entries(), 2));
        $this->assertStringNotContainsString('my-secret', (string) file_get_contents((string) $this->auditLog->getFile()));
    }

}
