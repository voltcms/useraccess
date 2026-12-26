<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\GroupProvider;
use InStacks\UserAccess\SCIM;
use InStacks\UserAccess\SessionAuth;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProvider;

// A browser sends the session cookie along with every request, so a change made
// with nothing but the cookie needs the session's CSRF token as well.
class CsrfTest extends TestCase
{
    private const USER_NAME = 'csrfadmin';

    private UserProvider $userProvider;
    private GroupProvider $groupProvider;
    private SessionAuth $sessionAuth;
    private string $userId;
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
        $user->setUserName(self::USER_NAME);
        $user->setPassword('password');
        $this->userId = $this->userProvider->create($user)->getId();
        $administrators = $this->groupProvider->read('displayName', GroupProvider::ADMINISTRATORS);
        $administrators->addMember($this->userId);
        $this->groupProvider->update($administrators);
        self::resetSessionAuth();
        $this->sessionAuth = SessionAuth::getInstance($this->userProvider, $this->groupProvider);
    }

    protected function tearDown(): void
    {
        $this->groupProvider->deleteAll();
        $this->userProvider->deleteAll();
        self::resetSessionAuth();
        $_SERVER = $this->serverBackup;
        $_SESSION = [];
        http_response_code(200);
    }

    private static function resetSessionAuth(): void
    {
        (new ReflectionProperty(SessionAuth::class, 'instance'))->setValue(null, null);
    }

    private function signIn(): void
    {
        $this->assertTrue($this->sessionAuth->login(self::USER_NAME, 'password', $this->sessionAuth->getCsrfToken()));
    }

    // Sends a request to the SCIM router and returns its status.
    private function statusOf(string $method, string $uri, array $headers = [], array $bearerTokens = []): int
    {
        $_SERVER = ['REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri] + $headers + $_SERVER;
        $scim = new SCIM($this->userProvider, $this->groupProvider);
        $scim->setBearerTokens($bearerTokens);
        // Set by the handlers only when it is not 200.
        http_response_code(200);
        ob_start();
        $scim->runRouter();
        $body = json_decode((string) ob_get_clean(), true);
        return (int) ($body['status'] ?? http_response_code());
    }

    public function testASessionCannotChangeAnythingWithoutTheToken(): void
    {
        $this->signIn();
        foreach (['POST', 'PUT', 'PATCH', 'DELETE'] as $method) {
            $uri = '/scim/users' . ($method === 'POST' ? '' : '/' . $this->userId);

            $this->assertSame(403, $this->statusOf($method, $uri));
            $this->assertSame(403, $this->statusOf($method, $uri, ['HTTP_X_CSRF_TOKEN' => '']));
            $this->assertSame(403, $this->statusOf($method, $uri, ['HTTP_X_CSRF_TOKEN' => 'fetch']));
        }
        // The router lets a POST stand in for the other methods.
        $this->assertSame(403, $this->statusOf('POST', '/scim/users/' . $this->userId, ['HTTP_X_HTTP_METHOD_OVERRIDE' => 'DELETE']));
        $this->assertTrue($this->userProvider->exists('id', $this->userId));
    }

    public function testASessionChangesThingsWithTheToken(): void
    {
        $this->signIn();

        // 400 for the empty body: the request got past the token.
        $this->assertSame(400, $this->statusOf('POST', '/scim/users', ['HTTP_X_CSRF_TOKEN' => $this->sessionAuth->getCsrfToken()]));
    }

    public function testReadingNeedsNoToken(): void
    {
        $this->signIn();

        $this->assertSame(200, $this->statusOf('GET', '/scim/users'));
    }

    public function testBasicAndBearerNeedNoToken(): void
    {
        $this->assertSame(400, $this->statusOf('POST', '/scim/users', ['HTTP_AUTHORIZATION' => 'Basic ' . base64_encode(self::USER_NAME . ':password')]));
        $this->assertSame(400, $this->statusOf('POST', '/scim/users', ['HTTP_AUTHORIZATION' => 'Bearer secret-token'], ['secret-token']));
    }

    public function testSignInNeedsTheToken(): void
    {
        foreach ([null, '', 'not-the-token'] as $token) {
            $this->assertFalse($this->sessionAuth->login(self::USER_NAME, 'password', $token));
            $this->assertSame(403, http_response_code());
        }
        $this->signIn();
    }

    public function testASignInWithoutTheTokenChangesNothing(): void
    {
        $this->signIn();
        // More often than the lockout allows wrong passwords.
        for ($i = 0; $i < 12; $i++) {
            $this->sessionAuth->login(self::USER_NAME, 'wrong-password', null);
        }

        $this->assertTrue($this->sessionAuth->isLoggedIn());
        $this->assertTrue($this->sessionAuth->confirmPassword('password', $this->sessionAuth->getCsrfToken()));
    }

    public function testConfirmPasswordNeedsTheToken(): void
    {
        $this->signIn();
        foreach ([null, '', 'not-the-token'] as $token) {
            $this->assertFalse($this->sessionAuth->confirmPassword('password', $token));
            $this->assertSame(403, http_response_code());
        }
    }

    // The demo's own routes repeat the check, as a host's would.
    public function testAnEmptySessionTokenMatchesNothing(): void
    {
        unset($_SESSION[SessionAuth::UA_CSRF]);

        $this->assertFalse($this->sessionAuth->isValidCsrfToken(''));
        $this->assertFalse($this->sessionAuth->isValidCsrfToken(null));
    }

}
