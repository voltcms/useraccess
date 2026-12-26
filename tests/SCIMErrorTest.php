<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\Group;
use InStacks\UserAccess\GroupProviderInterface;
use InStacks\UserAccess\LoginThrottle;
use InStacks\UserAccess\SCIM;
use InStacks\UserAccess\SCIMException;
use InStacks\UserAccess\SessionAuth;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProviderInterface;

// The error side of the SCIM handlers: every refusal is a SCIMException that
// runRouter() turns into a SCIM error body.
class SCIMErrorTest extends TestCase
{
    private const ID = '11111111-1111-1111-1111-111111111111';
    private const PATCH_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';

    private array $serverBackup;
    private ?array $sessionBackup;

    protected function setUp(): void
    {
        $this->serverBackup = $_SERVER;
        $this->sessionBackup = $_SESSION ?? null;
        $_SESSION = [];
        $_SERVER['HTTP_HOST'] = 'example.test';
        $_SERVER['SCRIPT_NAME'] = '/index.php';
        self::resetSessionAuth();
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->serverBackup;
        $_SESSION = $this->sessionBackup ?? [];
        self::resetSessionAuth();
        http_response_code(200);
    }

    private static function resetSessionAuth(): void
    {
        $instance = new ReflectionProperty(SessionAuth::class, 'instance');
        $instance->setValue(null, null);
    }

    private function scim(?UserProviderInterface $userProvider = null, ?GroupProviderInterface $groupProvider = null, bool $enforceAuthentication = false): SCIM
    {
        return new SCIM(
            $userProvider ?? $this->createStub(UserProviderInterface::class),
            $groupProvider ?? $this->createStub(GroupProviderInterface::class),
            $enforceAuthentication
        );
    }

    private static function patchBody(array $operations): string
    {
        return json_encode(['schemas' => [self::PATCH_SCHEMA], 'Operations' => $operations]);
    }

    private function assertRefused(int $status, callable $call): SCIMException
    {
        try {
            $call();
        } catch (SCIMException $e) {
            $this->assertSame($status, $e->getStatus(), $e->getMessage());
            $this->assertStringNotContainsString('EXCEPTION_', $e->getMessage());
            return $e;
        }
        $this->fail('Expected the request to be refused with ' . $status);
    }

    // Sends a request through runRouter() and returns the decoded body.
    private function route(SCIM $scim, string $method, string $uri): ?array
    {
        $_SERVER['REQUEST_METHOD'] = $method;
        $_SERVER['REQUEST_URI'] = $uri;
        ob_start();
        $scim->runRouter();
        return json_decode(ob_get_clean(), true);
    }

    public function testARouteRunsOnce(): void
    {
        $provider = $this->createMock(UserProviderInterface::class);
        $provider->expects($this->once())->method('readAll')->willReturn([]);

        $body = $this->route($this->scim($provider), 'GET', '/scim/users');

        $this->assertSame(0, $body['totalResults']);
    }

    public function testThrowErrorCarriesStatusAndDescription(): void
    {
        $e = $this->assertRefused(418, function () {
            $this->scim()->throwError(418, 'Short and stout.');
        });

        $this->assertSame('Short and stout.', $e->getMessage());
    }

    public function testRouterTurnsAnErrorIntoAScimErrorBody(): void
    {
        $body = $this->route($this->scim(), 'GET', '/scim/users/' . self::ID);

        $this->assertSame(404, http_response_code());
        $this->assertSame(['urn:ietf:params:scim:api:messages:2.0:Error'], $body['schemas']);
        $this->assertSame('Selected user does not exist.', $body['detail']);
        // RFC 7644 §3.12: the status is a JSON string.
        $this->assertSame('404', $body['status']);
    }

    public function testRouterAnswersAnUnknownRouteWith404(): void
    {
        $this->assertSame('404', $this->route($this->scim(), 'GET', '/scim/nothing')['status']);
    }

    public function testRouterRefusesAnUnauthenticatedRequest(): void
    {
        SessionAuth::getInstance($this->createStub(UserProviderInterface::class), $this->createStub(GroupProviderInterface::class), throttle: new LoginThrottle('tests/data/throttle'));

        $body = $this->route($this->scim(null, null, true), 'GET', '/scim/users');

        $this->assertSame(401, http_response_code());
        $this->assertSame('401', $body['status']);
    }

    public function testRouterHidesTheDetailOfAnUnexpectedFault(): void
    {
        $userProvider = $this->createStub(UserProviderInterface::class);
        $userProvider->method('readAll')->willThrowException(new RuntimeException('/secret/path is gone'));

        $body = $this->route($this->scim($userProvider), 'GET', '/scim/users');

        $this->assertSame(500, http_response_code());
        $this->assertStringNotContainsString('/secret/path', json_encode($body));
    }

    public function testAnErrorOnAHeadRequestLeavesNoOutputBufferBehind(): void
    {
        $level = ob_get_level();
        $this->route($this->scim(), 'HEAD', '/scim/users/' . self::ID);

        $this->assertSame($level, ob_get_level());
    }

    public function testAnUnexpectedFaultInAHandlerIsNotTheClientsFault(): void
    {
        $userProvider = $this->createStub(UserProviderInterface::class);
        $userProvider->method('exists')->willReturnCallback(fn(string $attribute): bool => $attribute === 'id');
        $userProvider->method('read')->willReturn(new User());
        $userProvider->method('update')->willThrowException(new RuntimeException('disk full'));
        $body = self::patchBody([['op' => 'replace', 'path' => 'displayName', 'value' => 'New']]);

        $this->assertRefused(500, fn() => $this->scim($userProvider)->patchUser($body, self::ID));
    }

    public function testPatchKeepsTheReasonAnOperationWasRefusedFor(): void
    {
        $userProvider = $this->createStub(UserProviderInterface::class);
        $userProvider->method('exists')->willReturn(true);
        $userProvider->method('read')->willReturn(new User());

        $e = $this->assertRefused(400, fn() => $this->scim($userProvider)->patchUser(self::patchBody([['op' => 'move', 'path' => 'displayName']]), self::ID));
        $this->assertStringContainsString('move', $e->getMessage());
        $e = $this->assertRefused(400, fn() => $this->scim($userProvider)->patchUser(self::patchBody([['op' => 'replace', 'path' => 'shoeSize', 'value' => 1]]), self::ID));
        $this->assertStringContainsString('shoeSize', $e->getMessage());
    }

    public function testUnknownTargetsAreReportedAsMissing(): void
    {
        $user = json_encode(['schemas' => [User::SCHEMA], 'userName' => 'someone']);
        $group = json_encode(['schemas' => ['urn:ietf:params:scim:schemas:core:2.0:Group'], 'displayName' => 'Some']);
        $patch = self::patchBody([['op' => 'replace', 'path' => 'displayName', 'value' => 'New']]);

        $this->assertRefused(404, fn() => $this->scim()->getUser(self::ID));
        $this->assertRefused(404, fn() => $this->scim()->putUser($user, self::ID));
        $this->assertRefused(404, fn() => $this->scim()->patchUser($patch, self::ID));
        $this->assertRefused(404, fn() => $this->scim()->deleteUser(self::ID));
        $this->assertRefused(404, fn() => $this->scim()->getGroup(self::ID));
        $this->assertRefused(404, fn() => $this->scim()->putGroup($group, self::ID));
        $this->assertRefused(404, fn() => $this->scim()->patchGroup($patch, self::ID));
        $this->assertRefused(404, fn() => $this->scim()->deleteGroup(self::ID));
        $this->assertRefused(404, fn() => $this->scim()->showMe());
        $this->assertRefused(404, fn() => $this->scim()->showResourceTypes('Nothing'));
        $this->assertRefused(404, fn() => $this->scim()->showSchemas('urn:nothing'));
    }

    public function testMalformedPatchBodiesAreRefused(): void
    {
        $userProvider = $this->createStub(UserProviderInterface::class);
        $userProvider->method('exists')->willReturn(true);
        $userProvider->method('read')->willReturn(new User());
        $bodies = [
            '', 'not json', '{}',
            json_encode(['schemas' => [User::SCHEMA], 'Operations' => [['op' => 'add']]]),
            json_encode(['schemas' => [self::PATCH_SCHEMA]]),
            self::patchBody([]),
            self::patchBody(['replace']),
            self::patchBody([['path' => 'displayName']]),
        ];

        foreach ($bodies as $body) {
            $this->assertRefused(400, fn() => $this->scim($userProvider)->patchUser($body, self::ID));
        }
    }

    public function testDomainFaultsOnCreateMapToTheirStatus(): void
    {
        $body = json_encode(['schemas' => [User::SCHEMA], 'userName' => 'someone', 'password' => 'password']);
        $expected = ['EXCEPTION_USER_ALREADY_EXIST' => 409, 'EXCEPTION_DUPLICATE_EMAIL' => 409, 'EXCEPTION_INVALID_PASSWORD' => 400, 'something else' => 500];

        foreach ($expected as $code => $status) {
            $userProvider = $this->createStub(UserProviderInterface::class);
            $userProvider->method('create')->willThrowException(new Exception($code));
            $this->assertRefused($status, fn() => $this->scim($userProvider)->createUser($body));
        }
    }

    public function testATakenNameIsAConflictOnEveryWrite(): void
    {
        $userProvider = $this->createStub(UserProviderInterface::class);
        $userProvider->method('exists')->willReturn(true);
        $userProvider->method('read')->willReturn(new User());
        $groupProvider = $this->createStub(GroupProviderInterface::class);
        $groupProvider->method('exists')->willReturn(true);
        $groupProvider->method('read')->willReturn(new Group());
        foreach (['create', 'update'] as $method) {
            $userProvider->method($method)->willThrowException(new Exception('EXCEPTION_USER_ALREADY_EXIST'));
            $groupProvider->method($method)->willThrowException(new Exception('EXCEPTION_GROUP_ALREADY_EXIST'));
        }
        $scim = $this->scim($userProvider, $groupProvider);
        $user = json_encode(['schemas' => [User::SCHEMA], 'userName' => 'taken']);
        $group = json_encode(['schemas' => [Group::SCHEMA], 'displayName' => 'Taken']);

        $this->assertRefused(409, fn() => $scim->createUser($user));
        $this->assertRefused(409, fn() => $scim->putUser($user, self::ID));
        $this->assertRefused(409, fn() => $scim->patchUser(self::patchBody([['op' => 'replace', 'path' => 'userName', 'value' => 'taken']]), self::ID));
        $this->assertRefused(409, fn() => $scim->createGroup($group));
        $this->assertRefused(409, fn() => $scim->putGroup($group, self::ID));
        $this->assertRefused(409, fn() => $scim->patchGroup(self::patchBody([['op' => 'replace', 'path' => 'displayName', 'value' => 'Taken']]), self::ID));
    }

}
