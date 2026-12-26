<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\Group;
use InStacks\UserAccess\GroupProviderInterface;
use InStacks\UserAccess\SCIM;
use InStacks\UserAccess\SCIMException;
use InStacks\UserAccess\SessionAuth;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProviderInterface;

// What a POST or PUT body may contain: known schemas and attributes only, each
// of the right type. Nothing in it reaches the managed fields of an entity.
class SCIMPayloadTest extends TestCase
{
    private const ID = '11111111-1111-1111-1111-111111111111';
    private const OTHER_ID = '22222222-2222-2222-2222-222222222222';
    private const HASH = '$2y$12$KicAYtxg.xPBfMWVd9T/Je38Cmw1QcI70kW91CMD9L0zkpaR3YRpy';

    private array $serverBackup;

    protected function setUp(): void
    {
        $this->serverBackup = $_SERVER;
        $_SERVER['HTTP_HOST'] = 'example.test';
        $_SERVER['SCRIPT_NAME'] = '/index.php';
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->serverBackup;
        $instance = new ReflectionProperty(SessionAuth::class, 'instance');
        $instance->setValue(null, null);
    }

    // A provider holding one user, that records what would be written.
    private function userProvider(?User &$written): UserProviderInterface
    {
        $stored = new User();
        $stored->setAttributes(['_id' => self::ID, '_created' => 1700000000, '_modified' => 1700000000, 'userName' => 'someone', 'passwordHash' => self::HASH]);
        $userProvider = $this->createStub(UserProviderInterface::class);
        $userProvider->method('exists')->willReturnCallback(fn(string $attribute, string $value): bool => $attribute === 'id' && $value === self::ID);
        $userProvider->method('read')->willReturn($stored);
        $write = function (User $user) use (&$written): User {
            $written = clone $user;
            $user->setAttributes(['_created' => 1700000000, '_modified' => 1700000000]);
            return $user;
        };
        $userProvider->method('create')->willReturnCallback($write);
        $userProvider->method('update')->willReturnCallback($write);
        return $userProvider;
    }

    private function scim(UserProviderInterface $userProvider, ?GroupProviderInterface $groupProvider = null): SCIM
    {
        return new SCIM($userProvider, $groupProvider ?? $this->createStub(GroupProviderInterface::class), false);
    }

    private static function user(array $attributes): string
    {
        return json_encode($attributes + ['schemas' => [User::SCHEMA], 'userName' => 'someone']);
    }

    private function assertBadRequest(callable $call): void
    {
        ob_start();
        try {
            $call();
        } catch (SCIMException $e) {
            $this->assertSame(400, $e->getStatus(), $e->getMessage());
            return;
        } finally {
            ob_end_clean();
        }
        $this->fail('Expected the request to be refused');
    }

    public function testAnAttributeCannotBeSmuggledInAsASchema(): void
    {
        $written = null;
        $scim = $this->scim($this->userProvider($written));
        foreach (['passwordHash' => self::HASH, '_id' => self::OTHER_ID, 'loginAttempts' => 5, 'customAttributes' => ['a' => 1]] as $name => $value) {
            $body = self::user(['schemas' => [User::SCHEMA, $name], $name => $value]);
            $this->assertBadRequest(fn() => $scim->createUser($body));
            $this->assertBadRequest(fn() => $scim->putUser($body, self::ID));
        }
        $this->assertNull($written);
    }

    public function testAnUnknownSchemaIsRefused(): void
    {
        $written = null;
        $body = self::user(['schemas' => [User::SCHEMA, 'urn:example:unknown'], 'urn:example:unknown' => ['a' => 1]]);

        $this->assertBadRequest(fn() => $this->scim($this->userProvider($written))->createUser($body));
    }

    public function testTheEnterpriseExtensionIsAcceptedButNotStored(): void
    {
        // Identity providers send it with every user.
        $enterprise = 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User';
        $written = null;
        $this->expectOutputRegex('/"userName":"someone"/');
        $this->scim($this->userProvider($written))->createUser(self::user(['schemas' => [User::SCHEMA, $enterprise], $enterprise => ['department' => 'x']]));

        $this->assertSame([], $written->getCustomAttributes());
    }

    public function testManagedFieldsAreIgnoredByTheUserEntity(): void
    {
        $user = new User();
        $user->setAttributes(['_id' => self::ID, 'passwordHash' => self::HASH]);
        $user->fromSCIM(['_id' => self::OTHER_ID, '_created' => 1, '_modified' => 1, 'passwordHash' => 'x', 'loginAttempts' => 5, 'schemas' => ['x'], 'displayName' => 'New']);

        $attributes = $user->getAttributes();
        $this->assertSame('New', $attributes['displayName']);
        $this->assertSame(self::ID, $attributes['_id']);
        $this->assertSame(self::HASH, $attributes['passwordHash']);
        $this->assertSame(0, $attributes['loginAttempts']);
        $this->assertSame([User::SCHEMA], $attributes['schemas']);
    }

    public function testManagedFieldsOfAGroupCannotBeSet(): void
    {
        $stored = new Group();
        $stored->setAttributes(['_id' => self::ID, '_created' => 1700000000, '_modified' => 1700000000, 'displayName' => 'Team']);
        $groupProvider = $this->createStub(GroupProviderInterface::class);
        $groupProvider->method('exists')->willReturnCallback(fn(string $attribute, string $value): bool => $attribute === 'id' && $value === self::ID);
        $groupProvider->method('read')->willReturn($stored);
        $written = null;
        $groupProvider->method('update')->willReturnCallback(function (Group $group) use (&$written): Group {
            $written = $group;
            return $group;
        });
        $unused = null;

        $this->expectOutputRegex('/"id":"' . self::ID . '"/');
        $this->scim($this->userProvider($unused), $groupProvider)->putGroup(json_encode([
            'schemas' => [Group::SCHEMA], 'displayName' => 'Team', '_id' => self::OTHER_ID, '_created' => 1,
        ]), self::ID);
        $this->assertSame(self::ID, $written->getId());
    }

    private function groupProvider(?Group &$written): GroupProviderInterface
    {
        $stored = new Group();
        $stored->setAttributes(['_id' => self::ID, '_created' => 1700000000, '_modified' => 1700000000, 'displayName' => 'Team']);
        $groupProvider = $this->createStub(GroupProviderInterface::class);
        $groupProvider->method('exists')->willReturn(true);
        $groupProvider->method('read')->willReturn($stored);
        $write = function (Group $group) use (&$written): Group {
            $written = $group;
            return $group;
        };
        $groupProvider->method('create')->willReturnCallback($write);
        $groupProvider->method('update')->willReturnCallback($write);
        return $groupProvider;
    }

    public function testABodyThatIsNotAnObjectIsRefused(): void
    {
        $user = null;
        $group = null;
        $scim = $this->scim($this->userProvider($user), $this->groupProvider($group));
        foreach (['5', '"text"', 'true', 'null', '[]', '[1]', '', '{'] as $body) {
            $this->assertBadRequest(fn() => $scim->createUser($body));
            $this->assertBadRequest(fn() => $scim->putUser($body, self::ID));
            $this->assertBadRequest(fn() => $scim->patchUser($body, self::ID));
            $this->assertBadRequest(fn() => $scim->createGroup($body));
            $this->assertBadRequest(fn() => $scim->putGroup($body, self::ID));
            $this->assertBadRequest(fn() => $scim->patchGroup($body, self::ID));
        }
        $this->assertNull($user);
        $this->assertNull($group);
    }

    public function testUserAttributesOfTheWrongTypeAreRefused(): void
    {
        $written = null;
        $scim = $this->scim($this->userProvider($written));
        $payloads = [
            ['schemas' => 'urn'],
            ['schemas' => [User::SCHEMA, 5]],
            ['schemas' => [User::SCHEMA, ['x']]],
            ['userName' => ['someone']],
            ['userName' => 5],
            ['userName' => ''],
            ['userName' => null],
            ['displayName' => ['x']],
            ['displayName' => 5],
            ['displayName' => false],
            ['externalId' => ['x']],
            ['password' => ['password']],
            ['password' => 1234567890],
            ['password' => "pass\0word"],
            ['name' => 'Someone'],
            ['name' => ['familyName' => ['x']]],
            ['name' => ['familyName' => 5]],
            ['name' => ['Someone']],
            ['active' => 'yes'],
            ['active' => 2],
            ['active' => [true]],
            ['emails' => 'a@example.com'],
            ['emails' => 5],
            ['emails' => ['a@example.com']],
            ['emails' => ['value' => 'a@example.com']],
            ['emails' => [['type' => 'work']]],
            ['emails' => [['value' => null]]],
            ['emails' => [['value' => ['a@example.com']]]],
            ['phoneNumbers' => ['1']],
            ['groups' => 'x'],
            [User::CUSTOM_SCHEMA => 'x'],
            [User::CUSTOM_SCHEMA => ['a', 'b']],
            [User::CUSTOM_SCHEMA => ['a' => ['b' => 'c']]],
        ];
        foreach ($payloads as $payload) {
            $this->assertBadRequest(fn() => $scim->createUser(self::user($payload)));
            $this->assertBadRequest(fn() => $scim->putUser(self::user($payload), self::ID));
        }
        $this->assertNull($written);
    }

    public function testAnAttributeSentAsNullCountsAsLeftOut(): void
    {
        $written = null;
        $this->expectOutputRegex('/"userName":"someone"/');
        $this->scim($this->userProvider($written))->putUser(self::user(['displayName' => null, 'name' => null, 'emails' => null, 'active' => null, 'password' => null]), self::ID);

        $this->assertTrue($written->isActive());
        $this->assertSame(self::HASH, $written->getAttributes()['passwordHash']);
    }

    public function testGroupAttributesOfTheWrongTypeAreRefused(): void
    {
        $user = null;
        $written = null;
        $scim = $this->scim($this->userProvider($user), $this->groupProvider($written));
        $payloads = [
            ['displayName' => ['Team']],
            ['displayName' => 5],
            ['displayName' => ' '],
            ['displayName' => null],
            ['schemas' => Group::SCHEMA],
            // Reading this one as "no members" would empty the group.
            ['members' => 'x'],
            ['members' => ['value' => self::ID]],
            ['members' => [5]],
            ['members' => [['display' => 'x']]],
            ['members' => [['value' => ['x']]]],
        ];
        foreach ($payloads as $payload) {
            $body = json_encode($payload + ['schemas' => [Group::SCHEMA], 'displayName' => 'Team']);
            $this->assertBadRequest(fn() => $scim->createGroup($body));
            $this->assertBadRequest(fn() => $scim->putGroup($body, self::ID));
        }
        $this->assertNull($written);
    }

    public function testPatchOperationsOfTheWrongTypeAreRefused(): void
    {
        $user = null;
        $group = null;
        $scim = $this->scim($this->userProvider($user), $this->groupProvider($group));
        $patch = fn(array $operation): string => json_encode(['schemas' => ['urn:ietf:params:scim:api:messages:2.0:PatchOp'], 'Operations' => [$operation]]);
        $forBoth = [
            ['op' => 5],
            ['op' => ['replace']],
            ['op' => 'replace', 'path' => 5, 'value' => 'x'],
            ['op' => 'replace', 'path' => ['displayName'], 'value' => 'x'],
            ['op' => 'replace', 'path' => 'displayName', 'value' => ['x']],
            ['op' => 'replace', 'path' => 'displayName', 'value' => 5],
            ['op' => 'replace', 'path' => 'displayName'],
            ['op' => 'replace', 'value' => 'x'],
            ['op' => 'replace', 'value' => ['x']],
        ];
        $forUsers = [
            ['op' => 'replace', 'path' => 'userName', 'value' => ['x']],
            ['op' => 'replace', 'path' => 'userName', 'value' => null],
            ['op' => 'replace', 'path' => 'password', 'value' => ['x']],
            ['op' => 'replace', 'path' => 'name.familyName', 'value' => 5],
            // Read as "not true", this would deactivate the user.
            ['op' => 'replace', 'path' => 'active', 'value' => 'maybe'],
            ['op' => 'replace', 'path' => 'active', 'value' => ['x']],
            ['op' => 'replace', 'path' => 'active'],
            ['op' => 'replace', 'path' => 'emails', 'value' => 5],
            ['op' => 'replace', 'path' => 'emails', 'value' => [['type' => 'work']]],
            ['op' => 'replace', 'path' => 'emails', 'value' => [['value' => 5]]],
        ];
        $forGroups = [
            ['op' => 'replace', 'path' => 'members'],
            ['op' => 'replace', 'path' => 'members', 'value' => 5],
            ['op' => 'add', 'path' => 'members', 'value' => [5]],
            ['op' => 'add', 'path' => 'members', 'value' => [['value' => ['x']]]],
        ];
        foreach ([...$forBoth, ...$forUsers] as $operation) {
            $this->assertBadRequest(fn() => $scim->patchUser($patch($operation), self::ID));
        }
        foreach ([...$forBoth, ...$forGroups] as $operation) {
            $this->assertBadRequest(fn() => $scim->patchGroup($patch($operation), self::ID));
        }
        $this->assertNull($user);
        $this->assertNull($group);
    }

    public function testPatchReadsTheUsualSpellingsOfABoolean(): void
    {
        foreach (['False' => false, 'true' => true, '0' => false, 'on' => true] as $value => $expected) {
            $written = null;
            ob_start();
            $this->scim($this->userProvider($written))->patchUser(json_encode([
                'schemas' => ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
                'Operations' => [['op' => 'replace', 'path' => 'active', 'value' => (string) $value]],
            ]), self::ID);
            ob_end_clean();
            $this->assertSame($expected, $written->isActive());
        }
    }

}
