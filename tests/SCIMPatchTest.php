<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\Group;
use InStacks\UserAccess\GroupProviderInterface;
use InStacks\UserAccess\SCIM;
use InStacks\UserAccess\SCIMException;
use InStacks\UserAccess\SessionAuth;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProvider;
use InStacks\UserAccess\UserProviderInterface;

// Which PATCH paths are understood, and what each of them changes.
class SCIMPatchTest extends TestCase
{
    private const ID = '11111111-1111-1111-1111-111111111111';

    private array $serverBackup;
    /** @var list<string> */
    private array $members = [];

    protected function setUp(): void
    {
        $this->serverBackup = $_SERVER;
        $_SESSION = [];
        $_SERVER['HTTP_HOST'] = 'example.test';
        $_SERVER['SCRIPT_NAME'] = '/index.php';
        (new ReflectionProperty(SessionAuth::class, 'instance'))->setValue(null, null);
        // Group looks its members up in the store.
        $userProvider = UserProvider::getInstance(['directory' => 'tests/data/users']);
        $userProvider->deleteAll();
        foreach (['anna', 'bert', 'carl'] as $name) {
            $user = new User();
            $user->setUserName($name);
            $this->members[] = $userProvider->create($user)->getId();
        }
    }

    protected function tearDown(): void
    {
        UserProvider::getInstance()->deleteAll();
        $_SERVER = $this->serverBackup;
        (new ReflectionProperty(SessionAuth::class, 'instance'))->setValue(null, null);
    }

    private static function body(array $operations): string
    {
        return json_encode(['schemas' => ['urn:ietf:params:scim:api:messages:2.0:PatchOp'], 'Operations' => $operations]);
    }

    private function patchUser(array ...$operations): User
    {
        $user = new User();
        $user->setAttributes([
            '_id' => self::ID, '_created' => 1700000000, '_modified' => 1700000000, 'userName' => 'someone', 'displayName' => 'Someone',
            'familyName' => 'One', 'givenName' => 'Some', 'email' => 'someone@example.com',
        ]);
        $userProvider = $this->createStub(UserProviderInterface::class);
        $userProvider->method('exists')->willReturn(true);
        $userProvider->method('read')->willReturn($user);
        $userProvider->method('update')->willReturnArgument(0);
        ob_start();
        try {
            (new SCIM($userProvider, $this->createStub(GroupProviderInterface::class), false))->patchUser(self::body($operations), self::ID);
        } finally {
            ob_end_clean();
        }
        return $user;
    }

    // Returns the names of the members a group of anna and bert has afterwards.
    private function patchMembers(array ...$operations): string
    {
        $group = new Group();
        $group->setAttributes(['_id' => self::ID, '_created' => 1700000000, '_modified' => 1700000000, 'displayName' => 'Team', 'members' => [$this->members[0], $this->members[1]]]);
        $groupProvider = $this->createStub(GroupProviderInterface::class);
        $groupProvider->method('exists')->willReturn(true);
        $groupProvider->method('read')->willReturn($group);
        $groupProvider->method('update')->willReturnArgument(0);
        ob_start();
        try {
            (new SCIM($this->createStub(UserProviderInterface::class), $groupProvider, false))->patchGroup(self::body($operations), self::ID);
        } finally {
            ob_end_clean();
        }
        return implode(' ', array_map(fn(string $id): string => UserProvider::getInstance()->read('id', $id)->getUserName(), $group->getMembers()));
    }

    public function testPathsAreCaseInsensitiveAndMayNameTheCoreSchema(): void
    {
        foreach (['displayName', 'DISPLAYNAME', User::SCHEMA . ':displayName'] as $path) {
            $this->assertSame('New', $this->patchUser(['op' => 'Replace', 'path' => $path, 'value' => 'New'])->getDisplayName());
            $this->assertSame('', $this->patchUser(['op' => 'remove', 'path' => $path])->getDisplayName());
        }
    }

    public function testTheNameCanBeChangedAsAWhole(): void
    {
        $user = $this->patchUser(['op' => 'replace', 'path' => 'name', 'value' => ['familyName' => 'New', 'formatted' => 'Some New']]);
        $this->assertSame(['New', 'Some'], [$user->getFamilyName(), $user->getGivenName()]);
        $user = $this->patchUser(['op' => 'replace', 'value' => ['name' => ['givenName' => 'New'], 'name.familyName' => 'Newer']]);
        $this->assertSame(['Newer', 'New'], [$user->getFamilyName(), $user->getGivenName()]);
        $user = $this->patchUser(['op' => 'remove', 'path' => 'name']);
        $this->assertSame(['', ''], [$user->getFamilyName(), $user->getGivenName()]);
    }

    public function testEveryPathToTheEmailAddressWorks(): void
    {
        $list = [['value' => 'old@example.com'], ['value' => 'new@example.com', 'primary' => true]];
        $values = ['emails' => $list, 'emails.value' => 'new@example.com', 'emails[type eq "work"].value' => 'new@example.com', 'emails[primary eq true].value' => 'new@example.com'];
        foreach ($values as $path => $value) {
            $this->assertSame('new@example.com', $this->patchUser(['op' => 'replace', 'path' => $path, 'value' => $value])->getEmail(), $path);
            $this->assertSame('', $this->patchUser(['op' => 'remove', 'path' => $path])->getEmail(), $path);
        }
        $this->assertSame('', $this->patchUser(['op' => 'replace', 'path' => 'emails', 'value' => []])->getEmail());
    }

    public function testAnotherEmailAddressIsNotTakenForTheOnlyOne(): void
    {
        $this->expectException(SCIMException::class);
        $this->patchUser(['op' => 'remove', 'path' => 'emails[type eq "home"]']);
    }

    public function testAWholeResourceCanBeSentBackWithoutAPath(): void
    {
        $user = $this->patchUser(['op' => 'replace', 'value' => ['schemas' => [User::SCHEMA], 'id' => 'other', 'externalId' => 'x', 'meta' => [], 'displayName' => 'New']]);

        $this->assertSame([self::ID, 'New'], [$user->getId(), $user->getDisplayName()]);
    }

    public function testOneMemberCanBeRemovedByFilter(): void
    {
        $this->assertSame('bert', $this->patchMembers(['op' => 'remove', 'path' => 'members[value eq "' . $this->members[0] . '"]']));
        $this->assertSame('bert', $this->patchMembers(['op' => 'remove', 'path' => 'Members[Value EQ "' . strtoupper($this->members[0]) . '"]']));
    }

    // Every one of these used to mean "all members" or "a member of my choice".
    public function testAnUnsupportedMemberFilterChangesNothing(): void
    {
        $id = $this->members[0];
        $operations = [
            ['op' => 'remove', 'path' => 'members[display eq "anna"]'],
            ['op' => 'remove', 'path' => 'members[value ne "' . $id . '"]'],
            ['op' => 'remove', 'path' => 'members[value eq "' . $id . '"].display'],
            ['op' => 'remove', 'path' => 'members[]'],
            ['op' => 'replace', 'path' => 'members[value eq "' . $id . '"]', 'value' => []],
        ];
        foreach ($operations as $operation) {
            try {
                $this->patchMembers($operation);
                $this->fail('Accepted: ' . $operation['path']);
            } catch (SCIMException $e) {
                $this->assertSame(400, $e->getStatus());
            }
        }
    }

    public function testAddingMembersWithoutAPathKeepsTheOthers(): void
    {
        $this->assertSame('anna bert carl', $this->patchMembers(['op' => 'add', 'value' => ['members' => [['value' => $this->members[2]]]]]));
        $this->assertSame('carl', $this->patchMembers(['op' => 'replace', 'value' => ['id' => self::ID, 'members' => [['value' => $this->members[2]]]]]));
    }

    public function testRemovingMembers(): void
    {
        $this->assertSame('anna', $this->patchMembers(['op' => 'remove', 'path' => 'members', 'value' => [['value' => $this->members[1]]]]));
        $this->assertSame('', $this->patchMembers(['op' => 'remove', 'path' => 'members']));
    }

}
