<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\Group;
use InStacks\UserAccess\GroupProvider;
use InStacks\UserAccess\GroupProviderInterface;
use InStacks\UserAccess\SCIM;
use InStacks\UserAccess\SCIMException;
use InStacks\UserAccess\SessionAuth;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProvider;
use InStacks\UserAccess\UserProviderInterface;

// The Administrators group decides who may manage accounts, so it keeps its
// name, and at least one member who can sign in.
class AdministratorGuardTest extends TestCase
{
    private UserProvider $userProvider;
    private GroupProvider $groupProvider;
    private User $admin;

    protected function setUp(): void
    {
        $this->userProvider = UserProvider::getInstance(['directory' => 'tests/data/users']);
        $this->groupProvider = GroupProvider::getInstance(['directory' => 'tests/data/groups']);
        $this->userProvider->deleteAll();
        $this->groupProvider->deleteAll();
        $this->admin = $this->createUser('admin');
        $this->setAdministrators([$this->admin->getId()]);
    }

    protected function tearDown(): void
    {
        $this->userProvider->deleteAll();
        $this->groupProvider->deleteAll();
    }

    private function createUser(string $userName, bool $active = true): User
    {
        $user = new User();
        $user->setUserName($userName);
        $user->setActive($active);
        return $this->userProvider->create($user);
    }

    private function administrators(): Group
    {
        return $this->groupProvider->read('displayName', 'Administrators');
    }

    private function setAdministrators(array $ids): void
    {
        $group = $this->administrators();
        $group->setMembers($ids);
        $this->groupProvider->update($group);
    }

    private function assertThrows(string $code, callable $call): void
    {
        try {
            $call();
        } catch (Exception $e) {
            $this->assertSame($code, $e->getMessage());
            $this->assertTrue($this->userProvider->read('userName', 'admin')->isActive());
            $this->assertTrue($this->userProvider->read('userName', 'admin')->isAdmin());
            return;
        }
        $this->fail('Expected ' . $code);
    }

    public function testTheAdministratorsGroupCannotBeRenamed(): void
    {
        $group = $this->administrators();
        $group->setDisplayName('Staff');

        $this->assertThrows('EXCEPTION_BUILTIN_GROUP', fn() => $this->groupProvider->update($group));
    }

    public function testTheAdministratorsGroupCannotBeDeleted(): void
    {
        $this->assertThrows('EXCEPTION_BUILTIN_GROUP', fn() => $this->groupProvider->delete($this->administrators()->getId()));
    }

    public function testTheLastActiveAdministratorCannotBeDeactivated(): void
    {
        // Neither of these could take over.
        $this->createUser('bystander');
        $inactive = $this->createUser('inactive', false);
        $this->setAdministrators([$this->admin->getId(), $inactive->getId()]);
        $this->admin->setActive(false);

        $this->assertThrows('EXCEPTION_LAST_ADMIN', fn() => $this->userProvider->update($this->admin));
    }

    public function testTheLastActiveAdministratorCannotBeDeleted(): void
    {
        $this->assertThrows('EXCEPTION_LAST_ADMIN', fn() => $this->userProvider->delete($this->admin->getId()));
    }

    // A file written by other means may list a member twice.
    public function testAnAdministratorListedTwiceCountsOnce(): void
    {
        $group = $this->administrators();
        $group->setAttributes(['members' => [$this->admin->getId(), $this->admin->getId()]]);
        $this->groupProvider->update($group);

        $this->assertThrows('EXCEPTION_LAST_ADMIN', fn() => $this->userProvider->delete($this->admin->getId()));
    }

    public function testTheLastActiveAdministratorCannotLeaveTheGroup(): void
    {
        $inactive = $this->createUser('inactive', false);

        $this->assertThrows('EXCEPTION_LAST_ADMIN', fn() => $this->setAdministrators([]));
        $this->assertThrows('EXCEPTION_LAST_ADMIN', fn() => $this->setAdministrators([$inactive->getId()]));
    }

    public function testOneOfTwoAdministratorsCanGo(): void
    {
        $second = $this->createUser('second');
        $this->setAdministrators([$this->admin->getId(), $second->getId()]);
        $this->userProvider->delete($second->getId());

        $this->assertSame([$this->admin->getId()], $this->administrators()->getMembers());
    }

    public function testAnInactiveAdministratorCanBeRemoved(): void
    {
        $inactive = $this->createUser('inactive', false);
        $this->setAdministrators([$this->admin->getId(), $inactive->getId()]);
        $this->setAdministrators([$this->admin->getId()]);
        $this->userProvider->delete($inactive->getId());

        $this->assertFalse($this->userProvider->exists('userName', 'inactive'));
    }

    public function testAnEmptyAdministratorsGroupStaysEditable(): void
    {
        // Before the first administrator is added there is nobody to protect.
        $this->groupProvider->deleteAll();
        $group = $this->administrators();
        $group->setMembers([$this->createUser('inactive', false)->getId()]);

        $this->assertCount(1, $this->groupProvider->update($group)->getMembers());
    }

    public function testScimReportsTheRefusals(): void
    {
        $stored = new Group();
        $stored->setAttributes(['_id' => '11111111-1111-1111-1111-111111111111', 'displayName' => 'Administrators']);
        $body = json_encode(['schemas' => [Group::SCHEMA], 'displayName' => 'Staff']);
        foreach (['EXCEPTION_BUILTIN_GROUP' => 403, 'EXCEPTION_LAST_ADMIN' => 409] as $code => $status) {
            $groupProvider = $this->createStub(GroupProviderInterface::class);
            $groupProvider->method('exists')->willReturn(true);
            $groupProvider->method('read')->willReturn($stored);
            $groupProvider->method('update')->willThrowException(new Exception($code));
            try {
                (new SCIM($this->createStub(UserProviderInterface::class), $groupProvider, false))->putGroup($body, $stored->getId());
                $this->fail('Expected ' . $status);
            } catch (SCIMException $e) {
                $this->assertSame($status, $e->getStatus());
                $this->assertStringNotContainsString('EXCEPTION_', $e->getMessage());
            } finally {
                (new ReflectionProperty(SessionAuth::class, 'instance'))->setValue(null, null);
            }
        }
    }

}
