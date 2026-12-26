<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\Group;
use InStacks\UserAccess\GroupProvider;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProvider;

class UserProviderTest extends TestCase
{
    private UserProvider $userProvider;
    private GroupProvider $groupProvider;
    private User $user;

    protected function setUp(): void
    {
        $this->userProvider = UserProvider::getInstance(['directory' => 'tests/data/users']);
        $this->groupProvider = GroupProvider::getInstance(['directory' => 'tests/data/groups']);
        $this->userProvider->deleteAll();
        $this->groupProvider->deleteAll();
        $this->user = $this->createUser('userid1');
    }

    protected function tearDown(): void
    {
        $this->userProvider->deleteAll();
        $this->groupProvider->deleteAll();
    }

    private function createUser(string $userName): User
    {
        $user = new User();
        $user->setUserName($userName);
        $user->setDisplayName($userName . ' test');
        $user->setEmail($userName . '@example.com');
        $user->setPassword('password1');
        return $this->userProvider->create($user);
    }

    public function testACreatedUserCanBeReadBack(): void
    {
        $user = $this->userProvider->read('id', $this->user->getId());

        $this->assertSame('userid1', $user->getUserName());
        $this->assertSame('userid1 test', $user->getDisplayName());
        $this->assertSame('userid1@example.com', $user->getEmail());
        $this->assertTrue($user->verifyPassword('password1'));
    }

    public function testAUserNameKeepsItsCase(): void
    {
        $this->createUser('USERID_2');

        $this->assertSame('USERID_2', $this->userProvider->read('userName', 'userid_2')->getUserName());
    }

    public function testUsersAreFoundByNameAndEmail(): void
    {
        $this->createUser('userid2');

        $this->assertCount(1, $this->userProvider->find('displayName', 'userid1 TEST '));
        $this->assertCount(1, $this->userProvider->find('email', 'userid1@example.com'));
        $this->assertTrue($this->userProvider->exists('userName', 'userid2'));
        $this->assertFalse($this->userProvider->exists('userName', 'userid3'));
    }

    public function testReadingAnUnknownUserFails(): void
    {
        $this->expectExceptionMessage('EXCEPTION_ENTRY_NOT_EXIST');
        $this->userProvider->read('userName', 'userid3');
    }

    public function testReadAllReturnsEveryUser(): void
    {
        $this->createUser('userid2');

        $this->assertCount(2, $this->userProvider->readAll());
    }

    public function testAnUpdateIsStored(): void
    {
        $this->user->setDisplayName('updated');
        $this->user->setEmail('updated@example.com');
        $this->user->setPasswordHash(User::hashPassword('password1_update'));
        $this->userProvider->update($this->user);
        $user = $this->userProvider->read('id', $this->user->getId());

        $this->assertSame('updated', $user->getDisplayName());
        $this->assertSame('updated@example.com', $user->getEmail());
        $this->assertFalse($user->verifyPassword('password1'));
        $this->assertTrue($user->verifyPassword('password1_update'));
    }

    public function testAnAttributeCanBeEmptied(): void
    {
        $this->user->setDisplayName('');
        $this->userProvider->update($this->user);

        $this->assertSame('', $this->userProvider->read('id', $this->user->getId())->getDisplayName());
    }

    public function testAUserKnowsTheirGroups(): void
    {
        $everyone = new Group();
        $everyone->setDisplayName('Everyone');
        $everyone->addMember($this->user->getId());
        $this->groupProvider->create($everyone);

        $this->assertTrue($this->user->isMemberOf('everyone'));
        $this->assertFalse($this->user->isMemberOf(GroupProvider::ADMINISTRATORS));
        $this->assertFalse($this->user->isMemberOf('Guests'));
    }

    public function testTheAdministratorsGroupAlwaysExists(): void
    {
        $this->assertTrue($this->groupProvider->exists('displayName', GroupProvider::ADMINISTRATORS));
    }

}
