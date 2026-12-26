<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\Group;
use InStacks\UserAccess\GroupProvider;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProvider;

// Names and e-mail addresses identify an account, so the providers keep them
// unique on update as well as on create.
class UniquenessTest extends TestCase
{
    private UserProvider $userProvider;
    private GroupProvider $groupProvider;

    protected function setUp(): void
    {
        $this->userProvider = UserProvider::getInstance(['directory' => 'tests/data/users']);
        $this->groupProvider = GroupProvider::getInstance(['directory' => 'tests/data/groups']);
        $this->userProvider->deleteAll();
        $this->groupProvider->deleteAll();
    }

    protected function tearDown(): void
    {
        $this->userProvider->deleteAll();
        $this->groupProvider->deleteAll();
    }

    private function createUser(string $userName, string $email = ''): User
    {
        $user = new User();
        $user->setUserName($userName);
        $user->setEmail($email);
        return $this->userProvider->create($user);
    }

    private function createGroup(string $displayName): Group
    {
        $group = new Group();
        $group->setDisplayName($displayName);
        return $this->groupProvider->create($group);
    }

    public function testAUserCannotBeRenamedToATakenName(): void
    {
        $this->createUser('anna');
        $bert = $this->createUser('bert');
        $bert->setUserName('Anna');

        try {
            $this->userProvider->update($bert);
            $this->fail('The rename must be refused');
        } catch (Exception $e) {
            $this->assertSame('EXCEPTION_USER_ALREADY_EXIST', $e->getMessage());
        }
        $this->assertSame('bert', $this->userProvider->read('id', $bert->getId())->getUserName());
    }

    public function testAUserCanKeepOrRespellTheirOwnName(): void
    {
        $anna = $this->createUser('anna', 'anna@example.com');
        $anna->setDisplayName('Anna');
        $this->userProvider->update($anna);
        $anna->setUserName('Anna');
        $this->userProvider->update($anna);

        $this->assertSame('Anna', $this->userProvider->read('id', $anna->getId())->getUserName());
    }

    public function testAnEmailAddressCannotBeTakenOver(): void
    {
        $this->createUser('anna', 'anna@example.com');
        $bert = $this->createUser('bert', 'bert@example.com');
        $bert->setEmail('anna@example.com');

        $this->expectExceptionMessage('EXCEPTION_DUPLICATE_EMAIL');
        $this->userProvider->update($bert);
    }

    // Either one signs a user in, so one user's name must not be another's
    // e-mail address.
    public function testAUserNameCannotBeAnotherUsersEmailAddress(): void
    {
        $this->createUser('anna', 'anna@example.com');

        $this->expectExceptionMessage('EXCEPTION_USER_ALREADY_EXIST');
        $this->createUser('Anna@example.com');
    }

    public function testAnEmailAddressCannotBeAnotherUsersName(): void
    {
        $this->createUser('anna@example.com');
        $bert = $this->createUser('bert');
        $bert->setEmail('anna@example.com');

        $this->expectExceptionMessage('EXCEPTION_DUPLICATE_EMAIL');
        $this->userProvider->update($bert);
    }

    public function testAUserNameCanBeTheUsersOwnEmailAddress(): void
    {
        $user = $this->createUser('anna@example.com', 'anna@example.com');
        $user->setUserName('anna@example.org');
        $user->setEmail('anna@example.org');

        $this->assertSame('anna@example.org', $this->userProvider->update($user)->getEmail());
    }

    // Two accounts with one name, as an earlier version could store them, have
    // to stay editable, or the clash could never be resolved.
    public function testAnExistingDuplicateCanStillBeEditedAndRenamed(): void
    {
        $this->createUser('anna');
        $bert = $this->createUser('bert');
        $file = 'tests/data/users/' . $bert->getId() . '.json';
        file_put_contents($file, str_replace('"bert"', '"anna"', file_get_contents($file)));

        $duplicate = $this->userProvider->read('id', $bert->getId());
        $duplicate->setDisplayName('Bert');
        $this->userProvider->update($duplicate);
        $duplicate->setUserName('bert');
        $this->userProvider->update($duplicate);

        $this->assertCount(1, $this->userProvider->find('userName', 'anna'));
    }

    public function testAGroupCannotBeRenamedToATakenName(): void
    {
        $this->createGroup('Editors');
        $guests = $this->createGroup('Guests');
        $guests->setDisplayName('editors');

        $this->expectExceptionMessage('EXCEPTION_GROUP_ALREADY_EXIST');
        $this->groupProvider->update($guests);
    }

    public function testAGroupCanKeepItsName(): void
    {
        $guests = $this->createGroup('Guests');
        $guests->setDisplayName('guests');

        $this->assertSame('guests', $this->groupProvider->update($guests)->getDisplayName());
    }

}
