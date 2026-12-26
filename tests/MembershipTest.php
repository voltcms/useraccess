<?php

use \PHPUnit\Framework\TestCase;
use \InStacks\UserAccess\User;
use \InStacks\UserAccess\Group;
use \InStacks\UserAccess\UserProvider;
use \InStacks\UserAccess\GroupProvider;
use InStacks\UserAccess\SessionAuth;
use InStacks\UserAccess\Utils;

class MembershipTest extends TestCase
{

    public function testDeletingUserRemovesGroupMembership()
    {
        $userProvider = UserProvider::getInstance(['directory' => 'tests/data/users']);
        $groupProvider = GroupProvider::getInstance(['directory' => 'tests/data/groups']);

        $userProvider->deleteAll();
        $groupProvider->deleteAll();

        $user = new User();
        $user->setUserName('memberuser');
        $user->setDisplayName('Member User');
        $user->setPassword('password');
        $user = $userProvider->create($user);

        $group = new Group();
        $group->setDisplayName('Team');
        $group = $groupProvider->create($group);
        $group->addMember($user->getId());
        $groupProvider->update($group);

        // Also add to the auto-created Administrators group, which has to keep
        // another member.
        $other = new User();
        $other->setUserName('otheradmin');
        $other = $userProvider->create($other);
        $admins = $groupProvider->read('displayName', 'Administrators');
        $admins->addMember($other->getId());
        $admins->addMember($user->getId());
        $groupProvider->update($admins);

        $group = $groupProvider->read('id', $group->getId());
        $admins = $groupProvider->read('displayName', 'Administrators');
        $this->assertTrue($group->hasMember($user->getId()));
        $this->assertTrue($admins->hasMember($user->getId()));

        // Deleting the user must strip them from every group.
        $userProvider->delete($user->getId());

        $group = $groupProvider->read('id', $group->getId());
        $admins = $groupProvider->read('displayName', 'Administrators');
        $this->assertFalse($group->hasMember($user->getId()));
        $this->assertFalse($admins->hasMember($user->getId()));

        $userProvider->deleteAll();
        $groupProvider->deleteAll();
    }

    public function testMembershipWorksForGroupNamesInAnyScript(): void
    {
        $userProvider = UserProvider::getInstance(['directory' => 'tests/data/users']);
        $groupProvider = GroupProvider::getInstance(['directory' => 'tests/data/groups']);
        $userProvider->deleteAll();
        $groupProvider->deleteAll();
        $sessionBackup = $_SESSION ?? null;
        $instance = new ReflectionProperty(SessionAuth::class, 'instance');
        $instance->setValue(null, null);

        $user = new User();
        $user->setUserName('member');
        $user->setPassword('password');
        $user = $userProvider->create($user);
        foreach (['Редакторы', '編集者', '!'] as $name) {
            $group = new Group();
            $group->setDisplayName($name);
            $group->addMember($user->getId());
            $groupProvider->create($group);
        }
        $sessionAuth = SessionAuth::getInstance($userProvider, $groupProvider);
        $sessionAuth->login('member', 'password', $sessionAuth->getCsrfToken());

        try {
            foreach (['Редакторы', '編集者', '!', ' ! '] as $name) {
                $this->assertTrue($sessionAuth->isMemberOfGroup($name), $name);
                $this->assertFalse(Utils::isContentVisible($sessionAuth, Utils::ACCESS_STATUS_LOGGED_IN_NOT_MEMBER_OF_GROUP, '', $name), $name);
            }
            foreach (['Читатели', '', ' '] as $name) {
                $this->assertFalse($sessionAuth->isMemberOfGroup($name), $name);
            }
        } finally {
            $instance->setValue(null, null);
            $_SESSION = $sessionBackup ?? [];
            $userProvider->deleteAll();
            $groupProvider->deleteAll();
        }
    }

}
