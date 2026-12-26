<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\Group;
use InStacks\UserAccess\GroupProvider;
use InStacks\UserAccess\Passkey;
use InStacks\UserAccess\PasskeyProvider;
use InStacks\UserAccess\SessionAuth;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProvider;

// One file that cannot be read must not take every other account with it.
class DamagedStoreTest extends TestCase
{
    private const USERS = 'tests/data/users/';
    private const GROUPS = 'tests/data/groups/';
    private const PASSKEYS = 'tests/data/passkeys/';
    private const BROKEN = '00000000-0000-4000-8000-000000000001';

    private UserProvider $users;
    private GroupProvider $groups;

    protected function setUp(): void
    {
        $_SESSION = [];
        $_SERVER['REMOTE_ADDR'] = 'test-' . uniqid();
        $this->users = UserProvider::getInstance(['directory' => self::USERS]);
        $this->groups = GroupProvider::getInstance(['directory' => self::GROUPS]);
        $this->users->deleteAll();
        $this->groups->deleteAll();
    }

    protected function tearDown(): void
    {
        $this->groups->deleteAll();
        $this->users->deleteAll();
        PasskeyProvider::getInstance(['directory' => self::PASSKEYS])->deleteAll();
        (new ReflectionProperty(SessionAuth::class, 'instance'))->setValue(null, null);
        unset($_SERVER['REMOTE_ADDR']);
        $_SESSION = [];
    }

    private function errorLogOf(callable $action): string
    {
        $file = (string) tempnam(sys_get_temp_dir(), 'ua');
        $previous = (string) ini_set('error_log', $file);
        try {
            $action();
            return (string) file_get_contents($file);
        } finally {
            ini_set('error_log', $previous);
            unlink($file);
        }
    }

    private function createUser(string $userName): User
    {
        $user = new User();
        $user->setUserName($userName);
        $user->setEmail($userName . '@example.com');
        $user->setPassword('password');
        return $this->users->create($user);
    }

    // What a crash in the middle of a write, a full disk or a manual edit
    // leaves behind.
    private static function damagedContents(): array
    {
        return [
            'empty' => '',
            'truncated' => '{"_id": "' . self::BROKEN . '", "userName": "bro',
            'not an object' => '5',
            'no attributes' => '{}',
            'no user name' => json_encode(['_id' => self::BROKEN, 'userName' => '']),
            'wrong type' => json_encode(['_id' => self::BROKEN, 'userName' => ['broken']]),
            'the id of another file' => json_encode(['_id' => '00000000-0000-4000-8000-000000000002', 'userName' => 'broken']),
        ];
    }

    private function assertStoreDamaged(callable $write, string $message): void
    {
        try {
            $write();
        } catch (Exception $e) {
            $this->assertSame('EXCEPTION_STORE_DAMAGED', $e->getMessage(), $message);
            return;
        }
        $this->fail($message . ': the write was accepted');
    }

    public function testOtherUsersAreStillFoundAndSignIn(): void
    {
        $id = $this->createUser('someone')->getId();
        $auth = SessionAuth::getInstance($this->users, $this->groups);
        foreach (self::damagedContents() as $case => $content) {
            file_put_contents(self::USERS . self::BROKEN . '.json', $content);

            $this->assertCount(1, $this->users->readAll(), $case);
            $this->assertSame($id, $this->users->read('userName', 'someone')->getId(), $case);
            $this->assertFalse($this->users->exists('id', self::BROKEN), $case);
            $this->assertTrue($auth->login('someone', 'password', $auth->getCsrfToken()), $case);
            $auth->logout();
        }
    }

    public function testADamagedFileIsLoggedOnceByName(): void
    {
        file_put_contents(self::USERS . self::BROKEN . '.json', '');
        $log = $this->errorLogOf(function () {
            $this->users->readAll();
            $this->users->readAll();
        });

        $this->assertSame(1, substr_count($log, 'skipping the unreadable file'));
    }

    public function testNoNameIsTreatedAsFreeWhileAFileIsUnreadable(): void
    {
        $someone = $this->createUser('someone');
        foreach (self::damagedContents() as $case => $content) {
            file_put_contents(self::USERS . self::BROKEN . '.json', $content);

            $this->assertStoreDamaged(fn() => $this->createUser('broken'), $case);
            $renamed = $this->users->read('id', $someone->getId());
            $renamed->setUserName('broken');
            $this->assertStoreDamaged(fn() => $this->users->update($renamed), $case);
            $moved = $this->users->read('id', $someone->getId());
            $moved->setEmail('broken@example.com');
            $this->assertStoreDamaged(fn() => $this->users->update($moved), $case);
        }
        unlink(self::USERS . self::BROKEN . '.json');

        $this->assertSame('broken', $this->createUser('broken')->getUserName());
    }

    public function testChangesThatClaimNoNameStillWork(): void
    {
        $someone = $this->createUser('someone');
        file_put_contents(self::USERS . self::BROKEN . '.json', '');
        $someone->setDisplayName('Someone');
        $this->users->update($someone);

        $this->assertSame('Someone', $this->users->read('id', $someone->getId())->getDisplayName());
        $this->users->delete($someone->getId());
        $this->assertCount(0, $this->users->readAll());
    }

    public function testAMemberWhoseFileIsUnreadableStaysInTheGroup(): void
    {
        $someone = $this->createUser('someone');
        $group = new Group();
        $group->setDisplayName('Team');
        $group->setMembers([$someone->getId()]);
        $group = $this->groups->create($group);
        $file = self::USERS . $someone->getId() . '.json';
        $content = (string) file_get_contents($file);
        file_put_contents($file, '');
        $group = $this->groups->read('id', $group->getId());
        $group->setDisplayName('Crew');
        $this->groups->update($group);
        file_put_contents($file, $content);

        $this->assertTrue($this->groups->read('displayName', 'Crew')->hasMember($someone->getId()));
    }

    public function testADamagedAdministratorsGroupIsNotReplaced(): void
    {
        $administrators = $this->groups->read('displayName', GroupProvider::ADMINISTRATORS);
        file_put_contents(self::GROUPS . $administrators->getId() . '.json', '');
        $instance = new ReflectionProperty(GroupProvider::class, 'instance');
        $instance->setValue(null, null);
        $log = $this->errorLogOf(function () {
            $this->groups = GroupProvider::getInstance(['directory' => self::GROUPS]);
        });

        $this->assertCount(0, $this->groups->readAll());
        $this->assertFalse($this->createUser('someone')->isAdmin());
        $this->assertStringContainsString($administrators->getId(), $log);
    }

    public function testADamagedGroupDoesNotStopTheOthers(): void
    {
        file_put_contents(self::GROUPS . self::BROKEN . '.json', '{"displayName"');

        $this->assertTrue($this->groups->exists('displayName', GroupProvider::ADMINISTRATORS));
        $group = new Group();
        $group->setDisplayName('Team');
        $this->assertStoreDamaged(fn() => $this->groups->create($group), 'group');
    }

    public function testADamagedPasskeyDoesNotStopTheOthers(): void
    {
        $passkeys = PasskeyProvider::getInstance(['directory' => self::PASSKEYS]);
        $passkeys->deleteAll();
        $passkey = new Passkey();
        $passkey->setCredentialId('AQID');
        $passkey->setPublicKey('AQID');
        $passkey->setUserId(self::BROKEN);
        $passkeys->create($passkey);
        file_put_contents(self::PASSKEYS . self::BROKEN . '.json', '');

        $this->assertCount(1, $passkeys->readAll());
        $this->assertTrue($passkeys->exists('credentialId', 'AQID'));
    }

    // Without a configured directory both kinds of document share one.
    public function testGroupsInTheSameDirectoryAreNeitherUsersNorDamage(): void
    {
        file_put_contents(self::USERS . self::BROKEN . '.json', json_encode(['_id' => self::BROKEN, 'schemas' => [Group::SCHEMA], 'displayName' => 'Team', 'members' => []]));

        $this->assertCount(0, $this->users->readAll());
        $this->assertSame('someone', $this->createUser('someone')->getUserName());
    }

    public function testAUserWithoutANameIsNotStored(): void
    {
        $this->expectExceptionMessage('EXCEPTION_INVALID_USER_NAME');
        $this->users->create(new User());
    }

}
