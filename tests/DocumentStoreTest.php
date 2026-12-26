<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProvider;

// A stored file is replaced in one step, so a reader never sees half of one and
// a write that fails leaves the old one as it was.
class DocumentStoreTest extends TestCase
{
    private const DIRECTORY = 'tests/data/users';

    private UserProvider $provider;

    protected function setUp(): void
    {
        $this->provider = UserProvider::getInstance(['directory' => self::DIRECTORY]);
        $this->provider->deleteAll();
    }

    protected function tearDown(): void
    {
        $this->provider->deleteAll();
    }

    private function createUser(): User
    {
        $user = new User();
        $user->setUserName('someone');
        $user->setDisplayName('Someone');
        return $this->provider->create($user);
    }

    private static function file(User $user): string
    {
        return self::DIRECTORY . '/' . $user->getId() . '.json';
    }

    public function testAnUpdateReplacesTheFile(): void
    {
        $user = $this->createUser();
        // A handle on the old file: what is read from it must not change.
        $handle = fopen(self::file($user), 'r');
        $before = file_get_contents(self::file($user));
        $user->setDisplayName('Changed');
        $user = $this->provider->update($user);

        $this->assertSame($before, stream_get_contents($handle));
        $this->assertSame('Changed', $this->provider->read('id', $user->getId())->getDisplayName());
        fclose($handle);
    }

    public function testAFailedWriteLeavesTheOldFile(): void
    {
        $user = $this->createUser();
        $before = file_get_contents(self::file($user));
        // JSON cannot hold this.
        $user->setDisplayName("\xff");
        try {
            $this->provider->update($user);
            $this->fail('The write must fail');
        } catch (RuntimeException) {
        }

        $this->assertSame($before, file_get_contents(self::file($user)));
    }

    public function testNothingIsLeftBehind(): void
    {
        $user = $this->createUser();
        $user->setDisplayName("\xff");
        try {
            $this->provider->update($user);
        } catch (RuntimeException) {
        }

        $this->assertSame([self::file($user)], glob(self::DIRECTORY . '/*.json'));
        $this->assertSame([], glob(self::DIRECTORY . '/.*.tmp'));
    }

    public function testAnUpdateKeepsThePermissionsOfTheFile(): void
    {
        $user = $this->createUser();
        chmod(self::file($user), 0600);
        $this->provider->update($user);
        clearstatcache();

        $this->assertSame(0600, fileperms(self::file($user)) & 0777);
    }

    public function testAnUpdateKeepsWhatThisLibraryDoesNotKnow(): void
    {
        $user = $this->createUser();
        $document = json_decode((string) file_get_contents(self::file($user)), true);
        file_put_contents(self::file($user), json_encode($document + ['hostField' => 'kept']));
        $this->provider->update($user);

        $this->assertSame('kept', json_decode((string) file_get_contents(self::file($user)), true)['hostField']);
    }

}
