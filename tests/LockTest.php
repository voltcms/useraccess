<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\Lock;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProvider;

class LockTest extends TestCase
{
    private const USERS = 'tests/data/users';
    private const OTHER = 'tests/data/lock';

    protected function setUp(): void
    {
        UserProvider::getInstance(['directory' => self::USERS])->deleteAll();
        if (!is_dir(self::OTHER)) {
            mkdir(self::OTHER, 0755, true);
        }
    }

    protected function tearDown(): void
    {
        Lock::setDirectory(null);
        UserProvider::getInstance()->deleteAll();
    }

    // Asks the way another process would, through a file handle of its own.
    private static function isLocked(string $directory): bool
    {
        $handle = fopen($directory . '/.lock', 'c');
        $free = flock($handle, LOCK_EX | LOCK_NB);
        fclose($handle);
        return !$free;
    }

    public function testTheLockIsInTheDataDirectory(): void
    {
        $during = Lock::exclusive(fn(): bool => self::isLocked(self::USERS));

        $this->assertTrue($during);
        $this->assertFalse(self::isLocked(self::USERS));
    }

    public function testTheDirectoryCanBeConfigured(): void
    {
        Lock::setDirectory(self::OTHER);
        $during = Lock::exclusive(fn(): array => [self::isLocked(self::OTHER), self::isLocked(self::USERS)]);

        $this->assertSame([true, false], $during);
        $this->assertFalse(self::isLocked(self::OTHER));
    }

    public function testANestedCallKeepsTheLock(): void
    {
        $during = Lock::exclusive(function (): bool {
            Lock::exclusive(fn(): bool => true);
            return self::isLocked(self::USERS);
        });

        $this->assertTrue($during);
    }

    public function testAFailureReleasesTheLock(): void
    {
        try {
            Lock::exclusive(fn() => throw new Exception('failed'));
        } catch (Exception) {
        }

        $this->assertFalse(self::isLocked(self::USERS));
    }

    public function testWorkGoesOnWithoutALockFile(): void
    {
        Lock::setDirectory('tests/data/missing');
        $user = new User();
        $user->setUserName('unlocked');

        $this->assertSame('unlocked', UserProvider::getInstance()->create($user)->getUserName());
    }

}
