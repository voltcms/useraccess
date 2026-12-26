<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\Group;
use InStacks\UserAccess\GroupProviderInterface;
use InStacks\UserAccess\Lock;
use InStacks\UserAccess\SCIM;
use InStacks\UserAccess\SessionAuth;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProviderInterface;

// A handler that reads an entity, changes it and writes it back has to hold the
// lock from the read on. Otherwise a change another request makes in between is
// overwritten with what was read before it.
class SCIMLockTest extends TestCase
{
    private const ID = '11111111-1111-1111-1111-111111111111';
    private const DIRECTORY = 'tests/data/lock';

    private array $serverBackup;
    private array $lockedDuring = [];

    protected function setUp(): void
    {
        $this->serverBackup = $_SERVER;
        $_SESSION = [];
        $_SERVER['HTTP_HOST'] = 'example.test';
        $_SERVER['SCRIPT_NAME'] = '/index.php';
        if (!is_dir(self::DIRECTORY)) {
            mkdir(self::DIRECTORY, 0755, true);
        }
        Lock::setDirectory(self::DIRECTORY);
        $this->resetSessionAuth();
    }

    protected function tearDown(): void
    {
        Lock::setDirectory(null);
        $_SERVER = $this->serverBackup;
        $this->resetSessionAuth();
    }

    private function resetSessionAuth(): void
    {
        (new ReflectionProperty(SessionAuth::class, 'instance'))->setValue(null, null);
    }

    private function scim(): SCIM
    {
        $attributes = ['_id' => self::ID, '_created' => 1700000000, '_modified' => 1700000000, 'displayName' => 'Entity'];
        $user = new User();
        $user->setAttributes($attributes + ['userName' => 'someone']);
        $group = new Group();
        $group->setAttributes($attributes);
        $providers = [];
        foreach ([UserProviderInterface::class => $user, GroupProviderInterface::class => $group] as $interface => $entity) {
            $provider = $this->createStub($interface);
            $provider->method('exists')->willReturn(true);
            $provider->method('read')->willReturnCallback(function () use ($entity): User|Group {
                $this->lockedDuring['read'] = self::isLocked();
                return $entity;
            });
            $write = function () use ($entity): User|Group {
                $this->lockedDuring['write'] = self::isLocked();
                return $entity;
            };
            $provider->method('update')->willReturnCallback($write);
            $provider->method('delete')->willReturnCallback(function () use ($write): void {
                $write();
            });
            $providers[] = $provider;
        }
        return new SCIM($providers[0], $providers[1], false);
    }

    private static function isLocked(): bool
    {
        $handle = fopen(self::DIRECTORY . '/.lock', 'c');
        $free = flock($handle, LOCK_EX | LOCK_NB);
        fclose($handle);
        return !$free;
    }

    private function assertHoldsTheLock(callable $call): void
    {
        $this->lockedDuring = [];
        ob_start();
        $call();
        ob_end_clean();
        $this->assertSame(['read' => true, 'write' => true], $this->lockedDuring);
        $this->assertFalse(self::isLocked());
    }

    public function testPutHoldsTheLock(): void
    {
        $this->assertHoldsTheLock(fn() => $this->scim()->putUser(json_encode(['schemas' => [User::SCHEMA], 'userName' => 'someone']), self::ID));
        $this->assertHoldsTheLock(fn() => $this->scim()->putGroup(json_encode(['schemas' => [Group::SCHEMA], 'displayName' => 'Entity']), self::ID));
    }

    public function testPatchHoldsTheLock(): void
    {
        $body = json_encode([
            'schemas' => ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
            'Operations' => [['op' => 'replace', 'path' => 'displayName', 'value' => 'Changed']],
        ]);

        $this->assertHoldsTheLock(fn() => $this->scim()->patchUser($body, self::ID));
        $this->assertHoldsTheLock(fn() => $this->scim()->patchGroup($body, self::ID));
    }

    public function testDeleteHoldsTheLock(): void
    {
        $this->assertHoldsTheLock(fn() => $this->scim()->deleteUser(self::ID));
        $this->assertHoldsTheLock(fn() => $this->scim()->deleteGroup(self::ID));
    }

}
