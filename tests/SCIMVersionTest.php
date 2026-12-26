<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\Group;
use InStacks\UserAccess\GroupProvider;
use InStacks\UserAccess\SCIM;
use InStacks\UserAccess\SCIMException;
use InStacks\UserAccess\SessionAuth;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProvider;

// ServiceProviderConfig announces entity tags, so the preconditions built on
// them have to work. This goes through the real providers, as the version of an
// entity is that of its stored document.
class SCIMVersionTest extends TestCase
{
    private array $serverBackup;
    private SCIM $scim;
    private UserProvider $userProvider;
    private GroupProvider $groupProvider;
    private User $user;
    private Group $group;

    protected function setUp(): void
    {
        $this->serverBackup = $_SERVER;
        $_SESSION = [];
        $_SERVER['HTTP_HOST'] = 'example.test';
        $_SERVER['SCRIPT_NAME'] = '/index.php';
        (new ReflectionProperty(SessionAuth::class, 'instance'))->setValue(null, null);
        $this->userProvider = UserProvider::getInstance(['directory' => 'tests/data/users']);
        $this->groupProvider = GroupProvider::getInstance(['directory' => 'tests/data/groups']);
        $this->userProvider->deleteAll();
        $this->groupProvider->deleteAll();
        $user = new User();
        $user->setUserName('someone');
        $this->user = $this->userProvider->create($user);
        $group = new Group();
        $group->setDisplayName('Team');
        $this->group = $this->groupProvider->create($group);
        $this->scim = new SCIM($this->userProvider, $this->groupProvider, false);
    }

    protected function tearDown(): void
    {
        $this->groupProvider->deleteAll();
        $this->userProvider->deleteAll();
        $_SERVER = $this->serverBackup;
        (new ReflectionProperty(SessionAuth::class, 'instance'))->setValue(null, null);
        http_response_code(200);
    }

    private static function outputOf(callable $call): string
    {
        ob_start();
        try {
            $call();
        } finally {
            $output = (string) ob_get_clean();
        }
        return $output;
    }

    private static function put(string $displayName): string
    {
        return json_encode(['schemas' => [User::SCHEMA], 'userName' => 'someone', 'displayName' => $displayName]);
    }

    public function testTheVersionIsAQuotedWeakTag(): void
    {
        $body = json_decode(self::outputOf(fn() => $this->scim->getUser($this->user->getId())), true);

        $this->assertMatchesRegularExpression('/^W\/"[0-9a-f]{32}"$/', $body['meta']['version']);
        $this->assertSame($this->user->getVersion(), $body['meta']['version']);
    }

    public function testAKnownVersionIsNotSentAgain(): void
    {
        $tag = $this->user->getVersion();
        foreach ([$tag, substr($tag, 2), '"other", ' . $tag, '*'] as $known) {
            http_response_code(200);
            $_SERVER['HTTP_IF_NONE_MATCH'] = $known;
            $this->assertSame('', self::outputOf(fn() => $this->scim->getUser($this->user->getId())));
            $this->assertSame(304, http_response_code());
        }
        $_SERVER['HTTP_IF_NONE_MATCH'] = 'W/"other"';
        $this->assertNotSame('', self::outputOf(fn() => $this->scim->getUser($this->user->getId())));
    }

    public function testAChangeForAnotherVersionIsRefused(): void
    {
        $user = $this->user->getId();
        $group = $this->group->getId();
        $patch = json_encode([
            'schemas' => ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
            'Operations' => [['op' => 'replace', 'path' => 'displayName', 'value' => 'Changed']],
        ]);
        $_SERVER['HTTP_IF_MATCH'] = 'W/"outdated"';
        $calls = [
            fn() => $this->scim->putUser(self::put('Changed'), $user),
            fn() => $this->scim->patchUser($patch, $user),
            fn() => $this->scim->deleteUser($user),
            fn() => $this->scim->putGroup(json_encode(['schemas' => [Group::SCHEMA], 'displayName' => 'Changed']), $group),
            fn() => $this->scim->patchGroup($patch, $group),
            fn() => $this->scim->deleteGroup($group),
        ];
        foreach ($calls as $call) {
            try {
                self::outputOf($call);
                $this->fail('The change must be refused');
            } catch (SCIMException $e) {
                $this->assertSame(412, $e->getStatus());
            }
        }
        $this->assertSame('', $this->userProvider->read('id', $user)->getDisplayName());
        $this->assertSame('Team', $this->groupProvider->read('id', $group)->getDisplayName());
    }

    public function testTheVersionInTheResponseToAChangeIsTheNextOneToMatch(): void
    {
        $_SERVER['HTTP_IF_MATCH'] = $this->user->getVersion();
        $first = json_decode(self::outputOf(fn() => $this->scim->putUser(self::put('First'), $this->user->getId())), true);
        $_SERVER['HTTP_IF_MATCH'] = $first['meta']['version'];
        $second = json_decode(self::outputOf(fn() => $this->scim->putUser(self::put('Second'), $this->user->getId())), true);

        $this->assertSame('Second', $second['displayName']);
        $this->assertNotSame($first['meta']['version'], $second['meta']['version']);
    }

    public function testAnEmailAddressIsPrimaryAndLeftOutWhenThereIsNone(): void
    {
        $body = json_decode(self::outputOf(fn() => $this->scim->getUser($this->user->getId())), true);
        $this->assertArrayNotHasKey('emails', $body);
        $this->user->setEmail('someone@example.com');
        $this->userProvider->update($this->user);
        $body = json_decode(self::outputOf(fn() => $this->scim->getUser($this->user->getId())), true);

        $this->assertSame([['type' => 'work', 'primary' => true, 'value' => 'someone@example.com']], $body['emails']);
    }

}
