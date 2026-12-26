<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\GroupProviderInterface;
use InStacks\UserAccess\SCIM;
use InStacks\UserAccess\SCIMException;
use InStacks\UserAccess\SessionAuth;
use InStacks\UserAccess\User;
use InStacks\UserAccess\UserProviderInterface;

// The single `attribute eq "value"` filter of the list endpoints.
class SCIMFilterTest extends TestCase
{
    private const ID = '11111111-1111-1111-1111-111111111111';

    private array $serverBackup;

    protected function setUp(): void
    {
        $this->serverBackup = $_SERVER;
        $_SERVER['HTTP_HOST'] = 'example.test';
        $_SERVER['SCRIPT_NAME'] = '/index.php';
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->serverBackup;
        $instance = new ReflectionProperty(SessionAuth::class, 'instance');
        $instance->setValue(null, null);
    }

    // The [attribute, value] the user filter asks the provider for.
    private function userLookup(string $filter): array
    {
        $lookup = [];
        $userProvider = $this->createStub(UserProviderInterface::class);
        $userProvider->method('find')->willReturnCallback(function (string $attribute, string $value) use (&$lookup): array {
            $lookup = [$attribute, $value];
            return [];
        });
        ob_start();
        try {
            (new SCIM($userProvider, $this->createStub(GroupProviderInterface::class), false))->listUsers(['filter' => $filter]);
        } finally {
            ob_end_clean();
        }
        return $lookup;
    }

    public function testFilterableUserAttributes(): void
    {
        $this->assertSame(['userName', 'bob'], $this->userLookup('userName eq "bob"'));
        $this->assertSame(['id', self::ID], $this->userLookup('id eq "' . self::ID . '"'));
        $this->assertSame(['displayName', 'Bob B.'], $this->userLookup('displayName eq "Bob B."'));
        $this->assertSame(['familyName', 'B'], $this->userLookup('name.familyName eq "B"'));
        $this->assertSame(['givenName', 'B'], $this->userLookup('name.givenName eq "B"'));
        foreach (['emails', 'emails.value', 'email'] as $attribute) {
            $this->assertSame(['email', 'b@example.com'], $this->userLookup($attribute . ' eq "b@example.com"'));
        }
    }

    public function testAttributeNameAndOperatorIgnoreCase(): void
    {
        $this->assertSame(['userName', 'Bob'], $this->userLookup('USERNAME EQ "Bob"'));
    }

    public function testAQuotedValueIsAJsonString(): void
    {
        $this->assertSame(['displayName', 'say "hi" eq \\'], $this->userLookup('displayName eq "say \"hi\" eq \\\\"'));
    }

    public function testOtherAttributesAreRefused(): void
    {
        foreach (['passwordHash', 'password', '_id', 'loginAttempts', 'schemas', 'customAttributes'] as $attribute) {
            try {
                $this->userLookup($attribute . ' eq "x"');
                $this->fail($attribute . ' must not be filterable');
            } catch (SCIMException $e) {
                $this->assertSame(400, $e->getStatus());
            }
        }
    }

    public function testMalformedFiltersAreRefused(): void
    {
        foreach (['userName', 'userName co "b"', 'userName eq ', 'userName eq "b', 'userName eq "a" and active eq true'] as $filter) {
            try {
                $this->userLookup($filter);
                $this->fail($filter . ' must be refused');
            } catch (SCIMException $e) {
                $this->assertSame(400, $e->getStatus());
            }
        }
    }

    public function testAFilterThatIsNotAStringIsRefused(): void
    {
        $scim = new SCIM($this->createStub(UserProviderInterface::class), $this->createStub(GroupProviderInterface::class), false);

        $this->expectException(SCIMException::class);
        $scim->listUsers(['filter' => ['userName eq "b"']]);
    }

    public function testActiveIsComparedAsABoolean(): void
    {
        $users = [];
        foreach (['on' => true, 'off' => false] as $name => $active) {
            $user = $this->createStub(User::class);
            $user->method('isActive')->willReturn($active);
            $user->method('toSCIM')->willReturn(['userName' => $name]);
            $users[] = $user;
        }
        $userProvider = $this->createStub(UserProviderInterface::class);
        $userProvider->method('readAll')->willReturn($users);

        ob_start();
        (new SCIM($userProvider, $this->createStub(GroupProviderInterface::class), false))->listUsers(['filter' => 'active eq false']);
        $body = json_decode(ob_get_clean(), true);

        $this->assertSame(1, $body['totalResults']);
        $this->assertSame('off', $body['Resources'][0]['userName']);
    }

    public function testGroupsFilterByIdAndDisplayNameOnly(): void
    {
        $groupProvider = $this->createMock(GroupProviderInterface::class);
        $groupProvider->expects($this->once())->method('find')->with('id', self::ID)->willReturn([]);
        $scim = new SCIM($this->createStub(UserProviderInterface::class), $groupProvider, false);

        $this->expectOutputRegex('/"totalResults":0/');
        $scim->listGroups(['filter' => 'id eq "' . self::ID . '"']);
        $this->expectException(SCIMException::class);
        $scim->listGroups(['filter' => 'members eq "x"']);
    }

    // Lists $total users with the given query and returns the response.
    private function listOf(int $total, array $options): array
    {
        $users = [];
        for ($i = 1; $i <= $total; $i++) {
            $user = $this->createStub(User::class);
            $user->method('isActive')->willReturn(true);
            $user->method('toSCIM')->willReturn(['id' => $i]);
            $users[] = $user;
        }
        $userProvider = $this->createStub(UserProviderInterface::class);
        $userProvider->method('readAll')->willReturn($users);
        ob_start();
        (new SCIM($userProvider, $this->createStub(GroupProviderInterface::class), false))->listUsers($options);
        return json_decode((string) ob_get_clean(), true);
    }

    public function testAFilteredListKeepsToTheAnnouncedMaximum(): void
    {
        $body = $this->listOf(SCIM::MAX_FILTER_RESULTS + 5, ['filter' => 'active eq true', 'count' => '1000']);
        $this->assertSame(SCIM::MAX_FILTER_RESULTS + 5, $body['totalResults']);
        $this->assertSame(SCIM::MAX_FILTER_RESULTS, $body['itemsPerPage']);
        $body = $this->listOf(SCIM::MAX_FILTER_RESULTS + 5, ['filter' => 'active eq true', 'startIndex' => (string) (SCIM::MAX_FILTER_RESULTS + 1)]);

        $this->assertSame(5, $body['itemsPerPage']);
        $this->assertSame(SCIM::MAX_FILTER_RESULTS + 1, $body['Resources'][0]['id']);
    }

    public function testPagesAreCutFromTheWholeList(): void
    {
        $this->assertSame([2, 3], array_column($this->listOf(4, ['startIndex' => '2', 'count' => '2'])['Resources'], 'id'));
        $this->assertSame([1], array_column($this->listOf(4, ['startIndex' => '-3', 'count' => '1'])['Resources'], 'id'));
        $this->assertSame([], $this->listOf(4, ['count' => '0'])['Resources']);
        $this->assertSame([], $this->listOf(4, ['startIndex' => '9'])['Resources']);
        $this->assertCount(4, $this->listOf(4, ['startIndex' => ['2'], 'count' => ['1']])['Resources']);
    }

}
