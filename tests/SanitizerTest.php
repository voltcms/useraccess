<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\Sanitizer;
use InStacks\UserAccess\User;

class SanitizerTest extends TestCase
{

    public function testAUserNameIsCheckedToItsEnd(): void
    {
        foreach (['eve<b>', "eve\n", 'eve "x"', 'eve b', "eve\0", str_repeat('a', 255), ''] as $userName) {
            try {
                (new User())->setUserName($userName);
                $this->fail('Accepted ' . json_encode($userName));
            } catch (Exception $e) {
                $this->assertSame('EXCEPTION_INVALID_USER_NAME', $e->getMessage());
            }
        }
    }

    public function testAnEmailAddressIsAValidUserName(): void
    {
        $user = new User();
        foreach (['bob', 'USER_ID-2.x', 'first.last+tag@a-rather-long-host-name.example.com'] as $userName) {
            $user->setUserName($userName);
            $this->assertSame($userName, $user->getUserName());
        }
    }

    public function testAnIdIsCheckedToItsEnd(): void
    {
        $this->assertSame(1, preg_match(Sanitizer::REGEX_ID, 'abc_1-2'));
        $this->assertSame(0, preg_match(Sanitizer::REGEX_ID, 'abc/../x'));
        $this->assertSame(0, preg_match(Sanitizer::REGEX_ID, "abc\n"));
        $this->assertSame(0, preg_match(Sanitizer::REGEX_UUID, "11111111-1111-1111-1111-111111111111\n"));
        $this->assertSame(0, preg_match(Sanitizer::REGEX_ATTRIBUTE_NAME, "department\n"));
    }

    // Accounts stored while the rule was looser must not become unreadable.
    public function testAStoredUserNameIsReadAsItIs(): void
    {
        $user = new User();
        $user->setAttributes(['userName' => 'max müller']);
        $this->assertSame('max müller', $user->getUserName());

        // Editing such an account sends its name back unchanged.
        $user->fromSCIM(['userName' => 'max müller', 'displayName' => 'Max']);
        $this->assertSame('Max', $user->getDisplayName());

        $this->expectExceptionMessage('EXCEPTION_INVALID_USER_NAME');
        $user->fromSCIM(['userName' => 'moritz müller']);
    }

}
