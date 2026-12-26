<?php

use PHPUnit\Framework\TestCase;
use InStacks\UserAccess\User;

class UserTest extends TestCase
{
    public function testAttributesHoldWhatTheSettersGot(): void
    {
        $user = new User();
        $user->setUserName('userid1');
        $user->setDisplayName(' user id 1 ');
        $user->setEmail('UserId1@example.com');
        $attributes = $user->getAttributes();

        $this->assertSame('userid1', $user->getUserName());
        $this->assertSame('userid1', $attributes['userName']);
        $this->assertSame('user id 1', $attributes['displayName']);
        $this->assertSame('userid1@example.com', $attributes['email']);
    }

    public function testOnlyTheCurrentPasswordVerifies(): void
    {
        $user = new User();
        $user->setPassword('password');
        $this->assertTrue($user->verifyPassword('password'));
        $user->setPassword('password2');

        $this->assertTrue($user->verifyPassword('password2'));
        $this->assertFalse($user->verifyPassword('password'));
        $this->assertFalse($user->verifyPassword('wrong_password'));
    }

    public function testAUserWithoutAPasswordCannotVerifyOne(): void
    {
        $this->assertFalse((new User())->verifyPassword(''));
    }

    public function testThePasswordFingerprintFollowsThePassword(): void
    {
        $user = new User();
        $user->setPassword('password');
        $before = $user->getPasswordFingerprint();
        $this->assertSame($before, $user->getPasswordFingerprint());
        $user->setPassword('password2');

        $this->assertNotSame($before, $user->getPasswordFingerprint());
    }

}
