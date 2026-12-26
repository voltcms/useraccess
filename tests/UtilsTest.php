<?php

use \PHPUnit\Framework\TestCase;
use \InStacks\UserAccess\Utils;
use \InStacks\UserAccess\SessionAuth;

class UtilsTest extends TestCase
{

    public function testAccessStatusConstantsAreDistinct()
    {
        $values = [
            Utils::ACCESS_STATUS_EVERYONE,
            Utils::ACCESS_STATUS_LOGGED_IN,
            Utils::ACCESS_STATUS_LOGGED_IN_MEMBER_OF_GROUP,
            Utils::ACCESS_STATUS_LOGGED_IN_NOT_MEMBER_OF_GROUP,
        ];
        // Regression guard: the "member of group" and "not member of group"
        // states must not collapse to the same value or access control breaks.
        $this->assertCount(4, array_unique($values));
        $this->assertNotEquals(
            Utils::ACCESS_STATUS_LOGGED_IN_MEMBER_OF_GROUP,
            Utils::ACCESS_STATUS_LOGGED_IN_NOT_MEMBER_OF_GROUP
        );
    }

    public function testContentVisibleForNotMemberOfGroup()
    {
        // A logged-in user who is NOT a member of the given group should see
        // content gated on the "not member of group" status.
        $sessionAuth = $this->createStub(SessionAuth::class);
        $sessionAuth->method('isLoggedIn')->willReturn(true);
        $sessionAuth->method('isMemberOfGroup')->willReturn(false);

        $this->assertTrue(Utils::isContentVisible(
            $sessionAuth,
            Utils::ACCESS_STATUS_LOGGED_IN_NOT_MEMBER_OF_GROUP,
            '',
            'secret-group'
        ));
    }

    public function testGetBooleanAcceptsTruthyStringsInAnyCasing()
    {
        // Regression guard: this used to compare against the literal 'True'
        // only, so a lowercase 'true' from a config file read as false and
        // silently disabled protectPage()'s redirect flags.
        foreach (['true', 'True', 'TRUE', 'tRuE', ' true ', 'yes', 'YES', 'on', '1'] as $value) {
            $this->assertTrue(Utils::getBoolean($value), 'expected true for ' . var_export($value, true));
        }
    }

    public function testGetBooleanRejectsEverythingElse()
    {
        foreach (['false', 'False', 'no', 'off', '0', '', 'maybe', 'truthy', null, [], 0, 2, 1.0] as $value) {
            $this->assertFalse(Utils::getBoolean($value), 'expected false for ' . var_export($value, true));
        }
    }

    public function testGetBooleanPassesRealBooleansThrough()
    {
        $this->assertTrue(Utils::getBoolean(true));
        $this->assertFalse(Utils::getBoolean(false));
        $this->assertTrue(Utils::getBoolean(1));
    }

    public function testContentHiddenForMemberWhenNotMemberRequired()
    {
        // A logged-in user who IS a member of the group must be denied content
        // that requires "not member of group".
        $sessionAuth = $this->createStub(SessionAuth::class);
        $sessionAuth->method('isLoggedIn')->willReturn(true);
        $sessionAuth->method('isMemberOfGroup')->willReturn(true);

        $this->assertFalse(Utils::isContentVisible(
            $sessionAuth,
            Utils::ACCESS_STATUS_LOGGED_IN_NOT_MEMBER_OF_GROUP,
            '',
            'secret-group'
        ));
    }

    public function testBase64UrlEncodeIsUnpaddedAndUrlSafe(): void
    {
        $this->assertSame('-_8', Utils::base64UrlEncode("\xfb\xff"));
        $this->assertSame("\xfb\xff", Utils::base64UrlDecode('-_8'));
        $this->assertSame("\xfb\xff", Utils::base64UrlDecode('-_8='));
    }

    public function testBase64UrlDecodeRejectsCharactersOutsideTheAlphabet(): void
    {
        // '+' and '/' belong to standard base64, not base64url.
        $this->assertNull(Utils::base64UrlDecode('+/8'));
        $this->assertNull(Utils::base64UrlDecode('ab cd'));
        $this->assertNull(Utils::base64UrlDecode("-_8\n"));
        $this->assertNull(Utils::base64UrlDecode('A'));
    }

    private function sessionAuth(bool $loggedIn, bool $isMember): SessionAuth
    {
        $sessionAuth = $this->createStub(SessionAuth::class);
        $sessionAuth->method('isLoggedIn')->willReturn($loggedIn);
        $sessionAuth->method('isMemberOfGroup')->willReturn($isMember);
        return $sessionAuth;
    }

    public function testAPageForNonMembersIsClosedToMembers(): void
    {
        $status = Utils::ACCESS_STATUS_LOGGED_IN_NOT_MEMBER_OF_GROUP;

        $this->assertFalse(Utils::isPageAccessible($this->sessionAuth(true, true), $status, '', 'Team'));
        $this->assertTrue(Utils::isPageAccessible($this->sessionAuth(true, false), $status, '', 'Team'));
        $this->assertFalse(Utils::isPageAccessible($this->sessionAuth(false, false), $status, '', 'Team'));
    }

    public function testAPageForMembersIsClosedToEverybodyElse(): void
    {
        $status = Utils::ACCESS_STATUS_LOGGED_IN_MEMBER_OF_GROUP;

        $this->assertTrue(Utils::isPageAccessible($this->sessionAuth(true, true), $status, 'Team', ''));
        $this->assertFalse(Utils::isPageAccessible($this->sessionAuth(true, false), $status, 'Team', ''));
        $this->assertFalse(Utils::isPageAccessible($this->sessionAuth(false, false), $status, 'Team', ''));
    }

    public function testOnlyAPageForEveryoneNeedsNoSignIn(): void
    {
        $this->assertTrue(Utils::isPageAccessible($this->sessionAuth(false, false), Utils::ACCESS_STATUS_EVERYONE, '', ''));
        $this->assertFalse(Utils::isPageAccessible($this->sessionAuth(false, false), Utils::ACCESS_STATUS_LOGGED_IN, '', ''));
        $this->assertTrue(Utils::isPageAccessible($this->sessionAuth(true, false), Utils::ACCESS_STATUS_LOGGED_IN, '', ''));
    }

    public function testTheRedirectCarriesTheWholeRequestUriAsOneParameter(): void
    {
        $this->assertSame('/login.php?ref=%2Fpage%3Fa%3D1%26b%3D2%23x%0A', Utils::withReference('/login.php', "/page?a=1&b=2#x\n"));
        $this->assertSame('/login.php?lang=de&ref=%2Fpage', Utils::withReference('/login.php?lang=de', '/page'));
    }

    // The login page sends the user back there, so it must stay on this site.
    public function testTheRedirectOnlyRefersToThisSite(): void
    {
        $this->assertSame('/login.php?ref=%2Fother.example%2F', Utils::withReference('/login.php', '//other.example/'));
        $this->assertSame('/login.php?ref=%2Fother.example%2F', Utils::withReference('/login.php', '/\\other.example/'));
        $this->assertSame('/login.php?ref=%2F', Utils::withReference('/login.php', 'http://other.example/'));
    }

    // Whether a request with these server variables counts as HTTPS.
    private static function isHttps(array $server): bool
    {
        $backup = $_SERVER;
        $_SERVER = $server;
        try {
            return Utils::isHttps();
        } finally {
            $_SERVER = $backup;
        }
    }

    public function testHttpsIsWhatTheServerSaysNotTheClient(): void
    {
        $this->assertTrue(self::isHttps(['HTTPS' => 'on']));
        $this->assertFalse(self::isHttps(['HTTPS' => 'off']));
        $this->assertFalse(self::isHttps([]));
        $this->assertFalse(self::isHttps(['HTTP_X_FORWARDED_PROTO' => 'https']));
        $this->assertFalse(self::isHttps(['HTTP_X_FORWARDED_SSL' => 'on']));
        // Some servers take the port from the Host header.
        $this->assertFalse(self::isHttps(['SERVER_PORT' => '443']));
    }

    public function testForwardedHeadersCountOnceTheHostTrustsItsProxy(): void
    {
        Utils::setTrustForwardedHeaders(true);
        try {
            $this->assertTrue(self::isHttps(['HTTP_X_FORWARDED_PROTO' => 'https']));
            $this->assertTrue(self::isHttps(['HTTP_X_FORWARDED_SSL' => 'on']));
            $this->assertFalse(self::isHttps(['HTTP_X_FORWARDED_PROTO' => 'http']));
        } finally {
            Utils::setTrustForwardedHeaders(false);
        }
    }

}
