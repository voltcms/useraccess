<?php

namespace InStacks\UserAccess;

class Utils
{
    public const ACCESS_STATUS_EVERYONE = 'everyone';
    public const ACCESS_STATUS_LOGGED_IN = 'logged_in';
    public const ACCESS_STATUS_LOGGED_IN_MEMBER_OF_GROUP = 'logged_in_member_of_group';
    public const ACCESS_STATUS_LOGGED_IN_NOT_MEMBER_OF_GROUP = 'logged_in_not_member_of_group';

    private static bool $trustForwardedHeaders = false;

    public static function isContentVisible(SessionAuth $sessionAuth, string $userStatus, string $loggedInMemberOfGroup, string $loggedInNotMemberOfGroup): bool
    {
        if ($userStatus === Utils::ACCESS_STATUS_EVERYONE) {
            return true;
        }
        $loggedIn = (substr($userStatus, 0, 9) === Utils::ACCESS_STATUS_LOGGED_IN);
        $memberOfGroup = ($userStatus === Utils::ACCESS_STATUS_LOGGED_IN_MEMBER_OF_GROUP);
        $notMemberOfGroup = ($userStatus === Utils::ACCESS_STATUS_LOGGED_IN_NOT_MEMBER_OF_GROUP);
        // user must be logged in
        if ($loggedIn && $sessionAuth->isLoggedIn()) {
            if (!$memberOfGroup && !$notMemberOfGroup) {
                return true;
            }
            if ($memberOfGroup && $sessionAuth->isMemberOfGroup($loggedInMemberOfGroup)) {
                return true;
            }
            if ($notMemberOfGroup && !$sessionAuth->isMemberOfGroup($loggedInNotMemberOfGroup)) {
                return true;
            }
        }
        if (!$loggedIn && !$sessionAuth->isLoggedIn()) {
            return true;
        }
        return false;
    }

    // Ends the request unless the current user may see the page: with a redirect
    // to $loginPage or $forbiddenPage when the respective flag is on, else with a
    // short message. The page the user came for is passed on as 'ref'.
    public static function protectPage(SessionAuth $sessionAuth, string $userStatus, string $loggedInMemberOfGroup, string $loggedInNotMemberOfGroup, mixed $loginRedirect, mixed $forbiddenRedirect, string $loginPage, string $forbiddenPage): void
    {
        if (self::isPageAccessible($sessionAuth, $userStatus, $loggedInMemberOfGroup, $loggedInNotMemberOfGroup)) {
            return;
        }
        $loggedIn = $sessionAuth->isLoggedIn();
        $target = self::getBoolean($forbiddenRedirect) ? $forbiddenPage : null;
        if (!$loggedIn && self::getBoolean($loginRedirect)) {
            $target = $loginPage;
        }
        if ($target !== null) {
            header('Location: ' . self::withReference($target, self::getServerVariable('REQUEST_URI') ?: '/'));
            exit();
        }
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        http_response_code($loggedIn ? 403 : 401);
        echo '<h1>Forbidden</h1>';
        exit();
    }

    // The rule protectPage() applies.
    public static function isPageAccessible(SessionAuth $sessionAuth, string $userStatus, string $loggedInMemberOfGroup, string $loggedInNotMemberOfGroup): bool
    {
        if ($userStatus === self::ACCESS_STATUS_EVERYONE) {
            return true;
        }
        if (!$sessionAuth->isLoggedIn()) {
            return false;
        }
        if ($userStatus === self::ACCESS_STATUS_LOGGED_IN_MEMBER_OF_GROUP) {
            return $sessionAuth->isMemberOfGroup($loggedInMemberOfGroup);
        }
        if ($userStatus === self::ACCESS_STATUS_LOGGED_IN_NOT_MEMBER_OF_GROUP) {
            return !$sessionAuth->isMemberOfGroup($loggedInNotMemberOfGroup);
        }
        return true;
    }

    // Adds the page the user came for to the address of $page. Only a path on
    // this site is passed on, as the login page is going to redirect there:
    // '//host' and '/\host' would lead a browser somewhere else.
    public static function withReference(string $page, string $requestUri): string
    {
        $reference = str_starts_with($requestUri, '/') ? '/' . ltrim($requestUri, '/\\') : '/';
        return $page . (str_contains($page, '?') ? '&' : '?') . 'ref=' . rawurlencode($reference);
    }

    public static function getRootFolder(string $relativeDocRoot): string
    {
        if ($relativeDocRoot === '') {
            $relativeDocRoot = '.';
        } elseif ($relativeDocRoot[strlen($relativeDocRoot) - 1] === '/') {
            $relativeDocRoot = substr($relativeDocRoot, 0, -1);
        }
        return $relativeDocRoot;
    }

    // The path of $subfolder below $relativeDocRoot with a trailing slash. Of a
    // full URL only the path counts.
    public static function getDirectory(string $subfolder, string $relativeDocRoot): string
    {
        if (str_starts_with($subfolder, 'http://') || str_starts_with($subfolder, 'https://')) {
            $subfolder = (string) parse_url($subfolder, PHP_URL_PATH);
        }
        $subfolder = trim($subfolder, '/');
        return $relativeDocRoot . ($subfolder === '' ? '' : $subfolder . '/');
    }

    public static function getDefault(mixed &$value, mixed $default = null): mixed
    {
        return !empty($value) ? $value : $default;
    }

    // Interprets a host-supplied flag that may arrive as a real boolean, an int,
    // or a string from a config file, query parameter or form field. Accepts
    // 'true', 'yes', 'on' and '1' in any casing, ignoring surrounding whitespace;
    // anything else (including null, arrays and unparseable strings) is false.
    // This used to compare against the literal 'True' only, so a lowercase
    // 'true' silently read as false and disabled the caller's flag.
    public static function getBoolean(mixed $booleanString): bool
    {
        if (is_bool($booleanString)) {
            return $booleanString;
        }
        if (is_int($booleanString)) {
            return $booleanString === 1;
        }
        if (!is_string($booleanString)) {
            return false;
        }
        return in_array(strtolower(trim($booleanString)), ['true', 'yes', 'on', '1'], true);
    }

    // Unpadded base64url (RFC 4648 §5): the encoding WebAuthn uses for every
    // binary value that crosses JSON, and the form passkey ids are stored in.
    public static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    // Decodes base64url with or without padding. Returns null for anything
    // outside the alphabet, so callers can reject malformed input instead of
    // getting the lenient partial decode base64_decode() falls back to.
    public static function base64UrlDecode(string $data): ?string
    {
        if (!preg_match('/^[A-Za-z0-9_-]*={0,2}\z/', $data)) {
            return null;
        }
        $decoded = base64_decode(strtr($data, '-_', '+/'), true);
        return $decoded === false ? null : $decoded;
    }

    // An entry of $_SERVER, '' when it is missing.
    public static function getServerVariable(string $name): string
    {
        $value = $_SERVER[$name] ?? '';
        return is_scalar($value) ? (string) $value : '';
    }

    // Says that this application is only reachable through a proxy that sets
    // X-Forwarded-Proto or X-Forwarded-SSL itself and drops what the client sent.
    // Off by default, because anyone can send these headers to a server that is
    // reachable directly and so pass for HTTPS. Call it before anything else.
    public static function setTrustForwardedHeaders(bool $trust): void
    {
        self::$trustForwardedHeaders = $trust;
    }

    // Whether the client talks HTTPS, to this server or to a trusted proxy in
    // front of it. Decides about the secure cookie flag, the generated location
    // URLs and SCIM::setHttpsPolicy().
    public static function isHttps(): bool
    {
        $https = strtolower(self::getServerVariable('HTTPS'));
        if ($https !== '' && $https !== 'off') {
            return true;
        }
        return self::$trustForwardedHeaders
            && (strtolower(self::getServerVariable('HTTP_X_FORWARDED_PROTO')) === 'https' || strtolower(self::getServerVariable('HTTP_X_FORWARDED_SSL')) === 'on');
    }

    // The address the application is reached under, with a trailing slash. Built
    // from the request, so only good for links in its response.
    public static function getBaseUrl(): string
    {
        return (self::isHttps() ? 'https' : 'http') . '://' . (self::getServerVariable('HTTP_HOST') ?: 'localhost')
            . str_replace('index.php', '', self::getServerVariable('SCRIPT_NAME') ?: '/');
    }

    // Best-effort defense-in-depth for flat-file data directories: drops a
    // deny-all `.htaccess` and an empty `index.html` into $directory so that,
    // if the directory ever ends up inside an Apache document root, the raw
    // JSON documents (which contain password hashes and PII) cannot be
    // downloaded and the directory cannot be listed.
    //
    // This is a safety net, NOT a substitute for storing the data directory
    // OUTSIDE the web root (the real fix) and does nothing on nginx — see the
    // deployment notes in CLAUDE.md for the nginx equivalent. Failures are
    // swallowed: protection is opportunistic and must never break persistence.
    public static function protectDirectory(string $directory): void
    {
        if ($directory === '') {
            return;
        }
        if (!is_dir($directory)) {
            @mkdir($directory, 0755, true);
        }
        if (!is_dir($directory) || !is_writable($directory)) {
            return;
        }
        $htaccess = rtrim($directory, '/') . '/.htaccess';
        if (!file_exists($htaccess)) {
            $rules = "# Deny all web access to this data directory (defense in depth).\n"
                . "# The real protection is keeping this directory outside the web root.\n"
                . "<IfModule mod_authz_core.c>\n"
                . "    Require all denied\n"
                . "</IfModule>\n"
                . "<IfModule !mod_authz_core.c>\n"
                . "    Order allow,deny\n"
                . "    Deny from all\n"
                . "</IfModule>\n";
            @file_put_contents($htaccess, $rules);
        }
        $index = rtrim($directory, '/') . '/index.html';
        if (!file_exists($index)) {
            @file_put_contents($index, '');
        }
    }

}
