<?php

namespace InStacks\UserAccess;

use Exception;

class Sanitizer
{
    // All of these end in \z rather than $, which would let a trailing newline
    // through.
    public const REGEX_ID = '/^[a-z0-9_\-]{1,36}\z/';
    // A user name. Hosts may use e-mail addresses as user names, hence '@', '.'
    // and '+' and the 254 characters an address can have.
    public const REGEX_NAME = '/^[\w@.+\-]{1,254}\z/';
    // Shape of a custom (host-defined) attribute name. Deliberately close to
    // what RFC 7643 §2.1 allows for a SCIM attribute name: it must start with a
    // letter so it can never look like an array index, and it stays within the
    // characters that survive a JSON key and a PATCH path unescaped. The length
    // bound is checked separately against ATTRIBUTE_NAME_MAX_LENGTH.
    public const REGEX_ATTRIBUTE_NAME = '/^[A-Za-z][A-Za-z0-9_\-]*\z/';
    public const ATTRIBUTE_NAME_MAX_LENGTH = 64;
    // The 8-4-4-4-12 hex shape of a FileDB document id (and of an authenticator
    // AAGUID). Ids become file names, so any id that arrives from a client must
    // match this before it reaches a provider.
    public const REGEX_UUID = '/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\z/';

    public static function sanitizeString(string $value): string
    {
        $value = trim($value);
        $value = strtolower($value);
        return (string) preg_replace(['/\s+/', '/[^a-z0-9_\-]+/'], ['-', ''], $value);
    }

    /**
     * @param array<string> $value
     * @return array<string>
     */
    public static function sanitizeArray(array $value): array
    {
        return array_map(self::sanitizeString(...), $value);
    }

    /** @return array<string> */
    public static function sanitizeStringToArray(string $value): array
    {
        return self::sanitizeArray(explode(',', $value));
    }

    // Client input arrives as whatever JSON type the client chose, while the
    // setters want a definite one. These refuse the wrong type instead of
    // letting PHP coerce it or fail with a TypeError.
    public static function requireString(mixed $value): string
    {
        if (!is_string($value)) {
            throw new Exception('EXCEPTION_INVALID_TYPE');
        }
        return $value;
    }

    // Booleans also come as 0 and 1 and, from some identity providers, spelled
    // out. Anything else is refused rather than read as false, which for
    // 'active' would lock a user out.
    public static function requireBoolean(mixed $value): bool
    {
        if (is_string($value)) {
            $value = strtolower(trim($value));
        }
        if (in_array($value, [true, 1, '1', 'true', 'yes', 'on'], true)) {
            return true;
        }
        if (in_array($value, [false, 0, '0', 'false', 'no', 'off'], true)) {
            return false;
        }
        throw new Exception('EXCEPTION_INVALID_TYPE');
    }

}
