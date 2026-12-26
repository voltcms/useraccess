<?php

namespace InStacks\UserAccess;

use Exception;

// A document as it came from the store, read with the types an entity needs.
//
// A missing attribute gives the default, as documents written by an earlier
// version lack the newer ones. A scalar of another type is converted, since a
// file may have been edited by hand. Anything else throws, which DocumentStore
// takes as a damaged file.
class StoredDocument
{
    /** @var array<string, mixed> */
    private array $attributes;

    /** @param array<string, mixed> $attributes */
    public function __construct(array $attributes)
    {
        $this->attributes = $attributes;
    }

    public function has(string $name): bool
    {
        return isset($this->attributes[$name]);
    }

    public function string(string $name, string $default): string
    {
        return (string) $this->scalar($name, $default);
    }

    public function integer(string $name, int $default): int
    {
        return (int) $this->scalar($name, $default);
    }

    public function boolean(string $name, bool $default): bool
    {
        return (bool) $this->scalar($name, $default);
    }

    public function optionalBoolean(string $name, ?bool $default): ?bool
    {
        return $this->has($name) ? $this->boolean($name, false) : $default;
    }

    /**
     * @param list<string> $default
     * @return list<string>
     */
    public function strings(string $name, array $default): array
    {
        $strings = [];
        foreach ($this->values($name, $default) as $value) {
            $strings[] = Sanitizer::requireString($value);
        }
        return $strings;
    }

    /**
     * @param array<mixed> $default
     * @return array<mixed>
     */
    public function values(string $name, array $default): array
    {
        $values = $this->attributes[$name] ?? $default;
        if (!is_array($values)) {
            throw new Exception('EXCEPTION_INVALID_TYPE');
        }
        return $values;
    }

    private function scalar(string $name, string|int|bool $default): string|int|float|bool
    {
        $value = array_key_exists($name, $this->attributes) ? $this->attributes[$name] : $default;
        if (!is_scalar($value)) {
            throw new Exception('EXCEPTION_INVALID_TYPE');
        }
        return $value;
    }

}
