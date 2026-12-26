<?php

namespace InStacks\UserAccess;

interface PasskeyProviderInterface
{
    /** @param ?array{directory?: string} $config */
    public static function getInstance(?array $config = null): self;

    public function exists(string $attribute, string $value): bool;

    public function create(Passkey $passkey): Passkey;

    public function read(string $attribute, string $value): Passkey;

    /** @return list<Passkey> */
    public function readAll(): array;

    /** @return list<Passkey> */
    public function find(string $attribute, string $value): array;

    public function update(Passkey $passkey): Passkey;

    public function delete(string $id): void;

    public function deleteAll(): void;

}
