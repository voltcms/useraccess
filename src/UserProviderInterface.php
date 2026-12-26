<?php

namespace InStacks\UserAccess;

interface UserProviderInterface
{
    /** @param ?array{directory?: string} $config */
    public static function getInstance(?array $config = null): self;

    public function exists(string $attribute, string $value): bool;

    public function create(User $user): User;

    public function read(string $attribute, string $value): User;

    /** @return list<User> */
    public function readAll(): array;

    /** @return list<User> */
    public function find(string $attribute, string $value): array;

    public function update(User $user): User;

    public function delete(string $id): void;

    public function deleteAll(): void;

}
