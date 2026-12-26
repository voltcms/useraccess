<?php

namespace InStacks\UserAccess;

interface GroupProviderInterface
{
    /** @param ?array{directory?: string} $config */
    public static function getInstance(?array $config = null): self;

    public function exists(string $attribute, string $value): bool;

    public function create(Group $group): Group;

    public function read(string $attribute, string $value): Group;

    /** @return list<Group> */
    public function readAll(): array;

    /** @return list<Group> */
    public function find(string $attribute, string $value): array;

    public function update(Group $group): Group;

    public function delete(string $id): void;

    public function deleteAll(): void;

}
