<?php

namespace InStacks\UserAccess;

use Exception;

class UserProvider implements UserProviderInterface
{
    private static ?self $instance = null;
    /** @var DocumentStore<User> */
    private DocumentStore $store;

    public static function getInstance(?array $config = null): self
    {
        if (self::$instance === null) {
            if (empty($config) || empty($config['directory'])) {
                $directory = 'data';
            } else {
                $directory = $config['directory'];
            }
            self::$instance = new self();
            self::$instance->store = new DocumentStore($directory, self::restore(...));
        }
        return self::$instance;
    }

    private function __construct()
    {}

    private function __clone(): void
    {}

    public function __wakeup(): void
    {
        throw new Exception('Cannot unserialize Object');
    }

    // Where the user files are. The sign-in throttle keeps its records in a
    // subdirectory unless it is given a place of its own.
    public function getDirectory(): string
    {
        return $this->store->getDirectory();
    }

    public function exists(string $attribute, string $value): bool
    {
        return !empty($this->find($attribute, $value));
    }

    public function read(string $attribute, string $value): User
    {
        $result = $this->find($attribute, $value);
        if (count($result) !== 1) {
            throw new Exception('EXCEPTION_ENTRY_NOT_EXIST');
        }
        return $result[0];
    }

    public function create(User $user): User
    {
        return Lock::exclusive(function () use ($user) {
            if ($user->getUserName() === '') {
                throw new Exception('EXCEPTION_INVALID_USER_NAME');
            }
            $this->assertUnique($user, null);
            return $this->store->create($user->getAttributes());
        });
    }

    public function readAll(): array
    {
        return $this->store->readAll();
    }

    // Exact matches only, but regardless of case; 'id' is looked up like any
    // other attribute.
    public function find(string $attribute, string $value): array
    {
        return $this->store->find($attribute, $value);
    }

    public function update(User $user): User
    {
        return Lock::exclusive(function () use ($user) {
            $stored = $this->read('id', $user->getId());
            $this->assertUnique($user, $stored);
            if ($stored->isActive() && !$user->isActive()) {
                $this->assertNotLastAdministrator($user->getId());
            }
            return $this->store->update($user->getId(), $user->getAttributes());
        });
    }

    // Refuses a user name or e-mail address another user has as either: both
    // sign a user in, and with two matches a sign-in could not tell which of
    // them is meant. Runs inside the lock, so the answer still holds when the
    // write happens. Only what differs from $stored is checked, so that a clash
    // that is already in the store does not block unrelated changes.
    private function assertUnique(User $user, ?User $stored): void
    {
        if (strcasecmp($user->getUserName(), $stored?->getUserName() ?? '') !== 0 && $this->isTaken($user->getUserName(), $user->getId())) {
            throw new Exception('EXCEPTION_USER_ALREADY_EXIST');
        }
        if (strcasecmp($user->getEmail(), $stored?->getEmail() ?? '') !== 0 && $this->isTaken($user->getEmail(), $user->getId())) {
            throw new Exception('EXCEPTION_DUPLICATE_EMAIL');
        }
    }

    private function isTaken(string $identifier, string $exceptId): bool
    {
        if ($identifier === '') {
            return false;
        }
        // The unreadable user may be the one who has this name.
        if ($this->store->isDamaged()) {
            throw new Exception('EXCEPTION_STORE_DAMAGED');
        }
        foreach ([...$this->find('userName', $identifier), ...$this->find('email', $identifier)] as $user) {
            if ($user->getId() !== $exceptId) {
                return true;
            }
        }
        return false;
    }

    public function delete(string $id): void
    {
        $id = trim(strtolower($id));
        // The whole delete-then-strip-from-groups sequence runs under one
        // exclusive lock so it is atomic relative to other writers (the nested
        // GroupProvider::update and PasskeyProvider::delete calls re-enter the
        // same reentrant lock).
        Lock::exclusive(function () use ($id) {
            $this->assertNotLastAdministrator($this->read('id', $id)->getId());
            $this->store->delete($id);
            // Remove the deleted user from every group they belonged to so no
            // stale membership references are left behind.
            if (GroupProvider::hasInstance()) {
                $groupProvider = GroupProvider::getInstance();
                foreach ($groupProvider->readAll() as $group) {
                    if ($group->hasMember($id)) {
                        $group->removeMember($id);
                        $groupProvider->update($group);
                    }
                }
            }
            // A passkey only means something next to its user, so it goes
            // too — but only from a store the host actually configured.
            if (PasskeyProvider::hasInstance()) {
                $passkeyProvider = PasskeyProvider::getInstance();
                foreach ($passkeyProvider->find('userId', $id) as $passkey) {
                    $passkeyProvider->delete($passkey->getId());
                }
            }
        });
    }

    private function assertNotLastAdministrator(string $id): void
    {
        if (GroupProvider::hasInstance() && GroupProvider::getInstance()->isLastActiveAdministrator($id)) {
            throw new Exception('EXCEPTION_LAST_ADMIN');
        }
    }

    public function deleteAll(): void
    {
        Lock::exclusive(function () {
            $this->store->deleteAll();
        });
    }

    // Null for a group: without a configured directory both providers share one.
    /** @param array<string, mixed> $attributes */
    private static function restore(array $attributes): ?User
    {
        $document = new StoredDocument($attributes);
        if (in_array(Group::SCHEMA, $document->strings('schemas', []), true)) {
            return null;
        }
        $user = new User();
        $user->setAttributes($attributes);
        if ($user->getUserName() === '') {
            throw new Exception('The user has no user name.');
        }
        return $user;
    }

}
