<?php

namespace InStacks\UserAccess;

use Exception;

class GroupProvider implements GroupProviderInterface
{
    // Membership in this group is what makes a user an administrator.
    public const ADMINISTRATORS = 'Administrators';

    private static ?self $instance = null;
    /** @var DocumentStore<Group> */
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
            self::$instance->createAdminGroup();
        }
        return self::$instance;
    }

    // Whether getInstance() has run. UserProvider checks it so that a host which
    // manages users only does not get a group store it never configured.
    public static function hasInstance(): bool
    {
        return self::$instance !== null;
    }

    private function __construct()
    {}

    private function __clone(): void
    {}

    public function __wakeup(): void
    {
        throw new Exception('Cannot unserialize Object');
    }

    public function exists(string $attribute, string $value): bool
    {
        return !empty($this->find($attribute, $value));
    }

    public function read(string $attribute, string $value): Group
    {
        $result = $this->find($attribute, $value);
        if (count($result) !== 1) {
            throw new Exception('EXCEPTION_ENTRY_NOT_EXIST');
        }
        return $result[0];
    }

    public function create(Group $group): Group
    {
        return Lock::exclusive(function () use ($group) {
            $this->assertUnique($group, null);
            return $this->store->create($group->getAttributes());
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

    public function update(Group $group): Group
    {
        return Lock::exclusive(function () use ($group) {
            $stored = $this->read('id', $group->getId());
            $this->assertUnique($group, $stored);
            if (self::isAdministrators($stored)) {
                if ($group->getDisplayName() !== $stored->getDisplayName()) {
                    throw new Exception('EXCEPTION_BUILTIN_GROUP');
                }
                if ($this->activeMembers($group) === [] && $this->activeMembers($stored) !== []) {
                    throw new Exception('EXCEPTION_LAST_ADMIN');
                }
            }
            return $this->store->update($group->getId(), $group->getAttributes());
        });
    }

    // Refuses a display name another group has. See UserProvider::assertUnique().
    private function assertUnique(Group $group, ?Group $stored): void
    {
        if ($stored !== null && strcasecmp($group->getDisplayName(), $stored->getDisplayName()) === 0) {
            return;
        }
        if ($this->store->isDamaged()) {
            throw new Exception('EXCEPTION_STORE_DAMAGED');
        }
        foreach ($this->find('displayName', $group->getDisplayName()) as $other) {
            if ($other->getId() !== $group->getId()) {
                throw new Exception('EXCEPTION_GROUP_ALREADY_EXIST');
            }
        }
    }

    public function delete(string $id): void
    {
        $id = trim(strtolower($id));
        Lock::exclusive(function () use ($id) {
            $group = $this->read('id', $id);
            if (self::isAdministrators($group)) {
                throw new Exception('EXCEPTION_BUILTIN_GROUP');
            }
            $this->store->delete($group->getId());
        });
    }

    // Whether deactivating or deleting this user would leave nobody who can
    // administer the store. UserProvider asks before it does either.
    public function isLastActiveAdministrator(string $userId): bool
    {
        foreach ($this->find('displayName', self::ADMINISTRATORS) as $group) {
            return $this->activeMembers($group) === [$userId];
        }
        return false;
    }

    private static function isAdministrators(Group $group): bool
    {
        return strcasecmp($group->getDisplayName(), self::ADMINISTRATORS) === 0;
    }

    // The ids of the members who exist and can sign in.
    /** @return list<string> */
    private function activeMembers(Group $group): array
    {
        $userProvider = UserProvider::getInstance();
        $active = [];
        foreach (array_unique($group->getMembers()) as $id) {
            if ($userProvider->exists('id', $id) && $userProvider->read('id', $id)->isActive()) {
                $active[] = $id;
            }
        }
        return $active;
    }

    public function deleteAll(): void
    {
        Lock::exclusive(function () {
            $this->store->deleteAll();
            $this->createAdminGroup();
        });
    }

    private function createAdminGroup(): void
    {
        if ($this->exists('displayName', self::ADMINISTRATORS)) {
            return;
        }
        Lock::exclusive(function () {
            // Asked again, because another request may have just created it.
            // While a file is unreadable it may be this very group; a second,
            // empty one would hide it, so nobody is an administrator until the
            // file is repaired.
            if ($this->exists('displayName', self::ADMINISTRATORS) || $this->store->isDamaged()) {
                return;
            }
            $administrators = new Group();
            $administrators->setDisplayName(self::ADMINISTRATORS);
            $this->create($administrators);
        });
    }

    // Null for a user: without a configured directory both providers share one.
    /** @param array<string, mixed> $attributes */
    private static function restore(array $attributes): ?Group
    {
        $document = new StoredDocument($attributes);
        if (in_array(User::SCHEMA, $document->strings('schemas', []), true)) {
            return null;
        }
        if (!$document->has('displayName')) {
            throw new Exception('The group has no display name.');
        }
        $group = new Group();
        $group->setAttributes($attributes);
        return $group;
    }

}
