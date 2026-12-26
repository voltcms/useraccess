<?php

namespace InStacks\UserAccess;

use Exception;

class PasskeyProvider implements PasskeyProviderInterface
{
    private static ?self $instance = null;
    /** @var DocumentStore<Passkey> */
    private DocumentStore $store;

    // The default directory is a subdirectory, not the 'data' the user and
    // group providers fall back to: passkey documents mixed into the user
    // store would come back from UserProvider::readAll() as broken users.
    public static function getInstance(?array $config = null): self
    {
        if (self::$instance === null) {
            if (empty($config) || empty($config['directory'])) {
                $directory = 'data/passkeys';
            } else {
                $directory = $config['directory'];
            }
            self::$instance = new self();
            self::$instance->store = new DocumentStore($directory, self::restore(...));
        }
        return self::$instance;
    }

    // Whether getInstance() has run. UserProvider::delete checks it so that
    // removing a user drops their passkeys without creating a passkey store the
    // host never configured.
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

    public function read(string $attribute, string $value): Passkey
    {
        $result = $this->find($attribute, $value);
        if (count($result) !== 1) {
            throw new Exception('EXCEPTION_ENTRY_NOT_EXIST');
        }
        return $result[0];
    }

    public function create(Passkey $passkey): Passkey
    {
        return Lock::exclusive(function () use ($passkey) {
            if ($this->exists('credentialId', $passkey->getCredentialId())) {
                throw new Exception('EXCEPTION_PASSKEY_ALREADY_EXIST');
            } else {
                return $this->store->create($passkey->getAttributes());
            }
        });
    }

    public function readAll(): array
    {
        return $this->store->readAll();
    }

    // Credential ids are base64url, where case is significant: two different
    // credentials can differ only in case, and sign-in must never resolve one
    // to the other.
    public function find(string $attribute, string $value): array
    {
        return $this->store->find($attribute, $value, true);
    }

    public function update(Passkey $passkey): Passkey
    {
        return Lock::exclusive(function () use ($passkey) {
            if ($this->exists('id', $passkey->getId())) {
                return $this->store->update($passkey->getId(), $passkey->getAttributes());
            } else {
                throw new Exception('EXCEPTION_ENTRY_NOT_EXIST');
            }
        });
    }

    public function delete(string $id): void
    {
        $id = trim(strtolower($id));
        Lock::exclusive(function () use ($id) {
            if ($this->exists('id', $id)) {
                $this->store->delete($id);
            } else {
                throw new Exception('EXCEPTION_ENTRY_NOT_EXIST');
            }
        });
    }

    public function deleteAll(): void
    {
        Lock::exclusive(function () {
            $this->store->deleteAll();
        });
    }

    /** @param array<string, mixed> $attributes */
    private static function restore(array $attributes): Passkey
    {
        $document = new StoredDocument($attributes);
        if (!$document->has('credentialId') || !$document->has('userId')) {
            throw new Exception('The passkey has no credential id or no user.');
        }
        $passkey = new Passkey();
        $passkey->setAttributes($attributes);
        return $passkey;
    }

}
