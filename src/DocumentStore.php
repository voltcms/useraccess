<?php

namespace InStacks\UserAccess;

use Closure;
use Exception;
use Throwable;
use InStacks\FileDB\FileDB;

// What the three providers share: the entities of one FileDB directory.
//
// FileDB replaces a file in one step and skips one it cannot read. Whether a
// file is damaged shows only once it is turned into an entity, though, so the
// files are read one by one here. A damaged one is logged and skipped, so that
// it does not lock everybody else out. isDamaged() tells the providers about it:
// what the file held is unknown, so they must not hand its name to anyone else.
/** @template T of object */
class DocumentStore
{
    private const FILE_EXTENSION = '.json';
    private FileDB $db;
    private string $directory;
    /** @var Closure(array<string, mixed>): ?T */
    private Closure $restore;
    /** @var array<string, true> */
    private array $reported = [];

    // $restore turns a document into its entity. It returns null for a document
    // of another kind and throws for one that is damaged.
    /** @param Closure(array<string, mixed>): ?T $restore */
    public function __construct(string $directory, Closure $restore)
    {
        $directory = rtrim($directory, '/') ?: '/';
        $this->db = new FileDB($directory);
        $this->directory = $directory;
        $this->restore = $restore;
        Utils::protectDirectory($directory);
        Lock::addDirectory($directory);
    }

    public function getDirectory(): string
    {
        return $this->directory;
    }

    // The entity with this id, or null. Ids become file names, so anything but
    // a UUID is answered without touching the file system.
    /** @return ?T */
    public function read(string $id): ?object
    {
        $id = trim(strtolower($id));
        if (!preg_match(Sanitizer::REGEX_UUID, $id)) {
            return null;
        }
        try {
            return $this->load($id)[1] ?? null;
        } catch (Throwable $e) {
            $this->report($id, $e);
            return null;
        }
    }

    /** @return list<T> */
    public function readAll(): array
    {
        return array_column($this->loadAll(), 1);
    }

    // The entities whose $attribute is exactly $value. Names and e-mail
    // addresses are compared without regard to (ASCII) case, as SCIM defines
    // them; pass $caseSensitive for values where case carries meaning.
    /** @return list<T> */
    public function find(string $attribute, string $value, bool $caseSensitive = false): array
    {
        $attribute = trim($attribute);
        $value = trim($value);
        if ($attribute === 'id') {
            $entity = $this->read($value);
            return $entity === null ? [] : [$entity];
        }
        $matches = [];
        foreach ($this->loadAll() as [$document, $entity]) {
            $candidate = $document[$attribute] ?? null;
            if (!is_scalar($candidate)) {
                continue;
            }
            $candidate = (string) $candidate;
            if ($caseSensitive ? $candidate === $value : strcasecmp($candidate, $value) === 0) {
                $matches[] = $entity;
            }
        }
        return $matches;
    }

    // Whether there is a file whose content is unknown.
    public function isDamaged(): bool
    {
        $damaged = false;
        $this->loadAll($damaged);
        return $damaged;
    }

    // Stores a new document and returns its entity, with the id FileDB gave it.
    /**
     * @param array<string, mixed> $attributes
     * @return T
     */
    public function create(array $attributes): object
    {
        return $this->stored($this->db->create($attributes));
    }

    // Returns the entity as it is stored now, with its new timestamp.
    /**
     * @param array<string, mixed> $attributes
     * @return T
     */
    public function update(string $id, array $attributes): object
    {
        return $this->stored($this->db->update($id, $attributes));
    }

    public function delete(string $id): void
    {
        $this->db->delete($id);
    }

    public function deleteAll(): void
    {
        $this->reported = [];
        $this->db->deleteAll();
    }

    /** @return T */
    private function stored(string $id): object
    {
        return $this->load($id)[1] ?? throw new Exception('EXCEPTION_ENTRY_NOT_EXIST');
    }

    private function file(string $id): string
    {
        return $this->directory . '/' . $id . self::FILE_EXTENSION;
    }

    // The names of the document files. Not glob(), which would read brackets in
    // the directory's name as a pattern.
    /** @return list<string> */
    private function ids(): array
    {
        $ids = [];
        foreach (scandir($this->directory) ?: [] as $file) {
            if (str_ends_with($file, self::FILE_EXTENSION)) {
                $ids[] = substr($file, 0, -strlen(self::FILE_EXTENSION));
            }
        }
        return $ids;
    }

    /** @return list<array{array<string, mixed>, T}> */
    private function loadAll(bool &$damaged = false): array
    {
        $loaded = [];
        foreach ($this->ids() as $id) {
            try {
                $loaded[] = $this->load($id);
                unset($this->reported[$id]);
            } catch (Throwable $e) {
                $damaged = true;
                $this->report($id, $e);
            }
        }
        return array_values(array_filter($loaded));
    }

    // One document and its entity. Null when there is none, or when it belongs
    // to another provider; throws when it cannot be read.
    /** @return ?array{array<string, mixed>, T} */
    private function load(string $id): ?array
    {
        /** @var ?array<string, mixed> $document */
        $document = $this->db->read($id)[0] ?? null;
        $entity = $document === null ? null : ($this->restore)($document);
        if ($entity === null) {
            return null;
        }
        if (($document['_id'] ?? null) !== $id) {
            throw new Exception('The id in the document is not the name of the file.');
        }
        return [$document, $entity];
    }

    private function report(string $id, Throwable $e): void
    {
        if (!isset($this->reported[$id])) {
            $this->reported[$id] = true;
            error_log('UserAccess: skipping the unreadable file ' . $this->file($id) . ' (' . $e->getMessage() . ')');
        }
    }

}
