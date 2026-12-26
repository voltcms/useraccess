<?php

namespace InStacks\UserAccess;

// Process-wide advisory write mutex for the flat-file store.
//
// FileDB locks a single write to a single directory. That is not enough for a
// change that reads first, or that spans several directories: concurrent
// requests could still interleave and lose data — the user-delete path is the
// worst offender (delete the user, then loop-update every group is a multi-step,
// cross-provider sequence). Wrapping every mutation in Lock::exclusive()
// serializes writers via flock(LOCK_EX).
//
// The lock files live in the data directories themselves, so that everything
// that writes to a directory shares its lock and nothing else can get at it. A
// writer takes the lock of every directory in use, always in the same order:
// two entry points then never deadlock, whichever providers each of them loads.
//
// The lock is REENTRANT within a process: a depth counter means nested
// acquisitions (e.g. UserProvider::delete calling GroupProvider::update) do not
// deadlock against themselves and the outermost call is the one that finally
// releases. Reads are intentionally left unlocked; the worst case is a reader
// observing pre-write state, never corruption.
//
// This is the pragmatic fix for a flat-file store; a high-concurrency
// deployment should move to a transactional backend.
class Lock
{
    private const FILE_NAME = '.lock';
    private static int $depth = 0;
    /** @var array<string, string> */
    private static array $directories = [];
    private static ?string $configuredDirectory = null;

    // Called by every store for the directory it writes to.
    public static function addDirectory(string $directory): void
    {
        $directory = realpath($directory) ?: $directory;
        self::$directories[$directory] = $directory;
        ksort(self::$directories);
    }

    // Uses one lock file in $directory instead of those in the data directories,
    // for storage without file locks (some network mounts). Every process that
    // writes to the same data has to use the same directory. Null goes back to
    // the default.
    public static function setDirectory(?string $directory): void
    {
        self::$configuredDirectory = $directory;
    }

    // Runs $callback while holding the exclusive write lock and returns its
    // result. If the lock cannot be obtained the callback still runs — locking
    // is best-effort and must never prevent the application from functioning.
    /**
     * @template T
     * @param callable(): T $callback
     * @return T
     */
    public static function exclusive(callable $callback): mixed
    {
        $handles = self::$depth === 0 ? self::acquire() : [];
        self::$depth++;
        try {
            return $callback();
        } finally {
            self::$depth--;
            foreach ($handles as $handle) {
                flock($handle, LOCK_UN);
                fclose($handle);
            }
        }
    }

    // The files are opened anew each time: a data directory that was replaced,
    // by a restored backup for instance, has a new lock file.
    /** @return list<resource> */
    private static function acquire(): array
    {
        $handles = [];
        foreach (self::$configuredDirectory !== null ? [self::$configuredDirectory] : self::$directories as $directory) {
            $path = $directory . '/' . self::FILE_NAME;
            // A lock file that belongs to another account, such as the one a
            // command-line script ran under, can still be locked for reading.
            $handle = @fopen($path, 'c') ?: @fopen($path, 'r');
            if ($handle === false) {
                error_log('UserAccess: cannot open the lock file ' . $path);
                continue;
            }
            if (!flock($handle, LOCK_EX)) {
                error_log('UserAccess: cannot lock the file ' . $path);
            }
            $handles[] = $handle;
        }
        return $handles;
    }

}
