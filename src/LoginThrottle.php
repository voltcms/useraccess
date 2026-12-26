<?php

namespace InStacks\UserAccess;

use Exception;

// Shared-storage brute-force lockout keyed by identifier + client IP.
//
// A counter in the session would start over for every client that drops the
// session cookie, and HTTP Basic has no session at all. LoginThrottle persists
// failure counts to the filesystem, so one lockout covers both paths.
//
// Records are small JSON files named by a hash of the key (see key()). After
// $maxAttempts failures within $window seconds the key is locked until the
// window elapses since the last failure; a successful login clears the record.
class LoginThrottle
{
    private string $directory;
    private int $maxAttempts;
    private int $window;

    // $directory must not be shared with other applications: whoever can write
    // to it can lift a lockout.
    public function __construct(string $directory, int $maxAttempts = 10, int $window = 900)
    {
        $this->directory = rtrim($directory, '/');
        $this->maxAttempts = max(1, $maxAttempts);
        $this->window = max(1, $window);
        if (!is_dir($this->directory)) {
            @mkdir($this->directory, 0700, true);
        }
        Utils::protectDirectory($this->directory);
    }

    // The throttle used unless the host passes its own: in the directory of the
    // user store, which is private to this installation.
    public static function forUserProvider(UserProviderInterface $userProvider, int $maxAttempts = 10): self
    {
        if (!$userProvider instanceof UserProvider) {
            throw new Exception('A user provider without a data directory needs a LoginThrottle with one');
        }
        return new self($userProvider->getDirectory() . '/.throttle', $maxAttempts);
    }

    // Builds the throttle key. A known account is counted by its id, so that
    // its name, its e-mail address and every spelling of them share one
    // counter; only an unknown identifier counts as typed. REMOTE_ADDR is used
    // deliberately (not the spoofable X-Forwarded-For) so the lockout cannot be
    // sidestepped by forging a header.
    public function key(string $identifier, ?User $user = null): string
    {
        $ip = Utils::getServerVariable('REMOTE_ADDR') ?: 'cli';
        if ($user !== null && $user->getId() !== '') {
            return 'user|' . $user->getId() . '|' . $ip;
        }
        return 'name|' . trim(strtolower($identifier)) . '|' . $ip;
    }

    public function isLocked(string $key): bool
    {
        return $this->exclusively(fn(): bool => $this->count($key) >= $this->maxAttempts);
    }

    public function registerFailure(string $key): void
    {
        $this->exclusively(function () use ($key): void {
            $record = ['count' => $this->count($key) + 1, 'last' => time()];
            if (@file_put_contents($this->path($key), json_encode($record)) === false) {
                error_log('UserAccess: cannot count a failed sign-in in ' . $this->directory);
            }
        });
        // Records of accounts that never sign in successfully pile up, so clear
        // away the expired ones every now and then.
        if (random_int(1, 100) === 1) {
            $this->purge();
        }
    }

    // Forgets the failures, unless there were too many of them by now: requests
    // sent at the same time all pass isLocked() before the first of them fails,
    // which must not buy anyone more attempts than the limit. False means that
    // the sign-in has to be refused although the password was right.
    public function registerSuccess(string $key): bool
    {
        return $this->exclusively(function () use ($key): bool {
            if ($this->count($key) >= $this->maxAttempts) {
                return false;
            }
            if (is_file($this->path($key))) {
                unlink($this->path($key));
            }
            return true;
        });
    }

    // Removes the records that no longer count.
    public function purge(): void
    {
        $this->exclusively(function (): void {
            foreach (scandir($this->directory) ?: [] as $file) {
                $path = $this->directory . '/' . $file;
                if (str_ends_with($file, '.json') && filemtime($path) <= time() - $this->window) {
                    unlink($path);
                }
            }
        });
    }

    private function path(string $key): string
    {
        return $this->directory . '/' . hash('sha256', $key) . '.json';
    }

    // The failures that still count.
    private function count(string $key): int
    {
        $path = $this->path($key);
        $record = is_file($path) ? json_decode((string) file_get_contents($path), true) : null;
        if (!is_array($record) || !is_int($record['count'] ?? null) || !is_int($record['last'] ?? null)) {
            return 0;
        }
        return time() - $record['last'] >= $this->window ? 0 : $record['count'];
    }

    // Reading a count and writing the next one has to be one step, or parallel
    // failures overwrite each other. This is not Lock: guessing passwords must
    // not hold up the writers of the store.
    /**
     * @template T
     * @param callable(): T $callback
     * @return T
     */
    private function exclusively(callable $callback): mixed
    {
        $handle = @fopen($this->directory . '/.lock', 'c');
        if ($handle === false) {
            error_log('UserAccess: cannot lock the sign-in counters in ' . $this->directory);
            return $callback();
        }
        try {
            flock($handle, LOCK_EX);
            return $callback();
        } finally {
            fclose($handle);
        }
    }

}
