<?php

namespace InStacks\UserAccess;

// Append-only audit log for administrative actions (who created / modified /
// deleted whom) and sign-ins. Entries are written as JSON Lines (one JSON object per line)
// so the log is both human-greppable and machine-parseable, and appends are
// atomic (`FILE_APPEND | LOCK_EX`).
//
// Auditing is OFF unless a directory is configured, and every write is
// best-effort: a logging failure must never break the request being recorded.
// The log holds usernames/display names and actor IPs, so — like the entity
// store — its directory is dropped a deny-all `.htaccess` and should live
// outside the web root.
class AuditLog
{
    private ?string $file = null;

    public function __construct(?string $directory = null, string $filename = 'audit.log')
    {
        if ($directory === null || $directory === '') {
            return; // disabled
        }
        if (!is_dir($directory)) {
            @mkdir($directory, 0750, true);
        }
        if (is_dir($directory) && is_writable($directory)) {
            Utils::protectDirectory($directory);
            $this->file = rtrim($directory, '/') . '/' . $filename;
        } else {
            error_log('UserAccess: auditing is off, cannot write to the directory ' . $directory);
        }
    }

    public function isEnabled(): bool
    {
        return $this->file !== null;
    }

    public function getFile(): ?string
    {
        return $this->file;
    }

    // Appends one audit entry as a JSON line. An ISO-8601 UTC `time` field is
    // added automatically when absent. No-op when disabled or unwritable.
    /** @param array<string, mixed> $entry */
    public function record(array $entry): void
    {
        if ($this->file === null) {
            return;
        }
        if (!array_key_exists('time', $entry)) {
            $entry = array_merge(['time' => gmdate('c')], $entry);
        }
        $line = json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
        if (@file_put_contents($this->file, $line . "\n", FILE_APPEND | LOCK_EX) === false) {
            error_log('UserAccess: cannot write to the audit log ' . $this->file);
        }
    }

    // Records an attempt to sign in through $method (session, passkey, basic or
    // bearer); $failure says why it was refused. $user is null when the attempt
    // named nobody we know. What was typed instead is not recorded, since it may
    // well be a password that went into the wrong field.
    public function recordSignIn(string $method, ?User $user, ?string $failure = null, string $action = 'auth.login'): void
    {
        $entry = [
            'actor' => $user === null ? 'unknown' : $user->getUserName(),
            'actorType' => $method,
            'ip' => Utils::getServerVariable('REMOTE_ADDR'),
            'action' => $action,
            'targetType' => 'User',
            'targetId' => $user?->getId(),
            'target' => $user?->getUserName(),
            'outcome' => $failure === null ? 'success' : 'failure',
        ];
        if ($failure !== null) {
            $entry['reason'] = $failure;
        }
        $this->record($entry);
    }
}
