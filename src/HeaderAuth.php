<?php

namespace InStacks\UserAccess;

use Exception;

class HeaderAuth
{
    public static function checkBasicAuthentication(UserProviderInterface $userProvider, LoginThrottle $throttle, ?AuditLog $auditLog = null): ?User
    {
        $authorizationHeader = Utils::getServerVariable('HTTP_AUTHORIZATION') ?: Utils::getServerVariable('REDIRECT_HTTP_AUTHORIZATION');
        if (!str_starts_with($authorizationHeader, 'Basic ')) {
            return null;
        }
        $base64Credentials = substr($authorizationHeader, 6);
        $decoded = base64_decode($base64Credentials, true);
        if ($decoded === false || !str_contains($decoded, ':')) {
            return null;
        }
        // Split on the first colon only so passwords may contain ':'.
        list($userName, $password) = explode(':', $decoded, 2);
        $user = null;
        if ($userProvider->exists('userName', $userName)) {
            $user = $userProvider->read('userName', $userName);
        }
        // Shared brute-force lockout: HTTP Basic has no session to carry a
        // counter, so without this an attacker could retry credentials without
        // limit. Keyed by account + client IP.
        $throttleKey = $throttle->key($userName, $user);
        if ($throttle->isLocked($throttleKey)) {
            // Still burn a dummy verify so a locked account is not
            // distinguishable by timing from a rejected password.
            User::verifyPasswordOfNobody($password);
            $auditLog?->recordSignIn('basic', $user, 'locked');
            return null;
        }
        if ($user !== null) {
            // The password is checked first either way, so a deactivated account
            // takes as long to refuse as a wrong password.
            if ($user->verifyPassword($password) && $user->isActive() && $throttle->registerSuccess($throttleKey)) {
                return $user;
            }
        } else {
            // Perform a dummy verification to keep timing independent of
            // whether the username exists.
            User::verifyPasswordOfNobody($password);
        }
        $throttle->registerFailure($throttleKey);
        $auditLog?->recordSignIn('basic', $user, 'credentials');
        return null;
    }

}
