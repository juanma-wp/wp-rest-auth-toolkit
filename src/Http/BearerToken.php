<?php

declare(strict_types=1);

namespace WPRestAuth\AuthToolkit\Http;

/**
 * Shared Bearer handling for plugins that share one REST request.
 *
 * A plugin that does not recognize the token returns the incoming result
 * unchanged. It authenticates, or returns its own error, only for a token
 * it claims.
 *
 * @package WPRestAuth\AuthToolkit\Http
 */
class BearerToken
{
    /**
     * Token from an Authorization header, or null when it is not a Bearer token.
     */
    public static function extract(?string $header): ?string
    {
        if ($header === null || $header === '') {
            return null;
        }

        if (stripos($header, 'Bearer ') !== 0) {
            return null;
        }

        $token = trim(substr($header, 7));
        return $token === '' ? null : $token;
    }

    /**
     * Token from the usual server keys, or null when none is a Bearer token.
     *
     * @param array<string, mixed> $server
     */
    public static function fromServer(array $server): ?string
    {
        $keys = ['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION', 'Authorization'];
        foreach ($keys as $key) {
            if (!isset($server[$key]) || !is_string($server[$key])) {
                continue;
            }
            $token = self::extract($server[$key]);
            if ($token !== null) {
                return $token;
            }
        }

        return null;
    }

    /**
     * Leave $result alone unless this plugin owns the Bearer token.
     *
     * @param mixed $result Incoming rest_authentication_errors value.
     * @param callable(string): bool $isMine
     * @param callable(string): mixed $authenticate
     * @return mixed Unchanged $result, or whatever $authenticate returns.
     */
    public static function apply($result, ?string $token, callable $isMine, callable $authenticate)
    {
        if (!empty($result) || $token === null) {
            return $result;
        }

        if ($isMine($token) !== true) {
            return $result;
        }

        return $authenticate($token);
    }
}
