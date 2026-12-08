<?php

declare(strict_types=1);

namespace WPRestAuth\AuthToolkit\JWT;

/**
 * Unverified look at a JWT's header and payload.
 *
 * This does not check the signature or the expiry. Callers use it to decide
 * whether a Bearer token belongs to them before they verify it.
 *
 * @package WPRestAuth\AuthToolkit\JWT
 */
class JwtStructure
{
    /**
     * Read the header and payload of a three-segment JWT.
     *
     * @param string $jwt Compact JWT.
     * @return array{header: array<string, mixed>, payload: array<string, mixed>}|null
     */
    public static function peek(string $jwt): ?array
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            return null;
        }

        $header = self::decodeObject($parts[0]);
        $payload = self::decodeObject($parts[1]);
        if ($header === null || $payload === null || !self::isSegment($parts[2])) {
            return null;
        }

        return [
            'header' => $header,
            'payload' => $payload,
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    private static function decodeObject(string $segment): ?array
    {
        if (!self::isSegment($segment)) {
            return null;
        }

        $json = Base64Url::decode($segment);
        if ($json === '') {
            return null;
        }

        $decoded = json_decode($json);
        if (!is_object($decoded)) {
            return null;
        }

        $asArray = json_decode($json, true);
        return is_array($asArray) ? $asArray : null;
    }

    private static function isSegment(string $segment): bool
    {
        return $segment !== '' && preg_match('/^[A-Za-z0-9_-]+$/', $segment) === 1;
    }
}
