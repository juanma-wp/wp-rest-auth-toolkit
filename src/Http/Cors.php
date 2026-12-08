<?php

declare(strict_types=1);

namespace WPRestAuth\AuthToolkit\Http;

/**
 * CORS (Cross-Origin Resource Sharing) handler.
 *
 * When enabled, this class is the only REST CORS authority. It removes
 * WordPress core's rest_send_cors_headers callback, which reflects any
 * Origin and sends Access-Control-Allow-Credentials. Headers are emitted
 * only for an allowlisted origin.
 *
 * Allowlist rules:
 * - An empty list denies every cross-origin browser request. Same-origin
 *   requests do not need these headers and keep working.
 * - A line whose entire value is "*" is ignored. It is never reflected and
 *   never combined with Access-Control-Allow-Credentials.
 * - A "*" inside a host matches exactly one DNS label.
 *   https://*.example.com matches https://app.example.com and does not match
 *   https://a.b.example.com. Each "*" is one label, so https://*.*.example.com
 *   matches two labels. Scheme and port must match exactly (https://a.example.com
 *   does not match https://a.example.com:443). Comparison is case-insensitive
 *   and ignores one trailing slash.
 *
 * @package WPRestAuth\AuthToolkit\Http
 */
class Cors
{
    /**
     * Whether the bare "*" misconfiguration was already reported this process.
     *
     * @var bool
     */
    private static bool $bareWildcardNoted = false;

    /**
     * WordPress core hook that reflects any Origin with credentials.
     */
    private const CORE_CORS_HOOK = 'rest_pre_serve_request';

    /**
     * WordPress core callback. Registered at the default priority, 10.
     */
    private const CORE_CORS_CALLBACK = 'rest_send_cors_headers';

    /**
     * Handle a CORS request and add headers only for an allowed origin.
     *
     * @param array|string $allowed_origins Allowed origins (array or newline-separated string).
     * @param array        $options         {
     *     Optional CORS options.
     *
     *     @type bool  $credentials       Send Access-Control-Allow-Credentials. Default true.
     *                                    Ignored for a bare "*": that entry never allows credentials.
     *     @type array $methods           Allowed methods.
     *     @type array $headers           Allowed request headers.
     *     @type int   $max_age           Preflight cache lifetime in seconds.
     *     @type bool  $exit_on_preflight Exit after an allowed preflight. Default true.
     * }
     * @return void
     */
    public static function handleRequest($allowed_origins, array $options = []): void
    {
        self::removeCoreCorsFilter();

        $allowedList = self::prepareAllowList($allowed_origins);
        $origin = self::getOrigin();

        if ($origin === '') {
            return;
        }

        // A shared cache must not reuse a denial, or a reflected origin, for a different Origin.
        self::sendHeader('Vary: Origin', false);

        $reflected = self::allowedOriginValue($origin, $allowedList);
        if ($reflected === null) {
            return;
        }

        self::setHeaders($reflected, $options);

        if (self::isPreflightRequest()) {
            self::handlePreflight($options);
        }
    }

    /**
     * Register this class as the REST CORS authority.
     *
     * Core's rest_send_cors_headers filter is removed on rest_api_init and
     * again at the start of rest_pre_serve_request, before core's priority-10
     * callback would reflect the request Origin.
     *
     * @param array|string $allowed_origins Allowed origins.
     * @return void
     */
    public static function enableForWordPress($allowed_origins): void
    {
        $boot = static function () use ($allowed_origins): void {
            self::removeCoreCorsFilter();
            self::handleRequest($allowed_origins);
        };

        if (!function_exists('add_action')) {
            $boot();
            return;
        }

        add_action('rest_api_init', $boot, 99);

        if (function_exists('add_filter')) {
            add_filter(
                self::CORE_CORS_HOOK,
                static function ($served) {
                    self::removeCoreCorsFilter();
                    return $served;
                },
                0
            );
        }
    }

    /**
     * Whether a request Origin is on the allowlist.
     *
     * An empty list matches nothing. A bare "*" matches nothing and is reported
     * with _doing_it_wrong(). Wildcard rules match handleRequest().
     *
     * @param string       $origin          Request Origin value.
     * @param array|string $allowed_origins Allowlist.
     * @return bool
     */
    public static function originIsAllowed(string $origin, $allowed_origins): bool
    {
        return self::allowedOriginValue($origin, self::prepareAllowList($allowed_origins)) !== null;
    }

    /**
     * Check if the current request is an OPTIONS preflight request.
     *
     * @return bool True if this is an OPTIONS request.
     */
    public static function isOptionsRequest(): bool
    {
        return self::isPreflightRequest();
    }

    /**
     * Create a REST API response for OPTIONS preflight requests.
     *
     * Headers are already set by handleRequest(). This returns 200 OK.
     *
     * @return mixed WP_REST_Response if the class exists, otherwise null.
     */
    public static function handleOptionsRequest()
    {
        if (class_exists('WP_REST_Response')) {
            return new \WP_REST_Response(null, 200);
        }

        return null;
    }

    /**
     * Check if an origin is localhost (for development).
     *
     * @param string|null $origin Origin to check (null = auto-detect).
     * @return bool True if localhost.
     */
    public static function isLocalhost(?string $origin = null): bool
    {
        $origin = $origin ?? self::getOrigin();

        $localhostPatterns = [
            'http://localhost',
            'https://localhost',
            'http://127.0.0.1',
            'https://127.0.0.1',
        ];

        foreach ($localhostPatterns as $pattern) {
            if (strpos($origin, $pattern) === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * Get allowed origins from a WordPress option.
     *
     * @param string $option_key Option key in WordPress.
     * @param string $default    Default value.
     * @return array Allowed origins. A bare "*" is not included; it is ignored.
     */
    public static function getFromWordPressOption(string $option_key, string $default = ''): array
    {
        if (!function_exists('get_option')) {
            return self::prepareAllowList($default);
        }

        $origins = get_option($option_key, $default);
        return self::prepareAllowList($origins);
    }

    /**
     * Drop WordPress core's reflect-any-origin REST callback.
     *
     * @return void
     */
    private static function removeCoreCorsFilter(): void
    {
        if (!function_exists('remove_filter')) {
            return;
        }

        remove_filter(self::CORE_CORS_HOOK, self::CORE_CORS_CALLBACK, 10);
    }

    /**
     * Set CORS headers for one specific allowed origin.
     *
     * The origin argument is a normalized http(s) origin, never "*".
     *
     * @param string $origin  Normalized allowed origin.
     * @param array  $options CORS options.
     * @return void
     */
    private static function setHeaders(string $origin, array $options): void
    {
        $defaults = [
            'credentials' => true,
            'methods'     => ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH'],
            'headers'     => ['Authorization', 'Content-Type', 'X-Requested-With', 'X-WP-Nonce'],
            'max_age'     => 86400,
        ];

        $options = array_merge($defaults, $options);

        self::sendHeader('Access-Control-Allow-Origin: ' . $origin);

        if (!empty($options['credentials'])) {
            self::sendHeader('Access-Control-Allow-Credentials: true');
        }

        self::sendHeader('Access-Control-Allow-Methods: ' . implode(', ', $options['methods']));
        self::sendHeader('Access-Control-Allow-Headers: ' . implode(', ', $options['headers']));
        self::sendHeader('Access-Control-Max-Age: ' . $options['max_age']);
    }

    /**
     * Finish an allowed preflight.
     *
     * Disallowed origins never reach this method, so they do not get a
     * permissive 200 that carries CORS headers.
     *
     * @param array $options CORS options.
     * @return void
     */
    private static function handlePreflight(array $options): void
    {
        self::sendStatus(200);

        $shouldExit = !array_key_exists('exit_on_preflight', $options) || $options['exit_on_preflight'];
        if ($shouldExit) {
            exit;
        }
    }

    /**
     * Check if the request is a preflight request.
     *
     * @return bool True if preflight.
     */
    private static function isPreflightRequest(): bool
    {
        return isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'OPTIONS';
    }

    /**
     * Read the Origin header.
     *
     * @return string Origin URL or an empty string.
     */
    private static function getOrigin(): string
    {
        if (!isset($_SERVER['HTTP_ORIGIN'])) {
            return '';
        }

        $origin = (string) $_SERVER['HTTP_ORIGIN'];
        if (function_exists('wp_unslash')) {
            $origin = wp_unslash($origin);
        } else {
            $origin = stripslashes($origin);
        }

        if (function_exists('sanitize_text_field')) {
            return sanitize_text_field($origin);
        }

        return (string) filter_var($origin, FILTER_SANITIZE_URL);
    }

    /**
     * Parse allowed origins from an array or a newline-separated string.
     *
     * @param array|string $origins Allowed origins.
     * @return array<int, string>
     */
    private static function parseOrigins($origins): array
    {
        if (is_array($origins)) {
            $items = $origins;
        } elseif (is_string($origins)) {
            $items = preg_split('/\r\n|\r|\n/', $origins);
            if ($items === false) {
                return [];
            }
        } else {
            return [];
        }

        $parsed = [];
        foreach ($items as $item) {
            if (!is_string($item)) {
                continue;
            }
            $parsed[] = trim($item);
        }

        return $parsed;
    }

    /**
     * Build the allowlist and report a bare "*".
     *
     * The bare "*" entry is removed. Callers cannot combine it with credentials
     * because it is not an allowed origin at all.
     *
     * @param array|string $origins Allowed origins.
     * @return array<int, string>
     */
    private static function prepareAllowList($origins): array
    {
        $list = [];
        $bareWildcard = false;

        foreach (self::parseOrigins($origins) as $item) {
            if ($item === '') {
                continue;
            }
            if ($item === '*') {
                $bareWildcard = true;
                continue;
            }
            $list[] = $item;
        }

        if ($bareWildcard) {
            self::noteBareWildcard();
        }

        return $list;
    }

    /**
     * Report that a bare "*" allowlist entry was ignored.
     *
     * @return void
     */
    private static function noteBareWildcard(): void
    {
        if (self::$bareWildcardNoted) {
            return;
        }
        self::$bareWildcardNoted = true;

        $message = 'A bare "*" CORS origin is ignored and is never combined with '
            . 'Access-Control-Allow-Credentials. List explicit origins, or a single-label '
            . 'pattern such as https://*.example.com. An empty list denies cross-origin requests.';

        if (function_exists('_doing_it_wrong')) {
            _doing_it_wrong(__METHOD__, $message, '1.3.0');
            return;
        }

        trigger_error($message, E_USER_WARNING);
    }

    /**
     * Normalized origin to reflect, or null when the request is not allowed.
     *
     * @param string             $origin      Request Origin header.
     * @param array<int, string> $allowedList Prepared allowlist, without "*".
     * @return string|null
     */
    private static function allowedOriginValue(string $origin, array $allowedList): ?string
    {
        if ($allowedList === []) {
            return null;
        }

        $originParts = self::parseOrigin($origin, false);
        if ($originParts === null) {
            return null;
        }

        foreach ($allowedList as $allowed) {
            $allowedParts = self::parseOrigin($allowed, false);
            if ($allowedParts !== null && $allowedParts['normalized'] === $originParts['normalized']) {
                return $originParts['normalized'];
            }
            if (self::matchesPattern($originParts, $allowed)) {
                return $originParts['normalized'];
            }
        }

        return null;
    }

    /**
     * Whether a normalized origin matches a single-label wildcard pattern.
     *
     * The regex is anchored. Dots are escaped. "*" becomes one DNS label and
     * cannot match a suffix, a prefix, or userinfo (@).
     *
     * @param array  $originParts Parsed request origin from parseOrigin().
     * @param string $pattern     Allowlist pattern.
     * @return bool
     */
    private static function matchesPattern(array $originParts, string $pattern): bool
    {
        if (strpos($pattern, '*') === false) {
            return false;
        }

        $patternParts = self::parseOrigin($pattern, true);
        if ($patternParts === null) {
            return false;
        }

        if ($originParts['scheme'] !== $patternParts['scheme'] || $originParts['port'] !== $patternParts['port']) {
            return false;
        }

        if (strpos($patternParts['host'], ':') !== false || strpos($patternParts['host'], '[') !== false) {
            return false;
        }

        $originLabels = explode('.', $originParts['host']);
        $patternLabels = explode('.', $patternParts['host']);
        if (count($originLabels) !== count($patternLabels)) {
            return false;
        }

        $hostRegex = '';
        $sawWildcard = false;
        foreach ($patternLabels as $index => $label) {
            if ($index > 0) {
                $hostRegex .= '\\.';
            }
            if ($label === '*') {
                $sawWildcard = true;
                $hostRegex .= '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
                continue;
            }
            if ($label === '' || strpos($label, '*') !== false || !self::isDnsLabel($label)) {
                return false;
            }
            $hostRegex .= preg_quote($label, '/');
        }

        if (!$sawWildcard) {
            return false;
        }

        $port = $patternParts['port'] === null ? '' : ':' . $patternParts['port'];
        $regex = '/^' . preg_quote($patternParts['scheme'], '/') . ':\\/\\/' . $hostRegex . preg_quote($port, '/') . '$/';

        return preg_match($regex, $originParts['normalized']) === 1;
    }

    /**
     * Parse an origin into scheme, host, and port.
     *
     * @param string $origin            Origin or pattern.
     * @param bool   $allowWildcardHost True when "*" may appear as a full host label.
     * @return array{scheme: string, host: string, port: int|null, normalized: string}|null
     */
    private static function parseOrigin(string $origin, bool $allowWildcardHost): ?array
    {
        $origin = trim($origin);
        if ($origin === '' || strpbrk($origin, "\r\n\0") !== false) {
            return null;
        }
        if (substr($origin, -1) === '/') {
            $origin = substr($origin, 0, -1);
        }

        // parse_url() is the library fallback. WordPress is not required to judge an Origin.
        // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url
        $parts = parse_url($origin);
        if (!is_array($parts) || empty($parts['scheme']) || !isset($parts['host']) || $parts['host'] === '') {
            return null;
        }
        if (isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])) {
            return null;
        }
        if (isset($parts['path']) && $parts['path'] !== '' && $parts['path'] !== '/') {
            return null;
        }

        $scheme = strtolower((string) $parts['scheme']);
        if ($scheme !== 'http' && $scheme !== 'https') {
            return null;
        }

        $host = strtolower((string) $parts['host']);
        if (!$allowWildcardHost && strpos($host, '*') !== false) {
            return null;
        }
        if ($allowWildcardHost && !self::isWildcardHost($host)) {
            return null;
        }
        if (!$allowWildcardHost && !self::isConcreteHost($host)) {
            return null;
        }

        $port = null;
        if (isset($parts['port'])) {
            $port = (int) $parts['port'];
            if ($port < 1) {
                return null;
            }
        }

        $normalized = $scheme . '://' . $host . ($port === null ? '' : ':' . $port);

        return [
            'scheme'     => $scheme,
            'host'       => $host,
            'port'       => $port,
            'normalized' => $normalized,
        ];
    }

    /**
     * Whether a pattern host uses "*" only as whole labels.
     *
     * @param string $host Lowercased host, possibly containing "*".
     * @return bool
     */
    private static function isWildcardHost(string $host): bool
    {
        if ($host === '' || strpos($host, ':') !== false || strpos($host, '[') !== false) {
            return false;
        }

        $labels = explode('.', $host);
        $sawWildcard = false;
        foreach ($labels as $label) {
            if ($label === '*') {
                $sawWildcard = true;
                continue;
            }
            if (!self::isDnsLabel($label)) {
                return false;
            }
        }

        return $sawWildcard;
    }

    /**
     * Whether a request host is a DNS name or an IP address.
     *
     * @param string $host Lowercased host without a wildcard.
     * @return bool
     */
    private static function isConcreteHost(string $host): bool
    {
        $ip = $host;
        if (strlen($ip) > 1 && $ip[0] === '[' && substr($ip, -1) === ']') {
            $ip = substr($ip, 1, -1);
        }
        if (filter_var($ip, FILTER_VALIDATE_IP)) {
            return true;
        }

        $labels = explode('.', $host);
        foreach ($labels as $label) {
            if (!self::isDnsLabel($label)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Whether a string is one DNS label.
     *
     * @param string $label Label to test.
     * @return bool
     */
    private static function isDnsLabel(string $label): bool
    {
        return preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $label) === 1;
    }

    /**
     * Send a single response header.
     *
     * @param string $header  Header line.
     * @param bool   $replace True to replace a header of the same name.
     * @return void
     */
    private static function sendHeader(string $header, bool $replace = true): void
    {
        header($header, $replace);
    }

    /**
     * Set the HTTP status code.
     *
     * @param int $code Status code.
     * @return void
     */
    private static function sendStatus(int $code): void
    {
        http_response_code($code);
    }
}
