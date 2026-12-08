<?php

declare(strict_types=1);

namespace WPRestAuth\AuthToolkit\Http;

/**
 * Cookie Configuration Manager
 *
 * Provides environment-aware cookie configuration for authentication tokens.
 * Automatically adjusts cookie security settings based on environment (development/staging/production)
 * with optional manual overrides via WordPress admin settings or constants.
 *
 * Priority order:
 * 1. Constants (defined in wp-config.php)
 * 2. Filters (programmatic control)
 * 3. Saved options (admin panel)
 * 4. Environment-based defaults (if auto-detection enabled)
 * 5. Hard-coded defaults
 *
 * @package WPRestAuth\AuthToolkit\Http
 */
class CookieConfig
{
    /**
     * Environment types
     */
    private const ENV_DEVELOPMENT = 'development';
    private const ENV_STAGING     = 'staging';
    private const ENV_PRODUCTION  = 'production';

    /**
     * Cookie configuration cache
     *
     * @var array<string, mixed>|null
     */
    private static ?array $config_cache = null;

    /**
     * Option name prefix for storing configuration
     * Each plugin should override this via constructor parameter
     *
     * @var string
     */
    private static string $option_prefix = 'wp_rest_auth_cookie_config';

    /**
     * Filter prefix for WordPress hooks
     *
     * @var string
     */
    private static string $filter_prefix = 'wp_rest_auth_cookie';

    /**
     * Constant prefix for wp-config.php constants
     *
     * @var string
     */
    private static string $constant_prefix = 'WP_REST_AUTH_COOKIE';

    /**
     * Get cookie configuration for current environment
     *
     * @param string $option_name   Option name for storing config (default: 'wp_rest_auth_cookie_config')
     * @param string $filter_prefix Filter prefix for hooks (default: 'wp_rest_auth_cookie')
     * @param string $constant_prefix Constant prefix (default: 'WP_REST_AUTH_COOKIE')
     * @return array{
     *     enabled: bool,
     *     name: string,
     *     samesite: string,
     *     secure: bool,
     *     path: string,
     *     domain: string,
     *     httponly: bool,
     *     lifetime: int,
     *     environment: string,
     *     auto_detect: bool
     * }
     */
    public static function getConfig(
        string $option_name = 'wp_rest_auth_cookie_config',
        string $filter_prefix = 'wp_rest_auth_cookie',
        string $constant_prefix = 'WP_REST_AUTH_COOKIE'
    ): array {
        // Use cache key based on option name
        $cache_key = md5($option_name);

        if (null !== self::$config_cache && isset(self::$config_cache[$cache_key])) {
            return self::$config_cache[$cache_key];
        }

        // Set prefixes for this call
        self::$option_prefix   = $option_name;
        self::$filter_prefix   = $filter_prefix;
        self::$constant_prefix = $constant_prefix;

        $saved_config = self::getSavedConfig();
        $auto_detect  = self::isAutoDetectEnabled($saved_config);
        $environment  = self::detectEnvironment();

        // Start with base defaults
        $config = self::getBaseDefaults();

        // Apply environment-based defaults if auto-detection is enabled
        if ($auto_detect) {
            $config = array_merge($config, self::getEnvironmentDefaults($environment));
        }

        // Apply saved options from admin panel
        $config = array_merge($config, self::applySavedConfig($saved_config));

        // Apply constants (highest priority after filters)
        $config = self::applyConstants($config);

        // Add metadata
        $config['environment'] = $environment;
        $config['auto_detect'] = $auto_detect;

        // Apply global filter
        if (function_exists('apply_filters')) {
            $config = apply_filters("{$filter_prefix}_config", $config);
        }

        // Apply individual field filters
        foreach ($config as $key => $value) {
            if (function_exists('apply_filters')) {
                $config[$key] = apply_filters("{$filter_prefix}_{$key}", $value, $config);
            }
        }

        // Final validation
        $config = self::validateConfig($config);

        // Cache the result
        if (!is_array(self::$config_cache)) {
            self::$config_cache = [];
        }
        self::$config_cache[$cache_key] = $config;

        // Debug logging if enabled
        self::maybeLogConfig($config);

        return $config;
    }

    /**
     * Get base default configuration values
     *
     * @return array<string, mixed>
     */
    private static function getBaseDefaults(): array
    {
        $default_lifetime = defined('DAY_IN_SECONDS') ? DAY_IN_SECONDS : 86400;

        return [
            'enabled'  => true,
            'name'     => 'auth_session',
            'samesite' => 'Lax',
            'secure'   => true,
            'path'     => '/',
            'domain'   => '',
            'httponly' => true,
            'lifetime' => $default_lifetime,
        ];
    }

    /**
     * Get environment-specific default configuration
     *
     * SameSite=None is selected only for a schemeful cross-site request that
     * is also HTTPS. Another port on the same host is same-site. Browsers
     * reject SameSite=None without Secure, including on localhost, so plain
     * HTTP stays Lax.
     *
     * @param string $environment Current environment
     * @return array<string, mixed>
     */
    private static function getEnvironmentDefaults(string $environment): array
    {
        $defaults = [];
        $https = self::isSecure();
        $crossSite = self::isCrossSite();
        $sameSiteValue = self::ENV_PRODUCTION === $environment ? 'Strict' : 'Lax';

        switch ($environment) {
            case self::ENV_DEVELOPMENT:
                $defaults = [
                    'secure'   => $https,
                    'samesite' => ($crossSite && $https) ? 'None' : 'Lax',
                    'path'     => '/',
                ];
                break;

            case self::ENV_STAGING:
                $defaults = [
                    'secure'   => true,
                    'samesite' => ($crossSite && $https) ? 'None' : $sameSiteValue,
                    'path'     => '/',
                ];
                break;

            case self::ENV_PRODUCTION:
                $defaults = [
                    'secure'   => true,
                    'samesite' => ($crossSite && $https) ? 'None' : $sameSiteValue,
                    'path'     => '/wp-json/',
                ];
                break;
        }

        // Apply filter if available
        if (function_exists('apply_filters')) {
            $defaults = apply_filters(
                self::$filter_prefix . '_environment_defaults',
                $defaults,
                $environment
            );
        }

        return $defaults;
    }

    /**
     * Apply saved configuration from admin panel
     *
     * @param array<string, mixed> $saved_config Saved configuration
     * @return array<string, mixed>
     */
    private static function applySavedConfig(array $saved_config): array
    {
        $config = [];

        if (isset($saved_config['samesite']) && 'auto' !== $saved_config['samesite']) {
            $config['samesite'] = self::validateSameSite($saved_config['samesite']);
        }

        if (isset($saved_config['secure']) && 'auto' !== $saved_config['secure']) {
            $config['secure'] = self::parseBoolean($saved_config['secure']);
        }

        if (isset($saved_config['path']) && 'auto' !== $saved_config['path']) {
            $config['path'] = self::sanitizeTextField($saved_config['path']);
        }

        if (isset($saved_config['domain']) && 'auto' !== $saved_config['domain']) {
            $config['domain'] = self::sanitizeTextField($saved_config['domain']);
        }

        // Only allow httponly override in debug mode
        if (isset($saved_config['httponly']) && self::isDebugMode()) {
            $config['httponly'] = self::parseBoolean($saved_config['httponly']);
        }

        if (isset($saved_config['enabled'])) {
            $config['enabled'] = self::parseBoolean($saved_config['enabled']);
        }

        if (isset($saved_config['name']) && !empty($saved_config['name'])) {
            $config['name'] = self::sanitizeKey($saved_config['name']);
        }

        if (isset($saved_config['lifetime']) && is_numeric($saved_config['lifetime'])) {
            $config['lifetime'] = absint($saved_config['lifetime']);
        }

        return $config;
    }

    /**
     * Apply constants to configuration
     *
     * Constants have higher priority than saved options
     *
     * @param array<string, mixed> $config Current configuration
     * @return array<string, mixed>
     */
    private static function applyConstants(array $config): array
    {
        $constant_map = [
            '_ENABLED'  => 'enabled',
            '_NAME'     => 'name',
            '_SAMESITE' => 'samesite',
            '_SECURE'   => 'secure',
            '_PATH'     => 'path',
            '_DOMAIN'   => 'domain',
            '_HTTPONLY' => 'httponly',
            '_LIFETIME' => 'lifetime',
        ];

        foreach ($constant_map as $suffix => $key) {
            $constant = self::$constant_prefix . $suffix;

            if (defined($constant)) {
                $value = constant($constant);

                // Type conversion based on key
                switch ($key) {
                    case 'enabled':
                    case 'secure':
                    case 'httponly':
                        $config[$key] = self::parseBoolean($value);
                        break;

                    case 'lifetime':
                        $config[$key] = absint($value);
                        break;

                    case 'samesite':
                        $config[$key] = self::validateSameSite((string) $value);
                        break;

                    case 'name':
                        $config[$key] = self::sanitizeKey($value);
                        break;

                    default:
                        $config[$key] = self::sanitizeTextField($value);
                        break;
                }
            }
        }

        return $config;
    }

    /**
     * Validate final configuration
     *
     * @param array<string, mixed> $config Configuration to validate
     * @return array<string, mixed>
     */
    private static function validateConfig(array $config): array
    {
        // Browsers reject SameSite=None without Secure, including on localhost.
        $paired = self::pairSameSiteSecure((string) $config['samesite'], (bool) $config['secure']);
        $config['samesite'] = $paired['samesite'];
        $config['secure'] = $paired['secure'];

        // Validate SameSite value
        $config['samesite'] = self::validateSameSite($config['samesite']);

        // Ensure lifetime is positive
        if ($config['lifetime'] <= 0) {
            $default_lifetime = defined('DAY_IN_SECONDS') ? DAY_IN_SECONDS : 86400;
            $config['lifetime'] = $default_lifetime;
        }

        // Ensure name is not empty
        if (empty($config['name'])) {
            $config['name'] = 'auth_session';
        }

        return $config;
    }

    /**
     * Check if auto-detection is enabled
     *
     * @param array<string, mixed> $saved_config Saved configuration
     * @return bool
     */
    private static function isAutoDetectEnabled(array $saved_config): bool
    {
        // Check for constant override
        $constant = self::$constant_prefix . '_AUTO_DETECT';
        if (defined($constant)) {
            return (bool) constant($constant);
        }

        // Check saved option (default to true)
        if (isset($saved_config['auto_detect'])) {
            return self::parseBoolean($saved_config['auto_detect']);
        }

        return true;
    }

    /**
     * Parse boolean value from various formats
     *
     * @param mixed $value Value to parse
     * @return bool
     */
    private static function parseBoolean($value): bool
    {
        if (is_bool($value)) {
            return $value;
        }

        if (is_numeric($value)) {
            return (bool) $value;
        }

        if (is_string($value)) {
            $value = strtolower(trim($value));
            return in_array($value, ['1', 'true', 'yes', 'on'], true);
        }

        return false;
    }

    /**
     * Log configuration if debug mode is enabled
     *
     * @param array<string, mixed> $config Configuration to log
     */
    private static function maybeLogConfig(array $config): void
    {
        // Logging is disabled for production - only enable in development if needed
        // Use WordPress do_action() for custom logging instead
        if (!self::isDebugMode()) {
            return;
        }

        // Trigger action for custom logging handlers
        if (function_exists('do_action')) {
            do_action('wp_rest_auth_cookie_config_log', $config);
        }
    }

    /**
     * Detect current environment
     *
     * An explicit WP_ENVIRONMENT_TYPE constant or environment variable wins.
     * `local` is development. WordPress 5.5+ returns `production` from
     * wp_get_environment_type() when that value is unset. That implicit
     * default is ignored so the request host and WP_DEBUG still select
     * development or staging.
     *
     * @return string One of: 'development', 'staging', 'production'
     */
    private static function detectEnvironment(): string
    {
        $explicit = self::explicitEnvironmentType();
        if (null !== $explicit) {
            return $explicit;
        }

        return self::detectEnvironmentFromHost();
    }

    /**
     * Read an explicit WP_ENVIRONMENT_TYPE, ignoring WordPress's production default.
     *
     * The constant wins over the environment variable, matching WordPress.
     * An invalid explicit value is production, which is how core treats it,
     * and it still wins over the host fallback.
     *
     * @return string|null development, staging, production, or null when unset
     */
    private static function explicitEnvironmentType(): ?string
    {
        $raw = null;

        if (defined('WP_ENVIRONMENT_TYPE')) {
            $constant = constant('WP_ENVIRONMENT_TYPE');
            if (is_string($constant) && $constant !== '') {
                $raw = $constant;
            }
        }

        if (null === $raw && function_exists('getenv')) {
            $env = getenv('WP_ENVIRONMENT_TYPE');
            if (is_string($env) && $env !== '') {
                $raw = $env;
            }
        }

        if (null === $raw) {
            return null;
        }

        $raw = strtolower(trim($raw));
        if ('local' === $raw) {
            return self::ENV_DEVELOPMENT;
        }
        if (in_array($raw, [self::ENV_DEVELOPMENT, self::ENV_STAGING, self::ENV_PRODUCTION], true)) {
            return $raw;
        }

        return self::ENV_PRODUCTION;
    }

    /**
     * Classify the request host when WP_ENVIRONMENT_TYPE is unset.
     *
     * The port is removed first. localhost:8884 is still localhost.
     *
     * @return string
     */
    private static function detectEnvironmentFromHost(): string
    {
        $host = self::requestHost();

        if (
            in_array($host, ['localhost', '127.0.0.1', '::1'], true) ||
            substr($host, -6) === '.local' ||
            substr($host, -5) === '.test' ||
            substr($host, -10) === '.localhost' ||
            self::isDebugMode()
        ) {
            return self::ENV_DEVELOPMENT;
        }

        if (
            false !== strpos($host, 'staging') ||
            false !== strpos($host, 'dev') ||
            false !== strpos($host, 'test')
        ) {
            return self::ENV_STAGING;
        }

        return self::ENV_PRODUCTION;
    }

    /**
     * Host name from HTTP_HOST, without a port.
     *
     * @return string
     */
    private static function requestHost(): string
    {
        if (!isset($_SERVER['HTTP_HOST'])) {
            return '';
        }

        // Unslash and sanitize below. wp_unslash() is optional when WordPress is not loaded.
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash
        $value = $_SERVER['HTTP_HOST'];
        if (function_exists('wp_unslash')) {
            $value = wp_unslash($value);
        } else {
            $value = stripslashes((string) $value);
        }

        $host = strtolower(trim(self::sanitizeTextField($value)));
        if ($host === '') {
            return '';
        }

        if ($host[0] === '[') {
            $end = strpos($host, ']');
            if ($end !== false) {
                return substr($host, 1, $end - 1);
            }
        }

        $colon = strpos($host, ':');
        if ($colon !== false) {
            return substr($host, 0, $colon);
        }

        return $host;
    }

    /**
     * Validate SameSite value
     *
     * @param string $value Value to validate
     * @return string Valid SameSite value
     */
    private static function validateSameSite(string $value): string
    {
        $valid = ['None', 'Lax', 'Strict'];
        return in_array($value, $valid, true) ? $value : 'Strict';
    }

    /**
     * Update cookie configuration
     *
     * @param array<string, mixed> $config New configuration
     * @param string $option_name Option name
     * @return bool True on success, false on failure
     */
    public static function updateConfig(array $config, string $option_name = 'wp_rest_auth_cookie_config'): bool
    {
        self::clearCache(); // Clear all cache

        if (function_exists('update_option')) {
            return update_option($option_name, $config);
        }

        return false;
    }

    /**
     * Get default configuration values for admin panel
     *
     * @return array{
     *     enabled: bool,
     *     name: string,
     *     samesite: string,
     *     secure: string,
     *     path: string,
     *     domain: string,
     *     httponly: bool,
     *     lifetime: int,
     *     auto_detect: bool
     * }
     */
    public static function getDefaults(): array
    {
        $default_lifetime = defined('DAY_IN_SECONDS') ? DAY_IN_SECONDS : 86400;

        return [
            'enabled'     => true,
            'name'        => 'auth_session',
            'samesite'    => 'auto',
            'secure'      => 'auto',
            'path'        => 'auto',
            'domain'      => 'auto',
            'httponly'    => true,
            'lifetime'    => $default_lifetime,
            'auto_detect' => true,
        ];
    }

    /**
     * Get current environment type
     *
     * @return string
     */
    public static function getEnvironment(): string
    {
        return self::detectEnvironment();
    }

    /**
     * Check if current environment is development
     *
     * @return bool
     */
    public static function isDevelopment(): bool
    {
        return self::ENV_DEVELOPMENT === self::detectEnvironment();
    }

    /**
     * Check if current environment is production
     *
     * @return bool
     */
    public static function isProduction(): bool
    {
        return self::ENV_PRODUCTION === self::detectEnvironment();
    }

    /**
     * Clear configuration cache
     */
    public static function clearCache(): void
    {
        self::$config_cache = null;
    }

    /**
     * Check if request is over HTTPS
     *
     * @return bool True if secure
     */
    private static function isSecure(): bool
    {
        // Check WordPress function first
        if (function_exists('is_ssl')) {
            return is_ssl();
        }

        // Standard HTTPS detection
        if (isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
            return true;
        }

        // Check if behind proxy/load balancer
        if (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https') {
            return true;
        }

        if (isset($_SERVER['SERVER_PORT']) && (int) $_SERVER['SERVER_PORT'] === 443) {
            return true;
        }

        return false;
    }

    /**
     * Force a browser-legal SameSite and Secure pair.
     *
     * SameSite=None without Secure is rejected by Chrome and Firefox, including
     * on localhost. On an HTTPS request, Secure is turned on. On plain HTTP,
     * SameSite is lowered to Lax so a same-site cookie can still be stored.
     *
     * @param string $samesite Proposed SameSite value.
     * @param bool   $secure   Proposed Secure flag.
     * @return array{samesite: string, secure: bool}
     */
    public static function pairSameSiteSecure(string $samesite, bool $secure): array
    {
        if ('None' === $samesite && !$secure) {
            if (self::isSecure()) {
                $secure = true;
            } else {
                $samesite = 'Lax';
            }
        }

        return [
            'samesite' => $samesite,
            'secure'   => $secure,
        ];
    }

    /**
     * Whether the Origin header is a different schemeful site than this site.
     *
     * Same-site is the scheme plus the registrable domain. Ports are ignored:
     * http://localhost:5173 and http://localhost:8884 are the same site.
     * https://app.example.com and https://api.example.com are the same site.
     * A missing Origin is treated as same-site.
     *
     * @return bool True when the request is cross-site.
     */
    private static function isCrossSite(): bool
    {
        if (!isset($_SERVER['HTTP_ORIGIN']) || $_SERVER['HTTP_ORIGIN'] === '') {
            return false;
        }

        // Unslash below. wp_unslash() is optional when WordPress is not loaded.
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash
        $origin = (string) $_SERVER['HTTP_ORIGIN'];
        if (function_exists('wp_unslash')) {
            $origin = wp_unslash($origin);
        }

        $originParts = self::parseHttpUrl($origin);
        if (null === $originParts) {
            return true;
        }

        $siteParts = self::currentSiteParts();
        if (null === $siteParts) {
            return false;
        }

        if ($originParts['scheme'] !== $siteParts['scheme']) {
            return true;
        }

        return self::registrableDomain($originParts['host']) !== self::registrableDomain($siteParts['host']);
    }

    /**
     * Scheme and host for this WordPress site.
     *
     * get_site_url() wins when it is available. Otherwise the request host is
     * used, with the port removed, and the scheme follows HTTPS detection.
     *
     * @return array{scheme: string, host: string}|null
     */
    private static function currentSiteParts(): ?array
    {
        if (function_exists('get_site_url')) {
            $siteUrl = get_site_url();
            if (is_string($siteUrl) && $siteUrl !== '') {
                $parts = self::parseHttpUrl($siteUrl);
                if (null !== $parts) {
                    return $parts;
                }
            }
        }

        $host = self::requestHost();
        if ($host === '') {
            return null;
        }

        return [
            'scheme' => self::isSecure() ? 'https' : 'http',
            'host'   => $host,
        ];
    }

    /**
     * Parse an absolute http(s) URL into a scheme and host.
     *
     * @param string $url URL or Origin value.
     * @return array{scheme: string, host: string}|null
     */
    private static function parseHttpUrl(string $url): ?array
    {
        $url = trim($url);
        if ($url === '') {
            return null;
        }

        // parse_url() is only the fallback when WordPress is not loaded.
        // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url
        $parts = function_exists('wp_parse_url') ? wp_parse_url($url) : parse_url($url);
        if (!is_array($parts) || empty($parts['host']) || empty($parts['scheme'])) {
            return null;
        }

        $scheme = strtolower((string) $parts['scheme']);
        if ($scheme !== 'http' && $scheme !== 'https') {
            return null;
        }

        $host = strtolower((string) $parts['host']);
        if ($host !== '' && $host[0] === '[' && substr($host, -1) === ']') {
            $host = substr($host, 1, -1);
        }

        return [
            'scheme' => $scheme,
            'host'   => $host,
        ];
    }

    /**
     * Registrable domain used for the SameSite site boundary.
     *
     * This is not the public suffix list. A short set of multi-label suffixes
     * (co.uk, vercel.app, and similar) keeps foo.vercel.app and bar.vercel.app
     * cross-site. Other hosts use the last two labels, so app.example.com and
     * api.example.com are the same site. localhost and IP addresses stand alone.
     *
     * @param string $host Host name without a port.
     * @return string
     */
    private static function registrableDomain(string $host): string
    {
        $host = strtolower(rtrim($host, '.'));
        if ($host === '' || $host === 'localhost' || self::isIpHost($host)) {
            return $host;
        }

        $labels = explode('.', $host);
        $count = count($labels);
        if ($count < 2) {
            return $host;
        }

        $tail2 = $labels[$count - 2] . '.' . $labels[$count - 1];
        if ($count >= 3 && in_array($tail2, self::multiLabelSuffixes(), true)) {
            return $labels[$count - 3] . '.' . $tail2;
        }

        return $tail2;
    }

    /**
     * Whether a host is an IP address.
     *
     * @param string $host Host without brackets.
     * @return bool
     */
    private static function isIpHost(string $host): bool
    {
        return filter_var($host, FILTER_VALIDATE_IP) !== false;
    }

    /**
     * Multi-label suffixes that are their own site boundary.
     *
     * @return array<int, string>
     */
    private static function multiLabelSuffixes(): array
    {
        // These are registrable-domain suffixes, not remote assets.
        // phpcs:disable PluginCheck.CodeAnalysis.Offloading.OffloadedContent
        $suffixes = [
            'co.uk',
            'org.uk',
            'ac.uk',
            'gov.uk',
            'com.au',
            'net.au',
            'org.au',
            'co.nz',
            'co.jp',
            'com.br',
            'com.mx',
            'github.io',
            'vercel.app',
            'netlify.app',
            'herokuapp.com',
            'pages.dev',
            'workers.dev',
            'azurewebsites.net',
            'wpengine.com',
            'kinsta.cloud',
        ];
        // phpcs:enable PluginCheck.CodeAnalysis.Offloading.OffloadedContent

        return $suffixes;
    }

    /**
     * Check if debug mode is enabled
     *
     * @return bool
     */
    private static function isDebugMode(): bool
    {
        return defined('WP_DEBUG') && WP_DEBUG;
    }

    /**
     * Get saved configuration from database
     *
     * @return array<string, mixed>
     */
    private static function getSavedConfig(): array
    {
        if (function_exists('get_option')) {
            $config = get_option(self::$option_prefix, []);
            return is_array($config) ? $config : [];
        }

        return [];
    }

    /**
     * Sanitize text field
     *
     * @param mixed $value Value to sanitize
     * @return string
     */
    private static function sanitizeTextField($value): string
    {
        if (function_exists('sanitize_text_field')) {
            if (function_exists('wp_unslash')) {
                return sanitize_text_field(wp_unslash($value));
            }
            return sanitize_text_field($value);
        }

        // PHP 8.1+ deprecated FILTER_SANITIZE_STRING, use htmlspecialchars instead
        return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    /**
     * Sanitize key
     *
     * @param mixed $value Value to sanitize
     * @return string
     */
    private static function sanitizeKey($value): string
    {
        if (function_exists('sanitize_key')) {
            return sanitize_key($value);
        }

        $key = strtolower($value);
        $key = preg_replace('/[^a-z0-9_\-]/', '', $key);
        return $key;
    }
}
