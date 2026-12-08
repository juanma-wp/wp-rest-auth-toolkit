<?php

/**
 * WordPress and header doubles for unit tests.
 *
 * The declarations are inside eval() on purpose. Strauss scans this package
 * and prefixes every function it finds defined here. If add_action(),
 * remove_filter(), or _doing_it_wrong() were real declarations, the prefixed
 * plugin would call names that do not exist.
 */

eval(
    <<<'PHP'
namespace WPRestAuth\AuthToolkit\Http {
    function header($header, $replace = true, $response_code = 0): void
    {
        unset($response_code);
        $GLOBALS['wp_rest_auth_cors_headers'][] = [(string) $header, (bool) $replace];
    }

    function http_response_code($response_code = null)
    {
        if (null !== $response_code) {
            $GLOBALS['wp_rest_auth_cors_status'] = (int) $response_code;
        }

        return $GLOBALS['wp_rest_auth_cors_status'] ?? false;
    }
}

namespace {
    if (!function_exists('remove_filter')) {
        function remove_filter($hook, $callback, $priority = 10)
        {
            $GLOBALS['wp_rest_auth_removed_filters'][] = [$hook, $callback, $priority];
            return true;
        }
    }

    if (!function_exists('add_action')) {
        function add_action($hook, $callback, $priority = 10, $accepted_args = 1)
        {
            $GLOBALS['wp_rest_auth_actions'][] = [$hook, $callback, $priority, $accepted_args];
            return true;
        }
    }

    if (!function_exists('add_filter')) {
        function add_filter($hook, $callback, $priority = 10, $accepted_args = 1)
        {
            $GLOBALS['wp_rest_auth_filters'][] = [$hook, $callback, $priority, $accepted_args];
            return true;
        }
    }

    if (!function_exists('_doing_it_wrong')) {
        function _doing_it_wrong($function, $message, $version)
        {
            $GLOBALS['wp_rest_auth_doing_it_wrong'][] = [$function, $message, $version];
        }
    }

    if (!function_exists('sanitize_text_field')) {
        function sanitize_text_field($value)
        {
            return trim(strip_tags((string) $value));
        }
    }

    if (!function_exists('wp_unslash')) {
        function wp_unslash($value)
        {
            return is_string($value) ? stripslashes($value) : $value;
        }
    }

    if (!function_exists('wp_get_environment_type')) {
        function wp_get_environment_type()
        {
            $GLOBALS['wp_get_environment_type_calls'] = ($GLOBALS['wp_get_environment_type_calls'] ?? 0) + 1;
            return 'production';
        }
    }
}
PHP
);
