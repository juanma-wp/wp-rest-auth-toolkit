<?php

/**
 * Test doubles for CORS header output and WordPress functions.
 *
 * Namespaced header() and http_response_code() are resolved by Cors before
 * the global built-ins, so tests can read what would have been sent.
 */

namespace WPRestAuth\AuthToolkit\Http {

/**
 * Record a header instead of sending it.
 *
 * @param string $header        Header line.
 * @param bool   $replace       Replace flag.
 * @param int    $response_code Unused status argument accepted by PHP's header().
 * @return void
 */
function header($header, $replace = true, $response_code = 0): void
{
    unset($response_code);
    $GLOBALS['wp_rest_auth_cors_headers'][] = [(string) $header, (bool) $replace];
}

/**
 * Record a status code instead of sending it.
 *
 * @param int|null $response_code Status code, or null to read the current one.
 * @return int|false
 */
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
        /**
         * @param string   $hook     Hook name.
         * @param callable $callback Callback.
         * @param int      $priority Priority.
         * @return bool
         */
        function remove_filter($hook, $callback, $priority = 10)
        {
            $GLOBALS['wp_rest_auth_removed_filters'][] = [$hook, $callback, $priority];
            return true;
        }
    }

    if (!function_exists('add_action')) {
        /**
         * @param string   $hook          Hook name.
         * @param callable $callback      Callback.
         * @param int      $priority      Priority.
         * @param int      $accepted_args Accepted args.
         * @return bool
         */
        function add_action($hook, $callback, $priority = 10, $accepted_args = 1)
        {
            $GLOBALS['wp_rest_auth_actions'][] = [$hook, $callback, $priority, $accepted_args];
            return true;
        }
    }

    if (!function_exists('add_filter')) {
        /**
         * @param string   $hook          Hook name.
         * @param callable $callback      Callback.
         * @param int      $priority      Priority.
         * @param int      $accepted_args Accepted args.
         * @return bool
         */
        function add_filter($hook, $callback, $priority = 10, $accepted_args = 1)
        {
            $GLOBALS['wp_rest_auth_filters'][] = [$hook, $callback, $priority, $accepted_args];
            return true;
        }
    }

    if (!function_exists('_doing_it_wrong')) {
        /**
         * @param string $function Function name.
         * @param string $message  Message.
         * @param string $version  Version.
         * @return void
         */
        function _doing_it_wrong($function, $message, $version)
        {
            $GLOBALS['wp_rest_auth_doing_it_wrong'][] = [$function, $message, $version];
        }
    }

    if (!function_exists('sanitize_text_field')) {
        /**
         * @param mixed $value Value to sanitize.
         * @return string
         */
        function sanitize_text_field($value)
        {
            return trim(strip_tags((string) $value));
        }
    }

    if (!function_exists('wp_unslash')) {
        /**
         * @param mixed $value Value to unslash.
         * @return mixed
         */
        function wp_unslash($value)
        {
            return is_string($value) ? stripslashes($value) : $value;
        }
    }

    if (!function_exists('wp_get_environment_type')) {
        /**
         * WordPress default when WP_ENVIRONMENT_TYPE is unset.
         *
         * @return string
         */
        function wp_get_environment_type()
        {
            $GLOBALS['wp_get_environment_type_calls'] = ($GLOBALS['wp_get_environment_type_calls'] ?? 0) + 1;
            return 'production';
        }
    }
}
