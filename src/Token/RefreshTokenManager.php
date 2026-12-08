<?php

declare(strict_types=1);

namespace WPRestAuth\AuthToolkit\Token;

use WPRestAuth\AuthToolkit\Security\IpResolver;
use WPRestAuth\AuthToolkit\Security\UserAgent;

/**
 * Refresh Token Manager
 *
 * Manages refresh token lifecycle: creation, validation, rotation, and revocation.
 * Supports both JWT and OAuth2 token types with optional metadata storage.
 *
 * Database table structure expected:
 * - id (int, primary key)
 * - user_id (int)
 * - token_hash (string, indexed)
 * - expires_at (int, timestamp)
 * - created_at (int, timestamp)
 * - is_revoked (bool)
 * - token_type (string: 'jwt' or 'oauth2')
 * - user_agent (string)
 * - ip_address (string)
 * - client_id (string, optional for OAuth2)
 * - scopes (string, optional for OAuth2)
 *
 * @package WPRestAuth\AuthToolkit\Token
 */
class RefreshTokenManager
{
    private string $table_name;
    private Hasher $hasher;
    private string $token_type;

    /**
     * @param string $table_name Database table name (with prefix)
     * @param string $secret Secret key for token hashing
     * @param string $token_type Token type identifier ('jwt' or 'oauth2')
     */
    public function __construct(
        string $table_name,
        string $secret,
        string $token_type
    ) {
        $this->table_name = $table_name;
        $this->hasher = new Hasher($secret);
        $this->token_type = $token_type;
    }

    /**
     * Store refresh token with metadata
     *
     * @param int $user_id WordPress user ID
     * @param string $refresh_token Plain refresh token
     * @param int $expires_at Expiration timestamp
     * @param array $metadata Optional metadata (client_id, scopes, etc.)
     * @return bool Success status
     */
    public function store(
        int $user_id,
        string $refresh_token,
        int $expires_at,
        array $metadata = []
    ): bool {
        global $wpdb;

        $token_hash = $this->hasher->hash($refresh_token);

        $data = [
            'user_id'    => $user_id,
            'token_hash' => $token_hash,
            'expires_at' => $expires_at,
            'created_at' => time(),
            'is_revoked' => 0,
            'token_type' => $this->token_type,
            'user_agent' => UserAgent::get(),
            'ip_address' => IpResolver::get(),
        ];

        // Merge optional metadata (client_id, scopes, etc.)
        $data = array_merge($data, $metadata);

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
        $result = $wpdb->insert($this->table_name, $data);

        return $result !== false;
    }

    /**
     * Validate refresh token
     *
     * @param string $refresh_token Plain refresh token
     * @return array|false Token data array or false on failure
     */
    public function validate(string $refresh_token)
    {
        global $wpdb;

        $token_hash = $this->hasher->hash($refresh_token);

        // SECURITY: Refresh token validation should NOT be cached
        // Revocation must be reflected immediately to prevent reuse of compromised tokens
        // Performance impact is minimal since refresh happens infrequently (~1/hour)

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $token_data = $wpdb->get_row(
            $wpdb->prepare(
                "SELECT * FROM {$this->table_name}
                 WHERE token_hash = %s
                 AND expires_at > %d
                 AND is_revoked = 0
                 AND token_type = %s",
                $token_hash,
                time(),
                $this->token_type
            ),
            ARRAY_A
        );

        return $token_data ?: false;
    }

    /**
     * Revoke refresh token by token value
     *
     * @param string $refresh_token Plain refresh token
     * @return bool Success status
     */
    public function revoke(string $refresh_token): bool
    {
        global $wpdb;

        $token_hash = $this->hasher->hash($refresh_token);

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        $result = $wpdb->update(
            $this->table_name,
            ['is_revoked' => 1],
            [
                'token_hash' => $token_hash,
                'token_type' => $this->token_type,
            ],
            ['%d'],
            ['%s', '%s']
        );

        return $result !== false;
    }

    /**
     * Revoke refresh token by ID
     *
     * @param int $user_id WordPress user ID
     * @param int $token_id Token record ID
     * @return bool Success status
     */
    public function revokeById(int $user_id, int $token_id): bool
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        $updated = $wpdb->update(
            $this->table_name,
            ['is_revoked' => 1],
            [
                'id'         => $token_id,
                'user_id'    => $user_id,
                'token_type' => $this->token_type,
            ],
            ['%d'],
            ['%d', '%d', '%s']
        );

        return $updated !== false;
    }

    /**
     * Get user's refresh tokens
     *
     * @param int $user_id WordPress user ID
     * @param int $limit Maximum number of tokens to return
     * @param bool $active_only Return only active (non-revoked) tokens
     * @return array Array of token records
     */
    public function getUserTokens(int $user_id, int $limit = 10, bool $active_only = false): array
    {
        global $wpdb;

        // Build query based on active_only parameter
        if ($active_only) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
            $tokens = $wpdb->get_results(
                $wpdb->prepare(
                    "SELECT id, created_at, expires_at, ip_address, user_agent, is_revoked
                     FROM {$this->table_name}
                     WHERE user_id = %d AND token_type = %s AND is_revoked = 0
                     ORDER BY created_at DESC
                     LIMIT %d",
                    $user_id,
                    $this->token_type,
                    $limit
                ),
                ARRAY_A
            );
        } else {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
            $tokens = $wpdb->get_results(
                $wpdb->prepare(
                    "SELECT id, created_at, expires_at, ip_address, user_agent, is_revoked
                     FROM {$this->table_name}
                     WHERE user_id = %d AND token_type = %s
                     ORDER BY created_at DESC
                     LIMIT %d",
                    $user_id,
                    $this->token_type,
                    $limit
                ),
                ARRAY_A
            );
        }

        return $tokens ?: [];
    }

    /**
     * Rotate token (revoke old, create new)
     *
     * @param string $old_token Old refresh token to revoke
     * @param string $new_token New refresh token to create
     * @param int $user_id WordPress user ID
     * @param int $expires_at Expiration timestamp for new token
     * @param array $metadata Optional metadata
     * @return bool Success status
     */
    public function rotate(
        string $old_token,
        string $new_token,
        int $user_id,
        int $expires_at,
        array $metadata = []
    ): bool {
        // Revoke old token
        if (!$this->revoke($old_token)) {
            return false;
        }

        // Create new token
        return $this->store($user_id, $new_token, $expires_at, $metadata);
    }

    /**
     * Update existing token metadata
     *
     * @param int $token_id Token record ID
     * @param array $updates Fields to update
     * @return bool Success status
     */
    public function update(int $token_id, array $updates): bool
    {
        global $wpdb;

        // Prevent updating sensitive fields
        unset($updates['id'], $updates['token_hash'], $updates['user_id'], $updates['created_at']);

        if (empty($updates)) {
            return false;
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        $result = $wpdb->update(
            $this->table_name,
            $updates,
            ['id' => $token_id],
            null,
            ['%d']
        );

        return $result !== false;
    }

    /**
     * Revoke all user's tokens
     *
     * @param int $user_id WordPress user ID
     * @return bool Success status
     */
    public function revokeAllUserTokens(int $user_id): bool
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        $result = $wpdb->update(
            $this->table_name,
            ['is_revoked' => 1],
            [
                'user_id'    => $user_id,
                'token_type' => $this->token_type,
            ],
            ['%d'],
            ['%d', '%s']
        );

        return $result !== false;
    }

    /**
     * Clean up expired tokens
     *
     * @return int Number of tokens deleted
     */
    public function cleanExpired(): int
    {
        global $wpdb;

        $expired_time = time() - (7 * DAY_IN_SECONDS);

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $deleted = $wpdb->query(
            $wpdb->prepare(
                "DELETE FROM {$this->table_name} WHERE token_type = %s AND expires_at < %d",
                $this->token_type,
                $expired_time
            )
        );

        return (int) $deleted;
    }

    /**
     * Active sessions for one user, or for every user when $user_id is null.
     *
     * A session is active when it is not revoked and has not expired.
     * This table does not store a last-used time.
     *
     * @param int $page 1-based page.
     * @param int $per_page Page size. Clamped to 1..100.
     * @param int|null $user_id Limit to one user.
     * @return array{items: array<int, array<string, mixed>>, total: int}
     */
    public function listActive(int $page = 1, int $per_page = 20, ?int $user_id = null): array
    {
        global $wpdb;

        $page = max(1, $page);
        $per_page = min(100, max(1, $per_page));
        $offset = ($page - 1) * $per_page;
        $now = time();

        $where = 'token_type = %s AND is_revoked = 0 AND expires_at > %d';
        $args = [$this->token_type, $now];
        if ($user_id !== null) {
            $where .= ' AND user_id = %d';
            $args[] = $user_id;
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $total = (int) $wpdb->get_var(
            $wpdb->prepare(
                "SELECT COUNT(*) FROM {$this->table_name} WHERE {$where}",
                ...$args
            )
        );

        $list_args = $args;
        $list_args[] = $per_page;
        $list_args[] = $offset;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $items = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT id, user_id, created_at, expires_at, ip_address, user_agent
                 FROM {$this->table_name}
                 WHERE {$where}
                 ORDER BY created_at DESC
                 LIMIT %d OFFSET %d",
                ...$list_args
            ),
            ARRAY_A
        );

        return [
            'items' => is_array($items) ? $items : [],
            'total' => $total,
        ];
    }

    /**
     * One session row, including revoked and expired rows.
     *
     * @param int $token_id Session id.
     * @return array<string, mixed>|null
     */
    public function findById(int $token_id): ?array
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $row = $wpdb->get_row(
            $wpdb->prepare(
                "SELECT id, user_id, created_at, expires_at, ip_address, user_agent, is_revoked
                 FROM {$this->table_name}
                 WHERE id = %d AND token_type = %s",
                $token_id,
                $this->token_type
            ),
            ARRAY_A
        );

        return is_array($row) ? $row : null;
    }

    /**
     * Invalidate one active session.
     *
     * Returns true only when a matching active row was updated. Passing
     * $user_id limits the update to that user, so another user's id is a no-op.
     *
     * @param int $token_id Session id.
     * @param int|null $user_id Owner, when the caller must not cross users.
     */
    public function revokeActiveById(int $token_id, ?int $user_id = null): bool
    {
        global $wpdb;

        $where = [
            'id' => $token_id,
            'token_type' => $this->token_type,
            'is_revoked' => 0,
        ];
        $where_format = ['%d', '%s', '%d'];
        if ($user_id !== null) {
            $where['user_id'] = $user_id;
            $where_format[] = '%d';
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        $updated = $wpdb->update(
            $this->table_name,
            ['is_revoked' => 1],
            $where,
            ['%d'],
            $where_format
        );

        return is_int($updated) && $updated > 0;
    }
}
