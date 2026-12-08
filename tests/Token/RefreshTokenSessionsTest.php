<?php

namespace WPRestAuth\AuthToolkit\Tests\Token;

use PHPUnit\Framework\TestCase;
use WPRestAuth\AuthToolkit\Token\RefreshTokenManager;

if (!defined('ARRAY_A')) {
    define('ARRAY_A', 'ARRAY_A');
}

/**
 * In-memory stand-in for the queries listActive(), findById(), and revokeActiveById() run.
 */
class SessionWpdb
{
    /** @var array<int, array<string, mixed>> */
    public $rows = [];

    /**
     * @param mixed ...$args
     */
    public function prepare(string $query, ...$args): string
    {
        $index = 0;
        return (string) preg_replace_callback(
            '/%[ds]/',
            static function (array $match) use (&$args, &$index): string {
                $value = $args[$index];
                $index++;
                if ('%d' === $match[0]) {
                    return (string) (int) $value;
                }
                return "'" . str_replace("'", "\\'", (string) $value) . "'";
            },
            $query
        );
    }

    /**
     * @param array<string, mixed> $data
     * @param array<string, mixed> $where
     */
    public function update($table, array $data, array $where, $format = null, $where_format = null): int
    {
        $updated = 0;
        foreach ($this->rows as $key => $row) {
            foreach ($where as $column => $expected) {
                if ((string) ($row[$column] ?? '') !== (string) $expected) {
                    continue 2;
                }
            }
            foreach ($data as $column => $value) {
                $this->rows[$key][$column] = $value;
            }
            $updated++;
        }
        return $updated;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function get_results(string $query, $output = null): array
    {
        $rows = $this->matching($query);
        if (preg_match('/ORDER BY created_at DESC/', $query) === 1) {
            usort($rows, static function (array $left, array $right): int {
                return (int) $right['created_at'] <=> (int) $left['created_at'];
            });
        }
        $limit = null;
        $offset = 0;
        if (preg_match('/LIMIT (\d+) OFFSET (\d+)/', $query, $page) === 1) {
            $limit = (int) $page[1];
            $offset = (int) $page[2];
        }
        if ($limit !== null) {
            $rows = array_slice($rows, $offset, $limit);
        }
        if (preg_match('/SELECT\s+(.+?)\s+FROM/s', $query, $selected) === 1 && trim($selected[1]) !== '*') {
            $columns = array_map('trim', explode(',', $selected[1]));
            $rows = array_map(static function (array $row) use ($columns): array {
                $projected = [];
                foreach ($columns as $column) {
                    $projected[$column] = $row[$column] ?? null;
                }
                return $projected;
            }, $rows);
        }
        return array_values($rows);
    }

    public function get_var(string $query)
    {
        return (string) count($this->matching($query));
    }

    /**
     * @return array<string, mixed>|null
     */
    public function get_row(string $query, $output = null): ?array
    {
        $rows = $this->get_results($query, $output);
        return $rows[0] ?? null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function matching(string $query): array
    {
        $rows = $this->rows;
        if (preg_match("/token_type = '([^']*)'/", $query, $match) === 1) {
            $type = $match[1];
            $rows = array_values(array_filter($rows, static function (array $row) use ($type): bool {
                return (string) $row['token_type'] === $type;
            }));
        }
        if (strpos($query, 'is_revoked = 0') !== false) {
            $rows = array_values(array_filter($rows, static function (array $row): bool {
                return (int) $row['is_revoked'] === 0;
            }));
        }
        if (preg_match('/expires_at > (\d+)/', $query, $match) === 1) {
            $cutoff = (int) $match[1];
            $rows = array_values(array_filter($rows, static function (array $row) use ($cutoff): bool {
                return (int) $row['expires_at'] > $cutoff;
            }));
        }
        if (preg_match('/user_id = (\d+)/', $query, $match) === 1) {
            $user_id = (int) $match[1];
            $rows = array_values(array_filter($rows, static function (array $row) use ($user_id): bool {
                return (int) $row['user_id'] === $user_id;
            }));
        }
        if (preg_match('/\bid = (\d+)/', $query, $match) === 1) {
            $id = (int) $match[1];
            $rows = array_values(array_filter($rows, static function (array $row) use ($id): bool {
                return (int) $row['id'] === $id;
            }));
        }
        return $rows;
    }
}

class RefreshTokenSessionsTest extends TestCase
{
    public function testListActivePaginatesAndHidesOtherTypes(): void
    {
        $db = $this->database();
        $now = time();
        $db->rows = [
            $this->row(1, 7, $now - 10, $now + 100, 'jwt', 0),
            $this->row(2, 8, $now - 5, $now + 100, 'jwt', 0),
            $this->row(3, 7, $now - 1, $now - 10, 'jwt', 0),
            $this->row(4, 7, $now - 2, $now + 100, 'jwt', 1),
            $this->row(5, 7, $now - 3, $now + 100, 'oauth2', 0),
        ];

        $manager = new RefreshTokenManager('wp_jwt_refresh_tokens', 'secret-key-for-tests', 'jwt');
        $page = $manager->listActive(1, 1, null);

        $this->assertSame(2, $page['total']);
        $this->assertCount(1, $page['items']);
        $this->assertSame(2, (int) $page['items'][0]['id']);
        $this->assertArrayNotHasKey('token_hash', $page['items'][0]);

        $mine = $manager->listActive(1, 20, 7);
        $this->assertSame(1, $mine['total']);
        $this->assertSame(1, (int) $mine['items'][0]['id']);
    }

    public function testRevokeActiveByIdDoesNotCrossUsersOrTokenTypes(): void
    {
        $db = $this->database();
        $now = time();
        $db->rows = [
            $this->row(1, 7, $now, $now + 100, 'jwt', 0),
            $this->row(2, 8, $now, $now + 100, 'jwt', 0),
        ];
        $manager = new RefreshTokenManager('wp_jwt_refresh_tokens', 'secret-key-for-tests', 'jwt');

        $this->assertFalse($manager->revokeActiveById(2, 7));
        $this->assertSame(0, (int) $db->rows[1]['is_revoked']);
        $this->assertTrue($manager->revokeActiveById(1, 7));
        $this->assertSame(1, (int) $db->rows[0]['is_revoked']);
        $this->assertFalse($manager->revokeActiveById(1, 7));
        $this->assertNull($manager->findById(99));
        $found = $manager->findById(1);
        $this->assertIsArray($found);
        $this->assertSame(1, (int) $found['is_revoked']);
    }

    private function database(): SessionWpdb
    {
        $db = new SessionWpdb();
        $GLOBALS['wpdb'] = $db;
        return $db;
    }

    /**
     * @return array<string, mixed>
     */
    private function row(int $id, int $user_id, int $created, int $expires, string $type, int $revoked): array
    {
        return [
            'id' => $id,
            'user_id' => $user_id,
            'created_at' => $created,
            'expires_at' => $expires,
            'ip_address' => '127.0.0.1',
            'user_agent' => 'test',
            'token_type' => $type,
            'is_revoked' => $revoked,
            'token_hash' => 'hash',
        ];
    }
}
