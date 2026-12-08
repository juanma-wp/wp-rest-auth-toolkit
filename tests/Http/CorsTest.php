<?php

declare(strict_types=1);

namespace WPRestAuth\AuthToolkit\Tests\Http;

use PHPUnit\Framework\TestCase;
use ReflectionProperty;
use WPRestAuth\AuthToolkit\Http\Cors;

/**
 * CORS allowlist, wildcard, and WordPress core filter tests.
 */
class CorsTest extends TestCase
{
    /**
     * @var array<string, mixed>
     */
    private array $originalServer = [];

    protected function setUp(): void
    {
        parent::setUp();

        $this->originalServer = $_SERVER;
        $_SERVER['REQUEST_METHOD'] = 'GET';
        unset($_SERVER['HTTP_ORIGIN']);

        $GLOBALS['wp_rest_auth_cors_headers'] = [];
        $GLOBALS['wp_rest_auth_cors_status'] = null;
        $GLOBALS['wp_rest_auth_removed_filters'] = [];
        $GLOBALS['wp_rest_auth_actions'] = [];
        $GLOBALS['wp_rest_auth_filters'] = [];
        $GLOBALS['wp_rest_auth_doing_it_wrong'] = [];

        $noted = new ReflectionProperty(Cors::class, 'bareWildcardNoted');
        $noted->setAccessible(true);
        $noted->setValue(null, false);
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->originalServer;
        parent::tearDown();
    }

    public function testEmptyAllowlistDeniesCrossOriginAndRemovesCoreFilter(): void
    {
        $_SERVER['HTTP_ORIGIN'] = 'http://evil.example';

        Cors::handleRequest([]);
        Cors::handleRequest('');
        Cors::handleRequest("\n\n");

        $this->assertNoPermissiveCorsHeaders();
        $this->assertCoreFilterRemoved();
        $this->assertContainsHeader('Vary: Origin');
    }

    public function testMissingOriginSendsNoCorsHeaders(): void
    {
        unset($_SERVER['HTTP_ORIGIN']);

        Cors::handleRequest(['https://app.example.com']);

        $this->assertSame([], $this->headerLines());
        $this->assertCoreFilterRemoved();
    }

    public function testAllowedOriginIsReflectedWithCredentialsAndVary(): void
    {
        $_SERVER['HTTP_ORIGIN'] = 'https://app.example.com';

        Cors::handleRequest(['https://app.example.com']);

        $this->assertContainsHeader('Access-Control-Allow-Origin: https://app.example.com');
        $this->assertContainsHeader('Access-Control-Allow-Credentials: true');
        $this->assertContainsHeader('Vary: Origin');
        $this->assertCoreFilterRemoved();
    }

    public function testDisallowedOriginGetsNoAllowHeaders(): void
    {
        $_SERVER['HTTP_ORIGIN'] = 'https://evil.example';

        Cors::handleRequest(['https://app.example.com']);

        $this->assertNoPermissiveCorsHeaders();
        $this->assertContainsHeader('Vary: Origin');
    }

    public function testCaseAndTrailingSlashAreNormalized(): void
    {
        $_SERVER['HTTP_ORIGIN'] = 'HTTPS://App.Example.COM/';

        Cors::handleRequest("https://app.example.com\r\n");

        $this->assertContainsHeader('Access-Control-Allow-Origin: https://app.example.com');
    }

    public function testSingleLabelWildcardMatchesOneLabelOnly(): void
    {
        $_SERVER['HTTP_ORIGIN'] = 'https://app.example.com';

        Cors::handleRequest(['https://*.example.com']);

        $this->assertContainsHeader('Access-Control-Allow-Origin: https://app.example.com');
        $this->assertContainsHeader('Access-Control-Allow-Credentials: true');
    }

    /**
     * @dataProvider rejectedWildcardOrigins
     */
    public function testWildcardDoesNotMatchBypassOrigins(string $origin): void
    {
        $_SERVER['HTTP_ORIGIN'] = $origin;

        Cors::handleRequest(['https://*.example.com']);

        $this->assertNoPermissiveCorsHeaders();
    }

    /**
     * @return array<string, array{0: string}>
     */
    public function rejectedWildcardOrigins(): array
    {
        return [
            'suffix glued to the name' => ['https://evilexample.com'],
            'registrable domain as a prefix' => ['https://example.com.evil.net'],
            'userinfo trick' => ['https://a.example.com@evil'],
            'userinfo with a real host' => ['https://app.example.com@evil.net'],
            'two labels' => ['https://a.b.example.com'],
            'apex' => ['https://example.com'],
            'scheme mismatch' => ['http://app.example.com'],
            'explicit default port' => ['https://app.example.com:443'],
            'different port' => ['https://app.example.com:8443'],
            'partial label' => ['https://app.example.com.evil'],
            'header injection' => ["https://app.example.com\r\nX-Injected: 1"],
        ];
    }

    public function testWildcardPortAndSecondLabelMustBeExact(): void
    {
        $_SERVER['HTTP_ORIGIN'] = 'https://app.example.com:8443';
        Cors::handleRequest(['https://*.example.com:8443']);
        $this->assertContainsHeader('Access-Control-Allow-Origin: https://app.example.com:8443');

        $GLOBALS['wp_rest_auth_cors_headers'] = [];
        $_SERVER['HTTP_ORIGIN'] = 'https://a.b.example.com';
        Cors::handleRequest(['https://*.*.example.com']);
        $this->assertContainsHeader('Access-Control-Allow-Origin: https://a.b.example.com');

        $GLOBALS['wp_rest_auth_cors_headers'] = [];
        $_SERVER['HTTP_ORIGIN'] = 'https://foo1.example.com';
        Cors::handleRequest(['https://foo*.example.com']);
        $this->assertNoPermissiveCorsHeaders();
    }

    public function testBareStarIsIgnoredAndNeverSendsCredentials(): void
    {
        $_SERVER['HTTP_ORIGIN'] = 'http://evil.example';

        Cors::handleRequest(['*']);

        $this->assertNoPermissiveCorsHeaders();
        $this->assertNotEmpty($GLOBALS['wp_rest_auth_doing_it_wrong']);
        $this->assertSame('1.3.0', $GLOBALS['wp_rest_auth_doing_it_wrong'][0][2]);
        $this->assertStringContainsString('never combined', $GLOBALS['wp_rest_auth_doing_it_wrong'][0][1]);
    }

    public function testBareStarDoesNotBlockAnExplicitOrigin(): void
    {
        $_SERVER['HTTP_ORIGIN'] = 'https://app.example.com';

        Cors::handleRequest("* \nhttps://app.example.com", ['credentials' => true]);

        $this->assertContainsHeader('Access-Control-Allow-Origin: https://app.example.com');
        $this->assertContainsHeader('Access-Control-Allow-Credentials: true');
        $this->assertNotEmpty($GLOBALS['wp_rest_auth_doing_it_wrong']);
    }

    public function testCredentialsOptionCanBeDisabledForAnAllowedOrigin(): void
    {
        $_SERVER['HTTP_ORIGIN'] = 'https://app.example.com';

        Cors::handleRequest(['https://app.example.com'], ['credentials' => false]);

        $this->assertContainsHeader('Access-Control-Allow-Origin: https://app.example.com');
        $joined = implode("\n", $this->headerLines());
        $this->assertStringNotContainsString('Access-Control-Allow-Credentials', $joined);
    }

    public function testDisallowedPreflightDoesNotGetPermissiveHeaders(): void
    {
        $_SERVER['REQUEST_METHOD'] = 'OPTIONS';
        $_SERVER['HTTP_ORIGIN'] = 'https://evil.example';

        Cors::handleRequest(['https://app.example.com']);

        $this->assertNoPermissiveCorsHeaders();
        $this->assertNull($GLOBALS['wp_rest_auth_cors_status']);
    }

    public function testAllowedPreflightSendsHeadersWithoutExitingWhenAsked(): void
    {
        $_SERVER['REQUEST_METHOD'] = 'OPTIONS';
        $_SERVER['HTTP_ORIGIN'] = 'https://app.example.com';

        Cors::handleRequest(
            ['https://app.example.com'],
            ['exit_on_preflight' => false]
        );

        $this->assertContainsHeader('Access-Control-Allow-Origin: https://app.example.com');
        $this->assertContainsHeader('Access-Control-Allow-Credentials: true');
        $this->assertSame(200, $GLOBALS['wp_rest_auth_cors_status']);
    }

    public function testEnableForWordPressRemovesCoreFilterBeforeServe(): void
    {
        $_SERVER['HTTP_ORIGIN'] = 'https://app.example.com';

        Cors::enableForWordPress(['https://app.example.com']);

        $init = $this->findHook('wp_rest_auth_actions', 'rest_api_init');
        $this->assertNotNull($init);
        $this->assertSame(99, $init[2]);
        $init[1]();

        $this->assertCoreFilterRemoved();
        $this->assertContainsHeader('Access-Control-Allow-Origin: https://app.example.com');

        $early = $this->findHook('wp_rest_auth_filters', 'rest_pre_serve_request');
        $this->assertNotNull($early);
        $this->assertSame(0, $early[2]);
        $this->assertSame('served', $early[1]('served'));
    }

    public function testGetFromWordPressOptionDropsBareStarWithoutWordPress(): void
    {
        $origins = Cors::getFromWordPressOption('unused_option', "https://app.example.com\n*\n");

        $this->assertSame(['https://app.example.com'], $origins);
        $this->assertNotEmpty($GLOBALS['wp_rest_auth_doing_it_wrong']);
    }

    public function testOriginIsAllowedUsesTheSameRules(): void
    {
        $this->assertFalse(Cors::originIsAllowed('https://evil.example', []));
        $this->assertFalse(Cors::originIsAllowed('https://evil.example', '*'));
        $this->assertTrue(Cors::originIsAllowed('https://app.example.com', 'https://*.example.com'));
        $this->assertFalse(Cors::originIsAllowed('https://a.b.example.com', 'https://*.example.com'));
        $this->assertFalse(Cors::originIsAllowed('https://evilexample.com', 'https://*.example.com'));
        $this->assertTrue(Cors::originIsAllowed('HTTPS://App.Example.com/', ['https://app.example.com']));
    }

    public function testIsLocalhostStillDetectsLoopback(): void
    {
        $this->assertTrue(Cors::isLocalhost('http://localhost:3000'));
        $this->assertTrue(Cors::isLocalhost('https://127.0.0.1'));
        $this->assertFalse(Cors::isLocalhost('https://evil.example'));
    }

    /**
     * @return array<int, string>
     */
    private function headerLines(): array
    {
        $lines = [];
        foreach ($GLOBALS['wp_rest_auth_cors_headers'] as $header) {
            $lines[] = $header[0];
        }

        return $lines;
    }

    private function assertContainsHeader(string $expected): void
    {
        $this->assertContains($expected, $this->headerLines());
    }

    private function assertNoPermissiveCorsHeaders(): void
    {
        $joined = implode("\n", $this->headerLines());
        $this->assertStringNotContainsString('Access-Control-Allow-Origin', $joined);
        $this->assertStringNotContainsString('Access-Control-Allow-Credentials', $joined);
        $this->assertStringNotContainsString('Access-Control-Allow-Methods', $joined);
    }

    private function assertCoreFilterRemoved(): void
    {
        $this->assertContains(
            ['rest_pre_serve_request', 'rest_send_cors_headers', 10],
            $GLOBALS['wp_rest_auth_removed_filters']
        );
    }

    /**
     * @param string $global Global list name.
     * @param string $hook   Hook name.
     * @return array{0: string, 1: callable, 2: int, 3: int}|null
     */
    private function findHook(string $global, string $hook): ?array
    {
        foreach ($GLOBALS[$global] as $registered) {
            if ($registered[0] === $hook) {
                return $registered;
            }
        }

        return null;
    }
}
