<?php

namespace WPRestAuth\AuthToolkit\Tests\Http;

use PHPUnit\Framework\TestCase;
use WPRestAuth\AuthToolkit\Http\BearerToken;

class BearerTokenTest extends TestCase
{
    public function testExtractsBearerToken(): void
    {
        $this->assertSame('abc.def.ghi', BearerToken::extract('Bearer abc.def.ghi'));
        $this->assertSame('abc', BearerToken::extract('bearer abc'));
        $this->assertNull(BearerToken::extract(null));
        $this->assertNull(BearerToken::extract(''));
        $this->assertNull(BearerToken::extract('Basic abc'));
        $this->assertNull(BearerToken::extract('Bearer '));
        $this->assertNull(BearerToken::extract('Bearer'));
    }

    public function testReadsTheFirstBearerServerValue(): void
    {
        $this->assertSame(
            'from-http',
            BearerToken::fromServer([
                'HTTP_AUTHORIZATION' => 'Bearer from-http',
                'REDIRECT_HTTP_AUTHORIZATION' => 'Bearer from-redirect',
            ])
        );
        $this->assertSame(
            'from-redirect',
            BearerToken::fromServer([
                'HTTP_AUTHORIZATION' => 'Basic no',
                'REDIRECT_HTTP_AUTHORIZATION' => 'Bearer from-redirect',
            ])
        );
        $this->assertNull(BearerToken::fromServer([]));
    }

    public function testApplyLeavesForeignTokensAndExistingResultsAlone(): void
    {
        $authenticated = static function (): string {
            return 'authenticated';
        };
        $notMine = static function (): bool {
            return false;
        };

        $this->assertNull(BearerToken::apply(null, 'foreign', $notMine, $authenticated));
        $this->assertNull(BearerToken::apply(null, null, $notMine, $authenticated));
        $this->assertSame('already', BearerToken::apply('already', 'mine', $notMine, $authenticated));
    }

    public function testApplyAuthenticatesOnlyAClaimedToken(): void
    {
        $seen = null;
        $isMine = static function (string $token): bool {
            return $token === 'mine';
        };
        $authenticate = static function (string $token) use (&$seen): string {
            $seen = $token;
            return 'ok';
        };

        $this->assertSame('ok', BearerToken::apply(null, 'mine', $isMine, $authenticate));
        $this->assertSame('mine', $seen);
        $this->assertNull(BearerToken::apply(null, 'other', $isMine, $authenticate));
    }
}
