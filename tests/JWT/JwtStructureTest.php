<?php

namespace WPRestAuth\AuthToolkit\Tests\JWT;

use PHPUnit\Framework\TestCase;
use WPRestAuth\AuthToolkit\JWT\Base64Url;
use WPRestAuth\AuthToolkit\JWT\Encoder;
use WPRestAuth\AuthToolkit\JWT\JwtStructure;

class JwtStructureTest extends TestCase
{
    public function testPeekReadsHeaderAndPayloadWithoutCheckingSignature(): void
    {
        $encoder = new Encoder('secret-a');
        $token = $encoder->encode([
            'iss' => 'wp-rest-auth-jwt',
            'sub' => '7',
            'exp' => time() + 60,
        ]);

        $peek = JwtStructure::peek($token);

        $this->assertIsArray($peek);
        $this->assertSame('HS256', $peek['header']['alg']);
        $this->assertSame('JWT', $peek['header']['typ']);
        $this->assertSame('wp-rest-auth-jwt', $peek['payload']['iss']);
        $this->assertSame('7', $peek['payload']['sub']);
    }

    public function testPeekReadsAnExpiredToken(): void
    {
        $encoder = new Encoder('secret-a');
        $token = $encoder->encode([
            'iss' => 'wp-rest-auth-jwt',
            'exp' => time() - 60,
        ]);

        $peek = JwtStructure::peek($token);

        $this->assertIsArray($peek);
        $this->assertSame('wp-rest-auth-jwt', $peek['payload']['iss']);
    }

    public function testPeekRejectsNonJwtShapes(): void
    {
        $this->assertNull(JwtStructure::peek(''));
        $this->assertNull(JwtStructure::peek('not-a-jwt'));
        $this->assertNull(JwtStructure::peek('a.b'));
        $this->assertNull(JwtStructure::peek('a.b.c.d'));
        $this->assertNull(JwtStructure::peek('@@@.@@@.@@@'));
    }

    public function testPeekRejectsSegmentsThatAreNotJsonObjects(): void
    {
        $list = Base64Url::encode('[]');
        $object = Base64Url::encode('{"alg":"HS256"}');
        $signature = Base64Url::encode('sig');

        $this->assertNull(JwtStructure::peek($list . '.' . $object . '.' . $signature));
        $this->assertNull(JwtStructure::peek($object . '.' . $list . '.' . $signature));
        $this->assertNull(JwtStructure::peek($object . '.' . $object . '.'));
    }
}
