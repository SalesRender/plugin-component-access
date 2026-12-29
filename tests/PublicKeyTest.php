<?php

namespace SalesRender\Plugin\Components\Access\Tests;

use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha512;
use Medoo\Medoo;
use PHPUnit\Framework\Attributes\BackupGlobals;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SalesRender\Plugin\Components\Access\PublicKey\Exceptions\TokenVerificationException;
use SalesRender\Plugin\Components\Access\PublicKey\PublicKey;
use SalesRender\Plugin\Components\Db\Components\Connector;

#[BackupGlobals(true)]
final class PublicKeyTest extends TestCase
{
    private static Configuration $jwt;

    public static function setUpBeforeClass(): void
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        openssl_pkey_export($key, $privateKey);
        $publicKey = openssl_pkey_get_details($key)['key'];
        self::$jwt = Configuration::forAsymmetricSigner(
            new Sha512(),
            InMemory::plainText($privateKey),
            InMemory::plainText($publicKey)
        );

        // Cache the test key locally so verification never needs an HTTP request.
        $db = new Medoo(['type' => 'sqlite', 'database' => ':memory:']);
        Connector::config($db);
        $db->create(PublicKey::tableName(), ['id' => ['TEXT', 'PRIMARY KEY']] + PublicKey::schema());
        $db->insert(PublicKey::tableName(), ['id' => md5($publicKey), 'content' => $publicKey]);
    }

    #[DataProvider('issuers')]
    public function testIssuerHostname(?string $configuredHosts, string $issuer, bool $allowed): void
    {
        $_ENV['LV_PLUGIN_SELF_URI'] = 'https://plugin.example.test/';
        unset($_ENV['LV_PLUGIN_COMPONENT_REGISTRATION_SCHEME'], $_ENV['LV_PLUGIN_COMPONENT_REGISTRATION_HOSTNAME']);
        if ($configuredHosts !== null) {
            $_ENV['LV_PLUGIN_COMPONENT_REGISTRATION_HOSTNAME'] = $configuredHosts;
        }

        $token = self::$jwt->builder()
            ->permittedFor($_ENV['LV_PLUGIN_SELF_URI'])
            ->issuedBy('https://' . $issuer . '/')
            ->withHeader('pkey', md5(self::$jwt->verificationKey()->contents()))
            ->getToken(self::$jwt->signer(), self::$jwt->signingKey());

        if (!$allowed) {
            $this->expectException(TokenVerificationException::class);
            $this->expectExceptionCode(300);
        }
        self::assertTrue(PublicKey::verify($token));
    }

    public static function issuers(): iterable
    {
        yield 'SalesRender default' => [null, 'backend.salesrender.com', true];
        yield 'default subdomain' => [null, 'eu.backend.salesrender.com', true];
        yield 'retired domain' => [null, 'backend.leadvertex.com', false];
        yield 'retired subdomain' => [null, 'eu.backend.leadvertex.com', false];
        yield 'unrelated host' => [null, 'other.example.test', false];
        yield 'similar suffix' => [null, 'otherbackend.salesrender.com', false];
        yield 'custom list with whitespace' => ['one.test, TWO.test ', 'eu.two.test', true];
        yield 'custom list replaces default' => ['one.test', 'backend.salesrender.com', false];
        yield 'explicit empty list' => ['', 'backend.salesrender.com', false];
        yield 'empty entry' => ['one.test, ', 'other.test.', false];
    }
}
