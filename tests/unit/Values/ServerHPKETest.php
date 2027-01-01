<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Tests\Values;

use FediE2EE\PKD\Values\ServerHPKE;
use ParagonIE\HPKE\{
    Factory,
    HPKE,
    KEM\PQKEM\EncapsKey
};
use PHPUnit\Framework\Attributes\{
    CoversClass,
    Group
};
use PHPUnit\Framework\TestCase;
use Throwable;

#[CoversClass(ServerHPKE::class)]
#[Group('unit')]
class ServerHPKETest extends TestCase
{
    private function createHpke(): HPKE
    {
        return Factory::xwing_hkdf_sha256_chacha20poly1305();
    }

    private function createEncapsKey(): EncapsKey
    {
        return $this->createHpke()->kem->generateKeys()[1];
    }

    /**
     * @throws Throwable
     */
    public function testConstructorSetsProperties(): void
    {
        $hpke = $this->createHpke();
        $encapsKey = $this->createEncapsKey();

        $serverHpke = new ServerHPKE($hpke, $encapsKey);

        $this->assertSame($hpke, $serverHpke->ciphersuite);
        $this->assertSame($encapsKey, $serverHpke->encapsKey);
    }

    /**
     * @throws Throwable
     */
    public function testReadonlyProperties(): void
    {
        $hpke = $this->createHpke();
        $encapsKey = $this->createEncapsKey();

        $serverHpke = new ServerHPKE($hpke, $encapsKey);

        $this->assertInstanceOf(HPKE::class, $serverHpke->ciphersuite);
        $this->assertInstanceOf(EncapsKey::class, $serverHpke->encapsKey);
    }
}
