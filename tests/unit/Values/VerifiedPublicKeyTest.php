<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Tests\Values;

use FediE2EE\PKD\Crypto\Exceptions\{
    CryptoException,
    NotImplementedException
};
use FediE2EE\PKD\Crypto\SecretKey;
use FediE2EE\PKD\Values\VerifiedPublicKey;
use ParagonIE\PQCrypto\Exception\{
    MLDSAInternalException,
    PQCryptoCompatException
};
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;
use Random\RandomException;
use SodiumException;

#[CoversClass(VerifiedPublicKey::class)]
#[Group('unit')]
class VerifiedPublicKeyTest extends TestCase
{
    /**
     * @throws CryptoException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws PQCryptoCompatException
     * @throws RandomException
     * @throws SodiumException
     */
    public function testConstructorAndReadonlyProperties(): void
    {
        $pk = SecretKey::generate()->getPublicKey();
        $merkleRoot = 'pkd-mr-v1:test-root';
        $leafIndex = 42;

        $verified = new VerifiedPublicKey(
            publicKey: $pk,
            merkleRoot: $merkleRoot,
            leafIndex: $leafIndex,
            actor: 'https://example.com/users/alice',
            logUrl: 'https://pkd.test',
            treeSize: 50,
            recordRoot: 'pkd-mr-v1:test-root',
            enrolledBy: 'https://example.com/users/alice',
        );

        $this->assertSame($pk, $verified->publicKey);
        $this->assertSame($merkleRoot, $verified->merkleRoot);
        $this->assertSame($leafIndex, $verified->leafIndex);
    }
}
