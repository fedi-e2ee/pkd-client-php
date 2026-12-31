<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Values;

use FediE2EE\PKD\Crypto\Protocol\HPKEAdapter;
use FediE2EE\PKD\Exceptions\ClientException;
use ParagonIE\HPKE\{
    HPKE,
    HPKEException,
    KEM\PostQuantumKEM,
    KEM\PQKEM\EncapsKey};
use SensitiveParameter;

final readonly class ServerHPKE
{
    public const SUITE = 'X-Wing, HKDF-SHA256, ChaCha20Poly1305';
    public string $suite;
    public string $keyId;

    /**
     * @throws ClientException
     * @throws HPKEException
     */
    public function __construct(public HPKE $ciphersuite, public EncapsKey $encapsKey)
    {
        if (!$ciphersuite->kem instanceof PostQuantumKEM) {
            throw new ClientException('Expected a post-quantum KEM');
        }
        if ($encapsKey->algorithm !== $ciphersuite->kem->algorithm) {
            throw new ClientException('HPKE key does not match the KEM');
        }
        $adapter = new HPKEAdapter($ciphersuite);
        $this->suite = $adapter->suite();
        $this->keyId = $adapter->encodedKeyId($encapsKey);
    }

    /**
     * @throws HPKEException
     */
    public function seal(#[SensitiveParameter] string $plaintext): string
    {
        return (new HPKEAdapter($this->ciphersuite))
            ->seal($this->encapsKey, $plaintext);
    }
}
