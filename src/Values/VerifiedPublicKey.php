<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Values;

use FediE2EE\PKD\Crypto\PublicKey;

/**
 * A public key active at the verified head, including original enrollment provenance.
 */
final readonly class VerifiedPublicKey
{
    public function __construct(
        public PublicKey $publicKey,
        public string $merkleRoot,
        public int $leafIndex,
        public string $actor,
        public string $logUrl,
        public int $treeSize,
        public string $recordRoot,
        public string $enrolledBy,
    ) {}
}
