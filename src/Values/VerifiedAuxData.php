<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Values;

/**
 * Auxiliary data active at the verified head, including original enrollment provenance.
 */
final readonly class VerifiedAuxData
{
    public function __construct(
        public AuxData $auxData,
        public string $merkleRoot,
        public int $leafIndex,
        public string $actor,
        public string $logUrl,
        public int $treeSize,
        public string $recordRoot,
        public string $enrolledBy,
    ) {}
}
