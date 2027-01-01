<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Values;

use FediE2EE\PKD\{
    Crypto\PublicKey,
    Verification\Head
};

final readonly class HistoricalEnrollment
{
    public function __construct(
        public string $actor,
        public string $logUrl,
        public Head $head,
        public string $recordRoot,
        public int $leafIndex,
        public PublicKey|AuxData $value,
    ) {}
}
