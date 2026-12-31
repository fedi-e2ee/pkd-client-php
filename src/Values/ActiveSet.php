<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Values;

use FediE2EE\PKD\Verification\Head;

/** @template-covariant T of VerifiedPublicKey|VerifiedAuxData */
final readonly class ActiveSet
{
    /** @param list<T> $items */
    public function __construct(
        public string $actor,
        public string $logUrl,
        public Head $head,
        public array $items,
        public ?string $auxType = null,
    ) {}
}
