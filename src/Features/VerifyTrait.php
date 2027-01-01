<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Features;

use Closure;
use FediE2EE\PKD\Crypto\Merkle\{
    InclusionProof,
    Tree
};
use FediE2EE\PKD\Exceptions\{
    ClientException,
    UnknownState
};
use FediE2EE\PKD\Values\{
    ActiveSet,
    HistoricalEnrollment,
    VerifiedAuxData,
    VerifiedPublicKey
};
use FediE2EE\PKD\Verification\{
    LookupVerifier,
    Policy,
    Wire
};
use SodiumException;
use Throwable;
use function array_is_list, implode, in_array;

/** @api */
trait VerifyTrait
{
    use APTrait;

    /**
     * Supported hash functions for Merkle proof verification.
     * PKD v1 requires SHA-256.
     */
    private const SUPPORTED_HASH_FUNCTIONS = ['sha256'];

    private ?Policy $policy = null;

    /**
     * @return string[]
     */
    public function getSupportedHashFunctions(): array
    {
        return self::SUPPORTED_HASH_FUNCTIONS;
    }

    /**
     * Validate that the hash function is supported and cryptographically secure.
     *
     * @throws ClientException If the hash function is not supported
     */
    protected function assertValidHashFunction(string $hashFunc): void
    {
        if (!in_array($hashFunc, $this->getSupportedHashFunctions(), true)) {
            throw new ClientException(
                "Unsupported hash function: {$hashFunc}. " .
                "Supported: " . implode(', ', $this->getSupportedHashFunctions())
            );
        }
    }

    /**
     * Verify inclusion only. This does not establish that the leaf is active.
     *
     * @throws ClientException
     * @throws SodiumException
     */
    public function verifyInclusionProof(
        string $hashFunction,
        string $merkleRoot,
        string $merkleLeaf,
        InclusionProof $proof,
        int $treeSize
    ): bool {
        $rootBytes = $this->decodeMerkleRoot($merkleRoot, $hashFunction);
        $tree = new Tree();
        if (!array_is_list($proof->proof)) {
            return false;
        }
        return $tree->verifyLeafHash($rootBytes, $tree->hashLeaf($merkleLeaf), $treeSize, $proof);
    }

    /**
     * Fetch public keys with Merkle inclusion proof verification.
     *
     * This is the recommended method for fetching public keys as it verifies
     * that each key is included in the PKD's Merkle tree and active at the verified head.
     *
     * @return VerifiedPublicKey[]
     *
     * @throws ClientException
     * @throws UnknownState
     */
    public function fetchPublicKeys(string $actor, string $hashFunc = 'sha256'): array
    {
        $this->assertValidHashFunction($hashFunc);
        return $this->lookupPublicKeys($actor)->items;
    }

    /**
     * Fetch auxiliary data with Merkle inclusion proof verification.
     *
     * This is the recommended method for fetching auxiliary data as it verifies
     * that each item is included in the PKD's Merkle tree and active at the verified head.
     *
     * @return VerifiedAuxData[]
     *
     * @throws ClientException
     * @throws UnknownState
     */
    public function fetchAuxData(
        string $actor,
        string $auxDataType,
        string $hashFunc = 'sha256'
    ): array {
        $this->assertValidHashFunction($hashFunc);
        return $this->lookupAuxData($actor, $auxDataType)->items;
    }

    /**
     * Decode a Merkle root from its prefixed format.
     *
     * @throws ClientException If the format is invalid
     */
    public function decodeMerkleRoot(string $merkleRoot, string $hashFunction): string
    {
        $this->assertValidHashFunction($hashFunction);
        return Wire::root($merkleRoot);
    }

    /**
     * @throws ClientException
     */
    public function withVerification(Policy $policy): static
    {
        if ($this->url !== $policy->logUrl) {
            throw new ClientException('Verification policy belongs to a different directory');
        }
        $this->policy = $policy;
        return $this;
    }

    /**
     * @template T
     * @param Closure(LookupVerifier): T $operation
     * @return T
     *
     * @throws ClientException
     * @throws UnknownState
     */
    private function verified(Closure $operation): mixed
    {
        $policy = $this->policy;
        if (!$policy) {
            throw new UnknownState('Verified reads require a directory verification policy');
        }
        try {
            $this->ensureHttpClientConfigured();
            return $operation(new LookupVerifier($policy, $this->registry, $this->api(...)));
        } catch (ClientException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new ClientException('Lookup verification failed: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * @api
     * @return ActiveSet<VerifiedPublicKey>
     *
     * @throws ClientException
     * @throws UnknownState
     */
    public function lookupPublicKeys(string $actor): ActiveSet
    {
        return $this->verified(fn (LookupVerifier $v) => $v->lookup($this->canonicalize($actor), false));
    }

    /**
     * @return ActiveSet<VerifiedAuxData>
     *
     * @throws ClientException
     * @throws UnknownState
     */
    public function lookupAuxData(string $actor, ?string $auxDataType = null): ActiveSet
    {
        return $this->verified(fn (LookupVerifier $v) => $v->lookup(
            $this->canonicalize($actor),
            true,
            $auxDataType === null ? null : $this->registry->lookup($auxDataType)->getAuxDataType()
        ));
    }

    /**
     * @throws ClientException
     * @throws UnknownState
     */
    public function fetchPublicKeyByID(string $actor, string $keyId): VerifiedPublicKey
    {
        return $this->verified(fn (LookupVerifier $v) => $v->lookup(
            $this->canonicalize($actor),
            aux: false,
            id: $keyId
        )->items[0]);
    }

    /**
     * @throws ClientException
     * @throws UnknownState
     */
    public function fetchAuxDataByID(string $actor, string $auxDataTypeID): VerifiedAuxData
    {
        return $this->verified(fn (LookupVerifier $v) => $v->lookup(
            $this->canonicalize($actor),
            aux: true,
            id: $auxDataTypeID
        )->items[0]);
    }

    /**
     * @api
     *
     * @throws ClientException
     * @throws UnknownState
     */
    public function fetchEnrollment(string $recordRoot): HistoricalEnrollment
    {
        return $this->verified(fn (LookupVerifier $v) => $v->enrollment($recordRoot));
    }
}
