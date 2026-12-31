<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Features;

use FediE2EE\PKD\{
    Exceptions\ClientException,
    Verification\Wire
};
use FediE2EE\PKD\Crypto\{
    AttributeEncryption\AttributeKeyMap,
    Protocol\Bundle,
    PublicKey,
    SecretKey
};
use FediE2EE\PKD\Crypto\Exceptions\{
    CryptoException,
    InputException,
    JsonException,
    NetworkException,
    NotImplementedException
};
use FediE2EE\PKD\Crypto\Protocol\Actions\{
    AddAuxData,
    AddKey,
    BurnDown,
    Checkpoint,
    Fireproof,
    MoveIdentity,
    RevokeAuxData,
    RevokeKey,
    UndoFireproof
};
use GuzzleHttp\Exception\GuzzleException;
use ParagonIE\Certainty\Exception\CertaintyException;
use ParagonIE\PQCrypto\Exception\{
    MLDSAInternalException,
    PQCryptoCompatException
};
use SodiumException;

/**
 * Protocol message creation trait.
 *
 * Provides methods to create PKD protocol messages (AddKey, RevokeKey, etc.)
 * with proper encryption and signing.
 */
trait ProtocolTrait
{
    use PublishTrait;

    //= https://raw.githubusercontent.com/fedi-e2ee/public-key-directory-specification/refs/heads/main/Specification.md#addkey
    //# An `AddKey` message associated with an Actor is intended to associate a new Public Key to this actor.
    /**
     * @throws CertaintyException
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    protected function createAddKey(PublicKey $newPublicKey, string $actor): Bundle
    {
        $recent = $this->preamble();
        $actor = $this->canonicalize($actor);
        $addKey = new AddKey($actor, $newPublicKey);
        //= https://raw.githubusercontent.com/fedi-e2ee/public-key-directory-specification/refs/heads/main/Specification.md#message-attribute-shreddability
        //# using a committing authenticated encryption mode.
        $keyring = (new AttributeKeyMap())
            ->addRandomKey('actor')
            ->addRandomKey('public-key');

        return $this->getHandler()->handle($addKey, $this->sk, $keyring, $recent);
    }

    //= https://raw.githubusercontent.com/fedi-e2ee/public-key-directory-specification/refs/heads/main/Specification.md#revokekey
    //# A `RevokeKey` message marks an existing public key as untrusted.
    /**
     * @throws CertaintyException
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    protected function createRevokeKey(PublicKey $publicKeyToRevoke, string $actor): Bundle
    {
        $recent = $this->preamble();
        $actor = $this->canonicalize($actor);
        $revokeKey = new RevokeKey($actor, $publicKeyToRevoke);

        $keyring = (new AttributeKeyMap())
            ->addRandomKey('actor')
            ->addRandomKey('public-key');

        return $this->getHandler()->handle($revokeKey, $this->sk, $keyring, $recent);
    }

    //= https://raw.githubusercontent.com/fedi-e2ee/public-key-directory-specification/refs/heads/main/Specification.md#moveidentity
    //# This moves all the mappings from the old Actor ID to the new Actor ID.
    /**
     * @throws CertaintyException
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    protected function createMoveIdentity(string $oldActor, string $newActor): Bundle
    {
        $recent = $this->preamble();
        $moveIdentity = new MoveIdentity($this->canonicalize($oldActor), $this->canonicalize($newActor));
        $keyring = (new AttributeKeyMap())
            ->addRandomKey('old-actor')
            ->addRandomKey('new-actor');

        return $this->getHandler()->handle($moveIdentity, $this->sk, $keyring, $recent);
    }

    //= https://raw.githubusercontent.com/fedi-e2ee/public-key-directory-specification/refs/heads/main/Specification.md#burndown
    //# A `BurnDown` message acts as a soft delete for all public keys and auxiliary data for a given Actor
    /**
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    protected function createBurnDown(string $actorToBurn, string $operator, ?string $otp = null): Bundle
    {
        $recent = $this->preamble();
        $burnDown = new BurnDown($actorToBurn, $operator, null, $otp);
        $keyring = (new AttributeKeyMap())
            ->addRandomKey('actor')
            ->addRandomKey('operator');
        return $this->getHandler()->handle($burnDown, $this->sk, $keyring, $recent);
    }

    //= https://raw.githubusercontent.com/fedi-e2ee/public-key-directory-specification/refs/heads/main/Specification.md#fireproof
    //# `Fireproof` opts out of this recovery
    /**
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    protected function createFireproof(string $actor): Bundle
    {
        $recent = $this->preamble();
        $fireproof = new Fireproof($actor);
        $keyring = (new AttributeKeyMap())
            ->addRandomKey('actor');

        return $this->getHandler()->handle($fireproof, $this->sk, $keyring, $recent);
    }

    //= https://raw.githubusercontent.com/fedi-e2ee/public-key-directory-specification/refs/heads/main/Specification.md#undofireproof
    //# This reverts the Fireproof status for a given Actor, re-enabling account recovery by instance administrators.
    /**
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    protected function createUndoFireproof(string $actor): Bundle
    {
        $recent = $this->preamble();
        $fireproof = new UndoFireproof($actor);
        $keyring = (new AttributeKeyMap())
            ->addRandomKey('actor');

        return $this->getHandler()->handle($fireproof, $this->sk, $keyring, $recent);
    }

    /**
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    protected function createAddAuxData(string $actor, string $type, string $data): Bundle
    {
        $recent = $this->preamble();
        $addAuxData = new AddAuxData($actor, $type, $data);
        $keyring = (new AttributeKeyMap())
            ->addRandomKey('actor')
            ->addRandomKey('aux-data');

        return $this->getHandler()->handle($addAuxData, $this->sk, $keyring, $recent);
    }

    /**
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     * @throws SodiumException
     */
    protected function createRevokeAuxData(
        string $actor,
        string $type,
        ?string $data = null,
        ?string $auxDataId = null
    ): Bundle {
        $recent = $this->preamble();
        if ($auxDataId !== null) {
            $normalized = Wire::normalizeAuxId($auxDataId);
            if ($data !== null) {
                if ($normalized !== Wire::auxId($type, $data)) {
                    throw new ClientException('Auxiliary identifier mismatch');
                }
            }
        } elseif ($data === null) {
            throw new ClientException('Either the data or ID must be provided');
        }
        $revokeAuxData = new RevokeAuxData($actor, $type, $data, $auxDataId);
        $keyring = (new AttributeKeyMap())->addRandomKey('actor');
        if ($data !== null) {
            $keyring->addRandomKey('aux-data');
        }

        return $this->getHandler()->handle($revokeAuxData, $this->sk, $keyring, $recent);
    }

    /**
     * @throws ClientException
     * @throws CryptoException
     * @throws MLDSAInternalException
     * @throws NotImplementedException
     * @throws PQCryptoCompatException
     * @throws SodiumException
     */
    protected function createCheckpoint(
        PublicKey $fromPublicKey,
        string $fromDirectoryUrl,
        string $fromMerkleRoot,
        string $toDirectoryUrl,
        string $toValidatedMerkleRoot
    ): Bundle {
        $this->assertSecretKeySet();
        Wire::https($fromDirectoryUrl);
        Wire::https($toDirectoryUrl);
        Wire::root($fromMerkleRoot);
        Wire::root($toValidatedMerkleRoot);
        if ($toDirectoryUrl !== $this->url) {
            throw new ClientException('Checkpoint destination does not match the selected directory');
        }
        if ($fromPublicKey->toString() !== $this->sk->getPublicKey()->toString()) {
            throw new ClientException('Checkpoint sender key does not match the signing key');
        }
        if ($fromMerkleRoot === Wire::FIRST) {
            throw new ClientException('Invalid checkpoint sender root');
        }
        if ($toValidatedMerkleRoot === Wire::FIRST) {
            throw new ClientException('Invalid checkpoint recipient root');
        }
        $checkpoint = new Checkpoint(
            $fromDirectoryUrl,
            $fromMerkleRoot,
            $fromPublicKey,
            $toDirectoryUrl,
            $toValidatedMerkleRoot,
        );
        $keyring = (new AttributeKeyMap()); // empty
        return $this->getHandler()->handle($checkpoint, $this->sk, $keyring);
    }

    /**
     * @throws ClientException
     * @phpstan-assert SecretKey $this->sk
     */
    private function preamble(): string
    {
        $this->assertSecretKeySet();
        return $this->getRecentMerkleRoot();
    }
}
