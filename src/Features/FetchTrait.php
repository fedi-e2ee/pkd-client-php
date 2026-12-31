<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Features;

use FediE2EE\PKD\{
    Crypto\Exceptions\InputException,
    Crypto\Exceptions\JsonException,
    Crypto\Exceptions\NetworkException,
    Crypto\PublicKey,
    Exceptions\ClientException,
    Exceptions\UnknownState,
    Extensions\ExtensionException,
    Values\AuxData
};
use GuzzleHttp\Exception\GuzzleException;
use FediE2EE\PKD\Verification\{
    Head,
    Wire
};
use ParagonIE\Certainty\Exception\CertaintyException;
use SodiumException;
use function rawurlencode;

/**
 *  Methods that clients will use for pulling messages from the Public key Directory
 */
trait FetchTrait
{
    use APTrait;

    /**
     * Fetch public keys WITHOUT Merkle proof verification.
     *
     * WARNING: These keys are NOT verified against the Merkle tree.
     * For most use cases, prefer fetchPublicKeys() from VerifyTrait which
     * returns VerifiedPublicKey[] with inclusion proof verification.
     *
     * @return list<PublicKey>
     *
     * @throws CertaintyException
     * @throws ClientException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function fetchUnverifiedPublicKeys(string $actor): array
    {
        $canonical = $this->canonicalize($actor);
        $body = $this->api('actor/' . rawurlencode($canonical) . '/keys', 'actor/get-keys');
        if (Wire::field($body, 'actor-id') !== $canonical) {
            throw new ClientException('Wrong Actor for lookup');
        }
        $publicKeys = [];
        foreach (Wire::rows($body, 'public-keys') as $row) {
            // Create Public Key with metadata.
            $pk = Wire::key(Wire::field($row, 'public-key'));
            $meta = (array) $row;
            unset($meta['public-key']);
            $pk->setMetadata($meta);
            $publicKeys[] = $pk;
        }
        return $publicKeys;
    }

    /**
     * Fetch auxiliary data WITHOUT Merkle proof verification.
     *
     * WARNING: This data is NOT verified against the Merkle tree.
     * For most use cases, prefer fetchAuxData() from VerifyTrait which
     * returns VerifiedAuxData[] with inclusion proof verification.
     *
     * @param string $actor
     * @param string $auxDataType
     * @return AuxData[]
     *
     * @throws CertaintyException
     * @throws ClientException
     * @throws ExtensionException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function fetchUnverifiedAuxData(string $actor, string $auxDataType): array
    {
        $typeValidator = $this->registry->lookup($auxDataType);
        $canonical = $this->canonicalize($actor);

        // Get the list of aux-data registered for this actor
        $body = $this->api('actor/' . rawurlencode($canonical) . '/auxiliary', 'actor/aux-info');
        if (Wire::field($body, 'actor-id') !== $canonical) {
            throw new ClientException('Wrong Actor for lookup');
        }

        // Grab the auxiliary data IDs
        $filter = $typeValidator->getAuxDataType();
        $auxIDs = [];
        foreach (Wire::rows($body, 'auxiliary') as $aux) {
            $auxID = Wire::field($aux, 'aux-id');
            if (Wire::field($aux, 'aux-type') === $filter) {
                $auxIDs[] = $auxID;
            }
        }
        if (empty($auxIDs)) {
            return [];
        }

        // Fetch the aux data:
        $data = [];
        foreach ($auxIDs as $auxID) {
            $fetched = $this->fetchAuxDataInternal($canonical, $auxID);
            if ($fetched->type !== $filter) {
                throw new ClientException('Wrong auxiliary type');
            }
            $data[] = $fetched;
        }
        return $data;
    }

    /**
     * @throws CertaintyException
     * @throws ClientException
     * @throws ExtensionException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function fetchUnverifiedAuxDataByID(string $actor, string $auxDataTypeID): AuxData
    {
        $canonical = $this->canonicalize($actor);
        return $this->fetchAuxDataInternal($canonical, $auxDataTypeID);
    }

    /**
     * @param string $canonical
     * @param string $auxDataID
     * @return AuxData
     *
     * @throws CertaintyException
     * @throws ClientException
     * @throws ExtensionException
     * @throws SodiumException
     * @throws UnknownState
     */
    protected function fetchAuxDataInternal(
        string $canonical,
        string $auxDataID
    ): AuxData {
        $body = $this->api(
            'actor/' . rawurlencode($canonical) . '/auxiliary/' . rawurlencode($auxDataID),
            'actor/get-aux'
        );
        $type = Wire::field($body, 'aux-type');
        $data = Wire::field($body, 'aux-data');
        if (Wire::field($body, 'actor-id') !== $canonical) {
            throw new ClientException('Wrong Actor for auxiliary data');
        }
        if (Wire::field($body, 'aux-id') !== $auxDataID) {
            throw new ClientException('Wrong auxiliary identifier');
        }
        $typeValidator = $this->registry->lookup($type);
        if (!$typeValidator->isValid($data)) {
            throw new ClientException('Incorrect auxiliary data');
        }
        return new AuxData(
            type: $type,
            data: $data,
            id: $auxDataID,
            actor: $canonical,
        );
    }

    /**
     * @throws CertaintyException
     * @throws ClientException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function fetchRecentMerkleRoot(): string
    {
        $body = $this->api('history', 'history');
        Wire::timestamp($body, 'current-time');
        Wire::timestamp($body, 'created');
        return Head::parse($body)->root;
    }
}
