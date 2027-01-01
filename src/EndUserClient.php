<?php
declare(strict_types=1);
namespace FediE2EE\PKD;

use FediE2EE\PKD\{
    Exceptions\ClientException,
    Extensions\Registry,
    Exceptions\UnknownState,
    Verification\Wire
};
use ParagonIE\Certainty\Exception\CertaintyException;
use ParagonIE\HPKE\HPKEException;
use FediE2EE\PKD\Crypto\{
    Protocol\CanonicalJson,
    PublicKey,
    Revocation,
    SecretKey
};
use FediE2EE\PKD\Crypto\Exceptions\{
    BundleException,
    CryptoException,
    InputException,
    JsonException,
    NetworkException,
    NotImplementedException
};
use FediE2EE\PKD\Features\{
    FetchTrait,
    ProtocolTrait,
    VerifyTrait
};
use GuzzleHttp\Exception\GuzzleException;
use JsonException as BaseJsonException;
use Psr\Http\Message\ResponseInterface;
use SodiumException;
use function hash, hash_equals, is_null, rtrim, time;

/**
 * This class should be used by end users, not fediverse instance software.
 *
 * @api
 */
final class EndUserClient extends AbstractClient
{
    use FetchTrait;
    use ProtocolTrait;
    use VerifyTrait;

    protected ?SecretKey $sk = null;
    protected ?string $actor = null;

    public function __construct(
        string $url,
        PublicKey $pk,
        ?Registry $registry = null,
        ?SecretKey $sk = null,
        ?string $actor = null,
    ) {
        $this->url = $url;
        $this->pk = $pk;
        if (!is_null($sk)) {
            $this->sk = $sk;
        }
        if (is_null($registry)) {
            $registry = new Registry();
        }
        $this->registry = $registry;
        $this->actor = $actor;
    }

    /**
     * @api
     *
     * @throws BaseJsonException
     * @throws BundleException
     * @throws CertaintyException
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws HPKEException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function addKey(PublicKey $newPublicKey, ?string $actor = null): string
    {
        $actor = $this->canonicalize($this->flattenActor($actor));
        return $this->encryptBundle($this->createAddKey($newPublicKey, $actor), $actor);
    }

    /**
     * @api
     *
     * @throws BaseJsonException
     * @throws BundleException
     * @throws CertaintyException
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws HPKEException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function addAuxData(string $data, string $type, ?string $actor = null): string
    {
        $actor = $this->canonicalize($this->flattenActor($actor));
        return $this->encryptBundle($this->createAddAuxData($actor, $type, $data), $actor);
    }

    /**
     * @api
     *
     * @throws BaseJsonException
     * @throws BundleException
     * @throws CertaintyException
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws HPKEException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function revokeKey(PublicKey $publicKeyToRevoke, ?string $actor = null): string
    {
        $actor = $this->canonicalize($this->flattenActor($actor));
        return $this->encryptBundle($this->createRevokeKey($publicKeyToRevoke, $actor), $actor);
    }

    /**
     * @api
     *
     * @throws BaseJsonException
     * @throws BundleException
     * @throws CryptoException
     */
    public function revokeKeyThirdParty(string $revocationToken): string
    {
        (new Revocation())->verifiedIdentity($revocationToken);
        return CanonicalJson::encode(
            [
                'action' => 'RevokeKeyThirdParty',
                'revocation-token' => $revocationToken
            ]
        );
    }

    /**
     * @throws CertaintyException
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function submitRevocation(string $revocationToken): ResponseInterface
    {
        (new Revocation())->verifiedIdentity($revocationToken);
        $this->ensureHttpClientConfigured();
        $response = $this->httpClient->post(
            rtrim(Wire::https($this->url), '/') . '/api/revoke',
            [
                'allow_redirects' => false,
                'http_errors' => false,
                'decode_content' => false,
                'headers' => [
                    'Accept' => 'application/json',
                    'Accept-Encoding' => 'identity'
                ],
                'stream' => true,
                'json' => [
                    '!pkd-context' => 'fedi-e2ee:v1/api/revoke',
                    'current-time' => (string) time(),
                    'revocation-token' => $revocationToken,
                ],
            ]
        );
        $response = $this->authenticatedResponse($response);
        if ($response->getStatusCode() === 200) {
            $message = $this->parseDirectoryObject($response);
            if (Wire::field($message, '!pkd-context') !== 'fedi-e2ee:v1/api/revoke') {
                throw new ClientException('Unexpected revocation context');
            }
            Wire::timestamp($message, 'time');
            $digest = Wire::bytes(Wire::field($message, 'revocation-token-hash'), 32);
            if (!hash_equals(hash('sha256', $revocationToken, true), $digest)) {
                throw new ClientException('Revocation token hash mismatch');
            }
            $response->getBody()->rewind();
            return $response;
        }
        if ($response->getStatusCode() !== 204) {
            throw new ClientException('Unexpected revocation response status');
        }
        if ((string) $response->getBody() !== '') {
            throw new ClientException('Unexpected body in empty revocation response');
        }
        return $response;
    }

    /**
     * @api
     *
     * @throws BaseJsonException
     * @throws BundleException
     * @throws CertaintyException
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws HPKEException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function moveIdentity(string $newActor, ?string $oldActor = null): string
    {
        $newActor = $this->canonicalize($newActor);
        return $this->encryptBundle(
            $this->createMoveIdentity(
                $this->flattenActor($oldActor),
                $newActor
            ),
            $newActor
        );
    }

    /**
     * @api
     * @throws ClientException
     */
    public function burnDown(): never
    {
        throw new ClientException(
            'BurnDown is an instance-only action, and must not be generated client-side!'
        );
    }

    /**
     * @api
     *
     * @throws BaseJsonException
     * @throws BundleException
     * @throws CertaintyException
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws HPKEException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function fireproof(?string $actor = null): string
    {
        $actor = $this->canonicalize($this->flattenActor($actor));
        return $this->encryptBundle($this->createFireproof($actor), $actor);
    }

    /**
     * @api
     *
     * @throws BaseJsonException
     * @throws BundleException
     * @throws CertaintyException
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws HPKEException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function undoFireproof(?string $actor = null): string
    {
        $actor = $this->canonicalize($this->flattenActor($actor));
        return $this->encryptBundle($this->createUndoFireproof($actor), $actor);
    }

    /**
     * Revoke auxiliary data for an actor.
     *
     * At least one of $data or $auxDataId must be provided.
     *
     * @api
     *
     * @throws BaseJsonException
     * @throws BundleException
     * @throws CertaintyException
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws HPKEException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws NotImplementedException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function revokeAuxData(
        string $type,
        ?string $data = null,
        ?string $auxDataId = null,
        ?string $actor = null
    ): string {
        $actor = $this->canonicalize($this->flattenActor($actor));
        return $this->encryptBundle($this->createRevokeAuxData($actor, $type, $data, $auxDataId), $actor);
    }

    /**
     * @throws ClientException
     */
    protected function flattenActor(?string $actor): string
    {
        if (!is_null($actor)) {
            return $actor;
        }
        if (!is_null($this->actor)) {
            return $this->actor;
        }
        throw new ClientException('Actor ID is mandatory, either at the constructor or each method call');
    }
}
