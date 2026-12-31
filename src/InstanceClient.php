<?php
declare(strict_types=1);
namespace FediE2EE\PKD;

use FediE2EE\PKD\{
    Exceptions\ClientException,
    Extensions\Registry,
    Exceptions\UnknownState,
    Verification\Wire
};
use FediE2EE\PKD\Crypto\Exceptions\{
    BundleException,
    CryptoException,
    HttpSignatureException,
    InputException,
    JsonException,
    NetworkException,
    NotImplementedException
};
use ParagonIE\HPKE\HPKEException;
use Psr\Http\Client\ClientExceptionInterface;
use FediE2EE\PKD\Crypto\{
    PublicKey,
    SecretKey
};
use FediE2EE\PKD\Crypto\Protocol\{
    CanonicalJson,
    LogEntry,
    ProtocolPayload
};
use FediE2EE\PKD\Features\{
    FetchTrait,
    ProtocolTrait,
    VerifyTrait
};
use GuzzleHttp\Exception\GuzzleException;
use JsonException as BaseJsonException;
use ParagonIE\Certainty\Exception\CertaintyException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\PQCrypto\Exception\{
    MLDSAInternalException,
    PQCryptoCompatException
};
use Psr\Http\Message\ResponseInterface;
use Random\RandomException;
use SensitiveParameter;
use SodiumException;
use function array_slice, is_null, is_string, preg_match, strlen, time;

/**
 * This class should be used by Fediverse instance software.
 *
 * @api
 */
final class InstanceClient extends AbstractClient
{
    use FetchTrait;
    use ProtocolTrait;
    use VerifyTrait;

    protected ?SecretKey $sk = null;

    public function __construct(
        string $url,
        PublicKey $pk,
        ?Registry $registry = null,
        ?SecretKey $sk = null,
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
    }

    /**
     * After creating a protocol message (whether with EndUserClient or InstanceClient), use this method
     * to actually publish the protocol message to the Public Key Directory server.
     *
     * @param string $encryptedOrJson
     * @param SecretKey $httpSignatureSecretKey
     * @param string|null $httpKeyId
     * @return ResponseInterface
     *
     * @throws BaseJsonException
     * @throws BundleException
     * @throws CertaintyException
     * @throws ClientException
     * @throws ClientExceptionInterface
     * @throws CryptoException
     * @throws GuzzleException
     * @throws HttpSignatureException
     * @throws InputException
     * @throws JsonException
     * @throws MLDSAInternalException
     * @throws NetworkException
     * @throws PQCryptoCompatException
     * @throws RandomException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function publish(
        string $encryptedOrJson,
        SecretKey $httpSignatureSecretKey,
        ?string $httpKeyId = null
    ): ResponseInterface {
        return $this->publishString($httpSignatureSecretKey, $encryptedOrJson, $httpKeyId);
    }

    /**
     * @throws BaseJsonException
     * @throws BundleException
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
    public function burnDown(
        string $actorToBurn,
        string $operator,
        #[SensitiveParameter] ?string $otp = null
    ): string {
        $actorToBurn = $this->canonicalize($actorToBurn);
        $operator = $this->canonicalize($operator);
        if (!Wire::sameOrigin($actorToBurn, $operator)) {
            throw new ClientException('Reset operator and target must have the same origin');
        }
        if ($otp !== null) {
            if (!preg_match('/^[0-9]{8}$/D', $otp)) {
                throw new ClientException('Expected an eight-digit reset OTP');
            }
        }
        return CanonicalJson::encode([
            '!pkd-context' => 'fedi-e2ee:v1-plaintext-message',
            'actor' => $operator,
            'message' => $this->createBurnDown($actorToBurn, $operator, $otp)->toJson(),
        ]);
    }

    /**
     * @throws BaseJsonException
     * @throws BundleException
     * @throws CertaintyException
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws MLDSAInternalException
     * @throws NetworkException
     * @throws NotImplementedException
     * @throws PQCryptoCompatException
     * @throws SodiumException
     */
    public function checkpoint(
        PublicKey $fromPublicKey,
        string $fromDirectoryUrl,
        string $fromMerkleRoot,
        string $toDirectoryUrl,
        string $toValidatedMerkleRoot,
        ?string $senderActor = null
    ): string {
        $bundle = $this->createCheckpoint(
            $fromPublicKey,
            $fromDirectoryUrl,
            $fromMerkleRoot,
            $toDirectoryUrl,
            $toValidatedMerkleRoot
        );
        return CanonicalJson::encode([
            '!pkd-context' => 'fedi-e2ee:v1-plaintext-message',
            'actor' => $this->canonicalize($senderActor ?? $fromDirectoryUrl),
            'message' => $bundle->toJson(),
        ]);
    }

    /**
     * @throws BaseJsonException
     * @throws BundleException
     * @throws CertaintyException
     * @throws ClientException
     * @throws CryptoException
     * @throws GuzzleException
     * @throws HPKEException
     * @throws InputException
     * @throws JsonException
     * @throws MLDSAInternalException
     * @throws NetworkException
     * @throws PQCryptoCompatException
     * @throws RandomException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function totp(
        string $action,
        string $operator,
        string $keyId,
        #[SensitiveParameter] ?string $otp = null,
        #[SensitiveParameter] ?string $secret = null,
        #[SensitiveParameter] ?string $current = null,
        #[SensitiveParameter] ?string $previous = null,
    ): string {
        $this->assertSecretKeySet();
        LogEntry::assertKeyIsAllowed($this->sk);
        Wire::bytes($keyId, 32);
        [$path, $field] = match ($action) {
            'TOTP-Enroll' => ['enroll', 'enrollment'],
            'TOTP-Disenroll' => ['disenroll', 'disenrollment'],
            'TOTP-Rotate' => ['rotate', 'rotation'],
            default => throw new ClientException('Unknown TOTP action'),
        };
        $payload = ['actor-id' => $this->canonicalize($operator), 'key-id' => $keyId];
        $rotate = $path === 'rotate';
        if ($path !== 'enroll') {
            $payload[$rotate ? 'old-otp' : 'otp'] = $otp;
        }
        $prefix = $rotate ? 'new-' : '';
        if ($path !== 'disenroll') {
            $payload[$prefix . 'otp-current'] = $current;
            $payload[$prefix . 'otp-previous'] = $previous;
        }
        foreach (array_slice($payload, 2) as $code) {
            if (!is_string($code)) {
                throw new ClientException('Expected an OTP string');
            }
            if (!preg_match('/^[0-9]{8}$/D', $code)) {
                throw new ClientException('Expected an eight-digit OTP');
            }
        }
        if ($path !== 'disenroll') {
            if ($secret === null) {
                throw new ClientException('Missing TOTP secret');
            }
            if (strlen($secret) !== 32) {
                throw new ClientException('Expected a 32-byte TOTP secret');
            }
            $payload[$prefix . 'totp-secret'] = $this->fetchServerInfo()->seal($secret);
        }
        $request = (object) [
            '!pkd-context' => 'fedi-e2ee:v1/api/totp/' . $path,
            'action' => $action, 'current-time' => (string) time(), $field => (object) $payload,
        ];
        $request->signature = Base64UrlSafe::encodeUnpadded($this->sk->sign(ProtocolPayload::totpInput($request)));
        return CanonicalJson::encode($request);
    }
}
