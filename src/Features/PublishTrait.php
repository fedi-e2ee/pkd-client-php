<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Features;

use FediE2EE\PKD\{
    Exceptions\ClientException,
    Exceptions\UnknownState,
    Values\ServerHPKE,
    Verification\Wire
};
use GuzzleHttp\Exception\GuzzleException;
use FediE2EE\PKD\Crypto\{
    Exceptions\BundleException,
    Exceptions\CryptoException,
    Exceptions\HttpSignatureException,
    Exceptions\InputException,
    Exceptions\JsonException,
    Exceptions\NetworkException,
    HttpSignature,
    SecretKey
};
use FediE2EE\PKD\Crypto\Protocol\{
    Bundle,
    CanonicalJson,
    Handler
};
use GuzzleHttp\Psr7\Request;
use JsonException as BaseJsonException;
use ParagonIE\Certainty\Exception\CertaintyException;
use ParagonIE\HPKE\Factory;
use ParagonIE\HPKE\KEM\PQKEM\{
    Algorithm,
    EncapsKey
};
use ParagonIE\HPKE\HPKEException;
use ParagonIE\PQCrypto\Exception\{
    MLDSAInternalException,
    PQCryptoCompatException
};
use Psr\Http\Client\ClientExceptionInterface;
use Random\RandomException;
use Psr\Http\Message\{
    RequestInterface,
    ResponseInterface
};
use SensitiveParameter;
use SodiumException;
use stdClass;
use function base64_encode,
    bin2hex,
    hash,
    hash_equals,
    in_array,
    is_null,
    preg_match,
    random_bytes,
    rtrim,
    str_contains,
    str_starts_with,
    strlen,
    substr,
    time;

/**
 * Methods that clients will use for pushing messages to the Public key Directory
 */
trait PublishTrait
{
    use APTrait;

    protected ?Handler $handler = null;
    protected ?string $recentMerkleRoot = null;
    protected ?string $serverActorInbox = null;
    protected ?string $serverActor = null;
    protected ?ServerHPKE $serverHPKE = null;

    /**
     * @throws BaseJsonException
     * @throws BundleException
     * @throws CertaintyException
     * @throws ClientException
     * @throws HPKEException
     * @throws JsonException
     * @throws SodiumException
     * @throws UnknownState
     */
    public function encryptBundle(Bundle $bundle, string $actor): string
    {
        if (in_array($bundle->getAction(), ['BurnDown', 'Checkpoint', 'RevokeKeyThirdParty'], true)) {
            throw new ClientException('Expected an encrypted Actor action');
        }
        $recipient = $this->fetchServerInfo();
        return CanonicalJson::encode([
            '!pkd-context' => 'fedi-e2ee:v1-encrypted-message',
            'actor' => Wire::https($actor),
            'hpke-ciphersuite' => $recipient->suite,
            'hpke-key-id' => $recipient->keyId,
            'encrypted-message' => $recipient->seal($bundle->toJson()),
        ]);
    }

    /**
     * @throws BaseJsonException
     * @throws BundleException
     * @throws CertaintyException
     * @throws ClientException
     * @throws ClientExceptionInterface
     * @throws CryptoException
     * @throws GuzzleException
     * @throws HPKEException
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
    protected function publishString(
        SecretKey $httpSignatureSecretKey,
        #[SensitiveParameter] string $body,
        ?string $httpKeyId = null
    ): ResponseInterface {
        $http = $this->httpClient;
        if (is_null($http)) {
            throw new ClientException('The http client is not injected');
        }
        $wrapper = CanonicalJson::object($body);
        $context = Wire::field($wrapper, '!pkd-context');
        $totpField = match ($context) {
            'fedi-e2ee:v1/api/totp/enroll' => 'enrollment',
            'fedi-e2ee:v1/api/totp/disenroll' => 'disenrollment',
            'fedi-e2ee:v1/api/totp/rotate' => 'rotation',
            default => null,
        };
        if ($totpField !== null) {
            $url = rtrim($this->url, '/') . substr($context, strlen('fedi-e2ee:v1'));
            $actor = Wire::https(Wire::field(Wire::objectField($wrapper, $totpField), 'actor-id'));
        } else {
            $actor = Wire::https(Wire::field($wrapper, 'actor'));
            if ($context === 'fedi-e2ee:v1-encrypted-message') {
                $this->checkEncryptedWrapper($wrapper);
            } elseif ($context === 'fedi-e2ee:v1-plaintext-message') {
                $inner = CanonicalJson::object(Wire::field($wrapper, 'message'));
                if ($inner->action === 'BurnDown') {
                    $url = rtrim($this->url, '/') . '/api/burndown';
                } elseif ($inner->action !== 'Checkpoint') {
                    throw new ClientException('Invalid plaintext action');
                }
            } else {
                throw new ClientException('Invalid publication context');
            }
        }
        $mediaType = 'application/json';
        if (!isset($url)) {
            if ($this->serverActor === null) {
                $info = $this->api('info', 'info');
                $handle = Wire::field($info, 'actor');
                if (!str_starts_with($handle, 'https://')) {
                    if (!preg_match('~^@?[^@/?#]+@([^@/?#]+)$~D', $handle, $parts)) {
                        throw new ClientException('Invalid directory Actor handle');
                    }
                    $this->directoryTarget('https://' . $parts[1]);
                }
                $this->serverActor = $this->directoryTarget($this->canonicalize($handle));
            }
            $url = $this->serverActorInbox ?? $this->getInboxUrl($this->serverActor);
            $to = [$this->serverActor];
            $id = rtrim($actor, '/') . '/activities/' . bin2hex(random_bytes(16));
            $body = CanonicalJson::encode([
                '@context' => 'https://www.w3.org/ns/activitystreams', 'type' => 'Create',
                'actor' => $actor, 'id' => $id, 'to' => $to,
                'object' => [
                    'type' => 'Note', 'id' => $id . '#note', 'attributedTo' => $actor,
                    'to' => $to, 'content' => $body,
                ],
            ]);
            $mediaType = 'application/activity+json';
        }
        $request = new Request(
            'POST',
            $this->directoryTarget($url),
            [
                'Content-Type' => $mediaType,
                'Content-Digest' => 'sha-256=:' . base64_encode(hash('sha256', $body, true)) . ':',
            ],
            $body
        );
        $signed = (new HttpSignature())->sign(
            $httpSignatureSecretKey,
            $request,
            ['@method', '@path', 'content-type', 'content-digest'],
            $httpKeyId ?? $actor . '#main-key'
        );
        if (!($signed instanceof RequestInterface)) {
            throw new ClientException('Expected a signed request');
        }
        if ($mediaType === 'application/activity+json') {
            return $http->sendRequest($signed);
        }

        $response = $this->authenticatedResponse(
            $http->send(
                $signed,
                [
                    'allow_redirects' => false,
                    'http_errors' => false,
                    'decode_content' => false,
                    'headers' => [
                        'Accept' => 'application/json',
                        'Accept-Encoding' => 'identity'
                    ],
                    'stream' => true,
                ]
            )
        );
        if ($response->getStatusCode() !== 200) {
            throw new ClientException('Unexpected publication response status');
        }
        $message = $this->parseDirectoryObject($response);
        $expected = $totpField === null ? 'fedi-e2ee:v1/api/burndown' : $context;
        if (Wire::field($message, '!pkd-context') !== $expected) {
            throw new ClientException('Unexpected publication context');
        }
        $timestamp = Wire::timestamp($message, 'time');
        $now = time();
        if ($timestamp < $now - $this->httpMaxAge) {
            throw new ClientException('Publication response is too old');
        }
        if ($timestamp > $now + $this->httpSkew) {
            throw new ClientException('Publication response is in the future');
        }
        $field = $totpField === null ? 'status' : 'success';
        if (($message->$field ?? null) !== true) {
            throw new ClientException('Publication was not acknowledged');
        }
        $response->getBody()->rewind();
        return $response;
    }

    /** @phpstan-assert SecretKey $this->sk */
    protected function assertSecretKeySet(): void
    {
        if (!($this->sk instanceof SecretKey)) {
            throw new ClientException('The secret key must be set');
        }
    }

    protected function getHandler(): Handler
    {
        if (is_null($this->handler)) {
            $this->handler = new Handler();
        }
        return $this->handler;
    }

    /**
     * @throws CertaintyException
     * @throws ClientException
     * @throws HPKEException
     * @throws SodiumException
     * @throws UnknownState
     */
    protected function fetchServerInfo(): ServerHPKE
    {
        if (is_null($this->httpClient)) {
            throw new ClientException('The http client is not injected');
        }
        $info = $this->api('server-public-key', 'server-public-key');
        Wire::timestamp($info, 'current-time');
        $recipient = $this->getInternalHpke(
            Wire::field($info, 'hpke-ciphersuite'),
            Wire::field($info, 'hpke-public-key')
        );
        $keyId = Wire::field($info, 'hpke-key-id');
        Wire::bytes($keyId, 32);
        if (!hash_equals($recipient->keyId, $keyId)) {
            throw new ClientException('HPKE key binding mismatch');
        }
        if ($this->serverHPKE === null) {
            return $recipient;
        }
        if ($this->serverHPKE->keyId !== $keyId) {
            throw new ClientException('HPKE key does not match the pinned recipient');
        }
        if ($this->serverHPKE->suite !== $recipient->suite) {
            throw new ClientException('HPKE suite does not match the pinned suite');
        }
        return $recipient;
    }

    /**
     * @throws ClientException
     * @throws HPKEException
     */
    protected function getInternalHpke(string $ciphersuite, string $pk): ServerHPKE
    {
        if ($ciphersuite !== ServerHPKE::SUITE) {
            throw new ClientException('Unsupported HPKE suite');
        }
        return new ServerHPKE(
            Factory::xwing_hkdf_sha256_chacha20poly1305(),
            new EncapsKey(Algorithm::XWing, Wire::bytes($pk, 1216))
        );
    }

    /**
     * @throws CertaintyException
     * @throws ClientException
     * @throws SodiumException
     * @throws UnknownState
     */
    protected function getRecentMerkleRoot(): string
    {
        $root = $this->recentMerkleRoot ?? $this->fetchRecentMerkleRoot();
        return $root === Wire::EMPTY ? Wire::FIRST : $root;
    }

    /**
     * Set a known Merkle root to use for protocol messages.
     *
     * WARNING: Using a stale Merkle root may cause messages to be rejected
     * by the server or enable rollback attacks. Only use this if you have
     * a recently fetched root that you trust.
     *
     * @param string|null $recent The Merkle root (must have 'pkd-mr-v1:' prefix) or null to fetch lazily
     * @throws ClientException If the format is invalid
     */
    public function withRecentMerkleRoot(?string $recent): static
    {
        if ($recent !== null) {
            Wire::root($recent);
        }
        $this->recentMerkleRoot = $recent;
        return $this;
    }

    /**
     * @throws ClientException
     */
    public function withServerActorInbox(string $actorInboxUrl, ?string $serverActor = null): static
    {
        $inbox = $this->directoryTarget($actorInboxUrl);
        $this->serverActor = $serverActor === null ? null : $this->directoryTarget($serverActor);
        $this->serverActorInbox = $inbox;
        return $this;
    }

    /**
     * Optional: Pin the HPKE public key and ciphersuite.
     * The client still authenticates the selected directory's advertisement either way.
     */
    public function withServerHPKE(ServerHPKE $serverHPKE): static
    {
        $this->serverHPKE = $serverHPKE;
        return $this;
    }

    /**
     * @throws CertaintyException
     * @throws ClientException
     * @throws HPKEException
     * @throws SodiumException
     * @throws UnknownState
     */
    private function checkEncryptedWrapper(stdClass $wrapper): void
    {
        $recipient = $this->fetchServerInfo();
        $ciphertext = Wire::field($wrapper, 'encrypted-message');
        if ($recipient->suite !== Wire::field($wrapper, 'hpke-ciphersuite')) {
            throw new ClientException('Incorrect HPKE suite for the selected directory');
        }
        if ($recipient->keyId !== Wire::field($wrapper, 'hpke-key-id')) {
            throw new ClientException('Incorrect HPKE recipient for the selected directory');
        }
        if (!str_starts_with($ciphertext, 'hpke:')) {
            throw new ClientException('Missing HPKE ciphertext prefix');
        }
        // X-Wing encapsulation (1120 bytes) and the Poly1305 tag (16 bytes).
        if (strlen(Wire::bytes(substr($ciphertext, 5))) < 1136) {
            throw new ClientException('Truncated HPKE ciphertext');
        }
    }

    /**
     * @psalm-taint-escape ssrf
     * @throws ClientException
     */
    private function directoryTarget(string $url): string
    {
        if (!Wire::sameOrigin($this->url, $url)) {
            throw new ClientException('Unexpected publication target origin');
        }
        if (str_contains($url, '#')) {
            throw new ClientException('Unexpected fragment in publication target');
        }
        return $url;
    }
}
