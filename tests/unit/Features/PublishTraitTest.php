<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Tests\Features;

use FediE2EE\PKD\{
    EndUserClient,
    Exceptions\ClientException,
    Features\ProtocolTrait,
    InstanceClient,
    Values\ServerHPKE,
    Verification\Wire
};
use FediE2EE\PKD\Crypto\{
    HttpSignature,
    PublicKey,
    Revocation,
    SecretKey
};
use FediE2EE\PKD\Crypto\Protocol\{
    Bundle,
    HPKEAdapter,
    ProtocolPayload
};
use FediE2EE\PKD\Tests\{
    Directory,
    TestHelper
};
use GuzzleHttp\{
    Client as HttpClient,
    Handler\MockHandler,
    HandlerStack,
    Middleware,
    Psr7\Response,
    Psr7\Utils
};
use ParagonIE\ConstantTime\{
    Base32,
    Base64UrlSafe
};
use ParagonIE\HPKE\{
    Factory,
    KEM\PQKEM\DecapsKey
};
use PHPUnit\Framework\Attributes\{
    CoversClass,
    Group
};
use PHPUnit\Framework\TestCase;
use Throwable;
use function array_map,
    end,
    hash,
    hash_hmac,
    json_decode,
    json_encode,
    random_bytes,
    sodium_crypto_box_keypair,
    sodium_crypto_box_publickey,
    str_repeat,
    strtolower,
    time;

#[CoversClass(EndUserClient::class)]
#[CoversClass(InstanceClient::class)]
#[CoversClass(ServerHPKE::class)]
#[Group('unit')]
class PublishTraitTest extends TestCase
{
    use ProtocolTrait;

    private PublicKey $pk;
    private ?SecretKey $sk;
    private string $url = Directory::LOG;
    private SecretKey $http;
    private ServerHPKE $recipient;
    private DecapsKey $secret;
    private array $requests = [];

    /**
     * @throws Throwable
     */
    protected function setUp(): void
    {
        $this->http = SecretKey::generate('ed25519');
        $this->sk = SecretKey::generate();
        $this->pk = $this->http->getPublicKey();
        $this->httpClient = null;
        $this->serverHPKE = null;
        $this->serverActorInbox = null;
        $this->recentMerkleRoot = null;

        $suite = Factory::xwing_hkdf_sha256_chacha20poly1305();
        [$this->secret, $public] = $suite->kem->generateKeys();
        $this->recipient = new ServerHPKE($suite, $public);
    }

    /**
     * @throws Throwable
     */
    private function createMockClient(array $responses): HttpClient
    {
        $mock = new MockHandler($responses);
        $handlerStack = HandlerStack::create($mock);
        $handlerStack->push(Middleware::history($this->requests));
        return new HttpClient(['handler' => $handlerStack]);
    }

    /**
     * @throws Throwable
     */
    private function advertisement(array $overrides = []): Response
    {
        return TestHelper::createSignedJsonResponse($this->http, $overrides + [
            'current-time' => (string) time(),
            'hpke-ciphersuite' => ServerHPKE::SUITE,
            'hpke-key-id' => $this->recipient->keyId,
            'hpke-public-key' => Base64UrlSafe::encodeUnpadded($this->recipient->encapsKey->bytes),
        ], 'fedi-e2ee:v1/api/server-public-key');
    }

    /**
     * @throws Throwable
     */
    private function open(string $ciphertext): string
    {
        return HPKEAdapter::default()->open($this->secret, $this->recipient->encapsKey, $ciphertext);
    }

    /**
     * @throws Throwable
     */
    public function testGetInternalHpkeWithX25519Sha256ChachaPoly(): void
    {
        $keyPair = sodium_crypto_box_keypair();
        $publicKey = sodium_crypto_box_publickey($keyPair);
        $pk = Base64UrlSafe::encodeUnpadded($publicKey);

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Unsupported HPKE suite');
        $this->getInternalHpke('X25519_sha256_ChaChaPoly', $pk);
    }

    /**
     * @throws Throwable
     */
    public function testGetInternalHpkeWithX25519Sha256Aes128GCM(): void
    {
        $keyPair = sodium_crypto_box_keypair();
        $publicKey = sodium_crypto_box_publickey($keyPair);
        $pk = Base64UrlSafe::encodeUnpadded($publicKey);

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Unsupported HPKE suite');
        $this->getInternalHpke('X25519_sha256_Aes128GCM', $pk);
    }

    /**
     * @throws Throwable
     */
    public function testGetInternalHpkeWithX25519Sha256Aes256GCM(): void
    {
        $keyPair = sodium_crypto_box_keypair();
        $publicKey = sodium_crypto_box_publickey($keyPair);
        $pk = Base64UrlSafe::encodeUnpadded($publicKey);

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Unsupported HPKE suite');
        $this->getInternalHpke('X25519_sha256_Aes256GCM', $pk);
    }

    /**
     * @throws Throwable
     */
    public function testGetInternalHpkeThrowsOnInvalidCurve(): void
    {
        $keyPair = sodium_crypto_box_keypair();
        $publicKey = sodium_crypto_box_publickey($keyPair);
        $pk = Base64UrlSafe::encodeUnpadded($publicKey);

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Unsupported HPKE suite');
        $this->getInternalHpke('Ed25519_SHA256_ChaChaPoly', $pk);
    }


    /**
     * @throws Throwable
     */
    public function testGetInternalHpkeThrowsOnInvalidAEAD(): void
    {
        $keyPair = sodium_crypto_box_keypair();
        $publicKey = sodium_crypto_box_publickey($keyPair);
        $pk = Base64UrlSafe::encodeUnpadded($publicKey);

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Unsupported HPKE suite');
        $this->getInternalHpke('X25519_SHA256_InvalidAEAD', $pk);
    }

    /**
     * @throws Throwable
     */
    public function testWithRecentMerkleRoot(): void
    {
        $validRoot = Wire::EMPTY;
        $result = $this->withRecentMerkleRoot($validRoot);

        $this->assertSame($this, $result);
        $this->assertSame($validRoot, $this->recentMerkleRoot);
    }

    /**
     * @throws Throwable
     */
    public function testWithRecentMerkleRootNull(): void
    {
        $this->recentMerkleRoot = Wire::FIRST;
        $result = $this->withRecentMerkleRoot(null);

        $this->assertSame($this, $result);
        $this->assertNull($this->recentMerkleRoot);
    }

    /**
     * @throws Throwable
     */
    public function testWithRecentMerkleRootRejectsInvalidFormat(): void
    {
        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Invalid Merkle root format');

        $this->withRecentMerkleRoot('invalid-format');
    }

    /**
     * @throws Throwable
     */
    public function testWithServerActorInbox(): void
    {
        $result = $this->withServerActorInbox('https://pkd.test/inbox');

        $this->assertSame($this, $result);
        $this->assertSame('https://pkd.test/inbox', $this->serverActorInbox);
    }

    public function testWithServerHPKE(): void
    {
        $result = $this->withServerHPKE($this->recipient);

        $this->assertSame($this, $result);
        $this->assertSame($this->recipient, $this->serverHPKE);
    }

    /**
     * @throws Throwable
     */
    public function testEncryptBundleThrowsWhenHpkeNotSet(): void
    {
        $this->withRecentMerkleRoot(Wire::EMPTY);
        $this->httpClient = $this->createMockClient([$this->advertisement(['hpke-public-key' => null])]);
        $bundle = $this->createAddKey($this->sk->getPublicKey(), Directory::ALICE);

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Missing or invalid hpke-public-key');
        $this->encryptBundle($bundle, Directory::ALICE);
    }

    public function testAssertSecretKeySetThrowsWhenNotSet(): void
    {
        $this->sk = null;
        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('The secret key must be set');
        $this->assertSecretKeySet();
    }

    public function testGetHandlerReturnsSameInstance(): void
    {
        $handler1 = $this->getHandler();
        $handler2 = $this->getHandler();

        $this->assertSame($handler1, $handler2);
    }

    /**
     * @throws Throwable
     */
    public function testFetchServerInfoThrowsWhenHttpClientNull(): void
    {
        $this->httpClient = null;

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('The http client is not injected');
        $this->fetchServerInfo();
    }

    /**
     * @throws Throwable
     */
    private function checkpoint(InstanceClient $client): string
    {
        return $client->checkpoint(
            $this->sk->getPublicKey(),
            'https://peer.test',
            Wire::EMPTY,
            Directory::LOG,
            Wire::EMPTY
        );
    }

    /**
     * @throws Throwable
     */
    public function testFetchServerInfoThrowsWhenActorMissing(): void
    {
        $infoResponse = TestHelper::createSignedJsonResponse(
            $this->http,
            ['current-time' => (string) time()],
            'fedi-e2ee:v1/api/info'
        );
        $client = new InstanceClient($this->url, $this->pk, sk: $this->sk);
        $client->setHttpClient($this->createMockClient([$infoResponse]));
        $checkpoint = $this->checkpoint($client);

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Missing or invalid actor');
        $client->publish($checkpoint, $this->http);
    }

    /**
     * @throws Throwable
     */
    public function testFetchServerInfoThrowsWhenPublicKeyIdMissing(): void
    {
        $response = TestHelper::createSignedJsonResponse(
            $this->http,
            [
                'current-time' => (string) time(),
                'hpke-ciphersuite' => ServerHPKE::SUITE,
                'hpke-public-key' => Base64UrlSafe::encodeUnpadded($this->recipient->encapsKey->bytes),
            ],
            'fedi-e2ee:v1/api/server-public-key'
        );
        $this->httpClient = $this->createMockClient([$response]);

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Missing or invalid hpke-key-id');
        $this->fetchServerInfo();
    }

    /**
     * @throws Throwable
     */
    public function testFetchServerInfoThrowsWhenPublicKeyMismatch(): void
    {
        $this->pk = SecretKey::generate('ed25519')->getPublicKey();
        $this->httpClient = $this->createMockClient([$this->advertisement()]);

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Invalid HTTP Signature from server');
        $this->fetchServerInfo();
    }

    /**
     * @throws Throwable
     */
    public function testFetchServerInfoThrowsWhenHpkeKeyMissing(): void
    {
        // HPKE response missing hpke-public-key
        $hpkeResponse = TestHelper::createSignedJsonResponse(
            $this->http,
            [
                'current-time' => (string) time(),
                'hpke-ciphersuite' => ServerHPKE::SUITE,
                'hpke-key-id' => $this->recipient->keyId,
            ],
            'fedi-e2ee:v1/api/server-public-key'
        );

        $this->httpClient = $this->createMockClient([
            $hpkeResponse,
        ]);

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Missing or invalid hpke-public-key');
        $this->fetchServerInfo();
    }

    /**
     * @throws Throwable
     */
    public function testFetchServerInfoThrowsWhenCiphersuiteNotString(): void
    {
        $hpkePk = $this->recipient->encapsKey->bytes;

        // Ciphersuite as array instead of string
        $hpkeResponse = TestHelper::createSignedJsonResponse(
            $this->http,
            [
                'current-time' => (string) time(),
                'hpke-key-id' => $this->recipient->keyId,
                'hpke-public-key' => Base64UrlSafe::encodeUnpadded($hpkePk),
                'hpke-ciphersuite' => ['not', 'a', 'string'],
            ],
            'fedi-e2ee:v1/api/server-public-key'
        );

        $this->httpClient = $this->createMockClient([
            $hpkeResponse,
        ]);

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Missing or invalid hpke-ciphersuite');
        $this->fetchServerInfo();
    }

    /**
     * @throws Throwable
     */
    public function testFetchServerInfoRechecksPinnedKeyAndKeepsInbox(): void
    {
        $this->withServerActorInbox('https://pkd.test/inbox');
        $this->withServerHPKE($this->recipient);
        $this->httpClient = $this->createMockClient([$this->advertisement(), $this->advertisement()]);

        $this->assertSame($this->recipient->keyId, $this->fetchServerInfo()->keyId);
        $this->assertSame($this->recipient->keyId, $this->fetchServerInfo()->keyId);
        $this->assertCount(2, $this->requests);
        $this->assertSame('https://pkd.test/inbox', $this->serverActorInbox);
    }

    /**
     * @throws Throwable
     */
    public function testGetInternalHpkeThrowsOnTooFewParts(): void
    {
        $keyPair = sodium_crypto_box_keypair();
        $publicKey = sodium_crypto_box_publickey($keyPair);
        $pk = Base64UrlSafe::encodeUnpadded($publicKey);

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Unsupported HPKE suite');
        $this->getInternalHpke('X25519_sha256', $pk);
    }

    /**
     * @throws Throwable
     */
    public function testRevokeAuxDataUsesCanonicalIdentifier(): void
    {
        $this->withRecentMerkleRoot(Wire::EMPTY);
        $id = Wire::auxId('age-v1', Directory::AGE);
        $legacy = Base32::encodeUnpadded(Base64UrlSafe::decodeNoPadding($id));
        foreach ([$id, $legacy] as $input) {
            foreach ([null, Directory::AGE] as $data) {
                $bundle = $this->createRevokeAuxData(Directory::ALICE, 'age-v1', $data, $input);
                $this->assertSame($id, $bundle->getMessage()['aux-id']);
                $this->assertSame($data !== null, isset($bundle->getMessage()['aux-data']));
            }
        }

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Auxiliary identifier mismatch');
        $this->createRevokeAuxData(Directory::ALICE, 'age-v1', 'other', $legacy);
    }

    /**
     * @throws Throwable
     */
    private function acknowledgement(string $path): Response
    {
        $field = $path === 'burndown' ? 'status' : 'success';
        return TestHelper::createSignedJsonResponse(
            $this->http,
            [$field => true, 'time' => (string) time()],
            'fedi-e2ee:v1/api/' . $path
        );
    }

    /**
     * @throws Throwable
     */
    public function testPublishBundleSendsPlaintextForBurnDown(): void
    {
        $client = new InstanceClient($this->url, $this->pk, sk: $this->sk);
        $ack = $this->acknowledgement('burndown');
        $client->withRecentMerkleRoot(Wire::EMPTY)->setHttpClient($this->createMockClient([$ack]));
        $reset = $client->burnDown(Directory::BOB, Directory::ALICE);
        $response = $client->publish($reset, $this->http);

        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame((string) $ack->getBody(), $response->getBody()->getContents());
        $this->assertSame($reset, (string) $this->requests[0]['request']->getBody());
        $this->assertSame('fedi-e2ee:v1-plaintext-message', json_decode($reset, true)['!pkd-context']);
    }

    /**
     * @throws Throwable
     */
    public function testPublishBundleSendsPlaintextForCheckpoint(): void
    {
        $client = new InstanceClient($this->url, $this->pk, sk: $this->sk);
        $client->withServerActorInbox($this->url . '/inbox', $this->url . '/actor');
        $client->setHttpClient($this->createMockClient([new Response()]));
        $checkpoint = $this->checkpoint($client);
        $response = $client->publish($checkpoint, $this->http);

        $this->assertSame(200, $response->getStatusCode());
        $body = json_decode((string) $this->requests[0]['request']->getBody(), true);
        $this->assertSame($checkpoint, $body['object']['content']);
        $this->assertSame('fedi-e2ee:v1-plaintext-message', json_decode($checkpoint, true)['!pkd-context']);
    }

    /**
     * @throws Throwable
     */
    public function testPublishBundleEncryptsForAddKey(): void
    {
        $user = new EndUserClient($this->url, $this->pk, sk: $this->sk);
        $user->withRecentMerkleRoot(Wire::EMPTY)->setHttpClient($this->createMockClient([$this->advertisement()]));
        $wrapper = $user->addKey($this->sk->getPublicKey(), Directory::ALICE);
        $client = new InstanceClient($this->url, $this->pk);
        $client->withServerActorInbox($this->url . '/inbox', $this->url . '/actor');
        $client->setHttpClient($this->createMockClient([$this->advertisement(), new Response()]));
        $response = $client->publish($wrapper, $this->http);

        $this->assertSame(200, $response->getStatusCode());
        $body = json_decode((string) $this->requests[2]['request']->getBody(), true);
        $message = json_decode($body['object']['content'], true);
        $this->assertSame('AddKey', Bundle::fromJson($this->open($message['encrypted-message']))->getAction());
    }

    /**
     * @throws Throwable
     */
    public function testGetInternalHpkeWithCurve25519Alias(): void
    {
        $keyPair = sodium_crypto_box_keypair();
        $publicKey = sodium_crypto_box_publickey($keyPair);
        $pk = Base64UrlSafe::encodeUnpadded($publicKey);

        // Curve25519 is an alias for X25519
        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Unsupported HPKE suite');
        $this->getInternalHpke('Curve25519_sha256_ChaChaPoly', $pk);
    }

    /**
     * @throws Throwable
     */
    public function testPublishStringThrowsWhenHttpClientNull(): void
    {
        $this->httpClient = null;

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('The http client is not injected');
        $this->publishString($this->sk, '{"test":true}');
    }

    /**
     * @throws Throwable
     */
    public function testPublishStringThrowsWhenServerActorInboxNull(): void
    {
        $info = TestHelper::createSignedJsonResponse(
            $this->http,
            ['actor' => $this->url . '/actor', 'current-time' => (string) time()],
            'fedi-e2ee:v1/api/info'
        );
        $client = new InstanceClient($this->url, $this->pk, sk: $this->sk);
        $client->setHttpClient($this->createMockClient([$info, new Response(200, [], '{}')]));
        $checkpoint = $this->checkpoint($client);

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('JSON response did not contain inbox field');
        $client->publish($checkpoint, $this->http);
    }

    /**
     * @throws Throwable
     */
    public function testAuthenticatedClassicalOnlyAndWrongBindingNeverSend(): void
    {
        $classical = random_bytes(32);
        $advertisements = [
            $this->advertisement([
                'hpke-ciphersuite' => 'X25519, HKDF-SHA256, ChaCha20Poly1305',
                'hpke-public-key' => Base64UrlSafe::encodeUnpadded($classical),
                'hpke-key-id' => Base64UrlSafe::encodeUnpadded(
                    hash_hmac('sha256', HPKEAdapter::KEY_ID_DOMAIN, $classical, true)
                ),
            ]),
            $this->advertisement(['hpke-key-id' => Base64UrlSafe::encodeUnpadded(random_bytes(32))]),
            $this->advertisement(['hpke-public-key' => Base64UrlSafe::encodeUnpadded(random_bytes(32))]),
            $this->advertisement(['hpke-ciphersuite' => 123]),
            $this->advertisement()->withoutHeader('Signature'),
            $this->advertisement()->withStatus(302)->withHeader('Location', 'https://elsewhere.test/'),
        ];
        foreach ($advertisements as $response) {
            $this->requests = [];
            $client = new EndUserClient(Directory::LOG, $this->http->getPublicKey(), sk: $this->sk);
            $client->withRecentMerkleRoot(Wire::EMPTY);
            $client->setHttpClient($this->createMockClient([$response, $this->advertisement()]));
            try {
                $client->fireproof(Directory::ALICE);
                $this->fail('Unsafe recipient accepted');
            } catch (ClientException) {
                $this->assertCount(1, $this->requests);
                $request = $this->requests[0]['request'];
                $this->assertSame('GET', $request->getMethod());
                $this->assertSame(Directory::LOG . '/api/server-public-key', (string) $request->getUri());
            }
        }
    }

    /**
     * @throws Throwable
     */
    public function testMandatorySuiteWrapperAndSignedActivityPubPublication(): void
    {
        $head = TestHelper::createSignedJsonResponse($this->http, [
            'tree-size' => '0', 'merkle-root' => Wire::EMPTY, 'created' => '0', 'current-time' => (string) time(),
        ], 'fedi-e2ee:v1/api/history');
        $client = new EndUserClient(Directory::LOG, $this->http->getPublicKey(), sk: $this->sk);
        $client->setHttpClient($this->createMockClient([$head, $this->advertisement()]));
        $json = $client->addKey($this->sk->getPublicKey(), Directory::ALICE);
        $outer = json_decode($json, true, flags: JSON_THROW_ON_ERROR);
        $this->assertSame('fedi-e2ee:v1-encrypted-message', $outer['!pkd-context']);
        $this->assertSame(Directory::ALICE, $outer['actor']);
        $this->assertSame(ServerHPKE::SUITE, $outer['hpke-ciphersuite']);
        $this->assertSame($this->recipient->keyId, $outer['hpke-key-id']);
        $bundle = Bundle::fromJson($this->open($outer['encrypted-message']));
        $this->assertSame(Wire::FIRST, $bundle->getRecentMerkleRoot());
        $this->assertTrue($bundle->toSignedMessage()->verify($this->sk->getPublicKey()));

        $relay = new InstanceClient(Directory::LOG, $this->http->getPublicKey());
        $relay->withServerActorInbox(Directory::LOG . '/inbox', Directory::LOG . '/actor')
            ->setHttpClient($this->createMockClient([$this->advertisement(), new Response(202)]));
        $relay->publish($json, $this->http);
        $post = $this->requests[3]['request'];
        $this->assertTrue((new HttpSignature())->verifyBody($this->http->getPublicKey(), $post, ['@path', '@method']));
        $this->assertSame($json, json_decode((string) $post->getBody(), true)['object']['content']);
    }

    /**
     * @throws Throwable
     */
    public function testSignedDirectoryHandleAndInboxStayOnOrigin(): void
    {
        $client = new EndUserClient(Directory::LOG, $this->http->getPublicKey(), sk: $this->sk);
        $client->withRecentMerkleRoot(Wire::EMPTY)->setHttpClient($this->createMockClient([$this->advertisement()]));
        $json = $client->fireproof(Directory::ALICE);
        $relay = new InstanceClient(Directory::LOG, $this->http->getPublicKey());
        $info = TestHelper::createSignedJsonResponse($this->http, [
            'actor' => 'directory@pkd.test', 'current-time' => (string) time(),
        ], 'fedi-e2ee:v1/api/info');
        $actor = Directory::LOG . '/actor';
        $finger = new Response(200, [], json_encode(['links' => [[
            'rel' => 'self', 'type' => 'application/activity+json', 'href' => $actor,
        ]]]));
        $inbox = Directory::LOG . '/inbox';
        $relay->setHttpClient($this->createMockClient([
            $this->advertisement(),
            $info,
            $finger,
            new Response(200, [], json_encode(['inbox' => $inbox])),
            new Response(202)
        ]));
        $relay->publish($json, $this->http);
        $post = end($this->requests)['request'];
        $this->assertSame($inbox, (string) $post->getUri());
        $this->assertSame([$actor], json_decode((string) $post->getBody(), true)['to']);

        $this->requests = [];
        $relay->setHttpClient($this->createMockClient([
            $this->advertisement(),
            new Response(200, [], json_encode(['inbox' => 'https://other.test/inbox']))
        ]));
        try {
            $relay->publish($json, $this->http);
            $this->fail('Cross-origin inbox accepted');
        } catch (ClientException $e) {
            $this->assertStringContainsString('publication target', $e->getMessage());
            $this->assertSame(['GET', 'GET'], array_map(fn ($r) => $r['request']->getMethod(), $this->requests));
        }
    }

    /**
     * @throws Throwable
     */
    public function testClassicalAdvertisementStopsRelayBeforePost(): void
    {
        $client = new EndUserClient(Directory::LOG, $this->http->getPublicKey(), sk: $this->sk);
        $client->withRecentMerkleRoot(Wire::EMPTY)->setHttpClient($this->createMockClient([$this->advertisement()]));
        $json = $client->moveIdentity(Directory::BOB, Directory::ALICE);
        $this->assertSame(Directory::BOB, json_decode($json, true)['actor']);
        $relay = new InstanceClient(Directory::LOG, $this->http->getPublicKey());
        $relay->setHttpClient($this->createMockClient([
            $this->advertisement(['hpke-ciphersuite' => 'Curve25519_SHA256_ChachaPoly']),
        ]));
        try {
            $relay->publish($json, $this->http);
            $this->fail('Unexpected publication');
        } catch (ClientException $e) {
            $this->assertStringContainsString('Unsupported HPKE', $e->getMessage());
            $this->assertSame(['GET', 'GET'], array_map(fn ($r) => $r['request']->getMethod(), $this->requests));
        }
    }

    /**
     * @throws Throwable
     */
    public function testOperatorRequestsUseDedicatedRoutesAndSignatures(): void
    {
        $instance = new InstanceClient(Directory::LOG, $this->http->getPublicKey(), sk: $this->sk);
        $instance->withRecentMerkleRoot(Wire::EMPTY)->setHttpClient($this->createMockClient([
            $this->acknowledgement('burndown'),
            $this->advertisement(),
            $this->acknowledgement('totp/enroll'),
            $this->advertisement(),
            $this->acknowledgement('totp/rotate'),
            $this->acknowledgement('totp/disenroll')
        ]));
        $reset = $instance->burnDown(Directory::BOB, Directory::ALICE, '12345678');
        $instance->publish($reset, $this->http);
        $this->assertSame('/api/burndown', $this->requests[0]['request']->getUri()->getPath());
        $id = Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $secret = random_bytes(32);
        foreach (['Enroll', 'Rotate', 'Disenroll'] as $action) {
            $json = $instance->totp(
                'TOTP-' . $action,
                Directory::ALICE,
                $id,
                '12345678',
                $secret,
                '87654321',
                '01234567'
            );
            $this->assertTrue(ProtocolPayload::verifyTotp($json, $this->sk->getPublicKey()));
            $payload = json_decode($json, true);
            if ($action !== 'Disenroll') {
                $encrypted = $payload['enrollment']['totp-secret'] ?? $payload['rotation']['new-totp-secret'];
                $this->assertSame($secret, $this->open($encrypted));
            }
            $instance->publish($json, $this->http);
            $post = end($this->requests)['request'];
            $this->assertSame('/api/totp/' . strtolower($action), $post->getUri()->getPath());
            $this->assertTrue((new HttpSignature())->verifyBody($this->http->getPublicKey(), $post));
        }
    }

    /**
     * @throws Throwable
     */
    public function testOperatorRequestsRejectInvalidAcknowledgements(): void
    {
        $client = new InstanceClient($this->url, $this->pk, sk: $this->sk);
        $client->withRecentMerkleRoot(Wire::EMPTY)->setHttpClient($this->createMockClient([
            $this->advertisement(),
            $this->advertisement()
        ]));
        $requests = ['burndown' => $client->burnDown(Directory::BOB, Directory::ALICE)];
        $id = Base64UrlSafe::encodeUnpadded(random_bytes(32));
        foreach (['Enroll', 'Rotate', 'Disenroll'] as $action) {
            $requests['totp/' . strtolower($action)] = $client->totp(
                'TOTP-' . $action,
                Directory::ALICE,
                $id,
                '12345678',
                random_bytes(32),
                '87654321',
                '01234567'
            );
        }

        $headers = ['Content-Type' => 'application/json'];
        $wrongKey = SecretKey::generate('ed25519');
        $client->withHttpSignatures(['sig1' => $this->pk], maxAge: 60, skew: 10);
        foreach ($requests as $path => $request) {
            $valid = $this->acknowledgement($path);
            $body = (string) $valid->getBody();
            $context = 'fedi-e2ee:v1/api/' . $path;
            $field = $path === 'burndown' ? 'status' : 'success';
            $time = (string) time();
            $bad = [
                'unsigned' => new Response(200, $headers, $body),
                'wrong key' => TestHelper::createSignedResponse($wrongKey, 200, $headers, $body),
                'changed body' => $valid->withBody(Utils::streamFor($body . ' ')),
                'changed status' => $valid->withStatus(202),
                'unexpected status' => TestHelper::createSignedResponse($this->http, 202, $headers, $body),
                'malformed' => TestHelper::createSignedResponse($this->http, 200, $headers, '{'),
                'oversized' => TestHelper::createSignedResponse(
                    $this->http,
                    200,
                    $headers,
                    $body . str_repeat(' ', 16777216)
                ),
                'wrong context' => TestHelper::createSignedJsonResponse(
                    $this->http,
                    [$field => true, 'time' => $time],
                    $context . '/other'
                ),
            ];
            foreach ([
                'stale' => [$field => true, 'time' => (string) (time() - 120)],
                'future' => [$field => true, 'time' => (string) (time() + 25)],
                'invalid time' => [$field => true, 'time' => 123],
                'failure' => [$field => false, 'time' => $time],
                'invalid result' => [$field => 'true', 'time' => $time],
                'missing result' => ['time' => $time],
            ] as $reason => $data) {
                $bad[$reason] = TestHelper::createSignedJsonResponse($this->http, $data, $context);
            }
            foreach ($bad as $reason => $response) {
                $client->setHttpClient($this->createMockClient([$response]));
                try {
                    $client->publish($request, $this->http);
                    $this->fail("Accepted $reason acknowledgement for $path");
                } catch (ClientException $e) {
                    $this->assertNotEmpty($e->getMessage());
                }
            }
        }

        $client->withHttpSignatures(['sig1' => $this->pk, 'sig2' => $wrongKey->getPublicKey()]);
        $client->setHttpClient($this->createMockClient([$this->acknowledgement('burndown')]));
        $this->expectException(ClientException::class);
        $client->publish($requests['burndown'], $this->http);
    }

    /**
     * @throws Throwable
     */
    public function testDirectRevocationDoesNotRequireAnActorOrSecret(): void
    {
        $client = new EndUserClient(Directory::LOG, $this->http->getPublicKey());
        $token = (new Revocation())->revokeThirdParty($this->sk);
        $response = TestHelper::createSignedJsonResponse(
            $this->http,
            [
                'time' => (string) time(),
                'revocation-token-hash' => Base64UrlSafe::encodeUnpadded(hash('sha256', $token, true)),
            ],
            'fedi-e2ee:v1/api/revoke'
        );
        $client->setHttpClient($this->createMockClient([$response]));
        $this->assertSame(200, $client->submitRevocation($token)->getStatusCode());
        $post = $this->requests[0]['request'];
        $this->assertSame('/api/revoke', $post->getUri()->getPath());
        $body = json_decode((string) $post->getBody(), true);
        $this->assertSame($token, $body['revocation-token']);
        $this->assertSame('fedi-e2ee:v1/api/revoke', $body['!pkd-context']);
        $this->assertArrayNotHasKey('actor', $body);
        $this->assertFalse($post->hasHeader('Signature'));
    }

    /**
     * @throws Throwable
     */
    public function testDirectRevocationRejectsUnboundAcknowledgements(): void
    {
        $client = new EndUserClient(Directory::LOG, $this->pk);
        $revocation = new Revocation();
        $first = $revocation->revokeThirdParty($this->sk);
        $second = $revocation->revokeThirdParty(SecretKey::generate());
        $context = 'fedi-e2ee:v1/api/revoke';
        $time = ['time' => (string) time()];
        $receipt = TestHelper::createSignedJsonResponse($this->http, $time + [
            'revocation-token-hash' => Base64UrlSafe::encodeUnpadded(hash('sha256', $first, true)),
        ], $context);
        $unbound = TestHelper::createSignedJsonResponse($this->http, $time, $context);
        $client->setHttpClient($this->createMockClient([$receipt, $receipt, $unbound]));
        $this->assertSame(200, $client->submitRevocation($first)->getStatusCode());

        try {
            $client->submitRevocation($second);
            $this->fail('Accepted a revocation acknowledgement for a different token');
        } catch (ClientException $e) {
            $this->assertSame('Revocation token hash mismatch', $e->getMessage());
        }

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Missing or invalid revocation-token-hash');
        $client->submitRevocation($second);
    }
}
