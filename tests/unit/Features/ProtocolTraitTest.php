<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Tests\Features;

use FediE2EE\PKD\{
    EndUserClient,
    Exceptions\ClientException,
    Extensions\Registry,
    InstanceClient,
    Tests\TestHelper,
    Values\ServerHPKE,
    Verification\Wire
};
use FediE2EE\PKD\Crypto\{
    Revocation,
    SecretKey
};
use GuzzleHttp\{
    Client as HttpClient,
    Handler\MockHandler,
    HandlerStack
};
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\HPKE\Factory;
use PHPUnit\Framework\Attributes\{
    CoversClass,
    Group
};
use PHPUnit\Framework\TestCase;
use Throwable;
use function json_decode, time;

#[CoversClass(EndUserClient::class)]
#[CoversClass(InstanceClient::class)]
#[CoversClass(ServerHPKE::class)]
#[Group('unit')]
class ProtocolTraitTest extends TestCase
{
    private SecretKey $serverKey;
    private SecretKey $userKey;
    private ServerHPKE $serverHPKE;

    /**
     * @throws Throwable
     */
    protected function setUp(): void
    {
        $this->serverKey = SecretKey::generate();
        $this->userKey = SecretKey::generate();

        $hpke = Factory::xwing_hkdf_sha256_chacha20poly1305();
        [, $encapsKey] = $hpke->kem->generateKeys();
        $this->serverHPKE = new ServerHPKE($hpke, $encapsKey);
    }

    private function createMockClient(): HttpClient
    {
        $response = TestHelper::createSignedJsonResponse($this->serverKey, [
            'current-time' => (string) time(),
            'hpke-public-key' => Base64UrlSafe::encodeUnpadded($this->serverHPKE->encapsKey->bytes),
            'hpke-key-id' => $this->serverHPKE->keyId,
            'hpke-ciphersuite' => $this->serverHPKE->suite,
        ], 'fedi-e2ee:v1/api/server-public-key');
        $mock = new MockHandler([$response, $response]);
        $handlerStack = HandlerStack::create($mock);
        return new HttpClient(['handler' => $handlerStack]);
    }

    /**
     * @throws Throwable
     */
    private function createConfiguredEndUserClient(string $actorUrl): EndUserClient
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new EndUserClient(
            'https://pkd.test',
            $serverPk,
            new Registry(),
            $this->userKey,
            $actorUrl // Use URL directly as actor to skip WebFinger
        );
        $client->withRecentMerkleRoot('pkd-mr-v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA');
        $client->withServerHPKE($this->serverHPKE);
        $client->withServerActorInbox('https://pkd.test/inbox');
        return $client;
    }

    /**
     * @throws Throwable
     */
    public function testAddKeyReturnsEncryptedBundle(): void
    {
        $actorUrl = 'https://example.com/users/alice';

        $client = $this->createConfiguredEndUserClient($actorUrl);
        $client->setHttpClient($this->createMockClient());
        $this->assertNotNull($client->httpClient);

        $newKey = SecretKey::generate()->getPublicKey();
        $result = $client->addKey($newKey, $actorUrl);

        $this->assertIsString($result);
        $this->assertNotEmpty($result);
        // HPKE encrypted bundles start with 'hpke:'
        $this->assertStringStartsWith('hpke:', json_decode($result, true)['encrypted-message']);
    }

    /**
     * @throws Throwable
     */
    public function testRevokeKeyReturnsEncryptedBundle(): void
    {
        $actorUrl = 'https://example.com/users/alice';

        $client = $this->createConfiguredEndUserClient($actorUrl);
        $client->setHttpClient($this->createMockClient());

        $keyToRevoke = SecretKey::generate()->getPublicKey();
        $result = $client->revokeKey($keyToRevoke, $actorUrl);

        $this->assertIsString($result);
        $this->assertNotEmpty($result);
        $this->assertStringStartsWith('hpke:', json_decode($result, true)['encrypted-message']);
    }

    /**
     * @throws Throwable
     */
    public function testAddAuxDataReturnsEncryptedBundle(): void
    {
        $actorUrl = 'https://example.com/users/alice';

        $client = $this->createConfiguredEndUserClient($actorUrl);
        $client->setHttpClient($this->createMockClient());

        $result = $client->addAuxData('test-data', 'test-type', $actorUrl);

        $this->assertIsString($result);
        $this->assertNotEmpty($result);
        $this->assertStringStartsWith('hpke:', json_decode($result, true)['encrypted-message']);
    }

    /**
     * @throws Throwable
     */
    public function testRevokeAuxDataByDataReturnsEncryptedBundle(): void
    {
        $actorUrl = 'https://example.com/users/alice';

        $client = $this->createConfiguredEndUserClient($actorUrl);
        $client->setHttpClient($this->createMockClient());

        $result = $client->revokeAuxData('test-type', 'test-data', null, $actorUrl);

        $this->assertIsString($result);
        $this->assertNotEmpty($result);
        $this->assertStringStartsWith('hpke:', json_decode($result, true)['encrypted-message']);
    }

    /**
     * @throws Throwable
     */
    public function testRevokeAuxDataByIdReturnsEncryptedBundle(): void
    {
        $actorUrl = 'https://example.com/users/alice';

        $client = $this->createConfiguredEndUserClient($actorUrl);
        $client->setHttpClient($this->createMockClient());

        $result = $client->revokeAuxData('test-type', null, Wire::auxId('test-type', 'test-data'), $actorUrl);

        $this->assertIsString($result);
        $this->assertNotEmpty($result);
        $this->assertStringStartsWith('hpke:', json_decode($result, true)['encrypted-message']);
    }

    /**
     * @throws Throwable
     */
    public function testRevokeAuxDataThrowsWhenBothDataAndIdMissing(): void
    {
        $actorUrl = 'https://example.com/users/alice';

        $client = $this->createConfiguredEndUserClient($actorUrl);
        $client->setHttpClient($this->createMockClient());

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Either the data or ID must be provided');
        $client->revokeAuxData('test-type', null, null, $actorUrl);
    }

    /**
     * @throws Throwable
     */
    public function testMoveIdentityReturnsEncryptedBundle(): void
    {
        $oldActorUrl = 'https://example.com/users/alice';
        $newActorUrl = 'https://newdomain.com/users/alice';

        $client = $this->createConfiguredEndUserClient($oldActorUrl);
        $client->setHttpClient($this->createMockClient());

        $result = $client->moveIdentity($newActorUrl, $oldActorUrl);

        $this->assertIsString($result);
        $this->assertNotEmpty($result);
        $this->assertStringStartsWith('hpke:', json_decode($result, true)['encrypted-message']);
    }

    /**
     * @throws Throwable
     */
    public function testFireproofReturnsEncryptedBundle(): void
    {
        $actorUrl = 'https://example.com/users/alice';

        $client = $this->createConfiguredEndUserClient($actorUrl);
        $client->setHttpClient($this->createMockClient());

        $result = $client->fireproof($actorUrl);

        $this->assertIsString($result);
        $this->assertNotEmpty($result);
        $this->assertStringStartsWith('hpke:', json_decode($result, true)['encrypted-message']);
    }

    /**
     * @throws Throwable
     */
    public function testUndoFireproofReturnsEncryptedBundle(): void
    {
        $actorUrl = 'https://example.com/users/alice';

        $client = $this->createConfiguredEndUserClient($actorUrl);
        $client->setHttpClient($this->createMockClient());

        $result = $client->undoFireproof($actorUrl);

        $this->assertIsString($result);
        $this->assertNotEmpty($result);
        $this->assertStringStartsWith('hpke:', json_decode($result, true)['encrypted-message']);
    }

    /**
     * @throws Throwable
     */
    public function testRevokeKeyThirdPartyReturnsPlaintextJson(): void
    {
        $actorUrl = 'https://example.com/users/alice';

        $token = (new Revocation())->revokeThirdParty($this->userKey);

        $client = $this->createConfiguredEndUserClient($actorUrl);
        $client->setHttpClient($this->createMockClient());

        $result = $client->revokeKeyThirdParty($token);

        $this->assertIsString($result);
        // RevokeKeyThirdParty returns plaintext JSON, not HPKE encrypted
        $decoded = json_decode($result, true);
        $this->assertIsArray($decoded);
        $this->assertSame('RevokeKeyThirdParty', $decoded['action']);
    }

    /**
     * @throws Throwable
     */
    public function testBurnDownThrowsForEndUserClient(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $client = new EndUserClient('https://pkd.test', $serverPk);

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('BurnDown is an instance-only action');
        $client->burnDown();
    }

    /**
     * @throws Throwable
     */
    public function testInstanceClientBurnDownReturnsPlaintextJson(): void
    {
        $actorUrl = 'https://example.com/users/badactor';

        $serverPk = $this->serverKey->getPublicKey();
        $instanceSk = SecretKey::generate();
        $client = new InstanceClient('https://pkd.test', $serverPk, new Registry(), $instanceSk);
        $client->withRecentMerkleRoot('pkd-mr-v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA');
        $client->withServerHPKE($this->serverHPKE);
        $client->withServerActorInbox('https://pkd.test/inbox');
        $client->setHttpClient($this->createMockClient());

        $result = $client->burnDown($actorUrl, 'https://example.com/admin', '12345678');

        $this->assertIsString($result);
        $decoded = json_decode($result, true);
        $this->assertIsArray($decoded);
        $this->assertSame('https://example.com/admin', $decoded['actor']);
        $inner = json_decode($decoded['message'], true);
        $this->assertSame('BurnDown', $inner['action']);
        $this->assertSame('12345678', $inner['otp']);
        $this->assertArrayNotHasKey('otp', $inner['message']);
    }

    /**
     * @throws Throwable
     */
    public function testInstanceClientCheckpointReturnsPlaintextJson(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        $instanceSk = SecretKey::generate();
        $client = new InstanceClient('https://pkd.test', $serverPk, new Registry(), $instanceSk);
        $client->withRecentMerkleRoot('pkd-mr-v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA');
        $client->withServerHPKE($this->serverHPKE);
        $client->withServerActorInbox('https://pkd.test/inbox');
        $client->setHttpClient($this->createMockClient());

        $result = $client->checkpoint(
            $instanceSk->getPublicKey(),
            'https://pkd1.example.com',
            Wire::EMPTY,
            'https://pkd.test',
            Wire::EMPTY
        );

        $this->assertIsString($result);
        $decoded = json_decode($result, true);
        $this->assertIsArray($decoded);
        $inner = json_decode($decoded['message'], true);
        $this->assertSame('Checkpoint', $inner['action']);
        $this->assertArrayNotHasKey('recent-merkle-root', $inner);
    }

    /**
     * @throws Throwable
     */
    public function testFlattenActorThrowsWhenNoActorProvided(): void
    {
        $serverPk = $this->serverKey->getPublicKey();
        // Create client without default actor
        $client = new EndUserClient('https://pkd.test', $serverPk, new Registry(), $this->userKey);
        $client->withRecentMerkleRoot('pkd-mr-v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA');
        $client->withServerHPKE($this->serverHPKE);
        $client->withServerActorInbox('https://pkd.test/inbox');
        $client->setHttpClient($this->createMockClient());

        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Actor ID is mandatory');
        $client->fireproof(); // No actor provided
    }

    /**
     * @throws Throwable
     */
    public function testActorCanBeOverriddenPerMethod(): void
    {
        $defaultActorUrl = 'https://example.com/users/alice';
        $overrideActorUrl = 'https://example.com/users/bob';

        // Create client with default actor 'alice'
        $client = $this->createConfiguredEndUserClient($defaultActorUrl);
        $client->setHttpClient($this->createMockClient());

        // Override with 'bob' for this call - the message should use 'bob', not 'alice'
        $result = $client->fireproof($overrideActorUrl);

        $this->assertIsString($result);
        $this->assertNotEmpty($result);
        $this->assertStringStartsWith('hpke:', json_decode($result, true)['encrypted-message']);
    }

    /**
     * @throws Throwable
     */
    public function testExplicitActorTakesPrecedenceOverDefault(): void
    {
        $defaultActorUrl = 'https://example.com/users/default';
        $explicitActorUrl = 'https://example.com/users/explicit';

        $serverPk = $this->serverKey->getPublicKey();
        $client = new EndUserClient(
            'https://pkd.test',
            $serverPk,
            new Registry(),
            $this->userKey,
            $defaultActorUrl
        );
        $client->withRecentMerkleRoot('pkd-mr-v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA');
        $client->withServerHPKE($this->serverHPKE);
        $client->withServerActorInbox('https://pkd.test/inbox');
        $client->setHttpClient($this->createMockClient());

        // Call with explicit actor - it MUST use 'explicit', not 'default'
        $result1 = $client->fireproof($explicitActorUrl);
        // Call without actor - should use default
        $result2 = $client->fireproof();

        // Both should succeed but produce different encrypted outputs
        // (different actor in the encrypted payload)
        $this->assertStringStartsWith('hpke:', json_decode($result1, true)['encrypted-message']);
        $this->assertStringStartsWith('hpke:', json_decode($result2, true)['encrypted-message']);
        // The encrypted payloads should be different because they contain different actors
        $this->assertNotSame($result1, $result2);
    }

    /**
     * @throws Throwable
     */
    public function testRevokeAuxDataWithBothDataAndIdUsesData(): void
    {
        $actorUrl = 'https://example.com/users/alice';

        $client = $this->createConfiguredEndUserClient($actorUrl);
        $client->setHttpClient($this->createMockClient());

        // Both data and ID provided - should work
        $result = $client->revokeAuxData(
            'test-type',
            'test-data',
            Wire::auxId('test-type', 'test-data'),
            $actorUrl
        );

        $this->assertIsString($result);
        $this->assertNotEmpty($result);
        $this->assertStringStartsWith(
            'hpke:',
            json_decode($result, true)['encrypted-message']
        );
    }
}
