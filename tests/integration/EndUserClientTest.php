<?php
declare(strict_types=1);
namespace FediE2EE\PKD\IntegrationTests;

use FediE2EE\PKD\{
    EndUserClient,
    InstanceClient,
    Values\AuxData
};
use FediE2EE\PKD\Crypto\{
    Revocation,
    SecretKey
};
use FediE2EE\PKD\Exceptions\{
    ClientException,
    UnknownState
};
use FediE2EE\PKD\Extensions\{
    ExtensionInterface,
    Registry
};
use FediE2EE\PKD\Tests\{
    Directory,
    TestHelper
};
use FediE2EE\PKD\Verification\{
    Head,
    Policy,
    Wire
};
use GuzzleHttp\{
    Client as HttpClient,
    Handler\MockHandler,
    HandlerStack,
    Psr7\Response
};
use ParagonIE\ConstantTime\Base32;
use PHPUnit\Framework\Attributes\{
    CoversClass,
    Group
};
use PHPUnit\Framework\TestCase;
use Throwable;
use function fclose, fsockopen, json_decode, json_encode;

#[CoversClass(EndUserClient::class)]
#[CoversClass(AuxData::class)]
#[Group('integration')]
class EndUserClientTest extends TestCase
{
    private const int MINI_FEDI_PORT = 65233;
    private const int PKD_SERVER_PORT = 65234;
    private const array PKD_SERVER_OPTIONS = [
        'headers' => ['Host' => 'localhost']
    ];

    private function isServerRunning(int $port): bool
    {
        $fp = @fsockopen('127.0.0.1', $port, $errno, $errstr, 1);
        if ($fp) {
            fclose($fp);
            return true;
        }
        return false;
    }

    private function getMiniFediUrl(): string
    {
        return 'http://127.0.0.1:' . self::MINI_FEDI_PORT;
    }

    private function getPkdServerUrl(): string
    {
        return 'http://127.0.0.1:' . self::PKD_SERVER_PORT;
    }

    private function createMockClient(array $responses): HttpClient
    {
        $mock = new MockHandler($responses);
        $handlerStack = HandlerStack::create($mock);
        return new HttpClient(['handler' => $handlerStack]);
    }

    /**
     * @throws Throwable
     */
    public function testClientCanBeConstructed(): void
    {
        $sk = SecretKey::generate();
        $pk = $sk->getPublicKey();
        $client = new EndUserClient('https://pkd.example.com', $pk);

        $this->assertInstanceOf(EndUserClient::class, $client);
    }

    /**
     * @throws Throwable
     */
    public function testFetchPublicKeysWithMockedResponses(): void
    {
        $serverKey = SecretKey::generate();
        $serverPk = $serverKey->getPublicKey();
        $actorKey = SecretKey::generate();
        $actorPk = $actorKey->getPublicKey();

        $hostname = '127.0.0.1:' . self::MINI_FEDI_PORT;
        $actor = 'testuser';
        $canonical = 'https://' . $hostname . '/users/' . $actor;

        $webFingerResponse = TestHelper::createWebFingerResponse($actor, $hostname, $canonical);

        $keysResponse = TestHelper::createPublicKeysResponse(
            $serverKey,
            $canonical,
            [['public-key' => $actorPk->toString(), 'key-id' => 'key-001', 'trusted' => true]]
        );

        $client = new EndUserClient('https://pkd.test', $serverPk);
        $client->setHttpClient($this->createMockClient([$webFingerResponse, $keysResponse]));

        $keys = $client->fetchUnverifiedPublicKeys($actor . '@' . $hostname);

        $this->assertCount(1, $keys);
        $this->assertSame($actorPk->toString(), $keys[0]->toString());
    }

    /**
     * @throws Throwable
     */
    public function testFetchPublicKeysThrowsOnActorNotFound(): void
    {
        $serverKey = SecretKey::generate();
        $serverPk = $serverKey->getPublicKey();

        $hostname = '127.0.0.1:' . self::MINI_FEDI_PORT;
        $actor = 'nonexistent';
        $canonical = 'https://' . $hostname . '/users/' . $actor;

        $webFingerResponse = TestHelper::createWebFingerResponse($actor, $hostname, $canonical);

        $notFoundResponse = new Response(404, [
            'Content-Type' => 'application/json'
        ], json_encode(['error' => 'Actor not found']));

        $client = new EndUserClient('https://pkd.test', $serverPk);
        $client->setHttpClient($this->createMockClient([$webFingerResponse, $notFoundResponse]));

        $this->expectException(Throwable::class);
        $client->fetchUnverifiedPublicKeys($actor . '@' . $hostname);
    }

    /**
     * @throws Throwable
     */
    public function testFetchAuxDataWithMockedResponses(): void
    {
        $serverKey = SecretKey::generate();
        $serverPk = $serverKey->getPublicKey();

        $hostname = '127.0.0.1:' . self::MINI_FEDI_PORT;
        $actor = 'testuser';
        $canonical = 'https://' . $hostname . '/users/' . $actor;

        $webFingerResponse = TestHelper::createWebFingerResponse($actor, $hostname, $canonical);

        $auxInfoResponse = TestHelper::createAuxInfoResponse(
            $serverKey,
            $canonical,
            [['aux-id' => 'aux-001', 'aux-type' => 'test-type']]
        );

        $auxDataResponse = TestHelper::createAuxDataResponse(
            $serverKey,
            $canonical,
            'aux-001',
            'test-type',
            'test-data-value'
        );

        $testExtension = new class() implements ExtensionInterface {
            public function getAuxDataType(): string
            {
                return 'test-type';
            }
            public function getRejectionReason(): string
            {
                return 'Invalid test data';
            }
            public function isValid(string $auxData): bool
            {
                return true;
            }
        };

        $registry = new Registry();
        $registry->addAuxDataType($testExtension);

        $client = new EndUserClient('https://pkd.test', $serverPk, $registry);
        $client->setHttpClient($this->createMockClient([
            $webFingerResponse,
            $auxInfoResponse,
            $auxDataResponse
        ]));

        $auxData = $client->fetchUnverifiedAuxData($actor . '@' . $hostname, 'test-type');

        $this->assertCount(1, $auxData);
        $this->assertSame('test-data-value', $auxData[0]->data);
    }

    /**
     * @throws Throwable
     */
    public function testFetchAuxDataReturnsEmptyForNoMatches(): void
    {
        $serverKey = SecretKey::generate();
        $serverPk = $serverKey->getPublicKey();

        $hostname = '127.0.0.1:' . self::MINI_FEDI_PORT;
        $actor = 'testuser';
        $canonical = 'https://' . $hostname . '/users/' . $actor;

        $webFingerResponse = TestHelper::createWebFingerResponse($actor, $hostname, $canonical);

        // Aux info returns entries with different type than requested
        $auxInfoResponse = TestHelper::createAuxInfoResponse(
            $serverKey,
            $canonical,
            [['aux-id' => 'aux-001', 'aux-type' => 'other-type']]
        );

        $testExtension = new class() implements ExtensionInterface {
            public function getAuxDataType(): string
            {
                return 'test-type';
            }
            public function getRejectionReason(): string
            {
                return 'Invalid test data';
            }
            public function isValid(string $auxData): bool
            {
                return true;
            }
        };

        $registry = new Registry();
        $registry->addAuxDataType($testExtension);

        $client = new EndUserClient('https://pkd.test', $serverPk, $registry);
        $client->setHttpClient($this->createMockClient([$webFingerResponse, $auxInfoResponse]));

        $auxData = $client->fetchUnverifiedAuxData($actor . '@' . $hostname, 'test-type');

        $this->assertCount(0, $auxData);
    }

    /**
     * @throws Throwable
     */
    public function testVerifiedMovePreservesProvenanceAndAllowsReuseAcrossClients(): void
    {
        $directory = new Directory();
        $directory->add();
        $directory->append(
            'AddAuxData',
            [
                'actor' => Directory::ALICE,
                'aux-type' => 'age-v1',
                'aux-data' => Directory::AGE
            ]
        );
        $directory->append(
            'MoveIdentity',
            [
                'old-actor' => Directory::ALICE,
                'new-actor' => Directory::BOB
            ]
        );
        $keys = $directory->client(
            [
                $directory->keys([$directory->key(0)], Directory::BOB),
                $directory->witnesses(),
                $directory->page(0, 1),
                $directory->page(1),
            ],
            EndUserClient::class
        )->fetchPublicKeys(Directory::BOB);
        $this->assertSame(Directory::ALICE, $keys[0]->enrolledBy);
        $this->assertSame(Directory::BOB, $keys[0]->actor);
        $this->assertSame(3, $keys[0]->treeSize);
        $this->assertSame($directory->history[0]['merkle-root'], $keys[0]->recordRoot);

        $new = SecretKey::generate();
        $directory->add($new);
        $keys = $directory->client([
            $directory->keys([$directory->key(3)]),
            $directory->witnesses(),
            $directory->page(3)
        ], InstanceClient::class)->fetchPublicKeys(Directory::ALICE);
        $this->assertSame($new->getPublicKey()->getBytes(), $keys[0]->publicKey->getBytes());
        $items = $directory->client([
            $directory->auxiliary([$directory->aux(1)], Directory::BOB),
            $directory->witnesses()
        ])->fetchAuxData(Directory::BOB, 'age');
        $this->assertSame(Directory::AGE, $items[0]->auxData->data);
        $this->assertSame(Directory::BOB, $items[0]->auxData->actor);
        $this->assertSame(Directory::ALICE, $items[0]->enrolledBy);

        $serverId = Base32::encodeUnpadded(Wire::bytes($items[0]->auxData->id, 32));
        $detail = ['aux-id' => $serverId] + $directory->aux(1) + [
            'actor-id' => Directory::BOB,
            'aux-data' => Directory::AGE,
            'revoked' => null,
            'revoke-root' => null
        ];
        $item = $directory->client([$directory->signed('actor/get-aux', $detail), $directory->witnesses()])
            ->fetchAuxDataByID(Directory::BOB, $detail['aux-id']);
        $this->assertSame($items[0]->auxData->data, $item->auxData->data);
        $this->assertSame($serverId, $item->auxData->id);

        $client = $directory->client([
            $directory->auxiliary([['aux-type' => 'other'] + $directory->aux(1)], Directory::BOB),
            $directory->witnesses()
        ]);
        $this->expectException(ClientException::class);
        $client->fetchAuxData(Directory::BOB, 'age');
    }

    /**
     * @throws Throwable
     */
    public function testHistoricalInclusionDoesNotEstablishActivityOrCompleteness(): void
    {
        $directory = new Directory();
        $directory->add();
        $second = SecretKey::generate();
        $directory->add($second, signer: $directory->alice);
        try {
            $client = $directory->client([
                $directory->keys([$directory->key(0)]),
                $directory->witnesses(),
                $directory->page()
            ]);
            $client->fetchPublicKeys(Directory::ALICE);
            $this->fail('Omitted active key accepted');
        } catch (ClientException $e) {
            $this->assertStringContainsString('omitted', $e->getMessage());
            $this->assertNull($directory->store->load(Directory::LOG));
        }

        $directory->append('RevokeKey', [
            'actor' => Directory::ALICE,
            'public-key' => $second->getPublicKey()->toString()
        ]);
        $client = $directory->client([$directory->view(1), $directory->witnesses()]);
        $old = $client->fetchEnrollment($directory->history[1]['merkle-root']);
        $this->assertSame(1, $old->leafIndex);
        $this->assertSame($second->getPublicKey()->toString(), $old->value->toString());

        $client = $directory->client([
            $directory->keys([$directory->key(0)]),
            $directory->witnesses(),
            $directory->page()
        ]);
        $client->fetchPublicKeys(Directory::ALICE);

        $client = $directory->client([
            $directory->keys([$directory->key(0), $directory->key(1)]),
            $directory->witnesses()
        ]);
        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('active state');
        $client->fetchPublicKeys(Directory::ALICE);
    }

    /**
     * @throws Throwable
     */
    public function testHistoricalEnrollmentRejectsConflictingHeads(): void
    {
        $directory = new Directory();
        $directory->add();
        $other = new Directory();
        $other->http = $directory->http;
        $other->log = $directory->log;
        $other->witness = $directory->witness;
        $other->add();
        $root = $other->tree->getEncodedRoot();
        $pin = new Head(1, $directory->tree->getEncodedRoot());
        $policy = new Policy(
            Directory::LOG,
            [$directory->log->getPublicKey()],
            ['W' => $directory->witness->getPublicKey()],
            1,
            $directory->store,
            pinnedHead: $pin
        );
        $client = $directory->client([$directory->view(0), $directory->witnesses()], policy: $policy);
        $pinned = $client->fetchEnrollment($pin->root);
        $this->assertEquals($pin, $pinned->head);
        $this->assertNull($directory->store->load(Directory::LOG));
        try {
            $client = $directory->client([$other->view(0), $other->witnesses()], policy: $policy);
            $client->fetchEnrollment($root);
            $this->fail('Enrollment conflicts with the pin');
        } catch (ClientException $e) {
            $this->assertStringContainsString('conflicting head', $e->getMessage());
            $this->assertNull($directory->store->load(Directory::LOG));
        }

        $conflict = [$other->view(0), $other->witnesses()];
        $other->add(SecretKey::generate(), Directory::BOB);
        try {
            $client = $directory->client([$other->view(0), $other->witnesses(), $other->page()], policy: $policy);
            $client->fetchEnrollment($root);
            $this->fail('Later history excludes the pin');
        } catch (ClientException $e) {
            $this->assertStringContainsString('excludes the pinned head', $e->getMessage());
            $this->assertNull($directory->store->load(Directory::LOG));
        }

        $client = $directory->client([
            $directory->keys([$directory->key(0)]),
            $directory->witnesses(),
            $directory->page()
        ]);
        $client->fetchPublicKeys(Directory::ALICE);
        $saved = $directory->store->load(Directory::LOG);
        try {
            $directory->client($conflict)->fetchEnrollment($root);
            $this->fail('Enrollment conflicts with saved history');
        } catch (ClientException $e) {
            $this->assertStringContainsString('conflicting head', $e->getMessage());
            $this->assertSame($saved, $directory->store->load(Directory::LOG));
        }

        $directory->add(SecretKey::generate(), Directory::BOB);
        $client = $directory->client([
            $directory->keys([$directory->key(0)]),
            $directory->witnesses(),
            $directory->page(1)
        ]);
        $client->fetchPublicKeys(Directory::ALICE);
        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('conflicts with saved history');
        $directory->client($conflict)->fetchEnrollment($root);
    }

    /**
     * @throws Throwable
     */
    public function testHistoricalEnrollmentChecksContinuityWithoutSaving(): void
    {
        $directory = new Directory();
        $directory->add();
        $root = $directory->tree->getEncodedRoot();
        $prefix = [$directory->view(0), $directory->witnesses()];
        $client = $directory->client([
            $directory->keys([$directory->key(0)]),
            $directory->witnesses(),
            $directory->page()
        ]);
        $client->fetchPublicKeys(Directory::ALICE);
        $saved = $directory->store->load(Directory::LOG);

        $directory->add(SecretKey::generate(), Directory::BOB);
        $client = $directory->client([$directory->view(0), $directory->witnesses(), $directory->page(1)]);
        $later = $client->fetchEnrollment($root);
        $this->assertSame(2, $later->head->size);
        $this->assertSame($saved, $directory->store->load(Directory::LOG));

        $client = $directory->client([
            $directory->keys([$directory->key(0)]),
            $directory->witnesses(),
            $directory->page(1)
        ]);
        $client->fetchPublicKeys(Directory::ALICE);
        $saved = $directory->store->load(Directory::LOG);
        $earlier = $directory->client($prefix)->fetchEnrollment($root);
        $this->assertSame(1, $earlier->head->size);
        $this->assertSame($saved, $directory->store->load(Directory::LOG));
    }

    /**
     * @throws Throwable
     */
    public function testMinimalHistoryUsesRecordRootViewAndRejectsWrongLocator(): void
    {
        $directory = new Directory();
        $directory->add();
        $view = $directory->view(0);
        $key = $directory->key(0);
        unset(
            $directory->history[0]['message'],
            $directory->history[0]['dir-signature'],
            $directory->history[0]['dir-publickeyhash']
        );
        $client = $directory->client([$directory->keys([$key]), $directory->witnesses(), $directory->page(), $view]);
        $this->assertCount(1, $client->fetchPublicKeys(Directory::ALICE));
        $this->expectException(ClientException::class);
        $directory->client([$view])->fetchEnrollment(Wire::EMPTY);
    }

    /**
     * @throws Throwable
     */
    public function testSignedConflictRollbackRotationAndConcurrentSave(): void
    {
        $directory = new Directory();
        $directory->add();
        $directory->client([
            $directory->keys([$directory->key(0)]),
            $directory->witnesses(),
            $directory->page()
        ])->fetchPublicKeys(Directory::ALICE);
        $saved = $directory->store->load(Directory::LOG);
        $rollback = [$directory->keys([$directory->key(0)]), $directory->witnesses()];
        $schedule = [$directory->log->getPublicKey()];
        $directory->log = SecretKey::generate();
        $schedule[] = $directory->log->getPublicKey();
        $policy = new Policy(
            Directory::LOG,
            $schedule,
            ['W' => $directory->witness->getPublicKey()],
            1,
            $directory->store
        );
        $directory->append('Fireproof', ['actor' => Directory::ALICE]);
        $client = $directory->client([
            $directory->keys([$directory->key(0)]),
            $directory->witnesses(),
            $directory->page(1)
        ], policy: $policy);
        $client->fetchPublicKeys(Directory::ALICE);
        $current = $directory->store->load(Directory::LOG);
        $this->assertNotSame($saved, $current);
        $fork = new Directory();
        $fork->http = $directory->http;
        $fork->witness = $directory->witness;
        $fork->add(SecretKey::generate());
        $fork->add(SecretKey::generate(), Directory::BOB);
        $cases = [
            'rollback' => $rollback,
            'conflicting head' => [$fork->keys([]), $fork->witnesses()],
        ];
        foreach ($cases as $reason => $responses) {
            try {
                $directory->client($responses, policy: $policy)->lookupPublicKeys(Directory::ALICE);
                $this->fail('Conflicting or older head accepted');
            } catch (ClientException $e) {
                $this->assertStringContainsString($reason, $e->getMessage());
            }
        }
        try {
            $directory->store->save(Directory::LOG, $saved, $saved);
            $this->fail('Stale writer replaced newer state');
        } catch (UnknownState) {
            $this->assertSame($current, $directory->store->load(Directory::LOG));
        }
        $fork->store->import(Directory::LOG, $current);
        $directory->store = $fork->store;
        $imported = new Policy(
            Directory::LOG,
            $schedule,
            ['W' => $directory->witness->getPublicKey()],
            1,
            $directory->store
        );
        $client = $directory->client([
            $directory->keys([$directory->key(0)]),
            $directory->witnesses()
        ], policy: $imported);
        $this->assertCount(1, $client->fetchPublicKeys(Directory::ALICE));

        // The current key alone did not authorize the first leaf.
        $client = $directory->client([$directory->keys([$directory->key(0)]), $directory->witnesses()]);
        $this->expectException(UnknownState::class);
        $this->expectExceptionMessage('authorization');
        $client->fetchPublicKeys(Directory::ALICE);
    }

    /**
     * @throws Throwable
     */
    public function testGlobalRevocationErasesLastKeyAndAuxiliaryButRetainsFireproof(): void
    {
        $directory = new Directory();
        $directory->add();
        $directory->append('AddAuxData', [
            'actor' => Directory::ALICE,
            'aux-type' => 'age-v1',
            'aux-data' => Directory::AGE
        ]);
        $directory->append('Fireproof', ['actor' => Directory::ALICE]);
        $directory->append(
            'RevokeKeyThirdParty',
            [
                'revocation-token' => (new Revocation())->revokeThirdParty($directory->alice)
            ]
        );
        $client = $directory->client([$directory->auxiliary([]), $directory->witnesses(), $directory->page()]);
        $this->assertSame([], $client->fetchAuxData(Directory::ALICE, 'age'));

        $client = $directory->client([$directory->keys([]), $directory->witnesses()]);
        $this->assertSame([], $client->fetchPublicKeys(Directory::ALICE));

        $operator = SecretKey::generate();
        $directory->add($operator, Directory::BOB);
        $directory->append('BurnDown', ['operator' => Directory::BOB, 'actor' => Directory::ALICE], $operator);
        $client = $directory->client([$directory->keys([]), $directory->witnesses(), $directory->page(4)]);
        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Ineligible reset');
        $client->fetchPublicKeys(Directory::ALICE);
    }

    /**
     * @throws Throwable
     */
    public function testTwoLogsShareStorageWithoutSharingStateOrKeyIdentifiers(): void
    {
        $first = new Directory();
        $second = new Directory('https://other.test');
        $second->store = $first->store;
        $first->add();
        $second->add($first->alice);
        $one = $first->client([$first->keys([$first->key(0)]), $first->witnesses(), $first->page()])
            ->lookupPublicKeys(Directory::ALICE);
        $two = $second->client([$second->keys([$second->key(0)]), $second->witnesses(), $second->page()])
            ->lookupPublicKeys(Directory::ALICE);
        $firstKey = $one->items[0]->publicKey;
        $secondKey = $two->items[0]->publicKey;
        $this->assertSame($firstKey->getBytes(), $secondKey->getBytes());
        $this->assertNotSame($firstKey->getMetadata()['key-id'], $secondKey->getMetadata()['key-id']);
        $this->assertNotSame($one->head->root, $two->head->root);
        $this->assertNotSame(
            $first->store->load($first->url),
            $first->store->load($second->url)
        );

        $second->append(
            'RevokeKeyThirdParty',
            ['revocation-token' => (new Revocation())->revokeThirdParty($first->alice)]
        );
        $client = $second->client([$second->keys([]), $second->witnesses(), $second->page(1)]);
        $this->assertSame([], $client->fetchPublicKeys(Directory::ALICE));

        $client = $first->client([$first->keys([$first->key(0)]), $first->witnesses()]);
        $this->assertCount(1, $client->fetchPublicKeys(Directory::ALICE));
    }

    /**
     * @throws Throwable
     */
    public function testCheckpointAuxiliaryRevocationAndAuthorizedReset(): void
    {
        $directory = new Directory();
        $peer = SecretKey::generate();
        $url = 'https://peer.test';
        $policy = new Policy(
            Directory::LOG,
            [$directory->log->getPublicKey()],
            ['W' => $directory->witness->getPublicKey()],
            1,
            $directory->store,
            peers: [$url => $peer->getPublicKey()]
        );
        $directory->append('Checkpoint', [
            'from-directory' => $url,
            'from-root' => Wire::EMPTY,
            'from-public-key' => $peer->getPublicKey()->toString(),
            'to-directory' => Directory::LOG,
            'to-validated-root' => Wire::EMPTY,
        ], $peer);
        $directory->add();
        $directory->append('AddAuxData', [
            'actor' => Directory::ALICE,
            'aux-type' => 'age-v1',
            'aux-data' => Directory::AGE
        ]);
        $directory->append('RevokeAuxData', [
            'actor' => Directory::ALICE,
            'aux-type' => 'age-v1',
            'aux-id' => $directory->aux(2)['aux-id'],
        ]);
        $directory->append('Fireproof', ['actor' => Directory::ALICE]);
        $directory->append('UndoFireproof', ['actor' => Directory::ALICE]);
        $operator = SecretKey::generate();
        $directory->add($operator, Directory::BOB);
        $result = $directory->client(
            [
                $directory->auxiliary([]),
                $directory->witnesses(),
                $directory->page(0, 3),
                $directory->page(3)
            ],
            policy: $policy
        )->lookupAuxData(Directory::ALICE);
        $this->assertSame(7, $result->head->size);
        $this->assertSame([], $result->items);
        $directory->append('BurnDown', ['actor' => Directory::ALICE, 'operator' => Directory::BOB], $operator);
        $client = $directory->client([
            $directory->keys([]),
            $directory->witnesses(),
            $directory->page(7)
        ], policy: $policy);
        $after = $client->lookupPublicKeys(Directory::ALICE);
        $this->assertSame(8, $after->head->size);
        $this->assertSame([], $after->items);

        $client = $directory->client([$directory->keys([]), $directory->witnesses()]);
        $this->expectException(ClientException::class);
        $this->expectExceptionMessage('Untrusted checkpoint sender');
        $client->lookupPublicKeys(Directory::ALICE);
    }

    #[Group('live-servers')]
    public function testLiveMiniFediServerWebFinger(): void
    {
        if (!$this->isServerRunning(self::MINI_FEDI_PORT)) {
            $this->markTestSkipped('mini-fedi-server is not running');
        }

        $httpClient = new HttpClient();
        $response = $httpClient->get(
            $this->getMiniFediUrl() . '/.well-known/webfinger',
            ['query' => ['resource' => 'acct:test@127.0.0.1:' . self::MINI_FEDI_PORT], 'http_errors' => false]
        );

        $this->assertContains($response->getStatusCode(), [200, 404]);
    }

    #[Group('live-servers')]
    public function testLivePkdServerPublicKey(): void
    {
        if (!$this->isServerRunning(self::PKD_SERVER_PORT)) {
            $this->markTestSkipped('pkd-server-php is not running');
        }

        $httpClient = new HttpClient();
        $response = $httpClient->get($this->getPkdServerUrl() . '/api/server-public-key', self::PKD_SERVER_OPTIONS);

        $this->assertSame(200, $response->getStatusCode());
        $body = json_decode($response->getBody()->getContents(), true);
        $this->assertSame('fedi-e2ee:v1/api/server-public-key', $body['!pkd-context']);
    }

    #[Group('live-servers')]
    public function testLivePkdServerHistory(): void
    {
        if (!$this->isServerRunning(self::PKD_SERVER_PORT)) {
            $this->markTestSkipped('pkd-server-php is not running');
        }

        $httpClient = new HttpClient();
        $response = $httpClient->get(
            $this->getPkdServerUrl() . '/api/history',
            self::PKD_SERVER_OPTIONS
        );

        $this->assertSame(200, $response->getStatusCode());
        $body = json_decode($response->getBody()->getContents(), true);
        $this->assertSame('fedi-e2ee:v1/api/history', $body['!pkd-context']);
    }

    #[Group('live-servers')]
    public function testLivePkdServerExtensions(): void
    {
        if (!$this->isServerRunning(self::PKD_SERVER_PORT)) {
            $this->markTestSkipped('pkd-server-php is not running');
        }

        $httpClient = new HttpClient();
        $response = $httpClient->get(
            $this->getPkdServerUrl() . '/api/extensions',
            self::PKD_SERVER_OPTIONS
        );

        $this->assertSame(200, $response->getStatusCode());
        $body = json_decode($response->getBody()->getContents(), true);
        $this->assertSame('fedi-e2ee:v1/api/extensions', $body['!pkd-context']);
    }
}
