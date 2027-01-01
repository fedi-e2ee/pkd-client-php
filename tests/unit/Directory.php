<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Tests;

use FediE2EE\PKD\Crypto\{
    AttributeEncryption\Version1,
    Merkle\IncrementalTree,
    SecretKey,
    SymmetricKey
};
use FediE2EE\PKD\Crypto\Protocol\{
    CanonicalJson,
    Cosignature,
    LogEntry,
    ProtocolPayload,
    SignedMessage
};
use FediE2EE\PKD\ReadOnlyClient;
use FediE2EE\PKD\Verification\{
    Policy,
    StateStore,
    Wire
};
use GuzzleHttp\{
    Client,
    Handler\MockHandler,
    HandlerStack,
    Psr7\Response
};
use ParagonIE\ConstantTime\Base64UrlSafe;
use Throwable;
use function array_slice, bin2hex, glob, mkdir, random_bytes, rmdir, str_replace, sys_get_temp_dir, time, unlink;

final class Directory
{
    public const LOG = 'https://pkd.test';
    public const ALICE = 'https://example.test/users/Alice/';
    public const BOB = 'https://example.test/users/bob';
    public const AGE = 'age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p';
    public SecretKey $http;
    public SecretKey $log;
    public SecretKey $witness;
    public SecretKey $alice;
    public IncrementalTree $tree;
    public StateStore $store;
    public array $history = [];
    private array $entries = [];
    private array $ids = [];
    private string $path;

    /**
     * @throws Throwable
     */
    public function __construct(public readonly string $url = self::LOG)
    {
        $this->http = SecretKey::generate('ed25519');
        $this->log = SecretKey::generate();
        $this->witness = SecretKey::generate();
        $this->alice = SecretKey::generate();
        $this->tree = new IncrementalTree();
        $this->path = sys_get_temp_dir() . '/pkd-test-' . bin2hex(random_bytes(12));
        mkdir($this->path, 0700);
        $this->store = new StateStore($this->path);
    }

    /**
     * @throws Throwable
     */
    public function __destruct()
    {
        if (isset($this->path)) {
            foreach (glob($this->path . '/*') as $file) {
                unlink($file);
            }
            rmdir($this->path);
        }
    }

    /**
     * @throws Throwable
     */
    public function policy(): Policy
    {
        return new Policy(
            $this->url,
            [$this->log->getPublicKey()],
            ['W' => $this->witness->getPublicKey()],
            1,
            $this->store
        );
    }

    /**
     * @throws Throwable
     */
    public function client(array $responses, string $class = ReadOnlyClient::class, ?Policy $policy = null): object
    {
        return (new $class($this->url, $this->http->getPublicKey()))
            ->withVerification($policy ?? $this->policy())
            ->setHttpClient(
                new Client([
                    'handler' => HandlerStack::create(new MockHandler($responses))
                ])
            );
    }

    /**
     * @throws Throwable
     */
    public function add(?SecretKey $key = null, string $actor = self::ALICE, ?SecretKey $signer = null): int
    {
        $key ??= $this->alice;
        return $this->append(
            'AddKey',
            [
                'actor' => $actor,
                'public-key' => $key->getPublicKey()->toString(),
            ],
            $signer ?? $key
        );
    }

    /**
     * @throws Throwable
     */
    public function append(string $action, array $fields, ?SecretKey $signer = null, ?string $recent = null): int
    {
        $index = $this->tree->getSize();
        $signer ??= $this->alice;
        $recent ??= $index ? $this->tree->getEncodedRoot() : Wire::FIRST;
        if ($action === 'RevokeKeyThirdParty') {
            $record = ['action' => $action] + $fields;
            $plain = $record;
        } else {
            $fields['time'] = (string) time();
            $encrypted = $fields;
            foreach (['actor', 'operator', 'old-actor', 'new-actor', 'public-key', 'aux-data'] as $name) {
                if (isset($fields[$name])) {
                    $encrypted[$name] = Base64UrlSafe::encodeUnpadded(
                        (new Version1())->encryptAttribute($name, $fields[$name], SymmetricKey::generate(), $recent)
                    );
                }
            }
            $input = ProtocolPayload::ordinaryInput($action, (object) $encrypted, $recent);
            $record = [
                '!pkd-context' => SignedMessage::PKD_CONTEXT,
                'action' => $action,
                'message' => $encrypted,
                'signature' => Base64UrlSafe::encodeUnpadded($signer->sign($input)),
            ];
            if ($action !== 'Checkpoint') {
                $record['recent-merkle-root'] = $recent;
            }
            $plain = ['message' => $fields] + $record;
        }
        $json = CanonicalJson::encode($record);
        $entry = LogEntry::sign($json, $this->log);
        $this->entries[] = $entry->encode();
        $this->ids[] = Base64UrlSafe::encodeUnpadded(random_bytes(32));
        $this->tree->addLeaf($entry->encode());
        $this->history[] = [
            'encrypted-message' => $json,
            'message' => $plain,
            'created' => (string) time(),
            'dir-signature' => Base64UrlSafe::encodeUnpadded($entry->signature),
            'dir-publickeyhash' => Base64UrlSafe::encodeUnpadded($entry->keyHash),
            'merkle-root' => $this->tree->getEncodedRoot(),
        ];
        return $index;
    }

    public function head(): array
    {
        return [
            'tree-size' => (string) $this->tree->getSize(),
            'merkle-root' => $this->tree->getEncodedRoot(),
        ];
    }

    /**
     * @throws Throwable
     */
    public function proof(int $index): array
    {
        $entry = $this->entries[$index];
        return $this->head() + [
            'created' => $this->history[$index]['created'],
            'leaf-index' => (string) $index,
            'entry' => Base64UrlSafe::encodeUnpadded($entry),
            'record-root' => $this->history[$index]['merkle-root'],
            'inclusion-proof' => $this->tree->getInclusionProof($entry)->jsonSerialize()['proof'],
        ];
    }

    /**
     * @throws Throwable
     */
    public function key(int $index): array
    {
        $publicKey = $this->history[$index]['message']['message']['public-key'];
        return $this->proof($index) + [
            'public-key' => str_replace('ml-dsa-44:', 'mldsa44:', $publicKey),
            'key-id' => $this->ids[$index],
        ];
    }

    /**
     * @throws Throwable
     */
    public function aux(int $index): array
    {
        $message = $this->history[$index]['message']['message'];
        return $this->proof($index) + [
            'aux-type' => $message['aux-type'],
            'aux-id' => Wire::auxId($message['aux-type'], $message['aux-data']),
        ];
    }

    /**
     * @throws Throwable
     */
    public function signed(string $endpoint, array $values): Response
    {
        return TestHelper::createSignedJsonResponse(
            $this->http,
            $values,
            'fedi-e2ee:v1/api/' . $endpoint
        );
    }

    /**
     * @throws Throwable
     */
    public function keys(array $rows, string $actor = self::ALICE): Response
    {
        return $this->signed(
            'actor/get-keys',
            $this->head() + ['actor-id' => $actor, 'public-keys' => $rows]
        );
    }

    /**
     * @throws Throwable
     */
    public function auxiliary(array $rows, string $actor = self::ALICE): Response
    {
        return TestHelper::createAuxInfoWithProofsResponse(
            $this->http,
            $actor,
            $rows,
            $this->tree->getEncodedRoot(),
            $this->tree->getSize()
        );
    }

    public function observation(int $age = 0): array
    {
        $payload = $this->head() + [
            '!pkd-context' => Cosignature::CONTEXT,
            'log-url' => $this->url,
            'current-time' => (string) (time() - $age),
        ];
        $signature = $this->witness->sign(Cosignature::signatureInput($payload));
        $payload['signature'] = Base64UrlSafe::encodeUnpadded($signature);
        return ['witness' => 'W', 'cosignature' => CanonicalJson::encode($payload)];
    }

    /**
     * @throws Throwable
     */
    public function witnesses(?array $tokens = null): Response
    {
        return $this->signed('history', $this->head() + [
            'current-time' => (string) time(),
            'created' => '0',
            'witnesses' => $tokens ?? [$this->observation()],
        ]);
    }

    /**
     * @throws Throwable
     */
    public function page(int $start = 0, ?int $length = null): Response
    {
        return $this->signed('history/since', [
            'current-time' => (string) time(),
            'records' => array_slice($this->history, $start, $length),
        ]);
    }

    /**
     * @throws Throwable
     */
    public function view(int $index): Response
    {
        return $this->signed(
            'history/view',
            $this->proof($index) + $this->history[$index]
        );
    }
}
