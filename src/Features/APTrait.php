<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Features;

use FediE2EE\PKD\Crypto\{
    ActivityPub\WebFinger,
    HttpSignature,
    Protocol\CanonicalJson,
    PublicKey
};
use FediE2EE\PKD\Crypto\Exceptions\{
    HttpSignatureException,
    InputException,
    JsonException,
    NetworkException
};
use FediE2EE\PKD\Exceptions\{
    ClientException,
    UnknownState
};
use FediE2EE\PKD\Verification\Wire;
use GuzzleHttp\{
    Client as HttpClient,
    Exception\GuzzleException,
    Psr7\Utils
};
use ParagonIE\Certainty\{
    Exception\CertaintyException,
    RemoteFetch
};
use Psr\Http\Message\ResponseInterface;
use RuntimeException;
use SodiumException;
use stdClass;
use Throwable;
use function array_combine,
    array_key_exists,
    ctype_digit,
    defined,
    dirname,
    hash_equals,
    is_array,
    is_null,
    is_string,
    json_decode,
    json_last_error,
    json_last_error_msg,
    max,
    preg_match,
    preg_match_all,
    preg_split,
    rtrim,
    str_starts_with,
    strlen,
    strpbrk,
    substr,
    time,
    trim;

trait APTrait
{
    public ?HttpClient $httpClient = null;
    /** @var array<string, PublicKey> */
    private array $httpKeys = [];
    private int $httpMaxAge = 300;
    private int $httpSkew = 30;

    /**
     * @throws CertaintyException
     * @throws ClientException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws SodiumException
     */
    public function canonicalize(string $actorName): string
    {
        if (str_starts_with($actorName, 'https://')) {
            return Wire::https($actorName);
        }
        if (str_starts_with($actorName, 'http://')) {
            return Wire::https('https://' . substr($actorName, strlen('http://')));
        }
        $this->ensureHttpClientConfigured();
        $finger = new WebFinger($this->httpClient);
        return Wire::https($finger->canonicalize($actorName));
    }

    /**
     * @throws CertaintyException
     * @throws ClientException
     * @throws GuzzleException
     * @throws InputException
     * @throws JsonException
     * @throws NetworkException
     * @throws SodiumException
     */
    public function getInboxUrl(string $actorName): string
    {
        if (is_null($this->httpClient)) {
            throw new ClientException('The http client is not injected');
        }
        $http = $this->httpClient;
        $canonical = $this->canonicalize($actorName);
        $response = $http->get($canonical, [
            'allow_redirects' => false,
            'headers' => [
                'Accept' => 'application/activity+json',
            ]
        ]);
        $parsed = $this->parseJsonResponse($response);
        if (!is_string($parsed['inbox'] ?? null)) {
            throw new ClientException('JSON response did not contain inbox field');
        }
        return Wire::https($parsed['inbox']);
    }

    /**
     * @throws CertaintyException
     * @throws SodiumException
     * @phpstan-assert HttpClient $this->httpClient
     */
    public function ensureHttpClientConfigured(): void
    {
        if (is_null($this->httpClient)) {
            // Default HTTP client configuration.
            // This uses paragonie/certainty to ensure CACert bundles are up to date.
            $this->httpClient = new HttpClient([
                'allow_redirects' => false,
                'timeout' => 30.0,
                'connect_timeout' => 10.0,
                'verify' => $this->getCaBundlePath()
            ]);
        }
    }

    /**
     * @throws CertaintyException
     * @throws SodiumException
     */
    private function getCaBundlePath(): string
    {
        return (new RemoteFetch(dirname(__DIR__, 2) . '/.data'))
            ->getLatestBundle(true, !defined('IS_TESTING'))
            ->getFilePath();
    }

    public function setHttpClient(HttpClient $httpClient): static
    {
        $this->httpClient = $httpClient;
        return $this;
    }

    /**
     * @param array<array-key, mixed> $keys HTTP signature labels mapped to verification public keys
     *
     * @throws ClientException
     * @throws HttpSignatureException
     */
    public function withHttpSignatures(array $keys, int $maxAge = 300, int $skew = 30): static
    {
        if (!$keys) {
            throw new ClientException('At least one HTTP signature is required');
        }
        if ($maxAge < 2) {
            throw new ClientException('HTTP signature maximum age must be at least two seconds');
        }
        if ($maxAge > 86400) {
            throw new ClientException('HTTP signature maximum age exceeds one day');
        }
        if ($skew < 0) {
            throw new ClientException('HTTP signature clock skew must be nonnegative');
        }
        if ($skew > 86400) {
            throw new ClientException('HTTP signature clock skew exceeds one day');
        }
        $validated = [];
        foreach ($keys as $label => $key) {
            if (!is_string($label)) {
                throw new ClientException('Expected a string HTTP signature label');
            }
            if (!$key instanceof PublicKey) {
                throw new ClientException('Expected an HTTP verification key');
            }
            new HttpSignature($label);
            $validated[$label] = $key;
        }
        $this->httpKeys = $validated;
        $this->httpMaxAge = $maxAge;
        $this->httpSkew = $skew;
        return $this;
    }

    public function verifyHttpSignature(ResponseInterface $response): void
    {
        try {
            foreach ($this->httpKeys ?: ['sig1' => $this->pk] as $label => $key) {
                $verifier = new HttpSignature($label, max($this->httpMaxAge, $this->httpSkew));
                if (!$verifier->verifyBody($key, $response, ['@status', 'content-type'])) {
                    throw new ClientException('Invalid HTTP Signature from server');
                }
                $this->checkSignatureParameters($response->getHeaderLine('Signature-Input'), $label, $key);
            }
        } catch (ClientException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new ClientException('Invalid HTTP Signature from server', 0, $e);
        }
    }

    /**
     * @throws ClientException
     */
    private function checkSignatureParameters(string $header, string $label, PublicKey $key): void
    {
        $members = preg_split('/,(?=(?:[^"\\\\]|\\\\.|"(?:[^"\\\\]|\\\\.)*")*$)/', $header);
        if ($members === false) {
            throw new ClientException('Malformed signature inputs');
        }
        foreach ($members as $member) {
            if (!str_starts_with(trim($member), $label . '=')) {
                continue;
            }
            preg_match_all('/;([a-z][a-z0-9_.*-]*)=("(?:[^"\\\\]|\\\\.)*"|[^;]+)/', trim($member), $matches);
            $params = array_combine($matches[1], $matches[2]);
            if (($params['alg'] ?? '') !== '"' . $key->getAlgo()->value . '"') {
                throw new ClientException('Unexpected HTTP signature algorithm');
            }
            if (!isset($params['created'])) {
                throw new ClientException('Missing HTTP signature creation time');
            }
            $now = time();
            if ($params['created'] < $now - $this->httpMaxAge) {
                throw new ClientException('HTTP signature is too old');
            }
            if ($params['created'] > $now + $this->httpSkew) {
                throw new ClientException('HTTP signature creation time is in the future');
            }
            if (!isset($params['expires'])) {
                return;
            }
            if (!ctype_digit($params['expires'])) {
                throw new ClientException('Invalid HTTP signature expiration time');
            }
            if ($params['expires'] < $now) {
                throw new ClientException('HTTP signature expired');
            }
            return;
        }
        throw new ClientException('Missing required HTTP signature');
    }

    /**
     * @throws CertaintyException
     * @throws ClientException
     * @throws SodiumException
     * @throws UnknownState
     */
    protected function api(string $path, string $context): stdClass
    {
        $this->ensureHttpClientConfigured();
        $url = Wire::https($this->url);
        if (strpbrk($url, '?#') !== false) {
            throw new ClientException('Invalid directory URL');
        }
        try {
            $response = $this->httpClient->get(rtrim($url, '/') . '/api/' . $path, [
                'allow_redirects' => false, 'http_errors' => false, 'decode_content' => false,
                'headers' => ['Accept' => 'application/json', 'Accept-Encoding' => 'identity'],
                'stream' => true,
            ]);
        } catch (GuzzleException $e) {
            throw new UnknownState('Directory response unavailable', 0, $e);
        }
        $response = $this->authenticatedResponse($response);
        $object = $this->parseDirectoryObject($response);
        $status = $response->getStatusCode();
        $expected = $status === 200 ? $context : 'error';
        if (Wire::field($object, '!pkd-context') !== 'fedi-e2ee:v1/api/' . $expected) {
            throw new ClientException('Invalid PKD context for response.');
        }
        if ($status !== 200) {
            $error = Wire::field($object, 'error');
            Wire::field($object, 'message');
            if ($status === 404) {
                if ($error !== 'not_found') {
                    throw new ClientException('Inconsistent directory error');
                }
            }
            throw new UnknownState("Directory reported $status ($error)", $status);
        }
        return $object;
    }

    /**
     * @throws ClientException
     * @throws UnknownState
     */
    protected function authenticatedResponse(ResponseInterface $response): ResponseInterface
    {
        try {
            $stream = $response->getBody();
            if ($stream->isSeekable()) {
                $stream->rewind();
            }
            $body = Utils::copyToString($stream, 16777217);
        } catch (RuntimeException $e) {
            throw new UnknownState('Directory response unavailable', 0, $e);
        }
        if (strlen($body) > 16777216) {
            throw new UnknownState('Directory response exceeds size limit');
        }
        $snapshot = $response->withBody(Utils::streamFor($body));
        $this->verifyHttpSignature($snapshot);
        $snapshot->getBody()->rewind();
        return $snapshot;
    }

    /**
     * @throws ClientException
     */
    protected function parseDirectoryObject(ResponseInterface $response): stdClass
    {
        $type = $response->getHeaderLine('Content-Type');
        if (!preg_match('~^application/json(?:\s*;\s*charset=(?:utf-8|"utf-8"))?$~iD', $type)) {
            throw new ClientException('Expected a JSON directory response');
        }
        try {
            return CanonicalJson::object((string) $response->getBody());
        } catch (Throwable $e) {
            throw new ClientException('Invalid JSON response', 0, $e);
        }
    }

    /**
     * @return array<array-key, mixed>
     *
     * @throws ClientException
     */
    public function parseJsonResponse(ResponseInterface $response, ?string $expectedContext = null): array
    {
        $body = (string) $response->getBody();
        if (empty($body)) {
            throw new ClientException('Empty JSON response.');
        }
        $decoded = json_decode($body, true);
        if (json_last_error() !== JSON_ERROR_NONE) {
            throw new ClientException('Invalid JSON response: ' . json_last_error_msg());
        }
        if (!is_array($decoded)) {
            throw new ClientException('Invalid JSON response: expected object or array');
        }
        if ($expectedContext !== null) {
            try {
                CanonicalJson::object($body);
            } catch (Throwable $e) {
                throw new ClientException('Invalid JSON response', 0, $e);
            }
            if (!is_string($decoded['!pkd-context'] ?? null)) {
                throw new ClientException('Invalid PKD context for response.');
            }
            if (!hash_equals($expectedContext, $decoded['!pkd-context'])) {
                throw new ClientException('Invalid PKD context for response.');
            }
        }
        return $decoded;
    }

    /**
     * @param array<array-key, mixed> $body
     * @param list<string> $keys
     *
     * @throws ClientException
     */
    public function assertKeysExist(array $body, array $keys): void
    {
        foreach ($keys as $key) {
            if (!array_key_exists($key, $body)) {
                throw new ClientException('Key is not set in body: ' . $key);
            }
        }
    }
}
