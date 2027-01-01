<?php
declare(strict_types=1);
namespace FediE2EE\PKD\Verification;

use FediE2EE\PKD\Crypto\{
    Enums\ProtocolVersion,
    Exceptions\CryptoException,
    Merkle\Tree,
    Protocol\LogEntry,
    PublicKey};
use FediE2EE\PKD\Exceptions\ClientException;
use ParagonIE\ConstantTime\{
    Base32,
    Base64UrlSafe
};
use stdClass;
use Throwable;
use function array_is_list,
    filter_var,
    hash_hmac,
    is_array,
    is_string,
    parse_url,
    preg_match,
    str_contains,
    str_ends_with,
    str_starts_with,
    strcasecmp,
    strcspn,
    strlen,
    substr;

final class Wire
{
    private const AUX_DATA_ID_LABEL = 'FediPKD1-Auxiliary-Data-IDKeyGen';
    public const FIRST = 'pkd-mr-v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
    public const EMPTY = 'pkd-mr-v1:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU';

    /**
     * @throws ClientException
     */
    public static function field(stdClass $object, string $name): string
    {
        /** @var mixed $value */
        $value = $object->$name ?? null;
        if (!is_string($value)) {
            throw new ClientException("Missing or invalid $name");
        }
        return $value;
    }

    /**
     * @throws ClientException
     */
    public static function objectField(stdClass $object, string $name): stdClass
    {
        /** @var mixed $value */
        $value = $object->$name ?? null;
        if (!$value instanceof stdClass) {
            throw new ClientException("Expected an object in $name");
        }
        return $value;
    }

    /**
     * @return list<stdClass>
     *
     * @throws ClientException
     */
    public static function rows(stdClass $object, string $name): array
    {
        /** @var mixed $values */
        $values = $object->$name ?? null;
        if (!is_array($values)) {
            throw new ClientException("Expected a list in $name");
        }
        if (!array_is_list($values)) {
            throw new ClientException("Expected a list in $name");
        }
        $rows = [];
        foreach ($values as $row) {
            if (!$row instanceof stdClass) {
                throw new ClientException("Invalid row in $name");
            }
            $rows[] = $row;
        }
        return $rows;
    }

    /**
     * @throws ClientException
     */
    public static function coordinate(stdClass $object, string $name): int
    {
        try {
            return Tree::decodeCoordinate(self::field($object, $name));
        } catch (Throwable $e) {
            throw new ClientException("Invalid $name", 0, $e);
        }
    }

    /**
     * @throws ClientException
     */
    public static function timestamp(stdClass $object, string $name): int
    {
        $value = self::field($object, $name);
        if ((string) (int) $value !== $value) {
            throw new ClientException("Invalid timestamp in $name");
        }
        return (int) $value;
    }

    /**
     * @throws ClientException
     */
    public static function bytes(string $value, ?int $length = null): string
    {
        try {
            $bytes = Base64UrlSafe::decodeNoPadding($value);
        } catch (Throwable $e) {
            throw new ClientException('Invalid base64url', 0, $e);
        }
        if ($length !== null) {
            if (strlen($bytes) !== $length) {
                throw new ClientException('Incorrect decoded length');
            }
        }
        if (Base64UrlSafe::encodeUnpadded($bytes) !== $value) {
            throw new ClientException('Noncanonical base64url');
        }
        return $bytes;
    }

    /**
     * @throws ClientException
     */
    public static function root(string $value): string
    {
        try {
            return ProtocolVersion::V1->decodeMerkleRoot($value);
        } catch (Throwable $e) {
            throw new ClientException('Invalid Merkle root format', 0, $e);
        }
    }

    /**
     * @throws ClientException
     * @throws CryptoException
     */
    public static function key(string $value): PublicKey
    {
        if (!preg_match('/^(?:mldsa44|ml-dsa-44):([A-Za-z0-9_-]+)\z/', $value, $match)) {
            throw new ClientException('Invalid v1 public key');
        }
        return new PublicKey(self::bytes($match[1], 1312), 'mldsa44');
    }

    public static function auxId(string $type, string $data): string
    {
        /** @psalm-suppress TaintedHardcodedSecret */
        return Base64UrlSafe::encodeUnpadded(hash_hmac(
            'sha256',
            LogEntry::preAuthEncode(['aux_type', $type, 'data', $data]),
            self::AUX_DATA_ID_LABEL,
            true
        ));
    }

    /**
     * @throws ClientException
     */
    public static function normalizeAuxId(string $id): string
    {
        if (strlen($id) === 52) {
            try {
                $digest = Base32::decodeNoPadding($id);
            } catch (Throwable $e) {
                throw new ClientException('Invalid Base32 auxiliary ID', 0, $e);
            }
            if (strlen($digest) !== 32) {
                throw new ClientException('Incorrect auxiliary ID length');
            }
            if (Base32::encodeUnpadded($digest) !== $id) {
                throw new ClientException('Noncanonical Base32 auxiliary ID');
            }
            return Base64UrlSafe::encodeUnpadded($digest);
        }
        self::bytes($id, 32);
        return $id;
    }

    /**
     * @throws ClientException
     */
    public static function https(string $url): string
    {
        if (!str_starts_with($url, 'https://')) {
            throw new ClientException('Expected an HTTPS URL');
        }
        if (!filter_var($url, FILTER_VALIDATE_URL)) {
            throw new ClientException('Invalid HTTPS URL');
        }
        if (parse_url($url, PHP_URL_USER) !== null) {
            throw new ClientException('Unexpected credentials in HTTPS URL');
        }
        if (preg_match('/%(?![a-fA-F0-9]{2})/', $url)) {
            throw new ClientException('Invalid URL percent encoding');
        }
        if (str_contains($url, '\\')) {
            throw new ClientException('Unexpected backslash in HTTPS URL');
        }
        $authority = substr($url, 8, strcspn($url, '/?#', 8));
        if (str_ends_with($authority, ':')) {
            throw new ClientException('Empty URL port');
        }
        return $url;
    }

    /**
     * @throws ClientException
     */
    public static function sameOrigin(string $a, string $b): bool
    {
        $first = parse_url(self::https($a));
        $second = parse_url(self::https($b));
        if (!isset($first['host'])) {
            return false;
        }
        if (!isset($second['host'])) {
            return false;
        }
        if (strcasecmp($first['host'], $second['host']) !== 0) {
            return false;
        }
        return ($first['port'] ?? 443) === ($second['port'] ?? 443);
    }
}
