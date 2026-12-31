# Fediverse Public Key Directory PHP Client

[![CI](https://github.com/fedi-e2ee/pkd-client-php/actions/workflows/ci.yml/badge.svg)](https://github.com/fedi-e2ee/pkd-client-php/actions/workflows/ci.yml)
[![Psalm](https://github.com/fedi-e2ee/pkd-client-php/actions/workflows/psalm.yml/badge.svg)](https://github.com/fedi-e2ee/pkd-client-php/actions/workflows/psalm.yml)
[![PHPStan](https://github.com/fedi-e2ee/pkd-client-php/actions/workflows/phpstan.yml/badge.svg)](https://github.com/fedi-e2ee/pkd-client-php/actions/workflows/phpstan.yml)
[![Fuzzing](https://github.com/fedi-e2ee/pkd-client-php/actions/workflows/fuzz.yml/badge.svg)](https://github.com/fedi-e2ee/pkd-client-php/actions/workflows/fuzz.yml)
[![Mutation](https://github.com/fedi-e2ee/pkd-client-php/actions/workflows/infection.yml/badge.svg)](https://github.com/fedi-e2ee/pkd-client-php/actions/workflows/infection.yml)
[![Integration Tests](https://github.com/fedi-e2ee/pkd-client-php/actions/workflows/integration.yml/badge.svg)](https://github.com/fedi-e2ee/pkd-client-php/actions/workflows/integration.yml)
[![Semgrep](https://github.com/fedi-e2ee/pkd-client-php/actions/workflows/semgrep.yml/badge.svg)](https://github.com/fedi-e2ee/pkd-client-php/actions/workflows/semgrep.yml)
[![Style](https://github.com/fedi-e2ee/pkd-client-php/actions/workflows/style.yml/badge.svg)](https://github.com/fedi-e2ee/pkd-client-php/actions/workflows/style.yml)

This is an implementation of the client-side component of the
[Public Key Directory specification](https://github.com/fedi-e2ee/public-key-directory-specification), written in PHP.
See [`fedi-e2ee/pkd-server-php`](https://github.com/fedi-e2ee/pkd-server-php) for the reference implementation of the
server-side component written in PHP.

## Installation

```terminal
composer require fedi-e2ee/pkd-client
```

## Usage

```php
<?php
use FediE2EE\PKD\ReadOnlyClient;
use FediE2EE\PKD\Crypto\PublicKey;
use FediE2EE\PKD\Verification\{
    Policy,
    StateStore
};

// Load the three public keys from trusted configuration.
$url = 'https://pkd.example.com';
$directoryPublicKey = new PublicKey($httpKeyBytes, 'ed25519');
$client = new ReadOnlyClient($url, $directoryPublicKey);

// Specify a verification policy
$client->withVerification(new Policy(
    logUrl: $url,
    logKeys: [0 => new PublicKey($logKeyBytes, 'ml-dsa-44')],
    witnesses: ['https://witness.example.org' => new PublicKey($witnessKeyBytes, 'ml-dsa-44')],
    threshold: 1,
    store: new StateStore('/var/lib/my-app/pkd'), // Existing private, writable directory
));

// Fetch public keys with Merkle proof verification (recommended)
$publicKeys = $client->fetchPublicKeys('soatok@furry.engineer');
var_dump($publicKeys); // array<VerifiedPublicKey>

// Fetch auxiliary data with Merkle proof verification (recommended)
// 'age' is an alias for the latest version; i.e., 'age-v1'.
$auxData = $client->fetchAuxData('soatok@furry.engineer', 'age');
var_dump($auxData); // array<VerifiedAuxData>
```

### Verified Methods (Recommended)

These methods verify Merkle inclusion proofs and replay the log to check the Actor's complete active set at a head
signed by the configured witness quorum.

* `fetchPublicKeys(string $actor)` → `VerifiedPublicKey[]`
* `fetchAuxData(string $actor, string $auxDataType)` → `VerifiedAuxData[]`

These methods throw `ClientException` if proof verification fails.

### Unverified Methods (For Troubleshooting Only)

> [!WARNING]
> These APIs do not validate Merkle inclusion proofs. Use with caution!

If you need to fetch public keys or auxiliary data without verifying the Merkle inclusion proofs, these methods are 
available too:

* `fetchUnverifiedPublicKeys(string $actor)` → `PublicKey[]`
* `fetchUnverifiedAuxData(string $actor, string $auxDataType)` → `AuxData[]`

### Hash Function Validation

The verified methods accept an optional `$hashFunc` parameter. PKD v1 requires the default, `'sha256'`.

Attempting to use any other hash function will throw a `ClientException`.
