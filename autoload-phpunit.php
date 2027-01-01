<?php
declare(strict_types=1);
namespace FediE2EE\PKD;

use FediE2EE\PKD\Crypto\{
    ActivityPub\WebFinger,
    Protocol\Handler
};
use GuzzleHttp\{
    Client,
    Handler\MockHandler
};

require_once __DIR__ . '/vendor/autoload.php';

// Protocol actions use canonical Actor URLs. Unexpected network requests should fail.
Handler::setWebFinger(new WebFinger(new Client(['handler' => new MockHandler()])));
