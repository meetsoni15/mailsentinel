<?php

declare(strict_types=1);

require_once __DIR__ . '/../../sdks/php/src/MailSentinelException.php';
require_once __DIR__ . '/../../sdks/php/src/Scanner.php';

use MailSentinel\Scanner;

$scanner = new Scanner([
    'timeout_ms' => 1000,
    'dns_resolver' => '127.0.0.1:1',
    'dnsbl_zones' => [],
]);

echo "MailSentinel PHP SDK v{$scanner->version()}\n";

foreach ([
    'alice.smith@acme.example.com',
    'temp@mailinator.com',
    'security@acme.example.com',
    'dev+ci@gmail.com',
    'invalid-email',
] as $email) {
    $res = $scanner->checkEmail($email);
    echo json_encode([
        'email' => $res['email'],
        'syntax_valid' => $res['syntax_valid'],
        'disposable' => $res['is_disposable'],
        'role_based' => $res['is_role_based'],
        'free_provider' => $res['is_free_provider'],
        'plus_address' => $res['has_plus_address'],
        'score' => $res['score']['value'],
    ], JSON_UNESCAPED_UNICODE) . PHP_EOL;
}

$scanner->close();
