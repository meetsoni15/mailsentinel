<?php

declare(strict_types=1);

namespace MailSentinel;

use RuntimeException;

final class MailSentinelException extends RuntimeException
{
    public function __construct(public readonly string $errorCode, string $message)
    {
        parent::__construct("{$errorCode}: {$message}");
    }
}
