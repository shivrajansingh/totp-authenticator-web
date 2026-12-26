<?php
declare(strict_types=1);

final class ApiException extends RuntimeException
{
    /**
     * @param array<string, mixed> $extra
     * @param list<string> $headers
     */
    public function __construct(
        public readonly int $status,
        public readonly string $errorCode,
        string $message,
        public readonly array $extra = [],
        public readonly array $headers = []
    ) {
        parent::__construct($message);
    }
}
