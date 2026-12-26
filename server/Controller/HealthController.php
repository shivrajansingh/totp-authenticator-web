<?php
declare(strict_types=1);

final class HealthController
{
    public function index(): never
    {
        json_response(200, ['status' => 'ok', 'time' => time()]);
    }
}
