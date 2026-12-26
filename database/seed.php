<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require dirname(__DIR__) . '/server/bootstrap.php';

/**
 * Example-only TOTP accounts for local evaluation. Both secrets are public
 * test vectors (the RFC 6238 test key and a widely published demo key); they
 * are not real credentials.
 */
const DEMO_ACCOUNTS = [
    [
        'name' => 'alex@example.com',
        'issuer' => 'Example Mail',
        'secret' => 'JBSWY3DPEHPK3PXP',
        'digits' => 6,
        'period' => 30,
        'algorithm' => 'SHA1',
    ],
    [
        'name' => 'Jordan Lee',
        'issuer' => 'Sample VPN',
        'secret' => 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
        'digits' => 8,
        'period' => 30,
        'algorithm' => 'SHA1',
    ],
];

try {
    if (!Config::isDemo()) {
        fwrite(STDERR, "Refusing to seed: set APP_ENV=demo in .env first (demo data is for local evaluation only).\n");
        exit(1);
    }

    $appKey = Config::appKey();
    $pdo = Database::connection();
    $users = new UserRepository($pdo);
    $accounts = new AccountRepository($pdo);

    $name = trim((string) Config::get('DEMO_USER_NAME', 'Alex Morgan'));
    $email = strtolower(trim((string) Config::get('DEMO_USER_EMAIL', 'alex@example.com')));
    $password = (string) Config::get('DEMO_USER_PASSWORD', '');

    if ($name === '' || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
        fwrite(STDERR, "Set valid DEMO_USER_NAME and DEMO_USER_EMAIL values in .env before seeding.\n");
        exit(1);
    }
    if (strlen($password) < 10 || strlen($password) > 72) {
        fwrite(STDERR, "Set DEMO_USER_PASSWORD in .env (10-72 characters) before seeding.\n");
        exit(1);
    }

    $passwordHash = password_hash($password, PASSWORD_DEFAULT);
    $existing = $users->findByEmail($email);
    if ($existing !== null) {
        $userId = (int) $existing['id'];
        $users->updateProfile($userId, $name, $passwordHash);
        echo "Demo user already exists; profile and password refreshed: {$email}\n";
    } else {
        $userId = $users->create($name, $email, $passwordHash);
        echo "Created demo user: {$email}\n";
    }

    if ($accounts->countForUser($userId) === 0) {
        foreach (DEMO_ACCOUNTS as $sample) {
            $secretBytes = Base32::decode($sample['secret']);
            $accounts->create($userId, [
                'name' => $sample['name'],
                'issuer' => $sample['issuer'],
                'secret_encrypted' => Crypto::encrypt($secretBytes, $appKey),
                'digits' => $sample['digits'],
                'period' => $sample['period'],
                'algorithm' => $sample['algorithm'],
            ]);
            echo "Added example account: {$sample['issuer']} / {$sample['name']}\n";
        }
    } else {
        echo "Example accounts already present; leaving them untouched.\n";
    }

    echo "Seed complete. Start the app and sign in with the demo credentials from your .env file.\n";
} catch (Throwable $e) {
    fwrite(STDERR, 'Seed failed: ' . $e->getMessage() . "\n");
    exit(1);
}
