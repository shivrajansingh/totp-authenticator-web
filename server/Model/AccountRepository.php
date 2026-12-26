<?php
declare(strict_types=1);

final class AccountRepository
{
    private const COLUMNS = 'id, user_id, name, issuer, secret_encrypted, digits, period, algorithm, '
        . 'last_used_step, failed_attempts, locked_until, created_at, updated_at';

    public function __construct(private readonly PDO $pdo)
    {
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function allForUser(int $userId): array
    {
        $statement = $this->pdo->prepare(
            'SELECT ' . self::COLUMNS . ' FROM accounts WHERE user_id = :user_id ORDER BY id ASC'
        );
        $statement->execute([':user_id' => $userId]);

        return $statement->fetchAll();
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findForUser(int $id, int $userId): ?array
    {
        $statement = $this->pdo->prepare(
            'SELECT ' . self::COLUMNS . ' FROM accounts WHERE id = :id AND user_id = :user_id'
        );
        $statement->execute([':id' => $id, ':user_id' => $userId]);
        $row = $statement->fetch();

        return is_array($row) ? $row : null;
    }

    public function countForUser(int $userId): int
    {
        $statement = $this->pdo->prepare('SELECT COUNT(*) FROM accounts WHERE user_id = :user_id');
        $statement->execute([':user_id' => $userId]);

        return (int) $statement->fetchColumn();
    }

    /**
     * @param array{name: string, issuer: string, secret_encrypted: string, digits: int, period: int, algorithm: string} $data
     */
    public function create(int $userId, array $data): int
    {
        $statement = $this->pdo->prepare(
            'INSERT INTO accounts (user_id, name, issuer, secret_encrypted, digits, period, algorithm) '
            . 'VALUES (:user_id, :name, :issuer, :secret_encrypted, :digits, :period, :algorithm)'
        );
        $statement->execute([
            ':user_id' => $userId,
            ':name' => $data['name'],
            ':issuer' => $data['issuer'],
            ':secret_encrypted' => $data['secret_encrypted'],
            ':digits' => $data['digits'],
            ':period' => $data['period'],
            ':algorithm' => $data['algorithm'],
        ]);

        return (int) $this->pdo->lastInsertId();
    }

    public function updateMeta(int $id, int $userId, string $name, string $issuer): bool
    {
        $statement = $this->pdo->prepare(
            "UPDATE accounts SET name = :name, issuer = :issuer, "
            . "updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') "
            . 'WHERE id = :id AND user_id = :user_id'
        );
        $statement->execute([
            ':name' => $name,
            ':issuer' => $issuer,
            ':id' => $id,
            ':user_id' => $userId,
        ]);

        return $statement->rowCount() > 0;
    }

    public function delete(int $id, int $userId): bool
    {
        $statement = $this->pdo->prepare('DELETE FROM accounts WHERE id = :id AND user_id = :user_id');
        $statement->execute([':id' => $id, ':user_id' => $userId]);

        return $statement->rowCount() > 0;
    }

    public function recordSuccess(int $id, int $userId, int $timeStep): void
    {
        $statement = $this->pdo->prepare(
            'UPDATE accounts SET last_used_step = :step, failed_attempts = 0, locked_until = NULL '
            . 'WHERE id = :id AND user_id = :user_id'
        );
        $statement->execute([':step' => $timeStep, ':id' => $id, ':user_id' => $userId]);
    }

    public function recordFailure(int $id, int $userId, int $failedAttempts, ?int $lockedUntil): void
    {
        $statement = $this->pdo->prepare(
            'UPDATE accounts SET failed_attempts = :failed, locked_until = :locked '
            . 'WHERE id = :id AND user_id = :user_id'
        );
        $statement->execute([
            ':failed' => $failedAttempts,
            ':locked' => $lockedUntil,
            ':id' => $id,
            ':user_id' => $userId,
        ]);
    }
}
