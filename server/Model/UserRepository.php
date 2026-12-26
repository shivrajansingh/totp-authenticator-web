<?php
declare(strict_types=1);

final class UserRepository
{
    public function __construct(private readonly PDO $pdo)
    {
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findById(int $id): ?array
    {
        $statement = $this->pdo->prepare('SELECT id, name, email, password_hash, created_at FROM users WHERE id = :id');
        $statement->execute([':id' => $id]);
        $row = $statement->fetch();

        return is_array($row) ? $row : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findByEmail(string $email): ?array
    {
        $statement = $this->pdo->prepare('SELECT id, name, email, password_hash, created_at FROM users WHERE email = :email COLLATE NOCASE');
        $statement->execute([':email' => $email]);
        $row = $statement->fetch();

        return is_array($row) ? $row : null;
    }

    public function create(string $name, string $email, string $passwordHash): int
    {
        $statement = $this->pdo->prepare(
            'INSERT INTO users (name, email, password_hash) VALUES (:name, :email, :password_hash)'
        );
        $statement->execute([
            ':name' => $name,
            ':email' => $email,
            ':password_hash' => $passwordHash,
        ]);

        return (int) $this->pdo->lastInsertId();
    }

    public function updateProfile(int $id, string $name, string $passwordHash): void
    {
        $statement = $this->pdo->prepare(
            'UPDATE users SET name = :name, password_hash = :password_hash WHERE id = :id'
        );
        $statement->execute([
            ':name' => $name,
            ':password_hash' => $passwordHash,
            ':id' => $id,
        ]);
    }

    public function updatePasswordHash(int $id, string $passwordHash): void
    {
        $statement = $this->pdo->prepare('UPDATE users SET password_hash = :password_hash WHERE id = :id');
        $statement->execute([
            ':password_hash' => $passwordHash,
            ':id' => $id,
        ]);
    }
}
