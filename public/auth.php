<?php
date_default_timezone_set('Europe/Moscow');
// Общие функции регистрации, входа и проверки прав.
const USERS_FILE = __DIR__ . '/../data/users.json';
const ROLES = ['user' => 'Пользователь', 'moderator' => 'Модератор', 'admin' => 'Администратор'];

function startSession(): void {
    if (session_status() === PHP_SESSION_NONE) {
        session_name('pr8_session');
        session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax', 'path' => '/']);
        session_start();
    }
    header('Cache-Control: no-store');
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(24));
}
function e(string $text): string { return htmlspecialchars($text, ENT_QUOTES, 'UTF-8'); }
function postText(string $key): string { return is_string($_POST[$key] ?? null) ? trim($_POST[$key]) : ''; }
function displayDate(?string $date): string {
    if (!$date) return 'Не указана';
    try { return (new DateTimeImmutable($date))->format('d.m.Y H:i:s'); }
    catch (Throwable $exception) { return 'Не указана'; }
}
function checkCsrf(): void {
    if (!hash_equals($_SESSION['csrf'], postText('csrf'))) throw new RuntimeException('Обновите страницу и повторите действие.');
}

// JSON расположен вне публичной папки: пароли-хеши нельзя скачать по URL.
function readUsers($file): array {
    $json = stream_get_contents($file);
    $users = trim($json) === '' ? [] : json_decode($json, true, 512, JSON_THROW_ON_ERROR);
    if (!is_array($users) || !array_is_list($users)) throw new RuntimeException('Неверный формат пользователей.');
    foreach ($users as $user) {
        if (!is_array($user) || !is_string($user['id'] ?? null) || !is_string($user['login'] ?? null) ||
            !is_string($user['password_hash'] ?? null) || !is_string($user['role'] ?? null) || !isset(ROLES[$user['role']])) {
            throw new RuntimeException('Неверный формат пользователя.');
        }
    }
    return $users;
}
function getUsers(): array {
    $file = fopen(USERS_FILE, 'c+');
    if (!$file) throw new RuntimeException('Не удалось открыть хранилище пользователей.');
    try {
        if (!flock($file, LOCK_SH)) throw new RuntimeException('Хранилище недоступно.');
        return readUsers($file);
    } finally { flock($file, LOCK_UN); fclose($file); }
}

// Читаем, меняем и записываем пользователей под одной блокировкой файла.
function changeUsers(callable $change): void {
    $file = fopen(USERS_FILE, 'c+');
    if (!$file) throw new RuntimeException('Не удалось открыть хранилище пользователей.');
    try {
        if (!flock($file, LOCK_EX)) throw new RuntimeException('Хранилище недоступно.');
        $users = readUsers($file);
        $updated = $change($users);
        $json = json_encode(array_values($updated), JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR);
        rewind($file);
        if (!ftruncate($file, 0) || fwrite($file, $json) !== strlen($json) || !fflush($file)) throw new RuntimeException('Не удалось сохранить пользователей.');
    } finally { flock($file, LOCK_UN); fclose($file); }
}
function findUserByLogin(string $login): ?array {
    foreach (getUsers() as $user) if (strcasecmp($user['login'], $login) === 0) return $user;
    return null;
}
function requireAuth(): array {
    startSession();
    // Проверяем актуальную роль в JSON, а не только старое значение в сессии.
    foreach (getUsers() as $user) {
        if ($user['id'] === ($_SESSION['user_id'] ?? '')) {
            $_SESSION['user_login'] = $user['login'];
            $_SESSION['user_role'] = $user['role'];
            return $user;
        }
    }
    unset($_SESSION['user_id'], $_SESSION['user_login'], $_SESSION['user_role']);
    header('Location: login.php'); exit;
}
function requireStaff(): array {
    $user = requireAuth();
    if (!in_array($user['role'], ['moderator', 'admin'], true)) forbidden();
    return $user;
}
function requireAdmin(): array {
    $user = requireAuth();
    if ($user['role'] !== 'admin') forbidden();
    return $user;
}
function forbidden(): void {
    http_response_code(403);
    echo '<!doctype html><html lang="ru"><meta charset="utf-8"><title>Доступ запрещён</title><link rel="stylesheet" href="style.css"><main class="auth-card"><h1>Доступ запрещён</h1><p>У вашей роли нет прав на это действие.</p><a href="dashboard.php">Вернуться в кабинет</a></main></html>';
    exit;
}
function pageStart(string $title, ?array $user = null): void {
    echo '<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>'.e($title).' — Личный кабинет</title><link rel="stylesheet" href="style.css"></head><body>';
    echo '<header><a class="brand" href="dashboard.php"><span>ЛК</span>Личный кабинет</a>';
    if ($user) echo '<nav><a href="dashboard.php">Мой профиль</a>'.(in_array($user['role'], ['moderator','admin'], true) ? '<a href="users.php">Пользователи</a>' : '').'</nav><span class="header-user">'.e($user['login']).'</span>';
    echo '</header>';
}
function pageEnd(): void { echo '</body></html>'; }
