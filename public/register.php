<?php
require_once __DIR__ . '/auth.php';
startSession();
if (!empty($_SESSION['user_id'])) { header('Location: dashboard.php'); exit; }
$error = '';
$login = '';
try {
    $firstAccount = count(getUsers()) === 0;
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        checkCsrf();
        $login = postText('login');
        $password = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';
        $repeat = is_string($_POST['repeat'] ?? null) ? $_POST['repeat'] : '';
        if (!preg_match('/^[A-Za-z0-9_]{3,30}$/', $login)) throw new RuntimeException('Логин: от 3 до 30 латинских букв, цифр или знаков подчёркивания.');
        if (strlen($password) < 6 || strlen($password) > 72) throw new RuntimeException('Пароль должен содержать от 6 до 72 байт.');
        if ($password !== $repeat) throw new RuntimeException('Пароли не совпадают.');
        $hash = password_hash($password, PASSWORD_DEFAULT);
        changeUsers(function($users) use ($login, $hash) {
            foreach ($users as $user) if (strcasecmp($user['login'], $login) === 0) throw new RuntimeException('Этот логин уже занят.');
            // Первый аккаунт создаёт администратора. Остальным роль назначает только администратор.
            $users[] = ['id' => bin2hex(random_bytes(12)), 'login' => $login, 'password_hash' => $hash, 'role' => empty($users) ? 'admin' : 'user', 'date' => date('Y-m-d H:i:s')];
            return $users;
        });
        $_SESSION['registered'] = true;
        header('Location: login.php'); exit;
    }
} catch (Throwable $exception) { $error = $exception->getMessage(); }
pageStart('Регистрация');
?>
<main class="auth-card">
    <span class="eyebrow">НОВЫЙ АККАУНТ</span><h1>Регистрация</h1><p class="muted">Создайте аккаунт, чтобы открыть личный кабинет.</p>
    <?php if ($firstAccount ?? false): ?><p class="info">Первый аккаунт получит роль администратора. Следующие аккаунты создаются с ролью пользователя.</p><?php endif; ?>
    <?php if ($error): ?><p class="error" role="alert"><?= e($error) ?></p><?php endif; ?>
    <form method="post">
        <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
        <label for="login">Логин</label><input id="login" name="login" value="<?= e($login) ?>" autocomplete="username" required placeholder="Например, arina">
        <label for="password">Пароль</label><input id="password" name="password" type="password" autocomplete="new-password" required><small>Минимум 6 символов. Для задания используйте отдельный пароль.</small>
        <label for="repeat">Повторите пароль</label><input id="repeat" name="repeat" type="password" autocomplete="new-password" required>
        <button class="primary" type="submit">Создать аккаунт</button>
    </form>
    <p class="auth-link">Уже есть аккаунт? <a href="login.php">Войти</a></p>
</main>
<?php pageEnd(); ?>
