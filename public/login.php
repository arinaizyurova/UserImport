<?php
require_once __DIR__ . '/auth.php';
startSession();
if (!empty($_SESSION['user_id'])) { requireAuth(); header('Location: dashboard.php'); exit; }
$error = '';
$login = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        checkCsrf();
        $login = postText('login');
        $password = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';
        $user = findUserByLogin($login);
        if (!$user || !password_verify($password, $user['password_hash'])) throw new RuntimeException('Неверный логин или пароль.');
        session_regenerate_id(true);
        $_SESSION['user_id'] = $user['id'];
        $_SESSION['user_login'] = $user['login'];
        $_SESSION['user_role'] = $user['role'];
        $_SESSION['csrf'] = bin2hex(random_bytes(24));
        header('Location: dashboard.php'); exit;
    } catch (Throwable $exception) { $error = $exception->getMessage(); }
}
$registered = !empty($_SESSION['registered']);
unset($_SESSION['registered']);
pageStart('Вход');
?>
<main class="auth-card">
    <span class="eyebrow">С ВОЗВРАЩЕНИЕМ</span><h1>Вход в систему</h1><p class="muted">Введите данные своего аккаунта.</p>
    <?php if ($registered): ?><p class="success" role="status">Регистрация завершена. Теперь можно войти.</p><?php endif; ?>
    <?php if ($error): ?><p class="error" role="alert"><?= e($error) ?></p><?php endif; ?>
    <form method="post">
        <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
        <label for="login">Логин</label><input id="login" name="login" value="<?= e($login) ?>" autocomplete="username" required>
        <label for="password">Пароль</label><input id="password" name="password" type="password" autocomplete="current-password" required>
        <button class="primary" type="submit">Войти</button>
    </form>
    <p class="auth-link">Нет аккаунта? <a href="register.php">Зарегистрироваться</a></p>
</main>
<?php pageEnd(); ?>
