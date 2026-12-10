<?php
require_once __DIR__ . '/auth.php';
$user = requireAuth();
pageStart('Мой профиль', $user);
?>
<main class="workspace">
    <span class="eyebrow">ЛИЧНЫЙ КАБИНЕТ</span><h1>Здравствуйте, <?= e($user['login']) ?>!</h1><p class="muted">Здесь собраны данные вашего аккаунта и доступные разделы.</p>
    <div class="profile-grid">
        <section class="card"><div class="avatar" aria-hidden="true"><?= e(strtoupper(substr($user['login'], 0, 1))) ?></div><h2><?= e($user['login']) ?></h2><span class="role <?= e($user['role']) ?>"><?= e(ROLES[$user['role']]) ?></span><p class="muted">Дата регистрации:<br><strong><?= e(displayDate($user['date'] ?? null)) ?></strong></p><p class="muted">Вы вошли в систему. Доступ определяется ролью вашего аккаунта.</p></section>
        <section class="card"><h2>Ваши возможности</h2><ul class="features"><li>Просмотр своего профиля</li><li>Вход и безопасный выход из системы</li><?php if (in_array($user['role'], ['moderator','admin'], true)): ?><li>Просмотр всех пользователей</li><?php endif; ?><?php if ($user['role'] === 'admin'): ?><li>Изменение ролей пользователей</li><li>Удаление других аккаунтов</li><?php endif; ?></ul>
        <?php if (in_array($user['role'], ['moderator','admin'], true)): ?><a class="button primary" href="users.php">Открыть пользователей</a><?php endif; ?></section>
    </div>
    <form class="logout-form" method="post" action="logout.php"><input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>"><button class="secondary" type="submit">Выйти из системы</button></form>
</main>
<?php pageEnd(); ?>
