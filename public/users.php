<?php
require_once __DIR__ . '/auth.php';
$actor = requireStaff();
$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Проверка на сервере обязательна: скрытой кнопки недостаточно.
    $actor = requireAdmin();
    try {
        checkCsrf();
        $targetId = postText('user_id');
        $action = postText('action');
        $newRole = postText('role');
        changeUsers(function($users) use ($actor, $targetId, $action, $newRole) {
            $targetIndex = null;
            $actualActor = null;
            $adminCount = 0;
            foreach ($users as $i => $user) {
                if ($user['id'] === $actor['id']) $actualActor = $user;
                if ($user['id'] === $targetId) $targetIndex = $i;
                if ($user['role'] === 'admin') $adminCount++;
            }
            if (!$actualActor || $actualActor['role'] !== 'admin') throw new RuntimeException('У вас больше нет прав администратора.');
            if ($targetIndex === null) throw new RuntimeException('Пользователь не найден.');
            $target = $users[$targetIndex];
            if ($action === 'delete') {
                if ($targetId === $actor['id']) throw new RuntimeException('Администратор не может удалить сам себя.');
                if ($target['role'] === 'admin' && $adminCount <= 1) throw new RuntimeException('Нельзя удалить последнего администратора.');
                unset($users[$targetIndex]);
            } elseif ($action === 'change_role') {
                if (!isset(ROLES[$newRole])) throw new RuntimeException('Выберите существующую роль.');
                if ($target['role'] === 'admin' && $newRole !== 'admin' && $adminCount <= 1) throw new RuntimeException('Нельзя понизить роль последнего администратора.');
                $users[$targetIndex]['role'] = $newRole;
            } else { throw new RuntimeException('Неизвестное действие.'); }
            return $users;
        });
        $_SESSION['notice'] = $action === 'delete' ? 'Пользователь полностью удалён.' : 'Роль пользователя обновлена.';
        header('Location: dashboard.php');
        // Если права сохранены, остаёмся на странице управления.
        foreach (getUsers() as $updated) if ($updated['id'] === $actor['id'] && in_array($updated['role'], ['admin','moderator'], true)) header('Location: users.php');
        exit;
    } catch (Throwable $exception) { $error = $exception->getMessage(); }
}
$users = getUsers();
$notice = $_SESSION['notice'] ?? '';
unset($_SESSION['notice']);
pageStart('Пользователи', $actor);
?>
<main class="workspace">
    <div class="page-heading"><div><span class="eyebrow">УПРАВЛЕНИЕ ДОСТУПОМ</span><h1>Пользователи</h1></div><span class="counter">Всего: <?= count($users) ?></span></div>
    <p class="muted"><?= $actor['role'] === 'admin' ? 'Меняйте роли и удаляйте аккаунты. Собственный аккаунт удалить нельзя.' : 'Вам доступен просмотр списка. Изменять роли и удалять аккаунты может только администратор.' ?></p>
    <?php if ($notice): ?><p class="success" role="status"><?= e($notice) ?></p><?php endif; ?>
    <?php if ($error): ?><p class="error" role="alert"><?= e($error) ?></p><?php endif; ?>
    <div class="csv-toolbar"><a class="button secondary" href="export.php">Скачать пользователей CSV</a><?php if ($actor['role'] === 'admin'): ?><a class="button primary" href="import.php">Импортировать CSV</a><?php endif; ?></div>
    <div class="card table-scroll"><table><thead><tr><th>Логин</th><th>Роль</th><th>Дата регистрации</th><?php if ($actor['role'] === 'admin'): ?><th>Изменить роль</th><th>Удалить</th><?php endif; ?></tr></thead><tbody>
    <?php foreach ($users as $item): ?>
        <tr><td><strong><?= e($item['login']) ?></strong><?php if ($item['id'] === $actor['id']): ?><span class="you">Это вы</span><?php endif; ?></td><td><span class="role <?= e($item['role']) ?>"><?= e(ROLES[$item['role']]) ?></span></td><td class="registration-date"><?= e(displayDate($item['date'] ?? null)) ?></td>
        <?php if ($actor['role'] === 'admin'): ?>
            <td><form method="post" class="role-form"><input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>"><input type="hidden" name="user_id" value="<?= e($item['id']) ?>"><input type="hidden" name="action" value="change_role"><select name="role" aria-label="Роль для <?= e($item['login']) ?>"><?php foreach (ROLES as $key => $label): ?><option value="<?= e($key) ?>" <?= $item['role'] === $key ? 'selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select><button class="small-button" type="submit">Сохранить</button></form></td>
            <td><?php if ($item['id'] !== $actor['id']): ?><form method="post" data-delete><input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>"><input type="hidden" name="user_id" value="<?= e($item['id']) ?>"><input type="hidden" name="action" value="delete"><button class="danger" type="submit">Удалить</button></form><?php else: ?><span class="muted">Недоступно</span><?php endif; ?></td>
        <?php endif; ?></tr>
    <?php endforeach; ?>
    </tbody></table></div>
    <a class="back-link" href="dashboard.php">Вернуться в кабинет</a>
</main>
<script>document.querySelectorAll('[data-delete]').forEach(function(form) { form.addEventListener('submit', function(event) { if (!confirm('Полностью удалить этого пользователя?')) event.preventDefault(); }); });</script>
<?php pageEnd(); ?>
