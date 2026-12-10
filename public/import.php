<?php
require_once __DIR__ . '/auth.php';
// Проверка действует и для открытия страницы, и для отправки файла напрямую.
$actor = requireAdmin();
$errors = [];
$result = $_SESSION['import_result'] ?? null;
unset($_SESSION['import_result']);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        checkCsrf();
        $upload = $_FILES['csv_file'] ?? null;
        if (!$upload || !is_int($upload['error']) || $upload['error'] !== UPLOAD_ERR_OK) throw new RuntimeException('Выберите CSV-файл для импорта.');
        if (!is_string($upload['name']) || strtolower(pathinfo($upload['name'], PATHINFO_EXTENSION)) !== 'csv') throw new RuntimeException('Нужен файл с расширением .csv.');
        if ($upload['size'] > 1024 * 1024) throw new RuntimeException('Файл должен быть не больше 1 МБ.');
        if (!is_uploaded_file($upload['tmp_name'])) throw new RuntimeException('Файл не был загружен.');
        $file = fopen($upload['tmp_name'], 'r');
        if (!$file) throw new RuntimeException('Не удалось прочитать файл.');
        $newUsers = [];
        $knownLogins = [];
        try {
            // Удаляем UTF-8 BOM, если он присутствует перед заголовком.
            $prefix = fread($file, 3);
            if ($prefix !== "\xEF\xBB\xBF") rewind($file);
            $header = fgetcsv($file, 0, ';', '"', '');
            if ($header !== ['login', 'hash', 'role', 'date']) throw new RuntimeException('Первая строка должна быть: login;hash;role;date.');
            $line = 1;
            while (($row = fgetcsv($file, 0, ';', '"', '')) !== false) {
                $line++;
                if ($row === [null]) continue;
                if (count($newUsers) >= 500) throw new RuntimeException('За один раз можно импортировать не больше 500 пользователей.');
                if (count($row) !== 4) { $errors[] = "Строка {$line}: нужно ровно четыре столбца."; continue; }
                [$login, $hash, $role, $date] = array_map('trim', $row);
                if (!preg_match('/^[A-Za-z0-9_]{3,30}$/', $login)) { $errors[] = "Строка {$line}: неправильный логин."; continue; }
                if (password_get_info($hash)['algoName'] === 'unknown') { $errors[] = "Строка {$line}: в столбце hash нужен хеш password_hash, а не обычный пароль."; continue; }
                if (!isset(ROLES[$role])) { $errors[] = "Строка {$line}: роль должна быть user, moderator или admin."; continue; }
                if ($date !== '') {
                    $parsed = DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $date);
                    if (!$parsed || $parsed->format('Y-m-d H:i:s') !== $date) { $errors[] = "Строка {$line}: дата должна иметь формат ГГГГ-ММ-ДД ЧЧ:ММ:СС."; continue; }
                }
                $key = strtolower($login);
                if (isset($knownLogins[$key])) { $errors[] = "Строка {$line}: логин {$login} повторяется внутри файла."; continue; }
                $knownLogins[$key] = true;
                $newUsers[] = ['id' => bin2hex(random_bytes(12)), 'login' => $login, 'password_hash' => $hash, 'role' => $role, 'date' => $date === '' ? null : $date];
            }
        } finally { fclose($file); }
        if (!$newUsers && !$errors) $errors[] = 'В файле нет пользователей для импорта.';
        if (!$errors) {
            // Проверка уникальности и запись выполняются под общей блокировкой.
            changeUsers(function($users) use ($newUsers, $actor) {
                $hasRights = false;
                foreach ($users as $existing) if ($existing['id'] === $actor['id'] && $existing['role'] === 'admin') $hasRights = true;
                if (!$hasRights) throw new RuntimeException('У вас больше нет прав администратора.');
                foreach ($newUsers as $imported) {
                    foreach ($users as $existing) {
                        if (strcasecmp($existing['login'], $imported['login']) === 0) throw new RuntimeException('Логин ' . $imported['login'] . ' уже существует. Пользователи не перезаписаны.');
                    }
                }
                return array_merge($users, $newUsers);
            });
            $_SESSION['import_result'] = count($newUsers);
            header('Location: import.php'); exit;
        }
    } catch (Throwable $exception) { $errors[] = $exception->getMessage(); }
}
pageStart('Импорт пользователей', $actor);
?>
<main class="workspace import-workspace">
    <span class="eyebrow">РАБОТА С ФАЙЛАМИ</span><h1>Импорт пользователей</h1><p class="muted">Добавьте новые аккаунты из CSV-файла. Существующие пользователи останутся без изменений.</p>
    <?php if ($result !== null): ?><p class="success" role="status">Импорт завершён. Добавлено пользователей: <?= (int)$result ?>.</p><?php endif; ?>
    <?php if ($errors): ?><div class="error" role="alert"><strong>Импорт не выполнен. Ни один пользователь из файла не добавлен.</strong><ul><?php foreach ($errors as $error): ?><li><?= e($error) ?></li><?php endforeach; ?></ul></div><?php endif; ?>
    <section class="card"><h2>Загрузить CSV</h2><form method="post" enctype="multipart/form-data">
        <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
        <label for="csv_file">Файл пользователей</label><input id="csv_file" type="file" name="csv_file" accept=".csv" required><small>До 1 МБ. Разделитель — точка с запятой. Кодировка — UTF-8.</small>
        <button type="submit" class="primary import-button">Импортировать</button>
    </form></section>
    <section class="card csv-help"><h2>Структура файла</h2><pre>login;hash;role;date</pre><ul class="features"><li><b>login</b> — уникальный логин, 3–30 латинских букв, цифр или знаков подчёркивания.</li><li><b>hash</b> — готовый хеш пароля, созданный password_hash.</li><li><b>role</b> — user, moderator или admin.</li><li><b>date</b> — дата регистрации, например 2026-12-08 14:30:00.</li></ul><p class="muted">Если в файле есть ошибка или повторяющийся логин, импорт целиком отменяется. Пустая дата допустима для старых аккаунтов, у которых она не сохранилась.</p></section>
    <a class="back-link" href="users.php">Вернуться к пользователям</a>
</main>
<?php pageEnd(); ?>
