<?php
require_once __DIR__ . '/auth.php';
// Скачивать список могут только модератор и администратор.
requireStaff();
try { $users = getUsers(); }
catch (Throwable $exception) { http_response_code(500); exit('Не удалось прочитать пользователей.'); }
header('Content-Type: text/csv; charset=UTF-8');
header('Content-Disposition: attachment; filename="users_export.csv"');
header('X-Content-Type-Options: nosniff');
$output = fopen('php://output', 'w');
fwrite($output, "\xEF\xBB\xBF"); // BOM помогает Excel правильно открыть UTF-8.
fputcsv($output, ['login', 'hash', 'role', 'date'], ';', '"', '');
foreach ($users as $user) {
    fputcsv($output, [$user['login'], $user['password_hash'], $user['role'], $user['date'] ?? ''], ';', '"', '');
}
fclose($output);
exit;
