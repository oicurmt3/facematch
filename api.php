<?php
declare(strict_types=1);

const GAME_TTL = 604800; // 7 days
const GAME_KEEP = 100;
const ID_PATTERN = '/^[A-Za-z0-9]{6,8}$/';

$secure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
    || ((string) ($_SERVER['SERVER_PORT'] ?? '') === '443');

session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'secure' => $secure,
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

$root = __DIR__;
$gamesDir = $root . '/data/games';
$rateDir = $root . '/data/rate';

ensure_dir($root . '/data');
ensure_dir($gamesDir);
ensure_dir($rateDir);

$action = (string) ($_GET['action'] ?? '');

try {
    if ($action === 'csrf') {
        json_out(['ok' => true, 'csrf' => csrf_token()]);
    }

    if ($action === 'load') {
        rate_limit($rateDir, 'load', 80, 600);
        prune_games($gamesDir);
        $id = (string) ($_GET['id'] ?? '');
        if (!preg_match(ID_PATTERN, $id)) {
            json_out(['ok' => false, 'error' => 'Invalid game id.'], 400);
        }
        $game = read_game($gamesDir, $id);
        if ($game === null) {
            json_out(['ok' => false, 'error' => 'That shared game has expired or was not found.'], 404);
        }
        json_out([
            'ok' => true,
            'id' => $id,
            'game' => $game['game'],
            'score' => $game['score'],
        ]);
    }

    if ($action === 'save') {
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            json_out(['ok' => false, 'error' => 'POST required.'], 405);
        }
        rate_limit($rateDir, 'save', 20, 3600);
        $body = read_json_body();
        $token = (string) ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? ($body['csrf'] ?? ''));
        if (!hash_equals(csrf_token(), $token)) {
            json_out(['ok' => false, 'error' => 'Invalid security token. Refresh and try again.'], 403);
        }

        $game = validate_game($body['game'] ?? null);
        $score = validate_score($body['score'] ?? null, $game);
        prune_games($gamesDir);

        $id = new_game_id($gamesDir);
        $payload = [
            'created' => time(),
            'game' => $game,
            'score' => $score,
        ];
        $path = $gamesDir . '/' . $id . '.json';
        $tmp = $path . '.tmp';
        $json = json_encode($payload, JSON_UNESCAPED_SLASHES);
        if ($json === false || file_put_contents($tmp, $json, LOCK_EX) === false) {
            json_out(['ok' => false, 'error' => 'Could not save the game.'], 500);
        }
        if (!rename($tmp, $path)) {
            @unlink($tmp);
            json_out(['ok' => false, 'error' => 'Could not save the game.'], 500);
        }
        prune_games($gamesDir);
        json_out(['ok' => true, 'id' => $id]);
    }

    json_out(['ok' => false, 'error' => 'Unknown action.'], 400);
} catch (Throwable $e) {
    json_out(['ok' => false, 'error' => 'Server error.'], 500);
}

function json_out(array $payload, int $status = 200): void
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES);
    exit;
}

function csrf_token(): string
{
    if (empty($_SESSION['csrf']) || !is_string($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf'];
}

function ensure_dir(string $dir): void
{
    if (!is_dir($dir) && !mkdir($dir, 0755, true) && !is_dir($dir)) {
        json_out(['ok' => false, 'error' => 'Storage is not writable.'], 500);
    }
}

function read_json_body(): array
{
    $raw = file_get_contents('php://input');
    if ($raw === false || $raw === '') {
        json_out(['ok' => false, 'error' => 'Missing request body.'], 400);
    }
    $data = json_decode($raw, true);
    if (!is_array($data)) {
        json_out(['ok' => false, 'error' => 'Invalid JSON.'], 400);
    }
    return $data;
}

function client_ip(): string
{
    $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    return $ip !== '' ? $ip : '0.0.0.0';
}

function rate_limit(string $dir, string $bucket, int $max, int $window): void
{
    $file = $dir . '/' . hash('sha256', $bucket . '|' . client_ip()) . '.json';
    $now = time();
        $hits = [];
        $fh = fopen($file, 'c+');
        if ($fh === false) {
            return;
        }
        $limited = false;
        try {
            if (!flock($fh, LOCK_EX)) {
                return;
            }
            $raw = stream_get_contents($fh);
            $decoded = is_string($raw) && $raw !== '' ? json_decode($raw, true) : [];
            if (is_array($decoded)) {
                foreach ($decoded as $ts) {
                    if (is_int($ts) && $ts > $now - $window) {
                        $hits[] = $ts;
                    }
                }
            }
            if (count($hits) >= $max) {
                $limited = true;
            } else {
                $hits[] = $now;
                rewind($fh);
                ftruncate($fh, 0);
                fwrite($fh, json_encode($hits));
                fflush($fh);
            }
        } finally {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
        if ($limited) {
            json_out(['ok' => false, 'error' => 'Too many requests. Try again later.'], 429);
        }
}

function allowed_images(): array
{
    $images = [];
    for ($i = 1; $i <= 18; $i++) {
        $images[] = 'image' . $i . '.jpg';
    }
    return $images;
}

function allowed_grids(): array
{
    return ['4x4', '4x5', '6x5', '6x6'];
}

function allowed_speeds(): array
{
    return ['manual', '2000', '1000', '500', '100'];
}

function validate_game($game): array
{
    if (!is_array($game)) {
        json_out(['ok' => false, 'error' => 'Missing game layout.'], 400);
    }
    $grid = (string) ($game['g'] ?? '');
    $mode = (int) ($game['m'] ?? 0);
    $speed = (string) ($game['s'] ?? '');
    $images = $game['i'] ?? null;

    if (!in_array($grid, allowed_grids(), true)) {
        json_out(['ok' => false, 'error' => 'Invalid grid size.'], 400);
    }
    if (!in_array($speed, allowed_speeds(), true)) {
        json_out(['ok' => false, 'error' => 'Invalid flip speed.'], 400);
    }

    [$rows, $cols] = array_map('intval', explode('x', $grid));
    $totalCards = $rows * $cols;
    if ($mode !== 2 && $mode !== 3) {
        json_out(['ok' => false, 'error' => 'Invalid match mode.'], 400);
    }
    if ($mode === 3 && $totalCards < 30) {
        json_out(['ok' => false, 'error' => 'Invalid match mode for this grid.'], 400);
    }
    if ($totalCards % $mode !== 0) {
        json_out(['ok' => false, 'error' => 'Grid does not divide into sets.'], 400);
    }
    if (!is_array($images) || count($images) !== $totalCards) {
        json_out(['ok' => false, 'error' => 'Invalid card layout.'], 400);
    }

    $allowed = allowed_images();
    $counts = [];
    $clean = [];
    foreach ($images as $image) {
        if (!is_string($image) || !in_array($image, $allowed, true)) {
            json_out(['ok' => false, 'error' => 'Invalid card image.'], 400);
        }
        $clean[] = $image;
        $counts[$image] = ($counts[$image] ?? 0) + 1;
    }
    $expectedSets = intdiv($totalCards, $mode);
    if (count($counts) !== $expectedSets) {
        json_out(['ok' => false, 'error' => 'Layout does not match the grid.'], 400);
    }
    foreach ($counts as $count) {
        if ($count !== $mode) {
            json_out(['ok' => false, 'error' => 'Each face must appear the same number of times.'], 400);
        }
    }

    return [
        'g' => $grid,
        'm' => $mode,
        'i' => $clean,
        's' => $speed,
    ];
}

function validate_score($score, array $game): array
{
    if (!is_array($score)) {
        json_out(['ok' => false, 'error' => 'Missing score.'], 400);
    }
    [$rows, $cols] = array_map('intval', explode('x', $game['g']));
    $totalSets = intdiv($rows * $cols, $game['m']);
    $moves = (int) ($score['moves'] ?? -1);
    $sets = (int) ($score['sets'] ?? -1);
    $time = (string) ($score['time'] ?? '');

    if ($moves < 0 || $moves > 9999) {
        json_out(['ok' => false, 'error' => 'Invalid move count.'], 400);
    }
    if ($sets < 0 || $sets > $totalSets) {
        json_out(['ok' => false, 'error' => 'Invalid set count.'], 400);
    }
    if (!preg_match('/^\d{2,4}:[0-5]\d$/', $time)) {
        json_out(['ok' => false, 'error' => 'Invalid time.'], 400);
    }

    return [
        'moves' => $moves,
        'sets' => $sets,
        'total' => $totalSets,
        'time' => $time,
    ];
}

function new_game_id(string $dir): string
{
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
    $max = strlen($alphabet) - 1;
    for ($attempt = 0; $attempt < 12; $attempt++) {
        $id = '';
        for ($i = 0; $i < 7; $i++) {
            $id .= $alphabet[random_int(0, $max)];
        }
        if (!is_file($dir . '/' . $id . '.json')) {
            return $id;
        }
    }
    json_out(['ok' => false, 'error' => 'Could not allocate a game id.'], 500);
}

function read_game(string $dir, string $id): ?array
{
    $path = $dir . '/' . $id . '.json';
    if (!is_file($path)) {
        return null;
    }
    $raw = file_get_contents($path);
    $data = is_string($raw) ? json_decode($raw, true) : null;
    if (!is_array($data) || empty($data['created']) || !is_array($data['game'] ?? null) || !is_array($data['score'] ?? null)) {
        return null;
    }
    if ((time() - (int) $data['created']) > GAME_TTL) {
        @unlink($path);
        return null;
    }
    return $data;
}

function prune_games(string $dir): void
{
    $files = glob($dir . '/*.json') ?: [];
    $now = time();
    $kept = [];
    foreach ($files as $file) {
        $raw = @file_get_contents($file);
        $data = is_string($raw) ? json_decode($raw, true) : null;
        $created = is_array($data) ? (int) ($data['created'] ?? 0) : 0;
        if ($created <= 0 || ($now - $created) > GAME_TTL) {
            @unlink($file);
            continue;
        }
        $kept[] = ['file' => $file, 'created' => $created];
    }
    usort($kept, static function (array $a, array $b): int {
        return $b['created'] <=> $a['created'];
    });
    foreach (array_slice($kept, GAME_KEEP) as $extra) {
        @unlink($extra['file']);
    }
}
