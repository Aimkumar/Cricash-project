<?php
declare(strict_types=1);

session_start();

// ============================================================================
// 1. TRANSPORT & SECURITY LAYER (CORS, JSON Headers, Safe Error Handling)
// ============================================================================
$allowedOriginsEnv = trim((string)(getenv('ALLOWED_ORIGINS') ?: ''));
$allowedOrigins    = $allowedOriginsEnv !== ''
    ? array_values(array_filter(array_map('trim', explode(',', $allowedOriginsEnv)), static fn($v) => $v !== ''))
    : [];

$origin = trim((string)($_SERVER['HTTP_ORIGIN'] ?? ''));
if ($origin !== '') {
    if (empty($allowedOrigins) || in_array($origin, $allowedOrigins, true)) {
        header('Access-Control-Allow-Origin: ' . $origin);
        header('Access-Control-Allow-Credentials: true');
    }
} else {
    header('Access-Control-Allow-Origin: *');
}

header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With');
header('Vary: Origin');

if (strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET')) === 'OPTIONS') {
    http_response_code(204);
    exit;
}

function respondJson(bool $ok, string $message, array $extra = [], int $statusCode = 200): void {
    if (!headers_sent()) {
        http_response_code($statusCode);
        header('Content-Type: application/json; charset=utf-8');
    }
    echo json_encode(array_merge([
        'ok'      => $ok,
        'message' => $message,
    ], $extra), JSON_UNESCAPED_UNICODE);
    exit;
}

// Database Connection (TiDB Cloud + SSL/TLS)
$host    = getenv('DB_HOST') ?: 'localhost';
$port    = (int)(getenv('DB_PORT') ?: 4000);
$db      = getenv('DB_NAME') ?: 'test';
$user    = getenv('DB_USER') ?: 'root';
$pass    = getenv('DB_PASS') ?: '';
$charset = 'utf8mb4';
$sslCa   = getenv('DB_SSL_CA') ?: '/etc/ssl/certs/ca-certificates.crt';

$dsn = "mysql:host=$host;port=$port;dbname=$db;charset=$charset";

$options = [
    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES   => false,
];

if (is_readable($sslCa)) {
    $options[PDO::MYSQL_ATTR_SSL_CA] = $sslCa;
}

try {
    $pdo = new PDO($dsn, $user, $pass, $options);
} catch (\PDOException $e) {
    error_log('DB Connection Error: ' . $e->getMessage());
    $debugDb = strtolower((string)(getenv('APP_DEBUG') ?: 'false')) === 'true';
    $errMsg  = $debugDb ? 'Database connection failed: ' . $e->getMessage() : 'Database service unavailable.';
    respondJson(false, $errMsg, [], 500);
}

// ============================================================================
// 2. REQUEST NORMALIZER (JSON + Form POST/GET + Frontend Route Mapping)
// ============================================================================
function normalizeRequest(array $get, array $post, string $rawBody, string $requestUri, array $routeMap): array {
    $jsonData = json_decode($rawBody, true);
    if (!is_array($jsonData)) {
        $jsonData = [];
    }

    $data = array_merge($get, $post, $jsonData);

    $path      = parse_url($requestUri, PHP_URL_PATH) ?: '/';
    $cleanPath = strtolower(trim($path, '/'));
    $cleanPath = preg_replace('#(^|/)index\.php$#i', '', $cleanPath);
    $cleanPath = trim((string)$cleanPath, '/');

    $action = strtolower(trim((string)($data['action'] ?? '')));
    if ($action === '' && isset($routeMap[$cleanPath])) {
        $action = $routeMap[$cleanPath];
    }

    return [
        'data'   => $data,
        'action' => $action,
        'path'   => $cleanPath,
    ];
}

$routeActionMap = [
    ''                    => 'status',
    'mobile'              => 'mobile_home',
    'mobile/login'        => 'login',
    'mobile/register'     => 'register',
    'mobile/myprofile'    => 'profile',
    'mobile/profile'      => 'profile',
    'mobile/games'        => 'games',
    'mobile/cricket'      => 'games',
    'mobile/bet'          => 'play_game',
    'mobile/play'         => 'play_game',
    'mobile/withdraw'     => 'withdraw',
    'mobile/transactions' => 'transactions',
    'mobile/history'      => 'transactions',
    'mobile/deposit'      => 'deposit',
    'mobile/logout'       => 'logout',
];

$normalized = normalizeRequest(
    $_GET,
    $_POST,
    (string)file_get_contents('php://input'),
    (string)($_SERVER['REQUEST_URI'] ?? '/'),
    $routeActionMap
);

$inputData = $normalized['data'];
$action    = $normalized['action'];

$availableGames = [
    'cricket_bet'  => ['label' => 'Cricket Bet', 'multiplier' => 2.0],
    'dragon_tiger' => ['label' => 'Dragon Tiger', 'multiplier' => 2.0],
];

function requirePostMethod(string $actionName): void {
    if (strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET')) !== 'POST') {
        respondJson(false, "Use POST method for {$actionName}.", [], 405);
    }
}

function parsePositiveMoney(array $data, array $keys): float {
    foreach ($keys as $key) {
        if (array_key_exists($key, $data) && $data[$key] !== '' && $data[$key] !== null) {
            if (!is_numeric($data[$key])) {
                return 0.00;
            }
            return round((float)$data[$key], 2);
        }
    }
    return 0.00;
}

// ============================================================================
// 3. AUTH & GUARD LAYER (Bearer Token / Session + requireAuth)
// ============================================================================
function hasColumn(PDO $pdo, string $table, string $column): bool {
    static $cache = [];
    $key = $table . '.' . $column;
    if (isset($cache[$key])) {
        return $cache[$key];
    }
    try {
        $stmt = $pdo->prepare("SHOW COLUMNS FROM `$table` LIKE ?");
        $stmt->execute([$column]);
        $cache[$key] = (bool)$stmt->fetch();
    } catch (\Throwable $e) {
        $cache[$key] = false;
    }
    return $cache[$key];
}

function getBearerToken(): string {
    $authHeader = $_SERVER['HTTP_AUTHORIZATION']
        ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION']
        ?? '';
    if (preg_match('/Bearer\s+(\S+)/i', $authHeader, $matches)) {
        return trim($matches[1]);
    }
    return '';
}

function resolveAuthenticatedUserId(PDO $pdo, array $inputData): int {
    $hasTokenCol = hasColumn($pdo, 'users', 'api_token');

    $bearer = getBearerToken();
    if ($bearer !== '' && $hasTokenCol) {
        $stmt = $pdo->prepare('SELECT id FROM users WHERE api_token = ? LIMIT 1');
        $stmt->execute([$bearer]);
        $row = $stmt->fetch();
        if ($row) {
            return (int)$row['id'];
        }
    }

    if (!empty($inputData['token']) && $hasTokenCol) {
        $stmt = $pdo->prepare('SELECT id FROM users WHERE api_token = ? LIMIT 1');
        $stmt->execute([trim((string)$inputData['token'])]);
        $row = $stmt->fetch();
        if ($row) {
            return (int)$row['id'];
        }
    }

    if (isset($_SESSION['user_id']) && (int)$_SESSION['user_id'] > 0) {
        return (int)$_SESSION['user_id'];
    }

    return 0;
}

function requireAuth(PDO $pdo, array $inputData): int {
    $userId = resolveAuthenticatedUserId($pdo, $inputData);
    if ($userId <= 0) {
        respondJson(false, 'Unauthorized. Login or send a valid token.', [], 401);
    }
    return $userId;
}

// ============================================================================
// 4. DOMAIN & LEDGER SERVICE LAYER (Atomic FOR UPDATE + Transactions Log)
// ============================================================================
function logTransactionSafe(
    PDO $pdo,
    int $userId,
    string $type,
    float $amount,
    float $balanceAfter,
    string $meta = ''
): void {
    try {
        $stmt = $pdo->prepare(
            'INSERT INTO transactions (user_id, type, amount, balance_after, meta) VALUES (?, ?, ?, ?, ?)'
        );
        $stmt->execute([$userId, $type, $amount, $balanceAfter, $meta]);
    } catch (\Throwable $e) {
        error_log('Transaction log skipped/failed: ' . $e->getMessage());
    }
}

function mutateBalanceAtomic(
    PDO $pdo,
    int $userId,
    float $deltaAmount,
    float $minRequiredBefore,
    string $txType,
    float $txAmount,
    string $txMeta
): float {
    $pdo->beginTransaction();
    try {
        $stmt = $pdo->prepare('SELECT balance FROM users WHERE id = ? FOR UPDATE');
        $stmt->execute([$userId]);
        $user = $stmt->fetch();

        if (!$user) {
            throw new \RuntimeException('User not found.');
        }

        $currentBalance = round((float)$user['balance'], 2);
        if ($currentBalance < $minRequiredBefore) {
            throw new \RuntimeException('Insufficient balance.');
        }

        $newBalance = round($currentBalance + $deltaAmount, 2);
        if ($newBalance < 0) {
            throw new \RuntimeException('Insufficient balance.');
        }

        $upd = $pdo->prepare('UPDATE users SET balance = ? WHERE id = ?');
        $upd->execute([$newBalance, $userId]);

        logTransactionSafe($pdo, $userId, $txType, $txAmount, $newBalance, $txMeta);

        $pdo->commit();
        return $newBalance;
    } catch (\Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }
}

// ============================================================================
// 5. ACTION DISPATCHER
// ============================================================================

// Status / Mobile Home
if ($action === 'status' || $action === 'ping' || $action === 'mobile_home') {
    respondJson(true, 'Cricash API ready.', [
        'routes' => [
            '/mobile',
            '/mobile/login',
            '/mobile/register',
            '/mobile/myProfile',
            '/mobile/games',
            '/mobile/bet',
            '/mobile/withdraw',
            '/mobile/transactions',
            '/mobile/deposit',
            '/mobile/logout',
        ],
        'actions' => ['login', 'register', 'profile', 'balance', 'games', 'play_game', 'withdraw', 'transactions', 'deposit', 'logout'],
        'games'   => $availableGames,
    ]);
}

// Register
if ($action === 'register') {
    requirePostMethod('register');

    $username = trim((string)($inputData['username'] ?? ''));
    $password = (string)($inputData['password'] ?? '');

    if ($username === '' || strlen($password) < 4) {
        respondJson(false, 'Username and password (min 4 chars) are required.', [], 400);
    }

    $chk = $pdo->prepare('SELECT id FROM users WHERE username = ? LIMIT 1');
    $chk->execute([$username]);
    if ($chk->fetch()) {
        respondJson(false, 'Username already exists.', [], 409);
    }

    $hash        = password_hash($password, PASSWORD_DEFAULT);
    $hasTokenCol = hasColumn($pdo, 'users', 'api_token');
    $token       = $hasTokenCol ? bin2hex(random_bytes(32)) : null;

    if ($hasTokenCol) {
        $ins = $pdo->prepare('INSERT INTO users (username, password, balance, api_token) VALUES (?, ?, 0.00, ?)');
        $ins->execute([$username, $hash, $token]);
    } else {
        $ins = $pdo->prepare('INSERT INTO users (username, password, balance) VALUES (?, ?, 0.00)');
        $ins->execute([$username, $hash]);
    }

    $newId = (int)$pdo->lastInsertId();
    session_regenerate_id(true);
    $_SESSION['user_id'] = $newId;

    respondJson(true, 'Registration successful.', [
        'user' => [
            'id'       => $newId,
            'username' => $username,
            'balance'  => 0.00,
        ],
        'token' => $token,
    ], 201);
}

// Login (with lazy hash migration into password_hash column)
if ($action === 'login') {
    requirePostMethod('login');

    $username = trim((string)($inputData['username'] ?? ''));
    $password = (string)($inputData['password'] ?? '');

    if ($username === '' || $password === '') {
        respondJson(false, 'Username and password are required.', [], 400);
    }

    $hasHashCol = hasColumn($pdo, 'users', 'password_hash');

    if ($hasHashCol) {
        $stmt = $pdo->prepare('SELECT id, username, password, password_hash, balance FROM users WHERE username = ? LIMIT 1');
    } else {
        $stmt = $pdo->prepare('SELECT id, username, password, balance FROM users WHERE username = ? LIMIT 1');
    }
    $stmt->execute([$username]);
    $userData = $stmt->fetch();

    if (!$userData) {
        respondJson(false, 'Invalid username or password.', [], 401);
    }

    $storedHash = $hasHashCol ? trim((string)($userData['password_hash'] ?? '')) : '';
    $plainPass  = (string)($userData['password'] ?? '');
    $userId     = (int)$userData['id'];
    $isValid    = false;

    if ($storedHash !== '') {
        $isValid = password_verify($password, $storedHash);
    } elseif ($plainPass !== '' && hash_equals($plainPass, $password)) {
        $isValid = true;
        if ($hasHashCol) {
            $newHash  = password_hash($password, PASSWORD_DEFAULT);
            $saveHash = $pdo->prepare('UPDATE users SET password_hash = ? WHERE id = ?');
            $saveHash->execute([$newHash, $userId]);
        }
    }

    if (!$isValid) {
        respondJson(false, 'Invalid username or password.', [], 401);
    }

    session_regenerate_id(true);
    $_SESSION['user_id'] = $userId;

    $token = null;
    if (hasColumn($pdo, 'users', 'api_token')) {
        $token = bin2hex(random_bytes(32));
        $upd   = $pdo->prepare('UPDATE users SET api_token = ? WHERE id = ?');
        $upd->execute([$token, $userId]);
    }

    respondJson(true, 'Login successful.', [
        'user' => [
            'id'       => $userId,
            'username' => $userData['username'],
            'balance'  => round((float)$userData['balance'], 2),
        ],
        'token' => $token,
    ]);
}

// Logout
if ($action === 'logout') {
    $uid = resolveAuthenticatedUserId($pdo, $inputData);
    if ($uid > 0 && hasColumn($pdo, 'users', 'api_token')) {
        $stmt = $pdo->prepare('UPDATE users SET api_token = NULL WHERE id = ?');
        $stmt->execute([$uid]);
    }
    $_SESSION = [];
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_destroy();
    }
    respondJson(true, 'Logged out successfully.');
}

// Profile / Balance / Me
if ($action === 'profile' || $action === 'balance' || $action === 'me') {
    $userId = requireAuth($pdo, $inputData);

    $stmt = $pdo->prepare('SELECT id, username, balance FROM users WHERE id = ? LIMIT 1');
    $stmt->execute([$userId]);
    $u = $stmt->fetch();

    if (!$u) {
        respondJson(false, 'User not found.', [], 404);
    }

    respondJson(true, 'Profile and balance fetched.', [
        'user' => [
            'id'       => (int)$u['id'],
            'username' => $u['username'],
            'balance'  => round((float)$u['balance'], 2),
        ],
        'games' => $availableGames,
    ]);
}

// Games List
if ($action === 'games') {
    respondJson(true, 'Available games fetched.', [
        'games' => $availableGames,
    ]);
}

// Play Game / Betting
if ($action === 'play_game') {
    requirePostMethod('play_game');
    $userId = requireAuth($pdo, $inputData);

    $betAmount   = parsePositiveMoney($inputData, ['bet_amount', 'amount']);
    $rawGameKey  = strtolower(trim((string)($inputData['game_type'] ?? ($inputData['game'] ?? 'cricket_bet'))));
    $safeGameKey = preg_replace('/[^a-z0-9_-]/', '', $rawGameKey);
    if ($safeGameKey === '') {
        $safeGameKey = 'cricket_bet';
    }

    $gameResult = strtolower(trim((string)($inputData['game_result'] ?? ($inputData['result'] ?? ''))));

    if (isset($availableGames[$safeGameKey])) {
        $gameName   = $availableGames[$safeGameKey]['label'];
        $multiplier = (float)$availableGames[$safeGameKey]['multiplier'];
    } else {
        $gameName   = ucwords(str_replace(['_', '-'], ' ', $safeGameKey));
        $multiplier = isset($inputData['multiplier']) && is_numeric($inputData['multiplier']) && (float)$inputData['multiplier'] > 0
            ? min(10.0, round((float)$inputData['multiplier'], 2))
            : 2.0;
    }

    if ($betAmount <= 0) {
        respondJson(false, 'Invalid bet amount.', [], 400);
    }

    if ($gameResult !== 'win' && $gameResult !== 'loss') {
        respondJson(false, "Invalid game result. Use 'win' or 'loss'.", [], 400);
    }

    try {
        if ($gameResult === 'loss') {
            $newBalance   = mutateBalanceAtomic(
                $pdo,
                $userId,
                -$betAmount,
                $betAmount,
                'bet_loss',
                $betAmount,
                $safeGameKey
            );
            $payoutAmount = 0.00;
            $msg          = "$gameName loss: ₹" . number_format($betAmount, 2) . ' deducted.';
        } else {
            $payoutAmount = round($betAmount * $multiplier, 2);
            $newBalance   = mutateBalanceAtomic(
                $pdo,
                $userId,
                $payoutAmount,
                $betAmount,
                'bet_win',
                $payoutAmount,
                $safeGameKey . ' (bet:' . $betAmount . ')'
            );
            $msg          = "$gameName win: ₹" . number_format($payoutAmount, 2) . ' credited.';
        }

        respondJson(true, $msg, [
            'game'          => $safeGameKey,
            'game_name'     => $gameName,
            'result'        => $gameResult,
            'bet_amount'    => $betAmount,
            'payout_amount' => $payoutAmount,
            'balance'       => $newBalance,
        ]);
    } catch (\Throwable $e) {
        respondJson(false, 'Game error: ' . $e->getMessage(), [], 400);
    }
}

// Withdrawal (Min ₹100)
if ($action === 'withdraw') {
    requirePostMethod('withdraw');
    $userId = requireAuth($pdo, $inputData);

    $withdrawAmount = parsePositiveMoney($inputData, ['withdraw_amount', 'amount']);
    if ($withdrawAmount < 100) {
        respondJson(false, 'Minimum withdrawal amount is ₹100.', [], 400);
    }

    try {
        $newBalance = mutateBalanceAtomic(
            $pdo,
            $userId,
            -$withdrawAmount,
            $withdrawAmount,
            'withdraw',
            $withdrawAmount,
            'withdrawal_request'
        );

        respondJson(true, 'Withdrawal request accepted for ₹' . number_format($withdrawAmount, 2) . '.', [
            'withdraw_amount' => $withdrawAmount,
            'balance'         => $newBalance,
        ]);
    } catch (\Throwable $e) {
        respondJson(false, 'Withdrawal failed: ' . $e->getMessage(), [], 400);
    }
}

// Deposit
if ($action === 'deposit') {
    requirePostMethod('deposit');
    $userId = requireAuth($pdo, $inputData);

    $depositAmount = parsePositiveMoney($inputData, ['deposit_amount', 'amount']);
    if ($depositAmount <= 0) {
        respondJson(false, 'Invalid deposit amount.', [], 400);
    }

    try {
        $newBalance = mutateBalanceAtomic(
            $pdo,
            $userId,
            $depositAmount,
            0.00,
            'deposit',
            $depositAmount,
            'wallet_deposit'
        );

        respondJson(true, 'Deposit credited: ₹' . number_format($depositAmount, 2) . '.', [
            'deposit_amount' => $depositAmount,
            'balance'        => $newBalance,
        ]);
    } catch (\Throwable $e) {
        respondJson(false, 'Deposit failed: ' . $e->getMessage(), [], 400);
    }
}

// Transactions History
if ($action === 'transactions') {
    $userId = requireAuth($pdo, $inputData);

    try {
        $stmt = $pdo->prepare(
            'SELECT id, type, amount, balance_after, meta, created_at FROM transactions WHERE user_id = ? ORDER BY id DESC LIMIT 50'
        );
        $stmt->execute([$userId]);
        $rows = $stmt->fetchAll();

        respondJson(true, 'Transactions fetched.', [
            'transactions' => $rows,
        ]);
    } catch (\Throwable $e) {
        error_log('Transactions query failed: ' . $e->getMessage());
        respondJson(false, 'Transactions history unavailable right now.', [], 400);
    }
}

respondJson(false, 'Unknown action or route.', [], 400);
