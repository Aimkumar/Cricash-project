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

// ============================================================================
// 3. AUTH & REQUEST HELPERS (Bearer Token + Constant-Time DB Match)
// ============================================================================
function extractBearerToken(): string {
    $headers = [];
    if (function_exists('getallheaders')) {
        $rawHeaders = getallheaders();
        if (is_array($rawHeaders)) {
            $headers = array_change_key_case($rawHeaders, CASE_LOWER);
        }
    }

    $auth = $headers['authorization']
        ?? $_SERVER['HTTP_AUTHORIZATION']
        ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION']
        ?? '';

    if (!preg_match('/^\s*Bearer\s+(.+?)\s*$/i', (string)$auth, $m)) {
        return '';
    }

    return trim($m[1]);
}

function requireAuth(PDO $pdo, array $inputData = []): int {
    $token = extractBearerToken();

    if ($token === '') {
        $token = trim((string)($inputData['api_token'] ?? $inputData['token'] ?? ''));
    }

    if ($token !== '') {
        $stmt = $pdo->prepare('SELECT id, api_token FROM users WHERE api_token = ? LIMIT 1');
        $stmt->execute([$token]);
        $user = $stmt->fetch();

        $dbToken = trim((string)($user['api_token'] ?? ''));
        if ($user && $dbToken !== '' && hash_equals($dbToken, $token)) {
            return (int)$user['id'];
        }

        error_log('Auth failed: token_len=' . strlen($token) . ' db_len=' . strlen($dbToken));
        respondJson(false, 'Unauthorized. Login or send a valid token.', [], 401);
    }

    if (!empty($_SESSION['user_id'])) {
        return (int)$_SESSION['user_id'];
    }

    respondJson(false, 'Unauthorized. Login or send a valid token.', [], 401);
}

function requirePostMethod(string $action): void {
    if (strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET')) !== 'POST') {
        respondJson(false, "Method not allowed for {$action}. Use POST.", [], 405);
    }
}

function parsePositiveMoney(array $data, array $keys): float {
    foreach ($keys as $key) {
        if (isset($data[$key]) && is_numeric($data[$key])) {
            $val = (float)$data[$key];
            if ($val > 0) {
                return round($val, 2);
            }
        }
    }
    return 0.0;
}

function mutateBalanceAtomic(
    PDO $pdo,
    int $userId,
    float $delta,
    float $minBalanceRequired,
    string $type,
    float $amount,
    string $meta
): float {
    $pdo->beginTransaction();
    try {
        $stmt = $pdo->prepare('SELECT balance FROM users WHERE id = ? FOR UPDATE');
        $stmt->execute([$userId]);
        $row = $stmt->fetch();
        if (!$row) {
            throw new \RuntimeException('User not found.');
        }

        $currentBalance = (float)$row['balance'];
        if ($delta < 0 && $currentBalance < $minBalanceRequired) {
            throw new \RuntimeException('Insufficient balance.');
        }

        $newBalance = round($currentBalance + $delta, 2);
        $upd = $pdo->prepare('UPDATE users SET balance = ? WHERE id = ?');
        $upd->execute([$newBalance, $userId]);

        $ins = $pdo->prepare(
            'INSERT INTO transactions (user_id, type, amount, balance_after, meta) VALUES (?, ?, ?, ?, ?)'
        );
        $ins->execute([$userId, $type, $amount, $newBalance, $meta]);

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
// 4. ROUTES
// ============================================================================
if ($action === 'status' || $action === 'mobile_home') {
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
    ]);
}

// Login (generates 64-char api_token and saves it to users.api_token)
if ($action === 'login') {
    requirePostMethod('login');

    $username = trim((string)($inputData['username'] ?? ''));
    $password = (string)($inputData['password'] ?? '');

    if ($username === '' || $password === '') {
        respondJson(false, 'Username and password are required.', [], 400);
    }

    $stmt = $pdo->prepare(
        'SELECT id, username, balance, password, password_hash FROM users WHERE username = ? LIMIT 1'
    );
    $stmt->execute([$username]);
    $user = $stmt->fetch();

    $hash = (string)($user['password_hash'] ?? '');
    if ($hash === '' || !is_string($user['password_hash'])) {
        $hash = (string)($user['password'] ?? '');
    }

    $validPassword = false;
    if ($user && $hash !== '') {
        if (str_starts_with($hash, '$2y$') || str_starts_with($hash, '$2a$') || str_starts_with($hash, '$argon2')) {
            $validPassword = password_verify($password, $hash);
        } else {
            $validPassword = hash_equals($hash, $password);
        }
    }

    if (!$user || !$validPassword) {
        respondJson(false, 'Invalid username or password.', [], 401);
    }

    $apiToken = bin2hex(random_bytes(32));
    $upd = $pdo->prepare('UPDATE users SET api_token = ? WHERE id = ?');
    $upd->execute([$apiToken, (int)$user['id']]);

    $_SESSION['user_id'] = (int)$user['id'];

    respondJson(true, 'Login successful.', [
        'token' => $apiToken,
        'user'  => [
            'id'       => (int)$user['id'],
            'username' => (string)$user['username'],
            'balance'  => (float)$user['balance'],
        ],
    ]);
}

// Logout (clears api_token and session)
if ($action === 'logout') {
    $userId = requireAuth($pdo, $inputData);
    $upd = $pdo->prepare('UPDATE users SET api_token = NULL WHERE id = ?');
    $upd->execute([$userId]);
    $_SESSION = [];
    respondJson(true, 'Logged out.');
}

if ($action === 'profile') {
    $userId = requireAuth($pdo, $inputData);
    $stmt = $pdo->prepare('SELECT id, username, balance, created_at FROM users WHERE id = ? LIMIT 1');
    $stmt->execute([$userId]);
    $user = $stmt->fetch();
    if (!$user) {
        respondJson(false, 'User not found.', [], 404);
    }
    respondJson(true, 'Profile fetched.', ['user' => $user]);
}

// Withdraw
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
