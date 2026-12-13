<?php
// Cross-origin HTTPS cookie settings before session_start()
$isHttps = (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off')
    || (strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https');

if (PHP_VERSION_ID >= 70300) {
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'domain'   => '',
        'secure'   => $isHttps,
        'httponly' => true,
        'samesite' => $isHttps ? 'None' : 'Lax',
    ]);
}
session_start();

// ============================================================================
// 1. TRANSPORT & SECURITY LAYER (CORS, JSON Headers, Safe Error Handling)
// ============================================================================
$allowedOriginsEnv = trim((string)(getenv('ALLOWED_ORIGINS') ?: ''));
$allowedOrigins    = $allowedOriginsEnv !== ''
    ? array_map('trim', explode(',', $allowedOriginsEnv))
    : [
        'https://cricash24.com',
    ];

$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if ($origin !== '' && in_array($origin, $allowedOrigins, true)) {
    header("Access-Control-Allow-Origin: " . $origin);
    header("Access-Control-Allow-Credentials: true");
}

header("Access-Control-Allow-Methods: GET, POST, OPTIONS");
header("Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With, X-CSRF-Token");
header("Vary: Origin");

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'OPTIONS') {
    http_response_code(204);
    exit;
}

function respondJson(bool $ok, string $message, array $extra = [], int $statusCode = 200): void {
    if (!headers_sent()) {
        http_response_code($statusCode);
        header('Content-Type: application/json; charset=utf-8');
    }
    $payload = array_merge([
        'ok'      => $ok,
        'status'  => $ok ? 'success' : 'error',
        'message' => $message,
        'msg'     => $message,
    ], $extra);

    if (!$ok && !isset($payload['error'])) {
        $payload['error'] = $message;
    }

    echo json_encode($payload, JSON_UNESCAPED_UNICODE);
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
    error_log("DB Connection Error: " . $e->getMessage());
    $debugDb = strtolower((string)(getenv('APP_DEBUG') ?: 'false')) === 'true';
    $errMsg  = $debugDb ? "Database connection failed: " . $e->getMessage() : "Database service unavailable.";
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

    // Agar script kisi subfolder (e.g. /api/index.php) mein ho toh leading index.php hatayein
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
    ''                       => 'status',
    'api'                    => 'status',
    'mobile'                 => 'mobile_home',
    'mobile/login'           => 'login',
    'api/v2/login'           => 'login',
    'api2/v2/login'          => 'login',
    'v2/login'               => 'login',
    'api/login'              => 'login',
    'login'                  => 'login',
    'mobile/register'        => 'register',
    'api/v2/register'        => 'register',
    'api2/v2/register'       => 'register',
    'v2/register'            => 'register',
    'register'               => 'register',
    'api/v3/resendsignupotp' => 'resend_otp',
    'mobile/myprofile'       => 'profile',
    'mobile/profile'         => 'profile',
    'api/v2/profile'         => 'profile',
    'getbalance'             => 'profile',
    'api/getbalance'         => 'profile',
    'getbetshistory'         => 'bets_history',
    'api/getbetshistory'     => 'bets_history',
    'mobile/games'           => 'games',
    'mobile/cricket'         => 'games',
    'mobile/bet'             => 'play_game',
    'play'                   => 'play_game',
    'api/play'               => 'play_game',
    'deposit'                => 'deposit',
    'api/deposit'            => 'deposit',
    'withdraw'               => 'withdraw',
    'api/withdraw'           => 'withdraw',
    'transactions'           => 'transactions',
    'api/transactions'       => 'transactions',
];

$rawInput   = (string)file_get_contents('php://input');
$requestUri = (string)($_SERVER['REQUEST_URI'] ?? '/');
$normalized = normalizeRequest($_GET, $_POST, $rawInput, $requestUri, $routeActionMap);
$inputData  = $normalized['data'];
$action     = $normalized['action'];

// ============================================================================
// 3. HELPERS (Method Check, Bearer/Session Auth, Money Parsing, Atomic Wallet)
// ============================================================================
function requirePostMethod(string $actionName): void {
    if (strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET')) !== 'POST') {
        respondJson(false, "POST method required for '{$actionName}'.", [], 405);
    }
}

function extractBearerToken(array $inputData): string {
    $authHeader = (string)(
        $_SERVER['HTTP_AUTHORIZATION']
        ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION']
        ?? ''
    );

    if (preg_match('/Bearer\s+(\S+)/i', $authHeader, $matches)) {
        return trim($matches[1]);
    }

    return trim((string)($inputData['token'] ?? ''));
}

function requireAuth(PDO $pdo, array $inputData): int {
    $token = extractBearerToken($inputData);

    if ($token !== '') {
        $stmt = $pdo->prepare("SELECT id FROM users WHERE api_token = ? LIMIT 1");
        $stmt->execute([$token]);
        $row = $stmt->fetch();
        if ($row) {
            $_SESSION['user_id'] = (int)$row['id'];
            return (int)$row['id'];
        }
    }

    if (!empty($_SESSION['user_id'])) {
        return (int)$_SESSION['user_id'];
    }

    respondJson(false, "Unauthorized. Please log in again.", [], 401);
}

function parsePositiveMoney(array $data, array $keys): float {
    foreach ($keys as $key) {
        if (isset($data[$key]) && is_numeric($data[$key])) {
            $val = round((float)$data[$key], 2);
            if ($val > 0) {
                return $val;
            }
        }
    }
    return 0.0;
}

/**
 * Atomic balance update inside a DB transaction.
 * $netDelta: positive for credit (deposit/win), negative for debit (withdraw/bet).
 * $ledgerAmount: positive amount recorded in transactions table.
 */
function mutateBalanceAtomic(
    PDO $pdo,
    int $userId,
    float $netDelta,
    float $ledgerAmount,
    string $txType,
    string $meta
): float {
    if ($ledgerAmount <= 0) {
        throw new \InvalidArgumentException("Invalid transaction amount.");
    }

    $pdo->beginTransaction();
    try {
        $stmt = $pdo->prepare("SELECT balance FROM users WHERE id = ? FOR UPDATE");
        $stmt->execute([$userId]);
        $user = $stmt->fetch();

        if (!$user) {
            throw new \RuntimeException("User account not found.");
        }

        $currentBalance = round((float)$user['balance'], 2);
        $newBalance     = round($currentBalance + $netDelta, 2);

        if ($newBalance < 0) {
            throw new \RuntimeException("Insufficient balance.");
        }

        $upd = $pdo->prepare("UPDATE users SET balance = ? WHERE id = ?");
        $upd->execute([$newBalance, $userId]);

        $ins = $pdo->prepare(
            "INSERT INTO transactions (user_id, type, amount, balance_after, meta) VALUES (?, ?, ?, ?, ?)"
        );
        $ins->execute([$userId, $txType, round($ledgerAmount, 2), $newBalance, $meta]);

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
// 4. ACTION HANDLERS
// ============================================================================

// Health / Status
if ($action === '' || $action === 'status' || $action === 'mobile_home') {
    respondJson(true, "Cricash backend is online.", [
        'service' => 'cricash-backend',
        'action'  => $action !== '' ? $action : 'status',
    ]);
}

// Register
if ($action === 'register') {
    requirePostMethod('register');

    $username = trim((string)($inputData['username'] ?? $inputData['mobile'] ?? $inputData['phone'] ?? $inputData['email'] ?? ''));
    $password = (string)($inputData['password'] ?? '');

    if ($username === '' || strlen($password) < 4) {
        respondJson(false, "Username/mobile and password (min 4 chars) are required.", [], 400);
    }

    try {
        $chk = $pdo->prepare("SELECT id FROM users WHERE username = ? LIMIT 1");
        $chk->execute([$username]);
        if ($chk->fetch()) {
            respondJson(false, "Account already exists.", [], 409);
        }

        $hash  = password_hash($password, PASSWORD_DEFAULT);
        $token = bin2hex(random_bytes(24));

        $ins = $pdo->prepare(
            "INSERT INTO users (username, password, password_hash, api_token, balance) VALUES (?, ?, ?, ?, 0.00)"
        );
        $ins->execute([$username, $hash, $hash, $token]);

        $userId = (int)$pdo->lastInsertId();
        $_SESSION['user_id'] = $userId;

        respondJson(true, "Registration successful.", [
            'user_id'  => $userId,
            'username' => $username,
            'token'    => $token,
            'balance'  => 0.00,
            'data'     => [
                'token'   => $token,
                'balance' => 0.00,
            ],
        ]);
    } catch (\Throwable $e) {
        error_log("Register error: " . $e->getMessage());
        respondJson(false, "Registration failed.", [], 500);
    }
}

// Resend OTP
if ($action === 'resend_otp') {
    requirePostMethod('resend_otp');
    respondJson(true, "OTP dispatched.");
}

// Login
if ($action === 'login') {
    requirePostMethod('login');

    $username = trim((string)($inputData['username'] ?? $inputData['mobile'] ?? $inputData['phone'] ?? $inputData['email'] ?? ''));
    $password = (string)($inputData['password'] ?? '');

    if ($username === '' || $password === '') {
        respondJson(false, "Username and password are required.", [], 400);
    }

    try {
        $stmt = $pdo->prepare("SELECT id, username, password, password_hash, api_token, balance FROM users WHERE username = ? LIMIT 1");
        $stmt->execute([$username]);
        $user = $stmt->fetch();

        $storedHash = (string)($user['password_hash'] ?? '');
        if ($storedHash === '' && isset($user['password'])) {
            $storedHash = (string)$user['password'];
        }

        if (!$user || $storedHash === '' || !password_verify($password, $storedHash)) {
            respondJson(false, "Invalid credentials.", [], 401);
        }

        $token = (string)($user['api_token'] ?? '');
        if ($token === '') {
            $token = bin2hex(random_bytes(24));
            $upd = $pdo->prepare("UPDATE users SET api_token = ? WHERE id = ?");
            $upd->execute([$token, (int)$user['id']]);
        }

        $_SESSION['user_id'] = (int)$user['id'];
        $bal = round((float)$user['balance'], 2);

        respondJson(true, "Login successful.", [
            'user_id'  => (int)$user['id'],
            'username' => (string)$user['username'],
            'token'    => $token,
            'balance'  => $bal,
            'user'     => [
                'id'       => (int)$user['id'],
                'username' => (string)$user['username'],
                'balance'  => $bal,
            ],
            'data'     => [
                'token'   => $token,
                'balance' => $bal,
                'user'    => [
                    'id'       => (int)$user['id'],
                    'username' => (string)$user['username'],
                    'balance'  => $bal,
                ],
            ],
        ]);
    } catch (\Throwable $e) {
        error_log("Login error: " . $e->getMessage());
        respondJson(false, "Login failed.", [], 500);
    }
}

// Profile & Balance (/getBalance -> action: profile)
if ($action === 'profile') {
    $userId = requireAuth($pdo, $inputData);

    try {
        $stmt = $pdo->prepare("SELECT id, username, balance FROM users WHERE id = ? LIMIT 1");
        $stmt->execute([$userId]);
        $user = $stmt->fetch();

        if (!$user) {
            respondJson(false, "User not found.", [], 404);
        }

        $bal = round((float)$user['balance'], 2);
        respondJson(true, "Profile fetched.", [
            'user_id'  => (int)$user['id'],
            'username' => (string)$user['username'],
            'balance'  => $bal,
            'data'     => [
                'balance' => $bal,
            ],
        ]);
    } catch (\Throwable $e) {
        error_log("Profile fetch error: " . $e->getMessage());
        respondJson(false, "Unable to fetch profile.", [], 500);
    }
}

// Available Games
if ($action === 'games') {
    respondJson(true, "Games list fetched.", [
        'games' => [
            ['id' => 'cricket_quick', 'name' => 'Cricket Quick', 'min_bet' => 10, 'multiplier' => 1.9],
            ['id' => 'toss_win',      'name' => 'Toss Winner',   'min_bet' => 10, 'multiplier' => 1.85],
        ],
    ]);
}

// Play Game / Place Bet (/play -> action: play_game)
if ($action === 'play_game') {
    requirePostMethod('play_game');
    $userId = requireAuth($pdo, $inputData);

    $betAmount = parsePositiveMoney($inputData, ['bet_amount', 'amount', 'stake']);
    if ($betAmount < 10) {
        respondJson(false, "Minimum bet amount is ₹10.", [], 400);
    }

    $gameName = trim((string)($inputData['game'] ?? $inputData['game_id'] ?? 'cricket_bet'));
    $choice   = trim((string)($inputData['choice'] ?? $inputData['pick'] ?? 'A'));

    try {
        $afterStake = mutateBalanceAtomic(
            $pdo,
            $userId,
            -$betAmount,
            $betAmount,
            'bet',
            "bet:{$gameName}:{$choice}"
        );

        $won      = random_int(1, 100) <= 45;
        $payout   = $won ? round($betAmount * 1.9, 2) : 0.00;
        $finalBal = $afterStake;

        if ($won && $payout > 0) {
            $finalBal = mutateBalanceAtomic(
                $pdo,
                $userId,
                $payout,
                $payout,
                'win',
                "win:{$gameName}:{$choice}"
            );
        }

        respondJson(true, $won ? "You won ₹" . number_format($payout, 2) . "!" : "Bet placed. Better luck next round.", [
            'won'        => $won,
            'bet_amount' => $betAmount,
            'payout'     => $payout,
            'balance'    => $finalBal,
            'data'       => [
                'balance' => $finalBal,
                'won'     => $won,
                'payout'  => $payout,
            ],
        ]);
    } catch (\Throwable $e) {
        respondJson(false, "Bet failed: " . $e->getMessage(), [], 400);
    }
}

// Withdraw
if ($action === 'withdraw') {
    requirePostMethod('withdraw');
    $userId = requireAuth($pdo, $inputData);

    $withdrawAmount = parsePositiveMoney($inputData, ['withdraw_amount', 'amount']);
    if ($withdrawAmount < 100) {
        respondJson(false, "Minimum withdrawal amount is ₹100.", [], 400);
    }

    try {
        $newBalance = mutateBalanceAtomic(
            $pdo,
            $userId,
            -$withdrawAmount,
            $withdrawAmount,
            'withdraw',
            'withdrawal_request'
        );

        respondJson(true, "Withdrawal request accepted for ₹" . number_format($withdrawAmount, 2) . ".", [
            'withdraw_amount' => $withdrawAmount,
            'balance'         => $newBalance,
            'data'            => [
                'balance' => $newBalance,
            ],
        ]);
    } catch (\Throwable $e) {
        respondJson(false, "Withdrawal failed: " . $e->getMessage(), [], 400);
    }
}

// Deposit
if ($action === 'deposit') {
    requirePostMethod('deposit');
    $userId = requireAuth($pdo, $inputData);

    $depositAmount = parsePositiveMoney($inputData, ['deposit_amount', 'amount']);
    if ($depositAmount <= 0) {
        respondJson(false, "Invalid deposit amount.", [], 400);
    }

    try {
        $newBalance = mutateBalanceAtomic(
            $pdo,
            $userId,
            $depositAmount,
            $depositAmount,
            'deposit',
            'wallet_deposit'
        );

        respondJson(true, "Deposit credited: ₹" . number_format($depositAmount, 2) . ".", [
            'deposit_amount' => $depositAmount,
            'balance'        => $newBalance,
            'data'           => [
                'balance' => $newBalance,
            ],
        ]);
    } catch (\Throwable $e) {
        respondJson(false, "Deposit failed: " . $e->getMessage(), [], 400);
    }
}

// Bets History & Transactions History (/getBetsHistory -> action: bets_history)
if ($action === 'bets_history' || $action === 'transactions') {
    $userId = requireAuth($pdo, $inputData);

    try {
        if ($action === 'bets_history') {
            $stmt = $pdo->prepare(
                "SELECT id, type, amount, balance_after, meta, created_at FROM transactions WHERE user_id = ? AND type IN ('bet', 'win') ORDER BY id DESC LIMIT 50"
            );
        } else {
            $stmt = $pdo->prepare(
                "SELECT id, type, amount, balance_after, meta, created_at FROM transactions WHERE user_id = ? ORDER BY id DESC LIMIT 50"
            );
        }
        $stmt->execute([$userId]);
        $rows = $stmt->fetchAll();

        respondJson(true, "History fetched.", [
            'transactions' => $rows,
            'bets'         => $rows,
            'data'         => $rows,
        ]);
    } catch (\Throwable $e) {
        error_log("History query failed: " . $e->getMessage());
        respondJson(false, "History unavailable right now.", [], 400);
    }
}

respondJson(false, "Unknown action or route.", [], 400);
