<?php
// ============================================================================
// 1. TRANSPORT & PREFLIGHT LAYER (CORS + OPTIONS BEFORE session_start)
// ============================================================================
$allowedOriginsEnv = trim((string)(getenv('ALLOWED_ORIGINS') ?: ''));
$allowedOrigins    = $allowedOriginsEnv !== ''
    ? array_values(array_filter(array_map('trim', explode(',', $allowedOriginsEnv)), static fn($v) => $v !== ''))
    : [
        'https://cricash-frontend.onrender.com',
        'https://cricash24.com',
    ];

$origin = trim((string)($_SERVER['HTTP_ORIGIN'] ?? ''));
if ($origin !== '' && in_array($origin, $allowedOrigins, true)) {
    header("Access-Control-Allow-Origin: " . $origin);
    header("Access-Control-Allow-Credentials: true");
}

header("Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS");
header("Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With, X-CSRF-Token");
header("Vary: Origin");

if (strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET')) === 'OPTIONS') {
    http_response_code(204);
    exit;
}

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
if (session_status() !== PHP_SESSION_ACTIVE) {
    session_start();
}

function respondJson(bool $ok, string $message, array $extra = [], int $statusCode = 200, string $code = ''): void {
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

    if ($code !== '' && !isset($payload['code'])) {
        $payload['code'] = $code;
    }

    if (!$ok && !isset($payload['error'])) {
        $payload['error'] = $message;
    }

    echo json_encode($payload, JSON_UNESCAPED_UNICODE);
    exit;
}

function isDebugEnabled(): bool {
    return strtolower(trim((string)(getenv('APP_DEBUG') ?: 'false'))) === 'true';
}

// ============================================================================
// 2. DATABASE CONNECTION (TiDB Cloud + SSL/TLS)
// ============================================================================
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
    $errMsg = isDebugEnabled()
        ? "Database connection failed: " . $e->getMessage()
        : "Database service unavailable.";
    respondJson(false, $errMsg, [], 500, 'DB_CONNECTION_FAILED');
}

// ============================================================================
// 3. REQUEST NORMALIZER (JSON + Form POST/GET + Frontend Route Mapping)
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
    ''                       => 'status',
    'api'                    => 'status',
    'mobile'                 => 'mobile_home',
    'mobile/login'           => 'login',
    'api/v2/login'           => 'login',
    'api2/v2/login'          => 'login',
    'v2/login'               => 'login',
    'api/login'              => 'login',
    'login'                  => 'login',
    'api/v2/register'        => 'register',
    'api2/v2/register'       => 'register',
    'register'               => 'register',
    'api/deposit'            => 'deposit',
    'deposit'                => 'deposit',
    'api/withdraw'           => 'withdraw',
    'withdraw'               => 'withdraw',
    'getbetshistory'         => 'bets_history',
    'api/getbetshistory'     => 'bets_history',
    'transactions'           => 'transactions',
    'api/transactions'       => 'transactions',
    'getbonusreceived'       => 'bonus_received',
    'api/getbonusreceived'   => 'bonus_received',
    'close'                  => 'close_session',
    'api/close'              => 'close_session',
];

$rawBody = file_get_contents('php://input');
if (!is_string($rawBody)) {
    $rawBody = '';
}

$normalized = normalizeRequest(
    $_GET,
    $_POST,
    $rawBody,
    (string)($_SERVER['REQUEST_URI'] ?? '/'),
    $routeActionMap
);

$inputData = $normalized['data'];
$action    = $normalized['action'];

// ============================================================================
// 4. AUTH, VALIDATION & LEDGER HELPERS
// ============================================================================
function requirePostMethod(string $actionName): void {
    $method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
    if ($method !== 'POST') {
        respondJson(false, "Method not allowed for {$actionName}.", [], 405, 'METHOD_NOT_ALLOWED');
    }
}

function requireAuth(PDO $pdo): int {
    $sessionUserId = (int)($_SESSION['user_id'] ?? 0);
    if ($sessionUserId <= 0) {
        respondJson(false, "Authentication required.", [], 401, 'UNAUTHORIZED');
    }

    $stmt = $pdo->prepare("SELECT id FROM users WHERE id = ? LIMIT 1");
    $stmt->execute([$sessionUserId]);
    $row = $stmt->fetch();

    if (!$row) {
        unset($_SESSION['user_id'], $_SESSION['username']);
        respondJson(false, "Session is no longer valid.", [], 401, 'INVALID_SESSION');
    }

    return (int)$row['id'];
}

function parsePositiveMoney(array $data, array $keys): float {
    foreach ($keys as $key) {
        if (!array_key_exists($key, $data)) {
            continue;
        }
        $raw = trim((string)$data[$key]);
        if ($raw === '' || !preg_match('/^\d+(?:\.\d{1,2})?$/', $raw)) {
            continue;
        }
        $amount = round((float)$raw, 2);
        if ($amount > 0 && is_finite($amount)) {
            return $amount;
        }
    }
    return 0.0;
}

class DomainExceptionWithCode extends \RuntimeException {
    public string $errorCode;
    public int $httpStatus;

    public function __construct(string $message, string $errorCode = 'BAD_REQUEST', int $httpStatus = 400) {
        parent::__construct($message);
        $this->errorCode  = $errorCode;
        $this->httpStatus = $httpStatus;
    }
}

function mutateBalanceAtomic(
    PDO $pdo,
    int $userId,
    float $balanceDelta,
    float $txAmount,
    string $txType,
    string $meta
): float {
    $pdo->beginTransaction();
    try {
        $stmt = $pdo->prepare("SELECT id, balance FROM users WHERE id = ? FOR UPDATE");
        $stmt->execute([$userId]);
        $user = $stmt->fetch();

        if (!$user) {
            throw new DomainExceptionWithCode("User account not found.", 'USER_NOT_FOUND', 404);
        }

        $currentBalance = round((float)($user['balance'] ?? 0), 2);
        $newBalance     = round($currentBalance + $balanceDelta, 2);

        if ($newBalance < 0) {
            throw new DomainExceptionWithCode("Insufficient balance.", 'INSUFFICIENT_BALANCE', 400);
        }

        $updateStmt = $pdo->prepare("UPDATE users SET balance = ? WHERE id = ?");
        $updateStmt->execute([$newBalance, $userId]);

        $txStmt = $pdo->prepare(
            "INSERT INTO transactions (user_id, type, amount, balance_after, meta, created_at) VALUES (?, ?, ?, ?, ?, NOW())"
        );
        $txStmt->execute([$userId, $txType, $txAmount, $newBalance, $meta]);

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
// 5. ROUTE HANDLERS
// ============================================================================
if ($action === 'status') {
    respondJson(true, "Cricash backend is online.", [
        'service' => 'cricash-backend',
        'action'  => 'status',
    ]);
}

if ($action === 'mobile_home') {
    respondJson(true, "Mobile endpoint ready.", [
        'service' => 'cricash-backend',
        'action'  => 'mobile_home',
    ]);
}

if ($action === 'bonus_received') {
    $sessionUserId = (int)($_SESSION['user_id'] ?? 0);
    if ($sessionUserId <= 0) {
        respondJson(true, "No bonus claimed.", [
            'bonus_received' => false,
            'bonus'          => 0.0,
            'data'           => ['bonus_received' => false, 'bonus' => 0.0],
        ]);
    }

    try {
        $stmt = $pdo->prepare(
            "SELECT COALESCE(SUM(amount), 0) AS total_bonus FROM transactions WHERE user_id = ? AND type = 'bonus'"
        );
        $stmt->execute([$sessionUserId]);
        $row        = $stmt->fetch();
        $totalBonus = round((float)($row['total_bonus'] ?? 0), 2);

        respondJson(true, "Bonus status fetched.", [
            'bonus_received' => $totalBonus > 0,
            'bonus'          => $totalBonus,
            'data'           => [
                'bonus_received' => $totalBonus > 0,
                'bonus'          => $totalBonus,
            ],
        ]);
    } catch (\Throwable $e) {
        error_log("Bonus status query failed: " . $e->getMessage());
        respondJson(true, "Bonus status unavailable.", [
            'bonus_received' => false,
            'bonus'          => 0.0,
            'data'           => ['bonus_received' => false, 'bonus' => 0.0],
        ]);
    }
}

if ($action === 'close_session') {
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params['path'] ?: '/',
            $params['domain'] ?: '',
            (bool)$params['secure'],
            (bool)$params['httponly']
        );
    }
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_destroy();
    }

    respondJson(true, "Session closed.", [
        'closed' => true,
    ]);
}

if ($action === 'login') {
    requirePostMethod('login');

    $identifier = trim((string)($inputData['username'] ?? $inputData['email'] ?? $inputData['phone'] ?? $inputData['user'] ?? ''));
    $password   = (string)($inputData['password'] ?? '');

    if ($identifier === '' || $password === '') {
        respondJson(false, "Username/email and password are required.", [], 400, 'MISSING_CREDENTIALS');
    }

    try {
        $stmt = $pdo->prepare(
            "SELECT id, username, email, password_hash, balance FROM users WHERE username = ? OR email = ? LIMIT 1"
        );
        $stmt->execute([$identifier, $identifier]);
        $user = $stmt->fetch();

        $hash          = (string)($user['password_hash'] ?? '');
        $validPassword = $user && $hash !== '' && password_verify($password, $hash);

        if (!$validPassword) {
            respondJson(false, "Invalid username or password.", [], 401, 'INVALID_CREDENTIALS');
        }

        session_regenerate_id(true);
        $_SESSION['user_id']  = (int)$user['id'];
        $_SESSION['username'] = (string)$user['username'];

        $balance = round((float)($user['balance'] ?? 0), 2);

        respondJson(true, "Login successful.", [
            'user' => [
                'id'       => (int)$user['id'],
                'username' => (string)$user['username'],
                'email'    => (string)($user['email'] ?? ''),
                'balance'  => $balance,
            ],
            'balance' => $balance,
        ]);
    } catch (\Throwable $e) {
        error_log("Login error: " . $e->getMessage());
        $msg = isDebugEnabled() ? "Login failed: " . $e->getMessage() : "Unable to process login right now.";
        respondJson(false, $msg, [], 500, 'LOGIN_ERROR');
    }
}

if ($action === 'register') {
    requirePostMethod('register');

    $username = trim((string)($inputData['username'] ?? ''));
    $email    = trim((string)($inputData['email'] ?? ''));
    $password = (string)($inputData['password'] ?? '');

    if ($username === '' || strlen($username) < 3 || strlen($username) > 40) {
        respondJson(false, "Username must be between 3 and 40 characters.", [], 400, 'INVALID_USERNAME');
    }

    if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        respondJson(false, "Invalid email address.", [], 400, 'INVALID_EMAIL');
    }

    if (strlen($password) < 6) {
        respondJson(false, "Password must be at least 6 characters.", [], 400, 'WEAK_PASSWORD');
    }

    try {
        $checkStmt = $pdo->prepare("SELECT id FROM users WHERE username = ? OR (? <> '' AND email = ?) LIMIT 1");
        $checkStmt->execute([$username, $email, $email]);
        if ($checkStmt->fetch()) {
            respondJson(false, "User with this username or email already exists.", [], 409, 'USER_EXISTS');
        }

        $passwordHash = password_hash($password, PASSWORD_DEFAULT);
        $insertStmt   = $pdo->prepare(
            "INSERT INTO users (username, email, password_hash, balance, created_at) VALUES (?, ?, ?, 0.00, NOW())"
        );
        $insertStmt->execute([$username, $email !== '' ? $email : null, $passwordHash]);

        $newUserId = (int)$pdo->lastInsertId();
        session_regenerate_id(true);
        $_SESSION['user_id']  = $newUserId;
        $_SESSION['username'] = $username;

        respondJson(true, "Account created successfully.", [
            'user' => [
                'id'       => $newUserId,
                'username' => $username,
                'email'    => $email,
                'balance'  => 0.0,
            ],
            'balance' => 0.0,
        ], 201);
    } catch (\Throwable $e) {
        error_log("Register error: " . $e->getMessage());
        $msg = isDebugEnabled() ? "Registration failed: " . $e->getMessage() : "Unable to register right now.";
        respondJson(false, $msg, [], 500, 'REGISTER_ERROR');
    }
}

if ($action === 'withdraw') {
    requirePostMethod('withdraw');
    $userId = requireAuth($pdo);

    $withdrawAmount = parsePositiveMoney($inputData, ['withdraw_amount', 'amount']);
    if ($withdrawAmount <= 0) {
        respondJson(false, "Invalid withdrawal amount.", [], 400, 'INVALID_AMOUNT');
    }

    try {
        $newBalance = mutateBalanceAtomic(
            $pdo,
            $userId,
            -$withdrawAmount,
            $withdrawAmount,
            'withdraw',
            'wallet_withdraw'
        );

        respondJson(true, "Withdrawal request accepted for ₹" . number_format($withdrawAmount, 2) . ".", [
            'withdraw_amount' => $withdrawAmount,
            'balance'         => $newBalance,
            'data'            => [
                'balance' => $newBalance,
            ],
        ]);
    } catch (DomainExceptionWithCode $e) {
        respondJson(false, $e->getMessage(), [], $e->httpStatus, $e->errorCode);
    } catch (\Throwable $e) {
        error_log("Withdrawal error: " . $e->getMessage());
        $msg = isDebugEnabled() ? "Withdrawal failed: " . $e->getMessage() : "Withdrawal could not be processed.";
        respondJson(false, $msg, [], 500, 'WITHDRAW_ERROR');
    }
}

if ($action === 'deposit') {
    requirePostMethod('deposit');
    $userId = requireAuth($pdo);

    $depositAmount = parsePositiveMoney($inputData, ['deposit_amount', 'amount']);
    if ($depositAmount <= 0) {
        respondJson(false, "Invalid deposit amount.", [], 400, 'INVALID_AMOUNT');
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
    } catch (DomainExceptionWithCode $e) {
        respondJson(false, $e->getMessage(), [], $e->httpStatus, $e->errorCode);
    } catch (\Throwable $e) {
        error_log("Deposit error: " . $e->getMessage());
        $msg = isDebugEnabled() ? "Deposit failed: " . $e->getMessage() : "Deposit could not be processed.";
        respondJson(false, $msg, [], 500, 'DEPOSIT_ERROR');
    }
}

if ($action === 'bets_history' || $action === 'transactions') {
    $userId = requireAuth($pdo);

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
        respondJson(false, "History unavailable right now.", [], 500, 'HISTORY_ERROR');
    }
}

respondJson(false, "Unknown action or route.", [], 400, 'UNKNOWN_ACTION');
