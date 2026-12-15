<?php  
declare(strict_types=1);  
  
// ============================================================================  
// 1. TRANSPORT & PREFLIGHT LAYER (CORS + OPTIONS BEFORE session_start)  
// ============================================================================  
$allowedOriginsEnv = trim((string)(getenv('ALLOWED_ORIGINS') ?: ''));  
$allowedOrigins    = $allowedOriginsEnv !== ''  
    ? array_values(array_filter(array_map('trim', explode(',', $allowedOriginsEnv)), static fn($v) => $v !== ''))  
    : [  
        'https://cricash24.com',  
    ];  
  
$origin = trim((string)($_SERVER['HTTP_ORIGIN'] ?? ''));  
if ($origin !== '' && in_array($origin, $allowedOrigins, true)) {  
    header("Access-Control-Allow-Origin: " . $origin);  
    header("Access-Control-Allow-Credentials: true");  
}  
  
header("Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS");  
header("Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With, X-CSRF-Token, X-Auth-Token");  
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
  
class DomainExceptionWithCode extends \RuntimeException  
{  
    public int $httpStatus;  
    public string $errorCode;  
  
    public function __construct(string $message, int $httpStatus = 400, string $errorCode = 'DOMAIN_ERROR')  
    {  
        parent::__construct($message);  
        $this->httpStatus = $httpStatus;  
        $this->errorCode = $errorCode;  
    }  
}  
  
function respondJson(bool $ok, string $message, array $extra = [], int $statusCode = 200, string $code = ''): never  
{  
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
  
function isDebugEnabled(): bool  
{  
    return strtolower(trim((string)(getenv('APP_DEBUG') ?: 'false'))) === 'true';  
}  
  
function requirePostMethod(string $actionName): void  
{  
    $method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));  
    if ($method !== 'POST') {  
        respondJson(false, "POST method required for {$actionName}.", [], 405, 'METHOD_NOT_ALLOWED');  
    }  
}  
  
function getRequestHeadersLower(): array  
{  
    if (function_exists('getallheaders')) {  
        $all = getallheaders();  
        if (is_array($all)) {  
            return array_change_key_case($all, CASE_LOWER);  
        }  
    }  
  
    $headers = [];  
    foreach ($_SERVER as $key => $value) {  
        if (str_starts_with($key, 'HTTP_')) {  
            $name = strtolower(str_replace('_', '-', substr($key, 5)));  
            $headers[$name] = (string)$value;  
        }  
    }  
    return $headers;  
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
// 3. AUTHENTICATION HELPER (requireAuth)  
// ============================================================================  
function requireAuth(PDO $pdo, array $inputData = [], array $headers = []): int  
{  
    if (session_status() !== PHP_SESSION_ACTIVE) {  
        session_start();  
    }  
  
    $authUserId = 0;  
  
    // 1. Check active PHP session first  
    if (!empty($_SESSION['user_id']) && is_numeric($_SESSION['user_id'])) {  
        $authUserId = (int)$_SESSION['user_id'];  
    }  
  
    // 2. Optional token fallback if not authenticated via session  
    if ($authUserId <= 0) {  
        $lowerHeaders = $headers !== [] ? array_change_key_case($headers, CASE_LOWER) : getRequestHeadersLower();  
        $authHeader   = trim((string)($lowerHeaders['authorization'] ?? ''));  
        $token        = trim((string)($lowerHeaders['x-auth-token'] ?? ''));  
  
        if ($token === '' && preg_match('/^Bearer\s+(.+)$/i', $authHeader, $matches)) {  
            $token = trim($matches[1]);  
        }  
  
        if ($token !== '') {  
            $tokenStmt = $pdo->prepare(  
                'SELECT user_id FROM user_tokens WHERE token_hash = :token_hash AND (expires_at IS NULL OR expires_at > NOW()) LIMIT 1'  
            );  
            $tokenStmt->execute(['token_hash' => hash('sha256', $token)]);  
            $tokenRow = $tokenStmt->fetch();  
  
            if (is_array($tokenRow) && !empty($tokenRow['user_id'])) {  
                $authUserId = (int)$tokenRow['user_id'];  
            }  
        }  
    }  
  
    if ($authUserId <= 0) {  
        respondJson(false, 'Authentication required. Please log in.', [], 401, 'UNAUTHENTICATED');  
    }  
  
    // 3. Verify user exists and is active in DB  
    try {  
        $stmt = $pdo->prepare('SELECT id, is_active FROM users WHERE id = :id LIMIT 1');  
        $stmt->execute(['id' => $authUserId]);  
        $user = $stmt->fetch();  
    } catch (\Throwable $e) {  
        error_log('requireAuth DB error: ' . $e->getMessage());  
        $msg = isDebugEnabled() ? 'Auth lookup failed: ' . $e->getMessage() : 'Authentication service unavailable.';  
        respondJson(false, $msg, [], 500, 'AUTH_DB_ERROR');  
    }  
  
    if (!is_array($user)) {  
        unset($_SESSION['user_id']);  
        respondJson(false, 'Authenticated account not found.', [], 401, 'USER_NOT_FOUND');  
    }  
  
    if (array_key_exists('is_active', $user) && (int)$user['is_active'] !== 1) {  
        respondJson(false, 'Account is inactive or suspended.', [], 403, 'ACCOUNT_INACTIVE');  
    }  
  
    $verifiedUserId = (int)$user['id'];  
  
    // 4. Never blindly trust a different user_id from request input  
    if (isset($inputData['user_id']) && $inputData['user_id'] !== '') {  
        if (!is_numeric($inputData['user_id'])) {  
            respondJson(false, 'Invalid user_id parameter.', [], 400, 'INVALID_USER_ID');  
        }  
  
        $requestedUserId = (int)$inputData['user_id'];  
        if ($requestedUserId > 0 && $requestedUserId !== $verifiedUserId) {  
            respondJson(false, 'Forbidden: you cannot act on another user account.', [], 403, 'FORBIDDEN_USER_ACCESS');  
        }  
    }  
  
    $_SESSION['user_id'] = $verifiedUserId;  
    return $verifiedUserId;  
}  
  
// ============================================================================  
// 4. REQUEST NORMALIZER & BALANCE HELPERS  
// ============================================================================  
function normalizeRequest(array $get, array $post, string $rawBody, string $requestUri, array $routeMap): array  
{  
    $jsonData = [];  
    if (trim($rawBody) !== '') {  
        $decoded = json_decode($rawBody, true);  
        if (is_array($decoded)) {  
            $jsonData = $decoded;  
        }  
    }  
  
    $data = array_merge($get, $post, $jsonData);  
  
    $path      = parse_url($requestUri, PHP_URL_PATH) ?: '/';  
    $cleanPath = strtolower(trim($path, '/'));  
    $cleanPath = (string)preg_replace('#(^|/)index\.php$#i', '', $cleanPath);  
    $cleanPath = trim($cleanPath, '/');  
  
    $action = strtolower(trim((string)($data['action'] ?? '')));  
    if ($action === '' && isset($routeMap[$cleanPath])) {  
        $action = $routeMap[$cleanPath];  
    }  
  
    $data['action'] = $action;  
    return $data;  
}  
  
function parsePositiveMoney(array $input, array $keys): float  
{  
    foreach ($keys as $key) {  
        if (array_key_exists($key, $input) && $input[$key] !== '' && $input[$key] !== null) {  
            if (!is_numeric($input[$key])) {  
                return 0.0;  
            }  
            $val = round((float)$input[$key], 2);  
            return $val > 0 ? $val : 0.0;  
        }  
    }  
    return 0.0;  
}  
  
function mutateBalanceAtomic(  
    PDO $pdo,  
    int $userId,  
    float $balanceDelta,  
    float $ledgerAmount,  
    string $type,  
    string $meta  
): float {  
    $pdo->beginTransaction();  
    try {  
        $selectStmt = $pdo->prepare('SELECT balance FROM users WHERE id = :id FOR UPDATE');  
        $selectStmt->execute(['id' => $userId]);  
        $row = $selectStmt->fetch();  
  
        if (!is_array($row)) {  
            throw new DomainExceptionWithCode('User not found.', 404, 'USER_NOT_FOUND');  
        }  
  
        $currentBalance = round((float)$row['balance'], 2);  
        $newBalance     = round($currentBalance + $balanceDelta, 2);  
  
        if ($newBalance < 0) {  
            throw new DomainExceptionWithCode('Insufficient balance.', 400, 'INSUFFICIENT_BALANCE');  
        }  
  
        $updateStmt = $pdo->prepare('UPDATE users SET balance = :balance WHERE id = :id');  
        $updateStmt->execute([  
            'balance' => $newBalance,  
            'id'      => $userId,  
        ]);  
  
        $insertStmt = $pdo->prepare(  
            'INSERT INTO transactions (user_id, type, amount, balance_after, meta) VALUES (:user_id, :type, :amount, :balance_after, :meta)'  
        );  
        $insertStmt->execute([  
            'user_id'       => $userId,  
            'type'          => $type,  
            'amount'        => $ledgerAmount,  
            'balance_after' => $newBalance,  
            'meta'          => $meta,  
        ]);  
  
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
// 5. ACTION ROUTING  
// ============================================================================  
$routeMap = [  
    'api/deposit'      => 'deposit',  
    'deposit'          => 'deposit',  
    'api/bets-history' => 'bets_history',  
    'bets-history'     => 'bets_history',  
    'api/transactions' => 'transactions',  
    'transactions'     => 'transactions',  
];  
  
$rawBody   = file_get_contents('php://input') ?: '';  
$headers   = getRequestHeadersLower();  
$inputData = normalizeRequest($_GET, $_POST, $rawBody, (string)($_SERVER['REQUEST_URI'] ?? '/'), $routeMap);  
$action    = (string)$inputData['action'];  
  
if ($action === 'deposit') {  
    requirePostMethod('deposit');  
    $userId = requireAuth($pdo, $inputData, $headers);  
  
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
    $userId = requireAuth($pdo, $inputData, $headers);  
  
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
