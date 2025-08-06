<?php
require 'functions.php';

$action = isset($_GET['action']) ? $_GET['action'] : '';

switch($action) {
    case 'register':
        registerUser();
        break;
    case 'login':
        loginUser();
        break;
    case 'checkAuth':
        checkAuth();
        break;
    default:
        echo json_encode(['status' => 'error', 'message' => 'Action invalide']);
}

function registerUser() {
    global $db;
    
    $data = json_decode(file_get_contents('php://input'), true);
    
    $username = validateInput($data['username']);
    $email = validateInput($data['email']);
    $password = password_hash($data['password'], PASSWORD_BCRYPT);
    
    try {
        $stmt = $db->prepare("INSERT INTO users (username, email, password) VALUES (?, ?, ?)");
        $stmt->execute([$username, $email, $password]);
        
        echo json_encode(['status' => 'success', 'message' => 'Utilisateur enregistré avec succès']);
    } catch(PDOException $e) {
        echo json_encode(['status' => 'error', 'message' => 'Erreur lors de l\'enregistrement']);
    }
}

function loginUser() {
    global $db;
    
    $data = json_decode(file_get_contents('php://input'), true);
    
    $username = validateInput($data['username']);
    $password = $data['password'];
    
    try {
        $stmt = $db->prepare("SELECT * FROM users WHERE username = ?");
        $stmt->execute([$username]);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);
        
        if ($user && password_verify($password, $user['password'])) {
            $token = generateToken($user['id']);
            echo json_encode([
                'status' => 'success',
                'token' => $token,
                'user' => [
                    'id' => $user['id'],
                    'username' => $user['username'],
                    'email' => $user['email']
                ]
            ]);
        } else {
            echo json_encode(['status' => 'error', 'message' => 'Identifiants incorrects']);
        }
    } catch(PDOException $e) {
        echo json_encode(['status' => 'error', 'message' => 'Erreur de connexion']);
    }
}

function checkAuth() {
    $headers = getallheaders();
    if (isset($headers['Authorization'])) {
        $token = str_replace('Bearer ', '', $headers['Authorization']);
        $userId = verifyToken($token);
        
        if ($userId) {
            echo json_encode(['status' => 'success', 'userId' => $userId]);
        } else {
            echo json_encode(['status' => 'error', 'message' => 'Token invalide']);
        }
    } else {
        echo json_encode(['status' => 'error', 'message' => 'Token manquant']);
    }
}
?>