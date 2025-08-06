<?php
require 'config.php';

function validateInput($data) {
    $data = trim($data);
    $data = stripslashes($data);
    $data = htmlspecialchars($data);
    return $data;
}

function generateToken($userId) {
    return bin2hex(random_bytes(32)) . '.' . $userId;
}

function verifyToken($token) {
    $parts = explode('.', $token);
    if (count($parts) === 2) {
        return $parts[1]; // Retourne l'ID utilisateur
    }
    return false;
}
?>