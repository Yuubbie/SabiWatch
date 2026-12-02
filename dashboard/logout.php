<?php
require_once __DIR__ . '/lib/auth.php';

// Sign out only via the form button (POST + CSRF), so a link on another site cannot sign you out
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && csrf_ok()) {
    logout_now();
}
header('Location: login.php');
