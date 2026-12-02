<?php
require_once __DIR__ . '/lib/auth.php';
require_once __DIR__ . '/lib/view.php';

start_secure_session();
if (current_user()) {
    header('Location: index.php');
    exit;
}

$error = '';
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $user = is_string($_POST['username'] ?? null) ? trim($_POST['username']) : '';
    $pass = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';
    if (!csrf_ok()) {
        $error = 'The form expired. Please try again.';
    } elseif ($user === '' || $pass === '' || strlen($user) > 64 || strlen($pass) > 200) {
        $error = 'Enter your username and password.';
    } else {
        $error = attempt_login($user, $pass);
        if ($error === '') {
            header('Location: index.php');
            exit;
        }
    }
}

page_start('Sign in', false);
?>
<section class="login">
  <h1>Sign in</h1>
  <p class="muted">The dashboard shows every weakness on every computer, so only administrators can see it.</p>
  <?php if ($error): ?><p class="alert" role="alert"><?= h($error) ?></p><?php endif; ?>
  <form method="post" action="login.php" autocomplete="on">
    <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
    <label for="username">Username</label>
    <input id="username" name="username" type="text" required maxlength="64" autocomplete="username" autofocus>
    <label for="password">Password</label>
    <input id="password" name="password" type="password" required maxlength="200" autocomplete="current-password">
    <button type="submit">Sign in</button>
  </form>
</section>
<?php page_end();
