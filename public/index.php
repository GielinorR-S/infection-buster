<?php
session_start();
$root = realpath(__DIR__ . '/..');
$config = require $root . '/config/config.php';

$reportsDir = realpath($root . '/storage/reports');
$quarantineDir = realpath($root . '/storage/quarantine');

$hash = $config['ADMIN_PASSWORD_HASH'] ?? null;
if (!$hash) {
    // Default to a known weak password "change_me" if not configured
    // Prompt user to change immediately
    $hash = password_hash('change_me', PASSWORD_DEFAULT);
}

$loginError = null;
if (isset($_GET['logout'])) {
  $_SESSION = [];
  session_destroy();
  header('Location: index.php');
  exit;
}
if (isset($_POST['action']) && $_POST['action'] === 'login') {
    $password = $_POST['password'] ?? '';
    if (password_verify($password, $hash)) {
        $_SESSION['ib_authed'] = true;
        header('Location: index.php');
        exit;
    } else {
        $loginError = 'Invalid password';
    }
}

$authed = $_SESSION['ib_authed'] ?? false;

function listReports($dir)
{
    $files = @scandir($dir) ?: [];
    $out = [];
    foreach ($files as $f) {
        if ($f === '.' || $f === '..') continue;
        if (preg_match('/\\.(json|html)$/', $f)) {
            $out[] = [
                'name' => $f,
                'path' => $dir . DIRECTORY_SEPARATOR . $f,
                'mtime' => @filemtime($dir . DIRECTORY_SEPARATOR . $f)
            ];
        }
    }
  usort($out, function($a,$b){ return $b['mtime'] <=> $a['mtime']; });
    return $out;
}

function h($s) { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }

$canShell = function_exists('shell_exec') && stripos(ini_get('disable_functions') ?: '', 'shell_exec') === false;

function detect_home_dir_web(string $root): ?string {
  $home = getenv('HOME');
  if ($home && is_dir($home)) return realpath($home) ?: $home;
  if (function_exists('posix_getpwuid')) {
    $info = @posix_getpwuid(@getmyuid());
    if (!empty($info['dir']) && is_dir($info['dir'])) return realpath($info['dir']) ?: $info['dir'];
  }
  $r = realpath($root) ?: $root;
  $parts = preg_split('#[\\/]+#', $r);
  $idx = array_search('public_html', array_map('strtolower', $parts), true);
  if ($idx !== false && $idx >= 1) {
    $guess = implode(DIRECTORY_SEPARATOR, array_slice($parts, 0, $idx));
    if ($guess && is_dir($guess)) return $guess;
  }
  $parent = dirname($r);
  return is_dir($parent) ? $parent : null;
}

?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>Infection Buster</title>
  <style>
    body{font-family:system-ui,-apple-system,Segoe UI,Roboto,Ubuntu,Cantarell,Noto Sans,sans-serif; max-width: 900px; margin: 2rem auto; padding: 0 1rem;}
    header{display:flex;justify-content:space-between;align-items:center}
    .card{border:1px solid #ddd;border-radius:8px;padding:1rem;margin:.75rem 0;background:#fff}
    .muted{color:#666;font-size:.9rem}
    .danger{color:#b00020}
    .btn{display:inline-block;background:#0b5ed7;color:#fff;padding:.5rem .75rem;border-radius:6px;text-decoration:none;border:none;cursor:pointer}
    .btn[disabled]{background:#999;cursor:not-allowed}
    .list li{margin:.4rem 0}
    .tag{display:inline-block;background:#eef;border:1px solid #ccd;border-radius:12px;padding:.1rem .5rem;margin-left:.5rem;font-size:.8rem}
    .banner{background:#fff3cd;border:1px solid #ffeeba;color:#856404;padding:.6rem;border-radius:6px}
  </style>
</head>
<body>
  <header>
    <h1>Infection Buster</h1>
    <?php if ($authed): ?>
      <a class="btn" href="?logout=1">Logout</a>
    <?php endif; ?>
  </header>

  <?php if (!$authed): ?>
    <div class="card">
      <h3>Login</h3>
      <?php if ($config['ADMIN_PASSWORD_HASH'] === null): ?>
        <p class="banner">Default password is <code>change_me</code>. Update <code>config/config.php</code> immediately.</p>
      <?php endif; ?>
      <?php if ($loginError): ?><p class="danger"><?php echo h($loginError); ?></p><?php endif; ?>
      <form method="post">
        <input type="hidden" name="action" value="login" />
        <label>Password<br><input type="password" name="password" required /></label>
        <div style="margin-top:.75rem"><button class="btn" type="submit">Sign in</button></div>
      </form>
    </div>
  <?php else: ?>
    <?php if ($config['ADMIN_PASSWORD_HASH'] === null): ?>
      <p class="banner">You're using the default password. Change <code>ADMIN_PASSWORD_HASH</code> in <code>config/config.php</code> to a secure hash.</p>
    <?php endif; ?>

    <div class="card">
      <h3>Reports</h3>
      <ul class="list">
        <?php foreach (listReports($reportsDir) as $r): ?>
          <li>
            <a href="../storage/reports/<?php echo h($r['name']); ?>" target="_blank"><?php echo h($r['name']); ?></a>
            <span class="tag"><?php echo date('Y-m-d H:i:s', $r['mtime']); ?></span>
          </li>
        <?php endforeach; ?>
        <?php if (empty(listReports($reportsDir))): ?>
          <li class="muted">No reports yet. Run a scan via SSH.</li>
        <?php endif; ?>
      </ul>
    </div>

    <div class="card">
      <h3>Run scan (optional)</h3>
      <p class="muted">Best run via SSH. Web-triggered scans require <code>shell_exec</code>. Choose what to scan:</p>
      <form method="post" style="display:grid;gap:.5rem;align-items:start">
        <input type="hidden" name="action" value="scan" />
        <?php $home = detect_home_dir_web($root); ?>
        <label><input type="radio" name="scope" value="parent" checked /> Parent of app (<?php echo h(dirname($root)); ?>)</label>
        <label><input type="radio" name="scope" value="public_html" /> public_html only</label>
        <label><input type="radio" name="scope" value="home" /> Entire account home <?php if ($home): ?>(<?php echo h($home); ?>)<?php endif; ?></label>
        <label><input type="radio" name="scope" value="custom" /> Custom path</label>
        <input type="text" name="custom_path" placeholder="/absolute/path" />
        <label><input type="checkbox" name="include_node" value="1" /> Include node_modules</label>
        <label><input type="checkbox" name="include_git" value="1" /> Include .git/.github</label>
        <div>
          <button class="btn" type="submit" <?php echo $canShell ? '' : 'disabled'; ?>>Run scan</button>
          <?php if (!$canShell): ?><span class="muted">shell_exec disabled</span><?php endif; ?>
        </div>
      </form>
      <?php
      if (isset($_POST['action']) && $_POST['action'] === 'scan' && $canShell) {
          $scope = $_POST['scope'] ?? 'parent';
          $report = $root . '/storage/reports/webui-latest.json';
          $cmd = 'php ' . escapeshellarg($root . '/bin/scan.php');
      $flags = '';
      if (!empty($_POST['include_node'])) $flags .= ' --include-node';
      if (!empty($_POST['include_git'])) $flags .= ' --include-git';
      if ($scope === 'home') {
              $cmd .= ' --home --report=' . escapeshellarg($report);
          } elseif ($scope === 'public_html') {
              $cmd .= ' --preset=public_html --report=' . escapeshellarg($report);
          } elseif ($scope === 'custom') {
              $custom = trim((string)($_POST['custom_path'] ?? ''));
              if ($custom !== '') {
          $cmd .= ' --path=' . escapeshellarg($custom) . ' --report=' . escapeshellarg($report);
              } else {
                  echo '<p class="danger">Please enter a custom path.</p>';
                  $cmd = null;
              }
          } else {
              $cmd .= ' --preset=parent --report=' . escapeshellarg($report);
          }
          if ($cmd) {
        $out = shell_exec($cmd . $flags . ' 2>&1');
              echo '<pre>' . h($out ?? '') . '</pre>';
          }
      }
      ?>
    </div>

    <div class="card">
      <h3>Full account sweep (home)</h3>
      <p class="muted">Runs signatures + forensics + hardening over your account home. Produces a concise text summary you can copy here.</p>
      <form method="post" style="display:grid;gap:.5rem;align-items:start">
        <input type="hidden" name="action" value="sweep" />
        <label><input type="checkbox" name="sweep_include_node" value="1" checked /> Include node_modules</label>
        <label><input type="checkbox" name="sweep_include_git" value="1" checked /> Include .git/.github</label>
        <div>
          <button class="btn" type="submit" <?php echo $canShell ? '' : 'disabled'; ?>>Run full sweep</button>
          <?php if (!$canShell): ?><span class="muted">shell_exec disabled</span><?php endif; ?>
        </div>
      </form>
      <?php
      if (isset($_POST['action']) && $_POST['action'] === 'sweep' && $canShell) {
          $cmd = 'php ' . escapeshellarg($root . '/bin/sweep.php') . ' --home';
          if (!empty($_POST['sweep_include_node'])) $cmd .= ' --include-node';
          if (!empty($_POST['sweep_include_git'])) $cmd .= ' --include-git';
          $out = shell_exec($cmd . ' 2>&1');
          echo '<pre>' . h($out ?? '') . '</pre>';
          // Attempt to show the latest sweep summary file link
          $files = glob($root . '/storage/reports/sweep-*.txt');
          rsort($files);
          if (!empty($files)) {
              $latest = basename($files[0]);
              echo '<p>Latest summary: <a target="_blank" href="../storage/reports/' . h($latest) . '">' . h($latest) . '</a></p>';
          }
      }
      ?>
    </div>

    <div class="card">
      <h3>Quick file count</h3>
      <p class="muted">Exact totals for files, directories, and size with a per-folder breakdown.</p>
      <form method="post" style="display:grid;gap:.5rem;align-items:start">
        <input type="hidden" name="action" value="count" />
        <label><input type="checkbox" name="count_include_node" value="1" checked /> Include node_modules</label>
        <label><input type="checkbox" name="count_include_git" value="1" checked /> Include .git/.github</label>
        <div>
          <button class="btn" type="submit" <?php echo $canShell ? '' : 'disabled'; ?>>Run file count</button>
          <?php if (!$canShell): ?><span class="muted">shell_exec disabled</span><?php endif; ?>
        </div>
      </form>
      <?php
      if (isset($_POST['action']) && $_POST['action'] === 'count' && $canShell) {
          $cmd = 'php ' . escapeshellarg($root . '/bin/count.php') . ' --home';
          if (!empty($_POST['count_include_node'])) $cmd .= ' --include-node';
          if (!empty($_POST['count_include_git'])) $cmd .= ' --include-git';
          $out = shell_exec($cmd . ' 2>&1');
          echo '<pre>' . h($out ?? '') . '</pre>';
          $files = glob($root . '/storage/reports/count-*.txt');
          rsort($files);
          if (!empty($files)) {
              $latest = basename($files[0]);
              echo '<p>Latest: <a target="_blank" href="../storage/reports/' . h($latest) . '">' . h($latest) . '</a></p>';
          }
      }
      ?>
    </div>
  <?php endif; ?>

</body>
</html>
