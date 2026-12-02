# SabiWatch

Author: Ubong Emmanuel James  
Independent project

&nbsp;

> A small security guard for your Windows computers.
> It checks them every 4 hours, gives each one a score out of 100, tells you what to fix first,
> and texts your phone when something serious happens.

&nbsp;

**Why "SabiWatch"?** *Sabi* is Pidgin for **to know**. SabiWatch is the watch that knows what's wrong with your computers.

It started life as **Sentinel**. Then I remembered Microsoft Sentinel and SentinelOne exist, and I didn't fancy explaining the difference in every class. 😄

So you'll still see "Sentinel" in a few places: the `C:\Sentinel` folder, the "Sentinel Collector" task, the script names, the database and my older screenshots. That's on purpose. Renaming those would break every computer that already runs it.

&nbsp;

---

## About the project

&nbsp;

Big companies have a **SOC** (Security Operations Centre).

A room full of screens. People watching alerts all day. Coffee everywhere.

Small offices, schools and churches don't have that.

They have one IT person who is also fixing the printer, resetting passwords and explaining for the third time that "the internet is not the blue E".

&nbsp;

**SabiWatch is a mini SOC for that one IT person.**

&nbsp;

It has three parts:

&nbsp;

**1. The Collector** (PowerShell)

Runs quietly on each Windows PC every 4 hours.

It looks around and writes down what it sees: firewall, antivirus, updates, admin accounts, open ports, failed sign-ins, disk space and more.

It **only reads**. It never changes a setting. It's a guard, not a mechanic.

&nbsp;

**2. The Dashboard** (PHP + MySQL on XAMPP)

Receives those reports, scores each computer out of 100, and shows a simple page:

- 🟢 **80 – 100** → Healthy
- 🟠 **50 – 79** → Needs attention
- 🔴 **below 50** → At risk

&nbsp;

Click a computer and it tells you exactly what's wrong, in plain English, worst problem first.

&nbsp;

**3. The Alerts** (Telegram)

Something serious happens, like a firewall switched off or someone guessing passwords, and SabiWatch texts my phone. No need to stare at the dashboard all day.

Because nobody is watching a dashboard at 2am. 😴

&nbsp;

---

## Objectives

&nbsp;

1. See the security health of every computer **on one page**, without walking to each desk.

2. Catch the classic mistakes early: firewall off, antivirus off, no updates for months, too many admins, Guest account on.

3. Spot attacks in progress, like someone guessing passwords (lots of failed sign-ins).

4. Notice when an important file is secretly changed. Malware loves editing the `hosts` file to send you to fake websites.

5. Build it **safely**: the security tool itself should not become the weak point.

6. Put core Windows security skills to work: PowerShell, event logs, ports, firewall, performance checks and risk scoring.

&nbsp;

---

## What it checks

&nbsp;

| Check | Why you should care | How bad if failed |
| --- | --- | --- |
| Firewall on? | No firewall = gate wide open at 2am | High |
| Antivirus real-time protection on? | Malware walks in and makes itself at home | Critical |
| Antivirus definitions older than 7 days? | Old definitions don't know the new criminals | Medium |
| No Windows update in 30+ days? | Unpatched PCs are the number one way in | High |
| Guest account enabled? | Anyone can sit down and sign in. No password. Just vibes | High |
| More than 2 administrators? | Everyone is "admin" until something breaks | Medium |
| Remote Desktop on? | Favourite door for password guessers and ransomware | Medium |
| Risky ports open (21, 23, 1433, 3306, 3389, 5900)? | Services other devices can poke at | Medium / High |
| BitLocker off? | Laptop stolen = every file stolen | Medium |
| Failed sign-ins in 24 hours? | 1–4 is probably typos. 5+ is somebody guessing passwords | Low / High |
| Disk or memory below 15% free? | Slow PC, crashes, failed updates | Medium / Low |
| Not restarted in 14+ days? | Updates are waiting. Restart is not a suggestion | Low |
| `hosts` file changed? | Classic malware trick to redirect websites | High |

&nbsp;

**Score = 100 minus points.**

Critical = -25 &nbsp;·&nbsp; High = -15 &nbsp;·&nbsp; Medium = -8 &nbsp;·&nbsp; Low = -3

&nbsp;

---

## Implement steps

&nbsp;

You need: a Windows 10/11 PC where **you are the admin**, **XAMPP** (Apache + MySQL + PHP), and about **20 minutes**.

I did the whole install from the terminal. We are CLI people here.

Every command below runs in **PowerShell as Administrator**, in **one window**. Don't close it halfway, some steps remember things from earlier steps.

&nbsp;

> **Before you run anything: read the code.** The collector runs as SYSTEM, the most powerful account on Windows. Never run a security tool from GitHub (including mine) without looking at what it does first. It's two PowerShell files in `collector\`. That's the job.
>
> **Only install it on computers you own or are allowed to manage.**

&nbsp;

### Step 1 — Download SabiWatch and copy the dashboard into XAMPP

&nbsp;

```powershell
cd $env:USERPROFILE\Downloads
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest https://github.com/Yuubbie/SabiWatch/archive/refs/heads/main.zip -OutFile .\SabiWatch.zip -UseBasicParsing
Expand-Archive .\SabiWatch.zip -DestinationPath .\SabiWatch -Force
$src = "$env:USERPROFILE\Downloads\SabiWatch\SabiWatch-main"
Test-Path C:\xampp\htdocs\sentinel
```

If that last line says `False`, copy:

```powershell
Copy-Item "$src\dashboard" C:\xampp\htdocs\sentinel -Recurse
Get-ChildItem C:\xampp\htdocs\sentinel -Name
```

If it says `True`, an old copy is there. Upgrading? Follow the v1.1 and v1.2 upgrade notes further down instead. Starting fresh? Remove it first with `Remove-Item C:\xampp\htdocs\sentinel -Recurse -Force`, or the new files end up in a folder inside a folder.

&nbsp;

### Step 2 — Start the engines

&nbsp;

Open **XAMPP Control Panel** → **Start** Apache and MySQL. Both turn green.

&nbsp;

### Step 3 — Make a strong database password (no `password123` here, we have a reputation)

&nbsp;

```powershell
$dbpass = -join ((48..57)+(65..90)+(97..122) | Get-Random -Count 24 | % {[char]$_})
"DB password length: $($dbpass.Length)"
```

Expect `24`. The password stays in this window's memory. Nobody sees it. Not even you. (The dashboard uses it, you never type it.)

&nbsp;

### Step 4 — Put the password into the files

&nbsp;

```powershell
$dir = 'C:\xampp\htdocs\sentinel'
(Get-Content "$dir\config.php" -Raw).Replace("'ChangeThisPassword!'", "'$dbpass'") | Set-Content "$dir\config.php" -NoNewline -Encoding ASCII
(Get-Content "$dir\install.sql" -Raw).Replace("'ChangeThisPassword!'", "'$dbpass'") | Set-Content "$dir\install.sql" -NoNewline -Encoding ASCII
Select-String -Path "$dir\config.php","$dir\install.sql" -Pattern 'ChangeThisPassword' -SimpleMatch
```

The last line must print **nothing**. That means no placeholder is left behind.

Why `-Encoding ASCII`? PowerShell 5's "UTF8" adds an invisible mark at the start of the file, and PHP would print it on the page. Small thing. Big headache.

&nbsp;

### Step 5 — Create the database (no phpMyAdmin needed)

&nbsp;

```powershell
cmd /c "C:\xampp\mysql\bin\mysql.exe -u root -p < C:\xampp\htdocs\sentinel\install.sql"
C:\xampp\mysql\bin\mysql.exe -u root -p -e "SHOW TABLES FROM sentinel; SELECT user,host FROM mysql.user WHERE user='sentinel';"
```

It asks for the MySQL **root** password each time. Brand-new XAMPP has **no** root password, so just press Enter. (Then please give root a password, see *What happened on my laptop* below. Mine was empty too. Not anymore.)

Expect **7 tables** (`agents`, `alerts_sent`, `baselines`, `findings`, `machines`, `reports`, `users`) and a user `sentinel` on `localhost`.

Then delete `install.sql` and the upgrade files. `install.sql` now holds your password and has no business sitting in a web folder, and a fresh install doesn't need the upgrades:

```powershell
Remove-Item "$dir\install.sql", "$dir\upgrade_v1_1.sql", "$dir\upgrade_v1_2.sql"
Test-Path "$dir\install.sql"
```

Must print `False`.

&nbsp;

### Step 6 — Create your dashboard admin

&nbsp;

Pick a password of **12+ characters** (plain keyboard characters). Different from your MySQL one. It's typed hidden and never lands in your PowerShell history.

```powershell
cd C:\xampp\htdocs\sentinel
$p = Read-Host "New dashboard password (12+ chars)" -AsSecureString
$b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($p)
$plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b)
[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b)
$plain | C:\xampp\php\php.exe lib\cli.php add-admin admin
Remove-Variable plain, p, b
```

Expect `Admin 'admin' created.` (Use your own name instead of `admin` if you like. I used `ubong`.)

&nbsp;

### Step 7 — Check the dashboard

&nbsp;

```powershell
Start-Process http://localhost/sentinel
```

You get the **Sign in** page. Sign in. You should see **"No machines yet"**. Empty, but alive. → [screenshot 02](screenshots/02_dashboard_empty.png)

Chrome might offer a saved phpMyAdmin login here (same `localhost`). Clear it and type your SabiWatch one.

&nbsp;

### Step 8 — Give this PC its own token and install the collector

&nbsp;

Every PC gets its **own** token. It goes straight from the dashboard into the collector, never on screen:

```powershell
$pcToken = (C:\xampp\php\php.exe C:\xampp\htdocs\sentinel\lib\cli.php add-pc $env:COMPUTERNAME)[1]
"Token length: $($pcToken.Length)"
cd "$src\collector"
Get-ChildItem *.ps1 | Unblock-File
powershell -ExecutionPolicy Bypass -File .\Install-Sentinel.ps1 -Token $pcToken
Remove-Variable pcToken
```

Expect `Token length: 48`, then `Sent to dashboard: score XX (...), N findings` and `0 sections had errors`. → [screenshot 03](screenshots/03_collector_installed_score81.png)

This creates `C:\Sentinel` (only Administrators and SYSTEM can open it), schedules the collector every 4 hours as SYSTEM (on battery too), and runs it once.

&nbsp;

### Step 9 — Refresh

&nbsp;

Your computer appears with its score. Don't take it personally. Nobody scores 100 on day one.

Check it reported with its own token:

```powershell
C:\xampp\php\php.exe C:\xampp\htdocs\sentinel\lib\cli.php list
```

Your computer shows `active` with a **LAST REPORT** time (not `never`).

Before publishing these steps, I ran the database and dashboard part on a **brand-new database**: 7 tables, admin created, sign-in, a PC token, a report accepted, and the old placeholder token refused. Then I wrote them down for you.

&nbsp;

### Optional extras

&nbsp;

- **HTTPS** (do this before adding other PCs): see *Turning on HTTPS* below.
- **Telegram alerts:** see *v1.2: SabiWatch texts me now* below. Create a bot with the real `@BotFather` (blue tick!), then put the token in with a hidden prompt, exactly like the admin password above. Never paste it in a browser.
- **More PCs:** run `add-pc <THATPCNAME>` here, copy the `collector` folder to that PC, and install it there with that token and `-ServerUrl https://<this-pc>/sentinel/ingest.php`.
- **Clean up** the download when you're done: `Remove-Item "$env:USERPROFILE\Downloads\SabiWatch", "$env:USERPROFILE\Downloads\SabiWatch.zip" -Recurse`

&nbsp;

---

## What happened on my laptop

&nbsp;

I installed SabiWatch on my own laptop (Windows 11 Pro, build 26300) on 1 December 2026.

It found a real problem in its **own** server within 2 minutes. I'll take that.

&nbsp;

| Time | Score | What happened |
| --- | --- | --- |
| 18:02 | 81 🟢 | First scan, run by me during install |
| 18:03 | 78 🟠 | First scheduled scan (runs as SYSTEM). Memory dipped under 15%, one more Low finding |
| 18:11 | **89** 🟢 | After I fixed the MySQL finding below |

&nbsp;

### The finding: my database was open to the whole network

&nbsp;

SabiWatch flagged: **"Port 3306 open to the whole network (MySQL / MariaDB database)"** — `mysqld` listening on `:::3306`. → [screenshot 05](screenshots/05_findings_before_fix.png)

Translation: anyone on the same WiFi could try to log in to my database. And XAMPP's `root` account has no password by default. Not a vibe.

&nbsp;

**The fix (from the terminal):**

```powershell
$ini = 'C:\xampp\mysql\bin\my.ini'
Copy-Item $ini "$ini.bak"
(Get-Content $ini -Raw) -replace '(?m)^[ \t]*#[ \t]*bind-address="127\.0\.0\.1"', 'bind-address="127.0.0.1"' | Set-Content $ini -NoNewline -Encoding ASCII
```

The safe setting was already in the file, just switched off with a `#`. I removed the `#`, kept a backup, and restarted MySQL in the XAMPP panel.

&nbsp;

**The proof:**

```powershell
Get-NetTCPConnection -LocalPort 3306 -State Listen | Select-Object LocalAddress, LocalPort
```

Now only `127.0.0.1  3306`. Local only. → [screenshot 07](screenshots/07_mysql_now_local_only.png)

Re-scan → the finding is gone, score **89, Healthy**. → [screenshot 09](screenshots/09_dashboard_after_fix_healthy.png)

&nbsp;

Find it. Fix it. Prove it. That's the whole job.

&nbsp;

---

## Live demo: 3 attacks, 3 detections

&nbsp;

I tested all three on my own laptop. Every test followed the same rule:

**check first → back up → attack → detect → restore → prove it's back to normal.**

No guessing. If a check didn't match, I stopped.

&nbsp;

First, a small helper that starts a scan and **waits until it has really finished** (no blind "sleep 30 and hope"):

```powershell
function Invoke-SentinelScan {
    $before = (Get-ScheduledTaskInfo -TaskName 'Sentinel Collector').LastRunTime
    Start-ScheduledTask -TaskName 'Sentinel Collector'
    $i = 0
    do {
        Start-Sleep 2; $i++
        $state = (Get-ScheduledTask -TaskName 'Sentinel Collector').State
        $info  = Get-ScheduledTaskInfo -TaskName 'Sentinel Collector'
    } while (($state -eq 'Running' -or $info.LastRunTime -eq $before) -and $i -lt 60)
    Start-Sleep 1
    $info = Get-ScheduledTaskInfo -TaskName 'Sentinel Collector'
    "Scan finished: $($info.LastRunTime.ToString('yyyy-MM-dd HH:mm:ss'))   Result code: $($info.LastTaskResult)   State: $((Get-ScheduledTask -TaskName 'Sentinel Collector').State)"
    Get-Content C:\Sentinel\Logs\collector.log -Tail 1
}
```

`Result code: 0` = success.

(Fun fact: my first version printed `267009`. That's Windows for "still running". The helper read the result a split second too early. Fixed by reading it again after the task finishes. Even the helper got audited.)

&nbsp;

### Demo 1 — Malware edits the hosts file 🕵️

&nbsp;

**Before:** confirm the stored fingerprint matches the real file, and the file ends cleanly.

```powershell
$hosts = "$env:windir\System32\drivers\etc\hosts"
& C:\xampp\mysql\bin\mysql.exe -u root -e "SELECT path, sha256 FROM sentinel.baselines;"
(Get-FileHash $hosts -Algorithm SHA256).Hash.ToLower()
```

Both hashes must be identical.

&nbsp;

**Back up, and prove the backup is identical:**

```powershell
$orig = (Get-FileHash $hosts -Algorithm SHA256).Hash
$bak  = 'C:\Sentinel\hosts.backup'
Copy-Item $hosts $bak
(Get-FileHash $bak -Algorithm SHA256).Hash -eq $orig
```

Must print `True`.

&nbsp;

**Attack:**

```powershell
Add-Content -Path $hosts -Value '127.0.0.1 example-bank.test' -Encoding ASCII
[System.Net.Dns]::GetHostAddresses('example-bank.test') | Select-Object -ExpandProperty IPAddressToString
```

Prints `127.0.0.1`, so the redirect really works. (`.test` is a reserved name that never exists on the internet, so no real website is harmed.) → [screenshot 10](screenshots/10_demo1_hosts_tampered.png)

&nbsp;

**Detect:** `Invoke-SentinelScan` → score drops to **71**, and a red **High: "Protected file changed: hosts"** card sits at the top. → [screenshot 12](screenshots/12_demo1_alert_dashboard.png)

&nbsp;

**Restore and prove:**

```powershell
Copy-Item $bak $hosts -Force
(Get-FileHash $hosts -Algorithm SHA256).Hash -eq $orig
ipconfig /flushdns
```

Must print `True`. Re-scan → back to **89**. → [screenshot 15](screenshots/15_demo1_recovered_healthy.png)

Why restore from a backup instead of deleting the line? Deleting can leave an extra blank line. Different bytes = different fingerprint = alert never clears.

&nbsp;

### Demo 2 — Someone switches off the firewall 🏖️

&nbsp;

My first plan was to switch off the **Public** profile. Then I checked: on my laptop, Public protects a real network adapter. Switching it off, even for a minute, is a real risk. A security test should not create a security problem.

So I used the **Domain** profile. It only applies to PCs joined to a company domain, and mine isn't. Zero real exposure, same alert.

&nbsp;

**Before:**

```powershell
(Get-CimInstance Win32_ComputerSystem).PartOfDomain
Get-NetConnectionProfile | Select-Object InterfaceAlias, NetworkCategory
```

Must be `False`, and no adapter may show `DomainAuthenticated`.

&nbsp;

**Attack and verify:**

```powershell
Set-NetFirewallProfile -Profile Domain -Enabled False
Get-NetFirewallProfile | Select-Object Name, Enabled
```

Domain `False`, Private and Public still `True`. → [screenshot 17](screenshots/17_demo2_domain_firewall_off.png)

&nbsp;

**Detect:** `Invoke-SentinelScan` → **74**, red **High: "Firewall is OFF for the Domain network profile"**. → [screenshot 19](screenshots/19_demo2_alert_dashboard.png)

&nbsp;

**Restore:**

```powershell
Set-NetFirewallProfile -Profile Domain -Enabled True
Get-NetFirewallProfile | Select-Object Name, Enabled
```

All three `True`. Re-scan → **89**. → [screenshot 21](screenshots/21_demo2_clean_scan.png)

&nbsp;

### Demo 3 — Someone guesses passwords 🔐

&nbsp;

**Before:** make sure the target account does **not** exist, so nobody gets locked out.

```powershell
Get-LocalUser -Name testuser -ErrorAction SilentlyContinue
(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddHours(-24)} -ErrorAction SilentlyContinue).Count
```

The first line must print nothing. The second is the current count of failed sign-ins (event 4625).

&nbsp;

**Attack:** run this a few times and type a wrong password each time:

```powershell
runas /user:$env:COMPUTERNAME\testuser cmd
```

Each one answers `1326: The user name or password is incorrect.` and Windows writes event 4625. → [screenshot 22](screenshots/22_demo3_failed_signins.png)

&nbsp;

**Detect:** at 5 or more in 24 hours, `Invoke-SentinelScan` → red **High: "6 failed sign-in attempts in the last 24 hours. Most targeted: testuser (6)"**. → [screenshot 24](screenshots/24_demo3_alert_dashboard.png)

&nbsp;

**Restore:** there isn't one, on purpose. The events age out after 24 hours.

I did **not** clear the Security log. Clearing logs is exactly what attackers do to hide, Windows records it (event 1102), and it destroys real evidence. The alert stays until the evidence expires. Just like a real SOC.

&nbsp;

### The scoreboard

&nbsp;

| Demo | Attack | Caught as | Back to normal |
| --- | --- | --- | --- |
| 1. Hosts file | Redirect added and proven working | High, score 71 | ✅ Hash identical, score 89 |
| 2. Firewall | Domain profile switched off | High, score 74 | ✅ All profiles on, score 89 |
| 3. Password guessing | 6 failed sign-ins | High, score 74 | ⏳ Ages out after 24 hours |

&nbsp;

All 24 screenshots are in the [`screenshots`](screenshots) folder, numbered in order.

&nbsp;

---

## Turning on HTTPS (do this before adding other PCs)

&nbsp;

On one laptop the reports never leave the machine. The moment a second PC reports in, the token and reports cross the network, and anyone with Wireshark can read plain HTTP. So: HTTPS first, more PCs later.

XAMPP ships with HTTPS switched on, but with a default certificate that is **the same on every XAMPP install in the world**. That's not a lock, that's a sticker of a lock. I replaced it.

&nbsp;

**1. Make my own certificate** (valid for `localhost`, `127.0.0.1`, `::1`, 397 days, not allowed to sign anything else):

```powershell
$conf = 'C:\xampp\apache\conf'
@"
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
[dn]
CN = localhost
[v3]
subjectAltName = DNS:localhost,IP:127.0.0.1,IP:::1
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
"@ | Set-Content "$env:TEMP\sentinel-cert.cnf" -Encoding ASCII
& C:\xampp\apache\bin\openssl.exe req -x509 -newkey rsa:2048 -nodes -sha256 -days 397 -keyout "$conf\ssl.key\sentinel-localhost.key" -out "$conf\ssl.crt\sentinel-localhost.crt" -config "$env:TEMP\sentinel-cert.cnf"
```

&nbsp;

**2. Lock the private key** (Apache runs as my user, so my user gets read, nobody else):

```powershell
icacls "$conf\ssl.key\sentinel-localhost.key" /inheritance:r /grant:r "$env:COMPUTERNAME\$env:USERNAME`:R" "*S-1-5-32-544:F" "*S-1-5-18:F"
```

&nbsp;

**3. Edit `conf\extra\httpd-ssl.conf`** (back it up first):

| Setting | XAMPP default | Mine |
| --- | --- | --- |
| `SSLCertificateFile` | `conf/ssl.crt/server.crt` | `conf/ssl.crt/sentinel-localhost.crt` |
| `SSLCertificateKeyFile` | `conf/ssl.key/server.key` | `conf/ssl.key/sentinel-localhost.key` |
| `ServerName` | `www.example.com:443` | `localhost:443` |
| `SSLProtocol` | `all -SSLv3` (TLS 1.0 and 1.1 still allowed) | `-all +TLSv1.2 +TLSv1.3` |
| `SSLCipherSuite` | `HIGH:MEDIUM:!MD5:!RC4:!3DES` | `HIGH:!aNULL:!MD5:!RC4:!3DES` |

Check with `C:\xampp\apache\bin\httpd.exe -t` → `Syntax OK`, then restart Apache.

&nbsp;

**4. Tell Windows to trust it** (LocalMachine, so the collector running as SYSTEM trusts it too):

```powershell
Import-Certificate -FilePath "$conf\ssl.crt\sentinel-localhost.crt" -CertStoreLocation Cert:\LocalMachine\Root
```

&nbsp;

**5. Point the collector at HTTPS:** in `C:\Sentinel\collector.config.json`, change `http://localhost/sentinel/ingest.php` to `https://localhost/sentinel/ingest.php`. (New installs: pass `-ServerUrl "https://localhost/sentinel/ingest.php"` to `Install-Sentinel.ps1`.)

&nbsp;

**How I proved it works:**

| Test | Result |
| --- | --- |
| `Invoke-WebRequest https://localhost/sentinel/` | `200`, no certificate error |
| `openssl s_client -tls1_1` | **refused** (`alert protocol version`) |
| `openssl s_client -tls1_2` | `ECDHE-RSA-AES256-GCM-SHA384` |
| Chrome | padlock, no "Not secure" |
| Collector scan, then `ssl_request.log` | `::1 TLSv1.3 TLS_AES_256_GCM_SHA384 "POST /sentinel/ingest.php"` |

→ [screenshot 27](screenshots/27_https_end_to_end.png)

The report now travels encrypted with TLS 1.3. Wireshark sees noise. As it should.

&nbsp;

Certificate expires in **January 2028**. Make a new one before then, or Chrome and the collector will both complain. Loudly.

&nbsp;

---

## v1.1: Locking my own front door

&nbsp;

After building it, I sat down and tried to break my own tool. Found three holes. Fixed all three.

&nbsp;

| The hole | Why it's bad | The fix |
| --- | --- | --- |
| No login on the dashboard | Anyone who reached the page could see every weak spot on every PC | Sign-in page. Passwords stored as bcrypt hashes, never plain text |
| One token shared by every PC | Steal it from one PC = send fake reports for **all** of them | Every PC gets its own token, and a token only works for its own computer name |
| Nothing stopped password guessing | A bot could try 10,000 passwords before lunch | 5 wrong tries = account locked for 15 minutes |

&nbsp;

Extra bits that came with it:

- **One error message for everything.** Wrong username, wrong password, locked account — same message. A hacker learns nothing.
- **Safe cookies.** JavaScript can't read them, other websites can't use them, and on HTTPS they never travel unencrypted.
- **New session ID after login,** so nobody can plant a session on you before you sign in.
- **You get signed out** after 30 minutes doing nothing, or 8 hours total. Forgot to log out at the café? It handles it.
- **Sign out is a button, not a link,** so a random link on another website can't sign you out (or worse).
- **Tokens are stored as hashes.** Even if someone dumps the database, they don't get working tokens.
- **Kill one PC's token** without touching the others: `revoke-pc`. Laptop stolen? One command.

&nbsp;

### The admin tool (CLI, obviously)

&nbsp;

It only runs from the command line. Open it in a browser and you get a 404 — that's on purpose.

```powershell
cd C:\xampp\htdocs\sentinel

# Make an admin (the password is read from the keyboard, never typed on the command line)
C:\xampp\php\php.exe lib\cli.php add-admin ubong

# Give a PC its own token (shown ONCE, then only the hash is kept)
C:\xampp\php\php.exe lib\cli.php add-pc CLIENT04

# Kill a PC's token
C:\xampp\php\php.exe lib\cli.php revoke-pc CLIENT04

# See all PCs and admins
C:\xampp\php\php.exe lib\cli.php list
```

&nbsp;

### Did I test it? Of course I did

&nbsp;

29 automatic tests in `tests/run_tests.sh`. They start a real PHP server and attack it with `curl`:

- no login → sent to the sign-in page
- wrong password, unknown user, missing CSRF token → all refused
- 5 wrong passwords → locked, even with the right password after
- session ID changes after login
- signing out with a link → ignored, with the button → works
- PC token used for a different PC name → 403
- revoked token → 401
- old shared token after switching it off → 401

&nbsp;

**Result: 29 passed, 0 failed.**

&nbsp;

I also tested the upgrade path: new code with an old config still accepts reports, so upgrading doesn't break anything halfway.

&nbsp;

### Then I did it for real on my own laptop

&nbsp;

Tests are nice. My actual machine is nicer. Here's what happened (2 Dec 2026, 5am, because apparently that's when security happens):

&nbsp;

1. Downloaded v1.1 from GitHub and **checked the file fingerprints (SHA-256)** before using anything. Trust, but verify.
2. Backed up the old version first. Always.
3. Added the 2 new tables as MySQL root.
4. Copied the new files **without touching my config.php** (my real passwords live there).
5. Created my admin account. Signed in. ✅
6. Gave CLIENT04 its own token. It went straight into the collector's config **without ever showing on screen**.
7. Ran a scan → it reported in with its **new** token.
8. Switched off the old shared token, then attacked my own dashboard with it → **401. Refused.** 🔒
9. Ran another scan → new token still works.

&nbsp;

Old key dead. New key works. That's the whole point. → [screenshot 28](screenshots/28_v1.1_signed_in.png), [screenshot 29](screenshots/29_v1.1_token_proof.png)

&nbsp;

One funny moment: Chrome tried to sign me in as `root` with my phpMyAdmin password, because both live on `localhost`. SabiWatch said no, with the same boring message it gives everyone. Even my own browser doesn't get special treatment.

&nbsp;

---

## v1.2: SabiWatch texts me now 📱

&nbsp;

A dashboard only helps if someone is looking at it. I'm not looking at it at 2am. So now SabiWatch sends me a Telegram message when something important happens.

&nbsp;

**What makes it message me:**

| What happened | Example message |
| --- | --- |
| A **new** High or Critical problem on a PC | `SabiWatch alert: CLIENT04 - HIGH: Firewall is OFF for the Public network profile` |
| A PC stopped reporting | `SabiWatch: PC7 has not reported since ...` |
| ...and when it comes back | `SabiWatch: PC7 is reporting again.` |
| A PC's token used to pretend to be another PC | `SabiWatch SECURITY: the token for SERVER01 was used to send a report pretending to be CLIENT04` |
| Reports with a wrong token | max **one** message per hour, so a script can't spam my phone |
| My dashboard account got locked | `...locked after 5 wrong passwords. If that was not you, someone is guessing.` |

&nbsp;

**What it does NOT do:**

- **No spam.** Same problem in the next report? No new message. It only tells me about **new** stuff.
- **No secrets in the messages.** Only the computer name, the severity and the title. No usernames, no IP addresses, no file paths. Telegram's servers can read bot messages, so they get the minimum.
- **No "just turn off certificate checks".** The connection to Telegram is checked properly, every time. If the certificate list is missing, it refuses to send rather than send insecurely.
- **No lost reports.** If Telegram is down, the report still saves. The alert just fails quietly into the error log, and the bot token is never written there.
- **Demo machines stay quiet.** Fake data doesn't wake anyone up.

&nbsp;

**The bot token stays out of the browser.** Most tutorials tell you to paste `https://api.telegram.org/bot<TOKEN>/getUpdates` into Chrome to find your chat ID. That puts your bot's password in your browser history forever. Mine has a command for it instead:

```powershell
C:\xampp\php\php.exe lib\cli.php telegram-chat-id
C:\xampp\php\php.exe lib\cli.php test-alert
C:\xampp\php\php.exe lib\cli.php check-stale     # run every hour by a scheduled task
```

&nbsp;

**Tests: 47 passed, 0 failed.** The alert tests use a fake Telegram server that records every message, then check: one message per lockout, no repeat alerts, the per-hour limit, no usernames (I planted one in a report to make sure), demo machines silent, Telegram down → report still saved, and the token never in the logs.

&nbsp;

### Live on my laptop (2 Dec 2026)

&nbsp;

- Created the bot with the **real** BotFather (blue tick). The search showed at least 6 fakes with the same name and picture, all waiting for someone's token. Phishing by look-alike, live.
- Put the token into SabiWatch **without it ever showing on screen** (hidden PowerShell prompt, then the memory wiped).
- Found my chat ID with SabiWatch's own command, so the token never touched my browser.
- First alert landed on my phone. My laptop texted me. I'll be honest, I smiled. → [screenshot 30](screenshots/30_v1.2_first_telegram_alert.png)
- Then I **rotated the token**: during setup I shared a screenshot where I'd covered the token with a red scribble, and scribbles leak. So I revoked it in BotFather and swapped in a new one. The next test alert went through, which proves SabiWatch is on the new token (Telegram would have refused the dead one). → [screenshot 31](screenshots/31_v1.2_token_rotation_and_hourly_check.png)
- Hourly stale check scheduled as SYSTEM: first run, result **0** (success).

&nbsp;

**The brute-force test.** I attacked my own dashboard: 5 wrong passwords for `ubong`. Result:

- Account locked for 15 minutes (`locked until 06:43:34`).
- My phone buzzed **in the same minute**: *"Sentinel SECURITY: dashboard account "ubong" was locked after 5 wrong passwords. If that was not you, someone is guessing."*

Attack detected, blocked, and reported to my pocket. That's a SOC doing SOC things. → [screenshot 32](screenshots/32_v1.2_lockout_alert.png), [screenshot 33](screenshots/33_v1.2_account_locked.png)

&nbsp;

Lesson I'm keeping: **to hide a secret in a screenshot, crop it out or use a solid box. Better still, never show it on screen at all.**

&nbsp;

Honest limit: if the laptop running SabiWatch is itself switched off, nothing can send "I'm off". The stale alert protects the **other** PCs, and catches a broken collector on this one.

&nbsp;

Upgrading from v1.0? Run `upgrade_v1_1.sql` once as MySQL root, then **delete it** from the web folder. Then create your admin, give each PC its own token, and set `ALLOW_SHARED_TOKEN = false` in `config.php` once every PC has switched.

&nbsp;

---

## How I kept it safe

&nbsp;

A security tool that gets hacked is just an expensive way of helping the hacker. So:

&nbsp;

- **HTTPS with my own certificate** — TLS 1.2 and 1.3 only, weak ciphers off. Reports are encrypted on the way in.
- **Login on the dashboard** — bcrypt passwords, lockout after 5 wrong tries, safe cookies, CSRF protection.
- **One token per PC** — the collector must send its own computer's token, or the dashboard says 401 and moves on with its life.
- **No default secrets** — the placeholder token is always refused. Every PC needs its own token, made by the admin tool.
- **Size limit** — reports bigger than 512 KB are rejected. No one is flooding my server with a 2 GB "report".
- **Safe database queries** — prepared statements everywhere, so no SQL injection.
- **Safe display** — every piece of text from a report is escaped before showing, so no sneaky scripts in the page.
- **Locked door** — the dashboard only opens from this computer and the VirtualBox lab network.
- **Least privilege** — the database account can only read and write SabiWatch's tables. Not root. Never root.
- **Private reports** — `C:\Sentinel` (with the token and reports) can only be opened by Administrators and SYSTEM.
- **Read-only collector** — it looks, it never touches.

&nbsp;

### Why the real dashboard is NOT online

&nbsp;

Because it lists every weak spot on every computer.

Putting that on the internet is like printing your house keys on a T-shirt.

&nbsp;

So it runs in 3 layers:

| Where | What | Who can see it |
| --- | --- | --- |
| My PC (XAMPP) | The real SabiWatch with real data | Only me |
| GitHub | The code and this README (no real passwords or tokens) | Anyone |
| Online demo (coming soon) | A read-only copy with **fake** demo machines | Anyone |

&nbsp;

---

## Your Recommendations for use

&nbsp;

- **Start small.** One PC first. Then your VMs. Then the office. Don't install on 50 machines on day one and then wonder why your weekend disappeared.

- **Fix the reds first.** Critical and High findings before anything else. A Low "please restart" can wait till Friday.

- **Look at it daily.** A dashboard nobody opens is just a very nice screensaver.

- **"Not reporting" = collector stopped.** If a machine hasn't reported in 8 hours, the dashboard flags it. Find out why. Sometimes it's a switched-off laptop. Sometimes it's not.

- **Use "Accept new baseline" carefully.** Only after you've confirmed a file change was you (or a real update), not malware.

- **Keep it private.** Never put the real dashboard on the open internet. Show people the demo instead.

- **Keep the token secret.** Treat it like an ATM PIN. Don't paste it in the class WhatsApp group. I know you.

- **Only monitor machines you're allowed to.** Your own, your lab, or ones your organisation asked you to manage.

&nbsp;

---

## What's next

&nbsp;

**Still open on my own laptop (I'm not hiding them):**

- **BitLocker is off** (Medium). Turning it on is a calm-day job: the recovery key must be saved safely first, or I lock myself out of my own laptop.
- **One shared WiFi is saved as "Private"**: the guest WiFi at my workspace. Windows trusts Private networks more, so on a guest network full of other people's devices it should be "Public". The other 26 networks my laptop remembers are already Public. I'll switch it the next time I'm connected to it, so I can test the change straight away.
- **XAMPP itself is out of date** (phpMyAdmin 5.2.0, latest 5.2.3; OpenSSL 1.1.1 is no longer supported). Low risk now that everything is local-only, but it's on the list.

&nbsp;

**Fixed after the demos:**

- **XAMPP's MySQL `root` had no password**, and phpMyAdmin logged anyone straight in as root. Now all 3 root accounts and the `pma` helper have strong passwords, phpMyAdmin shows a login page, blank passwords are refused, and the default cookie secret `'xampp'` is replaced. Tested: no password → "Access denied", real password → in.

- **Apache (my web server) was open to every network.** Windows once asked "Allow Apache on public networks?", someone clicked Allow, and it stayed that way: any device on the same public WiFi could open the projects in my web folder. phpMyAdmin and SabiWatch were still protected (both only answer this PC).

    - I checked the Apache log to see who actually connected: 2 outside addresses in 2 weeks. One was a classmate's Linux PC opening my class project during a network lab, the other was my own laptop opening its own IP. No attack.
    - Fix: switched off the two firewall rules **and** made Apache listen on `127.0.0.1` / `::1` only. Two locks, so one mistake can't reopen it.

- **SabiWatch went blind on battery.** The dashboard flagged my own laptop as **"not reporting"** after 9 hours. I traced it: Windows creates scheduled tasks with "start only on AC power" by default, so every scan was skipped while I was unplugged. Fixed the task, fixed `Install-Sentinel.ps1`, and the next scan came straight back. → [screenshot 25](screenshots/25_not_reporting_flagged.png), [screenshot 26](screenshots/26_reporting_again.png)

    The tool caught a problem with itself. I'll take it.

&nbsp;

**Coming versions:**

- **v2 — AI analyst:** a plain-English explanation and fix plan for each machine, with names and usernames hidden before anything is sent.
- **v3 — More eyes:** Nmap scans, Snort alerts, Wireshark summaries, and a Linux collector for Kali and Ubuntu.

&nbsp;

---

&nbsp;

## License

&nbsp;

**MIT.** Use it, learn from it, change it, share it. Just keep my name in the `LICENSE` file. And it comes with no warranty: if your XAMPP catches fire, that one's on you. 😄

&nbsp;

---

&nbsp;

*Built with PowerShell, PHP, MySQL, a lot of checking, and one unused firewall profile switched off for about two minutes. For science.*
