# PhishGuard

PhishGuard protects people from **phishing**: fake websites that try to steal
passwords or money. It checks a link **before** the page opens, and warns or
blocks if the link looks dangerous.

It has three parts. All of them run on your own computer.

| Part | What it does |
|---|---|
| **Chrome extension** | Checks the links you click or type in Chrome. |
| **PhishGuard server** | Decides for each link: **Allow**, **Warn** or **Block**. It only reads the web address. It never opens the page. |
| **Admin console** (a website) | Shows every check. An admin manages rules, browsers and reports here. |

> **Honest note:** PhishGuard decides with simple rules that look at the web
> address. A trained machine-learning model is included and starts in
> **watch-only** mode: it scores every link so you can compare, but the rules
> still decide. In tests it caught about 2 out of 3 phishing links (67%), less
> than the 90% goal, so letting it warn or block is the admin's choice. A
> "Low risk" result never guarantees that a link is safe.

## Quick start (Windows)

You need:

- A Windows PC (tested on Windows 11) with 4 GB of free memory
- [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/), installed and opened once
- Google Chrome
- [Git](https://git-scm.com/download/win)

### Step 1: Run one command

Open **PowerShell** and paste this line:

```powershell
git clone -b develop https://github.com/AeroScissors/PhishGuard.git; cd PhishGuard; .\PhishGuard-Setup.cmd
```

- Windows asks *"Do you want to allow this app to make changes?"*. Click **Yes**.
- The first run takes a few minutes, because it builds PhishGuard.
- When it is done, Chrome opens the PhishGuard console.

No Git? On GitHub, pick the `develop` branch, choose **Code > Download ZIP**,
unzip it and double-click **`PhishGuard-Setup.cmd`**.

### Step 2: Create your admin account

In the Chrome tab that opened, choose a username and a password (at least 12
characters).

### Step 3: Add the extension to Chrome (only once)

Chrome only lets *you* add an extension that is not from the Chrome Web Store,
so this is the one step you do by hand:

1. Type `chrome://extensions` in Chrome's address bar and press Enter.
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and choose this folder. Setup already copied its
   path, so you can paste it with Ctrl+V:
   `%LOCALAPPDATA%\PhishGuard\Chrome extension`

**Done.** The extension connects to PhishGuard by itself. Click the puzzle icon
in Chrome's toolbar and pin PhishGuard. Its popup shows **Protection active**.

## Try it

These test links use made-up addresses, so nothing real is opened.

- In the console, open **Get started** and click the example links. Each result
  explains in plain words why the link looks safe or risky.
- In Chrome, open `http://192.0.2.44/office365/login.php?email=user`.
  PhishGuard stops it and shows a warning page instead.
- In the console, **Dashboard** and **Verdict history** show every check.

## Everyday use

- **It starts by itself** when you sign in to Windows. The extension
  reconnects by itself after Chrome, Windows or PhishGuard restarts.
- **Open the console:** Start menu > **PhishGuard**, or go to https://localhost.
- **Update or restart:** run `PhishGuard-Setup.cmd` again.
- **Uninstall:** run `.\PhishGuard-Setup.cmd uninstall` in PowerShell, then
  remove the extension in `chrome://extensions`. Your data stays in Docker
  until you delete it with `docker compose down -v`.

## Good to know

- Chrome now says **"Managed by your organisation"**. That is normal: it is
  how Setup gives the extension its settings.
- When PhishGuard is not running (for example in the first minute after
  Windows starts), the extension warns before opening websites it could not
  check. An admin can change this in **Settings**.
- A browser that an admin removed (revoked) in the console stays disconnected,
  even after Setup runs again. To let it back in, click **Reconnect** in the
  extension and approve it as an admin.
- Other devices on your network may be able to reach the console, so use a
  strong admin password.

## Mac or Linux

Needs Docker (Docker Desktop on a Mac), Chrome and Git. In a terminal:

```bash
git clone -b develop https://github.com/AeroScissors/PhishGuard.git && cd PhishGuard && ./phishguard-setup.sh
```

It starts PhishGuard, makes the computer trust it (a Mac asks for your
password), opens the console and puts the extension in `~/PhishGuard-extension`.
Load that folder unpacked in Chrome, click the PhishGuard icon, press
**Connect** and approve the browser in the console. More in
[Installation](docs/INSTALLATION.md).

## Problems?

| Problem | What to do |
|---|---|
| No *"Yes/No"* window from Windows | Look for a flashing shield icon on the taskbar and click it. |
| Setup says Docker Desktop did not start | Open Docker Desktop, wait for "Engine running", then run Setup again. |
| The popup says "Protection is not working" | PhishGuard is not running. Run `PhishGuard-Setup.cmd` again. |
| Anything else | Setup writes a log to `%LOCALAPPDATA%\PhishGuard\phishguard.log`. |

## More information

- [Installation](docs/INSTALLATION.md): Linux, servers, other computers, company certificates, backups
- [Extension](docs/EXTENSION.md): what the extension checks, and how
- [Developer guide](docs/DEVELOPER_GUIDE.md): all features, trained models, retraining, tests, folder layout
- [Architecture](docs/ARCHITECTURE.md), [Security](docs/SECURITY.md), [Threat model](docs/THREAT_MODEL.md), [API](docs/API.md)
- [Browser limitations](docs/BROWSER_LIMITATIONS.md), [Known limitations](docs/KNOWN_LIMITATIONS.md), [Test report](docs/TEST_REPORT.md)
- [Model integration](docs/MODEL_INTEGRATION.md), [ML training handover](docs/ML_TRAINING_HANDOVER.md)
- [Final report](docs/FINAL_REPORT.md), [Acceptance checklist](docs/ACCEPTANCE_CHECKLIST.md)

## Status

Pre-release, under review on the `develop` branch. The
[Final report](docs/FINAL_REPORT.md) lists what is complete, partial,
unverified and deferred.
