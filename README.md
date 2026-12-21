# PhishGuard

PhishGuard protects people from **phishing**: fake websites that try to steal
passwords or money. It checks web addresses and explains which signs raised the
risk. With browser enforcement on, it can stop supported link clicks before the
destination opens. For typed addresses and some redirects, the check can finish
after the browser has started loading the page.

It has three parts. You can run the server and console on the same computer for
a local install.

| Part | What it does |
|---|---|
| **Chrome extension** | Checks the links you click or type in Chrome. |
| **PhishGuard server** | Decides for each link: **Allow**, **Warn** or **Block**. It only reads the web address. It never opens the page. |
| **Admin console** (a website) | Shows every check. An admin manages rules, browsers and reports here. |

> **Honest note:** PhishGuard decides with simple rules that look at the web
> address. They miss most phishing: in the round-5 independent test they
> caught 11.4% of phishing links. A trained machine-learning model is included
> and starts in **watch-only** mode: it scores every link so you can compare,
> but the rules still decide. In the latest independent test (Round 6), the
> shipped v1 model flagged 65.7% of phishing links and 2.1% of legitimate
> links at its suggested warning threshold, and 4.6% of popular sites' home
> pages. An administrator can choose whether to let the model warn or block.
> A newer candidate missed the release criteria, so v1 remains the default.
> Treat "Low risk" as a risk estimate, not a guarantee.
> [Round 6 results](training/round6/README.md#results-and-release-gate),
> [known limitations](docs/KNOWN_LIMITATIONS.md#detection)

## Try PhishGuard on Windows

Use the review launcher if you want to try the product on a computer that
already runs PhishGuard. You need Chrome and Docker Desktop with Docker Engine
28 or later. Open Docker Desktop once and wait for its engine to start.

1. Extract the ZIP into a new folder. In the inner **PhishGuard** folder,
   double-click **`PhishGuard-Review.cmd`**. Wait for the dashboard to open in
   its own Chrome window. No Windows approval or PhishGuard account is needed.
2. Keep the launcher window open for its **Review console** address and
   **Review extension folder** path. In the Chrome window opened by the
   launcher, go to `chrome://extensions`, turn on **Developer mode**, select
   **Load unpacked**, and choose the printed extension folder.
3. The extension opens its settings. Under **Connect to a different server**,
   paste the printed **Review console** address, then choose **Connect with
   approval** and **Approve and connect**. Pin **PhishGuard Review** from the
   Chrome toolbar’s extensions menu. Its popup shows **Alert-only mode**.

Each extraction has its own Docker volumes, Chrome profile, and copy of the
extension. The review console uses HTTP on `localhost` and is for this PC only.
The launcher leaves your existing Chrome policy, trusted certificates and
sign-in shortcuts in place. Run the same launcher to reopen that review, or run
`.\PhishGuard-Review.cmd stop` from its folder to stop it and keep its data.

## Install PhishGuard on Windows

You need:

- A Windows PC (tested on Windows 11) with 4 GB of free memory
- [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/), installed and opened once
- Google Chrome
- The extracted PhishGuard ZIP. Keep the extracted folder so you can run Setup
  again later.

Use this setup for the PhishGuard installation that your regular Chrome profile
will use. To keep an existing installation in use while you test another copy,
follow [Try PhishGuard on Windows](#try-phishguard-on-windows).

### Step 1: Run Setup

Extract the ZIP, open the **PhishGuard** folder, and double-click
**`PhishGuard-Setup.cmd`**. If you already have a source checkout, run the same
file from that folder.

- Windows asks *"Do you want to allow this app to make changes?"*. Click **Yes**.
- The first run needs internet access to download dependencies and build PhishGuard.
- When it is done, Chrome opens the local PhishGuard console. You can use it
  straight away. Setup gives this folder its own Docker project and a local
  HTTPS port, so a separate extraction starts with its own data.
- For a server install or a machine where you manage certificates and enrollment
  yourself, follow [manual installation](docs/INSTALLATION.md#by-hand).

### Step 2: Add the extension to Chrome (only once)

Chrome only lets *you* add an extension that is not from the Chrome Web Store,
so this is the one step you do by hand:

1. Type `chrome://extensions` in Chrome's address bar and press Enter.
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and choose this folder. Setup already copied its
   path, so you can paste it with Ctrl+V:
   `%LOCALAPPDATA%\PhishGuard\Chrome extension`

**Done.** The extension connects to PhishGuard by itself. Click the puzzle icon
in Chrome's toolbar and pin PhishGuard. Its popup shows **Alert-only mode**:
pages still open, and when PhishGuard flags one its icon shows **!**. Click the
icon to see why, or to report a mistake. To stop flagged links with a warning
page in every browser instead, open **Settings → What browsers do** in the
console and set **When a link is flagged** to **Show the warning page**.

When you want to require sign-in, open **Settings → Create an administrator**.
Use the **PhishGuard** Start menu shortcut to reopen the console if your local
session expires. The manual server install uses the first-admin setup token.

## Try it

These test links use made-up addresses, so nothing real is opened.

- In the console, open **Get started** and check the example URLs. Each result
  explains the signals behind its risk level.
- To try the warning page, choose **Add a demo block rule** in **Get started**.
  In **Settings → What browsers do**, set **When a link is flagged** to **Show
  the warning page** and save. In the extension settings, click **Refresh
  connection** (browsers also pick the change up within 10 minutes). Then open
  `https://policy-test.phishguard.example/` in Chrome. The warning page should
  say that an administrator's rule blocked the address. You can remove the demo
  rule in **Allow and block lists**.
- In the console, **Dashboard** and **Verdict history** show every check. A
  verdict from a browser in alert-only mode is marked **alert only**: the
  browser opened that page and showed the toolbar alert.

## Everyday use

- **It starts by itself** when you sign in to Windows. The extension
  reconnects by itself after Chrome, Windows or PhishGuard restarts.
- **Open the console:** Start menu > **PhishGuard**. It opens the port assigned
  to this installation.
- **Update or restart:** run `PhishGuard-Setup.cmd` again.
- **Uninstall:** run `.\PhishGuard-Setup.cmd uninstall` in PowerShell, then
  remove the extension in `chrome://extensions`. Setup keeps this installation's
  Docker data and prints the command for deleting its volumes separately.

## Good to know

- Chrome now says **"Managed by your organisation"**. That is normal: it is
  how Setup gives the extension its settings.
- If the server is unavailable, the popup shows that checks are unavailable.
  In enforcement mode the extension can also show a **Link not checked** page.
  The administrator can choose what happens when the server cannot be reached
  in **Settings**.
- A browser that an admin removed (revoked) in the console stays disconnected,
  even after Setup runs again. To let it back in, click **Reconnect** in the
  extension and approve it as an admin.
- Desktop Setup serves the console on this computer only. For other staff
  computers, follow the [server installation guide](docs/INSTALLATION.md).

## Mac or Linux

You need Docker (Docker Desktop on a Mac), Chrome, `curl`, and `unzip`.
On Linux, install `certutil` as described in [Installation](docs/INSTALLATION.md#install-on-macos-or-linux).
Extract the ZIP, open a terminal in the **PhishGuard** folder, and run:

```bash
bash ./phishguard-setup.sh
```

It starts an isolated Docker project, makes the computer trust it (a Mac asks
for your password), opens the console and puts the extension in
`~/PhishGuard-extension`. Load that folder unpacked in Chrome. In the extension
settings, enter the server address printed by Setup under **Connect to a
different server**, choose **Connect with approval**, and approve in the console. More in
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
- [Day 1 baseline](training/day1/README.md) for feed provenance, training, and Docker API verification

## Status

Pre-release. The
[Test report](docs/TEST_REPORT.md) lists what was tested and what was not, and
[Known limitations](docs/KNOWN_LIMITATIONS.md) what is missing.
