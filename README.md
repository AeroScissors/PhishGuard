# PhishGuard

![PhishGuard reads a fake PayPal address, marks why it is risky and warns. It then allows wikipedia.org.](docs/images/phishguard.svg)

PhishGuard warns you about **phishing**: fake websites that try to steal your
password or money.

When you click a link in Chrome, PhishGuard reads the web address. If it looks
risky, you see a warning page that explains why, in plain English.

It has three parts:

- **Chrome extension:** checks the links you open.
- **Server:** decides whether to allow, warn or block. It runs on your own computer.
- **Admin console:** a website where you see every check, set rules and review reports.

## What you need

- Windows 11, with 4 GB of free memory
- [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/), opened once so it is running
- Google Chrome
- Internet for the first install

For Mac, Linux or a company server, see the [installation guide](docs/INSTALLATION.md).

## Install

**1. Run Setup**

1. Extract the ZIP and open the **PhishGuard** folder. Keep this folder.
2. Double-click **`PhishGuard-Setup.cmd`**.
3. When Windows asks for permission, click **Yes**.
4. Wait a few minutes. The PhishGuard console opens in Chrome when it is ready.

**2. Add the extension to Chrome**

1. Open `chrome://extensions` in Chrome.
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked**.
4. Paste this folder path and choose it. Setup has already copied it for you:
   `%LOCALAPPDATA%\PhishGuard\Chrome extension`

Click the PhishGuard icon in Chrome. It should say **Protection active**.
If it does not, open **PhishGuard** from the Start menu.

## Try it

**See a warning.** Open this made-up address in Chrome:

```text
http://secure-login.paypal.com.verify-account.example/webscr?cmd=_login
```

**Check many links at once.** Open PowerShell in the PhishGuard folder and run:

```powershell
.\PhishGuard-Setup.cmd check
```

This checks the 16 links in `sample-links.txt`. A new install allows 9 and warns
on 7. One of the 9 is a fake link that PhishGuard misses. To check your own
links, put one on each line of a text file:

```powershell
.\PhishGuard-Setup.cmd check my-links.txt
```

PhishGuard only reads these links. It never opens them.

## Use it

- **Open the console:** Start menu > **PhishGuard**. You do not need an account.
- **Allow or block a website:** open **Allow and block lists**.
- **See every check:** open **Verdict history**.
- **Report a mistake:** use **Report it** on the warning page. The report appears
  under **False-positive reports**.
- **Show who opened a link:** open **Browser extension** and choose **Rename**
  next to a browser.
- **Use a password:** open **Settings** > **Create an administrator**.

PhishGuard starts by itself when you sign in to Windows.

## Fix a problem

| Problem | What to do |
|---|---|
| Windows did not ask for permission | Click the flashing shield on the taskbar. |
| Docker Desktop did not start | Open it, wait for "Engine running", then run Setup again. |
| "Not connected", or the icon shows **SET** | Open **PhishGuard** from the Start menu. |
| "Protection is not working" | Run `PhishGuard-Setup.cmd` again. |
| A safe website is flagged | Add it to the allow list. |
| Chrome says "Managed by your organisation" | This is normal. Setup uses it to connect the extension. |
| Something else | Read the log: `%LOCALAPPDATA%\PhishGuard\phishguard.log` |

## Update or remove

- **Update or restart:** run `PhishGuard-Setup.cmd` again from the same folder.
- **Remove:** run `.\PhishGuard-Setup.cmd uninstall` in PowerShell, then remove
  the extension in `chrome://extensions`. Your data stays in Docker. Setup prints
  the command that deletes it.

## Know its limits

PhishGuard helps, but it does not catch everything.

- In our tests it caught about **half** of phishing links, and wrongly warned on
  about 0.2% of ordinary pages.
- The model's F1 score is 0.855. The project's target was 0.92.
- By default the model only warns. Only your block list and threat feeds block a website.
- "Low risk" does not mean a website is safe.

More in the [model card](docs/MODEL_CARD.md) and [known limitations](docs/KNOWN_LIMITATIONS.md).

## More information

- [Installation guide](docs/INSTALLATION.md): Mac, Linux, servers, and a separate
  copy for a quick review
- [Extension](docs/EXTENSION.md) and [browser limitations](docs/BROWSER_LIMITATIONS.md)
- [Developer guide](docs/DEVELOPER_GUIDE.md): code layout, tests and retraining
- [Architecture](docs/ARCHITECTURE.md), [API](docs/API.md), [security](docs/SECURITY.md) and [threat model](docs/THREAT_MODEL.md)
- [Test report](docs/TEST_REPORT.md) and [changelog](CHANGELOG.md)
