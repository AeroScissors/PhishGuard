# SkyDive prompt for the updated PhishGuard ZIP

Act as a first-time recruiter testing `PhishGuard-0.1.0-day3-review.zip` on Windows with Docker Desktop and Chrome. Use the README section **Try PhishGuard on Windows**. Keep existing PhishGuard installations and browser profiles intact. If Chrome needs a manual step, ask me to do it. Retry an unclear result once. Skip training and unrelated screens.

## 1. Open the console before any account exists

1. Open Docker Desktop and wait for the engine to run. Open PowerShell and define and run this command. Save its output as your **before** snapshot, even if it is empty.

   ```powershell
   function Show-PhishGuardDatabases {
       docker ps -a --no-trunc --filter 'label=com.docker.compose.service=db' --format '{{.ID}} | {{.Names}} | {{.Mounts}}' |
           Select-String 'phishguard'
   }
   Show-PhishGuardDatabases
   ```

2. Extract the ZIP to a new folder. Open the inner `PhishGuard` folder and double-click `PhishGuard-Review.cmd`. Keep the launcher window open. This launcher should open a separate Chrome profile without a Windows approval prompt. Use that Chrome window for all browser steps below.
3. Confirm **Dashboard** opens without a username, password, or setup token. Click **Settings** and find **Create an administrator**. Leave that form empty. Keep the console tab open and record its `http://localhost` address and port.

## 2. Check Docker data isolation

1. Run `Show-PhishGuardDatabases` again. A new `phishguard-review-…-db-1` row should have its own `phishguard-review-…_pgdata` mount. All database rows from the **before** snapshot should retain their container IDs and volumes.
2. If the **before** snapshot was empty, extract a second copy into a different folder and launch its `PhishGuard-Review.cmd`. Confirm that both projects have their own ports and volumes. Return to the first review window for the DNS check.

## 3. Check the warning page after DNS fails

1. In the review window, open `chrome://extensions`. Enable **Developer mode**, choose **Load unpacked**, and paste the **Review extension folder** path printed by the launcher. In the extension settings, expand **Connect to a different server**. Enter the printed **Review console** address, click **Connect with approval**, and click **Approve and connect**. Pin **PhishGuard Review** from Chrome’s extensions menu and confirm its popup shows **Connected** and **Protection active**.
2. In a new Chrome tab, paste this exact reserved test URL into the address bar and press Enter once.

   ```text
   http://secure-login.paypal.com.verify-account.example/webscr?cmd=_login
   ```

3. A **Pass** means PhishGuard shows its warning page instead of Chrome's DNS error, naming the address and giving at least two reasons. If the network redirects the tab to a search or proxy page, record that and mark the DNS check **Not tested**.
4. Optional alert-only check: in the console open **Settings → What browsers do**, set **When a link is flagged** to **Show an alert only** and save, then click **Refresh connection** in the extension settings. Open the same URL in a new tab. A **Pass** means Chrome keeps its DNS error page, the toolbar shows `!`, and the popup shows the address and reasons, still present after at least one minute away from the tab without refreshing it. Set the option back to **Show the warning page** afterwards.
5. In the console, open **Verdict history**. Confirm there is a new **Blocked** row for the test hostname. A row from the optional alert-only check shows **Blocked · alert only**, because that browser left Chrome on its own DNS error page. Record both observations.

## Finish and report

To finish, close the review window and run `.\PhishGuard-Review.cmd stop` from its extraction folder. It stops this review and keeps its data.

Report **Pass**, **Fail**, or **Not tested** for account-free launch, Docker and Chrome isolation, and the DNS warning page (and the alert-only check, if run). Give one line of evidence per result. If a step failed, include the expected and actual results. Keep credentials and setup links out of the report.
