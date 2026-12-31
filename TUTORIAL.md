# Who doesn't follow you back? The literal, click-by-click tutorial

By the end of this page you will have two lists from your own Instagram account:

- **Accounts you follow that don't follow you back**
- **Accounts that follow you that you don't follow back**

Everything runs on your computer from your own Instagram export. Nothing is
uploaded, and osint-kit never asks for your Instagram password or logs in for
you.

**You need:** Instagram (phone or computer) and a computer. Total clicking time:
about 5 minutes, plus however long Instagram takes to prepare your export
(usually minutes for followers only, sometimes up to 24–48 hours).

---

## Step 1 — Ask Instagram for your followers and following

You only need the **Followers and following** part of your data, not your whole
archive. That makes the export much smaller and faster, and means the ZIP
doesn't contain your messages or photos.

### On the Instagram app (phone)

1. Open Instagram and tap your **profile picture** (bottom right).
2. Tap the menu **☰** (top right).
3. Tap **Accounts Center**. (On some versions this is called **Meta Account**.)
4. Tap **Your information and permissions**.
5. Tap **Export your information**, then **Create export**.
6. Choose your Instagram account and tap **Next**.
7. Choose **Export to device** (or **Customize information**).
8. Under **Customize information**, clear everything, then tick only
   **Followers and following**. Tap **Next** / **Save**.
9. Set **Date range** to **All time** and **Format** to **HTML**.
   (JSON works too; pick either.)
10. Tap **Start export** / **Create export**. Enter your Instagram password if
    Instagram asks — that is Instagram confirming it's you, not osint-kit.

### On a computer

1. Go to [instagram.com](https://www.instagram.com) and log in.
2. Click **More** (bottom left) or your profile menu, then **Accounts Center**.
3. Click **Your information and permissions** → **Export your information** →
   **Create export**.
4. Choose your account, then **Export to device**.
5. Tick only **Followers and following**, set **Date range** to **All time**,
   and **Format** to **HTML** (or JSON).
6. Click **Start export** / **Create export** and confirm with your password if
   asked.

> **Menu wording moves around.** Instagram renames and A/B-tests these screens.
> If you see **Download your information** or **Your activity** instead of
> **Export your information**, that is the same thing. The official help page
> is [help.instagram.com/181231772500920](https://help.instagram.com/181231772500920).
> What matters: only **Followers and following**, **All time**, **HTML or JSON**.

## Step 2 — Download the ZIP (don't unzip it)

1. Instagram notifies you when the export is ready, and emails you
   ("Your Instagram information" or similar).
2. Open the notification or email and choose **Download your information**.
   Log in again if Instagram asks.
3. Your browser downloads a file named like
   `instagram-yourname-2026-12-31-xxxx.zip`. Leave it in your **Downloads**
   folder. **Do not unzip it** — osint-kit reads the ZIP directly.
4. The download link expires after a few days (about 4). If it has expired,
   repeat Step 1. Instagram won't send a new link for an old export.

## Step 3 — Install osint-kit (once)

Pick **one** of A, B, or C. A is the shortest if you're comfortable installing
`uv`. B avoids git. C needs only Python.

### Option A — uv (recommended)

1. Install **uv** (once). In a terminal:

   **macOS / Linux**

   ```bash
   curl -LsSf https://astral.sh/uv/install.sh | sh
   ```

   **Windows (PowerShell)**

   ```powershell
   powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
   ```

   Close and reopen your terminal after installing uv.

2. Install osint-kit:

   ```bash
   uv tool install "passive-osint-kit[tui]"
   ```

   The PyPI package is called `passive-osint-kit`; the command it installs is
   `osint-kit`. That one-liner works once the package is published to PyPI. If uv replies
   that it can't find `osint-kit` (the PyPI release hasn't happened yet),
   install straight from GitHub instead — this needs
   [git](https://git-scm.com/downloads):

   ```bash
   uv tool install "passive-osint-kit[tui] @ git+https://github.com/developer-az/pyFollowerVsFollowing.git"
   ```

   If git is missing: on macOS run `xcode-select --install`, on Windows install
   [Git for Windows](https://git-scm.com/download/win), or use Option B instead.

3. Check it worked:

   ```bash
   osint-kit --version
   ```

   You should see `osint-kit 0.1.0`. If it says command not found, close and
   reopen your terminal (or run `uv tool update-shell` once).

### Option B — download from GitHub, no git needed

1. On [github.com/developer-az/pyFollowerVsFollowing](https://github.com/developer-az/pyFollowerVsFollowing)
   click the green **Code** button → **Download ZIP**.
2. Unzip the download. You get a folder called `pyFollowerVsFollowing-main`.
3. Open a terminal **inside that folder**:
   - macOS: right-click the folder → **Services** → **New Terminal at Folder**
   - Windows: Shift + right-click in the folder → **Open PowerShell window here**
   - Linux: right-click → **Open in Terminal**
4. Install uv (the same one-line command from Option A, step 1) and reopen the
   terminal in the folder.
5. Install osint-kit from the folder you are in:

   ```bash
   uv tool install ".[tui]"
   ```

6. Check it worked: `osint-kit --version`.

### Option C — Python only, no uv

You need **Python 3.11 or newer**. Download it from
[python.org](https://www.python.org/downloads/) if you don't have it. Check
with `python3 --version` (macOS/Linux) or `py --version` (Windows). On Windows,
tick **Add python.exe to PATH** during setup.

Use the unzipped folder from Option B (or `git clone` the repo), then:

**macOS / Linux**

```bash
python3 -m venv ~/osint-kit-env
~/osint-kit-env/bin/pip install ".[tui]"
~/osint-kit-env/bin/osint-kit --version
```

**Windows (PowerShell)**

```powershell
py -m venv $env:USERPROFILE\osint-kit-env
$env:USERPROFILE\osint-kit-env\Scripts\pip install ".[tui]"
$env:USERPROFILE\osint-kit-env\Scripts\osint-kit --version
```

From now on, whenever this page says `osint-kit`, use the full path
`~/osint-kit-env/bin/osint-kit` (macOS/Linux) or
`$env:USERPROFILE\osint-kit-env\Scripts\osint-kit` (Windows).

## Step 4 — Run it

Open a terminal (macOS: Spotlight → **Terminal**; Windows: **PowerShell**; Linux:
your terminal) and type:

```bash
osint-kit me
```

That's the whole command. `osint-kit me` looks for the newest export in the
folder you're in, your **Downloads**, and your **Desktop** — folder or `.zip`,
no paths to type.

If you saved the ZIP somewhere else, point at it (on Windows/macOS you can drag
the file into the terminal to paste its path):

```bash
osint-kit me --path "path/to/instagram-yourname-2026-12-31-xxxx.zip"
```

You should see something like this (your names and counts will differ):

```text
osint-kit - social_diff
you follow: 4 · follow you: 4 · mutual: 2 · don't follow you back: 2 · you don't follow back: 2

You follow them, they don't follow you back (2)
  dave
  frank

They follow you, you don't follow back (2)
  carol
  erin
```

Prefer clicking to typing? Run `osint-kit` with no arguments. The full-screen app
opens with `social_diff` first (it's marked **start here**). Press `enter`,
click **Browse…** (it accepts the `.zip` directly), then `ctrl+r` to run. On the
result screen, `c` copies the handle list to your clipboard, `s` saves, and `o`
opens the file you just saved.

![Pick social_diff in the app](docs/screenshots/01-choose-a-tool.png)

## Step 5 — Read your lists

- **The top line** is the count summary:
  `you follow: 412 · follow you: 388 · mutual: 379 · don't follow you back: 33 · you don't follow back: 9`
  - *mutual* = you follow each other.
- **You follow them, they don't follow you back** — the list most people are
  here for. These are accounts you follow that don't follow you back.
- **They follow you, you don't follow back** — people who follow you that you
  haven't followed back.
- Mutual follows are counted in the top line but not listed by default (379
  names is a lot of noise). List them with `osint-kit me --only mutuals`.

### Only want one list?

```bash
osint-kit me --only non_followers    # just "don't follow you back"
osint-kit me --only fans             # just "you don't follow back"
osint-kit me --only mutuals          # everyone you follow who follows you
osint-kit me --only non_followers fans
```

### Save or share the report

```bash
osint-kit me --output who-follows-me.txt          # plain text, grouped like above
osint-kit me --format csv --output who-follows-me.csv
osint-kit me --format json --output who-follows-me.json
osint-kit me --format md --output who-follows-me.md
osint-kit me --format html --output who-follows-me.html   # open it in a browser
```

**Never share the ZIP itself** — only share the report if you want to (it
contains handles).

### Check it again next month

1. Keep this month's ZIP (move it out of Downloads if you like — just remember
   where it is).
2. Request a fresh export the same way as Step 1 and download the new ZIP to
   Downloads.
3. Run `osint-kit me` again. If last month's export is still around, osint-kit
   automatically adds:

   - **New followers since the previous export**
   - **Followers lost since the previous export**

If last month's export is somewhere else, pass it explicitly:

```bash
osint-kit social_diff \
  --followers NEW_EXPORT.zip --following NEW_EXPORT.zip \
  --previous OLD_EXPORT.zip
```

Folders and unzipped exports work anywhere a `.zip` does.

---

## If something goes wrong

| What you see | What to do |
| --- | --- |
| `osint-kit: command not found` (or `not recognized`) | Close and reopen the terminal. With uv, run `uv tool update-shell` once. Or use Option C's full path to `osint-kit`. |
| `No Instagram export found in this folder, Downloads, or Desktop.` | Finish Step 2: download the ZIP to **Downloads** and don't unzip or rename it. Or pass it: `osint-kit me --path "path/to/file.zip"`. |
| `no following export files found in: …` or `no followers export files found in: …` | The export is missing one side, usually because the export was created without both **Followers and following** ticked or is still being generated. Request a new export (Step 1) and download the new ZIP. |
| `could not read zip archive …` | The download didn't finish or isn't a ZIP. Download it again from Instagram's email/notification (if the link expired, repeat Step 1). |
| The ZIP isn't in Downloads and I don't remember where it went | Run `osint-kit me --path ` and drag the file onto the terminal, or search your computer for `instagram-*.zip`. |
| Instagram's email/notification never arrived | Check spam; exports for a large account can take up to 24–48 hours. Make sure you picked only **Followers and following** — it's much faster. |
| The list looks shorter than my real follower count | Repeat Step 1 with **Date range: All time** (not "Last year"). |
| I want JSON, not HTML (or the reverse) | Both work. No need to re-export. |
| I'm on Windows and `python` / `py` isn't found | Install Python from python.org and tick **Add python.exe to PATH**, or use Option A/B (uv brings its own Python). |
| The ZIP has folders like `followers_and_following/` inside | That's normal — osint-kit reads them directly. No need to unzip. |

Still stuck? The full reference for every flag is in the
[README](README.md), and you can ask for help at
[github.com/developer-az/pyFollowerVsFollowing/issues](https://github.com/developer-az/pyFollowerVsFollowing/issues).

## Privacy — read this once

- Your export contains **real handles** (and if you didn't narrow the selection
  in Step 1, much more: messages, saved posts, photos). Treat the ZIP like a
  password.
- `osint-kit me` and `social_diff` read the file **on your computer** and make
  **zero network requests**. The other plugins in osint-kit that do use the
  network (domain/DNS lookups, handle checks) are separate and never see your
  export.
- Don't upload the ZIP or raw report to chat groups, clouds, or public posts.
  If you put the repo on your own computer, its `.gitignore` already blocks
  `instagram-*.zip` and the usual export filenames so you can't commit them by
  accident.
- Done? Delete the ZIP if you like — osint-kit stores nothing.

## What osint-kit is not doing

- It does **not** log in to Instagram, scrape, or touch your account.
- It does **not** check who unfollowed you in real time — Instagram only gives
  you snapshots, so "lost followers" compares two exports you requested.
- It does **not** run on data you don't own. Use it on your own export.
