<p align="center"><img src="docs/logo.png" alt="Shellwalk logo" width="280"></p>

# Shellwalk

**Use your headless Linux machine from any browser: a real terminal, with a file
manager that follows it.**

Shellwalk runs on the Linux machine that has no screen — a home server, a
Raspberry Pi, the PC in the corner — and you open it from a browser on any other
device: a Windows or Mac laptop, a tablet, your phone. You get a real shell on
that machine (vim, htop, `tail -f`, ssh all work), and right above it, the files
of the folder you are in.

![cd in the terminal and the folder panel follows; right-click a file, Remove, and it is gone; click a folder in the path bar and the shell cds there](docs/demo.gif)

## What you can do with it

- **Move around without typing `cd` and `ls`.** The bar at the top shows where
  you are and the files around you. Click a folder and Shellwalk runs the `cd`
  in your terminal for you; click a part of the path to go back. It works the
  other way too: type `cd` in the terminal and the panel follows by itself.
  Star the folders you use most and find them under **Favourites**.

  ![Click a folder icon in the panel and the shell runs the cd by itself; click a part of the path to go back](docs/folder-navigation.gif)

- **Move files with drag and drop.** Drag a file from the panel onto your
  desktop to download it, or onto another folder or path segment to move it on
  the server. Drop files from your computer onto the panel or the terminal to
  upload them into the folder you are in. No `scp`, no second program.

  ![A picture dragged from a Windows folder into Shellwalk lands on the Linux server; a file dragged out of Shellwalk lands in the Windows folder](docs/drag-and-drop.gif)

  *Two different machines: on the left, Shellwalk in a browser on a Windows PC,
  showing a folder on the Linux server; on the right, a folder on the Windows PC
  itself. Files go both ways with a drag.*

- **See photos, videos and music on a machine with no screen.** Click an image,
  a video, an audio file or a PDF and it opens in a new browser tab.

  ![Click an image in the panel and it opens in a new browser tab; click a video and it plays there, with sound](docs/open-media.gif)

- **Use it from your phone.** Sit on the sofa and work on the server. The phone
  gets an extra row of the keys its keyboard lacks (Esc, Tab, Ctrl, Alt, arrows),
  and long-press replaces right-click. There is no mouse and no drag and drop on
  a phone, but everything else is there.
- **Your terminals live on the server, not in the browser.** Start something on
  your PC, carry on from your phone, go back to the PC: the same tabs, the same
  shells, the same output. A dropped connection comes back to the same shell.
- **Run Claude Code from anywhere.** Start `claude` on the server (there is a
  button for it in the top bar) and follow it, or answer it, from your phone or
  any computer. The same goes for any long-running terminal program.
- **Click a file to act on it.** Right-click a file for edit, rename, move,
  download, remove and more; text files open in an editor in the browser. You
  choose what a click does for each file type in **Settings › File types**: for
  example, a click on a `.py` file types `python3 <that file>` in the terminal.
- **Keep your frequent commands one click away**, as buttons in the top bar.
- **Get help when a command goes wrong.** Connect a model in **Settings ›
  Model** (a local one through Ollama, or any OpenAI-compatible API). When you
  type a command that doesn't exist, or a question that starts with a comma, its
  suggestions appear in the terminal.
- **Safe by default.** Out of the box it answers only on the machine itself.
  Setup can open it to your local network, and only behind a password. Read the
  next section before you install it.

---

## Read this before you install it

**Shellwalk hands out a shell on the host it runs on. Anyone who reaches it and
gets past the login has whatever your user has.** That is the entire point of the
tool, and it is also its threat model. Treat it like `sshd`, not like a web app.

What it does about that:

- **Binds `127.0.0.1` by default.** The LAN address answers only after you choose
  it in `./shellwalk setup`, and only while a password protects it: with no LAN
  password (and no live setup password) it falls back to loopback at startup.
- **One unconditional gate**, `server/gate.py`, in front of every HTTP route and
  every websocket, checked before the PTY or a directory listing is ever touched.
  It cannot be turned off by configuration.
- **Loopback is trusted only when it really is this machine.** Only while the
  bind is loopback, never for a request a tunnel or proxy relayed (it carries
  proxy headers), never for a foreign `Host` (DNS rebinding). With a tunnel,
  answer yes to the tunnel question in setup and loopback is not trusted at all.
- **A LAN password**, scrypt-hashed, chosen on the first sign-in with the
  one-time setup password. Per-address throttling and lockout are configurable.
- **An internet password** for enrolling devices through a tunnel: limited uses,
  an expiry, and a revocable credential per device.
- **A recovery link**, new at every boot, valid from this machine only
  (`./shellwalk link` prints it; it never goes into the logs), so
  physical access to the machine always gets you back in.
- Previewed `.html` and `.svg` are served with `Content-Security-Policy: sandbox`,
  or a previewed file could run script on the origin that owns your shell.

What it does **not** do, and what you should assume:

- **No audit log** of executed commands. Do not use it where you would need one.
- **No TLS of its own.** The intended deployment is a Cloudflare tunnel (or any
  reverse proxy you trust) in front of loopback. Over plain LAN HTTP the password
  and session cookie cross the wire in clear.
- **No sandbox, no privilege separation.** The shell runs as the user that
  started Shellwalk. Do not run it as root.
- **Not audited**, by me or anyone else. It is a home-lab appliance written for
  its author's machine, published because it may be useful. Exposing it directly
  to the internet is your risk to take, and I would not.
- If a **model backend** is configured, the text you send to Ask-the-model — and
  the context it attaches — goes wherever that backend points. `ollama` keeps it
  on your machine; `openai_compatible` does not.

---

## Quick start

On Debian or Ubuntu, install `git` and Python's venv module first (they are not
there by default): `sudo apt install git python3-venv`. Add `tmux` too if you want
shells that survive a restart of Shellwalk.

```bash
git clone https://github.com/niccolostefani93-spec/shellwalk
cd shellwalk
bash setup.sh
```

`setup.sh` builds the virtualenv (upgrading pip *inside it* first, then checking
that every dependency really imports) and starts a short guided setup (three questions, plus one about tunnels):

1. **Who can open it:** only this machine (from elsewhere: an SSH tunnel), every
   device on your local network, or only your Tailscale network.
2. **Port:** 8022 unless you pick another.
3. **Start at boot:** installs a systemd *user* service, no sudo needed.

If you chose the local network, it prints the address to open from your phone or
laptop and a **one-time setup password**. Sign in with it once (within 30
minutes) and you are asked to choose your real password; the setup password then
stops working. Nothing is ever exposed to the network without a password: if
none is set, Shellwalk listens on `127.0.0.1` whatever the settings say.

Open the address it prints: a short guided tour shows the interface the first
time (**Guide** in the top bar brings it back).

Afterwards:

```bash
./shellwalk                # start it by hand (if you skipped autostart)
./shellwalk status         # what is configured, and whether it runs
./shellwalk setup          # change the answers
./shellwalk reset-auth     # forgot the password: back to the unconfigured state
./shellwalk link           # sign-in link for a browser on this machine
```

These run in a shell on the machine itself (at the keyboard, over SSH, or in a
Shellwalk terminal you are already signed in to). Nothing on the web side can
trigger them: being able to run them already means having that user's access.

### On a VPS

> **Untested.** Nobody has used Shellwalk to manage a VPS yet, the author
> included: it was written for, and only tried on, a machine at home. What
> follows is how it is meant to work. If you try it, please say how it went
> in an issue, whether it worked or not.

Setup notices when the machine has a public address (or runs on a known cloud)
and steers you away from "local network", which there would mean the whole
internet in plain HTTP. Two ways that open no new port:

- **SSH tunnel** (choice 1, the default there). On your own computer:

  ```bash
  ssh -N -L 8022:127.0.0.1:8022 you@your-vps
  ```

  then open `http://localhost:8022`. No Shellwalk password: SSH has already
  checked who you are. Setup prints the exact command and a `~/.ssh/config`
  block, so afterwards `ssh shellwalk` is enough.
- **Tailscale** (choice 3, or `./shellwalk setup --tailscale`). Shellwalk listens
  only on the VPS's tailnet address. From any device with Tailscale on, open
  `http://your-vps:8022` and sign in with a password. The easiest way from a
  phone.

Run setup as an ordinary user, not root: it refuses, because every shell runs
as the user that set it up, and anything on the machine that reaches `127.0.0.1`
would get a root shell. In a container with only root, `--allow-root` overrides
it.

The fourth setup question asks whether you will reach Shellwalk from the
internet through a tunnel or reverse proxy. Such a tunnel connects from
`127.0.0.1`, so answering yes switches on *tunnel mode*: requests from
`127.0.0.1` are no longer trusted by themselves, and a browser on the machine
signs in once with the link from `./shellwalk link`.

Pass an interpreter to pick one: `bash setup.sh python3.13`. To reach it from
outside your network, put a tunnel in front of loopback rather than opening the
port (see *Deploying behind Cloudflare* in the full documentation).

**Requirements:** Linux, Python 3.11+. The working-directory detection reads
`/proc`, so macOS and BSD need a different implementation of one method
(`PtySession.cwd()`); everything else is portable.

---

## What actually makes it different

Plenty of projects put a terminal in a browser. The interesting part here is what
sits next to it.

**The panel reads the kernel, not your keystrokes.** Shellwalk asks
`os.tcgetpgrp()` for the PTY's foreground process group and reads
`/proc/<pgid>/cwd`. That is the kernel's own answer, so it is right in the cases
that defeat parsing what you typed:

| Input | Parsing stdin | Reading `/proc` |
|---|---|---|
| `cd /tmp` | correct | correct |
| `cd -` | wrong | correct |
| `pushd /var/log` | wrong | correct |
| `T=/etc; cd $T` | wrong | correct |
| `goto(){ cd /usr/share; }; goto` | wrong | correct |

The panel never runs `ls`, either — the backend uses `os.scandir`, so browsing
costs one syscall and leaves nothing in your scrollback.

**Navigation runs. Almost everything else types and waits.** Clicking a
breadcrumb runs the `cd`, because the panel has to follow the shell. Most other
actions are written to the prompt and left there for you to read and press
Enter. The exception is **Remove**: it asks for confirmation in a dialog, then
runs. Each action has its own switches (`execute`, `confirm` in its manifest) if
you disagree.

**Substituted values are shell-quoted.** For a file named `a b; rm -rf ~`:

```
unquoted →  rm -rf /tmp/a b; rm -rf ~      ← deletes your home directory
quoted   →  rm -rf '/tmp/a b; rm -rf ~'    ← what you meant
```

**Injection refuses to type into a running program.** If vim owns the terminal,
`rm -rf {file_path}` would be typed *into vim*. Shellwalk checks that the shell
itself holds the foreground group first.

**Sessions outlive their websocket.** A phone that drops its connection
reconnects to the same shell and gets its scrollback replayed.

<p align="center"><img src="docs/phone.png" width="300" alt="Shellwalk on a phone: the folder panel above the terminal, and a row of keys a phone keyboard lacks (Esc, Tab, Ctrl, Alt, arrows)"></p>

**Tabs are real, separate shells, not a visual trick.** Each one is its own PTY
with its own working directory. The folder panel always shows whichever tab is
active, and switching tabs asks that tab's own connection to confirm its listing
— so if you ran something in tab 2 that changed a file, tab 2's view is already
right by the time you look at it, not stale until you happen to touch it.
Backgrounded tabs keep running: a `tail -f` in tab 3 keeps landing in tab 3's
scrollback while you work in tab 1.

---

## Everything is a folder

There is no plugin registry. A context-menu action is a folder with a
`manifest.json`, and that is the whole extension mechanism:

```
app/context_menu/file_entry/checksum/
  manifest.json   {"name": "Checksum", "icon": "#", "order": 55,
                   "match": {"extensions": [".iso", ".img"]}}
  command.txt     sha256sum {file_path}
```

Drop it in and it appears — the discovery pass watches mtimes. Placeholders:
`{file_name}` `{file_path}` `{file_dir}` `{cwd}` `{target_path}` `{selection}`
`{home}`, all quoted unless the manifest opts out.

The same shape drives the top bar, the settings tabs and the saved commands. When
one templated command isn't enough, add `routes.py` with an `invoke(ctx)`.
Context menus and saved commands can also be edited from the interface, and
changes to the ones that ship with the project are kept in a separate overrides
file so an update cannot silently revert them.

Cross-cutting integrations are folders too, under `services/`:

| Category | Interface | Ships with |
|---|---|---|
| `llm` | `ask(prompt, context) -> str` | `ollama`, `openai_compatible`, `echo` |

Core code never imports a connector.

---

## Updating

```bash
git pull
systemctl --user restart shellwalk     # or stop and start ./shellwalk
```

Your settings, passwords and saved commands live in `~/.config/shellwalk`, not in
the code folder, so a pull never touches them.

For a headless machine administered from a phone there is also
**Settings › Update / Backup** (*deprecated*: the zip import will be removed in a
future version; use `git pull`): import a zip of new code, preview what it will
touch, then apply. The merge does not happen inside the running app: the app
restarts itself into `run.py`, which replaces the files before the app's code is
loaded again. Incoming Python is compiled at preview time, and the preview names any
shell still running a job before you commit, because a restart ends every open
shell (unless you keep shells in tmux, Settings › General).

---

## Comparison

There are good tools near this one. This is how they differ, as far as I know
them; if a row is wrong, please open an issue.

| | Shellwalk | ttyd / Wetty / GoTTY | code-server | Cockpit | SSH app + tmux |
|---|---|---|---|---|---|
| Real terminal on the server | yes | yes | yes | yes | yes |
| Files of the current folder, following `cd` | yes | no | file tree, does not follow the terminal | separate Files page | no |
| Drag and drop files in and out | yes | no (ttyd: trzsz/ZMODEM) | yes | with the Files page | through SFTP, separately |
| Shells carry on across devices | yes | depends on setup | yes | no | yes |
| Made for a phone | extra key row, long-press menus | basic | not really | partly | yes, it is a phone app |
| What you install on the client | nothing, a browser | nothing | nothing | nothing | an app on every device |
| Footprint on the server | about 65 MB RAM, Python | small | heavy | moderate | none beyond sshd |

If you want a terminal in a tab, ttyd is smaller and older and you should use it.
If you want a whole IDE, use code-server. If you want to administer the system
(services, disks, updates) from a dashboard, use Cockpit. Shellwalk is for when
you keep wanting the file manager and the shell to be the same thing, from any
device, phone included.

---

## FAQ

**Why not just use SSH?**
If SSH from a laptop is all you need, keep using it. Shellwalk is for the rest:
any browser instead of a client on every device, the files of the folder you
are in next to the shell, drag and drop instead of `scp`, photos and videos that
open in a tab, and the same shells on the PC and on the phone. SSH plus tmux
gets you that last one too, with more setup on each device.

**Can I put it on the internet?**
Not directly. Put a tunnel (Cloudflare, Tailscale) or a reverse proxy you trust in
front of it, and read [Read this before you install it](#read-this-before-you-install-it)
first. It gives a shell to whoever gets past the login, and it has not been
audited.

**How heavy is it? Will it run on a Raspberry Pi?**
About 65 MB of RAM on the author's machine, with shells open (one Python
process). The dependencies are FastAPI and uvicorn, with Python 3.11+.
It should run on a Pi with a 64-bit OS, but nobody has tried yet: if you do,
please say how it went in an issue.

**Do my shells survive if I close the browser, or restart Shellwalk?**
Closing the browser, a dropped connection or a phone going to sleep: yes, the
shell keeps running and the tab comes back. A restart of Shellwalk: only with
**Settings › General › Keep shells in tmux** turned on (needs `tmux`).

**Is there a Docker image?**
No. Shellwalk is meant to give you a shell on the machine itself. Inside a
container you would get a shell in the container.

**Does it work on Windows or macOS?**
You can open it from any browser, on any system. The server side needs Linux,
because it reads the shell's folder from `/proc`.

**Do I need an AI model?**
No. The command help (**Settings › Model**) is optional: until you connect a
model it only shows a placeholder. A local model through Ollama keeps everything on your machine.

**Was it written with AI?**
Yes, with a lot of help from Claude. See [How it was made](#how-it-was-made).

---

## Known gaps

- Linux only, for the `/proc` reason above.
- No audit log of executed commands.
- `Move`'s picker lists directories only.
- No TLS of its own: on a plain LAN the password crosses the network in clear.
- The mtime discovery scan is O(files under `app/`) — fine at this size, swap in
  `watchfiles` if that tree grows.
- Settings cover the common fields; the rest of `settings.json` is
  hand-edited.

Full documentation, including the access-control design, tunnels, the update
format and how to add your own actions, is in [docs/HANDBOOK.md](docs/HANDBOOK.md).

## Roadmap

What comes next, roughly in this order. Ideas and help are welcome: open an
issue to discuss any of them before you start.

1. **Guided remote access.** Setup already covers an SSH tunnel and Tailscale
   (see [On a VPS](#on-a-vps)). Next: a Cloudflare tunnel, and HTTPS with your own
   domain through Caddy, step by step.
2. **HTTPS on the local network.** Over plain LAN HTTP the password and the
   session cookie cross the network in clear. Shellwalk will serve HTTPS on its
   own, so the LAN is as safe as the tunnel.
3. **Recipes.** Ready-made packs of commands and click actions (Docker, git,
   Claude Code, media servers…) that you copy into `app/`. A good first
   contribution: a recipe needs no change to Shellwalk itself.
4. **Notifications.** A message on your phone (through ntfy or a webhook) when a
   long command finishes, or when Claude Code is waiting for you.

## License

MIT. See [LICENSE](LICENSE).

## Contributing

Issues and PRs welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). If you are
reporting something security-relevant, please follow [SECURITY.md](SECURITY.md)
rather than opening a public issue.

## How it was made

Shellwalk was written with substantial help from AI coding assistants (Claude).
Every change was reviewed, run and tested by the maintainer, and the security
design is described in full in the handbook so you can judge it yourself.
