# Deploy and infrastructure

Applies to image builds, registries, Azure (Container Apps, Static Web Apps,
Key Vault, Blob), FTP/SFTP towards hosting, promotion and rollback scripts,
local Docker.

## Rules of conduct

- **Production never starts on its own.** A production deploy is a human
  action: the agent prepares, verifies, shows the command, and stops. It holds
  even when "only the last step is missing".
- **Dry-run first, then the user.** Every tool that synchronizes (lftp, rsync,
  `az storage blob sync`, `swa deploy`) is run first in dry-run mode and the
  output is shown in full. The real run is the user's decision, not the
  agent's.
- **No implicit deletion.** `--delete`, `--prune`, `--force`: a file removed
  locally stays online until a human removes it with an explicit list. On
  2026-09-11 a subagent that was only supposed to *study* a script with
  `mirror --delete` deleted the developer's home directory.
- **Deploy scripts contain no secrets.** Credentials in a gitignored `.env` or
  in the Key Vault; the script reads them from the environment and fails if
  they are missing. A password on a command line ends up in `ps` and in the
  history.
- **Use the current scripts, in the right directory.** If scripts with the
  same name exist in different directories — typical when an infrastructure
  migration leaves the old version standing — ask first. Wrong directory =
  deploy into the void.
- **The test gate is not skipped.** `--skip-tests` exists for emergencies and
  must be declared in the message to the user and in the deploy log. An image
  built without tests is not promoted.
- **Risky features are born off**: behind a fail-closed flag, and are turned
  on in a separate change, after measuring on the test environment.
- **Scheduler and workers inside the container**: raising the replicas above 1
  runs every scheduled task N times. Check before scaling.
- **Rotating a secret starts with who uses it.** Before regenerating a key,
  password or token: list every app and service that reads it, which of the
  two keys (primary or secondary) each one holds right now, the order of the
  restarts, and how to go back. Show the list and wait for the user. Rotate
  the key nobody uses first. On 2026-11-22 the primary Redis key was
  regenerated while production was still using it: `WRONGPASS` until the
  secret was updated and the app restarted.
- **Local containers and volumes**: `docker system prune`, `volume rm`,
  `compose down -v` delete local databases. List what disappears, then
  confirm.
- **The test sandbox is declared, not improvised.** A stable environment for
  tests (app plus database in containers) has a dedicated compose, with its
  own project name, volumes and ports: no containers reused from another
  project, no default port taken at random, no volume from the home directory.
  The data comes from an anonymized clone of production, under the conditions
  in [`database.md`](database.md); production stays the source and never
  becomes the target.
- **Simulating a deploy locally** does not mean using the home directory as
  the target: fake server and fake home live in the scratchpad, with literal
  paths, and the final cleanup deletes only what was created, by name.

## What the hook enforces

| Action | Outcome |
|---|---|
| `lftp … mirror … --delete` without `--dry-run` | BLOCK |
| `rsync … --delete` without `--dry-run`/`-n` | BLOCK |
| `docker system prune`, `docker volume rm/prune`, `compose down -v` | CONFIRM |
| `curl … \| sh`, `wget … \| bash`, `base64 -d \| sh`, `echo … \| sh` | BLOCK |
| `chmod 777`, `mkfs`, `dd of=/dev/…`, `wsl --unregister` | BLOCK |
| `docker run -v ~:/…`, `-v /:/…`, `--mount source=/home/…`: the home directory or the root inside a container | CONFIRM |
| `sudo <anything>`, `doas …` (except `sudo rm`, which is a block, and what only shows the state of the machine, like `sudo systemctl status`) | CONFIRM |
| An invoked script (`bash x.sh`, `./x.sh`, `cd dir && x.sh`, `source x.sh`, `python x.py`), or one that it launches, that contains a command the hook would block | CONFIRM |
| An invoked script the hook does not read to the end: over 256 KiB, or too slow to scan in the 10 seconds it has | CONFIRM; BLOCK if a command in `deny_commands` is found in it |
| MCP call towards Azure and the like with `delete`/`purge`/`deallocate`… | CONFIRM; BLOCK if the server or the parameters are production |
| MCP call with `deploy`/`update`/`scale`/`restart` on production | BLOCK |
| Commands listed in the repo's `deny_commands` (e.g. retired promotion scripts) | BLOCK |
| Commands listed in the repo's `ask_commands` (e.g. `promote-to-production.sh`) | CONFIRM |

The invoked script is read by the hook and scanned with the same rules as the
direct command: an `rsync --delete` inside `deploy.sh` counts as much as an
`rsync --delete` typed by hand. The outcome is a confirmation, not a block,
because a human wrote the script and the human decides; the exception is a
command in `deny_commands`, which stays blocked even inside a script. The two
lists describe commands: the quoted pattern of a `grep` written plainly is not
read for them (`ps -eo args | grep -E "build-and-push|git push"` asked as a push
nine times in two weeks, docs/cases/2026-12-15-log-review.md). The files a
`grep` opens are still read, quoted or not. The
syntax check (`bash -n deploy.sh`, `sh -n`, `dash -n`) executes nothing, and
is not scanned.

A script that is launched all the time can be approved once, in
`allow_scripts` of `.guardrail.json`, by declaring its sha256 fingerprint (see
README). The approval is tied to the content: if the script changes, the
confirmation comes back, with the notice that what is about to run is not what
was read. Approving by name, without a fingerprint, would be exactly the
2026-09-11 incident with a signature on top.

A script over 256 KiB is not scanned, and the confirmation says so: up to 0.13.3 it
passed in silence, whatever it held (docs/cases/2026-12-19-claude-code-changes.md).
Only `deny_commands` is looked for in it. An approval by fingerprint exempts it like
any other; over 2 MiB nothing is read and it asks every time. A compiled program
launched directly (`./.venv/bin/python`) is not a script, and is not judged.

A script is read also when the line launches it from a string passed to a shell
(`bash -c 'bash deploy.sh'`, `eval …`), and whatever its encoding
(docs/cases/2026-12-20-scripts-that-passed-unread.md). Not from `ssh host '…'`: that
script is on the other machine, and the hook cannot read it.

The scripts that a shell script launches are read too, at every level, and the
confirmation says which one holds the command and by which it is launched. Up to 0.14.0
`bash a.sh` passed when the `rsync --delete` was in the b.sh it runs
(docs/cases/2026-12-22-scripts-launched-by-scripts.md). An approval in `allow_scripts`
covers one script, not those it launches.

A script is recognized however the line launches it: after a `cd`, whose folder the
relative path is read from, behind `timeout`, `nohup`, `env`, `FOO=1`, `then` or `!`,
with `/bin/bash` or `bash -o pipefail`, by a path without `./` or an absolute one, and
on stdin (`bash < deploy.sh`, `cat deploy.sh | bash`). Until 2026-12-21 only the
interpreter or `./` right at the start of a command was, and a relative path was read
from where the session stood (docs/cases/2026-12-21-script-launches-not-recognized.md).
A path or a folder the line does not spell out (`./$S`, `cd "$DIR"`) is not guessed,
and a program under `/usr`, `/bin` and the like is the machine's, like the commands
PATH finds by name: none of them is read.
