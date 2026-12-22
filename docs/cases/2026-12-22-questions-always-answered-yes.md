# Questions that always get a yes — 2026-12-22

The user asked for a way to work in long sessions without being interrupted all the time.
Two weeks of sessions on two machines were measured first.

- guardrail asked 335 times. Of the 228 answers that could be read, 4 were a no.
- 241 of the 335 repeated a question already answered in the same session.
- The sessions ended 316 turns with a question of their own, and 155 of the answers were
  only a yes. This is the larger part, and no hook can help with it: it is a matter of
  what the agent is told it may do alone.

A question that always gets the same answer is no longer read, and then it protects
nobody: the confirmation that matters looks like the fifty before it.

## The change

**`sudo` that only shows something no longer asks**: `journalctl`, `ss`, `lsof`, `ls`,
`nft list`, `systemctl status`, `docker ps`. Only when every `sudo` of the command is one of
these, written in the plain way, and the reader finds as many as the text names. `sudo cat`
and `sudo grep` still ask: they read what only root may.

**A yes to a write outside the project covers its folder** (`hooks/approvals.py`), for two
hours in the same session: see docs/configuration.md.

On the past sessions of one machine, as if every question had been answered yes, 674
confirmations become 556: 48 were a `sudo` that only shows, 70 a second file in the same
folder.

## What was tried and taken out

The first draft also remembered a `sudo` command, by its words and its machine, and a
script, by its content. A review ran it against ordinary mistakes, and a yes to the first of
each pair let the second through:

| Answered yes | Then passed |
|---|---|
| `cd /srv/staging && sudo docker compose up -d` | the same in `/srv/production` |
| `sudo -u www-data php artisan cache:warm` | the same as root |
| `ssh host sudo bash -s < a.sh` | `< b.sh` |
| `bash clean.sh build`, with `rm -rf "$1"` inside | `bash clean.sh /home/x` |

What a command does is decided by the folder, the user, the environment, the input and the
arguments, so a key that is safe is the whole line. With that key the memory saved 1
question of 631, because the line around the same `sudo` is never written twice the same
way. With the unsafe one it saved 41. It was not worth its risk, and it is gone.

The same review found that the first list of what only shows let through
`sudo systemctl -o cat start nginx` and `sudo docker -l info compose up` (the value of an
option taken for the subcommand), `sudo nft -f rules list ruleset`, and
`sudo journalctl --cursor-file=…`, which writes the file. Now the subcommand comes first,
after a short list of options, and the options of `journalctl`, `ss` and `lsof` are listed
one by one.

## Limits

- If another tool approves the prompt in the place of the person, guardrail takes it for a yes.
- An agent that wants to can write to its own notes through a program guardrail does not
  understand. This is a guard against accidents, like the rest of guardrail.
