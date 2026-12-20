# Two ways a launched script passed unread — 2026-12-20

Found while correcting the scripts too large to be read
([2026-12-19](2026-12-19-claude-code-changes.md), section 4), by trying the fixture
`dangerous.sh`, which asks for a confirmation, in other shapes. No case of either in
the sessions of two machines.

## 1. One letter that is not UTF-8

A script that could not be decoded as UTF-8 was skipped. One accented letter saved in
Latin-1, in a comment, was enough, and the shell runs such a script all the same. It
held for the protection of `.guardrail.json` too, where guardrail is off.

**Change** (`read_script`): the bytes that are not UTF-8 are replaced, and the rest is
judged. A compiled program launched directly is still skipped.

The fingerprint of `allow_scripts` is now the one of the bytes, which is what
`sha256sum` and `/guardrail:approve` give. It was computed on the text with its line
endings converted, so a script with Windows line endings could not be approved. That
fingerprint stays valid for UTF-8 scripts: nothing approved stops being so.

## 2. A script launched from a string

`bash x.sh` asked, `bash -c 'bash x.sh'` passed, and so did `eval bash x.sh`. The
string was judged with every rule except the one that opens the scripts, kept for the
line itself so as not to open the scripts launched by other scripts.

**Change** (`check_launched_scripts`): the scripts are looked for in the strings too, at
any level. After the other rules, as before, so a confirmation on a script does not
answer for a `git push --force` on the same line.

**Left out on purpose**: `ssh host 'bash x.sh'`. The file with that name on this machine
may be another one.

## Effect on the sessions of two machines

79,150 shell commands. In 2 of them the outcome could have changed, and in neither it
did.
