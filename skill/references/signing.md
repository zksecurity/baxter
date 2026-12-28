# Commit and tag signing

Baxter holds the signing key. `bx git` sends signing requests to it when
your Git configuration names `bx:baxter`. The policy checks `sign.commit`
and `sign.tag` separately. A signature authorizes no push. The signing
request does not identify a repository, so a repository filter cannot
restrict which payload is signed.

```datalog
allow() :- request("sign.commit").
```

## Examples

Run signed commits with `bx git commit` when you use Baxter signing key.

Sign a commit with settings for this invocation:

```sh
bx caps --full | grep -E '^(commit_identity|git_signing_oneshot|signing_public_key):'
cd REPO
bx git -c gpg.format=ssh -c user.signingKey=bx:baxter -c user.name="<name>" -c user.email="<email>" commit -S -m "fix: handle empty input"
```

Sign every commit in a clone when `.git/config` is writable:

```sh
bx caps --full | grep -E '^(commit_identity|git_signing_config):'
cd REPO
bx git config gpg.format ssh
bx git config user.signingKey bx:baxter
bx git config commit.gpgSign true
bx git config user.name "<name from commit_identity>"
bx git config user.email "<email from commit_identity>"
bx git commit -m "fix: handle empty input"
```

Sign a single commit without `commit.gpgSign`:

```sh
bx git commit -S -m "fix: handle empty input"
```

When the policy allows `sign.tag`, sign an annotated tag with `-s`.

```sh
bx git tag -s v1.0.0 -m "Release v1.0.0"
```

To verify signatures locally with `git verify-tag` or `git verify-commit`,
append `<email> <signing_public_key>` from `bx caps --full` to an allowed-signers file
and point `gpg.ssh.allowedSignersFile` at it:

```sh
bx caps --full | grep -E '^(commit_identity|signing_public_key):'
mkdir -p ~/.config/git
if [ -s ~/.config/git/allowed_signers ] && [ -n "$(tail -c 1 ~/.config/git/allowed_signers)" ]; then printf '\n' >> ~/.config/git/allowed_signers; fi
printf '%s %s\n' "<email from commit_identity>" "<signing_public_key>" >> ~/.config/git/allowed_signers
bx git config gpg.ssh.allowedSignersFile ~/.config/git/allowed_signers
bx git verify-tag v1.0.0
```

If the user authorizes rewriting your last commit, sign it after approval.

```sh
bx git commit --amend --no-edit -S
```

Use `--global` instead of the repo-local `config` to opt in everywhere when
`~/.gitconfig` is writable. Add
`tag.gpgSign true` to sign annotated tags automatically.

## Reference

| Item | Value |
| --- | --- |
| Permissions | `sign.commit` (commits, no target) and `sign.tag` (annotated tags, no target); neither implies the other |
| Opt-in | `gpg.format ssh` and `user.signingKey bx:baxter` in your own git config; `commit.gpgSign true` / `tag.gpgSign true` to sign by default |
| Identity | Commit author and committer, or tagger, must equal `commit_identity` from `bx caps --full` |
| Public key | `signing_public_key` in `bx caps --full` (for GitHub or `gpg.ssh.allowedSignersFile`) |
| Signs | Commits (`sign.commit`) and annotated tags (`sign.tag`). Lightweight tags and `--no-sign` do not sign. Signed pushes are not supported. |

- `bx git` only adds routing for the run (`url.*.insteadOf` for GitHub,
  `GIT_SSH_COMMAND`, `gpg.ssh.program`). It never sets `gpg.format`,
  `user.signingKey`, `user.name`, `user.email` or `*.gpgSign`.
- Without the opt-in, `bx git` signs exactly like plain git: your own SSH key,
  `ssh-agent`, OpenPGP or X.509 setup works unchanged and never contacts the
  Baxter.
- Plain `git` (not `bx git`) cannot sign with `bx:baxter`; it fails.
- A local file literally named `bx:baxter` is shadowed; refer to it as
  `./bx:baxter`.


## Errors

Use the advice printed by the signing command. A request to sign a commit
or tag may require an approved message or a reviewed policy. Check the
configured identity and signing key with `bx caps --full`. Never silently
drop a requested signature.
