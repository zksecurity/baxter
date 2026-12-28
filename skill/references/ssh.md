# SSH

Use the box name or its configured hostname. Baxter checks the account and
the requested operation, then connects to the box and verifies its host key.
Unmatched destinations go to system SSH. A refusal on a matched box stops
the command.

```sh
bx caps --full
bx ssh <account>@<box>
bx ssh <account>@<box> uptime
bx ssh -t <account>@<box> top
bx scp ./report.txt <account>@<box>:/tmp/
rsync -a -e 'bx ssh' ./site/ <account>@<box>:/srv/site/
```

`ssh.exec` covers a shell, a command, rsync or legacy scp. `ssh.sftp` covers
file transfers with SFTP, including modern scp. Grant each separately.
Use an explicit `box+account@baxter` destination if the catalog is hidden.

```datalog
allow() :- request("ssh.exec","build","worker","uptime").
allow() :- request("ssh.sftp","build","worker").
```

## Options

Use `-l <user>` for an explicit account or `-p <port>` for a numeric port.
Omit the port to use the configured one. OpenSSH handles terminal allocation
(`-t`, `-tt`, `-T`) and resizing. Other supported flags include
`-4`, `-6`, `-a`, `-x`, `-C`, `-n`, `-q` and `-v`.
Use `-s` for the SFTP subsystem. Git can pass `-o SendEnv=GIT_PROTOCOL`.
Baxter does not forward ports, X11 or your SSH agent.

`bx help ssh` explains Baxter routing. For native SSH help, use `-h` with `bx ssh`.
