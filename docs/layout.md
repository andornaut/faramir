# Layout

Every path the install creates, what owns it, and what each account can reach through it. `faramir init` writes all of it except the last two rows, which `faramir enrol` writes.

```text
/usr/local/bin/faramir          0755 root:root, the only binary; every role is a subcommand
/usr/local/libexec/faramir/     0755 root:root
  deny-patterns.txt             0644 root:root, rendered per install
  wrap.sh                       0644 root:root, copied verbatim
  pam-escalate                  0755 root:root, rendered; installed on every host, grant or not
  sudo-env                      0640 root:root, what a brokered command's sudo is given; --allow-sudo only
/usr/local/share/doc/faramir/   0755 root:root, README, LICENSE and docs/, embedded and written out

/etc/systemd/system/faramir-*   0644 root:root, three .service and three .socket units
/etc/tmpfiles.d/faramir.conf    0644 root:root, creates /run/faramir
/run/faramir/                   0755 faramir-broker:faramir-broker
/run/faramir/broker.sock        socket-activated, 0660 root:<client-group>
/run/faramir/keeper.sock        socket-activated, 0660 root:<broker's group>
/run/faramir/exec.sock          socket-activated, 0660 root:<broker's group>
/run/faramir/ssh-agent.sock     0660 faramir-broker:<exec group>, only when [ssh] exec_group is set
/etc/sudoers.d/faramir          0440 root:root, password-required; --allow-sudo only
/etc/pam.d/faramir-sudo         0644 root:root, how sudo authenticates faramir-exec and nobody else; --allow-sudo only, and only where the host's sudo can be sent to a service by name
/etc/pam.d/sudo, sudo-i         the distribution's, gaining a `# BEGIN faramir` block on a sudo-rs host, which has no faramir-sudo at all; --allow-sudo only

<config-dir>/age.key            0400 faramir-keeper:faramir-keeper
<config-dir>/id_ed25519         0600 faramir-broker:faramir-broker, the key it lends; .pub 0644
<config-dir>/secrets/           2750 root:<secrets-group>, the managed sops files, each 0640
<config-dir>/.sops.yaml         0644 root:root, the creation rule; above the secrets directory, not in it
<config-file>                  0644 root:root, faramir's own, rewritten every run

/var/lib/faramir-broker/        the broker's home, a StateDirectory=
/var/lib/faramir-keeper/        the keeper's home, a StateDirectory= as well
/var/lib/faramir-exec/          the child's HOME; .ssh/ 0700
  .ssh/known_hosts              0644 faramir-exec:faramir-exec, only with --known-hosts
/var/log/faramir/               0750 faramir-broker:faramir-broker, LogsDirectoryMode=
/var/log/faramir/audit.log      0600 faramir-broker:faramir-broker; faramir logs reads it
/etc/logrotate.d/faramir        0644 root:root, weekly, 8 kept, early at 16MB

<config-dir>/enrolled.json      0600 root:root, which trees were enrolled and for what; advisory, and doctor's
<any tree you enrol>            2770 <operator>:<client-group>, setgid
```

The [selected config file](operating.md#finding-the-install), `<config-file>`, is normally `<config-dir>/config.toml`. Its parent is `<config-dir>` throughout this layout. An `init` re-run without `--config-dir` preserves the filename discovered from the broker or its unit.

`sudo-env` is in `/usr/local/libexec/faramir` with the other files the install renders for its own use. It is not in `/etc/sudoers.d`, because sudo parses every file there, and not in `<config-dir>`, because an uninstall keeps that directory. It is owned by root, in a directory the executor's uid cannot write, because PAM reads it as root: if that uid could rewrite the file, it could set root's environment. It is not world-readable either, though nothing in it is a value: root is its only reader, so the bit grants nobody anything.

`init` also checks any file a `[[secret.link]]` entry names. It does not own or create that file, so it changes nothing. It reports what is wrong and the command that fixes it:

```text
<any file you link>             group-readable by <broker's group>, and by nobody else
<the directories above it>      enterable by the broker account, from filesystem root
```

`init` also writes into the operator's home. A file it creates is `0640 <operator>:<operator group>`, and a missing parent is `0700`. A file that already exists keeps its owner and group; a rule file, hook or plugin loses any bit outside `0640` and is never widened, and an instructions file keeps its mode. What a run refuses to write, and why, is in [operating.md](operating.md#the-files-an-install-writes-into-your-agents-config):

| Agent                   | Rule file                                 | What faramir installs beside it                                                                                              | Credentials section            | Notes                                                                                                                                                                                                                                 |
| ----------------------- | ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- | ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Antigravity CLI (`agy`) | `~/.gemini/antigravity-cli/settings.json` | the hook in `~/.gemini/config/hooks.json`                                                                                    | `~/.gemini/GEMINI.md`          | The whole Antigravity family keeps its files under `~/.gemini`, so the section and the hook are shared with the IDE. The deny rules are not                                                                                           |
| Antigravity IDE         | none                                      | the same hook                                                                                                                | `~/.gemini/GEMINI.md`          | It keeps its permission lists as internal state, not in a file an install can write, so the hook refuses its file tools                                                                                                               |
| Claude Code             | `~/.claude/settings.json`                 | a deny-only hook, in that same file                                                                                          | `~/.claude/CLAUDE.md`          | A rule file and a section                                                                                                                                                                                                             |
| Codex                   | none                                      | a deny-only hook in `~/.codex/hooks.json`                                                                                    | `~/.codex/AGENTS.md`           | Its own `.rules` files are an exec policy: they decide commands and name no path. There is no rule file to write, so the hook refuses its file tools                                                                                  |
| Kilo Code               | `~/.config/kilo/kilo.json`                | `~/.config/kilo/plugin/faramir.js`                                                                                           | `~/.kilocode/rules/faramir.md` | Its rule file is a prompt, not a refusal, so the plugin refuses. It has no single home instructions file, so the section goes in a file of faramir's own in the global rules directory, where every `.md` is loaded for every project |
| Mistral Vibe            | none                                      | a deny-only hook in `~/.vibe/hooks.toml`                                                                                     | `~/.vibe/AGENTS.md`            | The hook checks shell and file tools against the shared deny list                                                                                                                                                                     |
| opencode                | `~/.config/opencode/opencode.json`        | `~/.config/opencode/plugin/faramir.js`                                                                                       | `~/.config/opencode/AGENTS.md` | Its rule file is also a prompt, not a refusal, so the plugin refuses                                                                                                                                                                  |
| Pi                      | none                                      | `~/.pi/agent/extensions/faramir.ts`                                                                                          | `~/.pi/agent/AGENTS.md`        | No rule file an install can write, so the extension does everything. Pi loads a home's extensions for every project without the project being trusted                                                                                 |
| Pi Roam                 | none                                      | `/usr/local/libexec/faramir/pi-roam/faramir/` and the policy that requires it, `/etc/pi/pi.d/faramir.json`, both `root:root` | `~/.config/pi/AGENTS.md`       | Reads neither Pi's extensions nor Pi's `AGENTS.md`, so it needs files of its own. The plugin checks calls and redacts results                                                                                                         |

Every one of these refuses paths through `faramir guard`. Claude Code, Codex, and Mistral Vibe have account-wide deny-only hooks. Enrolment adds their routing hooks. Claude Code and Codex use the routing hook's decision to approve the rewritten command. Vibe still applies its own approval policy.

The reasons behind each agent's files are in [coding-agents.md](coding-agents.md).

In an enrolled tree, all harnesses share `AGENTS.md`. One managed section combines the credential policy and the notes for every enabled harness. Existing user text outside the section is preserved. Global harness instruction paths in the table above remain unchanged.

Claude Code reads routing from `.claude/settings.local.json`, Codex from `.codex/hooks.json`, and Mistral Vibe from `.vibe/hooks.toml`. These files contain machine-specific paths and belong in Git's ignores. Enrolment reports any that is visible to Git.

No alternate project instruction files, import wrappers or symlinks are generated. Other instruction files in a tree are left as they are.

The section says what the deny rules cannot: why they refuse, and what to do instead.

`~/.bashrc` gets a `umask 007` line, so a file the operator creates in a shared tree stays group-writable and is not readable by other accounts. The executor runs brokered commands under the same umask.

## What the modes decide

- **A brokered command** can write the working tree and reach the broker socket. Its output is redacted and audited like any other. It cannot reach the age key by any route. The modes above refuse it the key file, the secrets directory, the keeper socket, the audit log and the SSH key. No request returns the key, and nothing puts `SOPS_AGE_KEY` in its environment.
- **`0400 faramir-keeper` denies the operator the key wherever it is.** Owning the directory is permission to unlink the file, not to read it. Replacing the key causes denial of service, not disclosure: secrets encrypted to the old key decrypt for nobody. Nothing starts the keeper at boot; only the three `.socket` units are enabled.
- **The `--allow-sudo` files are `root:root`** because they decide who becomes root, so the account they govern must not be able to write them. Re-running `init` without the flag removes all of them, the `# BEGIN faramir` block included.
- **The directory directly holding a file the enrolment wrote is sticky as well as setgid**, so only the file's owner can unlink or rename inside it. The tree root is deliberately not sticky. The consequences are in [operating.md](operating.md#the-files-an-install-writes-into-your-agents-config).
- **Every install renders the executor unit with `Delegate=yes`**, so each run gets its own cgroup and is reaped there.

`--config-dir` sets the location of the config, the secrets directory and the age key; it moves no existing files. The reason is in [design.md](design.md#the-secrets-live-in-a-directory-not-a-tree). Three things do not follow it: the audit log, which is the broker unit's `ReadWritePaths`, the two sudo files, which are at the paths `sudo` and PAM read, and `sudo-env`, which stays in `/usr/local/libexec/faramir`. `faramir status` reports the config file and the secrets files the broker loaded.

## Sharing a working tree

**Enrolment and `share` change filesystem ownership and permissions only inside the named tree.** Everywhere else they check and report. `share` grants access without agent configuration or an enrolment record and retains private descendants and user ownership. The directories above the tree are not part of it, so the operator grants the traversal `faramir-exec` needs through a `0700` home:

- Every ancestor from the filesystem root must permit the selected group's traversal through its mode or access ACL. Execute alone permits traversal without listing. `enrol` and `share` refuse unreachable trees and report each blocking directory. Mode-only blockers name `chgrp` and `chmod` remedies; ACL blockers require a group search grant and an effective ACL mask.
- Never `chmod o+x`. That grants the same to every account on the machine.
- Everyone in the group gets that traversal, so keep membership to the accounts that need it.
- An already traversable directory is accepted as it is, using the kernel's owner, named-user, group and other precedence. Neither command tightens an ancestor the operator left open.
- Membership is a permission, not a mount, so an encrypted home still unmounts at logout. A brokered command running at the time holds it open.
- Enrolment gives the tree itself `2770`, group-readable and group-writable, because a brokered command runs in it and writes to it. That covers the whole tree, so a `.env` or `.pem` in the checkout is shared along with the code. The agent settings faramir manages are regrouped but deliberately not made group-writable. `enrol` reports how many paths it changed, how many it left at their own mode, and how many directories it closed to unlink by anyone but their owner.

Group access does not change the executor's service sandbox. Without `--allow-sudo`, the generated unit uses `ProtectSystem=strict` and permits working-tree writes beneath `/home`. Both commands warn when sharing elsewhere on such an install. Check the effective unit and operator drop-ins before changing `ReadWritePaths=`: an existing override may already permit the path.
