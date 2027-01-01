# Layout

The layout below shows who owns each installed path and which accounts can access it. `faramir init` sets up everything except the last two entries, which `faramir enrol` creates.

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

The [selected config file](operating.md#finding-the-install), `<config-file>`, is normally `<config-dir>/config.toml`. Throughout this layout, `<config-dir>` means its parent directory. If you repeat `init` without `--config-dir`, it keeps the filename reported by the broker or its unit.

The installer puts `sudo-env` in `/usr/local/libexec/faramir` with its other generated files. This keeps it out of `/etc/sudoers.d`, where sudo parses every file, and `<config-dir>`, which survives uninstallation.

PAM reads the file as root. If the executor could replace it, it could set root's environment. Root therefore owns the file, and the executor's uid cannot write to the directory. The file contains no secret values, but only root needs to read it, so it is not world-readable.

`init` checks each file named in a `[[secret.link]]` entry. It does not create or own these files, so it reports problems and suggests commands to fix them without changing anything:

```text
<any file you link>             group-readable by <broker's group>, and by nobody else
<the directories above it>      enterable by the broker account, from filesystem root
```

In the operator's home, `init` creates files with `0640 <operator>:<operator group>` and missing parent directories with `0700`. Existing files keep their owner and group. For rule files, hooks and plugins, the installer removes permission bits outside `0640` and never adds permissions. Instructions files keep their mode. See [operating.md](operating.md#the-files-an-install-writes-into-your-agents-config) for when and why the installer refuses to write.

| Agent                   | Rule file                                 | What faramir installs beside it                                                                                              | Credentials section            | Notes                                                                                                                                                                                                                         |
| ----------------------- | ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- | ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Antigravity CLI (`agy`) | `~/.gemini/antigravity-cli/settings.json` | the hook in `~/.gemini/config/hooks.json`                                                                                    | `~/.gemini/GEMINI.md`          | Both Antigravity agents store their files under `~/.gemini`. The CLI shares the credentials section and hook with the IDE. Only the CLI uses the rule file.                                                                   |
| Antigravity IDE         | none                                      | the same hook                                                                                                                | `~/.gemini/GEMINI.md`          | The IDE stores permission lists internally. The installer cannot write them, so the hook enforces the rules for file tools.                                                                                                   |
| Claude Code             | `~/.claude/settings.json`                 | a deny-only hook in the same file                                                                                            | `~/.claude/CLAUDE.md`          | Claude Code uses both the rule file and the credentials section.                                                                                                                                                              |
| Codex                   | none                                      | a deny-only hook in `~/.codex/hooks.json`                                                                                    | `~/.codex/AGENTS.md`           | Codex uses `.rules` files to control command execution. They cannot specify paths, so the hook enforces path rules for file tools.                                                                                            |
| Kilo Code               | `~/.config/kilo/kilo.json`                | `~/.config/kilo/plugin/faramir.js`                                                                                           | `~/.kilocode/rules/faramir.md` | The rule file prompts for approval, so the plugin enforces refusals. Kilo Code has no single home instructions file. It loads every `.md` in the global rules directory for each project, so Faramir adds its own file there. |
| Mistral Vibe            | none                                      | a deny-only hook in `~/.vibe/hooks.toml`                                                                                     | `~/.vibe/AGENTS.md`            | The hook checks shell and file tools against the shared deny list.                                                                                                                                                            |
| opencode                | `~/.config/opencode/opencode.json`        | `~/.config/opencode/plugin/faramir.js`                                                                                       | `~/.config/opencode/AGENTS.md` | The rule file prompts for approval, so the plugin enforces refusals.                                                                                                                                                          |
| Pi                      | none                                      | `~/.pi/agent/extensions/faramir.ts`                                                                                          | `~/.pi/agent/AGENTS.md`        | The extension handles all enforcement because Pi has no rule file the installer can write. Pi loads extensions from your home for every project, even untrusted ones.                                                         |
| Pi Roam                 | none                                      | `/usr/local/libexec/faramir/pi-roam/faramir/` and the policy that requires it, `/etc/pi/pi.d/faramir.json`, both `root:root` | `~/.config/pi/AGENTS.md`       | Pi Roam needs its own files because it ignores Pi's extensions and `AGENTS.md`. The plugin checks calls and redacts results.                                                                                                  |

All these agents use `faramir guard` to block paths. Claude Code, Codex, and Mistral Vibe have account-wide deny-only hooks. Enrolment adds their routing hooks. Claude Code and Codex use the routing hook's decision to approve the rewritten command. Vibe still applies its own approval policy.

See [coding-agents.md](coding-agents.md) for why each agent needs these files.

In an enrolled tree, all agents share `AGENTS.md`. One managed section explains the credential policy, why the deny rules block certain actions and what to do instead. It includes notes for each enabled agent. Enrolment preserves your text outside that section and leaves the global instruction paths above unchanged.

Claude Code reads routing from `.claude/settings.local.json`, Codex from `.codex/hooks.json`, and Mistral Vibe from `.vibe/hooks.toml`. Configure Git to ignore these files because they contain machine-specific paths. Enrolment reports any that Git can see.

Enrolment leaves other project instruction files unchanged and creates no alternate instruction files, import wrappers or symlinks.

If `~/.bashrc` exists, the installer adds `umask 007` to it so new files the operator creates in a shared tree stay group-writable and unreadable to accounts outside the group. The executor runs brokered commands under the same umask.

## What the modes decide

- **A brokered command** can write to the working tree and access the broker socket. The broker redacts and audits its output as usual. The command has no access to the age key: file modes deny access to the key file, the secrets directory, the keeper socket, the audit log and the SSH key. No request returns the age key, and the command never receives `SOPS_AGE_KEY` in its environment.
- **`0400 faramir-keeper` prevents the operator from reading the key wherever it is stored.** Directory ownership allows the operator to unlink the file without reading it. Replacing the key disrupts service without exposing secrets: the new key cannot decrypt files encrypted to the old one. Only the three `.socket` units are enabled, so the keeper does not start at boot.
- **The `--allow-sudo` files are `root:root`** because they control who can become root. The account they govern must not be able to write them. Running `init` again without the flag removes them all, including the `# BEGIN faramir` block.
- **Enrolment sets both the sticky and setgid bits on each directory that directly contains a file it writes.** Only a file's owner can unlink or rename it there. The tree root is deliberately exempt from the sticky bit. See [operating.md](operating.md#the-files-an-install-writes-into-your-agents-config) for the consequences.
- **The executor unit uses `Delegate=yes`**, with or without `--allow-sudo`, so the executor can create a cgroup for each run and reap its processes there.

`--config-dir` sets the location of the config, secrets directory and age key [without moving existing files](design.md#the-secrets-live-in-a-directory-not-a-tree). The audit log stays in the broker unit's `ReadWritePaths`, the two sudo files stay where `sudo` and PAM read them, and `sudo-env` stays in `/usr/local/libexec/faramir`. Run `faramir status` to see which config and secrets files the broker loaded.

## Sharing a working tree

**Enrolment and `share` change filesystem ownership and permissions only inside the named tree.** Outside it, both commands only check and report access. Use `share` to grant access without configuring agents or recording an enrolment. It preserves user ownership and leaves private descendants alone.

You must grant `faramir-exec` traversal through the directories above the tree, including a `0700` home:

- Each directory from the filesystem root down must allow the selected group to traverse it through its mode or access ACL. Execute permission alone allows traversal without listing. `enrol` and `share` refuse unreachable trees and report each blocking directory. For mode issues alone, they suggest `chgrp` and `chmod` commands. For ACL issues, grant the group search permission and ensure the ACL mask allows it.
- Never use `chmod o+x`. It grants traversal to every account on the machine.
- Everyone in the group gets that traversal, so keep membership to the accounts that need it.
- Both commands check traversal in the kernel's order of precedence: owner, named user, group and other. They never tighten permissions on an ancestor you left open.
- Group membership alone does not keep an encrypted home mounted at logout. A brokered command running at logout holds it open.
- Enrolment sets the tree root to `2770` so brokered commands can run there and the group can read and write the tree. **Enrolment shares the entire tree, including any `.env` or `.pem` in the checkout.** Faramir changes the group of the agent settings it manages without making them group-writable. `enrol` reports how many paths changed, how many kept their mode and how many directories restrict unlinking to file owners.

Group access does not change the executor's service sandbox. Without `--allow-sudo`, the generated unit uses `ProtectSystem=strict` and permits working-tree writes beneath `/home`. Both commands warn when sharing elsewhere on such an install. Check the effective unit and operator drop-ins before changing `ReadWritePaths=`: an existing override may already permit the path.
