# Integrating a tool

To give a program credentials, name the refs it needs. The broker injects their values as environment variables. Only two things vary by tool: where the credentials come from and how you configure the program to read the environment.

Two rules apply to every tool:

- **Only the keeper decrypts sops files.** No process the broker starts receives the age private key. Brokered commands can run arbitrary code, so giving them the key would let them decrypt every managed file. Without it, a sops vars plugin, `lookup('pipe', 'sops -d …')` and a tool's own sops support all fail.
- **A brokered command inherits nothing from the caller's or the broker's environment.** If your program needs a variable that Faramir doesn't supply, such as `ANSIBLE_CONFIG`, you must set it with `sudo faramir init --command-env NAME=VALUE`.

## Where the value lives

Choose where to keep each credential based on who manages it:

| Case                                                       | Where                                                | Why                                                                                                                                                                |
| ---------------------------------------------------------- | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| You own the credential                                     | The managed store (`sudo faramir vault add NAME`)    | Faramir encrypts the value. The operator updates it when it rotates.                                                                                               |
| Another tool already owns the file                         | A `[[secret.link]]` entry: `sudo faramir link add`   | The tool can still rotate the credential in place, and Faramir reads the current value.                                                                            |
| No command needs the value, and the agent must not read it | A `[[secret.block]]` entry: `sudo faramir block add` | Use a block for a LUKS keyfile or SSH identity. Faramir blocks the path but never opens the file, so [it cannot redact the value](configuration.md#blocked-paths). |
| A credential inside a container                            | An entry naming the path the agent uses              | Declare the mount point inside the container. A rule for the host path won't match the agent's commands.                                                           |
| You only need to redact output                             | Nothing                                              | Run `faramir redact -- ./script.sh` or use `faramir redact` as a filter.                                                                                           |

## Onboarding, in three steps

1. **Make the value available to the broker** using the table above.
2. **Configure the program to read an environment variable** instead of its own file or vault. Most tools already support this.
3. **Name the refs on each run**, or write them once into a file:

```bash
faramir run --env TOKEN=faramir://svc/token -- ./deploy.sh
faramir run --env-file faramir.env -- ansible-playbook site.yml
```

Use a bare variable name when the ref has the same name. If the names differ, map the variable to the ref. You can mix both forms in one file.

```text
# faramir.env
msmtp_password                          # -> faramir://msmtp_password
deploy_token                            # -> faramir://deploy_token
ROUTER_PW=faramir://home/router/admin   # a ref named something else
```

`#` starts a comment only at the beginning of a line or after whitespace. Faramir rejects `faramir://api#token` as a malformed ref. Cutting it off at the comment marker could select `faramir://api`, which might hold a different credential.

The file lists the refs a run needs and never contains their values. Both forms require a valid environment variable name. Faramir rejects invalid names and reports the file and line number.

Only step 2 varies by tool:

| What you are running                                         | Step 2                                                                                                                                                               |
| ------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A deploy or release script                                   | If the script already reads `$TOKEN`, no changes are needed.                                                                                                         |
| A cloud or infrastructure CLI (`aws`, `terraform`, `flyctl`) | Use its documented environment variables and remove the credentials file.                                                                                            |
| A database task                                              | Use `PGPASSWORD` or `MYSQL_PWD`. Put the connection string in `argv`, but never include the password.                                                                |
| A registry push                                              | `bash -lc 'printf %s "$TOKEN" \| docker login -u me --password-stdin'`                                                                                               |
| An HTTP call                                                 | `bash -lc 'printf "header = \"Authorization: Bearer $TOKEN\"" \| curl -K - https://…'`. Pass the header to curl on stdin so it stays out of the process list.        |
| A tool that needs a credentials _file_                       | Faramir injects credentials only through the environment. Have the command write the file, use it and remove it.                                                     |
| Ansible                                                      | Use `lookup('env', 'NAME')` in a committed vars file or a vars plugin that reads `faramir.env`. See the [worked example](#worked-example-ansible).                   |
| Something over SSH                                           | You don't need to inject the key. `init` sets `[ssh] key` and the child gets `SSH_AUTH_SOCK`. See [SSH keys and host verification](#ssh-keys-and-host-verification). |

- Request a pipeline explicitly as `["bash", "-lc", "…"]`. The broker never hands a string to a shell.
- The broker looks up bare command names on `[command.env] PATH`. Add venv, pipx and shim directories there.
- If a tool decrypts sops files itself, you must configure it to read named values instead.
- Use `sudo faramir enrol <tree>` to share the tree and configure the agents Faramir detects. It checks your home directory for Codex and Pi Roam. If only brokered commands need access, use `sudo faramir share --group NAME <tree>` instead. It leaves agent settings unchanged and creates no enrolment record. You can inject credentials and list refs without enrolment.

Agent routing and permission behavior are described in
[coding-agents.md](coding-agents.md#what-each-agent-gets). Automatic output
redaction does not inject credentials. Use `faramir run` for the recipes here.

## Linking a credential another tool owns

`link add` runs [all checks](configuration.md#link-add-asks-everything-before-it-writes) before writing anything. It never modifies the file to make a check pass. A successful link adds a configuration entry, puts the value in the redactor and blocks the agent's file tools from opening the path.

Your configuration manager can add every link on each run because Faramir [reapplies existing entries](configuration.md#linked-secrets).

**Faramir normally blocks both names of a symlinked dotfile.** Several files below are often symlinks into a dotfiles checkout. The broker reads the target, which must belong to its group. `link add` records the target and blocks the path you typed unless that path is or contains an enrolled tree. `link rm` removes both rules unless another entry still names the target.

Faramir reads the file twice. It first reads as root to check the format and selector. This catches an incorrect `--type` or a `--key` that matches nothing before you change any permissions. The second read confirms that the broker's account can access the value.

```bash
sudo faramir link add gh/token ~/.config/gh/hosts.yml --type yaml --key github.com/oauth_token
```

| Tool                           | File                        | `--type` | `--key`                            |
| ------------------------------ | --------------------------- | -------- | ---------------------------------- |
| `gh`                           | `~/.config/gh/hosts.yml`    | `yaml`   | `github.com/oauth_token`           |
| npm                            | `~/.npmrc`                  | `ini`    | `//registry.npmjs.org/:_authToken` |
| AWS                            | `~/.aws/credentials`        | `ini`    | `default/aws_secret_access_key`    |
| kubeconfig                     | `~/.kube/config`            | `yaml`   | `users/0/user/token`               |
| A container registry           | `~/.docker/config.json`     | `json`   | `auths/ghcr.io/auth`               |
| Cargo                          | `~/.cargo/credentials.toml` | `toml`   | `registry/token`                   |
| A keyfile or single-line token | any                         | `text`   | none                               |
| A file that is not text        | any                         | `base64` | none                               |

These examples apply only when the tool stores credentials in a file. If it uses the login keyring, there's no credential to link. `link add` lists the selectors available in the file.

- `gh` uses the keyring when available, leaving only `git_protocol` and the account name in `hosts.yml`. Check the store with `gh auth status`.
- `docker login` uses the keyring when `credsStore` is set, leaving an empty object at `auths.<registry>`. Check Docker's store with `jq -r '.credsStore' ~/.docker/config.json`.

For `json`, `yaml` and `toml`, separate levels with `/` and use a number to index a list, as in `users/0/user/token`. For `ini`, use the whole key or `section/key` if the file has sections. Supply npm's `//registry...` key in full because it has no section.

**Escape slashes within a key** by writing `/` as `\/` and a literal backslash as `\\`. For example, Docker Hub uses a URL as its key:

```bash
sudo faramir link add hub/auth ~/.docker/config.json --type json \
    --key 'auths/https:\/\/index.docker.io\/v1\//auth'
```

`link add` immediately rejects a selector that matches nothing. The error lists only names, formatted so you can copy them into `--key`.

**`ini` matches whole keys without escaping.** You can use npm's key as written. The format has only two levels, section and key. A slash in either name can give several entries the same selector:

```ini
a/b/c = one          # these three compose to the
[a]                  # same selector, "a/b/c"
b/c   = two
[a/b]
c     = three
```

Faramir rejects ambiguous selectors and lists all matching entries. Choosing one would determine which credential to inject and leave the others unredacted in output. Rename a section or link the file as `text`. Faramir also rejects duplicate keys, so remove any duplicates.

**A linked file is limited to 1 MiB.** Credential files are small, so Faramir rejects larger files before adding their contents to the value set.

**Link only what the agent can already read.** Otherwise you make the value available through `env_refs` without preventing any existing disclosure. [Keep root-owned keyfiles outside the store](design.md#linked-secrets-are-read-by-the-broker).

See [configuration.md](configuration.md#linked-secrets) for a sample entry and what happens if the broker loses access.

## SSH keys and host verification

Brokered commands run as `faramir-exec`. That account must be able to authenticate to managed hosts without reading the private key. You can rotate a password, but you can't retrieve every copy of a leaked fleet key.

`faramir init` generates a key beside the age key and sets `[ssh] key`. Add the public key it prints to `authorized_keys` on each managed host. The broker owns both keys, loads the private key into its own `ssh-agent` and passes the child only `SSH_AUTH_SOCK`.

- The `ssh-agent` starts and stops with the broker, so the key is in memory only while the broker runs.
- If the key fails to load, the broker logs the error and keeps running. `--check` and `doctor` report the problem. Only commands that need the key fail, with SSH's own error.
- The executor's account cannot read the key. To debug `ssh` problems, use `faramir run` or look up the reported `log_id` in the audit log.

Faramir leaves these two settings unset by default:

| Setting                                                          | Why                                                                                                                                                                                                            |
| ---------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sudo faramir init --command-env ANSIBLE_HOST_KEY_CHECKING=True` | Enable host key checking regardless of the project's `ansible.cfg`. The default `[command.env]` omits this variable. Without checking, the broker offers credentials to any host that answers at that address. |
| `sudo faramir init --known-hosts ~/.ssh/known_hosts`             | `faramir-exec` starts with an empty `known_hosts` file. If only the operator's file lists a host as trusted, verification fails before SSH offers the key.                                                     |

`faramir doctor` counts validated host-key entries. For future key formats it checks only the envelope, so the count doesn't prove OpenSSH compatibility or connectivity.

See [configuration.md](configuration.md#what-a-flag-sets) for `--command-env` and [installing.md](installing.md#what-each-flag-sets) for `--known-hosts`. [Operating Faramir](operating.md#rules-a-command-does-not-state) explains which login and verification files a bare `ssh host` uses and how to pin host keys across a fleet.

## Worked example: Ansible

An Ansible playbook can configure its own controller as well as the managed hosts. This example covers both credential injection and controller access. For a working fleet configuration, see [ansible-ctrl](https://github.com/andornaut/ansible-ctrl), including its [host installation role](https://github.com/andornaut/ansible-ctrl/tree/main/roles/faramir) and [vars plugin](https://github.com/andornaut/ansible-ctrl/blob/main/vars_plugins/faramir_env.py).

```text
/etc/faramir/secrets/ansible.sops.yml        the values, outside every checkout
faramir.env                                  NAME=faramir://ref, one per line,
                                             or a bare NAME for the ref of that name
group_vars/all/vars.yml                      committed: var -> lookup('env', 'NAME'),
                                             or a vars plugin reading faramir.env instead
```

### Where the encrypted file goes

Keep the encrypted file in `/etc/faramir/secrets` unless you changed the location with `--config-dir`. The operator doesn't belong to the group that owns the directory, so use `sudo faramir vault add` and `sudo faramir vault edit` to create and edit files.

| Place                         | What happens                                                                                                                                                                                                                                                                                                                                                                                                        |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A checkout                    | A checkout in an encrypted home is unavailable at boot.                                                                                                                                                                                                                                                                                                                                                             |
| `group_vars/` or `host_vars/` | Ansible automatically loads vars files named for a host or group and files in matching directories, including `all/`. A sops file is valid YAML, so Ansible assigns `ENC[AES256_GCM,...]` ciphertext to variables without an error. A file that sorts after `vars.yml` overrides it, sending ciphertext to hosts. `faramir init` rejects managed files in either directory and names each file and its destination. |

Key _names_ remain readable, so diffs show which keys changed and the agent can see the structure without seeing the values. The ref comes from the YAML keys, with `/` between levels. For example, the following `ansible.sops.yml` defines `faramir://home/router/admin` and `faramir://api_token`. Neither ref includes `ansible`.

```yaml
home:
  router:
    admin: … # faramir://home/router/admin
api_token: … # faramir://api_token
```

**Do not encrypt a file by hand.** Encryption can succeed even if the filename is wrong. The broker will never read the file, and you won't see an error until you request the ref. `vault add` uses the correct filename and passes `--config` and `--filename-override` to sops. These flags matter because **sops searches for `.sops.yaml` starting in the working directory and continuing up through its parents**. Without them, encrypting into the secrets directory from a checkout fails with `config file not found, or has no creation rules`.

### Reading the environment

You can expose injected environment variables to Ansible in two ways. Both keep secrets out of the configuration. The choice depends on whether you want to maintain a second list of names.

| Approach                | Costs                                                                                           | Buys                                                                  |
| ----------------------- | ----------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| A committed lookup file | You must list each credential twice and keep the file in sync with `faramir.env`.               | You need no code, and the repository lists every credential by name.  |
| A vars plugin           | You need about twenty lines of Python and `faramir.env` for every run, even outside the broker. | You maintain one list. Roles that use the same names need no mapping. |

#### A committed lookup file

Commit an **unencrypted** vars file that maps each Ansible variable to the environment variable the broker injects. The file contains no secrets:

```yaml
# group_vars/all/vars.yml
router_password: "{{ lookup('env', 'ROUTER_PW') }}"
api_token: "{{ lookup('env', 'API_TOKEN') }}"
```

#### A vars plugin

The plugin reads `faramir.env` and creates Ansible variables with the same names as the environment variables. This replaces the lookup file above. The example is abridged. See [ansible-ctrl](https://github.com/andornaut/ansible-ctrl/blob/main/vars_plugins/faramir_env.py) for the full plugin, including `declared_names`:

```python
# vars_plugins/faramir_env.py, enabled by name in ansible.cfg
class VarsModule(BaseVarsPlugin):
    def get_vars(self, loader, path, entities, cache=True):
        super().get_vars(loader, path, entities)
        return {name: os.environ[name]
                for name in declared_names(loader.get_basedir())
                if os.environ.get(name)}
```

`declared_names` reads the left side of each `NAME=faramir://ref` line or the entire bare name. The file contains only names and refs. Values come from the environment.

Give each credential a descriptive name such as `msmtp_password`. If a role already uses that variable name, you don't need a mapping. If the role expects another name or one host needs two values from the same store, add one line per mapping in `host_vars/`:

```yaml
app_sensor_password: "{{ sensor_password_west }}"
```

Two things to know before choosing the plugin:

- `vars_plugins_enabled` in `ansible.cfg` **replaces** the default list. You must include `host_group_vars` or Ansible stops loading `host_vars/`.
- Ansible sees only the store keys you list in `faramir.env`.

If the env file is missing or unreadable, have the plugin raise `AnsibleParserError` with the filename. Returning an empty list would leave every credential undefined, making the broker appear unavailable. A readable file that declares no names is valid.

The plugin omits missing or empty environment variables. The first task to use one fails and names it. Run ad hoc `ansible` commands from the repository root because they look for the file in the working directory.

#### Running it, either way

```bash
faramir run \
    --env ROUTER_PW=faramir://home/router/admin \
    --env API_TOKEN=faramir://api_token -- \
    ansible-playbook site.yml --limit routers
```

Run this check once to verify that Ansible resolves the variable and Faramir replaces its value with a token in the output. The command below uses `router_password` from the lookup file. With the plugin, use `var=ROUTER_PW` and make sure `faramir.env` declares `ROUTER_PW`.

```bash
faramir run --env ROUTER_PW=faramir://home/router/admin -- \
    ansible localhost -m debug -a 'var=router_password'
# -> «SECRET:home/router/admin»
```

| Symptom                                           | Cause                                                                                                                                                            |
| ------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ENC[AES256_GCM,...]`                             | Ansible automatically loads the encrypted file from one of the locations above.                                                                                  |
| An empty string, often followed by a task failure | The broker didn't inject the ref. Check `env_refs` first if a credential appears blank.                                                                          |
| `undefined variable`, with the name               | Either approach can report this. Check for missing injection, a mismatch between the lookup file and `faramir.env`, or a key missing from the plugin's env file. |

### Becoming root on the controller

On a _managed_ host, you configure `become` yourself. In this example, the account Ansible uses to connect has passwordless sudo there. Faramir isn't involved.

On the controller, brokered commands run as `faramir-exec`. By default that account has no sudo access, so you must exclude the controller from plays that need it:

```bash
faramir run --env-file faramir.env -- ansible-playbook msmtp.yml --limit '!controller'
```

To cover every host, run the playbook through the broker for the fleet and separately as root for the controller. To include the controller in the same run, enable brokered sudo with `sudo faramir init --allow-sudo`. Brokered `sudo` then requires human approval for each run with `sudo faramir sudo approve ID`. No password is involved. See [escalation.md](escalation.md) for instructions and [design.md](design.md#allowing-sudo-on-the-controller) for the rationale.

You don't need to change Ansible. By default, `become` passes `-n`, which tells `sudo` to fail if authentication is required. The grant sets `noninteractive_auth` for the executor alone so PAM can request approval under `-n`. There's no interactive prompt, so you don't need `SUDO_ASKPASS` or `-A`. With no become password, you can omit `--ask-become-pass`, a vault and a password variable.

Leave a watcher running as root in a terminal the coding agent cannot type into. The first task that runs sudo sends an approval request there, naming the playbook:

```bash
sudo faramir sudo watch
```

One approval covers the entire playbook run. See [what the approval covers](escalation.md#one-question-per-run-and-what-to-expect) for its limits and which other commands Faramir refuses during that time.
