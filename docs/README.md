# Faramir documentation

The [project README](../README.md) explains what the broker does, what it protects against, and how to get started.

## Install and operate

- [Installation](installing.md) covers `init` flags, repeat installs, and configuration directory requirements.
- [Configuration](configuration.md) lists the settings, the flags that control them, and the conditions `--check` verifies.
- [Installed layout](layout.md) lists the paths Faramir creates, with their modes and owners.
- [Operations](operating.md) covers install checks, operator commands, and adding an age recipient. See also the [rules a command does not state](operating.md#rules-a-command-does-not-state).
- [Coding agents](coding-agents.md) explains enrolment, rule enforcement, and agent-specific behavior.
- [Integrations](integrations.md) covers linked credentials, SSH, Ansible, and other tool recipes.
- [Escalation](escalation.md) explains when and how an operator approves `sudo` for a brokered command.

## Design and reference

- [Design overview](design.md) explains how Faramir separates accounts and rewrites shell commands.
- [Output handling](design/output-handling/redaction-failures.md) explains what happens when redaction fails and where Faramir enforces that policy.
- [Redaction](redaction.md) documents the matching pipeline and its coverage.
- [Protocol](protocol.md) specifies messages on the broker, keeper and executor sockets.
