# entra documentation

- **[auth.md](auth.md)**: how sign-in works, which delegated Microsoft Graph
  permissions each command needs, and how to create and consent to the app
  registration. Start here; manager and full-record lookups need
  `User.Read.All` granted with administrator consent.
- **[command-reference.md](command-reference.md)**: the command surface, the
  permission each command needs, and the global flags.
- **[troubleshooting.md](troubleshooting.md)**: error message to cause to fix.
- **[macos-signing.md](macos-signing.md)**: macOS release app bundle,
  Developer ID signing, notarization and verification builds.
- **[SKILL.md](https://github.com/aberoham/ms-entra-cli/blob/main/SKILL.md)**:
  agent skill contract for Claude Code, Codex and other AI agents (in the
  repository).
- **[CONTRIBUTING.md](https://github.com/aberoham/ms-entra-cli/blob/main/CONTRIBUTING.md)**:
  development workflow, verification commands and write-path safety rules (in
  the repository).
- **[SECURITY.md](https://github.com/aberoham/ms-entra-cli/blob/main/SECURITY.md)**:
  vulnerability reporting and security boundaries (in the repository).

Three things account for most of the confusion, and each has a section of its
own:

1. `Authorization_RequestDenied` usually means a missing scope (or, when the
   sign-in already holds the scope, a missing directory role reported as
   `AccountNotAllowed`), not a missing person.
2. People have two addresses (a sign-in name and an email address), and they
   differ often enough that using the wrong one looks like the account does not
   exist.
3. A person with no manager is a real state and a finding, not an error.
