# Clavis

[![CI](https://github.com/reznik99/clavisd/actions/workflows/ci.yml/badge.svg)](https://github.com/reznik99/clavisd/actions/workflows/ci.yml)

An HTTPS proxy that injects credentials. Your secrets never reach the caller.

Run coding agents, `gh`, or any script that talks to an API, in a sandbox
without giving it a single real API key or login. Each tool holds a
stub. Clavis sits on the host as an HTTPS proxy, spots the stub
on its way out, asks you, and puts the real secret in the request.

There is nothing in the sandbox to exfiltrate. A supply chain worm like
Shai-Hulud, which harvested npm, GitHub and cloud credentials from developer
machines, finds only stubs: useless anywhere but the proxy, and only for the
hosts you bound them to.

## Why

Coding agents run arbitrary commands, read every file and talk to the network.
Putting them in a VM contains the blast radius, until you hand them your
GitHub token, your cloud sessions and your API keys, so they can do their job.
Now a prompt injection or a bad dependency inside the sandbox has everything. The
same goes for any sandboxed shell: the `gh` or `aws` CLI in it needs a token,
and then the token lives in it.

Clavis separates holding a secret from using it. The sandbox only ever sees a stub
like `clavis_stub_anthropic_6ee0905cb81412df`. It is useless anywhere but on
the proxy, and the proxy only fills it for the hosts you bound it to, after a
prompt on your screen.

## How it works

```mermaid
flowchart LR
    subgraph sandbox["VM or sandbox"]
        tool["gh · claude · codex<br/>Authorization: Bearer clavis_stub_github_…"]
    end
    subgraph host["Host"]
        clavisd["clavisd<br/>check domain → prompt → inject → audit"]
    end
    api["api.github.com"]

    tool -- "HTTPS_PROXY" --> clavisd
    clavisd -- "Bearer ghp_…" --> api
    api -. "✓ 200 OK" .-> clavisd
    tool -- "direct, or a stolen stub" --> api
    api -. "✗ 401 Unauthorized" .-> tool
```

- **Interception.** clavisd is a TLS interception proxy with its own CA. The
  VM or sandbox trusts that CA and sets `HTTPS_PROXY`. Every TLS connection is opened,
  inspected and encrypted again upstream.
- **Stubs.** A stub is found in any header, inside Basic credentials and in the
  query string. It is replaced only when the request is HTTPS and goes to a
  host the secret is bound to. Anywhere else the stub goes out as is.
- **Prompt.** A native dialog shows the secret, method, host and path with
  three answers: Deny, Allow once, Allow for this session. zenity on Linux,
  AppleScript on macOS.
- **OAuth.** `clavisd login` logs in to a Claude subscription, ChatGPT
  subscription, or remote MCP server on the host. It prints client setup
  instructions that use stubs. The proxy refreshes tokens when the service permits it.
  If Clavis locks during a refresh, it asks you to unlock so it can save the new token.

## Works with

- Any tool that sends a token in a header, in Basic credentials or in the
  query string: `gh`, `curl`, package registries, webhooks, your own scripts.
- Claude Code and Codex, through their own login files. Claude Code keeps its
  claude.ai features, Codex keeps its plan.
- Remote MCP servers with dynamic client registration, through Claude Code,
  Codex, or OpenCode. See [Remote MCP login](#remote-mcp-login).
- AWS CLI with an IAM Identity Center profile. See [AWS CLI (beta)](#aws-cli-beta).

## Quick start

Clavis is meant for a sandboxed workstation: tools run in a VM or a container,
the host keeps the secrets. [Sandbox](https://github.com/reznik99/Sandbox) is a
working example, a rootless Podman image that trusts the Clavis CA and routes
its tools through the proxy.

On the host:

```sh
clavisd init                                   # passphrase or FIDO2 security key
clavisd secret import --name github --hosts api.github.com
clavisd ca show > clavis-ca.pem
clavisd serve --listen 127.0.0.1:8177          # Default host:port
```

Importing the same static secret name again replaces its value and allowed hosts. The stub stays the same.

In the sandbox, trust `clavis-ca.pem` and point the proxy at the host:

```sh
export HTTPS_PROXY=http://host.containers.internal:8177    # Lima: host.lima.internal
export GH_TOKEN=clavis_stub_github_…           # the stub that import printed
```

Run `claude`, `codex` or `gh` as usual. The first request brings up a dialog on
the host.

## Secret types

`clavisd secret list` shows the type of each secret.

| Type | Command | What Clavis keeps | Worked with |
| --- | --- | --- | --- |
| `static` | `clavisd secret import` | A value that you paste. It stays the same until you import it again. | GitHub tokens for `gh` and `git` over HTTPS, Buf, OpenRouter |
| `oauth` | `clavisd login --name anthropic`, `openai` or `github` | A login that Clavis makes in the browser and renews on the host. | Claude Code, Codex, `gh` and `git` over HTTPS |
| `oauth` | `clavisd login --name NAME --url URL` | The same, for a remote MCP server. | Linear and Notion in Claude Code, Codex and OpenCode |
| `aws` | `clavisd login --name aws --profile PROFILE` | An IAM Identity Center session. Clavis signs each request. | AWS CLI |

One name holds one type. Delete a secret before you add its name again with another type.

## OAuth login

### Agent login

Run the command for your agent on the host:

```sh
clavisd login --name anthropic    # Claude Code
clavisd login --name openai       # Codex
```

Omit `--name` to choose the provider interactively.
After browser approval, run the printed setup command inside the sandbox.
It writes the agent's login file with stubs in place of real tokens.

The login uses the same public OAuth client as Claude Code or Codex
themselves. If a provider changes its flow, the login breaks until Clavis
catches up.

### AWS CLI (beta)

On the host, log in with a profile from `~/.aws/config` or `AWS_CONFIG_FILE`.
The profile must name an `sso_session`, account ID and role.

```sh
clavisd login --name aws --profile dev
```

Run the printed setup commands in the sandbox with a fresh AWS profile. Set
`HTTPS_PROXY` and point `AWS_CA_BUNDLE` at the CA bundle that includes Clavis.
Then run `aws sts get-caller-identity --profile dev`.

Clavis stores one encrypted row per profile. It renews role credentials on demand.
When SSO expires, repeat the host login. The sandbox keeps the same stub.

The beta signs ordinary regional SigV4 requests for STS, ECR, ECS, Lambda,
CloudWatch Logs, S3 (path style), SSM, Secrets Manager and DynamoDB in the
profile's region, using standard commercial AWS endpoints. Presigned URLs,
SigV4a and signed streaming uploads are unsupported. AWS API responses reach
the sandbox, including ECR passwords and values requested from Secrets Manager.

### Remote MCP login

Run MCP login on the host:

```sh
clavisd login --name linear --url https://mcp.linear.app/mcp
clavisd login --name notion --url https://mcp.notion.com/mcp
```

Clavis discovers OAuth settings and registers a public client named Clavis.
After browser approval, Clavis prints a Claude Code command, Codex TOML, and OpenCode v2 JSON.
Add the configuration for your client inside the sandbox.
Each configuration contains only the stub.
The client must trust the Clavis CA and use the Clavis HTTPS proxy.
No agent needs to log in on the host first.

The same command supports other HTTPS MCP servers with OAuth discovery, PKCE S256, and public dynamic client registration.
Servers that require manual application registration are unsupported by this login flow.
API keys still use `secret import`.
Local MCP servers that use stdio do not use this flow.

Use `--scope "read"` to override the scopes supplied by the server.
Otherwise, Clavis uses the authentication challenge or protected resource metadata.
Clavis refreshes tokens when the server supplies an expiry and refresh token.
If authorization is revoked or an unrefreshable token expires, run login again.
Repeated OAuth login preserves the stub.
If the name already belongs to an imported static secret, choose another name, such as `linear-mcp`.

### Browser callbacks

Agent and MCP logins use the same browser flow.

1. Open the printed URL in a browser on the same host as Clavis.
2. Approve access to the service.
3. Wait for Clavis to show its confirmation page.
4. Return to the terminal for the client setup instructions.

| Login | Callback URL |
| --- | --- |
| Anthropic or remote MCP | `http://localhost:8178/callback` |
| AWS | `http://127.0.0.1:8178/oauth/callback` |
| OpenAI | `http://localhost:1455/auth/callback` |

The callback server listens only on the loopback interface.
Login waits up to five minutes for a callback or pasted response.
The terminal accepts pasted input while the callback server is running.
If the browser cannot reach Clavis, paste the complete callback URL into the existing prompt.
If the callback port is busy, use the same prompt.
No flag or second login attempt is required.

Agent login also accepts a code or `code#state`.
For MCP login, paste the complete callback URL to preserve the state and issuer fields.
Clavis closes the listener and stops the paste prompt when either input completes login.

## Locking

`serve` starts locked and asks nothing until the first connection arrives. If no enrolled key is connected,
Clavis prompts for insertion and waits up to 60 seconds. Choose **Use passphrase** if a passphrase slot exists.
After insertion, Clavis asks for the slot's PIN if required, then touch. Cancel stops the unlock.
Databases with only a passphrase slot prompt directly for that passphrase. These dialogs also appear when `serve` runs from a terminal.

Clavis by default locks 10 hours after each unlock. Time spent asleep counts. On wake, Clavis checks the deadline before using a key.
Set `--lock-after 5m` for a shorter interval or `--lock-after 0` to disable it.
Lock and unlock events show desktop notifications. The touch prompt closes when the key finishes. Cancel stops the unlock.
After locking, the next HTTPS CONNECT prompts to unlock.
Requests on an existing tunnel can receive a locked error until then. “Allow for this session”
grants survive automatic locking and expire when the daemon restarts.

## Start at login

Before starting either service, set its executable path to your binary's absolute path:
`ExecStart` on Linux, or the first `ProgramArguments` entry on macOS.
Run `command -v clavisd` to find an installed binary.
For a local build, use the full path to `dist/darwin/clavisd` or `dist/linux/clavisd`.

- Linux: copy [contrib/clavisd.service](contrib/clavisd.service) to `~/.config/systemd/user/`, then
  `systemctl --user enable --now clavisd`.
- macOS: copy [contrib/com.clavis.clavisd.plist](contrib/com.clavis.clavisd.plist) to
  `~/Library/LaunchAgents/`, then `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.clavis.clavisd.plist`.

## Dialogs

### Unlock the database

**Insert your security key.** If it’s already connected, Clavis skips this prompt.

| macOS | Linux |
| :---: | :---: |
| ![Insert your security key on macOS.](res/macos-fido2-insert.png) | ![Security key insertion on Linux.](res/linux-fido2-insert.png) |

> The **Use passphrase** button appears only if the database has a passphrase slot.

Enter your PIN if prompted, then **touch your security key** to unlock the database.

| macOS | Linux |
| :---: | :---: |
| ![Touch your YubiKey on macOS.](res/macos-fido2-touch.png) | ![Security key touch on Linux.](res/linux-fido2-touch.png) |

> The prompt closes automatically when you touch the key.

**Enter your passphrase** and select **OK**.

| macOS | Linux |
| :---: | :---: |
| ![Passphrase field on macOS.](res/macos-passphrase.png) | ![Passphrase field on Linux.](res/linux-passphrase.png) |

> If a passphrase is your only unlock method, Clavis opens this dialog directly.

### Approve a request

Check the secret, host and request before you approve. You can deny the request, allow it once, or allow that secret until Clavis restarts.

| macOS | Linux |
| :---: | :---: |
| ![The macOS dialog offers Deny, Allow once and Allow for this session.](res/macos-prompt.png) | [![The Linux dialog shows Allow until restart, Allow once and Deny.](res/linux-prompt-preview.png)](res/linux-prompt.png) |

> Example prompts to approve the use of a secret.

## Examples

A request from the sandbox with a stub in it:

```sh
curl -H "Authorization: Bearer $GH_TOKEN" https://api.github.com/user
```

The host asks before the real token goes out. See [Dialogs](#dialogs).

Every answer, and every grant reused later, lands in the audit log:

```
$ clavisd audit list --limit 3
TIME (UTC)           SECRET  DECISION       METHOD  URL
2026-11-28 23:08:02  github  session-grant  GET     https://api.github.com/user
2026-11-28 22:59:50  github  allow-session  GET     https://api.github.com/user
2026-11-28 22:58:31  github  deny           POST    https://api.github.com/user/keys
```

## Commands

```
init            create the database                 [--backend passphrase|fido2]
login           log in to an agent or remote MCP    [--name NAME] [--url URL] [--scope SCOPES]
serve           run the proxy                       [--listen ADDR] [--lock-after DURATION]
secret import   store a secret, print its stub      [--name NAME] [--hosts HOST[,HOST...]]
secret list     show secret metadata
secret delete   remove a secret                     [--name NAME]
slot enroll     add a way to unlock                 [--backend passphrase|fido2] [--generate]
slot list       show the ways to unlock
slot revoke     remove a way to unlock              [--id ID]
audit list      print the newest audit log entries  [--limit N]
audit verify    check the audit log chain
ca show         print the CA certificate
```

Each command accepts only its listed flags.
Run `clavisd --help` to list command groups.
Run `clavisd secret --help` to list the commands in a group.
Run `clavisd secret import --help` for its flags and defaults.

With a terminal attached, Clavis prompts for missing names, hosts, backends, or slot IDs.
Use the arrow keys to select a menu option. Press Enter to confirm.
Other flags use defaults: `--listen` is `127.0.0.1:8177`, `--limit` is `50`, and `--generate` is off.
For login, `--url` selects MCP login and `--scope` requires `--url`.

## Security

**Threat model.** The host is trusted. The caller is not: it runs in a VM or a
container and reaches clavisd over the network. Clavis protects secrets from a
compromised sandbox. It does not protect against a compromised host, and while a
session grant is active the sandbox can make any request to the bound host.

**At rest.** Secrets are encrypted with AES-256-GCM under a database encryption key (DBEK).
The plaintext DBEK exists only in memory; every stored copy is wrapped by a key slot.
Each slot uses one of these methods:

- a passphrase, through Argon2id.
- a FIDO2 security key, through the CTAP2 `hmac-secret` extension and
  libfido2, with a nonresident credential. User presence or user verification,
  your choice at enrollment.

Enroll another security key or a passphrase to keep access if you lose a security key.
Use `slot enroll --generate` to generate a passphrase. The last slot cannot be revoked.

**Audit.** Every decision is appended to a log with an HMAC chain and the secret,
method, URL and outcome. `audit verify` walks the chain and reports the entries
that fail.

**Process.** Core dumps off, debugger attach denied, private file mode, memory
locked where the limit allows. The dialog runs with only selected environment variables
and the accessibility bus off.

**Not exportable.** There is no command that prints a secret. Once imported, a
secret only ever leaves the host inside a request you approved.

## Install

Binaries for Linux and macOS, amd64 and arm64, are on the
[releases page](https://github.com/reznik99/clavisd/releases). Their checksums
are signed with [this PGP key](https://francescogorini.com/keys.txt):

```sh
curl -s https://francescogorini.com/keys.txt | gpg --import
gpg --verify checksums.txt.asc checksums.txt
sha256sum -c checksums.txt --ignore-missing     # macOS: shasum -a 256 -c
```

Or build from source:

```sh
go install github.com/reznik99/clavisd@latest
```

## Build

Linux and macOS, one static binary each. Go 1.27, no cgo.

```sh
make                # lint, test, vulncheck, build: what CI runs
make build          # build into dist/linux and dist/darwin
```

Builds are reproducible: `make release` on a tag yields the published binaries.

Runtime dependencies:

- `zenity` on Linux
- `fido2-tools` (Fedora) or `libfido2` (Homebrew) for FIDO2 security keys

## License

Copyright © 2026 Francesco Gorini. Clavis is free software under the GNU General
Public License, version 3. See [LICENSE](LICENSE).
