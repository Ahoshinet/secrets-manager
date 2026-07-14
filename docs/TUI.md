# Secrets Client TUI

`secrets tui` opens an interactive terminal UI for managing projects and
secrets through the same HTTP API used by the regular CLI commands.

Secret values are masked by default. The selected value is only shown when you
explicitly reveal it.

## Start

Configure the client first:

```toml
# ~/.config/secrets/config.toml
server_url = "https://secrets.example.com"
token = "..."
```

Then run:

```bash
secrets tui
```

Environment variables override the config file:

```bash
SECRETS_SERVER_URL=https://secrets.example.com SECRETS_TOKEN=... secrets tui
```

PowerShell syntax is different:

```powershell
$env:SECRETS_SERVER_URL = "https://secrets.example.com"
$env:SECRETS_TOKEN = "..."
secrets tui
```

`$SECRETS_SERVER_URL = "..."` is only a PowerShell variable and will not be
seen by the client.

## Configuration

Default config path:

```text
~/.config/secrets/config.toml
```

On Windows this normally resolves to:

```text
C:\Users\<you>\.config\secrets\config.toml
```

Use `SECRETS_CONFIG` to point at another config file:

```powershell
$env:SECRETS_CONFIG = "C:\path\to\config.toml"
```

## Controls

| Key | Action |
|---|---|
| `?` / `h` | Show or close help |
| `Esc` / `Enter` | Close help, input, or confirm dialogs where applicable |
| `Tab` | Switch focus between Projects and Secrets |
| `Shift+Tab` | Switch focus backwards |
| `j` / `k` | Move selection down/up |
| Arrow keys | Move selection down/up |
| `p` | Create a project |
| `a` | Add a secret to the selected project |
| `e` | Replace the selected secret value |
| `d` | Delete the selected project or secret, depending on focus |
| `v` | Reveal or hide the selected secret value |
| `r` | Refresh from the server |
| `q` | Quit |
| `Ctrl+C` | Quit |

## Workflows

### Create A Project

1. Focus the Projects pane with `Tab`.
2. Press `p`.
3. Enter the project name.
4. Press `Enter`.

Project names must be 1-64 characters and may only contain:

```text
A-Z a-z 0-9 _ -
```

Examples:

```text
cdn
web-prod
internal_api
```

Invalid examples:

```text
web.prod
web prod
secrets.example.com
non_ascii_name
```

### Add A Secret

1. Select a project.
2. Focus the Secrets pane with `Tab`.
3. Press `a`.
4. Enter the secret name.
5. Press `Enter`.
6. Enter the value.
7. Press `Enter`.

The HTTP API calls this field a secret key, but the TUI labels it as a secret
name to avoid confusion with the secret value itself. Secret names must be
1-128 characters and may only contain:

```text
A-Z a-z 0-9 _ . -
```

Examples:

```text
DATABASE_URL
api.key
service-token
```

### Edit A Secret

1. Select a project.
2. Select the secret name.
3. Press `e`.
4. Enter the replacement value.
5. Press `Enter`.

The server stores the new value as a normal upsert and increments the secret
version.

### Reveal A Secret

1. Select the secret name.
2. Press `v`.

Only the selected value is revealed. Press `v` again, move selection, refresh,
or change project to hide it again.

### Delete A Secret

1. Focus the Secrets pane.
2. Select the secret name.
3. Press `d`.
4. Confirm with `y`.

### Delete A Project

1. Focus the Projects pane.
2. Select the project.
3. Press `d`.
4. Confirm with `y`.

Deleting a project also deletes all secrets in that project.

## Permissions

The TUI uses the token configured for the client.

- Scoped tokens can only see and manage their own project.
- Unscoped/admin tokens can see and manage all projects.
- Token management remains available through `secrets token ...`, not the TUI.

## Troubleshooting

### `configuration error: no server_url configured`

No config file was found and `SECRETS_SERVER_URL` was not set in the process
environment.

PowerShell:

```powershell
$env:SECRETS_SERVER_URL = "https://secrets.example.com"
$env:SECRETS_TOKEN = "..."
secrets tui
```

### `Invalid project name`

Project names cannot contain dots, spaces, slashes, or non-ASCII characters.
Use only:

```text
A-Z a-z 0-9 _ -
```

### `Invalid secret name`

Secret names can contain dots, but cannot contain spaces, slashes, or non-ASCII
characters. Use only:

```text
A-Z a-z 0-9 _ . -
```

### `unauthorized`

The token is missing, invalid, revoked, or expired.

### `forbidden`

The token is scoped to a different project or does not have permission for that
operation.

### `not found`

The selected project or secret no longer exists. Press `r` to refresh.
