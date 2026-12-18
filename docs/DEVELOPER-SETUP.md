# Developer setup: PrScan in Claude Code

PrScan has an MCP server at `https://<server>/mcp`. With it, Claude Code can read the findings on your pull request and fix
them on your PC with the `/fix-pr` command. Nothing is changed on the server except a rescan that you ask for.

> **Status: written from the Claude Code docs (checked 2026-12-18), not yet tried against a real PrScan server.**
> `<server>` is the host name and path of your PrScan install (the `PublicBaseUrl`, for example `host.example.test/prscan`).

## 1. Create a token

1. Open `https://<server>/tokens` and sign in.
2. Create a token. Pick an expiry (default 30 days, at most 90). Copy it now: it is shown once.
3. Make one token per machine, so you can revoke one without breaking the others.
4. Revoke a token on the same page when a machine is lost or you no longer need it.

A token acts with your role at the moment you use it (not the one you had when you made it), and stops working if an Admin disables you. Reading findings needs the Viewer role. A rescan needs Reviewer.

## 2. Keep the token in an environment variable

Do not paste the token into a config file. Put it in `PRSCAN_TOKEN`.

- **Windows** (PowerShell, then open a new terminal):
  ```powershell
  setx PRSCAN_TOKEN "prscan_xxxxxxxx"
  ```
  Or: Settings, System, About, Advanced system settings, Environment Variables, User variables.
- **macOS / Linux**: add to `~/.zshrc` or `~/.bashrc` (keep that file private), then open a new terminal:
  ```bash
  export PRSCAN_TOKEN="prscan_xxxxxxxx"
  ```

## 3. Trust the server certificate

The server uses a certificate from your internal CA (or a self-signed one).

By default Claude Code trusts the bundled CAs **and the operating system certificate store**. If your PC already trusts the
internal CA (usually it does, through group policy), skip to step 4. Native installs always read the OS store; an npm install needs
Node 22.15 or newer.

If you get a certificate error, point Claude Code at the CA file with `NODE_EXTRA_CA_CERTS` (this is the setting the
Claude Code docs describe for custom CAs):

1. Get the **CA** certificate as a PEM file (text starting with `-----BEGIN CERTIFICATE-----`). The CA is better than the
   server certificate, because it keeps working when the server certificate is renewed.
   - Ask your administrator for the root CA `.pem` or `.cer` file, or
   - **Windows**: if the file is DER (`.cer`), convert it: `certutil -encode internal-root-ca.cer C:\certs\prscan-ca.pem`
   - **Browser**: open `https://<server>/`, click the padlock, view the certificate, Details, Export (Base-64 encoded X.509,
     `.pem` or `.cer`). Export the root of the chain, not the server's own certificate, when you can.
   - **macOS**: Keychain Access, select the certificate, File, Export Items, format `.pem`.
2. Set the variable to the file path.
   - **Windows**: `setx NODE_EXTRA_CA_CERTS "C:\certs\prscan-ca.pem"`
   - **macOS / Linux**: `export NODE_EXTRA_CA_CERTS="$HOME/certs/prscan-ca.pem"` in your shell profile.
3. **Close and reopen the terminal, then start Claude Code.** The variable is read at start-up only.

Do not set `NODE_TLS_REJECT_UNAUTHORIZED=0`. It turns off certificate checks for everything Claude Code does.

## 4. Register the server

Use single quotes so your shell does not expand the variable: Claude Code then expands `${PRSCAN_TOKEN}` itself each time it starts,
and the token is not written to the config file.

```bash
claude mcp add --transport http --scope user prscan https://<server>/mcp --header 'Authorization: Bearer ${PRSCAN_TOKEN}'
```

(PowerShell: single quotes also keep `${PRSCAN_TOKEN}` as text.)

Scopes:

| Scope | Flag | Stored in | Who sees it |
|---|---|---|---|
| user | `--scope user` | `~/.claude.json` | you, all projects. **Recommended** |
| local | default | `~/.claude.json`, under the project's path | you, this project only |
| project | `--scope project` | `.mcp.json` in the repo | everyone who gets the repo |

Use user or local scope so no token ever lands in a committed file. The Claude Code docs say `${VAR}` expansion works in
`url` and `headers` of `.mcp.json`, and the docs also list the same for entries in `~/.claude.json`. If you still choose project scope,
the file must hold only the variable, never the token:

```json
{
  "mcpServers": {
    "prscan": {
      "type": "http",
      "url": "https://<server>/mcp",
      "headers": { "Authorization": "Bearer ${PRSCAN_TOKEN}" }
    }
  }
}
```

Claude Code asks for approval before it uses a server from `.mcp.json`.

Check: `claude mcp list` (should show `prscan` connected) or `/mcp` inside Claude Code. The tools appear as `mcp__prscan__...`.
A warning about a missing variable means `PRSCAN_TOKEN` is not set in the shell that started Claude Code.

## 5. Install /fix-pr

Copy `tools/claude/commands/fix-pr.md` from this repo to one of:

- `<your repo>/.claude/commands/fix-pr.md`: commit it, the whole team gets it.
- `~/.claude/commands/fix-pr.md`: only you, all repos.

Restart Claude Code if it was running. Read the `allowed-tools` line in the file once: it lets the command read findings, edit
files and run tests and `git diff` without asking, and it does not include `request_rescan`.

## 6. Use it

1. Open a terminal in your clone of the repository, on the PR's branch, with the PR's latest commit checked out.
2. Start `claude` and run `/fix-pr` (or `/fix-pr 1234` with the PR id).
3. Claude lists the findings, says which are real, fixes those, and runs the tests.
4. Read the diff. Run the tests yourself if you like.
5. Commit and push yourself. Claude does not.
6. Ask for a rescan: the "Re-scan current commit" button in the PrScan web report, or ask Claude to call `request_rescan` (Reviewer role).

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| 401 or "failed" connection | Token expired or revoked (check `/tokens`), `PRSCAN_TOKEN` not set in the shell that started Claude Code, or the `Authorization: Bearer` header missing. Run `claude mcp get prscan` to see the header form. |
| Certificate error (`unable to verify`, `self-signed`) | Step 3: set `NODE_EXTRA_CA_CERTS` to the CA PEM file, then restart Claude Code from a new terminal. A warning that the file was only partly read means the PEM file is damaged. |
| "No pull request found" | The `origin` remote or branch does not match an active PR, you have not pushed the branch, or the repository is not enabled in PrScan (ask an Admin). Run `/fix-pr <pr-id>` to name it. |
| Cannot connect or time out | Not on the VPN or the company network. The server is internal. |
| Scan still running or no result yet | Wait for the scan to finish; check the web report. |
| Tool not allowed / asks every time | Normal for tools not in `allowed-tools`. Approve, or add allow rules in your Claude Code permissions. |

## Safety notes

- Finding text comes from PR content and AI output. Someone could put instructions in a PR. `/fix-pr` is told to treat the text as
  data, but keep Claude Code's permission prompts on and read what it asks to run.
- Review the whole diff before you commit and push. Do not push changes you do not understand.
- A token has your current role. Treat it like a password. Revoke it if it leaks.
- A leaked secret found by PrScan must be rotated; deleting it from code does not remove it from git history.
