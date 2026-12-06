# maple-paseo-usage

A [Paseo](https://paseo.sh) plugin that exposes your [Maple](https://trymaple.ai) plan usage and credit balances on Paseo's Usage screen and CLI using `maple-agent usage --json`.

## Features

- Shows Maple plan name, usage windows (with reset countdowns), credit balances, and account email on Paseo's Usage screen and `paseo usage ls`.
- Automatically discovers your signed-in Maple account from the local `maple-agent` store (`store-v1` or legacy `auth.json`) without reading or exposing credentials.
- Associates with Paseo's `maple` provider for default visibility and agent-scoped usage popovers.

## Requirements

- Paseo `>=0.19.2` with plugins enabled
- `maple-agent` installed and signed in (`maple-agent login` or the Maple desktop app)

## Install

```bash
paseo plugin install github:benthecarman/maple-paseo-usage --ref master
```

Update an existing installation:

```bash
paseo plugin update maple-paseo-usage
```

Verify it is running and refresh usage:

```bash
paseo plugin ls maple-paseo-usage
paseo usage ls --refresh
```

## Configuration

The plugin looks for `maple-agent` on `PATH` and falls back to common install locations (`~/.cargo/bin`, `~/.local/bin`, `/opt/homebrew/bin`, `/usr/local/bin`, and `/Applications/Maple.app`). To point at a custom binary, set `MAPLE_AGENT_BIN` in the Paseo daemon environment.

## Development

```bash
npm install
npm run typecheck
paseo plugin install /absolute/path/to/maple-paseo-usage
```

After making edits:

```bash
npm run typecheck
paseo plugin reload maple-paseo-usage
```
