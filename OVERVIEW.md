# Maple Usage

Maple Usage adds your signed-in Maple account to Paseo's Usage screen and usage CLI.

## How it works

The plugin registers a server-side usage source for Maple. During discovery, it checks for a local `maple-agent` data store (`store-v1` or legacy `auth.json`) and builds a stable account key without reading credentials. When Paseo refreshes usage, the plugin runs `maple-agent usage --json` and maps the returned plan name, quota windows, credit balances, and chat status into a Paseo usage report.

## Setup

- Install `maple-agent` so it is available on `PATH` (or in `~/.cargo/bin`, `/Applications/Maple.app`, or via `MAPLE_AGENT_BIN` in the daemon environment).
- Sign in with `maple-agent login` or through the Maple desktop app.
- Requires Paseo 0.19.2 or later.

## Data, permissions, and limits

- Runs on the daemon machine only; no client UI bundle is registered.
- Checks for local `maple-agent` store paths and reads only `user_id` when a legacy `auth.json` file is present; never puts credentials into Paseo inputs or reports.
- Executes `maple-agent usage --json`, which queries Maple's API using your local `maple-agent` session and returns usage data to the Paseo daemon.
- Usage reports follow Paseo's standard five-minute cache and can be refreshed manually from the Usage screen or CLI.
