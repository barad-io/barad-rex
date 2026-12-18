# barad-rex

Native [Rex](https://www.superlogical.com/rex) Lua 5.1 plugin for [Barad](https://barad.io) — persistent cloud Linux VMs (4 vCPU, 8 GiB RAM, 160 GiB disk, <5s wake, $0/hr while sleeping) running unmodified Claude Code, Codex, Antigravity, Grok, GitHub Copilot, OpenCode, and Muse Code. New accounts include $10 in early-adopter credits at [barad.io](https://barad.io).

Open Barad sessions on demand in Rex's sidebar (grouped by project), run each tab in embedded single-session mode (`barad --single`) with automatic Rex tab title sync and OSC 7501 status badges, split directly into a VM shell (`barad shell`) with `Cmd+D`, and resume open sessions across `rex-server` restarts.

## Prerequisites

Install the [`barad` CLI](https://github.com/barad-io/barad) (`>= v0.8.35`, auto-detected from `~/.local/bin/barad`, `/opt/homebrew/bin/barad`, `/usr/local/bin/barad`, or `PATH`):

```sh
curl -fsSL https://github.com/barad-io/barad/releases/latest/download/install.sh | sh
```

You can sign in with `barad login` beforehand, or press `alt+cmd+b` in Rex and the plugin will open a floating sign-in pane automatically.

## Install

### With [Amber](https://github.com/rawnly/amber)

```lua
-- ~/.config/rex/init.lua
amber.setup({
  plugins = {
    { "barad-io/barad-rex", main = "barad", opts = {} },
  },
})
```

### Manual

Copy `lua/barad/init.lua` to `~/.config/rex/barad.lua` and load it from `~/.config/rex/init.lua`:

```lua
require("barad").setup({
  -- bin = "~/.local/bin/barad",    -- auto-detected if omitted
  -- key = "alt+cmd+b",             -- opens the consolidated Barad palette
  -- split_opens_shell = true,      -- Cmd+D / Shift+Cmd+D / Cmd+Enter open `barad shell` in Barad tabs
  -- section_mode = "project",      -- "project" | "single" | "current"
  -- section_label = "Barad",
  -- section_prefix = "Barad · ",
  -- resume_trust = true,
})
```

Reload Rex configuration:

```sh
rex config check && rex config reload
```

## Usage

Press **`alt+cmd+b`** to open one consolidated Barad palette:

- **Sessions** at the top (fuzzy-filter by name, project, or agent; pressing `Enter` immediately opens or focuses the tab). When you're already in a Barad tab, the current tab is excluded so `alt+cmd+b` + `Enter` jumps straight to your previous session.
- **New Session…** right below (Project → Agent → opens immediately with project defaults and auto-naming).
- **Commands** right alongside in the same fuzzy picker — inside a Barad tab, **Open VM Shell Split**, **Rename Session…**, **Move to Project…**, **Stop Turn** (when running), **Share Link**, and **Archive Session…** act directly on the current tab.

Other notes:
- Only sessions you open appear in your sidebar; close any tab (`Cmd+W`) to remove it until you reopen it.
- Each tab runs `barad --single <session_id>`, hiding Barad's internal session switcher and automatically keeping the Rex tab title in sync.
- Inside any Barad tab, Rex's native split shortcuts (`cmd+d`, `shift+cmd+d`, `cmd+enter`, `shift+cmd+arrows`) automatically open `barad shell <session_id>` (and fall through to normal local splits elsewhere).

## Test

```sh
lua5.1 tests/barad_test.lua
```

## License

[MIT](LICENSE)
