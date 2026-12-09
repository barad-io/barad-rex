# barad-rex

Native [Rex](https://www.superlogical.com/rex) Lua 5.1 plugin for [Barad](https://barad.io): open only the Barad sessions you want in Rex's sidebar (grouped by project), launch each tab in single-session embedded mode (`barad --single`) so `barad` keeps its own Rex tab title synced automatically, open VM shell splits (`barad shell`) with `Cmd+D`, and resume open sessions across `rex-server` restarts.

Requires the [`barad` CLI](https://github.com/barad-io/barad) `>= v0.8.32` (auto-detected from `~/.local/bin/barad`, `/opt/homebrew/bin/barad`, `/usr/local/bin/barad`, or `PATH`).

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
  -- leader = "alt+cmd+b",          -- leader key for the Barad key mode
  -- leader_style = "mode",         -- "mode" (Rex native mode HUD) | "palette" | "sequence"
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

## Usage & Default Shortcuts

Press `alt+cmd+b` to enter the exclusive one-shot `barad` key mode — Rex displays its native on-screen hint HUD automatically (press one key, or `Esc` to cancel):

| Key after `alt+cmd+b` | Action | Matches `barad` TUI |
|---|---|---|
| `p` | Switch / open a Barad session tab… | `Ctrl+P` (`/sessions`) |
| `n` | New Barad session… | `/new` |
| `,` | Session settings… (rename, move project, wake, stop, share, sign in to agent, archive) | `/settings` |
| `s` | Open VM shell split (from any tab) | `/shell` |

- Only sessions you open appear in your sidebar; close any tab (`Cmd+W`) to remove it until you reopen it.
- Each tab runs `barad --single <session_id>`, hiding Barad's internal session switcher and automatically updating the Rex tab label whenever the session is renamed or auto-titled.
- Sign-in happens automatically if `barad` is signed out (`Barad: Sign In` is also in Rex's command palette).
- Inside any Barad tab, Rex's native split shortcuts (`cmd+d`, `shift+cmd+d`, `cmd+enter`, `shift+cmd+arrows`) automatically open `barad shell <session_id>` (and fall through to normal local splits elsewhere).

## Test

```sh
lua5.1 tests/barad_test.lua
```
