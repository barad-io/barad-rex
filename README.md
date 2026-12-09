# barad-rex

Native [Rex](https://www.superlogical.com/rex) Lua 5.1 plugin for [Barad](https://barad.io): section Barad sessions in Rex's sidebar by project, populate your sidebar in one keypress, switch and create sessions through Rex's command palette pickers, automatically open VM shell splits (`barad shell`) whenever you split a Barad tab, and resume open sessions across `rex-server` restarts.

Requires the [`barad` CLI](https://github.com/barad-io/barad) (auto-detected from `~/.local/bin/barad`, `/opt/homebrew/bin/barad`, `/usr/local/bin/barad`, or `PATH`).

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
  -- sync_open_limit = 8,           -- recent sessions populated by Sync Sidebar (keeps $0/idle)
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

## First Run & Default Shortcuts

Press `alt+cmd+b` to enter the exclusive one-shot `barad` key mode — Rex displays its native on-screen hint HUD automatically (press one key, or `Esc` to cancel):

| Key after `alt+cmd+b` | Action | Matches `barad` TUI |
|---|---|---|
| `p` | Switch / open Barad session… (includes one-click `Populate sidebar` on first run) | `Ctrl+P` (`/sessions`) |
| `n` | New Barad session… | `/new` |
| `r` | Sync Sidebar — populates active & recent sessions across Rex project sections and refreshes labels | — |
| `,` | Session settings… (rename, move project, wake, stop, share, sign in to agent, archive) | `/settings` |
| `s` | Open VM shell split (from any tab) | `/shell` |

Sign-in happens automatically if `barad` is signed out (and `Barad: Sign In` is always available from Rex's command palette).

Inside any Barad-managed tab, Rex's native split shortcuts (`cmd+d`, `shift+cmd+d`, `cmd+enter`, `shift+cmd+arrows`) automatically open `barad shell <session_id>` (and fall through to normal local splits in non-Barad tabs). Closing the shell split drops the SSH lease so the VM returns to `$0/idle`.

## Optional Live Title Sync

To keep Rex tab labels synced automatically as Barad auto-titles new sessions via OSC 7501 (zero polling):

```sh
rex do --all /path/to/barad-rex/barad_watch.lua
```

## Test

```sh
lua5.1 tests/barad_test.lua
```
