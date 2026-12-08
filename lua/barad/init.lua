-- Barad plugin for Superlogical Rex (Lua 5.1).
-- Manages persistent Barad cloud sessions natively in Rex's sidebar sections,
-- tab/pane labels, command palette pickers, and on-demand VM shell splits.
--
-- Usage in ~/.config/rex/init.lua:
--   require("barad").setup({})
--
-- Or with Amber (github.com/rawnly/amber):
--   { "barad-io/barad-rex", main = "barad", opts = {} }

local M = {}

local TERMINAL_CREATOR = "com.superlogical.terminal"
local SHELL_FLAVOR = "com.superlogical.terminal.shell"
local DEFAULT_PROJECT_ID = "default"
local MAX_LABEL_BYTES = 128
local MAX_PICK_ITEMS = 2000

local DEFAULT_LEADER = "alt+cmd+b"
local LEADER_MODE = "barad"
local HINT_BLOCK_LABEL = "barad-hints"

local LEADER_ENTRIES = {
  { slot = "switch",  key = "p", title = "Switch Session…",    subtitle = "Pick or open a Barad tab",     hint = "Ctrl+P",    icon = "server",   action = "barad_switch" },
  { slot = "new",     key = "n", title = "New Session…",       subtitle = "Create a cloud workspace",     hint = "/new",      icon = "plus",     action = "barad_new" },
  { slot = "actions", key = ",", title = "Session Settings…",  subtitle = "Rename, move, share, archive", hint = "/settings", icon = "gear",     action = "barad_actions" },
  { slot = "shell",   key = "s", title = "Open VM Shell Split",subtitle = "Attach shell (or Cmd+D)",      hint = "/shell",    icon = "terminal", action = "barad_shell" },
  { slot = "login",   key = "l", title = "Sign In",            subtitle = "Authenticate with Barad",      hint = "/login",    icon = "person",   action = "barad_login" },
  { slot = "sync",    key = "r", title = "Sync Sidebar",       subtitle = "Refresh tab labels & sections",hint = "sync",      icon = "clock",    action = "barad_sync" },
}

local DEFAULT_KEY_SUFFIXES = {
  switch = "p",   -- mirrors Ctrl+P (/sessions) in barad TUI
  new = "n",      -- mirrors /new
  actions = ",",  -- mirrors /settings and Cmd+,
  login = "l",    -- mirrors /login
  sync = "r",     -- refresh sidebar labels & sections
}

local DEFAULT_SPLIT_BINDINGS = {
  { key = "cmd+d", direction = "right" },
  { key = "shift+cmd+right", direction = "right" },
  { key = "shift+cmd+left", direction = "left" },
  { key = "shift+cmd+d", direction = "down" },
  { key = "shift+cmd+down", direction = "down" },
  { key = "shift+cmd+up", direction = "up" },
  { key = "cmd+enter", direction = "auto" },
}

local HARNESSES = {
  { id = "claude", title = "Claude Code", subtitle = "Anthropic Claude harness" },
  { id = "codex", title = "Codex", subtitle = "OpenAI Codex harness" },
  { id = "agy", title = "Antigravity", subtitle = "Google Antigravity harness" },
  { id = "grok", title = "Grok", subtitle = "xAI Grok harness" },
}

-- ---------------------------------------------------------------------------
-- Pure string / formatting helpers
-- ---------------------------------------------------------------------------

local function trim(s)
  if type(s) ~= "string" then
    return ""
  end
  return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

-- Truncate s to at most max_bytes without splitting a UTF-8 codepoint.
local function utf8_truncate(s, max_bytes)
  if #s <= max_bytes then
    return s
  end
  local i = max_bytes
  while i > 0 do
    local b = s:byte(i)
    -- UTF-8 continuation bytes are 10xxxxxx (0x80..0xBF).
    if b < 0x80 or b >= 0xC0 then
      -- If this starts a multi-byte sequence whose length exceeds max_bytes,
      -- step back before it; otherwise keep through the end of this sequence.
      local seq_len = 1
      if b >= 0xF0 then
        seq_len = 4
      elseif b >= 0xE0 then
        seq_len = 3
      elseif b >= 0xC0 then
        seq_len = 2
      end
      if i + seq_len - 1 <= max_bytes then
        return s:sub(1, i + seq_len - 1)
      else
        return s:sub(1, i - 1)
      end
    end
    i = i - 1
  end
  return ""
end

-- Rex rejects labels with control characters or length > 128 characters.
local function sanitize_label(s, fallback)
  local cleaned = trim(tostring(s or ""):gsub("[%c]+", " "):gsub("%s+", " "))
  if cleaned == "" then
    cleaned = trim(tostring(fallback or "Barad"):gsub("[%c]+", " "):gsub("%s+", " "))
  end
  if cleaned == "" then
    cleaned = "Barad"
  end
  return utf8_truncate(cleaned, MAX_LABEL_BYTES)
end

local function is_non_empty(s)
  return type(s) == "string" and trim(s) ~= ""
end

local function project_id_of(session)
  if type(session) == "table" and is_non_empty(session.project_id) then
    return session.project_id
  end
  return DEFAULT_PROJECT_ID
end

local function harness_of(session)
  if type(session) ~= "table" then
    return "agent"
  end
  if is_non_empty(session.agent) then
    return session.agent
  end
  local p = session.provider
  if p == "openai" or p == "codex" then
    return "codex"
  elseif p == "xai" or p == "grok" then
    return "grok"
  elseif p == "antigravity" then
    return "agy"
  elseif is_non_empty(p) then
    return p
  end
  return "agent"
end

local function session_display_name(session)
  if type(session) ~= "table" then
    return "Untitled session"
  end
  if is_non_empty(session.name) then
    return trim(session.name)
  end
  if is_non_empty(session.session_id) then
    return session.session_id
  end
  return "Untitled session"
end

local function auth_required(session)
  return type(session) == "table"
    and (tonumber(session.runtime_version) or 0) >= 2
    and session.agent_authenticated == false
end

-- Derive human standing + one of Rex's 16 valid picker icons:
-- document, folder, branch, terminal, code, server, database, package,
-- globe, link, person, tag, clock, star, gear, plus.
local function session_status(session)
  local ms = session.machine_status or ""
  local active_bg = tonumber(session.active_background_tasks) or 0
  if auth_required(session) then
    return "sign-in required", "person", true
  end
  if ms == "broken" then
    return "error", "gear", false
  end
  if is_non_empty(session.current_turn_id) or session.pending_turn == true or (ms == "hydrated" and active_bg > 0) then
    if ms == "hydrating" then
      return "waking", "code", true
    end
    return "working", "code", true
  end
  if ms == "hydrating" then
    return "waking", "clock", true
  end
  if session.latest_terminal_turn_status == "failed" then
    return "turn failed", "gear", false
  end
  if ms == "hydrated" then
    return "awake", "server", false
  end
  if ms == "archived" or ms == "archiving" or is_non_empty(session.archived_at) then
    return "archived", "package", false
  end
  return "sleeping · $0", "clock", false
end

local function target_section_label(cfg, session, projects_by_id)
  if cfg.section_mode == "single" then
    return sanitize_label(cfg.section_label, "Barad")
  end
  local pid = project_id_of(session)
  if pid == DEFAULT_PROJECT_ID then
    return sanitize_label(cfg.section_label, "Barad")
  end
  local proj = projects_by_id and projects_by_id[pid]
  local pname = (proj and is_non_empty(proj.name)) and trim(proj.name) or pid
  return sanitize_label((cfg.section_prefix or "") .. pname, cfg.section_label)
end

local function window_label_for(cfg, session, projects_by_id)
  local name = session_display_name(session)
  if cfg.section_mode == "single" then
    local pid = project_id_of(session)
    if pid ~= DEFAULT_PROJECT_ID then
      local proj = projects_by_id and projects_by_id[pid]
      local pname = (proj and is_non_empty(proj.name)) and trim(proj.name) or pid
      return sanitize_label(pname .. " / " .. name, session.session_id)
    end
  end
  return sanitize_label(name, session.session_id)
end

local function tui_block_label(session)
  return sanitize_label("barad · " .. harness_of(session) .. " · " .. session.session_id, "barad · " .. session.session_id)
end

local function shell_block_label(session)
  return sanitize_label("barad-shell · " .. session.session_id, "barad-shell")
end

-- Extract { kind = "tui"|"shell", barad_id = "<id>" } from a block label
-- created by this plugin. Works for any session ID format (e.g. `session-<hex>`, `ses_<id>`).
local function parse_block_label(label)
  if type(label) ~= "string" then
    return nil
  end
  local shell_id = label:match("^barad%-shell%s*·%s*([%w_%-%.]+)%s*$")
  if shell_id then
    return { kind = "shell", barad_id = shell_id }
  end
  local tui_id = label:match("^barad%s*·%s*.-%s*·%s*([%w_%-%.]+)%s*$")
  if tui_id then
    return { kind = "tui", barad_id = tui_id }
  end
  local bare_id = label:match("^barad%s*·%s*([%w_%-%.]+)%s*$")
  if bare_id then
    return { kind = "tui", barad_id = bare_id }
  end
  return nil
end

-- ---------------------------------------------------------------------------
-- Barad CLI execution helpers
-- ---------------------------------------------------------------------------

local function is_auth_error(text)
  if type(text) ~= "string" then
    return false
  end
  local low = text:lower()
  return low:find("signed out", 1, true) ~= nil
    or low:find("barad login", 1, true) ~= nil
    or low:find("unauthorized", 1, true) ~= nil
    or low:find("not authenticated", 1, true) ~= nil
end

local function exec_barad(cfg, args)
  local argv = { cfg.bin }
  for i = 1, #args do
    argv[#argv + 1] = args[i]
  end
  local r, err = rex.exec(argv, { timeout = cfg.timeout })
  if r == nil then
    local detail = tostring(err or "unknown error")
    return nil, "spawn", "Could not run `" .. cfg.bin .. "`: " .. detail
      .. ". Install Barad CLI: curl -fsSL https://github.com/barad-io/barad/releases/latest/download/install.sh | sh"
  end
  if r.timed_out then
    return nil, "timeout", "`" .. cfg.bin .. "` timed out after " .. tostring(cfg.timeout) .. "s"
  end
  if not r.ok then
    local msg = trim(r.stderr)
    if msg == "" then
      msg = trim(r.stdout)
    end
    if msg == "" then
      msg = "exit status " .. tostring(r.code)
    end
    if is_auth_error(msg) then
      return nil, "auth", msg
    end
    return nil, "cli", msg
  end
  return r.stdout or "", nil, nil
end

local function exec_barad_json(cfg, args, expect_list)
  local full = {}
  for i = 1, #args do
    full[i] = args[i]
  end
  full[#full + 1] = "--json"
  local out, kind, msg = exec_barad(cfg, full)
  if kind ~= nil then
    return nil, kind, msg
  end
  local trimmed = trim(out)
  if trimmed == "" or trimmed == "null" then
    return expect_list and {} or nil, nil, nil
  end
  local ok, decoded = pcall(rex.json.decode, trimmed)
  if not ok then
    return nil, "json", "Failed to decode JSON from barad: " .. tostring(decoded)
  end
  if decoded == nil and expect_list then
    return {}, nil, nil
  end
  return decoded, nil, nil
end

local function fetch_sessions(cfg, opts)
  local args = { "sessions", "list" }
  if opts and is_non_empty(opts.project) then
    args[#args + 1] = "--project"
    args[#args + 1] = opts.project
  end
  if opts and opts.include_archived then
    args[#args + 1] = "--archived"
  end
  return exec_barad_json(cfg, args, true)
end

local function fetch_projects(cfg)
  local list, kind, msg = exec_barad_json(cfg, { "projects", "list" }, true)
  if kind ~= nil then
    return nil, nil, kind, msg
  end
  local by_id = {
    [DEFAULT_PROJECT_ID] = { project_id = DEFAULT_PROJECT_ID, name = "Default", repositories = {} },
  }
  local has_default = false
  for i = 1, #list do
    local p = list[i]
    if type(p) == "table" and is_non_empty(p.project_id) then
      by_id[p.project_id] = p
      if p.project_id == DEFAULT_PROJECT_ID then
        has_default = true
      end
    end
  end
  if not has_default then
    table.insert(list, 1, by_id[DEFAULT_PROJECT_ID])
  end
  return list, by_id, nil, nil
end

local function find_session(sessions, query)
  if not is_non_empty(query) then
    return nil
  end
  local q = trim(query)
  local q_low = q:lower()
  -- Exact ID match first.
  for i = 1, #sessions do
    if sessions[i].session_id == q then
      return sessions[i]
    end
  end
  -- Exact case-insensitive name match.
  for i = 1, #sessions do
    if is_non_empty(sessions[i].name) and trim(sessions[i].name):lower() == q_low then
      return sessions[i]
    end
  end
  -- Unambiguous substring match on ID or name.
  local matches = {}
  for i = 1, #sessions do
    local s = sessions[i]
    local id_hit = is_non_empty(s.session_id) and s.session_id:lower():find(q_low, 1, true) ~= nil
    local name_hit = is_non_empty(s.name) and s.name:lower():find(q_low, 1, true) ~= nil
    if id_hit or name_hit then
      matches[#matches + 1] = s
    end
  end
  if #matches == 1 then
    return matches[1]
  end
  return nil
end

-- ---------------------------------------------------------------------------
-- Rex workspace inspection & tab/section management
-- ---------------------------------------------------------------------------

-- True only when invoked from an interactive Rex app client (`key`/`palette`),
-- NOT from headless `rex do` (`origin == "api"`) or scripts (`origin == "script"`),
-- which still populate `ctx.client_id` with the CLI connection itself.
local function has_interactive_client(ctx)
  if not (ctx and is_non_empty(ctx.client_id)) then
    return false
  end
  if ctx.origin == "api" or ctx.origin == "script" then
    return false
  end
  return true
end

local function safe_client_queue(ctx, action_name, action_args)
  if not has_interactive_client(ctx) then
    return false
  end
  local ok = pcall(rex.client.queue, action_name, action_args)
  return ok
end

local function make_terminal_block(command, close_on_exit)
  return rex.layout.block({
    flavor = SHELL_FLAVOR,
    options = {
      command = command,
      shell = "none",
      login = false,
      exit = { on_completion = close_on_exit == true },
    },
  })
end

local function first_block_id(resp)
  if type(resp) ~= "table" then
    return nil
  end
  if type(resp.block_ids) == "table" and resp.block_ids[1] then
    return resp.block_ids[1]
  end
  if type(resp.block_id) == "string" then
    return resp.block_id
  end
  return nil
end

local function ensure_attached(session_id)
  if is_non_empty(session_id) then
    rex.call("session.attach", { session_id = session_id })
  end
end

-- Walk every Rex session's live view to build an authoritative, zero-cache map
-- of existing Rex sections, open Barad tabs, and the caller's current window.
local function scan_workspace(ctx)
  local state = {
    rex_sessions = {},
    by_label = {},
    open_by_barad_id = {},
    current_window = nil,
  }

  local list_resp = rex.call("session.list")
  local raw_sessions = (type(list_resp) == "table" and type(list_resp.sessions) == "table")
    and list_resp.sessions
    or {}

  for i = 1, #raw_sessions do
    local rs = raw_sessions[i]
    local sid = rs.session_id or rs.id
    if is_non_empty(sid) then
      ensure_attached(sid)
      local view = rex.session.view({ session_id = sid })
      local slabel = (type(view) == "table" and is_non_empty(view.label) and view.label)
        or (is_non_empty(rs.label) and rs.label)
        or ""
      local windows = (type(view) == "table" and type(view.windows) == "table") and view.windows or {}
      local entry = {
        session_id = sid,
        label = slabel,
        active_window_id = type(view) == "table" and view.active_window_id or nil,
        window_count = #windows,
      }
      state.rex_sessions[#state.rex_sessions + 1] = entry
      if slabel ~= "" then
        local key = trim(slabel):lower()
        if not state.by_label[key] then
          state.by_label[key] = entry
        end
      end

      for wi = 1, #windows do
        local win = windows[wi]
        local wid = win.window_id
        local wlabel = win.label or ""
        local win_blocks = {}
        local contains_ctx_block = false

        local layers = type(win.layers) == "table" and win.layers or {}
        for li = 1, #layers do
          local layer = layers[li]
          local blocks = type(layer.blocks) == "table" and layer.blocks or {}
          for bi = 1, #blocks do
            local blk = blocks[bi]
            win_blocks[#win_blocks + 1] = blk
            if ctx and is_non_empty(ctx.block_id) and blk.block_id == ctx.block_id then
              contains_ctx_block = true
            end
            local parsed = parse_block_label(blk.label)
            if parsed then
              local cur = state.open_by_barad_id[parsed.barad_id]
              if not cur then
                cur = {
                  barad_id = parsed.barad_id,
                  rex_session_id = sid,
                  rex_session_label = slabel,
                  window_id = wid,
                  window_label = wlabel,
                  block_id = blk.block_id,
                  block_label = blk.label or "",
                  kind = parsed.kind,
                  shell_block_id = (parsed.kind == "shell") and blk.block_id or nil,
                }
                state.open_by_barad_id[parsed.barad_id] = cur
              elseif parsed.kind == "tui" and cur.kind ~= "tui" then
                cur.rex_session_id = sid
                cur.rex_session_label = slabel
                cur.window_id = wid
                cur.window_label = wlabel
                cur.block_id = blk.block_id
                cur.block_label = blk.label or ""
                cur.kind = "tui"
              elseif parsed.kind == "shell" and not cur.shell_block_id then
                cur.shell_block_id = blk.block_id
              end
            end
          end
        end

        local is_active_in_ctx = ctx
          and is_non_empty(ctx.session_id)
          and sid == ctx.session_id
          and view
          and view.active_window_id == wid
        if contains_ctx_block or (not state.current_window and is_active_in_ctx) then
          state.current_window = {
            rex_session_id = sid,
            window_id = wid,
            window_label = wlabel,
            focused_block_id = win.focused_block_id or (win_blocks[1] and win_blocks[1].block_id),
            blocks = win_blocks,
          }
        end
      end
    end
  end

  return state
end

-- Recover a Barad session ID from an OSC 7501 `program_status` record ID
-- (strip `/` chunk separators used for >32-byte IDs like `session-/<32hex>`).
local function parse_program_status_id(rec_id)
  if not is_non_empty(rec_id) then
    return nil
  end
  local cleaned = trim(rec_id):gsub("/", "")
  if cleaned == "" or cleaned:lower() == "barad" then
    return nil
  end
  return cleaned
end

-- Identify which Barad session (if any) is running in the caller's current Rex
-- window. Checks block labels first (zero RPCs), then falls back to OSC 7501
-- `program_status` (exact `record.id` first, then `record.title` for barad <= v0.8.30).
local function detect_active_barad_id(ctx, ws, sessions)
  local cw = ws.current_window
  if not cw then
    return nil
  end
  -- 1. Focused block label first.
  if is_non_empty(ctx and ctx.block_id) then
    for i = 1, #cw.blocks do
      local b = cw.blocks[i]
      if b.block_id == ctx.block_id then
        local p = parse_block_label(b.label)
        if p then
          return p.barad_id
        end
      end
    end
  end
  -- 2. Any other block in the same window (e.g., user focused a shell split).
  for i = 1, #cw.blocks do
    local p = parse_block_label(cw.blocks[i].label)
    if p then
      return p.barad_id
    end
  end
  -- 3. Fallback: inspect OSC 7501 program_status on terminal blocks in this window.
  for i = 1, #cw.blocks do
    local b = cw.blocks[i]
    if b.creator_name == nil or b.creator_name == TERMINAL_CREATOR then
      local ps = rex.block.call(TERMINAL_CREATOR, "program_status", {
        session_id = cw.rex_session_id,
        block_id = b.block_id,
      })
      local records = (type(ps) == "table" and type(ps.records) == "table") and ps.records or {}
      for ri = 1, #records do
        local rec = records[ri]
        if type(rec) == "table" and rec.app == "barad" then
          local exact = parse_program_status_id(rec.id)
          if exact then
            local by_id = find_session(sessions, exact)
            if by_id then
              return by_id.session_id
            end
          end
          if is_non_empty(rec.title) then
            local matched = find_session(sessions, rec.title)
            if matched then
              return matched.session_id
            end
          end
        end
      end
    end
  end
  return nil
end

-- Find or create a Rex session with `label` (without windows, used as a
-- transfer_window destination).
local function ensure_rex_session_for_transfer(ws, label)
  local key = trim(label):lower()
  if ws.by_label[key] then
    ensure_attached(ws.by_label[key].session_id)
    return ws.by_label[key].session_id, nil
  end
  local created, err = rex.call("session.create", { label = label })
  if not created or not is_non_empty(created.session_id) then
    return nil, err or "session.create failed"
  end
  ensure_attached(created.session_id)
  local entry = { session_id = created.session_id, label = label, window_count = 0 }
  ws.rex_sessions[#ws.rex_sessions + 1] = entry
  ws.by_label[key] = entry
  return created.session_id, nil
end

local function select_rex_window(ctx, rex_session_id, window_id)
  ensure_attached(rex_session_id)
  rex.session.focus_window({ session_id = rex_session_id, window_id = window_id })
  safe_client_queue(ctx, "session.select", {
    session_id = rex_session_id,
    window_id = window_id,
  })
end

-- Open a Barad session in Rex, or focus/reconcile its existing tab.
local function open_or_focus_session(cfg, ctx, ws, session, projects_by_id)
  local wlabel = window_label_for(cfg, session, projects_by_id)
  local blabel = tui_block_label(session)
  local desired_section = (cfg.section_mode ~= "current")
    and target_section_label(cfg, session, projects_by_id)
    or nil

  local existing = ws.open_by_barad_id[session.session_id]
  if existing and existing.kind == "tui" then
    local rex_sid = existing.rex_session_id
    -- Re-section live tab if the Barad session moved projects.
    if desired_section and trim(existing.rex_session_label):lower() ~= trim(desired_section):lower() then
      local dest_sid = ensure_rex_session_for_transfer(ws, desired_section)
      if dest_sid and dest_sid ~= rex_sid then
        local _, terr = rex.session.transfer_window({
          session_id = rex_sid,
          window_id = existing.window_id,
          to_session_id = dest_sid,
          focus = true,
        })
        if terr == nil then
          rex_sid = dest_sid
          existing.rex_session_id = dest_sid
          existing.rex_session_label = desired_section
        end
      end
    end
    if existing.window_label ~= wlabel then
      rex.session.set_window_label({
        session_id = rex_sid,
        window_id = existing.window_id,
        label = wlabel,
      })
      existing.window_label = wlabel
    end
    if existing.block_label ~= blabel then
      rex.session.set_block_label({
        session_id = rex_sid,
        block_id = existing.block_id,
        label = blabel,
      })
      existing.block_label = blabel
    end
    select_rex_window(ctx, rex_sid, existing.window_id)
    return {
      action = "focused",
      barad_session_id = session.session_id,
      rex_session_id = rex_sid,
      window_id = existing.window_id,
      block_id = existing.block_id,
    }
  end

  local layout = make_terminal_block({ cfg.bin, session.session_id }, cfg.close_on_exit)
  local target_sid = nil
  if cfg.section_mode == "current" and ctx and is_non_empty(ctx.session_id) then
    target_sid = ctx.session_id
  else
    local key = trim(desired_section or cfg.section_label):lower()
    if ws.by_label[key] then
      target_sid = ws.by_label[key].session_id
    end
  end

  local new_wid, new_bid
  if target_sid then
    ensure_attached(target_sid)
    local w, err = rex.session.new_window({
      session_id = target_sid,
      window_label = wlabel,
      layout = layout,
      focus = true,
    })
    if not w then
      error("Failed to open Barad tab: " .. tostring(err), 0)
    end
    new_wid = w.window_id
    new_bid = first_block_id(w)
  else
    local section = desired_section or sanitize_label(cfg.section_label, "Barad")
    local created, err = rex.call("session.create", {
      label = section,
      initial_windows = {
        {
          window_label = wlabel,
          layout = layout,
        },
      },
    })
    if not created or not is_non_empty(created.session_id) then
      error("Failed to create Rex section `" .. section .. "`: " .. tostring(err), 0)
    end
    target_sid = created.session_id
    ensure_attached(target_sid)
    local first_win = type(created.initial_windows) == "table" and created.initial_windows[1] or nil
    new_wid = first_win and first_win.window_id or nil
    new_bid = first_block_id(first_win)
    local entry = { session_id = target_sid, label = section, window_count = 1 }
    ws.rex_sessions[#ws.rex_sessions + 1] = entry
    ws.by_label[trim(section):lower()] = entry
  end

  if new_bid then
    rex.session.set_block_label({
      session_id = target_sid,
      block_id = new_bid,
      label = blabel,
    })
  end
  if new_wid then
    select_rex_window(ctx, target_sid, new_wid)
  end

  ws.open_by_barad_id[session.session_id] = {
    barad_id = session.session_id,
    rex_session_id = target_sid,
    rex_session_label = desired_section or "",
    window_id = new_wid,
    window_label = wlabel,
    block_id = new_bid,
    block_label = blabel,
    kind = "tui",
  }

  return {
    action = "opened",
    barad_session_id = session.session_id,
    rex_session_id = target_sid,
    window_id = new_wid,
    block_id = new_bid,
  }
end

-- Open an interactive utility command (e.g. `barad login`, `barad login-agent`)
-- in a centered floating layer when a window is active, or a new tab otherwise.
local function open_utility_pane(cfg, ctx, ws, title, command, close_on_exit)
  local layout = make_terminal_block(command, close_on_exit)
  local blabel = sanitize_label(title, "barad")
  local cw = ws.current_window
  if cw and is_non_empty(cw.rex_session_id) and is_non_empty(cw.window_id) then
    local layer = rex.session.new_layer({
      session_id = cw.rex_session_id,
      window_id = cw.window_id,
      bounds = { 0.12, 0.12, 0.76, 0.76 },
      layout = layout,
      focus = true,
    })
    if layer then
      local bid = first_block_id(layer)
      if bid then
        rex.session.set_block_label({
          session_id = cw.rex_session_id,
          block_id = bid,
          label = blabel,
        })
      end
      return {
        rex_session_id = cw.rex_session_id,
        window_id = cw.window_id,
        layer_id = layer.layer_id,
        block_id = bid,
      }
    end
  end

  local sid = (ctx and is_non_empty(ctx.session_id)) and ctx.session_id or nil
  if sid then
    local w, err = rex.session.new_window({
      session_id = sid,
      window_label = blabel,
      layout = layout,
      focus = true,
    })
    if not w then
      error("Failed to open window: " .. tostring(err), 0)
    end
    local bid = first_block_id(w)
    if bid then
      rex.session.set_block_label({ session_id = sid, block_id = bid, label = blabel })
    end
    if w.window_id then
      select_rex_window(ctx, sid, w.window_id)
    end
    return { rex_session_id = sid, window_id = w.window_id, block_id = bid }
  end

  local section = sanitize_label(cfg.section_label, "Barad")
  local created, err = rex.call("session.create", {
    label = section,
    initial_windows = { { window_label = blabel, layout = layout } },
  })
  if not created or not is_non_empty(created.session_id) then
    error("Failed to open Barad pane: " .. tostring(err), 0)
  end
  local first_win = type(created.initial_windows) == "table" and created.initial_windows[1] or nil
  local wid = first_win and first_win.window_id or nil
  local bid = first_block_id(first_win)
  ensure_attached(created.session_id)
  if bid then
    rex.session.set_block_label({ session_id = created.session_id, block_id = bid, label = blabel })
  end
  if wid then
    select_rex_window(ctx, created.session_id, wid)
  end
  return { rex_session_id = created.session_id, window_id = wid, block_id = bid }
end

local function open_shell_split_for(cfg, ctx, ws, session, overrides)
  local direction = (overrides and is_non_empty(overrides.direction)) and overrides.direction or cfg.shell_split.direction
  if direction ~= "horizontal" and direction ~= "vertical" then
    direction = "horizontal"
  end
  local side = (overrides and is_non_empty(overrides.side)) and overrides.side or cfg.shell_split.side
  if side ~= "before" and side ~= "after" then
    side = "after"
  end
  local ratio = (overrides and tonumber(overrides.ratio)) or cfg.shell_split.ratio
  if type(ratio) ~= "number" or ratio <= 0 or ratio >= 1 then
    ratio = 0.62
  end

  local blabel = shell_block_label(session)
  local layout = make_terminal_block({ cfg.bin, "shell", session.session_id }, true)

  -- Prefer splitting the Barad session's own Rex tab so agent + VM shell stay paired.
  local existing = ws.open_by_barad_id[session.session_id]
  local anchor_sid, anchor_wid, anchor_bid
  if existing and is_non_empty(existing.block_id) then
    anchor_sid = existing.rex_session_id
    anchor_wid = existing.window_id
    anchor_bid = existing.block_id
  elseif ws.current_window and is_non_empty(ws.current_window.focused_block_id) then
    anchor_sid = ws.current_window.rex_session_id
    anchor_wid = ws.current_window.window_id
    anchor_bid = ws.current_window.focused_block_id
  end

  if anchor_sid and anchor_bid then
    local sp, err = rex.session.new_split({
      session_id = anchor_sid,
      anchor_id = anchor_bid,
      direction = direction,
      side = side,
      ratio = ratio,
      focus = true,
      layout = layout,
    })
    if not sp then
      error("Failed to open shell split: " .. tostring(err), 0)
    end
    local bid = first_block_id(sp)
    if bid then
      rex.session.set_block_label({
        session_id = anchor_sid,
        block_id = bid,
        label = blabel,
      })
    end
    if anchor_wid then
      select_rex_window(ctx, anchor_sid, anchor_wid)
    end
    return {
      action = "split",
      barad_session_id = session.session_id,
      rex_session_id = anchor_sid,
      window_id = anchor_wid,
      block_id = bid,
    }
  end

  -- No anchor block anywhere: open in a dedicated window.
  local pane = open_utility_pane(cfg, ctx, ws, blabel, { cfg.bin, "shell", session.session_id }, true)
  pane.action = "opened"
  pane.barad_session_id = session.session_id
  return pane
end

-- ---------------------------------------------------------------------------
-- Native Rex UI flows (NEVER called inside pcall / xpcall / rex.invoke)
-- ---------------------------------------------------------------------------

local function handle_ui_miss(why, detail)
  if why == "cancelled" or why == "timeout" then
    return { cancelled = true, reason = why }
  end
  local msg = "Rex prompt unavailable (" .. tostring(why) .. ")"
  if is_non_empty(detail) then
    msg = msg .. ": " .. detail
  end
  error(msg, 0)
end

local function prompt_login_flow(cfg, ctx, ws)
  local choice, why, detail = rex.ui.pick({
    title = "Barad: Sign in required",
    placeholder = "Choose an action",
    items = {
      {
        id = "login",
        title = "Sign in to Barad…",
        subtitle = "Runs `barad login` in a floating pane",
        icon = "person",
      },
    },
  })
  if not choice then
    return handle_ui_miss(why, detail)
  end
  local pane = open_utility_pane(cfg, ctx, ws, "Barad Sign In", { cfg.bin, "login" }, false)
  pane.action = "login"
  return pane
end

local function build_session_pick_items(sessions, projects_by_id, open_by_barad_id, include_new)
  local items = {}
  if include_new then
    items[#items + 1] = {
      id = "__new__",
      title = "New Barad session…",
      subtitle = (#sessions == 0)
        and "No sessions yet — create your first cloud workspace"
        or "Create a new cloud workspace in Rex",
      icon = "plus",
    }
  end

  local limit = MAX_PICK_ITEMS - #items
  for i = 1, #sessions do
    if i > limit then
      break
    end
    local s = sessions[i]
    local pid = project_id_of(s)
    local proj = projects_by_id[pid]
    local pname = (proj and is_non_empty(proj.name)) and proj.name or "Default"
    local status_text, icon = session_status(s)
    local is_open = open_by_barad_id[s.session_id] ~= nil
    local detail = is_open and ("● " .. status_text) or status_text

    local parts = { pname, harness_of(s) }
    if is_non_empty(s.model) and s.model:lower() ~= "default" then
      parts[#parts + 1] = s.model
    end

    items[#items + 1] = {
      id = s.session_id,
      title = session_display_name(s),
      subtitle = table.concat(parts, " · "),
      icon = icon,
      detail = detail,
    }
  end
  return items
end

local function pick_session(sessions, projects_by_id, open_by_barad_id, title, include_new)
  local items = build_session_pick_items(sessions, projects_by_id, open_by_barad_id, include_new)
  if #items == 0 then
    return nil, "empty", nil
  end
  return rex.ui.pick({
    title = title,
    placeholder = "Filter sessions by name, project, or agent…",
    items = items,
  })
end

local function new_session_wizard(cfg, ctx, args, ws)
  local projects, projects_by_id, pkind, pmsg = fetch_projects(cfg)
  if pkind == "auth" then
    return prompt_login_flow(cfg, ctx, ws)
  elseif pkind ~= nil then
    error(pmsg, 0)
  end

  -- 1. Project
  local chosen_project = nil
  if is_non_empty(args.project) then
    local q = trim(args.project):lower()
    for i = 1, #projects do
      local p = projects[i]
      if p.project_id:lower() == q or (is_non_empty(p.name) and p.name:lower() == q) then
        chosen_project = p
        break
      end
    end
    if not chosen_project then
      error("Unknown Barad project: " .. args.project, 0)
    end
  elseif #projects == 1 then
    chosen_project = projects[1]
  else
    local proj_items = {}
    for i = 1, #projects do
      local p = projects[i]
      local parts = {}
      if type(p.agent) == "table" and is_non_empty(p.agent.agent) then
        parts[#parts + 1] = p.agent.agent
      end
      if type(p.repositories) == "table" and #p.repositories > 0 then
        parts[#parts + 1] = tostring(#p.repositories) .. ((#p.repositories == 1) and " repo" or " repos")
      end
      proj_items[#proj_items + 1] = {
        id = p.project_id,
        title = is_non_empty(p.name) and p.name or p.project_id,
        subtitle = (#parts > 0) and table.concat(parts, " · ") or "Default workspace settings",
        icon = "folder",
      }
    end
    local pid, why, detail = rex.ui.pick({
      title = "Barad: Project",
      placeholder = "Choose project",
      items = proj_items,
    })
    if not pid then
      return handle_ui_miss(why, detail)
    end
    chosen_project = projects_by_id[pid]
  end

  -- 2. Agent harness
  local chosen_agent = is_non_empty(args.agent) and trim(args.agent) or nil
  if not chosen_agent then
    local agent_items = {}
    if chosen_project and type(chosen_project.agent) == "table" and is_non_empty(chosen_project.agent.agent) then
      local pa = chosen_project.agent
      local sub = pa.agent
      if is_non_empty(pa.model) then
        sub = sub .. " · " .. pa.model
      end
      agent_items[#agent_items + 1] = {
        id = "__project_default__",
        title = "Project default",
        subtitle = sub,
        icon = "star",
      }
    end
    for i = 1, #HARNESSES do
      local h = HARNESSES[i]
      agent_items[#agent_items + 1] = {
        id = h.id,
        title = h.title,
        subtitle = h.subtitle,
        icon = "code",
      }
    end
    local aid, why, detail = rex.ui.pick({
      title = "Barad: Agent",
      placeholder = "Choose coding agent",
      items = agent_items,
    })
    if not aid then
      return handle_ui_miss(why, detail)
    end
    if aid ~= "__project_default__" then
      chosen_agent = aid
    end
  end

  -- 3. Repositories (optional multi-select; gracefully skipped if GitHub isn't connected)
  local chosen_repos = nil
  local use_no_repos = args.no_repos == true
  if type(args.repos) == "table" then
    chosen_repos = args.repos
    if #chosen_repos == 0 then
      use_no_repos = true
    end
  elseif not use_no_repos and not is_non_empty(args.task) and has_interactive_client(ctx) then
    local repos, rkind = exec_barad_json(cfg, { "git", "repos" }, true)
    if rkind == nil and type(repos) == "table" and #repos > 0 then
      local default_repo_set = {}
      local proj_repos = (chosen_project and type(chosen_project.repositories) == "table")
        and chosen_project.repositories
        or {}
      for i = 1, #proj_repos do
        if is_non_empty(proj_repos[i].repository) then
          default_repo_set[proj_repos[i].repository:lower()] = true
        end
      end

      local repo_items = {}
      local cap = math.min(#repos, MAX_PICK_ITEMS)
      for i = 1, cap do
        local r = repos[i]
        if type(r) == "table" and is_non_empty(r.full_name) then
          repo_items[#repo_items + 1] = {
            id = r.full_name,
            title = r.full_name,
            subtitle = is_non_empty(r.default_branch) and ("branch: " .. r.default_branch) or nil,
            icon = "branch",
            selected = default_repo_set[r.full_name:lower()] == true,
          }
        end
      end

      if #repo_items > 0 then
        local picked, why, detail = rex.ui.pick({
          title = "Barad: Repositories (optional)",
          placeholder = "Toggle repos to clone, or confirm with none",
          confirm = "Continue",
          multiple = true,
          items = repo_items,
        })
        if picked == nil then
          return handle_ui_miss(why, detail)
        end
        chosen_repos = picked
        if #chosen_repos == 0 and #proj_repos > 0 then
          use_no_repos = true
        end
      end
    end
  end

  -- 4. Name (optional)
  local chosen_name = args.name
  if chosen_name == nil and has_interactive_client(ctx) then
    local entered, why, detail = rex.ui.input({
      title = "Barad: Session name (optional)",
      placeholder = "Leave blank to auto-name",
      confirm = "Create session",
    })
    if entered == nil then
      return handle_ui_miss(why, detail)
    end
    chosen_name = trim(entered)
  end

  -- 5. Create via CLI
  local cli_args = { "sessions", "new" }
  if chosen_project and is_non_empty(chosen_project.project_id) and chosen_project.project_id ~= DEFAULT_PROJECT_ID then
    cli_args[#cli_args + 1] = "--project"
    cli_args[#cli_args + 1] = chosen_project.project_id
  end
  if is_non_empty(chosen_agent) then
    cli_args[#cli_args + 1] = "--agent"
    cli_args[#cli_args + 1] = chosen_agent
  end
  if is_non_empty(chosen_name) then
    cli_args[#cli_args + 1] = "--name"
    cli_args[#cli_args + 1] = trim(chosen_name)
  end
  if use_no_repos then
    cli_args[#cli_args + 1] = "--no-repos"
  elseif type(chosen_repos) == "table" and #chosen_repos > 0 then
    for i = 1, #chosen_repos do
      cli_args[#cli_args + 1] = "--repo"
      cli_args[#cli_args + 1] = chosen_repos[i]
    end
  end
  if is_non_empty(args.task) then
    cli_args[#cli_args + 1] = trim(args.task)
  end

  local created, ckind, cmsg = exec_barad_json(cfg, cli_args, false)
  if ckind == "auth" then
    return prompt_login_flow(cfg, ctx, ws)
  elseif ckind ~= nil or type(created) ~= "table" or not is_non_empty(created.session_id) then
    error("Failed to create Barad session: " .. tostring(cmsg or "empty response"), 0)
  end

  return open_or_focus_session(cfg, ctx, ws, created, projects_by_id)
end

-- ---------------------------------------------------------------------------
-- Action implementations
-- ---------------------------------------------------------------------------

local function run_switch(cfg, ctx, args)
  local ws = scan_workspace(ctx)
  local sessions, skind, smsg = fetch_sessions(cfg, {
    project = args.project,
    include_archived = args.include_archived == true,
  })
  if skind == "auth" then
    return prompt_login_flow(cfg, ctx, ws)
  elseif skind ~= nil then
    error(smsg, 0)
  end

  local _, projects_by_id, pkind, pmsg = fetch_projects(cfg)
  if pkind ~= nil then
    error(pmsg, 0)
  end

  if is_non_empty(args.session) then
    local target = find_session(sessions, args.session)
    if not target then
      error("No Barad session matched `" .. args.session .. "`", 0)
    end
    return open_or_focus_session(cfg, ctx, ws, target, projects_by_id)
  end

  local picked, why, detail = pick_session(
    sessions,
    projects_by_id,
    ws.open_by_barad_id,
    "Barad: Switch Session",
    true
  )
  if not picked then
    return handle_ui_miss(why, detail)
  end
  if picked == "__new__" then
    return new_session_wizard(cfg, ctx, { project = args.project }, ws)
  end

  local target = find_session(sessions, picked)
  if not target then
    error("Selected session no longer exists: " .. tostring(picked), 0)
  end
  return open_or_focus_session(cfg, ctx, ws, target, projects_by_id)
end

local function resolve_target_session(cfg, ctx, ws, sessions, projects_by_id, explicit_query, prompt_title)
  if is_non_empty(explicit_query) then
    local found = find_session(sessions, explicit_query)
    if not found then
      error("No Barad session matched `" .. explicit_query .. "`", 0)
    end
    return found, nil
  end

  local active_id = detect_active_barad_id(ctx, ws, sessions)
  if active_id then
    local found = find_session(sessions, active_id)
    if found then
      return found, nil
    end
  end

  if #sessions == 0 then
    return nil, { empty = true, message = "No Barad sessions found" }
  end

  local picked, why, detail = pick_session(sessions, projects_by_id, ws.open_by_barad_id, prompt_title, false)
  if not picked then
    return nil, handle_ui_miss(why, detail)
  end
  local found = find_session(sessions, picked)
  if not found then
    error("Selected session no longer exists: " .. tostring(picked), 0)
  end
  return found, nil
end

-- Find the [x, y, w, h] layout rect for block_id within a layer's layout tree.
local function find_block_rect(node, block_id)
  if type(node) ~= "table" then
    return nil
  end
  if node.block_id == block_id and type(node.rect) == "table" then
    return node.rect
  end
  if type(node.split) == "table" then
    return find_block_rect(node.split.before, block_id)
      or find_block_rect(node.split.after, block_id)
  end
  return nil
end

-- Map a Rex pane.split direction ("right"|"left"|"down"|"up"|"auto") to
-- session.new_split { direction, side, ratio }, keeping the Barad pane as the
-- larger side when ratio ~= 0.5.
local function resolve_split_geometry(dir, base_ratio, rect)
  local r = (type(base_ratio) == "number" and base_ratio > 0 and base_ratio < 1) and base_ratio or 0.62
  local d = is_non_empty(dir) and trim(dir):lower() or "right"
  if d == "auto" then
    if type(rect) == "table" and tonumber(rect[3]) and tonumber(rect[4]) and rect[4] > rect[3] then
      d = "down"
    else
      d = "right"
    end
  end
  if d == "left" then
    return "horizontal", "before", 1 - r
  elseif d == "up" then
    return "vertical", "before", 1 - r
  elseif d == "down" then
    return "vertical", "after", r
  end
  return "horizontal", "after", r
end

-- Fast, zero-CLI check for the focused Rex window: returns
-- { window_id, anchor_id, barad_id, barad_title_hint, rect } or nil.
local function inspect_current_window(ctx)
  local sid = ctx and ctx.session_id
  if not is_non_empty(sid) then
    return nil
  end
  local view = rex.session.view({ session_id = sid })
  if type(view) ~= "table" or type(view.windows) ~= "table" then
    return nil
  end
  local target_win = nil
  local target_layer = nil
  for wi = 1, #view.windows do
    local w = view.windows[wi]
    if is_non_empty(ctx.block_id) then
      local layers = type(w.layers) == "table" and w.layers or {}
      for li = 1, #layers do
        local blocks = type(layers[li].blocks) == "table" and layers[li].blocks or {}
        for bi = 1, #blocks do
          if blocks[bi].block_id == ctx.block_id then
            target_win = w
            target_layer = layers[li]
            break
          end
        end
        if target_win then break end
      end
    end
    if target_win then break end
  end
  if not target_win and is_non_empty(view.active_window_id) then
    for wi = 1, #view.windows do
      if view.windows[wi].window_id == view.active_window_id then
        target_win = view.windows[wi]
        target_layer = type(target_win.layers) == "table" and target_win.layers[1] or nil
        break
      end
    end
  end
  if not target_win then
    return nil
  end

  local anchor_id = (is_non_empty(ctx.block_id) and ctx.block_id) or target_win.focused_block_id
  local blocks = {}
  local layers = type(target_win.layers) == "table" and target_win.layers or {}
  for li = 1, #layers do
    local lblks = type(layers[li].blocks) == "table" and layers[li].blocks or {}
    for bi = 1, #lblks do
      blocks[#blocks + 1] = lblks[bi]
      if not anchor_id then
        anchor_id = lblks[bi].block_id
      end
    end
  end

  -- 1. Check focused block label first, then sibling block labels (zero RPCs).
  local barad_id = nil
  if anchor_id then
    for i = 1, #blocks do
      if blocks[i].block_id == anchor_id then
        local p = parse_block_label(blocks[i].label)
        if p then
          barad_id = p.barad_id
          break
        end
      end
    end
  end
  if not barad_id then
    for i = 1, #blocks do
      local p = parse_block_label(blocks[i].label)
      if p then
        barad_id = p.barad_id
        break
      end
    end
  end

  -- 2. Fast local fallback: check OSC 7501 program_status on terminal blocks in
  -- this window (local Rex IPC, zero Barad CLI/network calls when record.id is set).
  local title_hint = nil
  if not barad_id then
    for i = 1, #blocks do
      local b = blocks[i]
      if b.creator_name == nil or b.creator_name == TERMINAL_CREATOR then
        local ps = rex.block.call(TERMINAL_CREATOR, "program_status", {
          session_id = sid,
          block_id = b.block_id,
        })
        local records = (type(ps) == "table" and type(ps.records) == "table") and ps.records or {}
        for ri = 1, #records do
          local rec = records[ri]
          if type(rec) == "table" and rec.app == "barad" then
            local exact = parse_program_status_id(rec.id)
            if exact then
              barad_id = exact
              break
            end
            if is_non_empty(rec.title) then
              title_hint = rec.title
              break
            end
          end
        end
        if barad_id or title_hint then break end
      end
    end
  end

  local rect = (target_layer and anchor_id) and find_block_rect(target_layer.layout, anchor_id) or nil
  return {
    rex_session_id = sid,
    window_id = target_win.window_id,
    anchor_id = anchor_id,
    barad_id = barad_id,
    barad_title_hint = title_hint,
    rect = rect,
  }
end

-- Context-aware pane split: in a Barad-managed window, opens `barad shell <id>`
-- beside the focused pane; in any non-Barad window, delegates immediately to
-- Rex's native `pane.split` with zero Barad CLI overhead.
local function run_split(cfg, ctx, args)
  local req_dir = is_non_empty(args.direction) and trim(args.direction):lower() or "right"
  if req_dir ~= "right" and req_dir ~= "left" and req_dir ~= "down" and req_dir ~= "up" and req_dir ~= "auto" then
    req_dir = "right"
  end

  local info = inspect_current_window(ctx)
  local barad_id = info and info.barad_id or nil

  -- Manually launched `barad` pane (no plugin block label, but OSC 7501 app=="barad")
  if not barad_id and info and is_non_empty(info.barad_title_hint) then
    local sessions, skind = fetch_sessions(cfg, {})
    if skind == nil and type(sessions) == "table" then
      local matched = find_session(sessions, info.barad_title_hint)
      if matched then
        barad_id = matched.session_id
      end
    end
  end

  if barad_id and info and is_non_empty(info.anchor_id) then
    local direction, side, ratio = resolve_split_geometry(req_dir, cfg.shell_split.ratio, info.rect)
    local blabel = sanitize_label("barad-shell · " .. barad_id, "barad-shell")
    local layout = make_terminal_block({ cfg.bin, "shell", barad_id }, true)
    local sp, err = rex.session.new_split({
      session_id = info.rex_session_id,
      anchor_id = info.anchor_id,
      direction = direction,
      side = side,
      ratio = ratio,
      focus = true,
      layout = layout,
    })
    if not sp then
      error("Failed to open Barad shell split: " .. tostring(err), 0)
    end
    local bid = first_block_id(sp)
    if bid then
      rex.session.set_block_label({
        session_id = info.rex_session_id,
        block_id = bid,
        label = blabel,
      })
    end
    return {
      action = "barad_shell_split",
      barad_session_id = barad_id,
      rex_session_id = info.rex_session_id,
      window_id = info.window_id,
      block_id = bid,
      direction = direction,
      side = side,
    }
  end

  -- Non-Barad window: delegate transparently to native Rex pane.split.
  if safe_client_queue(ctx, "pane.split", { direction = req_dir }) then
    return { action = "native_split", direction = req_dir }
  end
  if info and is_non_empty(info.anchor_id) then
    local direction, side, ratio = resolve_split_geometry(req_dir, 0.5, info.rect)
    local sp, err = rex.session.new_split({
      session_id = info.rex_session_id,
      anchor_id = info.anchor_id,
      direction = direction,
      side = side,
      ratio = ratio,
      focus = true,
      layout = rex.layout.block({ flavor = SHELL_FLAVOR }),
    })
    if not sp then
      error("Failed to split pane: " .. tostring(err), 0)
    end
    return {
      action = "native_split",
      rex_session_id = info.rex_session_id,
      window_id = info.window_id,
      block_id = first_block_id(sp),
      direction = direction,
      side = side,
    }
  end
  return { action = "noop" }
end

local function run_shell(cfg, ctx, args)
  local ws = scan_workspace(ctx)
  local sessions, skind, smsg = fetch_sessions(cfg, {})
  if skind == "auth" then
    return prompt_login_flow(cfg, ctx, ws)
  elseif skind ~= nil then
    error(smsg, 0)
  end
  local _, projects_by_id, pkind, pmsg = fetch_projects(cfg)
  if pkind ~= nil then
    error(pmsg, 0)
  end

  local target, early = resolve_target_session(
    cfg, ctx, ws, sessions, projects_by_id, args.session, "Barad: Open VM Shell Split"
  )
  if early then
    return early
  end

  return open_shell_split_for(cfg, ctx, ws, target, args)
end

local function run_actions(cfg, ctx, args)
  local ws = scan_workspace(ctx)
  local sessions, skind, smsg = fetch_sessions(cfg, {})
  if skind == "auth" then
    return prompt_login_flow(cfg, ctx, ws)
  elseif skind ~= nil then
    error(smsg, 0)
  end
  local projects, projects_by_id, pkind, pmsg = fetch_projects(cfg)
  if pkind ~= nil then
    error(pmsg, 0)
  end

  local target, early = resolve_target_session(
    cfg, ctx, ws, sessions, projects_by_id, args.session, "Barad: Choose Session"
  )
  if early then
    return early
  end

  local name = session_display_name(target)
  local menu = {}
  if auth_required(target) then
    menu[#menu + 1] = {
      id = "login_agent",
      title = "Sign in to " .. harness_of(target) .. "…",
      subtitle = "Runs `barad login-agent " .. target.session_id .. "`",
      icon = "person",
      detail = "required",
    }
  end
  menu[#menu + 1] = {
    id = "shell",
    title = "Open VM Shell Split",
    subtitle = "Attach SSH split (closes cleanly to keep $0/idle)",
    icon = "terminal",
  }
  menu[#menu + 1] = {
    id = "rename",
    title = "Rename Session…",
    subtitle = "Updates Barad name and Rex tab label",
    icon = "document",
  }
  if #projects > 1 then
    menu[#menu + 1] = {
      id = "move_project",
      title = "Move to Project…",
      subtitle = "Updates Barad project and moves open Rex tab",
      icon = "folder",
    }
  end
  if is_non_empty(target.current_turn_id) then
    menu[#menu + 1] = {
      id = "stop",
      title = "Stop Current Turn",
      subtitle = "Stop the agent after its current step",
      icon = "gear",
    }
  elseif target.machine_status ~= "hydrated" then
    menu[#menu + 1] = {
      id = "wake",
      title = "Wake Workspace",
      subtitle = "Pre-warm this session's VM",
      icon = "server",
    }
  end
  if not auth_required(target) then
    menu[#menu + 1] = {
      id = "login_agent",
      title = "Sign in to Agent CLI…",
      subtitle = "Runs `barad login-agent " .. target.session_id .. "`",
      icon = "person",
    }
  end
  menu[#menu + 1] = {
    id = "share",
    title = "Open Share Link",
    subtitle = "Publish a read-only link and open in browser",
    icon = "link",
  }
  menu[#menu + 1] = {
    id = "archive",
    title = "Archive Session…",
    subtitle = "Erase workspace VM; keep transcript",
    icon = "package",
  }

  local choice, why, detail = rex.ui.pick({
    title = "Barad: " .. name,
    placeholder = "Choose an action",
    items = menu,
  })
  if not choice then
    return handle_ui_miss(why, detail)
  end

  if choice == "shell" then
    return open_shell_split_for(cfg, ctx, ws, target, {})
  elseif choice == "login_agent" then
    local pane = open_utility_pane(
      cfg,
      ctx,
      ws,
      "Sign in · " .. name,
      { cfg.bin, "login-agent", target.session_id },
      false
    )
    pane.action = "login_agent"
    pane.barad_session_id = target.session_id
    return pane
  elseif choice == "rename" then
    local next_name, rwhy, rdetail = rex.ui.input({
      title = "Rename Barad Session",
      value = name,
      placeholder = "New session name",
      confirm = "Rename",
    })
    if next_name == nil then
      return handle_ui_miss(rwhy, rdetail)
    end
    next_name = trim(next_name)
    if next_name == "" or next_name == name then
      return { unchanged = true, barad_session_id = target.session_id }
    end
    local updated, ekind, emsg = exec_barad_json(
      cfg,
      { "sessions", "edit", target.session_id, "--name", next_name },
      false
    )
    if ekind ~= nil then
      error("Rename failed: " .. tostring(emsg), 0)
    end
    local s_new = type(updated) == "table" and updated or target
    s_new.name = next_name
    local existing = ws.open_by_barad_id[target.session_id]
    if existing then
      local wlabel = window_label_for(cfg, s_new, projects_by_id)
      rex.session.set_window_label({
        session_id = existing.rex_session_id,
        window_id = existing.window_id,
        label = wlabel,
      })
    end
    return { action = "renamed", barad_session_id = target.session_id, name = next_name }
  elseif choice == "move_project" then
    local current_pid = project_id_of(target)
    local pitems = {}
    for i = 1, #projects do
      local p = projects[i]
      pitems[#pitems + 1] = {
        id = p.project_id,
        title = is_non_empty(p.name) and p.name or p.project_id,
        icon = "folder",
        detail = (p.project_id == current_pid) and "current" or nil,
      }
    end
    local next_pid, mwhy, mdetail = rex.ui.pick({
      title = "Move `" .. name .. "` to Project",
      items = pitems,
    })
    if not next_pid then
      return handle_ui_miss(mwhy, mdetail)
    end
    if next_pid == current_pid then
      return { unchanged = true, barad_session_id = target.session_id, project_id = next_pid }
    end
    local updated, ekind, emsg = exec_barad_json(
      cfg,
      { "sessions", "edit", target.session_id, "--project", next_pid },
      false
    )
    if ekind ~= nil then
      error("Move failed: " .. tostring(emsg), 0)
    end
    local s_new = type(updated) == "table" and updated or target
    s_new.project_id = next_pid
    local existing = ws.open_by_barad_id[target.session_id]
    if existing then
      open_or_focus_session(cfg, ctx, ws, s_new, projects_by_id)
    end
    return { action = "moved", barad_session_id = target.session_id, project_id = next_pid }
  elseif choice == "wake" then
    local _, wkind, wmsg = exec_barad(cfg, { "sessions", "wake", target.session_id })
    if wkind ~= nil then
      error("Wake failed: " .. tostring(wmsg), 0)
    end
    return { action = "waking", barad_session_id = target.session_id }
  elseif choice == "stop" then
    local _, stkind, stmsg = exec_barad(cfg, { "sessions", "stop", target.session_id })
    if stkind ~= nil then
      error("Stop failed: " .. tostring(stmsg), 0)
    end
    return { action = "stopping", barad_session_id = target.session_id }
  elseif choice == "share" then
    -- Note: `barad sessions share <id>` prints the share URL as plain text
    -- (`--json` prints the Session object instead of the URL).
    local out, shkind, shmsg = exec_barad(cfg, { "sessions", "share", target.session_id })
    if shkind ~= nil then
      error("Share failed: " .. tostring(shmsg), 0)
    end
    local url = trim(out)
    if url:match("^https?://") then
      safe_client_queue(ctx, "client.url.open", { url = url })
    end
    return { action = "shared", barad_session_id = target.session_id, url = url }
  elseif choice == "archive" then
    local confirm, cwhy, cdetail = rex.ui.pick({
      title = "Archive `" .. name .. "`?",
      placeholder = "Workspace VM will be erased; transcript is kept",
      items = {
        { id = "confirm", title = "Archive session", subtitle = "Erase VM and close Rex tab", icon = "package" },
        { id = "cancel", title = "Cancel", icon = "tag" },
      },
    })
    if not confirm or confirm ~= "confirm" then
      if not confirm then
        return handle_ui_miss(cwhy, cdetail)
      end
      return { cancelled = true, reason = "cancelled" }
    end
    local _, akind, amsg = exec_barad(cfg, { "sessions", "archive", target.session_id, "--yes" })
    if akind ~= nil then
      error("Archive failed: " .. tostring(amsg), 0)
    end
    local existing = ws.open_by_barad_id[target.session_id]
    if existing and is_non_empty(existing.window_id) then
      rex.session.close_window({
        session_id = existing.rex_session_id,
        window_id = existing.window_id,
      })
    end
    return { action = "archived", barad_session_id = target.session_id }
  end

  return nil
end

local function run_sync(cfg, ctx, args)
  local ws = scan_workspace(ctx)
  local sessions, skind, smsg = fetch_sessions(cfg, {})
  if skind == "auth" then
    return prompt_login_flow(cfg, ctx, ws)
  elseif skind ~= nil then
    error(smsg, 0)
  end
  local _, projects_by_id, pkind, pmsg = fetch_projects(cfg)
  if pkind ~= nil then
    error(pmsg, 0)
  end

  local by_id = {}
  for i = 1, #sessions do
    by_id[sessions[i].session_id] = sessions[i]
  end

  local updated, moved, opened = 0, 0, 0
  for barad_id, entry in pairs(ws.open_by_barad_id) do
    local s = by_id[barad_id]
    if s and entry.kind == "tui" then
      local rex_sid = entry.rex_session_id
      local wlabel = window_label_for(cfg, s, projects_by_id)
      local blabel = tui_block_label(s)

      if cfg.section_mode == "project" then
        local desired = target_section_label(cfg, s, projects_by_id)
        if trim(entry.rex_session_label):lower() ~= trim(desired):lower() then
          local dest_sid = ensure_rex_session_for_transfer(ws, desired)
          if dest_sid and dest_sid ~= rex_sid then
            local _, terr = rex.session.transfer_window({
              session_id = rex_sid,
              window_id = entry.window_id,
              to_session_id = dest_sid,
              focus = false,
            })
            if terr == nil then
              rex_sid = dest_sid
              entry.rex_session_id = dest_sid
              entry.rex_session_label = desired
              moved = moved + 1
            end
          end
        end
      end

      if entry.window_label ~= wlabel then
        rex.session.set_window_label({
          session_id = rex_sid,
          window_id = entry.window_id,
          label = wlabel,
        })
        entry.window_label = wlabel
        updated = updated + 1
      end
      if entry.block_label ~= blabel then
        rex.session.set_block_label({
          session_id = rex_sid,
          block_id = entry.block_id,
          label = blabel,
        })
        entry.block_label = blabel
      end
    end
  end

  if args.open_active == true then
    for i = 1, #sessions do
      local s = sessions[i]
      local _, _, is_active = session_status(s)
      if is_active and not ws.open_by_barad_id[s.session_id] then
        open_or_focus_session(cfg, ctx, ws, s, projects_by_id)
        opened = opened + 1
      end
    end
  end

  return { updated = updated, moved = moved, opened = opened }
end

-- ---------------------------------------------------------------------------
-- Leader hint overlay & exclusive one-shot `barad` key mode
-- ---------------------------------------------------------------------------

local function resolve_leader_entries(cfg)
  local kb = type(cfg.keybindings) == "table" and cfg.keybindings or {}
  local entries = {}
  for i = 1, #LEADER_ENTRIES do
    local e = LEADER_ENTRIES[i]
    local ov = kb[e.slot]
    if ov ~= false then
      local key = (type(ov) == "string" and ov ~= "") and ov or e.key
      entries[#entries + 1] = {
        slot = e.slot,
        key = key,
        title = e.title,
        subtitle = e.subtitle,
        hint = e.hint,
        icon = e.icon,
        action = e.action,
      }
    end
  end
  return entries
end

local function utf8_len(s)
  local _, n = s:gsub("[^\128-\191]", "")
  return n
end

-- Build a compact ANSI-styled hint card for the floating leader overlay.
-- Uses standard ANSI attributes (bold / dim / cyan / yellow) so it stays
-- legible on both dark and light Rex themes.
local function render_leader_hints(cfg, entries)
  local esc = "\27"
  local reset = esc .. "[0m"
  local bold = esc .. "[1m"
  local dim = esc .. "[2m"
  local accent = esc .. "[1;36m"
  local key_col = esc .. "[1;33m"
  local hide_cursor = esc .. "[?25l" .. esc .. "[H" .. esc .. "[2J"

  local lines = {}
  lines[#lines + 1] = ""
  lines[#lines + 1] = "  " .. accent .. "BARAD" .. reset .. "  " .. dim .. "(" .. cfg.leader .. ")" .. reset
  lines[#lines + 1] = "  " .. dim .. string.rep("─", 40) .. reset
  for i = 1, #entries do
    local e = entries[i]
    local k = e.key
    local pad_k = string.rep(" ", math.max(1, 4 - utf8_len(k)))
    local title = e.title
    local pad_t = string.rep(" ", math.max(2, 24 - utf8_len(title)))
    lines[#lines + 1] = "  " .. key_col .. k .. reset .. pad_k .. bold .. title .. reset .. pad_t .. dim .. e.hint .. reset
  end
  lines[#lines + 1] = "  " .. dim .. string.rep("─", 40) .. reset
  lines[#lines + 1] = "  " .. dim .. "esc   Cancel   ·   Cmd+D  VM Shell Split" .. reset
  return hide_cursor .. table.concat(lines, "\r\n")
end

-- Close any floating `barad-hints` overlay layer in the caller's session.
local function close_hint_layers(ctx)
  local sid = ctx and ctx.session_id
  if not is_non_empty(sid) then
    return 0
  end
  local view = rex.session.view({ session_id = sid })
  if type(view) ~= "table" or type(view.windows) ~= "table" then
    return 0
  end
  local closed = 0
  for wi = 1, #view.windows do
    local layers = type(view.windows[wi].layers) == "table" and view.windows[wi].layers or {}
    for li = 1, #layers do
      local layer = layers[li]
      if layer.kind == "floating" and is_non_empty(layer.layer_id) then
        local blocks = type(layer.blocks) == "table" and layer.blocks or {}
        local is_hint = false
        for bi = 1, #blocks do
          if blocks[bi].label == HINT_BLOCK_LABEL then
            is_hint = true
            break
          end
        end
        if is_hint then
          local _, err = rex.session.close_layer({
            session_id = sid,
            layer_id = layer.layer_id,
          })
          if err == nil then
            closed = closed + 1
          end
        end
      end
    end
  end
  return closed
end

local function dispatch_leader_target(cfg, ctx, target)
  if target == "switch" then
    return run_switch(cfg, ctx, {})
  elseif target == "new" then
    local ws = scan_workspace(ctx)
    return new_session_wizard(cfg, ctx, {}, ws)
  elseif target == "actions" then
    return run_actions(cfg, ctx, {})
  elseif target == "shell" then
    return run_shell(cfg, ctx, {})
  elseif target == "sync" then
    return run_sync(cfg, ctx, {})
  elseif target == "login" then
    local ws = scan_workspace(ctx)
    local pane = open_utility_pane(cfg, ctx, ws, "Barad Sign In", { cfg.bin, "login" }, false)
    pane.action = "login"
    return pane
  end
  error("Unknown Barad leader target: " .. tostring(target), 0)
end

local function run_leader_palette(cfg, ctx, entries)
  local items = {}
  for i = 1, #entries do
    local e = entries[i]
    items[#items + 1] = {
      id = e.slot,
      title = e.key .. " · " .. e.title,
      subtitle = e.subtitle,
      icon = e.icon,
      detail = e.hint,
    }
  end
  local picked, why, detail = rex.ui.pick({
    title = "Barad (" .. cfg.leader .. ")",
    placeholder = "Choose a Barad command…",
    items = items,
  })
  if not picked then
    return handle_ui_miss(why, detail)
  end
  return dispatch_leader_target(cfg, ctx, picked)
end

local function run_leader(cfg, ctx, args)
  local entries = resolve_leader_entries(cfg)
  local style = (args and is_non_empty(args.style)) and args.style or cfg.leader_style

  if style == "palette" then
    return run_leader_palette(cfg, ctx, entries)
  end

  -- Default ("overlay"): show a compact floating hint card in the active window
  -- and enter the exclusive one-shot `barad` key mode so the next single key
  -- executes immediately without needing Enter.
  close_hint_layers(ctx)
  local info = inspect_current_window(ctx)
  if info and is_non_empty(info.rex_session_id) and is_non_empty(info.window_id) then
    local text = render_leader_hints(cfg, entries)
    local ttl = tostring(cfg.leader_timeout or 30)
    local layout = make_terminal_block(
      { "sh", "-c", 'printf "%s" "$1"; exec sleep ' .. ttl, "_", text },
      true
    )
    local layer, err = rex.session.new_layer({
      session_id = info.rex_session_id,
      window_id = info.window_id,
      bounds = cfg.leader_bounds,
      layout = layout,
      focus = false,
    })
    if layer then
      local bid = first_block_id(layer)
      if bid then
        rex.session.set_block_label({
          session_id = info.rex_session_id,
          block_id = bid,
          label = HINT_BLOCK_LABEL,
        })
      end
      safe_client_queue(ctx, "client.mode.enter", {
        name = LEADER_MODE,
        once = true,
      })
      return {
        action = "leader_overlay",
        rex_session_id = info.rex_session_id,
        window_id = info.window_id,
        layer_id = layer.layer_id,
        block_id = bid,
        mode = LEADER_MODE,
      }
    end
    -- If creating a floating layer failed and a client is connected, fall back
    -- gracefully to the native command palette menu.
    if not has_interactive_client(ctx) then
      error("Failed to open Barad leader overlay: " .. tostring(err), 0)
    end
  end

  return run_leader_palette(cfg, ctx, entries)
end

local function run_leader_dispatch(cfg, ctx, args)
  close_hint_layers(ctx)
  return dispatch_leader_target(cfg, ctx, args and args.target or "")
end

local function run_leader_cancel(cfg, ctx, _args)
  local closed = close_hint_layers(ctx)
  safe_client_queue(ctx, "client.mode.exit")
  return { action = "leader_cancelled", closed_layers = closed }
end

-- ---------------------------------------------------------------------------
-- Public configuration & registration
-- ---------------------------------------------------------------------------

local function build_config(opts)
  opts = type(opts) == "table" and opts or {}
  local split = type(opts.shell_split) == "table" and opts.shell_split or {}
  local mode = opts.section_mode or "project"
  if mode ~= "project" and mode ~= "single" and mode ~= "current" then
    mode = "project"
  end
  local leader_style = opts.leader_style or "overlay"
  if leader_style ~= "overlay" and leader_style ~= "palette" and leader_style ~= "sequence" then
    leader_style = "overlay"
  end
  local bounds = (type(opts.leader_bounds) == "table" and #opts.leader_bounds == 4)
    and opts.leader_bounds
    or { 0.54, 0.62, 0.44, 0.34 }
  local cfg = {
    bin = is_non_empty(opts.bin) and trim(opts.bin) or "barad",
    timeout = (type(opts.timeout) == "number" and opts.timeout > 0) and opts.timeout or 15,
    section_mode = mode,
    section_label = is_non_empty(opts.section_label) and opts.section_label or "Barad",
    section_prefix = (type(opts.section_prefix) == "string") and opts.section_prefix or "Barad · ",
    leader = is_non_empty(opts.leader) and trim(opts.leader) or DEFAULT_LEADER,
    leader_style = leader_style,
    leader_bounds = bounds,
    leader_timeout = (type(opts.leader_timeout) == "number" and opts.leader_timeout > 0) and math.floor(opts.leader_timeout) or 30,
    split_opens_shell = (opts.split_opens_shell == nil) and true or (opts.split_opens_shell == true),
    split_keybindings = opts.split_keybindings,
    shell_split = {
      direction = (split.direction == "vertical") and "vertical" or "horizontal",
      side = (split.side == "before") and "before" or "after",
      ratio = (type(split.ratio) == "number" and split.ratio > 0 and split.ratio < 1) and split.ratio or 0.62,
    },
    close_on_exit = (opts.close_on_exit == nil) and true or (opts.close_on_exit == true),
    resume_trust = (opts.resume_trust == nil) and true or (opts.resume_trust == true),
    keybindings = opts.keybindings,
  }
  return cfg
end

local function is_trustable_bin(bin)
  -- Rex resume rules accept bare command names (no slash) or absolute paths.
  return bin:find("/", 1, true) == nil or bin:sub(1, 1) == "/"
end

function M.setup(opts, _ctx)
  local cfg = build_config(opts)

  rex.action({
    name = "barad_switch",
    title = "Barad: Switch Session…",
    description = "Pick a Barad cloud session and open or focus its Rex tab.",
    category = "Barad",
    keywords = "barad cloud session switch agent claude codex",
    args = {
      session = "string?",
      project = "string?",
      include_archived = "boolean?",
    },
    run = function(ctx, args)
      return run_switch(cfg, ctx, args or {})
    end,
  })

  rex.action({
    name = "barad_new",
    title = "Barad: New Session…",
    description = "Create a new Barad cloud session using native Rex pickers and open it in its project section.",
    category = "Barad",
    keywords = "barad new create cloud workspace agent repo",
    args = {
      project = "string?",
      agent = "string?",
      name = "string?",
      task = "string?",
      repos = "array?",
      no_repos = "boolean?",
    },
    run = function(ctx, args)
      local ws = scan_workspace(ctx)
      return new_session_wizard(cfg, ctx, args or {}, ws)
    end,
  })

  rex.action({
    name = "barad_split",
    title = "Barad: Split Pane (VM Shell in Barad Tabs)",
    description = "Open a Barad VM shell split inside Barad-managed windows, or a normal Rex split elsewhere.",
    category = "Barad",
    keywords = "barad split pane shell vm terminal",
    args = {
      direction = "string?",
    },
    run = function(ctx, args)
      return run_split(cfg, ctx, args or {})
    end,
  })

  rex.action({
    name = "barad_shell",
    title = "Barad: Open Shell Split",
    description = "Open an interactive VM shell split beside a Barad session; closing the split preserves $0/idle.",
    category = "Barad",
    keywords = "barad shell ssh vm terminal split",
    args = {
      session = "string?",
      direction = "string?",
      side = "string?",
      ratio = "number?",
    },
    run = function(ctx, args)
      return run_shell(cfg, ctx, args or {})
    end,
  })

  rex.action({
    name = "barad_actions",
    title = "Barad: Session Settings & Actions…",
    description = "Rename, move across projects, wake, stop, share, sign in, or archive a Barad session.",
    category = "Barad",
    keywords = "barad settings rename move project wake stop share archive login",
    args = {
      session = "string?",
    },
    run = function(ctx, args)
      return run_actions(cfg, ctx, args or {})
    end,
  })

  rex.action({
    name = "barad_sync",
    title = "Barad: Sync Sidebar Labels & Sections",
    description = "Refresh open Barad tab labels and project sections in Rex's sidebar.",
    category = "Barad",
    keywords = "barad sync refresh sidebar tabs sections labels",
    args = {
      open_active = "boolean?",
    },
    run = function(ctx, args)
      return run_sync(cfg, ctx, args or {})
    end,
  })

  rex.action({
    name = "barad_login",
    title = "Barad: Sign In",
    description = "Sign in to Barad via `barad login` in a Rex pane.",
    category = "Barad",
    keywords = "barad login auth sign in onboarding",
    run = function(ctx, _args)
      local ws = scan_workspace(ctx)
      local pane = open_utility_pane(cfg, ctx, ws, "Barad Sign In", { cfg.bin, "login" }, false)
      pane.action = "login"
      return pane
    end,
  })

  rex.action({
    name = "barad_leader",
    title = "Barad: Leader Menu & Hints",
    description = "Show on-screen Barad shortcut hints and dispatch the next key immediately.",
    category = "Barad",
    keywords = "barad leader menu hints overlay shortcuts",
    args = {
      style = "string?",
    },
    run = function(ctx, args)
      return run_leader(cfg, ctx, args or {})
    end,
  })

  rex.action({
    name = "barad_leader_dispatch",
    title = "Barad: Leader Dispatch",
    description = "Dismiss the Barad hint overlay and execute the chosen Barad command.",
    category = "Barad",
    args = {
      target = "string",
    },
    run = function(ctx, args)
      return run_leader_dispatch(cfg, ctx, args or {})
    end,
  })

  rex.action({
    name = "barad_leader_cancel",
    title = "Barad: Dismiss Leader Hints",
    description = "Close the Barad leader hint overlay and exit Barad key mode.",
    category = "Barad",
    run = function(ctx, args)
      return run_leader_cancel(cfg, ctx, args or {})
    end,
  })

  -- Register Program Resume trust rule so `barad <session_id>` tabs survive
  -- rex-server restarts (without matching `barad shell <id>`).
  if cfg.resume_trust and rex.set and rex.match and rex.match.name and is_trustable_bin(cfg.bin) then
    rex.set("resume.trust.barad", {
      command = { cfg.bin, rex.match.name },
      detect = true,
    })
  end

  -- Register leader keybindings aligned with barad CLI unless disabled.
  if cfg.keybindings ~= false then
    if cfg.leader_style == "overlay" then
      if rex.mode then
        rex.mode(LEADER_MODE, { exclusive = true })
      end
      rex.bind(cfg.leader, "barad_leader")
      local entries = resolve_leader_entries(cfg)
      for i = 1, #entries do
        local e = entries[i]
        -- Only single-key suffixes belong inside the modal key table; full
        -- custom chords (containing `+` or `>`) are bound directly instead.
        if e.key:find("[+>]") then
          rex.bind(e.key, e.action)
        else
          rex.bind(LEADER_MODE .. "/" .. e.key, "barad_leader_dispatch", { target = e.slot })
        end
      end
      rex.bind(LEADER_MODE .. "/esc", "barad_leader_cancel")
    elseif cfg.leader_style == "palette" then
      rex.bind(cfg.leader, "barad_leader", { style = "palette" })
    else
      -- "sequence": silent leader>key sequences with no overlay
      local kb = type(cfg.keybindings) == "table" and cfg.keybindings or {}
      local ordered = {
        { "switch", "barad_switch" },
        { "new", "barad_new" },
        { "actions", "barad_actions" },
        { "login", "barad_login" },
        { "sync", "barad_sync" },
        { "shell", "barad_shell" },
      }
      for i = 1, #ordered do
        local slot, action_name = ordered[i][1], ordered[i][2]
        local key = kb[slot]
        if key == nil and DEFAULT_KEY_SUFFIXES[slot] then
          key = cfg.leader .. ">" .. DEFAULT_KEY_SUFFIXES[slot]
        end
        if type(key) == "string" and key ~= "" then
          rex.bind(key, action_name)
        end
      end
    end
  end

  -- Make Rex's standard pane-split shortcuts automatically open `barad shell`
  -- when invoked inside a Barad-managed window (passing through natively elsewhere).
  if cfg.split_opens_shell then
    local splits = type(cfg.split_keybindings) == "table" and cfg.split_keybindings or DEFAULT_SPLIT_BINDINGS
    for i = 1, #splits do
      local sp = splits[i]
      if type(sp) == "table" and is_non_empty(sp.key) then
        rex.bind(sp.key, "barad_split", { direction = sp.direction or "right" })
      end
    end
  end

  return cfg
end

-- Expose pure helpers for unit testing without polluting Rex globals.
M._internal = {
  sanitize_label = sanitize_label,
  parse_block_label = parse_block_label,
  session_status = session_status,
  target_section_label = target_section_label,
  window_label_for = window_label_for,
  build_config = build_config,
}

return M
