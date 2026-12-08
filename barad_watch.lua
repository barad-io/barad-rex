-- Optional live sidebar label sync watcher for Barad in Rex.
-- Run with: rex do --all /path/to/barad/rex/barad_watch.lua
--
-- Listens to OSC 7501 `terminal.program_status_changed` events emitted by
-- `barad` and updates the owning Rex window's tab label whenever a session is
-- auto-titled or renamed, with zero API polling.

local function utf8_truncate(s, max_bytes)
  if #s <= max_bytes then
    return s
  end
  local i = max_bytes
  while i > 0 do
    local b = s:byte(i)
    if b < 0x80 or b >= 0xC0 then
      local seq_len = (b >= 0xF0 and 4) or (b >= 0xE0 and 3) or (b >= 0xC0 and 2) or 1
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

local function sanitize(s)
  if type(s) ~= "string" then
    return ""
  end
  local cleaned = s:gsub("[%c]+", " "):gsub("%s+", " "):gsub("^%s+", ""):gsub("%s+$", "")
  return utf8_truncate(cleaned, 128)
end

local function find_window_for_block(session_id, block_id)
  local view = rex.session.view({ session_id = session_id })
  if type(view) ~= "table" or type(view.windows) ~= "table" then
    return nil
  end
  for i = 1, #view.windows do
    local win = view.windows[i]
    local layers = type(win.layers) == "table" and win.layers or {}
    for li = 1, #layers do
      local blocks = type(layers[li].blocks) == "table" and layers[li].blocks or {}
      for bi = 1, #blocks do
        if blocks[bi].block_id == block_id then
          return win
        end
      end
    end
  end
  return nil
end

rex.on("terminal.program_status_changed", function(ctx, ev)
  local rec = type(ev) == "table" and ev.record or nil
  if type(rec) ~= "table" or rec.app ~= "barad" then
    return
  end
  local title = sanitize(rec.title)
  if title == "" or title == "barad" then
    return
  end
  local sid = (ctx and ctx.session_id) or (ev and ev.session_id)
  local bid = (ctx and ctx.block_id) or (ev and ev.block_id)
  if not sid or not bid then
    return
  end
  local win = find_window_for_block(sid, bid)
  if win and win.window_id and win.label ~= title then
    rex.session.set_window_label({
      session_id = sid,
      window_id = win.window_id,
      label = title,
    })
  end
end)
