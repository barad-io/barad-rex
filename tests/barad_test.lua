#!/usr/bin/env lua5.1
-- Strict Lua 5.1 test suite for the Barad Rex plugin and live title watcher.
-- Emulates Superlogical Rex's real runtime constraints:
--   - Forbids os.execute and io.popen
--   - Forbids rex.ui.pick / rex.ui.input inside pcall / xpcall
--   - Enforces Rex's 16 exact allowed picker icon names and 2,000-item cap
--   - Enforces label rules (no control chars, <= 128 bytes)
--   - Enforces load-time restrictions (no live API / rex.on in setup)
--   - Enforces rex.client.queue requires a connected client_id
--   - Enforces lowercase [a-z0-9_] action names and typed args schemas

local script_dir = debug.getinfo(1, "S").source:match("^@(.*/)") or "./"
local rex_root = script_dir .. "../"
package.path = rex_root .. "lua/?.lua;" .. rex_root .. "lua/?/init.lua;" .. package.path

-- ---------------------------------------------------------------------------
-- Minimal RFC 8259 JSON codec (pure Lua 5.1) for faithful rex.json emulation
-- ---------------------------------------------------------------------------

local json = {}

local function json_escape(s)
  return (s:gsub('[\\"\b\f\n\r\t]', {
    ["\\"] = "\\\\",
    ['"'] = '\\"',
    ["\b"] = "\\b",
    ["\f"] = "\\f",
    ["\n"] = "\\n",
    ["\r"] = "\\r",
    ["\t"] = "\\t",
  }):gsub("[%z\1-\31]", function(c)
    return string.format("\\u%04x", c:byte())
  end))
end

local function is_array(t)
  local count = 0
  local max_i = 0
  for k, _ in pairs(t) do
    if type(k) ~= "number" or k < 1 or math.floor(k) ~= k then
      return false
    end
    count = count + 1
    if k > max_i then
      max_i = k
    end
  end
  return count == max_i
end

function json.encode(val)
  local tv = type(val)
  if val == nil then
    return "null"
  elseif tv == "boolean" then
    return val and "true" or "false"
  elseif tv == "number" then
    return tostring(val)
  elseif tv == "string" then
    return '"' .. json_escape(val) .. '"'
  elseif tv == "table" then
    if is_array(val) then
      local out = {}
      for i = 1, #val do
        out[i] = json.encode(val[i])
      end
      return "[" .. table.concat(out, ",") .. "]"
    else
      local out = {}
      for k, v in pairs(val) do
        out[#out + 1] = '"' .. json_escape(tostring(k)) .. '":' .. json.encode(v)
      end
      return "{" .. table.concat(out, ",") .. "}"
    end
  end
  error("cannot JSON-encode " .. tv)
end

function json.decode(str)
  assert(type(str) == "string", "json.decode expects string")
  local pos = 1
  local len = #str

  local function skip_ws()
    while pos <= len do
      local c = str:byte(pos)
      if c == 32 or c == 9 or c == 10 or c == 13 then
        pos = pos + 1
      else
        break
      end
    end
  end

  local parse_value

  local function parse_string()
    pos = pos + 1 -- skip opening quote
    local out = {}
    while pos <= len do
      local ch = str:sub(pos, pos)
      if ch == '"' then
        pos = pos + 1
        return table.concat(out)
      elseif ch == "\\" then
        pos = pos + 1
        local esc = str:sub(pos, pos)
        if esc == '"' or esc == "\\" or esc == "/" then
          out[#out + 1] = esc
        elseif esc == "b" then
          out[#out + 1] = "\b"
        elseif esc == "f" then
          out[#out + 1] = "\f"
        elseif esc == "n" then
          out[#out + 1] = "\n"
        elseif esc == "r" then
          out[#out + 1] = "\r"
        elseif esc == "t" then
          out[#out + 1] = "\t"
        elseif esc == "u" then
          local hex = str:sub(pos + 1, pos + 4)
          local code = tonumber(hex, 16)
          assert(code, "invalid \\u escape")
          pos = pos + 4
          if code < 0x80 then
            out[#out + 1] = string.char(code)
          elseif code < 0x800 then
            out[#out + 1] = string.char(
              0xC0 + math.floor(code / 64),
              0x80 + (code % 64)
            )
          else
            out[#out + 1] = string.char(
              0xE0 + math.floor(code / 4096),
              0x80 + (math.floor(code / 64) % 64),
              0x80 + (code % 64)
            )
          end
        else
          error("invalid escape \\" .. esc)
        end
        pos = pos + 1
      else
        out[#out + 1] = ch
        pos = pos + 1
      end
    end
    error("unterminated string")
  end

  local function parse_number()
    local s, e = str:find("^-?%d+%.?%d*[eE]?[+-]?%d*", pos)
    assert(s, "invalid number at " .. pos)
    pos = e + 1
    return tonumber(str:sub(s, e))
  end

  local function parse_array()
    pos = pos + 1
    local arr = {}
    skip_ws()
    if str:sub(pos, pos) == "]" then
      pos = pos + 1
      return arr
    end
    while true do
      skip_ws()
      arr[#arr + 1] = parse_value()
      skip_ws()
      local ch = str:sub(pos, pos)
      if ch == "]" then
        pos = pos + 1
        return arr
      elseif ch == "," then
        pos = pos + 1
      else
        error("expected ',' or ']' at " .. pos)
      end
    end
  end

  local function parse_object()
    pos = pos + 1
    local obj = {}
    skip_ws()
    if str:sub(pos, pos) == "}" then
      pos = pos + 1
      return obj
    end
    while true do
      skip_ws()
      assert(str:sub(pos, pos) == '"', "expected string key at " .. pos)
      local k = parse_string()
      skip_ws()
      assert(str:sub(pos, pos) == ":", "expected ':' at " .. pos)
      pos = pos + 1
      skip_ws()
      obj[k] = parse_value()
      skip_ws()
      local ch = str:sub(pos, pos)
      if ch == "}" then
        pos = pos + 1
        return obj
      elseif ch == "," then
        pos = pos + 1
      else
        error("expected ',' or '}' at " .. pos)
      end
    end
  end

  parse_value = function()
    skip_ws()
    local ch = str:sub(pos, pos)
    if ch == '"' then
      return parse_string()
    elseif ch == "{" then
      return parse_object()
    elseif ch == "[" then
      return parse_array()
    elseif str:sub(pos, pos + 3) == "true" then
      pos = pos + 4
      return true
    elseif str:sub(pos, pos + 4) == "false" then
      pos = pos + 5
      return false
    elseif str:sub(pos, pos + 3) == "null" then
      pos = pos + 4
      return nil
    else
      return parse_number()
    end
  end

  local val = parse_value()
  skip_ws()
  assert(pos > len, "trailing JSON content at " .. pos)
  return val
end

-- ---------------------------------------------------------------------------
-- Strict Rex Runtime Emulator
-- ---------------------------------------------------------------------------

local ALLOWED_ICONS = {
  document = true, folder = true, branch = true, terminal = true,
  code = true, server = true, database = true, package = true,
  globe = true, link = true, person = true, tag = true,
  clock = true, star = true, gear = true, plus = true,
}

local ALLOWED_ARG_TYPES = {
  string = true, number = true, integer = true, boolean = true,
  object = true, array = true, any = true,
}

local real_pcall = pcall
local real_xpcall = xpcall
local pcall_depth = 0

local function install_strict_pcall()
  _G.pcall = function(fn, ...)
    pcall_depth = pcall_depth + 1
    local results = { real_pcall(fn, ...) }
    pcall_depth = pcall_depth - 1
    return unpack(results)
  end
  _G.xpcall = function(fn, errh)
    pcall_depth = pcall_depth + 1
    local results = { real_xpcall(fn, errh) }
    pcall_depth = pcall_depth - 1
    return unpack(results)
  end
end

local function uninstall_strict_pcall()
  _G.pcall = real_pcall
  _G.xpcall = real_xpcall
  pcall_depth = 0
end

local function validate_label(label, what)
  if label == nil then
    return
  end
  assert(type(label) == "string", what .. " must be string")
  assert(#label <= 128, what .. " exceeds 128 bytes: " .. tostring(#label))
  assert(label:find("[%c]") == nil, what .. " contains control character")
end

local function new_rex_env(opts)
  opts = opts or {}
  local env = {
    phase = "load", -- "load" | "action" | "script"
    actions = {},
    bindings = {},
    modes = {},
    settings = {},
    sessions = {},
    session_order = {},
    attached_sessions = {},
    client_queue = {},
    exec_log = {},
    ui_log = {},
    ui_responses = opts.ui_responses or {},
    ui_idx = 0,
    exec_handler = opts.exec_handler,
    program_status_by_block = opts.program_status_by_block or {},
    event_handlers = {},
    next_id = 0,
    active_ctx = nil,
  }

  local function gen_id(prefix)
    env.next_id = env.next_id + 1
    return prefix .. ":" .. string.format("%08x", env.next_id)
  end

  local function find_window(sess, wid)
    for i = 1, #sess.windows do
      if sess.windows[i].window_id == wid then
        return sess.windows[i], i
      end
    end
    return nil, nil
  end

  local function find_block(sess, bid)
    for wi = 1, #sess.windows do
      local w = sess.windows[wi]
      for li = 1, #w.layers do
        local l = w.layers[li]
        for bi = 1, #l.blocks do
          if l.blocks[bi].block_id == bid then
            return l.blocks[bi], l, w
          end
        end
      end
    end
    return nil, nil, nil
  end

  local function instantiate_layout(node, out_blocks, out_ids)
    assert(type(node) == "table", "layout must be table")
    if node.block then
      local b = node.block
      assert(type(b.flavor) == "string" and b.flavor ~= "", "layout block flavor required")
      validate_label(b.label, "layout block label")
      local bid = gen_id("block")
      local blk = {
        block_id = bid,
        label = b.label or "shell",
        creator_name = "com.superlogical.terminal",
        flavor = b.flavor,
        options = b.options or {},
      }
      out_blocks[#out_blocks + 1] = blk
      out_ids[#out_ids + 1] = bid
    elseif node.split then
      instantiate_layout(node.split.before, out_blocks, out_ids)
      instantiate_layout(node.split.after, out_blocks, out_ids)
    else
      error("malformed layout node")
    end
  end

  function env.seed_session(label, windows)
    local sid = gen_id("session")
    local s = {
      session_id = sid,
      label = label or "",
      revision = 1,
      active_window_id = nil,
      windows = {},
    }
    for _, wspec in ipairs(windows or {}) do
      local wid = gen_id("window")
      local blocks = {}
      for _, bspec in ipairs(wspec.blocks or {}) do
        local bid = gen_id("block")
        blocks[#blocks + 1] = {
          block_id = bid,
          label = bspec.label or "shell",
          creator_name = bspec.creator_name or "com.superlogical.terminal",
          flavor = bspec.flavor or "com.superlogical.terminal.shell",
          options = bspec.options or {},
        }
      end
      s.windows[#s.windows + 1] = {
        window_id = wid,
        label = wspec.label or ("Window " .. wid),
        focused_block_id = blocks[1] and blocks[1].block_id or nil,
        layers = {
          {
            layer_id = gen_id("layer"),
            kind = "tiled",
            state = "normal",
            bounds = { 0, 0, 1, 1 },
            layout = wspec.layout or (blocks[1] and { block_id = blocks[1].block_id, rect = wspec.rect or { 0, 0, 1, 1 } } or nil),
            blocks = blocks,
          },
        },
      }
      if not s.active_window_id then
        s.active_window_id = wid
      end
    end
    env.sessions[sid] = s
    env.session_order[#env.session_order + 1] = sid
    return s
  end

  local rex = {}

  rex.json = { encode = json.encode, decode = json.decode }

  local function make_matcher(kind)
    local m = { _rex_matcher = kind }
    setmetatable(m, {
      __call = function(_, mopts)
        return { _rex_matcher = kind, opts = mopts }
      end,
    })
    return m
  end

  rex.match = {
    uuid = make_matcher("uuid"),
    id = make_matcher("id"),
    name = make_matcher("name"),
    any = make_matcher("any"),
    under = function(dir) return { _rex_matcher = "under", dir = dir } end,
  }

  rex.layout = {
    block = function(spec)
      assert(type(spec) == "table" and type(spec.flavor) == "string", "rex.layout.block requires flavor")
      return { block = { flavor = spec.flavor, options = spec.options, label = spec.label } }
    end,
    horizontal = function(ratio, a, b)
      return { split = { direction = "horizontal", ratio = ratio, before = a, after = b } }
    end,
    vertical = function(ratio, a, b)
      return { split = { direction = "vertical", ratio = ratio, before = a, after = b } }
    end,
  }

  function rex.action(def)
    assert(env.phase == "load", "rex.action only allowed at load time")
    assert(type(def) == "table", "rex.action expects table")
    assert(type(def.name) == "string" and def.name:match("^[a-z0-9_]+$"),
      "invalid action name (must be lowercase [a-z0-9_], no dots): " .. tostring(def.name))
    assert(type(def.title) == "string" and def.title ~= "", "action title required")
    assert(type(def.run) == "function", "action run required")
    if def.args ~= nil then
      assert(type(def.args) == "table", "action args must be table")
      for k, v in pairs(def.args) do
        assert(type(k) == "string" and type(v) == "string", "arg spec must map string->string")
        local base = v:gsub("%?$", "")
        assert(ALLOWED_ARG_TYPES[base], "unknown arg type: " .. tostring(v))
      end
    end
    env.actions[def.name] = def
  end

  function rex.bind(key, target, args)
    assert(env.phase == "load", "rex.bind only allowed at load time")
    assert(type(key) == "string" and key ~= "", "rex.bind key required")
    assert(type(target) == "string" or type(target) == "function", "rex.bind target invalid")
    env.bindings[#env.bindings + 1] = { key = key, target = target, args = args }
  end

  function rex.mode(name, mopts)
    assert(env.phase == "load", "rex.mode only allowed at load time")
    assert(type(name) == "string" and name:match("^[a-z0-9_-]+$"), "invalid mode name: " .. tostring(name))
    env.modes[name] = mopts or {}
  end

  function rex.set(key, val)
    assert(env.phase == "load", "rex.set only allowed at load time")
    assert(type(key) == "string" and key ~= "", "rex.set key required")
    env.settings[key] = val
  end

  function rex.on(event_name, fn)
    assert(env.phase == "script", "rex.on is only allowed in scripts (not init.lua config!)")
    env.event_handlers[event_name] = env.event_handlers[event_name] or {}
    table.insert(env.event_handlers[event_name], fn)
  end

  function rex.call(method, args)
    assert(env.phase ~= "load", "rex.call forbidden at config load time")
    args = args or {}
    if method == "session.list" then
      local out = {}
      for _, sid in ipairs(env.session_order) do
        local s = env.sessions[sid]
        if s then
          out[#out + 1] = { session_id = s.session_id, label = s.label }
        end
      end
      return { sessions = out }
    elseif method == "session.attach" then
      local sid = args.session_id
      if not sid or not env.sessions[sid] then
        return nil, "session_not_found"
      end
      env.attached_sessions[sid] = true
      return { view = env.sessions[sid] }
    elseif method == "session.transfer_window" then
      local src = env.sessions[args.session_id]
      if not src then return nil, "session_not_found" end
      local dst = env.sessions[args.to_session_id]
      if not dst then return nil, "session_not_found" end
      if src.session_id == dst.session_id then return nil, "bad_request" end
      local win, idx = find_window(src, args.window_id)
      if not win then return nil, "not_found" end
      table.remove(src.windows, idx)
      if src.active_window_id == win.window_id then
        src.active_window_id = src.windows[1] and src.windows[1].window_id or nil
      end
      dst.windows[#dst.windows + 1] = win
      if args.focus or not dst.active_window_id then
        dst.active_window_id = win.window_id
      end
      src.revision = src.revision + 1
      dst.revision = dst.revision + 1
      return { revision = src.revision, to_revision = dst.revision }
    elseif method == "session.create" then
      validate_label(args.label, "session.create label")
      local sid = gen_id("session")
      local s = {
        session_id = sid,
        label = args.label or ("session-" .. sid),
        revision = 0,
        active_window_id = nil,
        windows = {},
      }
      local created_wins = {}
      for _, iw in ipairs(args.initial_windows or {}) do
        validate_label(iw.window_label, "initial_windows window_label")
        local wid = gen_id("window")
        local blks, bids = {}, {}
        instantiate_layout(iw.layout, blks, bids)
        s.windows[#s.windows + 1] = {
          window_id = wid,
          label = iw.window_label or ("Window " .. wid),
          focused_block_id = bids[1],
          layers = {
            { layer_id = gen_id("layer"), kind = "tiled", state = "normal", bounds = { 0, 0, 1, 1 }, blocks = blks },
          },
        }
        if not s.active_window_id then
          s.active_window_id = wid
        end
        created_wins[#created_wins + 1] = { window_id = wid, block_ids = bids }
      end
      env.sessions[sid] = s
      env.session_order[#env.session_order + 1] = sid
      return { session_id = sid, initial_windows = created_wins }
    end
    return nil, "unknown method: " .. tostring(method)
  end

  local function resolve_sid(args)
    local sid = (args and args.session_id) or (env.active_ctx and env.active_ctx.session_id)
    if not sid or not env.sessions[sid] then
      return nil, "session_not_found"
    end
    -- Mirror real Rex 1.0.1: acting on a session other than ctx.session_id
    -- requires session.attach first!
    if env.phase == "action" and (not env.active_ctx or env.active_ctx.session_id ~= sid) and not env.attached_sessions[sid] then
      return nil, "stream is not attached to session " .. sid
    end
    return env.sessions[sid], nil
  end

  rex.session = {
    view = function(args)
      assert(env.phase ~= "load", "rex.session.view forbidden at load time")
      local s, err = resolve_sid(args)
      if not s then return nil, err end
      return s
    end,
    new_window = function(args)
      assert(env.phase ~= "load", "rex.session.new_window forbidden at load time")
      local s, err = resolve_sid(args)
      if not s then return nil, err end
      validate_label(args.window_label, "window_label")
      local wid = gen_id("window")
      local blks, bids = {}, {}
      instantiate_layout(args.layout, blks, bids)
      s.windows[#s.windows + 1] = {
        window_id = wid,
        label = args.window_label or ("Window " .. wid),
        focused_block_id = bids[1],
        layers = {
          { layer_id = gen_id("layer"), kind = "tiled", state = "normal", bounds = { 0, 0, 1, 1 }, blocks = blks },
        },
      }
      if args.focus ~= false or not s.active_window_id then
        s.active_window_id = wid
      end
      s.revision = s.revision + 1
      return { window_id = wid, block_ids = bids, revision = s.revision }
    end,
    new_split = function(args)
      assert(env.phase ~= "load", "rex.session.new_split forbidden at load time")
      local s, err = resolve_sid(args)
      if not s then return nil, err end
      assert(args.direction == "horizontal" or args.direction == "vertical", "bad direction")
      assert(args.side == "before" or args.side == "after", "bad side")
      if args.ratio ~= nil then
        assert(type(args.ratio) == "number" and args.ratio > 0 and args.ratio < 1, "bad ratio")
      end
      assert(not (args.anchor_id and args.window_id), "cannot send both anchor_id and window_id")
      local _, layer, win = find_block(s, args.anchor_id)
      if not layer then return nil, "not_found" end
      env.last_split_args = args
      local blks, bids = {}, {}
      instantiate_layout(args.layout, blks, bids)
      for _, b in ipairs(blks) do
        layer.blocks[#layer.blocks + 1] = b
      end
      if args.focus then
        s.active_window_id = win.window_id
        win.focused_block_id = bids[1]
      end
      s.revision = s.revision + 1
      return { block_ids = bids, revision = s.revision }
    end,
    new_layer = function(args)
      assert(env.phase ~= "load", "rex.session.new_layer forbidden at load time")
      local s, err = resolve_sid(args)
      if not s then return nil, err end
      local wid = args.window_id or s.active_window_id
      local win = find_window(s, wid)
      if not win then return nil, "not_found" end
      assert(type(args.bounds) == "table" and #args.bounds == 4, "bounds must be [x,y,w,h]")
      local lid = gen_id("layer")
      local blks, bids = {}, {}
      instantiate_layout(args.layout, blks, bids)
      win.layers[#win.layers + 1] = {
        layer_id = lid,
        kind = "floating",
        state = "normal",
        bounds = args.bounds,
        blocks = blks,
      }
      if args.focus then
        s.active_window_id = win.window_id
        win.focused_block_id = bids[1]
      end
      s.revision = s.revision + 1
      return { layer_id = lid, block_ids = bids, revision = s.revision }
    end,
    close_layer = function(args)
      assert(env.phase ~= "load", "rex.session.close_layer forbidden at load time")
      local s, err = resolve_sid(args)
      if not s then return nil, err end
      for wi = 1, #s.windows do
        local layers = s.windows[wi].layers
        for li = 1, #layers do
          if layers[li].layer_id == args.layer_id then
            assert(layers[li].kind == "floating", "close_layer only allowed on floating layers")
            table.remove(layers, li)
            s.revision = s.revision + 1
            return { revision = s.revision }
          end
        end
      end
      return nil, "not_found"
    end,
    focus_window = function(args)
      local s, err = resolve_sid(args)
      if not s then return nil, err end
      local win = find_window(s, args.window_id)
      if not win then return nil, "not_found" end
      s.active_window_id = win.window_id
      return { revision = s.revision }
    end,
    close_window = function(args)
      local s, err = resolve_sid(args)
      if not s then return nil, err end
      local _, idx = find_window(s, args.window_id)
      if not idx then return nil, "not_found" end
      table.remove(s.windows, idx)
      if s.active_window_id == args.window_id then
        s.active_window_id = s.windows[1] and s.windows[1].window_id or nil
      end
      s.revision = s.revision + 1
      return { revision = s.revision }
    end,
    set_label = function(args)
      local s, err = resolve_sid(args)
      if not s then return nil, err end
      validate_label(args.label, "session label")
      s.label = args.label or ""
      s.revision = s.revision + 1
      return { revision = s.revision }
    end,
    set_window_label = function(args)
      local s, err = resolve_sid(args)
      if not s then return nil, err end
      validate_label(args.label, "window label")
      local win = find_window(s, args.window_id)
      if not win then return nil, "not_found" end
      win.label = args.label
      s.revision = s.revision + 1
      return { revision = s.revision }
    end,
    set_block_label = function(args)
      local s, err = resolve_sid(args)
      if not s then return nil, err end
      assert(args.block_id, "block_id required")
      validate_label(args.label, "block label")
      local blk = find_block(s, args.block_id)
      if not blk then return nil, "not_found" end
      blk.label = args.label
      s.revision = s.revision + 1
      return { revision = s.revision }
    end,
  }

  rex.block = {
    call = function(creator, method, args)
      assert(env.phase ~= "load", "rex.block.call forbidden at load time")
      assert(creator == "com.superlogical.terminal", "unexpected creator: " .. tostring(creator))
      if method == "program_status" then
        local bid = args and args.block_id or (env.active_ctx and env.active_ctx.block_id)
        return { records = env.program_status_by_block[bid] or {} }
      end
      return nil, "unsupported block method: " .. tostring(method)
    end,
  }

  rex.client = {
    queue = function(name, args)
      assert(env.phase == "action" or env.phase == "script", "rex.client.queue forbidden here")
      if not (env.active_ctx and env.active_ctx.client_id) then
        error("rex.client.queue: no client connected", 0)
      end
      env.client_queue[#env.client_queue + 1] = { name = name, args = args }
    end,
  }

  rex.ui = {
    pick = function(spec)
      assert(env.phase == "action", "rex.ui.pick only allowed inside actions")
      if pcall_depth > 0 then
        -- Real Rex returns nil, "failed" when called across a pcall boundary!
        return nil, "failed", "cannot yield across C-call boundary"
      end
      assert(type(spec) == "table" and type(spec.title) == "string" and spec.title ~= "", "pick title required")
      assert(type(spec.items) == "table", "pick items required")
      assert(#spec.items <= 2000, "pick items exceeded 2000 limit: " .. tostring(#spec.items))
      local seen_ids = {}
      for i = 1, #spec.items do
        local it = spec.items[i]
        if type(it) == "table" then
          assert(type(it.id) == "string" and it.id ~= "", "item id required")
          assert(not seen_ids[it.id], "duplicate item id: " .. it.id)
          seen_ids[it.id] = true
          if it.icon ~= nil then
            assert(ALLOWED_ICONS[it.icon], "invalid Rex icon name: " .. tostring(it.icon))
          end
          if it.selected ~= nil then
            assert(spec.multiple == true, "item.selected only allowed with multiple=true")
          end
        end
      end
      env.ui_log[#env.ui_log + 1] = { kind = "pick", spec = spec }
      env.ui_idx = env.ui_idx + 1
      local resp = env.ui_responses[env.ui_idx]
      assert(resp ~= nil, "unexpected rex.ui.pick call #" .. env.ui_idx .. ": " .. spec.title)
      return resp[1], resp[2], resp[3]
    end,
    input = function(spec)
      assert(env.phase == "action", "rex.ui.input only allowed inside actions")
      if pcall_depth > 0 then
        return nil, "failed", "cannot yield across C-call boundary"
      end
      assert(type(spec) == "table" and type(spec.title) == "string" and spec.title ~= "", "input title required")
      env.ui_log[#env.ui_log + 1] = { kind = "input", spec = spec }
      env.ui_idx = env.ui_idx + 1
      local resp = env.ui_responses[env.ui_idx]
      assert(resp ~= nil, "unexpected rex.ui.input call #" .. env.ui_idx .. ": " .. spec.title)
      return resp[1], resp[2], resp[3]
    end,
  }

  function rex.exec(argv, eopts)
    assert(type(argv) == "table" and #argv >= 1, "rex.exec requires non-empty argv table")
    env.exec_log[#env.exec_log + 1] = { argv = argv, opts = eopts }
    assert(env.exec_handler, "no exec_handler configured")
    return env.exec_handler(argv, eopts)
  end

  function env.run_action(name, ctx, args)
    local act = env.actions[name]
    assert(act, "action not registered: " .. tostring(name))
    env.phase = "action"
    env.active_ctx = ctx or {}
    env.attached_sessions = {}
    if env.active_ctx.session_id then
      env.attached_sessions[env.active_ctx.session_id] = true
    end
    install_strict_pcall()
    local ok, res = real_pcall(act.run, env.active_ctx, args or {})
    uninstall_strict_pcall()
    env.active_ctx = nil
    if not ok then
      return nil, res
    end
    return res, nil
  end

  env.rex = rex
  return env
end

-- ---------------------------------------------------------------------------
-- Test runner & assertions
-- ---------------------------------------------------------------------------

local passed, failed = 0, 0
local real_os_execute = os.execute
local real_io_popen = io.popen

local function assert_eq(got, want, msg)
  if got ~= want then
    error((msg or "assertion failed") .. ": got=" .. tostring(got) .. " want=" .. tostring(want), 2)
  end
end

local function assert_true(cond, msg)
  if not cond then
    error(msg or "expected truthy value", 2)
  end
end

local function test(name, fn)
  -- Block os.execute and io.popen just like Rex's Lua 5.1 runtime!
  os.execute = function() error("os.execute is not allowed in Rex") end
  io.popen = function() error("io.popen is not allowed in Rex") end
  local ok, err = real_pcall(fn)
  os.execute = real_os_execute
  io.popen = real_io_popen
  uninstall_strict_pcall()
  if ok then
    passed = passed + 1
    io.write("  PASS  " .. name .. "\n")
  else
    failed = failed + 1
    io.write("  FAIL  " .. name .. "\n        " .. tostring(err) .. "\n")
  end
end

-- ---------------------------------------------------------------------------
-- Sample Barad fixtures (matching wire.Session / wire.Project / wire.GitHubRepository)
-- ---------------------------------------------------------------------------

local SAMPLE_PROJECTS = {
  { project_id = "default", name = "Default", colour = "slate", repositories = {} },
  {
    project_id = "proj_pay",
    name = "Payments",
    colour = "indigo",
    agent = { agent = "claude", model = "claude-opus-5", reasoning_effort = "high" },
    repositories = { { source_id = "src_1", repository = "acme/payments" } },
  },
  {
    project_id = "proj_web",
    name = "Web",
    colour = "teal",
    repositories = {},
  },
}

local SAMPLE_SESSIONS = {
  {
    session_id = "session-0123456789abcdef0123456789abcdef",
    name = "Fix flaky checkout",
    agent = "claude",
    provider = "claude",
    model = "claude-opus-5",
    runtime_version = 2,
    agent_authenticated = true,
    machine_status = "hydrated",
    current_turn_id = "turn_9",
    project_id = "proj_pay",
  },
  {
    session_id = "ses_sdk",
    name = "Upgrade payments SDK",
    agent = "codex",
    provider = "openai",
    model = "gpt-5.5",
    runtime_version = 2,
    agent_authenticated = false,
    machine_status = "hydrated",
    project_id = "proj_pay",
  },
  {
    session_id = "ses_search",
    name = "Profile search API",
    agent = "grok",
    provider = "xai",
    model = "grok-4",
    runtime_version = 2,
    agent_authenticated = true,
    machine_status = "dehydrated",
    project_id = "default",
  },
}

local SAMPLE_REPOS = {
  { source_id = "src_1", full_name = "acme/payments", default_branch = "main" },
  { source_id = "src_1", full_name = "acme/checkout-ui", default_branch = "main" },
}

local function make_cli_mock(handlers)
  return function(argv)
    local joined = table.concat(argv, " ")
    if argv[2] == "sessions" and argv[3] == "list" and joined:find("--with-projects", 1, true) then
      local sreply, preply
      for _, h in ipairs(handlers) do
        if not sreply and h.match(argv, joined) then
          sreply = h.reply(argv, joined)
        end
        local pargv = { argv[1], "projects", "list", "--json" }
        if not preply and h.match(pargv, table.concat(pargv, " ")) then
          preply = h.reply(pargv, table.concat(pargv, " "))
        end
      end
      if sreply then
        if not sreply.ok then
          return sreply
        end
        local sjson = sreply.stdout and sreply.stdout:gsub("^%s+", ""):gsub("%s+$", "") or "[]"
        if sjson == "null" or sjson == "" then sjson = "[]" end
        local pjson = (preply and preply.ok and preply.stdout) and preply.stdout:gsub("^%s+", ""):gsub("%s+$", "") or "[]"
        if pjson == "null" or pjson == "" then pjson = "[]" end
        return { ok = true, code = 0, stdout = '{"sessions":' .. sjson .. ',"projects":' .. pjson .. '}\n', stderr = "" }
      end
    end
    for _, h in ipairs(handlers) do
      if h.match(argv, joined) then
        return h.reply(argv, joined)
      end
    end
    error("unmatched barad CLI call: " .. joined)
  end
end

local function load_plugin_fresh(rex_env, opts, amber_ctx)
  package.loaded["barad"] = nil
  _G.rex = rex_env.rex
  rex_env.phase = "load"
  local barad = require("barad")
  local cfg = barad.setup(opts or {}, amber_ctx)
  return barad, cfg
end

-- ---------------------------------------------------------------------------
-- 1. Pure helper unit tests
-- ---------------------------------------------------------------------------

io.write("Running Barad Rex plugin tests (Lua " .. _VERSION .. ")...\n")

test("sanitize_label strips control chars and truncates UTF-8 safely <= 128 bytes", function()
  local env = new_rex_env()
  local barad = load_plugin_fresh(env)
  local san = barad._internal.sanitize_label

  assert_eq(san("  hello\n\t\rworld  ", "x"), "hello world")
  assert_eq(san("\0\7\n  ", "fallback"), "fallback")

  -- 43 repetitions of 3-byte UTF-8 "·" (0xC2 0xB7 is 2 bytes; "€" is 3 bytes)
  local euros = string.rep("€", 50) -- 150 bytes
  local cut = san(euros, "x")
  assert_true(#cut <= 128, "length must be <= 128 bytes")
  assert_eq(#cut % 3, 0, "must not split 3-byte UTF-8 codepoint")
  assert_eq(cut, string.rep("€", 42)) -- 42 * 3 = 126 bytes
end)

test("parse_block_label handles production session-<hex> and ses_<id> and rejects non-Barad", function()
  local env = new_rex_env()
  local barad = load_plugin_fresh(env)
  local parse = barad._internal.parse_block_label

  local a = parse("barad · claude · session-0123456789abcdef0123456789abcdef")
  assert_eq(a.kind, "tui")
  assert_eq(a.barad_id, "session-0123456789abcdef0123456789abcdef")

  local b = parse("barad-shell · session-0123456789abcdef0123456789abcdef")
  assert_eq(b.kind, "shell")
  assert_eq(b.barad_id, "session-0123456789abcdef0123456789abcdef")

  local c = parse("barad · codex · ses_sdk")
  assert_eq(c.kind, "tui")
  assert_eq(c.barad_id, "ses_sdk")

  assert_eq(parse("shell · local"), nil)
  assert_eq(parse("claude · my-project"), nil)
  assert_eq(parse(""), nil)
end)

test("session_status covers all states with valid Rex icons", function()
  local env = new_rex_env()
  local barad = load_plugin_fresh(env)
  local st = barad._internal.session_status

  local cases = {
    { { runtime_version = 2, agent_authenticated = false, machine_status = "hydrated" }, "sign-in required", "person" },
    { { machine_status = "broken" }, "error", "gear" },
    { { machine_status = "hydrated", current_turn_id = "t1" }, "working", "code" },
    { { machine_status = "hydrating", current_turn_id = "t1" }, "waking", "code" },
    { { machine_status = "hydrated", active_background_tasks = 2 }, "working", "code" },
    { { machine_status = "hydrating" }, "waking", "clock" },
    { { machine_status = "hydrated", latest_terminal_turn_status = "failed" }, "turn failed", "gear" },
    { { machine_status = "hydrated" }, "awake", "server" },
    { { machine_status = "dehydrated" }, "sleeping", "clock" },
    { { machine_status = "archived" }, "archived", "package" },
  }
  for _, c in ipairs(cases) do
    local text, icon = st(c[1])
    assert_eq(text, c[2])
    assert_eq(icon, c[3])
    assert_true(ALLOWED_ICONS[icon], "icon must be valid: " .. tostring(icon))
  end
end)

-- ---------------------------------------------------------------------------
-- 2. Setup, Amber compatibility, keybindings, and resume.trust
-- ---------------------------------------------------------------------------

test("setup registers 6 focused actions, direct alt+cmd+b consolidated palette binding, split hooks, and compatible resume.trust.barad", function()
  local env = new_rex_env()
  load_plugin_fresh(env, { bin = "barad" }, { name = "barad-io/barad-rex", dir = "/tmp/p", module_dir = "/tmp/p" })

  for _, name in ipairs({
    "barad_switch", "barad_new", "barad_split", "barad_shell", "barad_actions",
    "barad_login",
  }) do
    assert_true(env.actions[name] ~= nil, "missing action " .. name)
    assert_eq(env.actions[name].category, "Barad")
  end
  assert_eq(env.actions["barad_sync"], nil)
  assert_eq(env.actions["barad_menu"], nil)
  assert_eq(env.modes.barad, nil, "no separate key mode needed for consolidated palette")
  -- 1 direct consolidated palette binding + 7 smart split bindings = 8 total
  assert_eq(#env.bindings, 8)
  assert_eq(env.bindings[1].key, "alt+cmd+b")
  assert_eq(env.bindings[1].target, "barad_switch")
  assert_eq(env.bindings[2].key, "cmd+d")
  assert_eq(env.bindings[2].target, "barad_split")
  assert_eq(env.bindings[2].args.direction, "right")
  assert_eq(env.bindings[8].key, "cmd+enter")
  assert_eq(env.bindings[8].target, "barad_split")
  assert_eq(env.bindings[8].args.direction, "auto")

  -- Resume rule uses { "barad", "--single", rex.match.id{ prefix = "session-" } }
  local rule = env.settings["resume.trust.barad"]
  assert_true(rule ~= nil and rule.detect == true)
  assert_eq(rule.command[1], "barad")
  assert_eq(rule.command[2], "--single")
  assert_eq(rule.command[3]._rex_matcher, "id")
  assert_eq(rule.command[3].opts.prefix, "session-")
end)

test("setup honors ~/ bin expansion, custom key/leader alias, keybindings=false, split_opens_shell=false, and relative bin", function()
  local env = new_rex_env()
  load_plugin_fresh(env, { keybindings = false, split_opens_shell = false, bin = "./barad" })
  assert_eq(#env.bindings, 0)
  assert_eq(env.settings["resume.trust.barad"], nil)

  local env2 = new_rex_env()
  load_plugin_fresh(env2, {
    bin = "/opt/homebrew/bin/barad",
    key = "cmd+k",
    split_opens_shell = false,
  })
  assert_eq(#env2.bindings, 1)
  assert_eq(env2.bindings[1].key, "cmd+k")
  assert_eq(env2.bindings[1].target, "barad_switch")
  assert_eq(env2.settings["resume.trust.barad"].command[1], "barad")
  assert_eq(env2.settings["resume.trust.barad"].command[2], "--single")

  -- `leader` remains a clean alias for `key`
  local env3 = new_rex_env()
  load_plugin_fresh(env3, { bin = "barad", leader = "alt+b", split_opens_shell = false })
  assert_eq(#env3.bindings, 1)
  assert_eq(env3.bindings[1].key, "alt+b")
  assert_eq(env3.bindings[1].target, "barad_switch")

  -- `bin = "~/.local/bin/barad"` expands ~ using HOME so rex.exec and resume.trust both work
  local env4 = new_rex_env()
  local _, cfg4 = load_plugin_fresh(env4, { bin = "~/.local/bin/barad", split_opens_shell = false })
  if os.getenv("HOME") then
    assert_eq(cfg4.bin, os.getenv("HOME"):gsub("/+$", "") .. "/.local/bin/barad")
    assert_eq(env4.settings["resume.trust.barad"].command[1], "barad")
    assert_eq(env4.settings["resume.trust.barad"].command[2], "--single")
  end
end)

test("consolidated barad_switch palette includes sessions, New Session, and direct contextual commands inside a Barad tab", function()
  local env = new_rex_env({
    ui_responses = {
      { "__cmd__:rename" },     -- pick Rename directly from consolidated palette!
      { "Checkout fixed fast" }, -- input new name
    },
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_SESSIONS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "projects" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_PROJECTS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "sessions" and a[3] == "edit" and a[5] == "--name" end,
        reply = function(a)
          return {
            ok = true, code = 0, stderr = "",
            stdout = json.encode({ session_id = a[4], name = a[6], project_id = "proj_pay" }),
          }
        end,
      },
    }),
  })
  local pay = env.seed_session("Barad · Payments", {
    {
      label = "Fix flaky checkout",
      blocks = { { label = "barad · claude · session-0123456789abcdef0123456789abcdef" } },
    },
  })
  load_plugin_fresh(env)
  local res, err = env.run_action("barad_switch", {
    session_id = pay.session_id,
    block_id = pay.windows[1].layers[1].blocks[1].block_id,
    client_id = "client:mac1",
  }, {})
  assert_eq(err, nil)
  assert_eq(res.action, "renamed")
  assert_eq(pay.windows[1].label, "Checkout fixed fast")

  -- Inspect consolidated palette order: other sessions first, then __new__, then direct commands
  local items = env.ui_log[1].spec.items
  local ids = {}
  for i = 1, #items do
    ids[items[i].id] = i
  end
  assert_eq(ids["session-0123456789abcdef0123456789abcdef"], nil, "current session excluded from switch list")
  assert_eq(items[1].id, "ses_sdk", "other sessions appear at top for instant switching")
  assert_eq(items[2].id, "ses_search")
  assert_eq(items[3].id, "__new__", "New Session follows sessions")
  assert_true(ids["__cmd__:shell"] and ids["__cmd__:rename"] and ids["__cmd__:move_project"] and ids["__cmd__:stop"] and ids["__cmd__:share"] and ids["__cmd__:archive"])
  assert_eq(ids["__cmd__:login_agent"], nil, "authenticated session must not show login_agent")
end)

test("consolidated barad_switch outside a Barad tab lists all sessions, New Session, VM Shell, and Session Settings", function()
  local env = new_rex_env({
    ui_responses = {
      { "__cmd__:settings" }, -- pick Session Settings from consolidated palette
      { "ses_search" },       -- choose session
      { "share" },            -- share link
    },
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_SESSIONS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "projects" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_PROJECTS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "sessions" and a[3] == "share" end,
        reply = function() return { ok = true, code = 0, stdout = "https://barad.io/share/xyz\n", stderr = "" } end,
      },
    }),
  })
  local loc = env.seed_session("local", { { label = "zsh", blocks = { { label = "zsh" } } } })
  load_plugin_fresh(env)
  local res, err = env.run_action("barad_switch", {
    session_id = loc.session_id,
    block_id = loc.windows[1].layers[1].blocks[1].block_id,
    client_id = "client:mac1",
  }, {})
  assert_eq(err, nil)
  assert_eq(res.action, "shared")
  assert_eq(res.url, "https://barad.io/share/xyz")
  local items = env.ui_log[1].spec.items
  assert_eq(items[1].id, "session-0123456789abcdef0123456789abcdef")
  assert_eq(items[4].id, "__new__")
  assert_eq(items[5].id, "__cmd__:shell")
  assert_eq(items[6].id, "__cmd__:settings")
end)

-- ---------------------------------------------------------------------------
-- 3. barad_switch: sectioning, dedup, live relabel, transfer_window, onboarding
-- ---------------------------------------------------------------------------

test("barad_switch creates project section, labels tab & pane, and selects it", function()
  local env = new_rex_env({
    ui_responses = {
      { "session-0123456789abcdef0123456789abcdef" },
    },
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_SESSIONS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "projects" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_PROJECTS), stderr = "" } end,
      },
    }),
  })
  local local_sess = env.seed_session("local", { { label = "zsh", blocks = { { label = "zsh" } } } })
  load_plugin_fresh(env)

  local res, err = env.run_action("barad_switch", {
    session_id = local_sess.session_id,
    block_id = local_sess.windows[1].layers[1].blocks[1].block_id,
    client_id = "client:mac1",
  }, {})
  assert_eq(err, nil)
  assert_eq(res.action, "opened")
  assert_eq(res.barad_session_id, "session-0123456789abcdef0123456789abcdef")

  local created_sess = env.sessions[res.rex_session_id]
  assert_eq(created_sess.label, "Barad · Payments")
  assert_eq(created_sess.windows[1].label, "Fix flaky checkout")
  local blk = created_sess.windows[1].layers[1].blocks[1]
  assert_eq(blk.label, "barad · claude · session-0123456789abcdef0123456789abcdef")
  assert_eq(blk.options.shell, "none")
  assert_eq(blk.options.login, false)
  assert_eq(blk.options.command[1], "barad")
  assert_eq(blk.options.command[2], "--single")
  assert_eq(blk.options.command[3], "session-0123456789abcdef0123456789abcdef")
  assert_eq(env.client_queue[1].name, "session.select")
  assert_eq(env.client_queue[1].args.session_id, res.rex_session_id)
  assert_eq(env.client_queue[1].args.window_id, res.window_id)
end)

test("barad_switch focuses existing open tab (no duplicate), refreshes label, and transfers if project changed", function()
  local moved_sessions = {
    {
      session_id = "session-0123456789abcdef0123456789abcdef",
      name = "Checkout v2 (renamed)",
      agent = "claude",
      runtime_version = 2,
      agent_authenticated = true,
      machine_status = "hydrated",
      project_id = "proj_web", -- moved from Payments -> Web!
    },
  }
  local env = new_rex_env({
    ui_responses = { { "session-0123456789abcdef0123456789abcdef" } },
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(moved_sessions), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "projects" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_PROJECTS), stderr = "" } end,
      },
    }),
  })
  local pay_sess = env.seed_session("Barad · Payments", {
    {
      label = "Fix flaky checkout",
      blocks = { { label = "barad · claude · session-0123456789abcdef0123456789abcdef" } },
    },
  })
  local loc_sess = env.seed_session("local", { { label = "zsh", blocks = { { label = "zsh" } } } })
  local orig_wid = pay_sess.windows[1].window_id
  load_plugin_fresh(env)

  local res, err = env.run_action("barad_switch", {
    session_id = loc_sess.session_id,
    client_id = "client:mac1",
  }, {})
  assert_eq(err, nil)
  assert_eq(res.action, "focused")
  assert_eq(res.window_id, orig_wid, "must preserve existing window_id")
  assert_eq(#pay_sess.windows, 0, "tab should have moved out of Payments")

  local web_sess = env.sessions[res.rex_session_id]
  assert_eq(web_sess.label, "Barad · Web")
  assert_eq(#web_sess.windows, 1)
  assert_eq(web_sess.windows[1].window_id, orig_wid)
  assert_eq(web_sess.windows[1].label, "Checkout v2 (renamed)")

  -- Picker should list it at top and mark it as open ("● awake")
  local pick_items = env.ui_log[1].spec.items
  assert_eq(pick_items[1].detail, "● awake")
  -- Single `barad sessions list --with-projects --json` spawn (no second `projects list` spawn!)
  assert_eq(#env.exec_log, 1)
  assert_true(table.concat(env.exec_log[1].argv, " "):find("--with-projects", 1, true) ~= nil)
end)

test("barad_switch with focus=false reconciles moved project section without stealing focus", function()
  local moved_sessions = {
    {
      session_id = "session-0123456789abcdef0123456789abcdef",
      name = "Checkout moved on web",
      agent = "claude",
      runtime_version = 2,
      agent_authenticated = true,
      machine_status = "hydrated",
      project_id = "proj_web",
    },
  }
  local env = new_rex_env({
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(moved_sessions), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "projects" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_PROJECTS), stderr = "" } end,
      },
    }),
  })
  local pay_sess = env.seed_session("Barad · Payments", {
    {
      label = "Fix flaky checkout",
      blocks = { { label = "barad · claude · session-0123456789abcdef0123456789abcdef" } },
    },
  })
  local orig_wid = pay_sess.windows[1].window_id
  load_plugin_fresh(env)

  local res, err = env.run_action("barad_switch", { client_id = "client:mac1", origin = "key" }, {
    session = "session-0123456789abcdef0123456789abcdef",
    focus = false,
  })
  assert_eq(err, nil)
  assert_eq(res.action, "reconciled")
  assert_eq(res.window_id, orig_wid)
  assert_eq(#pay_sess.windows, 0)
  assert_eq(env.sessions[res.rex_session_id].label, "Barad · Web")
  assert_eq(env.sessions[res.rex_session_id].windows[1].label, "Checkout moved on web")
  assert_eq(#env.client_queue, 0, "focus=false must not queue session.select")
end)

test("barad_switch handles unauthenticated onboarding with floating barad login pane", function()
  local env = new_rex_env({
    ui_responses = { { "login" } },
    exec_handler = make_cli_mock({
      {
        match = function() return true end,
        reply = function()
          return { ok = false, code = 1, stdout = "", stderr = "barad: you are signed out; run barad login\n" }
        end,
      },
    }),
  })
  local s = env.seed_session("work", { { label = "main", blocks = { { label = "zsh" } } } })
  load_plugin_fresh(env)

  local res, err = env.run_action("barad_switch", {
    session_id = s.session_id,
    block_id = s.windows[1].layers[1].blocks[1].block_id,
    client_id = "client:mac1",
  }, {})
  assert_eq(err, nil)
  assert_eq(res.action, "login")
  assert_true(res.layer_id ~= nil, "should open login in floating layer")
  local floating = s.windows[1].layers[2]
  assert_eq(floating.kind, "floating")
  assert_eq(floating.blocks[1].options.command[2], "login")
  assert_eq(floating.blocks[1].options.exit.on_completion, false)
end)

test("barad_switch handles missing barad binary with actionable install message", function()
  local env = new_rex_env({
    exec_handler = function() return nil, "executable file not found in $PATH" end,
  })
  load_plugin_fresh(env)
  local _, err = env.run_action("barad_switch", { client_id = "client:mac1" }, {})
  assert_true(err ~= nil and err:find("Install Barad CLI", 1, true) ~= nil)
end)

test("barad_switch handles empty Go null session list and caps >2000 items", function()
  -- Part A: empty `null` JSON from Go nil slice
  local env = new_rex_env({
    ui_responses = { { nil, "cancelled" } },
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" end,
        reply = function() return { ok = true, code = 0, stdout = "null\n", stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "projects" end,
        reply = function() return { ok = true, code = 0, stdout = "null\n", stderr = "" } end,
      },
    }),
  })
  load_plugin_fresh(env)
  local res, err = env.run_action("barad_switch", { client_id = "client:mac1" }, {})
  assert_eq(err, nil)
  assert_eq(res.cancelled, true)
  assert_eq(#env.ui_log[1].spec.items, 1)
  assert_eq(env.ui_log[1].spec.items[1].id, "__new__")

  -- Part B: 2050 sessions safely capped at 2000 total items
  local many = {}
  for i = 1, 2050 do
    many[i] = { session_id = "ses_" .. i, name = "Session " .. i, agent = "claude", machine_status = "dehydrated" }
  end
  local env2 = new_rex_env({
    ui_responses = { { nil, "cancelled" } },
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(many), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "projects" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_PROJECTS), stderr = "" } end,
      },
    }),
  })
  load_plugin_fresh(env2)
  local res2, err2 = env2.run_action("barad_switch", { client_id = "client:mac1" }, {})
  assert_eq(err2, nil)
  assert_eq(res2.cancelled, true)
  assert_eq(#env2.ui_log[1].spec.items, 2000)
end)

test("barad_switch works headlessly from CLI (origin=api even with client_id set) with explicit session arg", function()
  local env = new_rex_env({
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_SESSIONS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "projects" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_PROJECTS), stderr = "" } end,
      },
    }),
  })
  load_plugin_fresh(env, { section_mode = "single", section_label = "Cloud" })
  -- Real Rex 1.0.1 populates ctx.client_id with the CLI connection AND sets origin="api"
  local res, err = env.run_action("barad_switch", { client_id = "client:cli-1", origin = "api" }, { session = "ses_sdk" })
  assert_eq(err, nil)
  assert_eq(res.action, "opened")
  assert_eq(env.sessions[res.rex_session_id].label, "Cloud")
  -- In "single" mode, non-Default project gets "<Project> / <Name>" tab label
  assert_eq(env.sessions[res.rex_session_id].windows[1].label, "Payments / Upgrade payments SDK")
  assert_eq(#env.client_queue, 0, "must not queue GUI client actions when origin=api")
end)

-- ---------------------------------------------------------------------------
-- 4. barad_new: interactive multi-step wizard, cancellation, headless CLI
-- ---------------------------------------------------------------------------

test("barad_new streamlined wizard (project -> agent -> immediate open, no repo/name friction)", function()
  local created_payload = {
    session_id = "session-new001",
    name = "Untitled",
    agent = "claude",
    model = "claude-opus-5",
    machine_status = "hydrating",
    project_id = "proj_pay",
  }
  local captured_new_argv = nil
  local env = new_rex_env({
    ui_responses = {
      { "proj_pay" }, -- project pick
      { "__project_default__" }, -- agent pick
    },
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "projects" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_PROJECTS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "sessions" and a[3] == "new" end,
        reply = function(a)
          captured_new_argv = a
          return { ok = true, code = 0, stdout = json.encode(created_payload), stderr = "" }
        end,
      },
    }),
  })
  load_plugin_fresh(env)

  local res, err = env.run_action("barad_new", { client_id = "client:mac1" }, {})
  assert_eq(err, nil)
  assert_eq(res.action, "opened")
  assert_eq(res.barad_session_id, "session-new001")
  assert_eq(#env.ui_log, 2, "interactive wizard should only prompt project + agent")
  local agent_ids = {}
  for _, item in ipairs(env.ui_log[2].spec.items or {}) do
    agent_ids[item.id] = true
  end
  for _, want in ipairs({ "claude", "codex", "agy", "grok", "copilot", "opencode", "muse" }) do
    assert_true(agent_ids[want], "missing harness option in barad_new: " .. want)
  end
  assert_eq(env.sessions[res.rex_session_id].label, "Barad · Payments")
  assert_eq(env.sessions[res.rex_session_id].windows[1].label, "Untitled")

  local joined = table.concat(captured_new_argv, " ")
  assert_true(joined:find("--project proj_pay", 1, true) ~= nil)
  assert_true(joined:find("--agent", 1, true) == nil, "project default should not override --agent")
  assert_true(joined:find("--json", 1, true) ~= nil)
end)

test("barad_switch selecting __new__ runs wizard directly and explicit CLI args honor --no-repos/--name", function()
  local captured_new_argv = nil
  local env = new_rex_env({
    ui_responses = {
      { "__new__" }, -- switch picker -> New Barad session...
      { "proj_pay" }, -- project pick
      { "codex" }, -- agent pick
    },
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_SESSIONS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "projects" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_PROJECTS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "sessions" and a[3] == "new" end,
        reply = function(a)
          captured_new_argv = a
          return {
            ok = true, code = 0, stderr = "",
            stdout = json.encode({ session_id = "session-blank", name = "brisk otter", agent = "codex", project_id = "proj_pay" }),
          }
        end,
      },
    }),
  })
  load_plugin_fresh(env)
  local res, err = env.run_action("barad_switch", { client_id = "client:mac1" }, {})
  assert_eq(err, nil)
  assert_eq(res.barad_session_id, "session-blank")
  local joined = table.concat(captured_new_argv, " ")
  assert_true(joined:find("--agent codex", 1, true) ~= nil)
  assert_true(joined:find("--name", 1, true) == nil)

  -- Programmatic invocation via rex do still honors --no-repos and --name
  local res2, err2 = env.run_action("barad_new", { origin = "api" }, {
    project = "proj_pay",
    agent = "claude",
    name = "Stripe webhook retry",
    no_repos = true,
  })
  assert_eq(err2, nil)
  assert_eq(res2.action, "focused")
  local joined2 = table.concat(captured_new_argv, " ")
  assert_true(joined2:find("--no-repos", 1, true) ~= nil)
  assert_true(joined2:find("--name Stripe webhook retry", 1, true) ~= nil)
end)

test("barad_new cancels cleanly at agent step without creating a session", function()
  local created = false
  local env = new_rex_env({
    ui_responses = {
      { nil, "cancelled" }, -- only 1 project -> skips project picker, cancels at agent picker!
    },
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "projects" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode({ SAMPLE_PROJECTS[1] }), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "git" and a[3] == "repos" end,
        reply = function() return { ok = true, code = 0, stdout = "null\n", stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "sessions" and a[3] == "new" end,
        reply = function() created = true; return { ok = true, code = 0, stdout = "{}", stderr = "" } end,
      },
    }),
  })
  load_plugin_fresh(env)
  local res, err = env.run_action("barad_new", { client_id = "client:mac1" }, {})
  assert_eq(err, nil)
  assert_eq(res.cancelled, true)
  assert_eq(created, false)
end)

-- ---------------------------------------------------------------------------
-- 5. barad_split (smart pane split) & barad_shell
-- ---------------------------------------------------------------------------

test("barad_split opens barad shell in Barad tabs with zero CLI calls and respects direction/side/auto", function()
  local env = new_rex_env({
    exec_handler = function() error("must NOT call barad CLI on plugin-labeled Barad tab") end,
  })
  local pay = env.seed_session("Barad · Payments", {
    {
      label = "Fix flaky checkout",
      rect = { 0, 0, 0.4, 0.9 }, -- taller than wide -> auto chooses vertical/down
      blocks = { { label = "barad · claude · session-0123456789abcdef0123456789abcdef" } },
    },
  })
  local bid = pay.windows[1].layers[1].blocks[1].block_id
  load_plugin_fresh(env)

  -- Right split (Cmd+D)
  local r1, err1 = env.run_action("barad_split", { session_id = pay.session_id, block_id = bid, client_id = "c1" }, { direction = "right" })
  assert_eq(err1, nil)
  assert_eq(r1.action, "barad_shell_split")
  assert_eq(r1.direction, "horizontal")
  assert_eq(r1.side, "after")
  assert_true(math.abs(env.last_split_args.ratio - 0.62) < 1e-6)
  assert_eq(#env.exec_log, 0)
  local shell_blk = pay.windows[1].layers[1].blocks[2]
  assert_eq(shell_blk.label, "barad-shell · session-0123456789abcdef0123456789abcdef")
  assert_eq(shell_blk.options.command[2], "shell")
  assert_eq(shell_blk.options.exit.on_completion, true)

  -- Left split flips ratio so Barad pane keeps 0.62 and new shell gets 0.38
  local r2, err2 = env.run_action("barad_split", { session_id = pay.session_id, block_id = bid, client_id = "c1" }, { direction = "left" })
  assert_eq(err2, nil)
  assert_eq(r2.direction, "horizontal")
  assert_eq(r2.side, "before")
  assert_true(math.abs(env.last_split_args.ratio - 0.38) < 1e-6)

  -- Auto split inspects block rect aspect ratio (tall -> vertical/down)
  local r3, err3 = env.run_action("barad_split", { session_id = pay.session_id, block_id = bid, client_id = "c1" }, { direction = "auto" })
  assert_eq(err3, nil)
  assert_eq(r3.direction, "vertical")
  assert_eq(r3.side, "after")

  -- Splitting again from inside the VM shell pane stays in the same Barad VM!
  local r4, err4 = env.run_action("barad_split", { session_id = pay.session_id, block_id = shell_blk.block_id, client_id = "c1" }, { direction = "down" })
  assert_eq(err4, nil)
  assert_eq(r4.action, "barad_shell_split")
  assert_eq(r4.barad_session_id, "session-0123456789abcdef0123456789abcdef")
  assert_eq(#env.exec_log, 0)
end)

test("barad_split delegates non-Barad tabs transparently to native pane.split with zero CLI calls", function()
  local env = new_rex_env({
    exec_handler = function() error("must NOT call barad CLI on local non-Barad tab") end,
  })
  local work = env.seed_session("local", {
    { label = "zsh", blocks = { { label = "zsh" } } },
  })
  local bid = work.windows[1].layers[1].blocks[1].block_id
  load_plugin_fresh(env)

  local res, err = env.run_action("barad_split", {
    session_id = work.session_id,
    block_id = bid,
    client_id = "client:mac1",
  }, { direction = "down" })
  assert_eq(err, nil)
  assert_eq(res.action, "native_split")
  assert_eq(res.direction, "down")
  assert_eq(#env.exec_log, 0)
  assert_eq(env.client_queue[1].name, "pane.split")
  assert_eq(env.client_queue[1].args.direction, "down")

  -- Headless CLI invocation on non-Barad tab opens a plain local shell split
  local res2, err2 = env.run_action("barad_split", {
    session_id = work.session_id,
    block_id = bid,
    origin = "api",
  }, { direction = "right" })
  assert_eq(err2, nil)
  assert_eq(res2.action, "native_split")
  assert_eq(#work.windows[1].layers[1].blocks, 2)
end)

test("barad_split detects manually launched barad panes via OSC 7501 record.id with ZERO CLI calls, and falls back to title", function()
  -- Part A: new barad CLI sets OSC 7501 id (including chunked >32-char production ID) -> zero CLI calls!
  local env_id = new_rex_env({
    exec_handler = function() error("must NOT call barad CLI when OSC 7501 record.id is set") end,
  })
  local manual_id = env_id.seed_session("work", {
    { label = "tab1", blocks = { { label = "zsh" } } },
  })
  local bid_id = manual_id.windows[1].layers[1].blocks[1].block_id
  env_id.program_status_by_block[bid_id] = {
    { id = "session-/0123456789abcdef0123456789abcdef", app = "barad", state = "working", title = "Duplicate Name" },
  }
  load_plugin_fresh(env_id)
  local res_id, err_id = env_id.run_action("barad_split", {
    session_id = manual_id.session_id,
    block_id = bid_id,
    client_id = "c1",
  }, { direction = "right" })
  assert_eq(err_id, nil)
  assert_eq(res_id.action, "barad_shell_split")
  assert_eq(res_id.barad_session_id, "session-0123456789abcdef0123456789abcdef")
  assert_eq(#env_id.exec_log, 0)

  -- Part B: older barad <= v0.8.30 without record.id -> falls back to matching record.title
  local env = new_rex_env({
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_SESSIONS), stderr = "" } end,
      },
    }),
  })
  local manual = env.seed_session("work", {
    { label = "tab1", blocks = { { label = "zsh" } } },
  })
  local bid = manual.windows[1].layers[1].blocks[1].block_id
  env.program_status_by_block[bid] = {
    { id = "", app = "barad", state = "idle", title = "Profile search API" },
  }
  load_plugin_fresh(env)

  local res, err = env.run_action("barad_split", {
    session_id = manual.session_id,
    block_id = bid,
    client_id = "c1",
  }, { direction = "right" })
  assert_eq(err, nil)
  assert_eq(res.action, "barad_shell_split")
  assert_eq(res.barad_session_id, "ses_search")
end)

test("barad_shell opens split beside active Barad tab with exit.on_completion=true", function()
  local env = new_rex_env({
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_SESSIONS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "projects" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_PROJECTS), stderr = "" } end,
      },
    }),
  })
  local pay = env.seed_session("Barad · Payments", {
    {
      label = "Fix flaky checkout",
      blocks = { { label = "barad · claude · session-0123456789abcdef0123456789abcdef" } },
    },
  })
  local bid = pay.windows[1].layers[1].blocks[1].block_id
  load_plugin_fresh(env)

  local res, err = env.run_action("barad_shell", {
    session_id = pay.session_id,
    block_id = bid,
    client_id = "client:mac1",
  }, {})
  assert_eq(err, nil)
  assert_eq(res.action, "split")
  assert_eq(res.barad_session_id, "session-0123456789abcdef0123456789abcdef")
  assert_eq(#pay.windows[1].layers[1].blocks, 2)
  local shell_blk = pay.windows[1].layers[1].blocks[2]
  assert_eq(shell_blk.label, "barad-shell · session-0123456789abcdef0123456789abcdef")
  assert_eq(shell_blk.options.command[1], "barad")
  assert_eq(shell_blk.options.command[2], "shell")
  assert_eq(shell_blk.options.command[3], "session-0123456789abcdef0123456789abcdef")
  assert_eq(shell_blk.options.exit.on_completion, true)
end)

test("barad_shell falls back to OSC 7501 program_status for manually launched barad panes", function()
  local env = new_rex_env({
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_SESSIONS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "projects" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_PROJECTS), stderr = "" } end,
      },
    }),
  })
  local manual = env.seed_session("work", {
    { label = "tab1", blocks = { { label = "zsh" } } },
  })
  local manual_bid = manual.windows[1].layers[1].blocks[1].block_id
  env.program_status_by_block[manual_bid] = {
    { id = "barad", app = "barad", state = "working", title = "Profile search API" },
  }
  load_plugin_fresh(env)

  local res, err = env.run_action("barad_shell", {
    session_id = manual.session_id,
    block_id = manual_bid,
    client_id = "client:mac1",
  }, {})
  assert_eq(err, nil)
  assert_eq(res.action, "split")
  assert_eq(res.barad_session_id, "ses_search")
end)

-- ---------------------------------------------------------------------------
-- 6. barad_actions: rename, move_project, share, login_agent, archive
-- ---------------------------------------------------------------------------

test("barad_actions rename updates Barad and Rex tab label", function()
  local env = new_rex_env({
    ui_responses = {
      { "rename" },
      { "Checkout race fixed" },
    },
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_SESSIONS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "projects" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_PROJECTS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "sessions" and a[3] == "edit" and a[5] == "--name" end,
        reply = function(a)
          return {
            ok = true, code = 0, stderr = "",
            stdout = json.encode({ session_id = a[4], name = a[6], project_id = "proj_pay" }),
          }
        end,
      },
    }),
  })
  local pay = env.seed_session("Barad · Payments", {
    {
      label = "Fix flaky checkout",
      blocks = { { label = "barad · claude · session-0123456789abcdef0123456789abcdef" } },
    },
  })
  load_plugin_fresh(env)
  local res, err = env.run_action("barad_actions", {
    session_id = pay.session_id,
    block_id = pay.windows[1].layers[1].blocks[1].block_id,
    client_id = "client:mac1",
  }, {})
  assert_eq(err, nil)
  assert_eq(res.action, "renamed")
  assert_eq(pay.windows[1].label, "Checkout race fixed")
end)

test("barad_actions move_project transfers live Rex tab to destination project section", function()
  local env = new_rex_env({
    ui_responses = {
      { "move_project" },
      { "proj_web" },
    },
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_SESSIONS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "projects" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_PROJECTS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "sessions" and a[3] == "edit" and a[5] == "--project" end,
        reply = function(a)
          return {
            ok = true, code = 0, stderr = "",
            stdout = json.encode({
              session_id = a[4], name = "Fix flaky checkout", agent = "claude", project_id = a[6],
            }),
          }
        end,
      },
    }),
  })
  local pay = env.seed_session("Barad · Payments", {
    {
      label = "Fix flaky checkout",
      blocks = { { label = "barad · claude · session-0123456789abcdef0123456789abcdef" } },
    },
  })
  local orig_wid = pay.windows[1].window_id
  load_plugin_fresh(env)
  local res, err = env.run_action("barad_actions", {
    session_id = pay.session_id,
    block_id = pay.windows[1].layers[1].blocks[1].block_id,
    client_id = "client:mac1",
  }, {})
  assert_eq(err, nil)
  assert_eq(res.action, "moved")
  assert_eq(#pay.windows, 0)
  local moved = false
  for _, sid in ipairs(env.session_order) do
    local s = env.sessions[sid]
    if s.label == "Barad · Web" then
      assert_eq(#s.windows, 1)
      assert_eq(s.windows[1].window_id, orig_wid)
      moved = true
    end
  end
  assert_true(moved, "tab must land in Barad · Web")
end)

test("barad_actions share uses plain output (no --json) and queues client.url.open", function()
  local saw_json_flag = false
  local env = new_rex_env({
    ui_responses = { { "share" } },
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_SESSIONS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "projects" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_PROJECTS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "sessions" and a[3] == "share" end,
        reply = function(a)
          for _, tok in ipairs(a) do
            if tok == "--json" then saw_json_flag = true end
          end
          return { ok = true, code = 0, stdout = "https://barad.io/share/abc123\n", stderr = "" }
        end,
      },
    }),
  })
  load_plugin_fresh(env)
  local res, err = env.run_action("barad_actions", { client_id = "client:mac1" }, { session = "ses_search" })
  assert_eq(err, nil)
  assert_eq(saw_json_flag, false, "barad sessions share must NOT pass --json")
  assert_eq(res.url, "https://barad.io/share/abc123")
  assert_eq(env.client_queue[1].name, "client.url.open")
  assert_eq(env.client_queue[1].args.url, "https://barad.io/share/abc123")

  -- Idle authenticated session settings should be minimal: no login_agent, no wake, no shell
  local ids = {}
  for _, it in ipairs(env.ui_log[1].spec.items) do
    ids[it.id] = true
  end
  assert_eq(ids.login_agent, nil, "must not show Sign in to Agent CLI when already authenticated")
  assert_eq(ids.wake, nil, "must not show manual Wake Workspace")
  assert_eq(ids.shell, nil, "must not duplicate Open VM Shell Split in settings")
  assert_true(ids.rename and ids.move_project and ids.share and ids.archive)
end)

test("barad_actions surfaces sign-in first when auth_required and archives+closes tab on confirm", function()
  -- Part A: auth_required -> login_agent is item #1
  local env = new_rex_env({
    ui_responses = { { "login_agent" } },
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_SESSIONS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "projects" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_PROJECTS), stderr = "" } end,
      },
    }),
  })
  local pay = env.seed_session("Barad · Payments", {
    { label = "Upgrade payments SDK", blocks = { { label = "barad · codex · ses_sdk" } } },
  })
  load_plugin_fresh(env)
  local res, err = env.run_action("barad_actions", {
    session_id = pay.session_id,
    block_id = pay.windows[1].layers[1].blocks[1].block_id,
    client_id = "client:mac1",
  }, {})
  assert_eq(err, nil)
  assert_eq(env.ui_log[1].spec.items[1].id, "login_agent")
  assert_eq(res.action, "login_agent")

  -- Part B: archive confirms and closes open Rex tab
  local env2 = new_rex_env({
    ui_responses = { { "archive" }, { "confirm" } },
    exec_handler = make_cli_mock({
      {
        match = function(a) return a[2] == "sessions" and a[3] == "list" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_SESSIONS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "projects" end,
        reply = function() return { ok = true, code = 0, stdout = json.encode(SAMPLE_PROJECTS), stderr = "" } end,
      },
      {
        match = function(a) return a[2] == "sessions" and a[3] == "archive" and a[5] == "--yes" end,
        reply = function() return { ok = true, code = 0, stdout = "Archived.\n", stderr = "" } end,
      },
    }),
  })
  local pay2 = env2.seed_session("Barad · Payments", {
    { label = "Upgrade payments SDK", blocks = { { label = "barad · codex · ses_sdk" } } },
  })
  load_plugin_fresh(env2)
  local res2, err2 = env2.run_action("barad_actions", {
    session_id = pay2.session_id,
    block_id = pay2.windows[1].layers[1].blocks[1].block_id,
    client_id = "client:mac1",
  }, {})
  assert_eq(err2, nil)
  assert_eq(res2.action, "archived")
  assert_eq(#pay2.windows, 0, "archived session's Rex tab should close")
end)

-- ---------------------------------------------------------------------------
-- Summary
-- ---------------------------------------------------------------------------

io.write(string.format("\n%d passed, %d failed\n", passed, failed))
if failed > 0 then
  os.exit(1)
end
