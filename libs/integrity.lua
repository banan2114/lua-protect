-- Bytecode self-integrity check: string.dump() is not byte-for-byte stable
-- (flag bit 0x80 is PROTO_CLCOUNT), so snapshots are compared in normalized form
-- (flag mask 0x07|0x80). Mismatch means a patched prototype or swapped module
-- table entry. Tripwire, not a signature; native .text is not checked here.
-- Pure Lua, works off-Windows.
local integrity = {}

-- Bit 0x80 in proto dump flags is volatile (PROTO_CLCOUNT).
-- Keep CHILD(0x01)|VARARG(0x02)|FFI(0x04).
local KEEP_MASK = 0x07

local BCDUMP_F_STRIP = 0x02

-- Registry of watched functions (module upvalue).
local watched = {}

-- ULEB128, matching lj_strfmt_wuleb128. Shift capped at 35 against garbage.
local function read_uleb(s, pos)
    local result, shift = 0, 0

    while true do
        local b = s:byte(pos)

        if b == nil then
            return nil
        end

        result = result + bit.lshift(bit.band(b, 0x7f), shift)
        pos = pos + 1

        if bit.band(b, 0x80) == 0 then
            return result, pos
        end

        shift = shift + 7

        if shift >= 35 then
            return nil
        end
    end
end

--- Normalize a dump by clearing volatile bit 0x80 in each proto block's flags
--- byte. Returns nil if the dump is not structurally from string.dump().
--- Field layout per lj_bcdump.h:
---   dump  = header proto+ 0U
---   proto = lengthU pdata; phead = flagsB numparamsB framesizeB numuvB ...
local function normalize(dump)
    if type(dump) ~= "string" or #dump < 5 then
        return nil
    end

    -- ESC 'L' 'J'
    if dump:byte(1) ~= 0x1B or dump:byte(2) ~= 0x4C or dump:byte(3) ~= 0x4A then
        return nil
    end

    local parts = { dump:sub(1, 4) }
    local pos = 5

    -- flagsU (compat) + [namelenU nameB*]
    local hdr_flags, after_flags = read_uleb(dump, pos)

    if not after_flags then
        return nil
    end

    parts[#parts + 1] = dump:sub(pos, after_flags - 1)
    pos = after_flags

    if bit.band(hdr_flags, BCDUMP_F_STRIP) == 0 then
        local name_len, after_len = read_uleb(dump, pos)

        if not after_len then
            return nil
        end

        local name_end = after_len + name_len

        if name_end - 1 > #dump then
            return nil
        end

        parts[#parts + 1] = dump:sub(pos, name_end - 1)
        pos = name_end
    end

    -- proto blocks, then trailing 0U
    while pos <= #dump do
        local size, pdata = read_uleb(dump, pos)

        if not pdata then
            return nil
        end

        if size == 0 then
            parts[#parts + 1] = dump:sub(pos) -- trailing zero ULEB
            return table.concat(parts)
        end

        local rec_end = pdata + size

        if rec_end - 1 > #dump then
            return nil
        end

        local flags = dump:byte(pdata)

        if flags == nil then
            return nil
        end

        parts[#parts + 1] = dump:sub(pos, pdata - 1)             -- lengthU
        parts[#parts + 1] = string.char(bit.band(flags, KEEP_MASK))
        parts[#parts + 1] = dump:sub(pdata + 1, rec_end - 1)     -- rest of pdata
        pos = rec_end
    end

    return table.concat(parts)
end

local function normalized_dump(fn)
    local ok, dumped = pcall(string.dump, fn)

    if not ok or type(dumped) ~= "string" then
        return nil
    end

    return normalize(dumped)
end

--- Snapshot all functions in a module export table.
--- Called once per module at startup; repeat calls for the same label append.
---@param label string  short module name for reports (e.g. "antidebug")
---@param tbl table      module export table
---@return integer count  number of functions placed under watch
function integrity.watch(label, tbl)
    assert(type(label) == "string" and #label > 0, "watch: label must be a non-empty string")
    assert(type(tbl) == "table", "watch: tbl must be a table")

    local count = 0

    for key, value in pairs(tbl) do
        if type(value) == "function" then
            -- Keep watched functions in the interpreter. Otherwise the JIT eventually
            -- patches loops (BC_FORL -> BC_ILOOP) and sets PROTO_ILOOP in the proto
            -- flags byte, causing verify to falsely report "code tampered". bcwrite
            -- reverts ILOOP back to FORL in bytecode but leaves the flag set.
            if jit and jit.off then
                pcall(jit.off, value)
            end

            local dumped = normalized_dump(value)

            if dumped then
                watched[#watched + 1] = {
                    label = label,
                    key = tostring(key),
                    tbl = tbl,
                    dump = dumped,
                }
                count = count + 1
            end
        end
    end

    return count
end

--- Remove all snapshots for a given label (for tests/reloads).
---@param label string
function integrity.unwatch(label)
    for i = #watched, 1, -1 do
        if watched[i].label == label then
            table.remove(watched, i)
        end
    end
end

--- Number of currently watched functions.
---@return integer
function integrity.count()
    return #watched
end

--- Offset of the first difference between two normalized dumps (for reporting
--- whether proto flags or bytecode diverged, and by how much size changed).
local function first_diff(a, b)
    local limit = math.min(#a, #b)

    for i = 1, limit do
        if a:byte(i) ~= b:byte(i) then
            return i
        end
    end

    if #a ~= #b then
        return limit + 1
    end

    return 0
end

--- Re-dump all snapshots and compare against their baselines.
---@return boolean detected  true if any mismatch is found
---@return string reason
function integrity.verify()
    if #watched == 0 then
        return false, "no functions under watch"
    end

    local mismatches = {}

    for _, entry in ipairs(watched) do
        local current = entry.tbl[entry.key]
        local clean = false

        if type(current) == "function" then
            local dumped = normalized_dump(current)
            if dumped and dumped == entry.dump then
                clean = true
            end
        end

        if not clean then
            local detail = " (" .. type(current) .. ")"

            if type(current) == "function" then
                local now = normalized_dump(current)

                if now then
                    local at = first_diff(entry.dump, now)
                    detail = string.format(" (%d vs %d bytes, differs at %d: 0x%02X vs 0x%02X)",
                        #entry.dump, #now, at, entry.dump:byte(at) or 0, now:byte(at) or 0)
                else
                    detail = " (no longer dumpable)"
                end
            end

            mismatches[#mismatches + 1] = entry.label .. "." .. entry.key .. detail
        end
    end

    if #mismatches > 0 then
        table.sort(mismatches)
        return true, "code tampered: " .. table.concat(mismatches, ", ")
    end

    return false, string.format("integrity verified (%d functions)", #watched)
end

-- Exposed for tests (fuzzing garbage and truncated dumps): it parses bytecode
-- manually, so bugs would either crash or silently accept junk. Not public API.
integrity._normalize = normalize

return integrity
