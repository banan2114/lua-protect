-- Superinstructions for the custom VM.
--
-- The compiler emits one instruction per primitive, so a recovered stream reads
-- like a stack machine: `GETL x; CONST "hp"; GETTABLE` is obviously "x.hp".
-- This pass replaces the runs that dominate real Lua code with single opcodes:
-- one instruction now performs what took two to five, and the operands of an
-- instruction no longer describe the work it does (a field read looks like a
-- bare `pop()` plus a constant).
--
-- Two families are emitted:
--
--   * fused reads -- `GTABL slot key` replaces the whole "local.field" run;
--   * carry reads -- the base object goes through a hidden register (`LDCR`),
--     the consumer (`GTABCR key`) never touches the stack, and the carrier can
--     be hoisted a few instructions away from its consumer. A stack simulator
--     sees a push out of nowhere; the value is neither an operand nor on the
--     stack, it is interpreter state.
--
-- Which superinstructions a build offers is decided by the build's RNG, so the
-- instruction set of one release does not decode another.
local M = {}

-- Operand position (1-based, inside the instruction table) that holds a branch
-- target. Shared with the emitter and with block shuffling: both have to know
-- every branch, including the fused ones.
M.JUMP_POS = {
    JMP = 2, JMPF = 2, JMPF_KEEP = 2, JMPTRUE_KEEP = 2,
    FORTEST = 5, ITERN = 6, ITERNF = 6,
    EQBR = 2, NEBR = 2, LTBR = 2, GTBR = 2, LEBR = 2, GEBR = 2,
}

local ARITH = {
    ADD = "+", SUB = "-", MUL = "*", DIV = "/", MOD = "%", POW = "^", CONCAT = "..",
}

local COMPARE = {
    EQ = "==", NE = "~=", LT = "<", GT = ">", LE = "<=", GE = ">=",
}

-- LuaJIT randomises string hashing per process, so `pairs` order is not stable
-- and a fixed seed would not reproduce a build. Everything that feeds the RNG
-- or the rule order is walked in sorted order instead.
local function sorted_keys(map)
    local keys = {}
    for key in pairs(map) do keys[#keys + 1] = key end
    table.sort(keys)
    return keys
end

local ARITH_ORDER = sorted_keys(ARITH)
local COMPARE_ORDER = sorted_keys(COMPARE)

-- Instructions whose execution only reads values: carrying the lead of a fused
-- read across them cannot change what the lead observes, and none of them can
-- enter the frame from a branch (a branch into the gap would skip the lead).
M.TRANSPARENT = {
    CONST = true, STR = true, GETL = true, GETU = true, GETG = true,
    GETTABLE = true, NEWTABLE = true, DUP = true, SWAP = true, POP = true,
    NIL = true, LEN = true, NOT = true, NEG = true, REFT = true,
    ADD = true, SUB = true, MUL = true, DIV = true, MOD = true, POW = true, CONCAT = true,
    EQ = true, NE = true, LT = true, GT = true, LE = true, GE = true,
    GTABK = true, GTABKS = true, GTABL = true, GTABLS = true, GTABU = true, GTABUS = true,
    GTABG = true, GTABGS = true, GTABLLS = true, REFTK = true, REFTS = true,
}

-- Rebuild a virtualised literal from its pool descriptor. The STR handler and
-- every key-carrying superinstruction go through this one generator, so the
-- descriptor format cannot drift between them.
function M.literal_stmt(idx, target, cache, tag)
    tag = tag or ""
    local d, sel, q, ln, off, s, t, j =
        "d" .. tag, "sel" .. tag, "q" .. tag, "ln" .. tag,
        "off" .. tag, "s" .. tag, "t" .. tag, "j" .. tag
    local sel_stmts = "local " .. sel .. "=" .. d .. "%256 " ..
        "local " .. q .. "=(" .. d .. "-" .. sel .. ")/256 local " .. ln .. "=" .. q .. "%8192 " ..
        "local " .. off .. "=(" .. q .. "-" .. ln .. ")/8192 " ..
        "local " .. s .. "=__vpool:sub(" .. off .. "+1," .. off .. "+" .. ln .. ") local " .. t .. "={} " ..
        "for " .. j .. "=1," .. ln .. " do " .. t .. "[" .. j .. "]=string.char((" .. s .. ":byte(" .. j ..
        ")-" .. sel .. "-((" .. off .. "+" .. j .. ")*11)%256)%256) end " ..
        "local v" .. tag .. "=table.concat(" .. t .. ") "
    local unfold = "local " .. d .. "=__vdesc[" .. idx .. "] " .. sel_stmts
    if not cache then
        return unfold .. "local " .. target .. "=v" .. tag .. " "
    end
    return "local " .. d .. "=__vdesc[" .. idx .. "] local " .. target .. "=__vcache[" .. idx .. "] " ..
        "if " .. target .. "==nil then " .. sel_stmts ..
        target .. "=v" .. tag .. " __vcache[" .. idx .. "]=" .. target .. " __vq[#__vq+1]=" .. idx ..
        " if #__vq>__VLIMIT then __vcache[table.remove(__vq,1)]=nil end end "
end

-- Fused operand positions that hold a constant key and therefore have to be
-- rewritten at encode time (pool descriptor when strings are virtualised, a
-- constant index otherwise), exactly like the CONST operand.
M.KEY_POS = {
    GTABK = { 2 }, GTABKS = { 2 },
    GTABL = { 3 }, GTABLS = { 3 }, GTABU = { 3 }, GTABUS = { 3 },
    GTABG = { 3 }, GTABGS = { 3 }, GTABLLS = { 3, 4 },
    REFTK = { 2 }, REFTS = { 2 },
    GTABCR = { 2 }, GTABCRS = { 2 }, GTABUR = { 2 }, GTABURS = { 2 },
}

-- Instructions whose key operand is a pool descriptor (the "S" forms). Every
-- other key operand is a plain constant index, like a CONST operand.
M.POOLED = {
    GTABKS = true, GTABLS = true, GTABUS = true, GTABGS = true, GTABLLS = true,
    REFTS = true, GTABCRS = true, GTABURS = true,
}

-- Operand positions that hold a global name. Like GETG's operand it becomes a
-- constant index (the name table is not virtualised: the runtime needs a key to
-- look the global up).
M.INTERN_POS = { GTABG = { 2 }, GTABGS = { 2 } }

local function rule(spec) return spec end

-- The catalogue. `build(ins, ctx)` turns a matched run into the fused
-- instruction plus, when the rule allows it, a carry pair; `ctx.pooled` is true
-- when the build virtualises strings, so a string key travels as a descriptor.
local function catalogue_rules(ctx)
    local pooled = ctx.pooled
    local rules = {}

    -- local.field.field (both keys are strings, so both can be pool entries)
    if pooled then
        rules[#rules + 1] = rule{
            group = "index",
            pattern = { "GETL", "CONST", "GETTABLE", "CONST", "GETTABLE" },
            build = function(ins)
                if type(ins[2][2]) ~= "string" or type(ins[4][2]) ~= "string" then return nil end
                return { fused = { "GTABLLS", ins[1][2], ins[2][2], ins[4][2] } }
            end,
        }
    end

    rules[#rules + 1] = rule{
        group = "index",
        pattern = { "GETL", "CONST", "GETTABLE" },
        build = function(ins)
            local key = ins[2][2]
            local use_pool = pooled and type(key) == "string"
            local fused = { use_pool and "GTABLS" or "GTABL", ins[1][2], key }
            return {
                fused = fused,
                carry = {
                    lead = { "LDCR", ins[1][2] },
                    consumer = { use_pool and "GTABCRS" or "GTABCR", key },
                },
            }
        end,
    }

    rules[#rules + 1] = rule{
        group = "index",
        pattern = { "GETU", "CONST", "GETTABLE" },
        build = function(ins)
            local key = ins[2][2]
            local use_pool = pooled and type(key) == "string"
            local fused = { use_pool and "GTABUS" or "GTABU", ins[1][2], key }
            return {
                fused = fused,
                carry = {
                    lead = { "LDCRU", ins[1][2] },
                    consumer = { use_pool and "GTABURS" or "GTABUR", key },
                },
            }
        end,
    }

    rules[#rules + 1] = rule{
        group = "index",
        pattern = { "GETG", "CONST", "GETTABLE" },
        build = function(ins)
            local key = ins[2][2]
            local use_pool = pooled and type(key) == "string"
            return { fused = { use_pool and "GTABGS" or "GTABG", ins[1][2], key } }
        end,
    }

    rules[#rules + 1] = rule{
        group = "index",
        pattern = { "CONST", "GETTABLE" },
        build = function(ins)
            local key = ins[1][2]
            local use_pool = pooled and type(key) == "string"
            return { fused = { use_pool and "GTABKS" or "GTABK", key } }
        end,
    }

    rules[#rules + 1] = rule{
        group = "ref",
        pattern = { "CONST", "REFT" },
        build = function(ins)
            local key = ins[1][2]
            local use_pool = pooled and type(key) == "string"
            return { fused = { use_pool and "REFTS" or "REFTK", key } }
        end,
    }

    rules[#rules + 1] = rule{
        group = "call",
        pattern = { "CALLM", "POP" },
        build = function(ins) return { fused = { "CALLP", ins[1][2] } } end,
    }

    -- Compare and branch in one instruction: no boolean is ever materialised,
    -- so the "compare then test" shape a decompiler recognises is gone.
    for _, cmp in ipairs(COMPARE_ORDER) do
        rules[#rules + 1] = rule{
            group = "branch",
            pattern = { cmp, "JMPF" },
            build = function(ins) return { fused = { cmp .. "BR", ins[2][2] } } end,
        }
    end

    for _, op in ipairs(ARITH_ORDER) do
        rules[#rules + 1] = rule{
            group = "arith",
            pattern = { "GETL", "GETL", op },
            build = function(ins)
                return {
                    fused = { op .. "LL", ins[1][2], ins[2][2] },
                    carry = {
                        lead = { "LDCR", ins[1][2] },
                        consumer = { op .. "CR", ins[2][2] },
                    },
                    -- Two dispatches instead of one: cheap enough for reads,
                    -- not worth it for every sum, so arithmetic carries stay a
                    -- minority variant.
                    carry_pct = 20,
                }
            end,
        }
    end

    return rules
end

-- Runtime handler bodies for every superinstruction the catalogue can emit.
-- `lit(idx, tag)` rebuilds a pool literal into `k<tag>`.
local function handler_bodies(lit)
    local map = {
        GTABK = "local t=pop() push(t[__getconst(a)])",
        GTABKS = lit("a", 1) .. "local t=pop() push(t[k1])",
        GTABL = "local t=__locals[a].v push(t[__getconst(b)])",
        GTABLS = lit("b", 1) .. "local t=__locals[a].v push(t[k1])",
        GTABU = "push(__up[a].v[__getconst(b)])",
        GTABUS = lit("b", 1) .. "push(__up[a].v[k1])",
        GTABG = "push(__getglobal(__frame,__getconst(a))[__getconst(b)])",
        GTABGS = lit("b", 1) .. "push(__getglobal(__frame,__getconst(a))[k1])",
        GTABLLS = lit("b", 1) .. lit("c", 2) .. "local t=__locals[a].v push(t[k1][k2])",
        REFTK = "local t=pop() push({k=3,t=t,n=__getconst(a)})",
        REFTS = lit("a", 1) .. "local t=pop() push({k=3,t=t,n=k1})",
        CALLP = "local args=values(a) local fn=pop() local _=fn(__unpack(args,1,args.n))",
        -- Carry pair: the base object lives in __cr, not on the stack.
        LDCR = "__cr=__locals[a].v",
        LDCRU = "__cr=__up[a].v",
        GTABCR = "local t=__cr push(t[__getconst(a)])",
        GTABCRS = lit("a", 1) .. "push(__cr[k1])",
        GTABUR = "push(__cr[__getconst(a)])",
        GTABURS = lit("a", 1) .. "push(__cr[k1])",
    }
    for name, op in pairs(COMPARE) do
        map[name .. "BR"] = "local y,x=pop(),pop() if not (x" .. op .. "y) then __pc=a end"
    end
    for name, op in pairs(ARITH) do
        map[name .. "LL"] = "local y=__locals[b].v local x=__locals[a].v push(x" .. op .. "y)"
        map[name .. "CR"] = "local y=__locals[a].v push(__cr" .. op .. "y)"
    end
    return map
end

--- What each superinstruction does to the operand stack, for the passes that
-- read the fused stream and are not the VM: a pass that models the stack (the
-- boundary proof in numeric.lua) stops at an instruction it has no effect for,
-- and a fused read would look like a push out of nowhere. A fused read takes
-- its operands from the instruction and pushes one value; a carry consumer takes
-- the base from interpreter state and pushes one; a compare-branch consumes the
-- two values it compares. Nothing here is a call -- CALLP is dispatched as a call
-- by the same pass.
local STACK = {
    GTABK = { 1, 1 }, GTABKS = { 1, 1 }, REFTK = { 1, 1 }, REFTS = { 1, 1 },
    GTABL = { 0, 1 }, GTABLS = { 0, 1 }, GTABU = { 0, 1 }, GTABUS = { 0, 1 },
    GTABG = { 0, 1 }, GTABGS = { 0, 1 }, GTABLLS = { 0, 1 },
    LDCR = { 0, 0 }, LDCRU = { 0, 0 },
    GTABCR = { 0, 1 }, GTABCRS = { 0, 1 }, GTABUR = { 0, 1 }, GTABURS = { 0, 1 },
}
for _, op in ipairs(ARITH_ORDER) do
    STACK[op .. "LL"] = { 0, 1 }
    STACK[op .. "CR"] = { 0, 1 }
end
for _, op in ipairs(COMPARE_ORDER) do STACK[op .. "BR"] = { 2, 0 } end
M.STACK = STACK

-- Build this build's superinstruction set.
--- opts: { rng = fn(1..n), pooled = bool, cache = bool, offer = fn(group, pct) }
---@return table catalogue
function M.catalogue(opts)
    local rng = opts.rng or function() return 1 end
    local ctx = { pooled = opts.pooled and true or false }

    local function offered(group, pct)
        if opts.offer then return opts.offer(group, pct) end
        return rng(100) <= pct
    end

    local all = catalogue_rules(ctx)
    -- Coverage per build is deliberately partial: a deobfuscator written for
    -- one release meets a different instruction set in the next. The order is
    -- fixed so the RNG stream (and therefore the build) reproduces from a seed.
    -- A group that is offered but does not match costs nothing (the value
    -- filter below drops it), so the offer rates are high and the per-build
    -- variation comes from the value jitter and from the opcode budget.
    local chance = { { "index", 100 }, { "ref", 90 }, { "call", 88 }, { "branch", 95 }, { "arith", 95 } }
    local keep_group = {}
    local any = false
    for _, entry in ipairs(chance) do
        keep_group[entry[1]] = offered(entry[1], entry[2])
        any = any or keep_group[entry[1]]
    end
    if not any then keep_group.index = true end

    -- Opcode budget. Every extra opcode is another compare in the dispatch
    -- chain, and the chain is walked on every instruction, so a build spends a
    -- fixed number of slots on superinstructions and fills the rest of the
    -- space with decoys as before. Which of the offered rules make the cut is
    -- part of the per-build variation.
    local limit = tonumber(opts.limit) or 16
    local offered_rules = {}
    for _, r in ipairs(all) do
        if keep_group[r.group] then offered_rules[#offered_rules + 1] = r end
    end

    -- Rank the offered rules by how much they actually save in THIS program:
    -- `matches * (pattern - 1)` instructions removed per opcode spent. A rule
    -- that never matches would only lengthen the dispatch chain, and the chain
    -- is walked on every instruction, so the ranking keeps the pass a win on
    -- code it does not fit (no field reads, no branches, ...).
    -- A run inside a loop body is worth far more than one that executes once:
    -- fusing it removes a dispatch per iteration, while an unused opcode makes
    -- every dispatch a little slower. Backward jumps delimit the loops.
    local hot_maps = {}
    for index, proto in ipairs(opts.protos or {}) do
        local code = proto.code
        local hot = {}
        for pc, ins in ipairs(code) do
            local pos = M.JUMP_POS[ins[1]]
            local target = pos and ins[pos]
            if type(target) == "number" and target >= 1 and target < pc then
                for i = target, pc do hot[i] = true end
            end
        end
        hot_maps[index] = hot
    end

    local ranked = {}
    for _, r in ipairs(offered_rules) do
        local value = 0
        for index, proto in ipairs(opts.protos or {}) do
            local code, hot = proto.code, hot_maps[index]
            local i = 1
            while i + #r.pattern - 1 <= #code do
                local hit = true
                for k = 1, #r.pattern do
                    if code[i + k - 1][1] ~= r.pattern[k] then hit = false break end
                end
                if hit then
                    value = value + (#r.pattern - 1) * (hot[i] and 10 or 1)
                    i = i + #r.pattern
                else
                    i = i + 1
                end
            end
        end
        local cost = #M.opnames(r)
        -- Jitter: two builds rank near-equal rules differently, so the set
        -- that fits the budget is still build-specific.
        if value > 0 then value = value * (60 + rng(81)) end
        ranked[#ranked + 1] = { rule = r, cost = cost, value = value }
    end
    table.sort(ranked, function(a, b)
        local av, bv = a.value / a.cost, b.value / b.cost
        if av ~= bv then return av > bv end
        return a.cost < b.cost
    end)
    if opts.trace then opts.trace(ranked) end
    local rules, spent = {}, 0
    for _, entry in ipairs(ranked) do
        -- value == 0 means the rule never matches in this program. Installing
        -- it would only lengthen the dispatch chain, so the build falls back to
        -- the plain instruction stream instead.
        if entry.value > 0 and entry.cost > 0 and spent + entry.cost <= limit then
            rules[#rules + 1] = entry.rule
            spent = spent + entry.cost
        end
    end
    -- Keep the rule order stable (longest pattern first) so the matcher is
    -- deterministic regardless of the ranking.
    table.sort(rules, function(a, b) return #a.pattern > #b.pattern end)

    local capture = {}
    local function lit(idx, tag)
        return M.literal_stmt(idx, "k" .. tag, opts.cache ~= false, tostring(tag))
    end
    for name, body in pairs(handler_bodies(lit)) do capture[name] = body end

    -- Only the handlers of rules actually offered are installed; the rest stay
    -- out of the dispatch chain.
    local used = {}
    for _, r in ipairs(rules) do
        for _, name in ipairs(M.opnames(r)) do used[name] = true end
    end
    local handlers = {}
    for _, name in ipairs(sorted_keys(capture)) do
        if used[name] then handlers[name] = capture[name] end
    end

    return {
        rules = rules,
        handlers = handlers,
        carry_pct = opts.carry_pct or 50,
        hoist = opts.hoist or 3,
    }
end

--- Opcode names a rule can emit (both the pooled and the constant form).
function M.opnames(r)
    local names = {}
    local seen = {}
    local function add(n) if n and not seen[n] then seen[n] = true; names[#names + 1] = n end end
    -- Build with a string key and with a numeric key to collect both variants.
    local cases = { { strings = true, key = "k" }, { strings = false, key = 1 } }
    for _, case in ipairs(cases) do
        local ins = {}
        for i = 1, #r.pattern do ins[i] = { r.pattern[i], case.key } end
        -- Slot operands must be numbers even when probing the string form.
        local ok, built = pcall(r.build, ins, { pooled = case.strings })
        if ok and built then
            add(built.fused and built.fused[1])
            if built.carry then
                add(built.carry.lead and built.carry.lead[1])
                add(built.carry.consumer and built.carry.consumer[1])
            end
        end
    end
    return names
end

--- Fuse instruction runs. Returns the rewritten code, its line table and stats.
--- opts: { rules, rng, carry_pct, hoist }
function M.fuse(code, lines, opts)
    local rules = opts.rules or {}
    local rng = opts.rng or function() return 1 end
    local n = #code
    local stats = { before = n, after = n, fused = 0, carry = 0, skipped = 0 }

    -- pcs the caller wants left as they are: a numeric region is handed to the
    -- C dispatcher as a run of primitive instructions, so a fused form of the
    -- same arithmetic would take it out of the region's reach.
    local frozen = opts.frozen
    local is_target, hot = {}, {}
    for pc = 1, n do
        local ins = code[pc]
        local pos = M.JUMP_POS[ins[1]]
        local target = pos and ins[pos]
        if type(target) == "number" then
            is_target[target] = true
            -- Backward jump: [target, pc] is a loop body, i.e. code that runs
            -- more than once. A carry pair costs two dispatches where the
            -- fused form costs one, which is free in cold code and not free
            -- here.
            if target >= 1 and target < pc then
                for i = target, pc do hot[i] = true end
            end
        end
    end

    -- Pass 1: match runs.
    local units, pc = {}, 1
    while pc <= n do
        local chosen
        for _, r in ipairs(rules) do
            local len = #r.pattern
            if pc + len - 1 <= n then
                local ok = true
                for k = 1, len do
                    local at = pc + k - 1
                    if code[at][1] ~= r.pattern[k] or (k > 1 and is_target[at])
                        or (frozen and frozen[at]) then
                        ok = false
                        break
                    end
                end
                if ok then
                    local ins = {}
                    for k = 1, len do ins[k] = code[pc + k - 1] end
                    local ok2, built = pcall(r.build, ins)
                    if ok2 and built then chosen = { first = pc, last = pc + len - 1, built = built } end
                end
            end
            if chosen then break end
        end
        if chosen then
            units[#units + 1] = chosen
            pc = chosen.last + 1
        else
            local ins = code[pc]
            units[#units + 1] = {
                first = pc, last = pc,
                built = { fused = ins },
                transparent = M.TRANSPARENT[ins[1]] and true or false,
            }
            pc = pc + 1
        end
    end

    for _, u in ipairs(units) do
        local op = u.built.fused[1]
        local carry = u.built.carry
        local share = u.built.carry_pct or opts.carry_pct or 50
        local roll = rng(100)
        local use_carry = carry ~= nil and u.first < u.last and not hot[u.first] and roll <= share
        if use_carry then
            u.carry = carry
            u.transparent = false
            stats.carry = stats.carry + 1
        else
            u.transparent = u.transparent or (M.TRANSPARENT[op] and true or false)
            if u.first ~= u.last then stats.fused = stats.fused + 1 end
        end
    end

    -- Pass 2: place carry leads. A lead may travel back over instructions that
    -- cannot change the value it reads and that no branch can enter -- that is
    -- what makes the carry stateful: the consumer is no longer next door.
    local inject = {}
    local hoist = opts.hoist or 3
    for i, u in ipairs(units) do
        if u.carry then
            if is_target[u.first] then
                inject[i] = u.carry.lead
            else
                local want = rng(hoist + 1) - 1
                local placed = 0
                for k = i - 1, math.max(1, i - want), -1 do
                    local prev = units[k]
                    if not (prev.transparent and not is_target[prev.first] and not inject[k]) then break end
                    placed = placed + 1
                end
                if placed > 0 then
                    inject[i - placed] = u.carry.lead
                else
                    inject[i] = u.carry.lead
                end
            end
        end
    end

    -- Pass 3: emit.
    local out, out_lines = {}, {}
    local map = {}
    local function emit(ins, line)
        -- Always a fresh table: branch retargeting mutates operands in place and
        -- must not reach back into the compiler's code.
        local copy = { ins[1] }
        for j = 2, #ins do copy[j] = ins[j] end
        out[#out + 1] = copy
        out_lines[#out] = line or 0
        return #out
    end
    for i, u in ipairs(units) do
        local line = lines and lines[u.first]
        if inject[i] then
            local at = emit(inject[i], line)
            if u.carry then map[u.first] = at end
        end
        local body = u.carry and u.carry.consumer or u.built.fused
        local at = emit(body, line)
        for j = u.first, u.last do map[j] = map[j] or at end
        if u.carry and not inject[i] then map[u.first] = at end
    end
    stats.after = #out

    -- Pass 4: retarget branches. Every target is either a unit start or past
    -- the end (a run of fused instructions never hides an entry point).
    for _, ins in ipairs(out) do
        local pos = M.JUMP_POS[ins[1]]
        if pos then
            local target = ins[pos]
            local mapped = map[target]
            if not mapped then
                if target == n + 1 then
                    mapped = #out + 1
                else
                    error("luavm: superinstruction lost a branch target " .. tostring(target), 0)
                end
            end
            ins[pos] = mapped
        end
    end

    return out, out_lines, stats
end

return M
