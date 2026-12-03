-- Numeric regions: the runs of a compiled program that a C dispatcher can run
-- on its own, without touching a table, a string or a call.
--
-- Why this exists (docs/audit-2026-12-02.md, П2): the VM is a Lua interpreter
-- and its ceiling was measured at ~2.6 million instructions/s, against 427
-- million for the same loop in C (dev/numrun). Moving the hot numeric runs into
-- the module is the first half of П2: the arithmetic of one region stops being
-- Lua source, and a numeric loop runs roughly ten times faster.
--
-- What a region may contain is decided here and nowhere else, and the rules are
-- strict on purpose -- a region that is even slightly wrong is a wrong program:
--
--   * only instructions whose whole effect is a number on the operand stack, a
--     number in a local or an upvalue, or a reference immediately consumed by
--     ASSIGN
--     (`x = ...` compiles to REFL/ASSIGN, not SETL, so a loop without them is
--     not a loop anyone writes). No calls, no tables, no strings, no globals,
--     no closures, no upvalues;
--   * every branch stays inside the region, except one conditional branch whose
--     target is the instruction right after it: that is the loop's exit;
--   * the operand stack is empty at the region's start, at its end and at every
--     branch target, and no instruction pops a value it did not push. That is
--     what lets C keep its own stack: the region never sees the interpreter's
--     stack, so it cannot corrupt it and cannot depend on it;
--   * a boolean (a comparison result) may only be consumed by a conditional
--     jump. A run that stored one into a local would hand `1` back where Lua had
--     `true`, so the type check refuses it;
--   * every local the region may read before writing it on *all* paths is an
--     "entry read": the runtime checks those are numbers before entering and
--     falls back to interpreting the region when one is not.
--
-- The fallback is not bolted on: the instructions stay in the payload, so a
-- region that bails is executed exactly as before. What a region buys is speed,
-- not secrecy -- and saying that out loud is cheaper than a document that
-- oversells it (see docs/native-num.md).
local M = {}

-- A region walks the same instruction set the interpreter does, restricted to
-- what is numeric. Operand stack entries are typed: NUM, BOOL or REF (a local
-- reference, which only ASSIGN may consume).
M.NUM, M.BOOL, M.REF = "num", "bool", "ref"

-- A slot is a local or an upvalue, and the C side must not care which: it is
-- handed one flat array of the slots the region touches. The kind rides in the
-- low bit of the slot id (index * 2 + kind, 0-based like every other operand),
-- and the runtime maps an id back to __locals or __up on the way in and out.
M.LOCAL, M.UPVALUE = 0, 1

local function slot_of(kind, index)
    if type(index) ~= "number" or index < 1 then return nil end
    -- VM operands are 1-based (`GETL 1` is the first local), the id is 0-based
    -- like every other operand the module reads.
    return (index - 1) * 2 + kind
end

-- Bounds that keep one bad program from turning into a slow build or a deep C
-- stack.
M.MIN_OPS = 6        -- shorter runs cost more to enter than they save
M.MAX_RUN = 4096     -- one scan never looks further than this
M.MAX_DEPTH = 16     -- operand stack depth the C side allocates

-- Operand position that holds a branch target, for the instructions a region
-- may contain. Everything else about control flow is linear.
M.BRANCH = { JMP = 2, JMPF = 2, FORTEST = 5 }

local function push(stack, delta, kind, slot)
    delta = delta + 1
    stack[delta] = { kind = kind, slot = slot }
    return delta
end

local function pop(stack, delta)
    local value = stack[delta]
    stack[delta] = nil
    return value, delta - 1
end

-- Static type and stack check for one instruction. Returns the new depth plus
-- the slots it reads and writes, or nil and a reason.
local function analyse(op, ins, stack, delta, depth_ok)
    local reads, writes, refs = {}, {}, {}
    local function read(slot)
        if type(slot) ~= "number" then return false end
        reads[#reads + 1] = slot
        return true
    end
    local function write(slot)
        if type(slot) ~= "number" then return false end
        writes[#writes + 1] = slot
        return true
    end
    local function need(kind)
        local top = stack[delta]
        if not top then return false end
        if kind and top.kind ~= kind then return false end
        return true
    end
    local top
    if op == "CONST" then
        if type(ins[2]) ~= "number" then return nil, "a non-numeric constant" end
        delta = push(stack, delta, M.NUM)
    elseif op == "GETL" or op == "GETU" then
        local slot = slot_of(op == "GETL" and M.LOCAL or M.UPVALUE, ins[2])
        if not slot or not read(slot) then return nil, "a local operand is not a number" end
        delta = push(stack, delta, M.NUM)
    elseif op == "SETL" or op == "SETU" then
        local slot = slot_of(op == "SETL" and M.LOCAL or M.UPVALUE, ins[2])
        if not need(M.NUM) then return nil, "a value of the wrong type is stored" end
        if not slot or not write(slot) then return nil, "a local operand is not a number" end
        _, delta = pop(stack, delta)
    elseif op == "REFL" or op == "REFU" then
        -- A reference is not a write: the local keeps its value until ASSIGN
        -- stores through the reference, so the dataflow must not count this as
        -- "the slot was written" or a read of a nil local would go unchecked.
        local slot = slot_of(op == "REFL" and M.LOCAL or M.UPVALUE, ins[2])
        if not slot then return nil, "a local operand is not a number" end
        refs[#refs + 1] = slot
        delta = push(stack, delta, M.REF, slot)
    elseif op == "ASSIGN" then
        local nt, ne = ins[2], ins[3]
        if type(nt) ~= "number" or type(ne) ~= "number" or nt ~= ne then
            return nil, "an assignment of " .. tostring(nt) .. " targets from " .. tostring(ne) .. " values"
        end
        if delta < ne * 2 then return nil, "the run pops more than it pushes" end
        for _ = 1, ne do
            if not need(M.NUM) then return nil, "a non-numeric value is assigned" end
            _, delta = pop(stack, delta)
        end
        for _ = 1, nt do
            top = stack[delta]
            if not top or top.kind ~= M.REF then return nil, "an assignment target is not a local" end
            writes[#writes + 1] = top.slot
            _, delta = pop(stack, delta)
        end
    elseif op == "NEG" then
        if not need(M.NUM) then return nil, "a value of the wrong type is negated" end
        _, delta = pop(stack, delta)
        delta = push(stack, delta, M.NUM)
    elseif op == "ADD" or op == "SUB" or op == "MUL" or op == "DIV" or op == "MOD" then
        if not need(M.NUM) then return nil, "a value of the wrong type is used" end
        _, delta = pop(stack, delta)
        if not need(M.NUM) then return nil, "a value of the wrong type is used" end
        _, delta = pop(stack, delta)
        delta = push(stack, delta, M.NUM)
    elseif op == "EQ" or op == "NE" or op == "LT" or op == "GT" or op == "LE" or op == "GE" then
        if not need(M.NUM) then return nil, "a value of the wrong type is compared" end
        _, delta = pop(stack, delta)
        if not need(M.NUM) then return nil, "a value of the wrong type is compared" end
        _, delta = pop(stack, delta)
        delta = push(stack, delta, M.BOOL)
    elseif op == "DUP" then
        top = stack[delta]
        if not top then return nil, "the run pops more than it pushes" end
        delta = push(stack, delta, top.kind, top.slot)
    elseif op == "SWAP" then
        if delta < 2 then return nil, "the run pops more than it pushes" end
        stack[delta], stack[delta - 1] = stack[delta - 1], stack[delta]
    elseif op == "POP" then
        if delta < 1 then return nil, "the run pops more than it pushes" end
        _, delta = pop(stack, delta)
    elseif op == "JMP" or op == "JMPF" then
        if op == "JMPF" then
            if not need(M.BOOL) then return nil, "a conditional jump without a boolean" end
            _, delta = pop(stack, delta)
        end
    elseif op == "FORINIT" then
        for _ = 1, 3 do
            if not need(M.NUM) then return nil, "a non-numeric loop bound" end
            _, delta = pop(stack, delta)
        end
        for pos = 2, 4 do
            local slot = slot_of(M.LOCAL, ins[pos])
            if not slot or not write(slot) then return nil, "a local operand is not a number" end
        end
    elseif op == "FORTEST" then
        for pos = 2, 4 do
            local slot = slot_of(M.LOCAL, ins[pos])
            if not slot or not read(slot) then return nil, "a local operand is not a number" end
        end
    elseif op == "FORINC" then
        local read_slot, write_slot = slot_of(M.LOCAL, ins[3]), slot_of(M.LOCAL, ins[2])
        if not read_slot or not read(read_slot) then return nil, "a local operand is not a number" end
        if not write_slot or not write(write_slot) then return nil, "a local operand is not a number" end
    else
        return nil, "instruction " .. tostring(op) .. " is not numeric"
    end
    if delta > M.MAX_DEPTH or delta < 0 then return nil, "the operand stack is out of range" end
    if delta > depth_ok then depth_ok = delta end
    -- A branch (and the region's exit, which is one) may only be taken from an
    -- empty stack: that is what makes the depth at every instruction
    -- independent of the path taken to it.
    if (op == "JMP" or op == "JMPF" or op == "FORTEST") and delta ~= 0 then
        return nil, "a branch leaves values on the stack"
    end
    return delta, reads, writes, refs
end

-- Walk one candidate region from `first`. Returns the region (already limited
-- to its longest empty-stacked prefix), or nil, the instruction it stopped at
-- and the reason -- so a test can say why a region was refused.
function M.scan(code, first)
    local n = #code
    local stack = {}
    local delta, depth = 0, 0
    local ops, order = {}, {}
    local reads, writes, refs, branches, depth_before = {}, {}, {}, {}, {}
    local last_balanced = 0
    local pc = first
    local stop_at = math.min(n, first + M.MAX_RUN - 1)
    local reason = "the run is not stack balanced"
    while pc <= stop_at do
        local ins = code[pc]
        local before = delta
        local target = nil
        local branch_pos = M.BRANCH[ins[1]]
        if branch_pos then
            target = ins[branch_pos]
            if type(target) ~= "number" or target < first or target > stop_at then
                reason = "a branch leaves the run"
                break
            end
        end
        local next_delta, op_reads, op_writes, op_refs = analyse(ins[1], ins, stack, delta, depth)
        if not next_delta then
            reason = op_reads
            break
        end
        delta = next_delta
        if delta > depth then depth = delta end
        ops[#ops + 1] = ins
        order[pc] = #ops
        reads[#reads + 1] = op_reads
        writes[#writes + 1] = op_writes
        refs[#refs + 1] = op_refs
        branches[#ops] = target
        depth_before[#ops] = before
        if delta == 0 then last_balanced = #ops end
        pc = pc + 1
    end
    if #ops == 0 then return nil, pc, reason end
    -- The region ends at the last instruction that leaves the stack empty: a
    -- scan that ran into a `return` after the loop's back edge must not take the
    -- first instruction of the exit path with it.
    local count = (delta == 0) and #ops or last_balanced
    if count == 0 then return nil, pc, "the run is not stack balanced" end
    for index = count + 1, #ops do
        ops[index], reads[index], writes[index], refs[index], branches[index], depth_before[index] = nil, nil, nil, nil, nil, nil
    end
    -- `order` maps a pc to the instruction's index inside the region, and it is
    -- what turns a branch target into a jump inside the region. After the run is
    -- cut to its longest empty-stacked prefix the map has to be rebuilt: the
    -- instructions that were dropped still had entries, and a branch at the end
    -- of the kept part points at one of them (a `for` loop's FORTEST exit does
    -- exactly that).
    local keep = {}
    for index = 1, count do keep[first + index - 1] = index end
    order = keep
    local last = first + count - 1
    for index = 1, count do
        target = branches[index]
        if target then
            if target > last + 1 then return nil, pc, "a branch leaves the region" end
            -- A target at `last + 1` is the region's exit: C stops and the
            -- interpreter continues at that token.
            if target <= last and depth_before[order[target]] ~= 0 then
                return nil, pc, "a branch target is not empty-stacked"
            end
        end
    end
    return {
        first = first,
        last = last,
        ops = ops,
        order = order,
        reads = reads,
        writes = writes,
        refs = refs,
        branches = branches,
        depth = math.max(depth, 1),
    }
end

-- The slots a region reads before writing them on every path. A forward
-- "definitely written" dataflow, because the conservative answer (every slot it
-- ever reads) would refuse every `for` loop: the index is written by FORINIT
-- inside the region and read by FORINC in the same region.
local function same_set(a, b)
    for slot in pairs(a) do if not b[slot] then return false end end
    for slot in pairs(b) do if not a[slot] then return false end end
    return true
end

function M.entry_reads(region)
    local ops = region.ops
    local n = #ops
    local all, slots = {}, {}
    for _, list in ipairs(region.reads) do
        for _, slot in ipairs(list) do
            if not all[slot] then all[slot] = true; slots[#slots + 1] = slot end
        end
    end
    for _, list in ipairs(region.writes) do
        for _, slot in ipairs(list) do
            if not all[slot] then all[slot] = true; slots[#slots + 1] = slot end
        end
    end
    for _, list in ipairs(region.refs) do
        for _, slot in ipairs(list) do
            if not all[slot] then all[slot] = true; slots[#slots + 1] = slot end
        end
    end
    table.sort(slots)
    region.slots = slots
    region.slot_index = {}
    for i, slot in ipairs(slots) do region.slot_index[slot] = i - 1 end
    local writes_of = {}
    for i = 1, n do
        local set = {}
        for _, slot in ipairs(region.writes[i]) do set[slot] = true end
        writes_of[i] = set
    end
    local succ, preds = {}, {}
    for i = 1, n do succ[i], preds[i] = {}, {} end
    for i = 1, n do
        local list = {}
        local op = ops[i][1]
        if op == "JMP" or op == "JMPF" then
            local target = region.order[region.branches[i]]
            if target then list[#list + 1] = target end
            if op ~= "JMP" then list[#list + 1] = i + 1 end
        elseif op == "FORTEST" then
            list[#list + 1] = i + 1
        else
            list[#list + 1] = i + 1
        end
        succ[i] = list
        for _, j in ipairs(list) do
            if j <= n and j >= 1 then preds[j][#preds[j] + 1] = i end
        end
    end
    local IN, OUT = {}, {}
    for i = 1, n do IN[i], OUT[i] = all, all end
    IN[1] = {}
    do
        local out = {}
        for slot in pairs(writes_of[1]) do out[slot] = true end
        OUT[1] = out
    end
    local changed = true
    local rounds = 0
    while changed and rounds < n + 8 do
        changed = false
        rounds = rounds + 1
        for i = 2, n do
            local next_in = {}
            if #preds[i] > 0 then
                for _, slot in ipairs(slots) do
                    local everywhere = true
                    for _, p in ipairs(preds[i]) do
                        if not OUT[p][slot] then everywhere = false break end
                    end
                    if everywhere then next_in[slot] = true end
                end
            end
            if not same_set(IN[i], next_in) then changed = true end
            IN[i] = next_in
            local out = {}
            for slot in pairs(next_in) do out[slot] = true end
            for slot in pairs(writes_of[i]) do out[slot] = true end
            if not same_set(OUT[i], out) then changed = true end
            OUT[i] = out
        end
    end
    local entry, seen = {}, {}
    for i = 1, n do
        for _, slot in ipairs(region.reads[i]) do
            if not IN[i][slot] and not seen[slot] then
                seen[slot] = true
                entry[#entry + 1] = slot
            end
        end
    end
    return entry
end

-- All regions of one prototype, in execution order.
function M.find(code)
    local regions = {}
    local pc, n = 1, #code
    while pc <= n do
        local region, stopped = M.scan(code, pc)
        if region and #region.ops >= M.MIN_OPS then
            region.entry = M.entry_reads(region)
            regions[#regions + 1] = region
            pc = region.last + 1
        else
            pc = math.max(pc + 1, stopped or (pc + 1))
        end
    end
    return regions
end

return M
