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
local function analyse(op, ins, stack, delta)
    local reads, writes, refs = {}, {}, {}
    local _ -- the popped value, when the instruction does not need it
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
        local next_delta, op_reads, op_writes, op_refs = analyse(ins[1], ins, stack, delta)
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
    for pc in pairs(order) do order[pc] = nil end
    for index = 1, count do order[first + index - 1] = index end
    local last = first + count - 1
    for index = 1, count do
        local target = branches[index]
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
    local preds = {}
    for i = 1, n do preds[i] = {} end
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

-- ---------------------------------------------------------------------------
-- Proving the entry reads numbers
--
-- A region runs in C only when every slot it reads before writing holds a
-- number; otherwise the interpreter takes it back (that is the fallback, and it
-- is why the instructions stay in the payload). Hiding the instructions from
-- the payload removes that way out, so the builder has to know before the build
-- -- not the program, not the user -- that the check cannot fail.
--
-- The proof looks at the straight-line block that falls into the region: the
-- run of instructions from the last branch or jump target up to the region's
-- first instruction. Inside one such block nothing can be skipped and nothing
-- can arrive from the side, so a value watched being pushed is the value the
-- instruction pops. Anything the simulation does not recognise ends the block
-- and the region stays visible: a region that is not proven costs speed, a
-- region that is wrong costs the program.
local PROVEN = "num"

-- Everything a block may contain, as { pops, pushes }. A missing opcode is not
-- a guess: it ends the block.
local EFFECT = {
    CONST = { 0, 1 }, NIL = { 0, 1 }, STR = { 0, 1 },
    GETL = { 0, 1 }, GETU = { 0, 1 }, GETG = { 0, 1 },
    REFL = { 0, 1 }, REFU = { 0, 1 }, REFG = { 0, 1 }, REFT = { 2, 1 },
    NEWTABLE = { 0, 1 }, GETTABLE = { 2, 1 },
    SETL = { 1, 0 }, SETU = { 1, 0 }, SETG = { 1, 0 },
    SETTABLE_KEEP = { 2, 0 }, SETLISTM_KEEP = { 2, 0 },
    DUP = { 0, 1 }, SWAP = { 2, 2 }, POP = { 1, 0 },
    NEG = { 1, 1 }, NOT = { 1, 1 }, LEN = { 1, 1 },
    ADD = { 2, 1 }, SUB = { 2, 1 }, MUL = { 2, 1 }, DIV = { 2, 1 }, MOD = { 2, 1 },
    POW = { 2, 1 }, CONCAT = { 2, 1 },
    BAND = { 2, 1 }, BOR = { 2, 1 }, BXOR = { 2, 1 }, SHL = { 2, 1 }, SHR = { 2, 1 }, BNOT = { 1, 1 },
    EQ = { 2, 1 }, NE = { 2, 1 }, LT = { 2, 1 }, GT = { 2, 1 }, LE = { 2, 1 }, GE = { 2, 1 },
    FORINIT = { 3, 0 }, FORINC = { 0, 0 }, FORTEST = { 0, 0 }, NEWCELL = { 0, 0 },
    INITLOCALS = { 0, 0 },
    -- Fused forms that push a number, and the ones that only move it aside.
    LDCR = { 0, 0 }, LDCRU = { 0, 0 },
}

-- Results that are numbers whatever went in. CONCAT is not among them: `..`
-- builds a string, and a string is exactly what the region cannot hold.
local NUMERIC_RESULT = {
    ADD = true, SUB = true, MUL = true, DIV = true, MOD = true, POW = true,
    BAND = true, BOR = true, BXOR = true, SHL = true, SHR = true, BNOT = true,
}
do
    for _, op in ipairs({ "ADD", "SUB", "MUL", "DIV", "MOD", "POW", "CONCAT" }) do
        EFFECT[op .. "LL"] = { 0, 1 }
        EFFECT[op .. "CR"] = { 0, 1 }
        if op ~= "CONCAT" then NUMERIC_RESULT[op .. "LL"], NUMERIC_RESULT[op .. "CR"] = true, true end
    end
end

-- Branch operands of every instruction that ends a block by jumping. Return and
-- a tail call end it too, and so does a jump target: a block that can be entered
-- from the side has an operand stack the simulation did not see.
local BLOCK_BRANCH = {
    JMP = 2, JMPF = 2, JMPF_KEEP = 2, JMPTRUE_KEEP = 2, FORTEST = 5,
    ITERN = 6, ITERNF = 6,
    EQBR = 2, NEBR = 2, LTBR = 2, GTBR = 2, LEBR = 2, GEBR = 2,
}
local BLOCK_ENDS = { RETURN = true, TAILCALL = true }

local function is_branch(op) return BLOCK_BRANCH[op] ~= nil end
local function ends_block(op) return BLOCK_ENDS[op] or is_branch(op) end

-- How deep the simulation remembers: an operand stack longer than this has
-- values below the window, and a pop from below it is an unknown, not a guess.
local WINDOW = 12

-- Run the block that falls into `first` and return the slots it proved numeric
-- at the end, or nil when the block cannot be modelled at all.
local function prove_block(code, first, into, seeds)
    local start = first
    while start > 1 do
        local pc = start - 1
        if ends_block(code[pc][1]) or into[pc] then break end
        start = pc
    end
    local stack, depth = {}, 0
    local facts = {}
    -- What already holds on the way in: parameters the boundary proof handed
    -- over (numeric.boundary). The block cannot unlearn them by not writing the
    -- slot -- but it does learn when it writes something else there.
    if seeds then
        -- The boundary proof names local slots; a fact is keyed by a slot id,
        -- the same flat numbering the C side is handed.
        for slot in pairs(seeds) do facts[slot_of(M.LOCAL, slot)] = true end
    end
    local function spush(kind)
        depth = depth + 1
        stack[depth] = kind
        if depth > WINDOW then stack[depth - WINDOW] = nil end
    end
    local function spop()
        local kind = depth > 0 and stack[depth] or nil
        if depth > 0 then stack[depth] = nil; depth = depth - 1 end
        return kind
    end
    for pc = start, first - 1 do
        local ins = code[pc]
        local op = ins[1]
        local effect = EFFECT[op]
        if not effect then return nil, "instruction " .. tostring(op) .. " is not modelled" end
        local pops, pushes = effect[1], effect[2]
        if op == "INITLOCALS" then
            -- `local a, b = ...`: the pushed values in order, so the list is
            -- consumed from the top of the stack down.
            local slots, count = ins[2], ins[3]
            if type(slots) ~= "table" or type(count) ~= "number" then return nil, "INITLOCALS is malformed" end
            local values = {}
            for i = count, 1, -1 do values[i] = spop() end
            for i = 1, #slots do
                if values[i] == PROVEN then facts[slot_of(M.LOCAL, slots[i])] = true
                else facts[slot_of(M.LOCAL, slots[i])] = nil end
            end
        else
            local popped = {}
            for i = pops, 1, -1 do popped[i] = spop() end
            -- NEWCELL rebinds the cell around the same value, so it has no case
            -- of its own here: nothing to learn, nothing lost.
            if op == "SETL" or op == "SETU" then
                local kind = op == "SETL" and M.LOCAL or M.UPVALUE
                local slot = slot_of(kind, ins[2])
                if slot and popped[1] == PROVEN then facts[slot] = true else facts[slot] = nil end
            elseif op == "FORINIT" then
                -- FORINIT pops step, limit, start and stores them in the three
                -- control slots; all three keep the type they arrived with.
                local slots = { ins[2], ins[3], ins[4] }
                for i = 1, 3 do
                    local slot = slot_of(M.LOCAL, slots[i])
                    if slot and popped[i] == PROVEN then facts[slot] = true else facts[slot] = nil end
                end
            end
            for i = 1, pushes do
                local kind = nil
                if NUMERIC_RESULT[op] then kind = PROVEN
                elseif op == "CONST" and type(ins[2]) == "number" then kind = PROVEN
                elseif op == "NEG" and popped[1] == PROVEN then kind = PROVEN end
                spush(kind)
            end
        end
    end
    return facts
end

-- True when the region may be entered only by falling into it, or by going
-- round its own back edge -- the two ways the proof above accounts for.
local function single_entry(code, region, into)
    local first, last = region.first, region.last
    for _, source in ipairs(into[first] or {}) do
        if source ~= first - 1 and (source < first or source > last) then return false end
    end
    return not ends_block(code[first - 1][1])
end

-- Mark the regions whose entry reads are proven numbers. Only these may have
-- their instructions taken out of the payload (see docs/native-num.md).
function M.mark_exact(code, regions, seeds)
    local into = {}
    for pc = 1, #code do
        local pos = BLOCK_BRANCH[code[pc][1]]
        local target = pos and code[pc][pos]
        if type(target) == "number" then
            into[target] = into[target] or {}
            local list = into[target]
            list[#list + 1] = pc
        end
    end
    local count = 0
    for _, region in ipairs(regions) do
        if region.first > 1 and single_entry(code, region, into) then
            local facts = prove_block(code, region.first, into, seeds)
            if facts then
                local exact = true
                for _, slot in ipairs(region.entry) do
                    if not facts[slot] then exact = false break end
                end
                region.exact = exact or nil
                if exact then count = count + 1 end
            end
        end
    end
    return count
end

-- ---------------------------------------------------------------------------
-- Boundary proof: parameters that every caller passes a number
--
-- `for i = 1, n do ... end` is the loop everyone writes, and `n` is a
-- parameter: the proof above stops at the edge of the function, because nothing
-- inside it says what the caller passed. This proof crosses that edge and no
-- further. A local function that is stored in a local, whose value is only ever
-- read in order to be called, and whose every call passes a number in one
-- position -- that position is a number in every run of the function, so a
-- region reading it can be hidden.
--
-- Why it has to be this careful. Hiding a region takes the fallback away, so
-- "the argument is a number" has to hold in every run, including the runs nobody
-- wrote: a call through a table, through a function that captured the local,
-- through an upvalue. The value is therefore followed from the moment the
-- closure is created until the moment it is called, and one use the walk cannot
-- name drops the prototype -- a function with an unknown caller is a function
-- with unknown arguments.
--
-- The walk is prove_block's straight-line walk with more kinds on the operand
-- stack: a closure of a known prototype, a reference to a local, the marker a
-- call leaves for its multiple results. Instructions that only move values are
-- modelled; anything else ends the block, and a block that cannot be walked is
-- evidence for nothing.
-- What the walk can find on its stack besides a number: a closure of a known
-- prototype, a reference to a local, and the marker a call leaves for its
-- multiple results.
local CLOSURE_TAG = "closure:"
local MULTI_TAG = "multi"
local REF_TAG = "ref:"
-- A reference to a table field: `ASSIGN` through it stores into the table, and
-- no local changes, so it is not the "any local may have changed" case below.
local TABLE_REF_TAG = "tref"

-- CALLP is CALLM followed by POP, fused by superops: a call whose result is
-- thrown away. It is still a call, and still a place a closure can be called
-- from or handed to.
local CALL_OPS = { CALL1 = true, CALLM = true, CALLP = true, TAILCALL = true }

-- CALL1 pushes one value, CALLM pushes the marker its multiple results travel
-- in, CALLP (the fused statement call) pushes nothing.
local function call_pushes(op)
    if op == "CALLP" or op == "TAILCALL" then return 0 end
    return 1
end

local BOUNDARY = {}
for op, effect in pairs(EFFECT) do BOUNDARY[op] = effect end
BOUNDARY.CLOSURE = { 0, 1 }
-- The branch instructions the numeric proof only needed as block ends. Their
-- stack effect is the handlers' in tools/luavm.lua, one for one.
BOUNDARY.JMP = { 0, 0 }
BOUNDARY.JMPF = { 1, 0 }
BOUNDARY.JMPF_KEEP = { 1, 1 }
BOUNDARY.JMPTRUE_KEEP = { 1, 1 }
BOUNDARY.FORTEST = { 0, 0 }
BOUNDARY.ITERN = { 0, 0 }
BOUNDARY.ITERNF = { 0, 0 }
for _, op in ipairs({ "EQBR", "NEBR", "LTBR", "GTBR", "LEBR", "GEBR" }) do
    BOUNDARY[op] = { 2, 0 }
end

local function call_arity(ins)
    local n = tonumber(ins[2])
    if not n or n < 0 then return nil end
    return n
end

local function closure_of(tag)
    if type(tag) ~= "string" or tag:sub(1, #CLOSURE_TAG) ~= CLOSURE_TAG then return nil end
    return tonumber(tag:sub(#CLOSURE_TAG + 1))
end

local function ref_of(tag)
    if type(tag) ~= "string" or tag:sub(1, #REF_TAG) ~= REF_TAG then return nil end
    return tonumber(tag:sub(#REF_TAG + 1))
end

-- Follow one straight-line block from `start`, remembering for every
-- instruction what the operand stack held and what it took off it. `slots` says
-- what a local holds as far as the whole prototype knows (a closure in a slot
-- that is written exactly once), so `GETL` can push it. Returns nil when the
-- block cannot be followed: an unmodelled instruction, an arity that is not a
-- number, a stack that goes negative.
local function trace(code, start, into, slots, seed, ups)
    local stack, depth = {}, 0
    -- What each local holds, as far as this block knows: the whole-prototype
    -- facts it starts with, and every write it makes on the way.
    local kinds = {}
    for slot, kind in pairs(slots or {}) do kinds[slot] = kind end
    for i = 1, #(seed or {}) do
        depth = depth + 1
        stack[depth] = seed[i]
    end
    local shots, used, wrote, stored = {}, {}, {}, {}
    local blind = false
    local pc, ended = start, nil
    while pc <= #code do
        if pc ~= start and into[pc] then break end
        local ins = code[pc]
        local op = ins[1]
        local shot = { depth = depth, tags = {} }
        for i = 1, depth do shot.tags[i] = stack[i] end
        shots[pc] = shot
        local pops, pushes
        if CALL_OPS[op] then
            local n = call_arity(ins)
            if not n then return nil end
            pops, pushes = n + 1, call_pushes(op)
        elseif op == "ASSIGN" then
            local targets, values = tonumber(ins[2]), tonumber(ins[3])
            if not targets or not values or targets < 0 or values < 0 then return nil end
            pops, pushes = targets + values, 0
        elseif op == "INITLOCALS" then
            -- `local a, b = ...`: the pushed values in order, so the list is
            -- consumed from the top of the stack down.
            local list, values = ins[2], tonumber(ins[3])
            if type(list) ~= "table" or not values or values < 0 then return nil end
            pops, pushes = values, 0
        elseif op == "RETURN" then
            local values = tonumber(ins[2])
            if not values or values < 0 then return nil end
            pops, pushes = values, 0
        else
            local effect = BOUNDARY[op]
            if not effect then return nil end
            pops, pushes = effect[1], effect[2]
        end
        if pops > depth then return nil end
        local popped = {}
        for i = pops, 1, -1 do popped[i] = stack[depth]; stack[depth] = nil; depth = depth - 1 end
        used[pc] = popped
        -- What it writes, and whether it stores a closure there.
        if op == "SETL" then
            local slot = tonumber(ins[2])
            if slot then
                wrote[slot] = (wrote[slot] or 0) + 1
                kinds[slot] = popped[1]
                if closure_of(popped[1]) then stored[slot] = closure_of(popped[1]) end
            else blind = true end
        elseif op == "INITLOCALS" then
            local list = ins[2]
            if type(list) ~= "table" then return nil end
            for i = 1, #list do
                wrote[list[i]] = (wrote[list[i]] or 0) + 1
                kinds[list[i]] = popped[i]
                if closure_of(popped[i]) then stored[list[i]] = closure_of(popped[i]) end
            end
        elseif op == "ASSIGN" then
            local targets, values = tonumber(ins[2]), tonumber(ins[3])
            for i = 1, targets do
                local slot = ref_of(popped[i])
                if slot then
                    wrote[slot] = (wrote[slot] or 0) + 1
                    kinds[slot] = popped[targets + i]
                    if closure_of(popped[targets + i]) then
                        stored[slot] = closure_of(popped[targets + i])
                    end
                elseif popped[i] ~= TABLE_REF_TAG then
                    -- A write through a reference the block cannot name: any
                    -- local of this prototype may change here. A table field is
                    -- not one of them -- nothing that writes `t[k]` can rewrite a
                    -- local variable.
                    blind = true
                end
            end
            if values > targets then
                for i = targets + 1, targets + values do
                    if ref_of(popped[i]) then blind = true end
                end
            end
        elseif op == "FORINIT" then
            for i = 2, 4 do
                if type(ins[i]) == "number" then
                    wrote[ins[i]] = (wrote[ins[i]] or 0) + 1
                    kinds[ins[i]] = popped[i - 1]
                end
            end
        elseif op == "FORINC" then
            if type(ins[2]) == "number" then
                wrote[ins[2]] = (wrote[ins[2]] or 0) + 1
                kinds[ins[2]] = PROVEN
            end
        end
        -- What it pushes. DUP and SWAP keep the value they move, so the tag
        -- travels with it; losing a closure here would lose a leak.
        if op == "DUP" then
            depth = depth + 1
            stack[depth] = stack[depth - 1]
        elseif op == "SWAP" and #popped == 2 then
            depth = depth + 2
            stack[depth - 1] = popped[2]
            stack[depth] = popped[1]
        else
            for _ = 1, pushes do
                local tag = nil
                if NUMERIC_RESULT[op] then tag = PROVEN
                elseif op == "CONST" and type(ins[2]) == "number" then tag = PROVEN
                elseif op == "CLOSURE" and tonumber(ins[2]) then tag = CLOSURE_TAG .. ins[2]
                elseif op == "REFL" and tonumber(ins[2]) then tag = REF_TAG .. ins[2]
                elseif op == "GETL" and tonumber(ins[2]) then tag = kinds[ins[2]]
                elseif op == "GETU" and tonumber(ins[2]) and ups then tag = ups[tonumber(ins[2])]
                elseif op == "REFT" or op == "REFTK" or op == "REFTS" then tag = TABLE_REF_TAG
                elseif op == "CALLM" then tag = MULTI_TAG
                end
                depth = depth + 1
                stack[depth] = tag
            end
        end
        if ends_block(op) then ended = op; pc = pc + 1; break end
        pc = pc + 1
    end
    local left = {}
    for i = 1, depth do left[i] = stack[i] end
    return { shots = shots, used = used, stop = pc, ended = ended,
        writes = wrote, stored = stored, blind = blind, left = left }
end

-- Walk every block of a prototype, carrying the operand stack in from the
-- predecessor that falls into it. A block whose predecessors disagree about
-- what is on the stack (the two halves of a join) is not evidence: the walk
-- would be reading values it did not push. Blocks nobody can reach -- code after
-- a return, a branch that is never taken -- are not walked and not missed.
local CONFLICT = {}

local function same_tags(a, b)
    if #a ~= #b then return false end
    for i = 1, #a do if a[i] ~= b[i] then return false end end
    return true
end

-- Every instruction that can be reached by falling through or by a jump. Used
-- to tell "this block is dead" from "this block was never offered to the walk",
-- which are very different things.
local function reachable(code)
    local seen, queue, head = { [1] = true }, { 1 }, 1
    while head <= #queue do
        local pc = queue[head]; head = head + 1
        local ins = code[pc]
        local nexts = {}
        if not ends_block(ins[1]) then nexts[#nexts + 1] = pc + 1 end
        local pos = BLOCK_BRANCH[ins[1]]
        if pos and type(ins[pos]) == "number" then nexts[#nexts + 1] = ins[pos] end
        for _, nxt in ipairs(nexts) do
            if type(nxt) == "number" and nxt >= 1 and nxt <= #code and not seen[nxt] then
                seen[nxt] = true
                queue[#queue + 1] = nxt
            end
        end
    end
    return seen
end

local function blocks(code, into, slots, ups)
    local runs, entry = {}, { [1] = {} }
    local queue, head = { 1 }, 1
    local guard = 0
    while head <= #queue and guard < #code * 8 + 32 do
        guard = guard + 1
        local start = queue[head]; head = head + 1
        local seed = entry[start]
        local run = seed ~= CONFLICT and trace(code, start, into, slots, seed, ups) or nil
        runs[start] = run or false
        if run then
            local last = run.stop - 1
            local pos = run.ended and BLOCK_BRANCH[run.ended]
            local target = pos and code[last] and code[last][pos]
            local function offer(pc, tags)
                if type(pc) ~= "number" or pc < 1 or pc > #code then return end
                if entry[pc] == nil then
                    entry[pc] = tags
                    queue[#queue + 1] = pc
                elseif entry[pc] ~= CONFLICT and not same_tags(entry[pc], tags) then
                    entry[pc] = CONFLICT
                end
            end
            -- A KEEP branch keeps its value on the taken edge and drops it on the
            -- other one: the two successors start with different stacks.
            local kept = run.left
            local dropped = {}
            for i = 1, #run.left - 1 do dropped[i] = run.left[i] end
            if run.ended then
                if run.ended ~= "RETURN" and run.ended ~= "TAILCALL" then
                    if run.ended == "JMPF_KEEP" or run.ended == "JMPTRUE_KEEP" then
                        offer(target, kept)
                        offer(run.stop, dropped)
                    else
                        offer(target, run.left)
                        if run.ended ~= "JMP" then offer(run.stop, run.left) end
                    end
                end
            else
                offer(run.stop, run.left)
            end
        end
    end
    -- A block that can be reached but was not walked -- because a predecessor
    -- could not be followed, or because two of them disagree -- is code this
    -- proof does not know. Everything that reaches it is suspect.
    local seen = reachable(code)
    local starts = { [1] = true }
    for pc = 1, #code do
        local pos = BLOCK_BRANCH[code[pc][1]]
        local target = pos and code[pc][pos]
        if type(target) == "number" then starts[target] = true end
        if ends_block(code[pc][1]) and pc + 1 <= #code then starts[pc + 1] = true end
    end
    local open = false
    for pc in pairs(starts) do
        if seen[pc] and not runs[pc] then open = true end
    end
    return runs, open
end

-- Which parameters of which prototypes hold numbers in every call.
--
-- `protos[i]` carries `code`, `params` (the slot of every declared parameter)
-- and `upvalues` (what prototype i captures: a list of { kind = "local" |
-- "upvalue", index = ... }). The result is per prototype a set of local slots.
--
-- One round: what the call sites prove, given what earlier rounds already know
-- about the parameters of the prototypes those call sites live in.
local function boundary_round(protos, ctx, known)
    local count = #protos
    local into, captured = ctx.into, ctx.captured


    -- Pass one: what each prototype writes and which of its slots holds exactly
    -- one closure. A slot written twice is not a name for one function, and a
    -- prototype with code the walk could not follow is not a name for anything.
    local facts, blind, wrote, runs = {}, {}, {}, {}
    for pi = 1, count do
        local code = protos[pi].code
        local first, first_open = blocks(code, into[pi], nil)
        local writes, stored, unsure = {}, {}, first_open
        for _, run in pairs(first) do
            if run then
                -- A write this block could not name: a local may change here,
                -- so nothing about the slots holds past it.
                if run.blind then unsure = true end
                for slot, n in pairs(run.writes) do writes[slot] = (writes[slot] or 0) + n end
                for slot, id in pairs(run.stored) do stored[slot] = id end
            end
        end
        blind[pi], wrote[pi] = unsure, writes
        local slots = {}
        if not unsure then
            local mutated_here = ctx.mutated[pi]
            for slot, id in pairs(stored) do
                -- A slot a nested function captures is still a name, as long as
                -- the capture resolves (so its reads can be followed) and nobody
                -- writes the variable behind this prototype's back -- a `SETU`
                -- would put another closure there and the reads would be lies.
                local unnameable = (captured[pi] and captured[pi][slot]) and ctx.capture_blind
                if writes[slot] == 1 and not unnameable
                    and not (mutated_here and mutated_here[slot]) then
                    slots[slot] = CLOSURE_TAG .. id
                end
            end
        end
        facts[pi] = slots
    end

    -- What an upvalue holds: the same closure its owner slot holds, once the
    -- parent has been walked. This is what lets a wrapper be followed -- the
    -- inner function `outer` calls is an upvalue, not a local of `outer`'s.
    local upvals = {}
    for pi = 1, count do
        upvals[pi] = {}
        local up = protos[pi].upvalues
        if up then
            for index = 1, #up do
                local owner, slot = ctx.resolve(pi, index)
                local tag = owner and facts[owner] and facts[owner][slot]
                if tag then upvals[pi][index] = tag end
            end
        end
    end

    -- Pass two, now that a `GETL` of a closure, a `GETU` of one and a parameter
    -- an earlier round proved can all be named.
    for pi = 1, count do
        local code = protos[pi].code
        local seeds = {}
        for slot, tag in pairs(facts[pi]) do seeds[slot] = tag end
        for slot in pairs(known[pi] or {}) do
            if not seeds[slot] then seeds[slot] = PROVEN end
        end
        -- The second value blocks() returns says whether code was left
        -- unwalked; the scan below reads that from the runs themselves.
        runs[pi] = blocks(code, into[pi], seeds, upvals[pi])
    end

    -- Follow every call: who is called, and with what. A closure that goes
    -- anywhere else -- an argument, a table, a global, an upvalue, the end of a
    -- block, a prototype the walk could not follow -- is dropped.
    local sites, escaped, unknown = {}, {}, {}
    local function escape(tag)
        local id = closure_of(tag)
        if id then escaped[id] = true end
    end
    for pi = 1, count do
        local code = protos[pi].code
        local covered = {}
        for _, run in pairs(runs[pi]) do
            if not run then goto continue_run end
            for _, tag in ipairs(run.left) do escape(tag) end
            for pc, tags in pairs(run.used) do
                covered[pc] = true
                local ins = code[pc]
                local op = ins[1]
                if CALL_OPS[op] then
                    local n = call_arity(ins)
                    if n and #tags == n + 1 then
                        local callee = tags[1]
                        local args = {}
                        for i = 1, n do args[i] = tags[i + 1] end
                        local id = closure_of(callee)
                        if id then
                            sites[id] = sites[id] or {}
                            local list = sites[id]
                            list[#list + 1] = { args = args, multi = (n > 0 and args[n] == MULTI_TAG) }
                            for i = 1, n do escape(args[i]) end
                        else
                            for i = 1, n + 1 do escape(tags[i]) end
                        end
                    else
                        for _, tag in ipairs(tags) do escape(tag) end
                    end
                elseif op ~= "SETL" and op ~= "INITLOCALS" and op ~= "ASSIGN" then
                    -- Storing a closure in a slot is what gives it a name;
                    -- everything else that takes one off the stack loses it.
                    for _, tag in ipairs(tags) do escape(tag) end
                end
            end
            ::continue_run::
        end
        -- Code the walk could not follow: a closure created or read there can go
        -- anywhere, so every prototype it names is dropped -- and if a call is
        -- there, the block may have been reached after all, and the sites this
        -- prototype shows are no longer all of its call sites.
        for pc = 1, #code do
            if not covered[pc] then
                local ins = code[pc]
                local index = tonumber(ins[2])
                if CALL_OPS[ins[1]] then unknown[pi] = true end
                if ins[1] == "CLOSURE" then
                    unknown[pi] = true
                    escape(CLOSURE_TAG .. tostring(ins[2]))
                elseif ins[1] == "GETL" and index and facts[pi][index] then
                    unknown[pi] = true
                    escape(facts[pi][index])
                elseif ins[1] == "GETU" and index and upvals[pi][index] then
                    unknown[pi] = true
                    escape(upvals[pi][index])
                end
            end
        end
    end

    local proof = {}
    for pi = 1, count do
        proof[pi] = {}
        local list = sites[pi]
        if list and #list > 0 and not escaped[pi] and not blind[pi] and not unknown[pi] then
            local params = protos[pi].params or {}
            for index = 1, #params do
                local slot = params[index]
                -- A parameter the prototype writes is not the value the caller
                -- passed, and one a nested function captures may be rewritten
                -- from inside it.
                local ok = not wrote[pi][slot] and not (captured[pi] and captured[pi][slot])
                for _, site in ipairs(list) do
                    if not ok then break end
                    if site.multi or #site.args < index or site.args[index] ~= PROVEN then ok = false end
                end
                if ok then proof[pi][slot] = true end
            end
        end
    end
    return proof
end

-- Which parameters of which prototypes hold numbers in every call.
--
-- A round proves what the call sites show. Seeding the next round with those
-- parameters is what carries the proof through a wrapper: `outer(m)` calling
-- `inner(m)` passes a number once `outer`'s own callers have proved `m`, and
-- nothing in a single round could say that. Facts only ever grow, and a
-- prototype's parameters can only stop being in doubt, so a handful of rounds
-- reaches the fixed point; the loop is capped rather than trusted.
-- The walk reads the stream the build will ship, and that stream has
-- superinstructions in it: a fused `t.x` is one instruction, and without its
-- stack effect the walk stops there and a caller that merely reads a field
-- proves nothing. The VM's own effects are not needed (the walk is not the VM),
-- only how much each superinstruction moves -- superops.STACK.
function M.use_effects(extra)
    for op, effect in pairs(extra or {}) do
        if not CALL_OPS[op] then BOUNDARY[op] = effect end
    end
end

function M.boundary(protos)
    local count = #protos
    local into, children, parent = {}, {}, {}
    for pi = 1, count do
        local code = protos[pi].code
        local map = {}
        for pc = 1, #code do
            local pos = BLOCK_BRANCH[code[pc][1]]
            local target = pos and code[pc][pos]
            if type(target) == "number" then
                map[target] = map[target] or {}
                local list = map[target]
                list[#list + 1] = pc
            end
        end
        into[pi] = map
        children[pi] = {}
    end
    for pi = 1, count do
        local code = protos[pi].code
        for pc = 1, #code do
            local ins = code[pc]
            if ins[1] == "CLOSURE" and tonumber(ins[2]) then
                local child = tonumber(ins[2])
                local list = children[pi]
                list[#list + 1] = child
                parent[child] = parent[child] or pi
            end
        end
    end

    -- A nested prototype that captures a local can call it, so that local is
    -- not a value this proof can follow. Resolved through the chain of captures,
    -- because a grandchild captures through its parent.
    local function resolve(pi, index)
        local up = protos[pi] and protos[pi].upvalues
        local desc = up and up[index]
        if not desc then return nil end
        if desc.kind == "local" then return (parent[pi] or pi), desc.index end
        if desc.kind == "upvalue" and parent[pi] then return resolve(parent[pi], desc.index) end
        return nil
    end
    local captured = {}   -- pi -> { slot = true }
    for pi = 1, count do
        local up = protos[pi].upvalues
        if up then
            for index = 1, #up do
                local owner, slot = resolve(pi, index)
                if owner and slot then
                    captured[owner] = captured[owner] or {}
                    captured[owner][slot] = true
                end
            end
        end
    end

    -- Two ways a name stops being a name. A nested function that writes the
    -- upvalue puts another closure in the parent's slot, and a prototype with a
    -- capture that does not resolve may read a slot in a way the walk cannot
    -- follow, so neither its slot nor the slots of the prototype it reads from
    -- can be trusted to hold one function.
    local mutated, capture_blind = {}, false
    for pi = 1, count do mutated[pi] = {} end
    for pi = 1, count do
        local up = protos[pi].upvalues
        if up then
            for index = 1, #up do
                if not resolve(pi, index) then capture_blind = true end
            end
        end
        local code = protos[pi].code
        for pc = 1, #code do
            local ins = code[pc]
            if (ins[1] == "SETU" or ins[1] == "REFU") and tonumber(ins[2]) then
                local owner, slot = resolve(pi, ins[2])
                if owner and slot then
                    mutated[owner][slot] = true
                else
                    capture_blind = true
                end
            end
        end
    end

    local ctx = { into = into, children = children, parent = parent,
        captured = captured, mutated = mutated, capture_blind = capture_blind, resolve = resolve }
    local known, proof = {}, {}
    for pi = 1, count do known[pi] = {} end
    -- One round proves at least one more parameter or changes nothing, and there
    -- are only so many prototypes, so this is the fixed point and not a budget.
    for _ = 1, math.min(count + 2, 32) do
        proof = boundary_round(protos, ctx, known)
        local grew = false
        for pi = 1, count do
            for slot in pairs(proof[pi]) do
                if not known[pi][slot] then
                    known[pi][slot] = true
                    grew = true
                end
            end
        end
        if not grew then break end
    end
    return proof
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
