-- Phase 4b: --unroll numeric-for unrolling.
--
-- Rewrites Lua numeric `for` loops whose trip count is a compile-time
-- constant by a proven factor (or entirely), preserving Lua semantics
-- exactly. Opt-in; off by default; no preset implies it; a build without
-- the option is byte-identical to the same build with unroll = false.
--
-- Semantics of numeric for that this pass preserves, by construction:
--   * init/limit/step are evaluated once, in order, before the loop runs;
--     they are here required to be compile-time constants, so elision or
--     duplication is unobservable.
--   * The loop variable is a fresh local per iteration. Every unrolled
--     copy rebinds it to a fresh local (`__lp_un_i_*`) inside its own
--     `do ... end` block, so assignments to the loop variable inside the
--     body and closures capturing it behave exactly as before (each copy
--     gets its own cell, exactly like each iteration of the original).
--   * Each body copy is scoped by a `do ... end` block, so locals declared
--     inside a copy do not leak into the enclosing block (they were
--     scoped to the loop body before).
--   * `return` inside the body stays a return (copies are ordinary code).
--   * `break` inside the body is legal only as the last statement of an
--     enclosing block in Lua 5.1, and a copied break must exit the whole
--     unrolled region, not just one generated loop. In the full-elimination
--     path (no generated loops under the copies) the whole replacement
--     region is wrapped in a `repeat ... until true` block when the body
--     contains a break, which re-homes copied depth-0 breaks to the nearest
--     enclosing loop exactly as the original loop was. In the kept-loop
--     (factor) path those breaks would bind to the strided main loop and
--     the epilogue would still run, so ANY break in the body refuses the
--     candidate there (counted as refused_break).
--   * Nested loops are unrolled by recursion, innermost opportunity first;
--     an outer loop refused by a limit keeps its (already rewritten) body.
--
-- Limits (all overridable via options.limits):
--   max_full_trip    8        trip counts <= 8: the loop is eliminated and
--                             the body is emitted N times.
--   factor           4        kept-loop stride for larger trip counts: the
--                             main loop steps factor loops' worth of
--                             iterations; a short epilogue loop (fewer than
--                             factor iterations) finishes the remainder.
--   max_body_nodes   40       body size cap for factor unrolling (each
--                             copy re-emits the body).
--   max_full_nodes   160      total node cap for full elimination
--                             (N * body nodes).
--   max_trip         10000000 hard cap on the statically known trip count.
--   max_fresh_locals 32       safety cap on the fresh locals a loop adds
--                             (full: N, factor: factor).
-- Bounds must be integer-valued numbers with absolute value < 2^52 and the
-- trip count must fit in max_trip; non-integer or out-of-range bounds are
-- skipped, as are loops whose trip count cannot be decided. Everything
-- else is refused and counted, never silently miscompiled.
--
-- Refused (stated here rather than hidden):
--   * bounds/step that are not compile-time constants, not integer-valued,
--     or out of the exact-arithmetic range;
--   * a step of zero (Lua itself raises at run time);
--   * `goto` or a label anywhere in the body (a copied label duplicates a
--     label; copied jumps could target the wrong region);
--   * Luau `continue` anywhere in the body (a copied continue must reach
--     the next unrolled iteration, which cannot be re-homed);
--   * `break` in the kept-loop (factor) path, any position (binds to the
--     strided main loop, not the whole region);
--   * bodies larger than max_body_nodes (factor path) or N * body larger
--     than max_full_nodes (elimination path);
--   * trip counts larger than max_trip.
--
-- Negative steps unroll symmetrically (the trip analysis descends the
-- same way the loop does). Loops whose bounds are not provable are kept
-- untouched. `break` is handled (see above); `return` is always safe.
--
-- Tier boundaries (phases 2a/2b): the pass runs on one AST at a time, once
-- per build half, so it can never unroll across a --@vm boundary. The NONE
-- (plain) half is unrolled by the source-level entry point when the NONE
-- half is built; the VM half is unrolled inside the VM compile. Loops
-- whose bodies call a --@vm-attributed callee are NOT refused: an
-- attributed callee is an ordinary call at unroll time, and duplicating
-- the call site preserves the evaluation order of effects, so it is safe.
-- Attributed callees stay attributed; nothing about the call changes.
--
-- Interaction with --inline (phase 4a): inline runs first, then unroll, in
-- both build paths; the order is fixed, not configurable. Unroll does not
-- re-run inline, so an unrolled copy of an inlined body can never trigger
-- further expansion.
--
-- Off state: with the option unset (or false) tools.unroll is never
-- loaded, and the build is byte-identical to the same build with
-- unroll = false.

local M = {}

M.limits = {
    max_full_trip = 8,
    factor = 4,
    max_body_nodes = 40,
    max_full_nodes = 160,
    max_trip = 10000000,
    max_fresh_locals = 32,
}

------------------------------------------------------------
-- AST helpers
------------------------------------------------------------
local function walk(node, visit)
    if type(node) ~= "table" then return false end
    if visit(node) then return true end
    for key, child in pairs(node) do
        if key ~= "line" and key ~= "col" and type(child) == "table" then
            if walk(child, visit) then return true end
        end
    end
    return false
end

local function clone(node)
    if type(node) ~= "table" then return node end
    local copy = {}
    for key, value in pairs(node) do
        if type(value) == "table" then copy[key] = clone(value) else copy[key] = value end
    end
    return copy
end

local function count_nodes(node)
    local n = 0
    walk(node, function() n = n + 1 return false end)
    return n
end

local function collect_identifiers(root)
    local used = {}
    walk(root, function(node)
        local tag = node.tag
        if tag == "Var" then
            used[node.name] = true
        elseif tag == "Local" then
            for _, name in ipairs(node.names) do used[name] = true end
        elseif tag == "LocalFunction" then
            used[node.name] = true
        elseif tag == "ForNum" then
            used[node.name] = true
        elseif tag == "ForIn" then
            for _, name in ipairs(node.names) do used[name] = true end
        elseif tag == "Function" then
            for _, name in ipairs(node.params) do used[name] = true end
        elseif tag == "Label" or tag == "Goto" then
            used[node.name] = true
        end
        return false
    end)
    return used
end

-- Deterministic within one pass; always avoids every identifier in the chunk.
local fresh_counter = 0
local function fresh(used, base)
    fresh_counter = fresh_counter + 1
    local candidate = base .. "_" .. fresh_counter
    while used[candidate] do
        fresh_counter = fresh_counter + 1
        candidate = base .. "_" .. fresh_counter
    end
    used[candidate] = true
    return candidate
end

local function literal(value, line, col)
    return { tag = "Literal", value = value, line = line, col = col }
end

local function var_node(name, line, col)
    return { tag = "Var", name = name, line = line, col = col }
end

------------------------------------------------------------
-- compile-time constants
------------------------------------------------------------
-- Accepts a numeric literal, possibly through Paren wrappers and a
-- leading Unary -/+ . Everything else is not a compile-time constant
-- for this pass (calls, names, operators: not provably pure here).
local function const_number(node)
    if type(node) ~= "table" then return nil end
    local tag = node.tag
    if tag == "Literal" then
        if node.is_nil or type(node.value) ~= "number" then return nil end
        return node.value
    elseif tag == "Paren" then
        return const_number(node.x)
    elseif tag == "Unary" then
        if node.op == "-" then
            local value = const_number(node.x)
            return value and -value or nil
        elseif node.op == "+" then
            return const_number(node.x)
        end
        return nil
    end
    return nil
end

-- Exact floor(p / s) for integer doubles with s > 0, robust against a
-- double landing on an integer boundary. |p|, |s| < 2^52 so f*s is exact.
local function idiv_floor(p, s)
    local f = math.floor(p / s)
    while f * s > p do f = f - 1 end
    while (f + 1) * s <= p do f = f + 1 end
    return f
end

-- Static trip count for integer-valued bounds. Returns N >= 0, or nil for
-- a zero step (Lua itself raises on that at run time; we refuse instead).
-- Assumes init/limit/step are integers with |value| < 2^52.
local function trip_count(init, limit, step)
    if step == 0 then return nil end
    if step > 0 then
        if limit < init then return 0 end
        return idiv_floor(limit - init, step) + 1
    end
    if init < limit then return 0 end
    return idiv_floor(init - limit, -step) + 1
end

local EXACT_BOUND = 2 ^ 52

-- Analyze one ForNum. On success returns init, limit, step, trip (and nil
-- reason). Otherwise returns nil plus a reason: "skipped_*" for loops that
-- were never candidates (not provably constant-bound), "refused_trip" for
-- constant-bound loops whose trip count exceeds max_trip.
local function analyze(stmt, limits)
    local init = const_number(stmt.init)
    local limit = const_number(stmt.limit)
    local step = const_number(stmt.step)
    if init == nil or limit == nil or step == nil then
        return nil, nil, nil, nil, "skipped_nonconstant"
    end
    if init % 1 ~= 0 or limit % 1 ~= 0 or step % 1 ~= 0 then
        return nil, nil, nil, nil, "skipped_non_integer"
    end
    if math.abs(init) >= EXACT_BOUND or math.abs(limit) >= EXACT_BOUND
        or math.abs(step) >= EXACT_BOUND then
        return nil, nil, nil, nil, "skipped_bounds_too_large"
    end
    local n = trip_count(init, limit, step)
    if n == nil then
        return nil, nil, nil, nil, "skipped_zero_step"
    end
    if n > limits.max_trip then
        return nil, nil, nil, nil, "refused_trip"
    end
    return init, limit, step, n, nil
end

-- Scan for constructs that cannot be copied into N unrolled bodies.
local function forbid(body)
    local tag_found = nil
    walk(body, function(node)
        local tag = node.tag
        if tag == "Goto" then tag_found = "refused_goto" return true end
        if tag == "Label" then tag_found = "refused_label" return true end
        if tag == "Continue" then tag_found = "refused_continue" return true end
        return false
    end)
    return tag_found
end

local function has_break(body)
    local found = false
    walk(body, function(node)
        if node.tag == "Break" then found = true return true end
        return false
    end)
    return found
end

------------------------------------------------------------
-- scoped rename of the loop variable inside one copied body
------------------------------------------------------------
-- Every occurrence of the old loop variable becomes `new`, tracking block
-- frames so a local, parameter, or nested loop variable that shadows the
-- name keeps its own meaning. Locals bind from the statement after their
-- declaration onward; function bodies and `repeat until` bodies include
-- their scopes as in Lua.
local function rename_loop_var(body, old, new)
    local frames = {}
    local function push_frame() frames[#frames + 1] = {} end
    local function pop_frame() frames[#frames] = nil end
    local function shadow() frames[#frames][old] = true end
    local function resolve()
        for i = #frames, 1, -1 do
            if frames[i][old] then return old end
        end
        return new
    end
    local walk_block, walk_value

    function walk_value(node)
        if type(node) ~= "table" then return end
        local tag = node.tag
        if tag == "Var" then
            if node.name == old then node.name = resolve() end
        elseif tag == "Function" then
            push_frame()
            for _, param in ipairs(node.params) do
                if param == old then shadow() end
            end
            walk_block(node.body)
            pop_frame()
        elseif tag == "Index" then
            walk_value(node.base); walk_value(node.key)
        elseif tag == "Unary" then
            walk_value(node.x)
        elseif tag == "Binary" then
            walk_value(node.left); walk_value(node.right)
        elseif tag == "Paren" then
            walk_value(node.x)
        elseif tag == "IfExpr" then
            for _, branch in ipairs(node.branches) do
                walk_value(branch.cond); walk_value(branch.value)
            end
            walk_value(node.other)
        elseif tag == "Table" then
            for _, field in ipairs(node.fields) do
                walk_value(field.key); walk_value(field.value)
            end
        elseif tag == "Call" then
            if node.self then walk_value(node.self) end
            walk_value(node.fn)
            for _, arg in ipairs(node.args) do walk_value(arg) end
        elseif tag ~= "Literal" and tag ~= "Vararg" then
            error("unroll: unknown value node '" .. tostring(tag) .. "'", 0)
        end
        -- Literal, Vararg: no references to rename
    end

    local function walk_statement(stmt)
        local tag = stmt.tag
        if tag == "Local" then
            for _, value in ipairs(stmt.values) do walk_value(value) end
            for _, name in ipairs(stmt.names) do
                if name == old then shadow() end
            end
        elseif tag == "LocalFunction" then
            if stmt.name == old then shadow() end
            walk_value(stmt.fn)
        elseif tag == "Assign" then
            for _, target in ipairs(stmt.targets) do
                if target.tag == "Var" then
                    if target.name == old then target.name = resolve() end
                else
                    walk_value(target.base); walk_value(target.key)
                end
            end
            for _, value in ipairs(stmt.values) do walk_value(value) end
        elseif tag == "CallStmt" then
            walk_value(stmt.call)
        elseif tag == "Return" then
            for _, value in ipairs(stmt.values) do walk_value(value) end
        elseif tag == "If" then
            for _, branch in ipairs(stmt.branches) do
                walk_value(branch.cond)
                push_frame()
                walk_block(branch.body)
                pop_frame()
            end
            push_frame()
            walk_block(stmt.other)
            pop_frame()
        elseif tag == "While" then
            walk_value(stmt.cond)
            push_frame()
            walk_block(stmt.body)
            pop_frame()
        elseif tag == "Repeat" then
            push_frame()
            walk_block(stmt.body)
            walk_value(stmt.cond) -- `until` sees the body's locals
            pop_frame()
        elseif tag == "ForNum" then
            walk_value(stmt.init); walk_value(stmt.limit); walk_value(stmt.step)
            push_frame()
            if stmt.name == old then shadow() end
            walk_block(stmt.body)
            pop_frame()
        elseif tag == "ForIn" then
            for _, value in ipairs(stmt.values) do walk_value(value) end
            push_frame()
            for _, name in ipairs(stmt.names) do
                if name == old then shadow() end
            end
            walk_block(stmt.body)
            pop_frame()
        elseif tag == "Do" then
            push_frame()
            walk_block(stmt.body)
            pop_frame()
        elseif tag ~= "Break" and tag ~= "Continue"
            and tag ~= "Label" and tag ~= "Goto" and tag ~= "Empty" then
            error("unroll: unknown statement node '" .. tostring(tag) .. "'", 0)
        end
        -- Break, Continue, Label, Goto, Empty: no variable references
    end

    function walk_block(block)
        for _, stmt in ipairs(block) do walk_statement(stmt) end
    end

    push_frame()
    walk_block(body)
    pop_frame()
end

------------------------------------------------------------
-- the transform
------------------------------------------------------------
local function fresh_local(ctx, base)
    return fresh(ctx.used, base)
end

-- One unrolled copy: a `do ... end` block whose first statement rebinds
-- the fresh loop local. `init_expr` is the expression the copy's loop
-- value takes (a constant literal, or `im + k*step` for the kept loop).
local function make_copy(stmt, loop_name, new_local, init_expr, ctx)
    local line, col = stmt.line, stmt.col
    local body = clone(stmt.body)
    rename_loop_var(body, loop_name, new_local)
    table.insert(body, 1, {
        tag = "Local", names = { new_local }, values = { init_expr },
        line = line, col = col,
    })
    return { tag = "Do", body = body, line = line, col = col }
end

local function literal_add(a, b_const, line, col)
    -- a + constant, constant-folded for k == 0 handled by the caller
    return { tag = "Binary", op = "+",
        left = a, right = literal(b_const, line, col), line = line, col = col }
end

-- Try to unroll `stmt` (a ForNum) in place inside `block`. Appends the
-- replacement statements to `out`. Returns true when it unrolled.
local function try_unroll(stmt, out, ctx)
    local stats = ctx.stats
    local limits = ctx.limits
    stats.loops = stats.loops + 1

    local init, limit, step, n, reason_kind = analyze(stmt, limits)
    if init == nil then
        if reason_kind == "refused_trip" then
            stats.refused = stats.refused + 1
            stats.refused_trip = (stats.refused_trip or 0) + 1
        else
            stats.skipped = stats.skipped + 1
            stats[reason_kind] = (stats[reason_kind] or 0) + 1
        end
        return false
    end
    stats.candidates = stats.candidates + 1

    if n == 0 then
        -- The bounds prove the body never runs; constants have no side
        -- effects, so the statement vanishes.
        stats.eliminated = stats.eliminated + 1
        return true
    end

    local refuse = forbid(stmt.body)
    if refuse then
        stats.refused = stats.refused + 1
        stats[refuse] = (stats[refuse] or 0) + 1
        return false
    end

    local body_nodes = count_nodes(stmt.body)
    local line, col = stmt.line, stmt.col
    local has_brk = has_break(stmt.body)

    local copies = {}
    if n <= limits.max_full_trip and n * body_nodes <= limits.max_full_nodes
        and n <= limits.max_fresh_locals then
        -- Full elimination: trip is a compile-time constant.
        for k = 0, n - 1 do
            local new_local = fresh_local(ctx, "__lp_un")
            local init_expr = literal(init + k * step, line, col)
            copies[#copies + 1] = make_copy(stmt, stmt.name, new_local, init_expr, ctx)
        end
        stats.unrolled = stats.unrolled + 1
    else
        if body_nodes > limits.max_body_nodes then
            stats.refused = stats.refused + 1
            stats.refused_size = (stats.refused_size or 0) + 1
            return false
        end
        if has_brk then
            -- A copied depth-0 break inside the strided main loop would
            -- bind to that loop, not to the whole region; the epilogue
            -- would still run (demonstrated, not hypothetical). The
            -- full-elimination path handles break correctly (see the
            -- wrapper below); the kept-loop path refuses it instead.
            stats.refused = stats.refused + 1
            stats.refused_break = (stats.refused_break or 0) + 1
            return false
        end
        local f = limits.factor
        if f > limits.max_fresh_locals then
            stats.refused = stats.refused + 1
            stats.refused_size = (stats.refused_size or 0) + 1
            return false
        end
        local q = idiv_floor(n, f)
        local r = n - q * f
        if q == 0 then
            -- Below the factor: one plain epilogue loop finishes everything.
            local epi = clone(stmt)
            epi.init = literal(init, line, col)
            epi.limit = literal(limit, line, col)
            epi.step = literal(step, line, col)
            epi.body = clone(stmt.body)
            copies[#copies + 1] = epi
            stats.unrolled = stats.unrolled + 1
        else
            local main_copies = {}
            for k = 0, f - 1 do
                local new_local = fresh_local(ctx, "__lp_un")
                local init_expr
                if k == 0 then
                    init_expr = var_node(stmt.name, line, col)
                else
                    init_expr = literal_add(var_node(stmt.name, line, col), k * step, line, col)
                end
                main_copies[#main_copies + 1] =
                    make_copy(stmt, stmt.name, new_local, init_expr, ctx)
            end
            local main_limit = init + (q - 1) * f * step
            copies[#copies + 1] = {
                tag = "ForNum", name = stmt.name,
                init = literal(init, line, col),
                limit = literal(main_limit, line, col),
                step = literal(f * step, line, col),
                body = main_copies,
                line = line, col = col,
            }
            if r > 0 then
                local epi = {
                    tag = "ForNum", name = stmt.name,
                    init = literal(init + q * f * step, line, col),
                    limit = literal(limit, line, col),
                    step = literal(step, line, col),
                    body = clone(stmt.body),
                    line = line, col = col,
                }
                copies[#copies + 1] = epi
            end
            stats.unrolled = stats.unrolled + 1
        end
    end

    if has_brk then
        -- `break` re-homes to the nearest enclosing loop: wrap the whole
        -- replacement region in a block that is a loop, exactly once.
        copies = {
            { tag = "Repeat", body = copies,
              cond = literal(true, line, col), line = line, col = col },
        }
    end
    for _, replacement in ipairs(copies) do out[#out + 1] = replacement end
    return true
end

-- Walk every value/statement under `stmt`, unrolling nested loops, so the
-- copies above carry the already-rewritten inner loops.
local rewrite_block, rewrite_value

rewrite_value = function(node, ctx)
    if type(node) ~= "table" then return end
    local tag = node.tag
    if tag == "Function" then
        rewrite_block(node.body, ctx)
        return
    elseif tag == "Index" then
        rewrite_value(node.base, ctx); rewrite_value(node.key, ctx); return
    elseif tag == "Unary" then
        rewrite_value(node.x, ctx); return
    elseif tag == "Binary" then
        rewrite_value(node.left, ctx); rewrite_value(node.right, ctx); return
    elseif tag == "Paren" then
        rewrite_value(node.x, ctx); return
    elseif tag == "IfExpr" then
        for _, branch in ipairs(node.branches) do
            rewrite_value(branch.cond, ctx); rewrite_value(branch.value, ctx)
        end
        rewrite_value(node.other, ctx); return
    elseif tag == "Table" then
        for _, field in ipairs(node.fields) do
            rewrite_value(field.key, ctx); rewrite_value(field.value, ctx)
        end
        return
    elseif tag == "Call" then
        if node.self then rewrite_value(node.self, ctx) end
        rewrite_value(node.fn, ctx)
        for _, arg in ipairs(node.args) do rewrite_value(arg, ctx) end
        return
    elseif tag == "Var" or tag == "Literal" or tag == "Vararg" then
        return
    end
    error("unroll: unknown value node '" .. tostring(tag) .. "'", 0)
end

local function rewrite_values(list, ctx)
    for _, node in ipairs(list or {}) do rewrite_value(node, ctx) end
end

local function rewrite_statement(stmt, ctx)
    local tag = stmt.tag
    if tag == "Local" then
        rewrite_values(stmt.values, ctx)
    elseif tag == "LocalFunction" then
        rewrite_value(stmt.fn, ctx)
    elseif tag == "Assign" then
        for _, target in ipairs(stmt.targets) do
            if target.tag ~= "Var" then
                rewrite_value(target.base, ctx); rewrite_value(target.key, ctx)
            end
        end
        rewrite_values(stmt.values, ctx)
    elseif tag == "CallStmt" then
        rewrite_value(stmt.call, ctx)
    elseif tag == "Return" then
        rewrite_values(stmt.values, ctx)
    elseif tag == "If" then
        for _, branch in ipairs(stmt.branches) do
            rewrite_value(branch.cond, ctx)
            rewrite_block(branch.body, ctx)
        end
        rewrite_block(stmt.other, ctx)
    elseif tag == "While" then
        rewrite_value(stmt.cond, ctx)
        rewrite_block(stmt.body, ctx)
    elseif tag == "Repeat" then
        rewrite_block(stmt.body, ctx)
        rewrite_value(stmt.cond, ctx)
    elseif tag == "ForNum" then
        rewrite_value(stmt.init, ctx); rewrite_value(stmt.limit, ctx); rewrite_value(stmt.step, ctx)
        rewrite_block(stmt.body, ctx)
    elseif tag == "ForIn" then
        rewrite_values(stmt.values, ctx)
        rewrite_block(stmt.body, ctx)
    elseif tag == "Do" then
        rewrite_block(stmt.body, ctx)
    elseif tag ~= "Break" and tag ~= "Continue"
        and tag ~= "Label" and tag ~= "Goto" and tag ~= "Empty" then
        error("unroll: unknown statement node '" .. tostring(tag) .. "'", 0)
    end
    -- Break, Continue, Label, Goto, Empty: nothing nested to rewrite
end

rewrite_block = function(block, ctx)
    local out = {}
    for _, stmt in ipairs(block) do
        -- Rewrite the inside first: nested loops unroll (innermost
        -- opportunity first), and the body we measure/copy is final.
        rewrite_statement(stmt, ctx)
        if not (stmt.tag == "ForNum" and try_unroll(stmt, out, ctx)) then
            -- try_unroll appends the replacement statements itself
            out[#out + 1] = stmt
        end
    end
    for i = #block, 1, -1 do block[i] = nil end
    for i, stmt in ipairs(out) do block[i] = stmt end
end

------------------------------------------------------------
-- entry points
------------------------------------------------------------
function M.apply(body, options)
    local limits = {}
    for key, value in pairs(M.limits) do limits[key] = value end
    if options and options.limits then
        for key, value in pairs(options.limits) do limits[key] = value end
    end
    fresh_counter = 0
    local used = collect_identifiers(body)
    local stats = {
        loops = 0,
        skipped = 0,
        candidates = 0,
        unrolled = 0,
        eliminated = 0,
        refused = 0,
    }
    local ctx = { limits = limits, used = used, stats = stats }
    rewrite_block(body, ctx)
    return stats
end

-- Phase 4b, source-level entry: parse Lua 5.1 source with the compiler's
-- front end, run the pass, print the program back. Used for --vm off builds
-- and the NONE/plain halves of tiered or selective builds. Lua 5.1 only
-- (the printer spells 5.1 back out). Any parse or print failure is a loud
-- build error. A leading shebang line is preserved across the round trip.
function M.apply_to_source(source, options)
    if type(options) == "table" and options.dialect ~= nil and options.dialect ~= "lua51" then
        error("tools.unroll: apply_to_source is Lua 5.1 only (dialect '" ..
            tostring(options.dialect) .. "')", 2)
    end
    local shebang = source:match("^(#![^\n]*)\n")
    local body = require("tools.luavm.compiler").parse(source, "lua51")
    local stats = M.apply(body, type(options) == "table" and options or nil)
    local text = require("tools.luaprint").print(body)
    if shebang then text = shebang .. "\n" .. text end
    return text, stats
end

M.limits = M.limits
return M
