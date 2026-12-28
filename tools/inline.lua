-- Phase 4a, `--inline`: small local-function inlining, on the AST.
--
-- The pass rewrites a parsed Lua chunk before anything else touches it. It
-- finds `local function f(...) ... end` and `local f = function(...) ... end`
-- definitions whose body is small enough, and substitutes the body at the
-- call sites, preserving binding order, multi-values, varargs and tail calls.
--
-- What gets inlined
--   * `local function name(...)` and `local name = function(...)` only.
--     Methods, globals, `function a.b()` and runtime-assigned bindings are
--     never candidates.
--
-- Criteria (all are skip-this-candidate / skip-this-site, never
-- disqualify-the-build; every refusal reason is counted in the stats)
--   * size: body must fit `limits.max_statements` statements and
--     `limits.max_nodes` AST nodes (default 15 / 60), and no more than
--     `limits.max_copies` expansions may be emitted per callee (default 4),
--     and a function may receive at most `limits.max_fresh_locals` new
--     inline slots per run (default 24);
--   * recursion: a candidate that can reach itself through the candidate
--     graph (self or mutual recursion) is refused;
--   * arity: every `return` in the body must have the same statically known
--     value count k (a trailing dynamic call/vararg disqualifies). A body
--     with k > 0 must provably return on every path; k == 0 places no such
--     requirement. A body that is exactly one `return ...` statement is
--     treated as a dynamic-arity forwarder and takes a special path that
--     splices the value list at the call site instead of binding slots;
--   * control flow: `goto`/`::labels::`, `break`/`continue` and `<close>`
--     locals in the body disqualify it (the wrapper the pass introduces
--     would capture the jump, or the scope would close at the wrong point);
--     returns inside loops disqualify it;
--   * frame games: `error`, `getfenv` and `setfenv` calls in the body are
--     refused (they observe or rewrite the frame the callee runs in, which
--     inlining replaces);
--   * mutated upvalues: a body that assigns to a local of the defining
--     scope (through any path, including nested functions) is refused --
--     the rewritten body assigns to fresh locals, not to the original
--     cells, and on an error path the write would never happen;
--   * shadowing: a call site is refused when the binding visible there for
--     any captured name differs from the one visible at the definition
--     (frame identity, tracked across both walks);
--   * ordering: a call site is refused when some expression evaluated
--     before it in the same statement may have a side effect (an Index, a
--     call that is not itself inlined in order), when the call sits under
--     `and`/`or` short-circuiting or an IfExpr branch, in a loop condition,
--     or anywhere inside an assignment target that contains an Index (the
--     reference engine evaluates refs before values on the VM path and
--     after them on the plain path; an Index there orders them differently);
--   * vararg bodies: `...` in the body is refused unless the body is the
--     singular `return ...` forwarder, which splices the argument list;
--   * attribute boundaries (2a/2b): a candidate defined inside a `--@vm`
--     tier interval is never inlined (the per-proto knobs must survive);
--     unmarked callees may fold into an attributed caller. The NONE half of
--     a split build is plain Lua by construction and never crosses into the
--     VM half; cross-tier candidates are refused there too.
--
-- Error positions: clones keep the callee's line numbers, so errors raised
-- inside an inlined body blame the callee's source lines, not the call site.
--
-- `--inline` is off by default. Builds made without it are byte-identical
-- to builds made without this code.
local compiler = require("tools.luavm.compiler")

local M = {}

M.limits = { max_statements = 15, max_nodes = 60, max_copies = 4, max_fresh_locals = 24 }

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

local function statement_weight(block)
    local total = 0
    for _, s in ipairs(block or {}) do
        total = total + 1
        local tag = s.tag
        if tag == "If" then
            for _, branch in ipairs(s.branches) do total = total + statement_weight(branch.body) end
            total = total + statement_weight(s.other)
        elseif tag == "While" or tag == "Repeat" or tag == "ForNum" or tag == "ForIn" or tag == "Do" then
            total = total + statement_weight(s.body)
        elseif tag == "LocalFunction" then
            total = total + statement_weight(s.fn.body)
        elseif tag == "Assign" and s.values then
            for _, value in ipairs(s.values) do
                if type(value) == "table" and value.tag == "Function" then
                    total = total + statement_weight(value.body)
                end
            end
        end
    end
    return total
end

------------------------------------------------------------
-- scope machinery (frame identity by walk order)
------------------------------------------------------------
local function new_walker()
    return { scopes = {}, next_frame = 0 }
end

local function scope_push(w)
    w.next_frame = w.next_frame + 1
    local frame = { id = w.next_frame }
    w.scopes[#w.scopes + 1] = frame
    return frame
end

local function scope_pop(w)
    w.scopes[#w.scopes] = nil
end

local function scope_bind(w, name)
    local frame = w.scopes[#w.scopes]
    if not frame then error("inline: internal error: no scope for binding", 0) end
    frame[name] = true
end

local function scope_lookup(w, name)
    for i = #w.scopes, 1, -1 do
        if w.scopes[i][name] then return w.scopes[i].id end
    end
    return nil
end

local function depth_of(w, name)
    for i = #w.scopes, 1, -1 do
        if w.scopes[i][name] then return i end
    end
    return nil
end

------------------------------------------------------------
-- definite exits and dead-tail pruning
------------------------------------------------------------
local function contains_label(node)
    return walk(node, function(n) return n.tag == "Label" end)
end

local definite_exit_stmt -- forward declaration
local function block_definitely_exits(block)
    if #block == 0 then return false end
    return definite_exit_stmt(block[#block])
end
definite_exit_stmt = function(stmt)
    local tag = stmt.tag
    if tag == "Return" or tag == "Break" or tag == "Continue" or tag == "Goto" then
        return true
    elseif tag == "Do" then
        return block_definitely_exits(stmt.body)
    elseif tag == "If" then
        if #stmt.other == 0 then return false end
        for _, branch in ipairs(stmt.branches) do
            if not block_definitely_exits(branch.body) then return false end
        end
        return block_definitely_exits(stmt.other)
    end
    return false
end

-- Drop statements after a definite exit. Labels (jump targets) restart
-- reachability; so does any statement tree containing one.
local function prune_dead(block)
    local out, dead, dropped = {}, false, 0
    for _, stmt in ipairs(block) do
        if stmt.tag == "Label" then
            dead = false
            out[#out + 1] = stmt
        elseif dead then
            if contains_label(stmt) then
                dead = false
                out[#out + 1] = stmt
            else
                dropped = dropped + 1
            end
        else
            out[#out + 1] = stmt
            if definite_exit_stmt(stmt) then dead = true end
        end
    end
    for i = 1, #block do block[i] = nil end
    for i = 1, #out do block[i] = out[i] end
    return dropped
end

------------------------------------------------------------
-- identifiers and the fresh-name generator
------------------------------------------------------------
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
    base = base or "__lp_inl"
    fresh_counter = fresh_counter + 1
    local candidate = base .. "_" .. fresh_counter
    while used[candidate] do
        fresh_counter = fresh_counter + 1
        candidate = base .. "_" .. fresh_counter
    end
    used[candidate] = true
    return candidate
end

------------------------------------------------------------
-- candidate analysis
------------------------------------------------------------
local function new_candidate()
    return {
        captures = {},        -- name -> def-site frame id
        capture_order = {},   -- stable capture order
        refs = {},            -- every Var name referenced anywhere in the body
        returns = {},         -- {dynamic=bool, count=n} per depth-0 return
        singular_return = false,
        assign_free = false,
        err_frame = false,
        vararg_body = false,
        has_goto = false,
        has_label = false,
        has_close = false,
        has_break = false,
        has_continue = false,
        loop_return = false,
        reasons = {},
        copies = 0,
        refused = false,
        k = 0,
        est_fresh = 0,        -- estimated new locals per expansion
    }
end

local function add_reason(candidate, reason)
    if #candidate.reasons < 4 then candidate.reasons[#candidate.reasons + 1] = reason end
    candidate.refused = true
end

-- Walk the candidate body. `w` carries a child scope stack whose bottom is
-- empty; `def_scopes` is the def-site stack, consulted read-only to tell
-- "free local of the defining scope" (capture) from "global". Returns are
-- recorded only at function-literal depth 0 relative to the candidate.
local function analyze_fn(fn, w, def_scopes, cand_name, cand, depth, loop_depth)
    local function analyze_value(node)
        if type(node) ~= "table" then return end
        local tag = node.tag
        if tag == "Function" then
            scope_push(w)
            for _, param in ipairs(node.params) do scope_bind(w, param) end
            if node.vararg then scope_bind(w, "...") end
            for _, stmt in ipairs(node.body) do analyze_statement(stmt, depth + 1, loop_depth) end
            scope_pop(w)
            return
        end
        if tag == "Var" then
            cand.refs[node.name] = true
            if scope_lookup(w, node.name) == nil then
                local def = scope_lookup(def_scopes, node.name)
                if def and not cand.captures[node.name] then
                    cand.captures[node.name] = def
                    cand.capture_order[#cand.capture_order + 1] = node.name
                end
            end
            return
        end
        if tag == "Vararg" then
            if depth == 0 then cand.vararg_body = true end
            return
        end
        if tag == "Index" then
            analyze_value(node.base); analyze_value(node.key); return
        end
        if tag == "Unary" then
            analyze_value(node.x); return
        end
        if tag == "Binary" then
            analyze_value(node.left); analyze_value(node.right); return
        end
        if tag == "Paren" then
            analyze_value(node.x); return
        end
        if tag == "IfExpr" then
            for _, branch in ipairs(node.branches) do
                analyze_value(branch.cond); analyze_value(branch.value)
            end
            analyze_value(node.other); return
        end
        if tag == "Table" then
            for _, field in ipairs(node.fields) do
                analyze_value(field.key); analyze_value(field.value)
            end
            return
        end
        if tag == "Call" then
            if depth == 0 and not node.self and node.fn.tag == "Var" then
                local name = node.fn.name
                if name == "setfenv" or name == "getfenv" or name == "error" then
                    cand.err_frame = true
                end
            end
            analyze_value(node.fn)
            for _, arg in ipairs(node.args) do analyze_value(arg) end
            return
        end
        if tag == "Literal" then return end
        error("inline: unknown expression node '" .. tostring(tag) .. "'", 0)
    end

    function analyze_statement(stmt, d, ld)
        local tag = stmt.tag
        if tag == "Local" then
            for _, value in ipairs(stmt.values) do analyze_value(value) end
            for i, name in ipairs(stmt.names) do
                if d == 0 and stmt.attrs and stmt.attrs[i] == "close" then
                    cand.has_close = true
                end
                scope_bind(w, name)
            end
            return
        elseif tag == "LocalFunction" then
            scope_bind(w, stmt.name)
            analyze_value(stmt.fn)
            return
        elseif tag == "Assign" then
            for _, target in ipairs(stmt.targets) do
                if target.tag == "Var" then
                    if scope_lookup(w, target.name) == nil
                        and scope_lookup(def_scopes, target.name) ~= nil then
                        cand.assign_free = true
                    end
                else
                    analyze_value(target.base); analyze_value(target.key)
                end
            end
            for _, value in ipairs(stmt.values) do analyze_value(value) end
            return
        elseif tag == "CallStmt" then
            analyze_value(stmt.call); return
        elseif tag == "Return" then
            for _, value in ipairs(stmt.values) do analyze_value(value) end
            if d == 0 then
                local last = stmt.values[#stmt.values]
                local dynamic = last ~= nil and (last.tag == "Call" or last.tag == "Vararg")
                local count = #stmt.values
                if dynamic then count = -1 end
                cand.returns[#cand.returns + 1] = { dynamic = dynamic, count = count }
                if ld > 0 then cand.loop_return = true end
            end
            return
        elseif tag == "If" then
            for _, branch in ipairs(stmt.branches) do
                analyze_value(branch.cond)
                scope_push(w)
                for _, s in ipairs(branch.body) do analyze_statement(s, d, ld) end
                scope_pop(w)
            end
            scope_push(w)
            for _, s in ipairs(stmt.other) do analyze_statement(s, d, ld) end
            scope_pop(w)
            return
        elseif tag == "While" then
            analyze_value(stmt.cond)
            scope_push(w)
            for _, s in ipairs(stmt.body) do analyze_statement(s, d, ld + 1) end
            scope_pop(w)
            return
        elseif tag == "Repeat" then
            scope_push(w)
            for _, s in ipairs(stmt.body) do analyze_statement(s, d, ld + 1) end
            analyze_value(stmt.cond) -- until-cond sees the body scope
            scope_pop(w)
            return
        elseif tag == "ForNum" then
            analyze_value(stmt.init); analyze_value(stmt.limit); analyze_value(stmt.step)
            scope_push(w)
            scope_bind(w, stmt.name)
            for _, s in ipairs(stmt.body) do analyze_statement(s, d, ld + 1) end
            scope_pop(w)
            return
        elseif tag == "ForIn" then
            for _, value in ipairs(stmt.values) do analyze_value(value) end
            scope_push(w)
            for _, name in ipairs(stmt.names) do scope_bind(w, name) end
            for _, s in ipairs(stmt.body) do analyze_statement(s, d, ld + 1) end
            scope_pop(w)
            return
        elseif tag == "Do" then
            scope_push(w)
            for _, s in ipairs(stmt.body) do analyze_statement(s, d, ld) end
            scope_pop(w)
            return
        elseif tag == "Goto" then
            -- any depth: a clone carries the labels and gotos into the caller,
            -- so the second copy duplicates the labels and breaks the build
            cand.has_goto = true
            return
        elseif tag == "Label" then
            cand.has_label = true
            return
        elseif tag == "Break" then
            if d == 0 then cand.has_break = true end
            return
        elseif tag == "Continue" then
            if d == 0 then cand.has_continue = true end
            return
        elseif tag == "Empty" then
            return
        else
            error("inline: unknown statement node '" .. tostring(tag) .. "'", 0)
        end
    end

    for _, stmt in ipairs(fn.body) do analyze_statement(stmt, depth, loop_depth) end
end

-- A body that is exactly one `return ...` (or `return`) is a dynamic-arity
-- forwarder and takes the splice path; everything else needs uniform static
-- arity.
local function compute_returns(cand, fn)
    local singular = #fn.body == 1 and fn.body[1].tag == "Return"
    cand.singular_return = singular
    if singular then
        cand.k = -1
        return
    end
    if cand.vararg_body then
        add_reason(cand, "vararg body")
    end
    for _, r in ipairs(cand.returns) do
        if r.dynamic then add_reason(cand, "dynamic-arity return") end
    end
    if cand.refused then return end
    if #cand.returns == 0 then
        cand.k = 0
    else
        local k = cand.returns[1].count
        for _, r in ipairs(cand.returns) do
            if r.count ~= k then add_reason(cand, "mixed return arity") end
        end
        if cand.refused then return end
        cand.k = k
    end
    if cand.k > 0 and not block_definitely_exits(fn.body) then
        add_reason(cand, "fall-through with values")
    end
    if cand.loop_return then add_reason(cand, "return inside loop") end
    if cand.assign_free then add_reason(cand, "mutates captured upvalue") end
    if cand.err_frame then add_reason(cand, "observes the call frame") end
    if cand.has_goto then add_reason(cand, "goto") end
    if cand.has_label then add_reason(cand, "label") end
    if cand.has_close then add_reason(cand, "close variable at depth 0") end

    -- Depth-0 (top-level of the candidate body) continue/break can only
    -- rebind to the wrapper the pass splices around the clone on luau
    -- hosts; defensively refuse where the analysis reports them. Breaks
    -- nested in the candidate's own loops keep their binding and are fine.
    if cand.has_continue then add_reason(cand, "continue at depth 0") end
end

local function cand_from_def(stmt, fn, w, def_frame, cand_name, depth_analysis)
    local cand = new_candidate()
    local child = new_walker()
    scope_push(child)  -- the callee's own frame
    scope_bind(child, cand_name)
    for _, param in ipairs(fn.params) do scope_bind(child, param) end
    if fn.vararg then scope_bind(child, "...") end
    analyze_fn(fn, child, w, cand_name, cand, 0, 0)
    compute_returns(cand, fn)
    return cand
end

-- Node cap counts the whole body once, at analysis time.
local function check_size(cand, fn, limits)
    if count_nodes(fn) > limits.max_nodes then add_reason(cand, "too many AST nodes") end
    if statement_weight(fn.body) > limits.max_statements then add_reason(cand, "too many statements") end
end

-- Mutual recursion: any reference cycle among otherwise eligible candidates
-- refuses every candidate on it (the pass splices bodies verbatim; a clone
-- that re-mentions a candidate would duplicate it forever if call sites were
-- ever re-expanded, and the size accounting stops being meaningful).
local function refuse_cycles(candidates)
    local state, stack = {}, {}
    local function visit(i)
        state[i] = 1
        stack[#stack + 1] = i
        local cand = candidates[i]
        for j = 1, #candidates do
            if cand.refs[candidates[j].name] then
                local s = state[j]
                if s == nil then
                    visit(j)
                elseif s == 1 then
                    local on_cycle = false
                    for m = 1, #stack do
                        local n = stack[m]
                        if n == j then on_cycle = true end
                        if on_cycle then add_reason(candidates[n], "mutually recursive") end
                    end
                end
            end
        end
        stack[#stack] = nil
        state[i] = 2
    end
    for i = 1, #candidates do
        if state[i] == nil then visit(i) end
    end
end

------------------------------------------------------------
-- phase 1: collection -- find and analyze every candidate
------------------------------------------------------------
local function collect_candidates(body, limits, tiers)
    local w = new_walker()
    local candidates, by_key = {}, {}

    local function attributed(line)
        if not tiers then return false end
        for _, interval in ipairs(tiers) do
            if line >= interval.from and line <= interval["to"] then return true end
        end
        return false
    end

    local visit_block, visit_value

    local function register(name, fn, stmt, def_frame_id)
        local cand = cand_from_def(stmt, fn, w, def_frame_id, name)
        check_size(cand, fn, limits)
        if attributed(fn.line or 0) then add_reason(cand, "--@vm attribute") end
        cand.name = name
        cand.fn = fn
        cand.stmt = stmt
        cand.def_frame = def_frame_id
        candidates[#candidates + 1] = cand
        by_key[name .. "\0" .. def_frame_id] = cand
    end

    local function visit_statement(stmt)
        local tag = stmt.tag
        if tag == "LocalFunction" then
            local def_frame_id = w.scopes[#w.scopes].id
            register(stmt.name, stmt.fn, stmt, def_frame_id)
            scope_bind(w, stmt.name)
            visit_block(stmt.fn.body, stmt.fn.params)
        elseif tag == "Local" then
            local fn = #stmt.names == 1 and #stmt.values == 1 and stmt.values[1].tag == "Function"
                and not (stmt.attrs and stmt.attrs[1]) and stmt.values[1] or nil
            if fn then
                local def_frame_id = w.scopes[#w.scopes].id
                register(stmt.names[1], fn, stmt, def_frame_id)
            end
            for _, value in ipairs(stmt.values) do visit_value(value) end
            for _, name in ipairs(stmt.names) do scope_bind(w, name) end
        elseif tag == "Assign" then
            for _, target in ipairs(stmt.targets) do
                if target.tag ~= "Var" then
                    visit_value(target.base); visit_value(target.key)
                end
            end
            for _, value in ipairs(stmt.values) do visit_value(value) end
        elseif tag == "CallStmt" then
            visit_value(stmt.call)
        elseif tag == "Return" then
            for _, value in ipairs(stmt.values) do visit_value(value) end
        elseif tag == "If" then
            for _, branch in ipairs(stmt.branches) do
                visit_value(branch.cond)
                visit_block(branch.body)
            end
            visit_block(stmt.other)
        elseif tag == "While" then
            visit_value(stmt.cond)
            visit_block(stmt.body)
        elseif tag == "Repeat" then
            visit_block(stmt.body)
            visit_value(stmt.cond)
        elseif tag == "ForNum" then
            visit_value(stmt.init); visit_value(stmt.limit); visit_value(stmt.step)
            visit_block(stmt.body, { stmt.name })
        elseif tag == "ForIn" then
            for _, value in ipairs(stmt.values) do visit_value(value) end
            visit_block(stmt.body, stmt.names)
        elseif tag == "Do" then
            visit_block(stmt.body)
        end -- Break/Continue/Label/Goto/Empty: nothing to find inside
    end

    function visit_block(block, binds)
        scope_push(w)
        if binds then for _, name in ipairs(binds) do scope_bind(w, name) end end
        for _, stmt in ipairs(block) do visit_statement(stmt) end
        scope_pop(w)
    end

    function visit_value(value)
        if type(value) ~= "table" then return end
        if value.tag == "Function" then
            visit_block(value.body, value.params) -- a nested candidate's home
        end
    end

    -- Every block pushes its own frame; the chunk root is one of them.
    visit_block(body)

    refuse_cycles(candidates)
    for _, cand in ipairs(candidates) do
        local p = #cand.fn.params
        local u = #cand.capture_order
        cand.est_fresh = cand.singular_return and (p + u) or (p + u + math.max(cand.k, 0))
    end
    return candidates, by_key
end

------------------------------------------------------------
-- phase 2: rewriting -- per-site clone, rename, substitute
------------------------------------------------------------

-- Deep copy the body and rewrite every binding to a fresh name, resolving
-- references: callee-local -> fresh, def-site capture -> capture slot,
-- otherwise global (unchanged). Depth-0 `return`s become assignments to the
-- result slots plus a `break` out of the wrapper loop; statements after a
-- rewritten return (or any definite exit) are pruned per block. The clone is
-- fresh per call site, so names never collide across expansions.
local function rename_clone(fn, site, used, k)
    site.slot_fresh = site.slot_fresh or {}
    site.param_fresh = site.param_fresh or {}
    site.capture_map = site.capture_map or {}

    local frames = {}
    local function push_frame() frames[#frames + 1] = {} end
    local function pop_frame() frames[#frames] = nil end
    local function resolve(name)
        for i = #frames, 1, -1 do
            local hit = frames[i][name]
            if hit then return hit end
        end
        local cap = site.capture_map[name]
        if cap then return cap end
        return name
    end
    local function bind(name, base)
        local n = fresh(used, base)
        frames[#frames][name] = n
        return n
    end

    local walk_block, walk_statement -- mutually recursive, declared up front

    local function walk_value(node, d)
        if type(node) ~= "table" then return end
        local tag = node.tag
        if tag == "Function" then
            push_frame()
            for i, param in ipairs(node.params) do
                node.params[i] = bind(param)
            end
            walk_block(node.body, d + 1)
            pop_frame()
            return
        end
        if tag == "Var" then
            node.name = resolve(node.name)
            return
        end
        if tag == "Index" then
            walk_value(node.base, d); walk_value(node.key, d); return
        end
        if tag == "Unary" then
            walk_value(node.x, d); return
        end
        if tag == "Binary" then
            walk_value(node.left, d); walk_value(node.right, d); return
        end
        if tag == "Paren" then
            walk_value(node.x, d); return
        end
        if tag == "IfExpr" then
            for _, branch in ipairs(node.branches) do
                walk_value(branch.cond, d); walk_value(branch.value, d)
            end
            walk_value(node.other, d); return
        end
        if tag == "Table" then
            for _, field in ipairs(node.fields) do
                walk_value(field.key, d); walk_value(field.value, d)
            end
            return
        end
        if tag == "Call" then
            if node.self then walk_value(node.self, d) end
            walk_value(node.fn, d)
            for _, arg in ipairs(node.args) do walk_value(arg, d) end
            return
        end
        -- Vararg, Literal: nothing to rename.
    end

    -- Returns nil when the statement only mutates in place, or the list of
    -- replacement statements to splice in (depth-0 return rewrite).
    function walk_statement(stmt, d)
        local tag = stmt.tag
        if tag == "Local" then
            for _, value in ipairs(stmt.values) do walk_value(value, d) end
            for i, name in ipairs(stmt.names) do
                stmt.names[i] = bind(name)
            end
            return
        elseif tag == "LocalFunction" then
            stmt.name = bind(stmt.name)
            walk_value(stmt.fn, d)
            return
        elseif tag == "Assign" then
            for _, target in ipairs(stmt.targets) do
                if target.tag == "Var" then target.name = resolve(target.name)
                else
                    walk_value(target.base, d); walk_value(target.key, d)
                end
            end
            for _, value in ipairs(stmt.values) do walk_value(value, d) end
            return
        elseif tag == "CallStmt" then
            walk_value(stmt.call, d); return
        elseif tag == "Return" then
            if d > 0 or site.k < 0 then
                for _, value in ipairs(stmt.values) do walk_value(value, d) end
                return
            end
            for _, value in ipairs(stmt.values) do walk_value(value, d) end
            local brk = { tag = "Break", line = stmt.line, col = stmt.col }
            if k == 0 then
                -- uniform static arity 0: an empty `return`, no slots
                return { brk }
            end
            local targets = {}
            for j = 1, k do
                targets[j] = { tag = "Var", name = site.slot_fresh[j],
                    line = stmt.line, col = stmt.col }
            end
            local assign = { tag = "Assign", targets = targets, values = stmt.values,
                line = stmt.line, col = stmt.col }
            return { assign, brk }
        elseif tag == "If" then
            for _, branch in ipairs(stmt.branches) do
                walk_value(branch.cond, d)
                push_frame()
                walk_block(branch.body, d)
                pop_frame()
            end
            push_frame()
            walk_block(stmt.other, d)
            pop_frame()
            return
        elseif tag == "While" then
            walk_value(stmt.cond, d)
            push_frame()
            walk_block(stmt.body, d)
            pop_frame()
            return
        elseif tag == "Repeat" then
            push_frame()
            walk_block(stmt.body, d)
            walk_value(stmt.cond, d)
            pop_frame()
            return
        elseif tag == "ForNum" then
            walk_value(stmt.init, d); walk_value(stmt.limit, d); walk_value(stmt.step, d)
            push_frame()
            stmt.name = bind(stmt.name)
            walk_block(stmt.body, d)
            pop_frame()
            return
        elseif tag == "ForIn" then
            for _, value in ipairs(stmt.values) do walk_value(value, d) end
            push_frame()
            for i, name in ipairs(stmt.names) do stmt.names[i] = bind(name) end
            walk_block(stmt.body, d)
            pop_frame()
            return
        elseif tag == "Do" then
            push_frame()
            walk_block(stmt.body, d)
            pop_frame()
            return
        elseif tag == "Break" or tag == "Continue"
            or tag == "Label" or tag == "Goto" or tag == "Empty" then
            -- refused candidates never carry these at depth 0; nothing binds
            return
        else
            error("inline: unknown statement node '" .. tostring(tag) .. "'", 0)
        end
    end

    function walk_block(block, d)
        local i = 1
        while i <= #block do
            local stmt = block[i]
            local out = walk_statement(stmt, d)
            if out then
                block[i] = out[1]
                for j = #out, 2, -1 do table.insert(block, i + 1, out[j]) end
                i = i + #out
            else
                i = i + 1
            end
        end
        prune_dead(block)
    end

    push_frame()
    for i, param in ipairs(fn.params) do
        frames[#frames][param] = site.param_fresh[i]
        fn.params[i] = site.param_fresh[i]
    end
    walk_block(fn.body, 0)
    pop_frame()
end

-- Values-list position of a call decides how many values the site consumes.
-- `info` is one of:
--   { kind = "list", list, index, count, multi_ok }  -- in an expression list
--   { kind = "field", parent, key }                  -- any other expression slot
--   { kind = "statement" }                           -- the call is the statement
local function position_of(info)
    if info.kind == "statement" then return "statement" end
    if (info.kind == "list" or info.kind == "table_fields")
        and info.multi_ok and info.index == info.count then
        return "multi"
    end
    return "single"
end

local LIST_MULTI_OK = { Local = true, Assign = true, Return = true,
    Call = true, ForIn = true, Table = true }

-- Decide the calls of one statement in evaluation order. Every impure or
-- short-circuited node before a call in the same statement disqualifies the
-- call; decided calls stay transparent to later calls (their expansions are
-- spliced in evaluation order in front of the statement).
local function decide_calls(stmt, w, by_key, limits, ctx, stats)
    local decided = {}
    local prefix_ok = true
    local short = 0
    local has_index_target = false

    if stmt.tag == "Assign" then
        for _, target in ipairs(stmt.targets) do
            if target.tag ~= "Var" then has_index_target = true break end
        end
    end

    local visit_value
    local field = function(node, parent, key) return { kind = "field", parent = parent, key = key } end
    local function list_info(tag, list, index)
        return { kind = "list", list = list, index = index, count = #list,
            multi_ok = LIST_MULTI_OK[tag] and true or false }
    end

    local function visit_statement_body_placeholder() end -- (nested statements visit separately)

    visit_value = function(node, info)
        if type(node) ~= "table" then return end
        local tag = node.tag
        if tag == "Function" then return end -- a nested world with its own statements

        if tag == "Call" then
            local cand, reason = nil, nil
            if node.self ~= nil then
                reason = "method call"
            elseif node.fn.tag ~= "Var" then
                reason = "indirect callee"
            elseif short > 0 then
                reason = "short-circuit context"
            elseif has_index_target then
                reason = "index assignment target"
            elseif not prefix_ok then
                reason = "impure prefix"
            else
                local def_frame = scope_lookup(w, node.fn.name)
                cand = def_frame and by_key[node.fn.name .. "\0" .. def_frame] or nil
                if not cand then reason = "not a local candidate" end
            end
            if cand then
                if cand.refused then
                    reason = "candidate refused: " .. tostring(cand.reasons[1] or "?")
                    cand = nil
                elseif cand.copies >= limits.max_copies then
                    reason = "copy budget exhausted"
                    cand = nil
                elseif ctx.fresh_in_fn + cand.est_fresh > limits.max_fresh_locals then
                    reason = "local budget exhausted"
                    cand = nil
                else
                    for _, capture in ipairs(cand.capture_order) do
                        if scope_lookup(w, capture) ~= cand.captures[capture] then
                            cand = nil
                            reason = "shadowed binding"
                            break
                        end
                    end
                end
            end
            if cand then
                decided[#decided + 1] = { node = node, info = info, cand = cand }
            else
                stats.skipped = stats.skipped + 1
                stats["skipped_" .. (reason == "short-circuit context" and "short_circuit"
                    or reason == "impure prefix" and "prefix"
                    or reason == "index assignment target" and "index_target"
                    or "refused")] = (stats["skipped_" .. (reason == "short-circuit context" and "short_circuit"
                    or reason == "impure prefix" and "prefix"
                    or reason == "index assignment target" and "index_target"
                    or "refused")] or 0) + 1
                prefix_ok = false
            end
            visit_value(node.fn, field(node, node, "fn"))
            for i, arg in ipairs(node.args) do
                visit_value(arg, list_info("Call", node.args, i))
            end
            return
        end

        if tag == "Index" then
            prefix_ok = false
            visit_value(node.base, field(node, node, "base"))
            visit_value(node.key, field(node, node, "key"))
            return
        end
        if tag == "Unary" then
            visit_value(node.x, field(node, node, "x"))
            return
        end
        if tag == "Binary" then
            visit_value(node.left, field(node, node, "left"))
            local is_short = node.op == "and" or node.op == "or"
            if is_short then short = short + 1 end
            visit_value(node.right, field(node, node, "right"))
            if is_short then short = short - 1 end
            return
        end
        if tag == "Paren" then
            visit_value(node.x, field(node, node, "x"))
            return
        end
        if tag == "IfExpr" then
            for _, branch in ipairs(node.branches) do
                visit_value(branch.cond, field(node, branch, "cond"))
                short = short + 1
                visit_value(branch.value, field(node, branch, "value"))
                short = short - 1
            end
            short = short + 1
            visit_value(node.other, field(node, node, "other"))
            short = short - 1
            return
        end
        if tag == "Table" then
            for i, fld in ipairs(node.fields) do
                visit_value(fld.key, field(node, fld, "key"))
                -- only a trailing *array* field expands multiple values
                -- (the VM compiles it with CALLM+SETLISTM); anything else is
                -- a single-value slot
                local multi = fld.array == true and i == #node.fields
                visit_value(fld.value, { kind = "table_fields", list = node.fields,
                    index = i, count = #node.fields, multi_ok = multi })
            end
            return
        end
        -- Vararg, Literal, Var: no side effects
    end

    if stmt.tag == "Local" then
        for i, value in ipairs(stmt.values) do
            visit_value(value, list_info("Local", stmt.values, i))
        end
    elseif stmt.tag == "LocalFunction" then
        -- the body is its own statement world
    elseif stmt.tag == "Assign" then
        for _, target in ipairs(stmt.targets) do
            if target.tag ~= "Var" then
                visit_value(target.base, field(stmt, target, "base"))
                visit_value(target.key, field(stmt, target, "key"))
            end
        end
        for i, value in ipairs(stmt.values) do
            visit_value(value, list_info("Assign", stmt.values, i))
        end
    elseif stmt.tag == "CallStmt" then
        visit_value(stmt.call, { kind = "statement" })
    elseif stmt.tag == "Return" then
        for i, value in ipairs(stmt.values) do
            visit_value(value, list_info("Return", stmt.values, i))
        end
    elseif stmt.tag == "If" then
        for _, branch in ipairs(stmt.branches) do visit_value(branch.cond, field(stmt, branch, "cond")) end
    elseif stmt.tag == "While" or stmt.tag == "Repeat" then
        short = short + 1 -- the condition runs per iteration: never hoistable
        visit_value(stmt.cond, field(stmt, stmt, "cond"))
        short = short - 1
    elseif stmt.tag == "ForNum" then
        visit_value(stmt.init, field(stmt, stmt, "init"))
        visit_value(stmt.limit, field(stmt, stmt, "limit"))
        visit_value(stmt.step, field(stmt, stmt, "step"))
    elseif stmt.tag == "ForIn" then
        for i, value in ipairs(stmt.values) do
            visit_value(value, list_info("ForIn", stmt.values, i))
        end
    end
    return decided
end

local function splice_tail(list, index, newnodes)
    table.remove(list, index)
    for j = #newnodes, 1, -1 do table.insert(list, index, newnodes[j]) end
end

-- A trailing array field with a multi-returning call expands into one
-- array field per expanded value, with re-numbered contiguous keys (the
-- parser emits key literals). The last inserted field stays the table's
-- last field, so if it holds a call/vararg it expands at run time exactly
-- like the original did.
local function splice_table_fields(fields, index, newnodes)
    local field = fields[index]
    local base = 1
    if field.key and field.key.tag == "Literal" and type(field.key.value) == "number" then
        base = field.key.value
    end
    local newfields = {}
    for j = 1, #newnodes do
        local expr = newnodes[j]
        newfields[#newfields + 1] = {
            key = { tag = "Literal", value = base + j - 1, line = expr.line, col = expr.col },
            value = expr, array = true, line = expr.line, col = expr.col }
    end
    splice_tail(fields, index, newfields)
end

local function replace_in_info(info, replacements)
    if info.kind == "statement" then return end -- statement consumed by the caller
    if info.kind == "list" then
        splice_tail(info.list, info.index, replacements)
        return
    end
    if info.kind == "table_fields" then
        info.list[info.index].value = replacements[1]
        return
    end
    -- field: exactly one replacement node
    info.parent[info.key] = replacements[1]
end

local function var_node(name, line, col)
    return { tag = "Var", name = name, line = line, col = col }
end

-- Build the expansion statements for one decided call and splice the
-- replacements into its statement. Returns true when the call was inlined.
local function apply_expansion(d, ctx)
    local cand, node, info = d.cand, d.node, d.info
    local fn = cand.fn
    local used = ctx.used
    local stats = ctx.stats
    local forward = cand.k == -1
    local pos = position_of(info)
    local forward_target

    local p = #fn.params
    local m = #node.args
    local args = node.args
    local head_n = math.min(p, m)
    local site = { param_fresh = {}, slot_fresh = {}, capture_map = {}, k = forward and -1 or cand.k }
    for i = 1, p do site.param_fresh[i] = fresh(used) end
    if not forward then
        for j = 1, cand.k do site.slot_fresh[j] = fresh(used) end
    end
    for _, name in ipairs(cand.capture_order) do
        site.capture_map[name] = fresh(used, "__lp_inl_u")
    end

    
-- Scan a forwarder return-tree for varargs. Exactly one vararg is allowed,
-- in the last slot of a multi-value list (a Return value list or a Call's
-- argument list); it is spliceable and its position is returned. Every
-- other position is a non-final vararg (Lua truncates it to one value) and
-- refuses. Returns the target or nil; bad=true when a vararg is unspliceable.
local function scan_forward_target(root_values)
    local target, bad = nil, false
    local function scan(node, list, index, multi_slot)
        if bad or type(node) ~= "table" then return end
        local tag = node.tag
        if tag == "Vararg" then
            if not multi_slot or target then bad = true
            else target = { list = list, index = index } end
            return
        end
        if tag == "Call" then
            if node.self then scan(node.self, nil, nil, false) end
            scan(node.fn, nil, nil, false)
            for i, arg in ipairs(node.args) do
                scan(arg, node.args, i, i == #node.args)
            end
            return
        end
        if tag == "Return" then
            for i, value in ipairs(node.values) do
                scan(value, node.values, i, i == #node.values)
            end
            return
        end
        for k, v in pairs(node) do
            if type(v) == "table" and k ~= "line" and k ~= "col" then
                scan(v, nil, nil, false)
            end
        end
    end
    for i, value in ipairs(root_values) do
        scan(value, root_values, i, i == #root_values)
    end
    if bad then return nil, true end
    return target, false
end

-- Forwarders (a body that is exactly one Return): the expanded values
    -- replace the call at the call site, so nothing may reference the
    -- locals of the clone. The rewrite pass can prepend bindings in front of
    -- the Return (inner candidate expansions touching the Return); a clone
    -- shaped like that refuses instead of emitting dangling references.
    -- Varargs may appear exactly once, in the trailing slot of a multi-value
    -- list (the Return's values or a Call's args); anything else is a
    -- non-final vararg, which Lua truncates to one value -- not spliceable
    -- here. A forwarder with no vararg at all is fine.
    if forward then
        -- Local* prefix plus a trailing Return (the shape inner expansions
        -- produce by hoisting bindings in front of the body's Return)
        local n = #fn.body
        local last = fn.body[n]
        local shape_ok = last ~= nil and last.tag == "Return"
        if shape_ok then
            for i = 1, n - 1 do
                if fn.body[i].tag ~= "Local" then shape_ok = false break end
            end
        end
        if not shape_ok then
            stats.skipped = stats.skipped + 1
            stats.skipped_forward = (stats.skipped_forward or 0) + 1
            return false
        end
        -- a vararg in a leading Local binding is never spliceable
        for i = 1, n - 1 do
            local values = fn.body[i].values
            for j, value in ipairs(values) do
                local found = false
                walk(value, function(v)
                    if v.tag == "Vararg" then found = true return true end
                    return false
                end)
                if found then
                    stats.skipped = stats.skipped + 1
                    stats.skipped_forward = (stats.skipped_forward or 0) + 1
                    return false
                end
            end
        end
        local target, bad = scan_forward_target(last.values)
        if bad then
            stats.skipped = stats.skipped + 1
            stats.skipped_forward = (stats.skipped_forward or 0) + 1
            return false
        end
        forward_target = target
    end

    -- evaluation order is preserved by hoisting in front of the statement:
    -- the head binding (args 1..p; a multi-expanding last arg fills the tail
    -- parameter slots from the values list), a discard binding for extra
    -- args, then the captured def-site reads, then the body itself.
    local out = ctx.out
    local head_names = {}
    for i = 1, p do head_names[i] = site.param_fresh[i] end
    if head_n > 0 then
        local kept = args
        if m > p then
            kept = {}
            for i = 1, head_n do kept[i] = args[i] end
        end
        out[#out + 1] = { tag = "Local", names = head_names, values = kept,
            line = node.line, col = node.col }
        if m > p and not forward_target then
            local extras = {}
            for i = p + 1, m do extras[#extras + 1] = args[i] end
            out[#out + 1] = { tag = "Local", names = { fresh(used, "__lp_inl_d") },
                values = extras, line = node.line, col = node.col }
        end
    elseif p > 0 then
        -- no arguments at all: every parameter binds nil
        out[#out + 1] = { tag = "Local", names = head_names, values = {},
            line = node.line, col = node.col }
    elseif m > 0 and not forward_target then
        local extras = {}
        for i = 1, m do extras[#extras + 1] = args[i] end
        out[#out + 1] = { tag = "Local", names = { fresh(used, "__lp_inl_d") },
            values = extras, line = node.line, col = node.col }
    end
    if #cand.capture_order > 0 then
        local names, values = {}, {}
        for _, name in ipairs(cand.capture_order) do
            names[#names + 1] = site.capture_map[name]
            values[#values + 1] = var_node(name, node.line, node.col)
        end
        out[#out + 1] = { tag = "Local", names = names, values = values,
            line = node.line, col = node.col }
    end

    local raw = clone(fn)
    rename_clone(raw, site, used, site.k)

    if forward then
        -- rename_clone renamed the values in place (site.k == -1 keeps the
        -- Return and does not rewrite it). Splice the argument tail in
        -- place of the one trailing Vararg; an unconsumed tail could not
        -- exist here (the scan above found the target), so the tail must
        -- land in the clone.
        local tail = {}
        for i = p + 1, m do tail[#tail + 1] = args[i] end
        local n_body = #raw.body
        for i = 1, n_body - 1 do out[#out + 1] = raw.body[i] end
        local values = raw.body[n_body].values
        if forward_target then
            local target, bad = scan_forward_target(values)
            if bad or not target then
                -- clone shape changed unexpectedly; never corrupt the site
                error("inline: forwarder clone lost its vararg target", 0)
            end
            splice_tail(target.list, target.index, tail)
        elseif #tail > 0 then
            -- the clone does not consume the args past the params: they are
            -- evaluated (pure evaluation has already happened by having been
            -- evaluated inline here) and discarded, matching a real call.
            out[#out + 1] = { tag = "Local", names = { fresh(used, "__lp_inl_d") },
                values = tail, line = node.line, col = node.col }
        end
        local expanded = values
        if pos == "multi" then
            if info.kind == "table_fields" then
                splice_table_fields(info.list, info.index, expanded)
            elseif info.kind == "list" then
                splice_tail(info.list, info.index, expanded)
            end
        elseif pos == "statement" then
            if #expanded > 0 then
                out[#out + 1] = { tag = "Local", names = { fresh(used, "__lp_inl_d") },
                    values = expanded, line = node.line, col = node.col }
            end
        else -- single: discard-bind everything, keep the first value
            if #expanded <= 1 then
                local only = expanded[1] or { tag = "Literal", value = nil, is_nil = true,
                    line = node.line, col = node.col }
                replace_in_info(info, { only })
            else
                local keep = fresh(used, "__lp_inl_d")
                out[#out + 1] = { tag = "Local", names = { keep },
                    values = expanded, line = node.line, col = node.col }
                replace_in_info(info, { var_node(keep, node.line, node.col) })
            end
        end
        cand.copies = cand.copies + 1
        ctx.fresh_in_fn = ctx.fresh_in_fn + head_n + #cand.capture_order
        stats.inlined = stats.inlined + 1
        return true
    end

    -- slot model
    if cand.k > 0 then
        local names = {}
        for j = 1, cand.k do names[j] = site.slot_fresh[j] end
        out[#out + 1] = { tag = "Local", names = names, values = {},
            line = node.line, col = node.col }
    end
    -- the wrapper frame: `repeat ... until true` runs exactly once, so a
    -- body that falls through exits naturally. The rewritten depth-0 returns
    -- carry their own assign + break, and `break` is legal exactly at the
    -- end of the wrapper's block (and at the end of each inner block after
    -- pruning).
    local loop = { tag = "Repeat",
        body = raw.body,
        cond = { tag = "Literal", value = true, line = node.line, col = node.col },
        line = node.line, col = node.col }
    out[#out + 1] = loop

    if pos == "statement" then
        -- the call vanishes with the statement; the block already ran
    elseif pos == "multi" then
        local repl = {}
        for j = 1, cand.k do repl[j] = var_node(site.slot_fresh[j], node.line, node.col) end
        splice_tail(info.list, info.index, repl)
    else
        replace_in_info(info, { var_node(site.slot_fresh[1], node.line, node.col) })
    end
    cand.copies = cand.copies + 1
    ctx.fresh_in_fn = ctx.fresh_in_fn + cand.est_fresh
    stats.inlined = stats.inlined + 1
    return true
end

-- Track bindings while rewriting so frame identity (used for the capture
-- shadow check) stays valid for later statements.
local function bind_statement(stmt, w)
    local tag = stmt.tag
    if tag == "Local" then
        for _, name in ipairs(stmt.names) do scope_bind(w, name) end
    elseif tag == "LocalFunction" then
        scope_bind(w, stmt.name)
    end
end

-- Blocks nest: rewrite every nested block with the same scope discipline the
-- collector used (one frame per block, loop variables and parameters bound in
-- the block's own frame).
local rewrite_block_inner

local function rewrite_value(node, w, ctx)
    if type(node) ~= "table" then return end
    local tag = node.tag
    if tag == "Function" then
        local keep = ctx.fresh_in_fn
        ctx.fresh_in_fn = 0
        local out = rewrite_block_inner(node.body, w, ctx, node.params)
        for i = #node.body, 1, -1 do node.body[i] = nil end
        for i, s in ipairs(out) do node.body[i] = s end
        ctx.fresh_in_fn = keep
        return
    end
    if tag == "Index" then
        rewrite_value(node.base, w, ctx); rewrite_value(node.key, w, ctx); return
    end
    if tag == "Unary" then
        rewrite_value(node.x, w, ctx); return
    end
    if tag == "Binary" then
        rewrite_value(node.left, w, ctx); rewrite_value(node.right, w, ctx); return
    end
    if tag == "Paren" then
        rewrite_value(node.x, w, ctx); return
    end
    if tag == "IfExpr" then
        for _, branch in ipairs(node.branches) do
            rewrite_value(branch.cond, w, ctx); rewrite_value(branch.value, w, ctx)
        end
        rewrite_value(node.other, w, ctx); return
    end
    if tag == "Table" then
        for _, field in ipairs(node.fields) do
            rewrite_value(field.key, w, ctx); rewrite_value(field.value, w, ctx)
        end
        return
    end
    if tag == "Call" then
        if node.self then rewrite_value(node.self, w, ctx) end
        rewrite_value(node.fn, w, ctx)
        for _, arg in ipairs(node.args) do rewrite_value(arg, w, ctx) end
        return
    end
end

local function rewrite_statement_children(stmt, w, ctx)
    local tag = stmt.tag
    if tag == "Local" then
        for _, value in ipairs(stmt.values) do rewrite_value(value, w, ctx) end
    elseif tag == "LocalFunction" then
        rewrite_value(stmt.fn, w, ctx)
    elseif tag == "Assign" then
        for _, target in ipairs(stmt.targets) do
            if target.tag ~= "Var" then
                rewrite_value(target.base, w, ctx); rewrite_value(target.key, w, ctx)
            end
        end
        for _, value in ipairs(stmt.values) do rewrite_value(value, w, ctx) end
    elseif tag == "CallStmt" then
        rewrite_value(stmt.call, w, ctx)
    elseif tag == "Return" then
        for _, value in ipairs(stmt.values) do rewrite_value(value, w, ctx) end
    elseif tag == "If" then
        for _, branch in ipairs(stmt.branches) do
            rewrite_value(branch.cond, w, ctx)
            branch.body = rewrite_block_inner(branch.body, w, ctx)
        end
        stmt.other = rewrite_block_inner(stmt.other, w, ctx)
    elseif tag == "While" then
        rewrite_value(stmt.cond, w, ctx)
        stmt.body = rewrite_block_inner(stmt.body, w, ctx)
    elseif tag == "Repeat" then
        stmt.body = rewrite_block_inner(stmt.body, w, ctx)
        rewrite_value(stmt.cond, w, ctx)
    elseif tag == "ForNum" then
        rewrite_value(stmt.init, w, ctx)
        rewrite_value(stmt.limit, w, ctx)
        rewrite_value(stmt.step, w, ctx)
        stmt.body = rewrite_block_inner(stmt.body, w, ctx, { stmt.name })
    elseif tag == "ForIn" then
        for _, value in ipairs(stmt.values) do rewrite_value(value, w, ctx) end
        stmt.body = rewrite_block_inner(stmt.body, w, ctx, stmt.names)
    elseif tag == "Do" then
        stmt.body = rewrite_block_inner(stmt.body, w, ctx)
    end
end

rewrite_block_inner = function(block, w, ctx, binds)
    local out = {}
    scope_push(w)
    if binds then for _, name in ipairs(binds) do scope_bind(w, name) end end
    for _, stmt in ipairs(block) do
        ctx.out = {}
        local decided = decide_calls(stmt, w, ctx.by_key, ctx.limits, ctx, ctx.stats)
        local stmt_call = stmt.tag == "CallStmt" and stmt.call or nil
        -- Innermost call first: a nested candidate in an argument list must
        -- be spliced before the outer candidate reads the list, or the outer
        -- expansion bakes the unexpanded call into its binding.
        local results = {}
        for i = #decided, 1, -1 do
            results[decided[i]] = apply_expansion(decided[i], ctx)
        end
        local consumed = false
        if stmt_call then
            for _, d in ipairs(decided) do
                if d.node == stmt_call and results[d] then consumed = true break end
            end
        end
        for _, s in ipairs(ctx.out) do out[#out + 1] = s end
        if not consumed then
            bind_statement(stmt, w)
            rewrite_statement_children(stmt, w, ctx)
            out[#out + 1] = stmt
        end
    end
    scope_pop(w)
    return out
end

------------------------------------------------------------
-- phase 3: drop candidate definitions nothing references any more
------------------------------------------------------------
local function remove_dead_definitions(body, candidates, stats)
    if #candidates == 0 then return end
    local dead = {}
    for _, cand in ipairs(candidates) do dead[cand.name] = true end
    if not next(dead) then return end
    local refs = {}
    walk(body, function(node)
        if node.tag == "Var" then refs[node.name] = (refs[node.name] or 0) + 1 end
        return false
    end)
    for name in pairs(dead) do
        if refs[name] and refs[name] > 0 then dead[name] = nil end
    end
    if not next(dead) then return end

    local filter_block
    function filter_block(block)
        local out = {}
        for _, stmt in ipairs(block) do
            local tag = stmt.tag
            local drop = (tag == "LocalFunction" and dead[stmt.name])
                or (tag == "Local" and #stmt.names == 1 and #stmt.values == 1
                    and stmt.values[1].tag == "Function" and dead[stmt.names[1]])
            if drop then
                stats.removed_defs = stats.removed_defs + 1
            else
                out[#out + 1] = stmt
                if tag == "If" then
                    for _, branch in ipairs(stmt.branches) do branch.body = filter_block(branch.body) end
                    stmt.other = filter_block(stmt.other)
                elseif tag == "While" or tag == "Repeat" or tag == "ForNum" or tag == "ForIn" or tag == "Do" then
                    stmt.body = filter_block(stmt.body)
                end
                -- Function literals anywhere: walk their bodies too
                walk(stmt, function(node)
                    if node.tag == "Function" then node.body = filter_block(node.body) end
                    return false
                end)
            end
        end
        for i = #block, 1, -1 do block[i] = nil end
        for i, s in ipairs(out) do block[i] = s end
        return block
    end
    filter_block(body)
end

------------------------------------------------------------
-- module API
------------------------------------------------------------

-- Rewrites `body` (the chunk statement list) in place; returns a stats table.
-- options: { limits = { max_statements, max_nodes, max_copies, max_fresh_locals },
--            tiers = <array of { from, to, tier } intervals (phase 2a)> }
function M.apply(body, options)
    local limits = {}
    for key, value in pairs(M.limits) do limits[key] = value end
    if options and options.limits then
        for key, value in pairs(options.limits) do limits[key] = value end
    end
    fresh_counter = 0
    local used = collect_identifiers(body)
    local candidates, by_key = collect_candidates(body, limits, options and options.tiers)
    local stats = {
        candidates = #candidates,
        refused = 0,
        inlined = 0,
        skipped = 0,
        removed_defs = 0,
    }
    local refused_names = {}
    for _, cand in ipairs(candidates) do
        if cand.refused then
            stats.refused = stats.refused + 1
            for _, reason in ipairs(cand.reasons) do
                stats["refused_" .. reason:gsub("[^%w_]", "_")] =
                    (stats["refused_" .. reason:gsub("[^%w_]", "_")] or 0) + 1
            end
            refused_names[cand.name] = cand.reasons[1]
        end
    end
    stats.refused_reasons = refused_names
    local w = new_walker()
    local ctx = { limits = limits, used = used, by_key = by_key, stats = stats,
        fresh_in_fn = 0, out = nil }
    local out = rewrite_block_inner(body, w, ctx)
    for i = #body, 1, -1 do body[i] = nil end
    for i, s in ipairs(out) do body[i] = s end
    remove_dead_definitions(body, candidates, stats)
    return stats
end

-- Phase 4a, source-level entry: parse Lua 5.1 source with the compiler's
-- front end, run the pass, print the program back. Used for --vm off builds
-- and the NONE/plain halves of tiered or selective builds. Returns the text
-- and the stats; any parse or print failure is a loud error (the caller
-- treats it as a build error). A shebang line is preserved across the round
-- trip (the lexer drops it, so it is stripped and re-attached here).
function M.apply_to_source(source, options)
    if type(options) == "table" and options.dialect ~= nil and options.dialect ~= "lua51" then
        -- The printer only spells Lua 5.1 back out; accepting anything else
        -- here would corrupt the artifact or crash mid-print.
        error("tools.inline: apply_to_source is Lua 5.1 only (dialect '" ..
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
