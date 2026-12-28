-- Phase 4d (plan item 13), `--mba`: mixed boolean-arithmetic rewriting.
--
-- Rewrites arithmetic and bitwise expressions whose operands are provably
-- integer-valued and in signed int32 range, using exact-double-safe MBA
-- identities that mix boolean and arithmetic operators. Opt-in; off by
-- default; no preset implies it; a build without the option is
-- byte-identical to the same build with mba = false. Like the inline and
-- unroll passes it runs once per build half, so it can never rewrite across
-- a --@vm boundary.
--
-- Soundness is the whole design. Lua numbers are doubles and the bitwise
-- facilities (LuaJIT's bit.*, and the & | ~ << >> operators of the
-- 5.3-family dialects) truncate their operands to int32. The identities
-- below are all exact for signed-int32 operands under two's-complement bit
-- arithmetic, and every intermediate fits comfortably below 2^53, so the
-- double arithmetic that assembles the result never rounds:
--
--   add:  a + b  ==  bxor(a, b) + 2 * band(a, b)
--   sub:  a - b  ==  bxor(a, b) - 2 * band(bnot(a), b)
--   bxor: bxor(a,b) == a + b - 2 * band(a, b)
--   band: band(a,b) == bor(a, b) - bxor(a, b)
--   bor:  bor(a,b)  == (a + b + bxor(a, b)) / 2
--   bnot: bnot(a)   == -a - 1
--
-- Derivation (add; the rest follow the same way). Write X = a mod 2^32,
-- Y = b mod 2^32 in [0, 2^32). Exact integer arithmetic gives
-- X + Y = (X ^ Y) + 2 * (X & Y) in unbounded precision; for operands with
-- a,b in [-2^31, 2^31 - 1] one has kx, ky in {0, 1} with X = a + 2^32*kx;
-- chasing bit 31 through the three reinterpretations (unsigned, signed,
-- and the carries that set bit 31) shows b(xor) + 2 * b(and) = kx + ky and
-- the sign-extension terms cancel exactly, so the float assembly
-- s32(X^Y) + 2 * s32(X&Y) equals a + b as a double. The same case analysis
-- validates sub/bxor/band/bor/bnot, and the same sign-extension argument
-- keeps them exact under 64-bit bitwise semantics (lua53/luau/cfxlua): a
-- result computed from int32-range operands sign-extends to the same value
-- at any width >= 32. All six identities were verified exhaustively on
-- [-512, 512]^2, on a 51-point int32 edge set crossed pairwise (the
-- boundaries 0, ±1, ±2^k, ±(2^k - 1), int32 min/max, negatives), and on
-- 3,000,000 random int32 pairs, in doubles, with these exact expressions.
--
-- What counts as provably int32 (type I) for this pass:
--   * integer-valued literals in [-2^31, 2^31-1] (const_number: numeric
--     literal, possibly through Paren wrappers and a leading unary -/+);
--   * trees of +,-,*,%,^,/ whose every leaf is such a constant, folded with
--     exact double arithmetic and re-checked against the same range (used
--     only to prove an operand; the folded tree stays in the output);
--   * bit.* calls (bxor/bor/band/bnot) on the Lua 5.1/LuaJIT dialect,
--     whose results are always int32, or the dialect-native & | ~ operators
--     (int32-range when both operands are int32-range); either spelling
--     may appear only where the dialect parses it (the VM half holds
--     both). Admission is silenced entirely when the chunk binds or
--     assigns `bit` anywhere (a shadowed table could return floats);
--   * Unary ~ applied to a type-I operand;
--   * Paren wrappers around any of the above;
--   * math.floor/math.ceil applied to a type-I operand (silenced when
--     the chunk binds or assigns `math` anywhere, for the same reason);
--   * Unary "-" / "+" on a constant-valued type-I operand (non-constant
--     negation is refused: -(-2^31) is not int32).
-- Everything else is type D (a number of unknown or too-large magnitude)
-- or type X (not provably a number). #t and the result of any
-- unadmitted call are X; table/function-typed expressions are X. D and X
-- operands are never rewritten into bitwise identities.
--
-- Evaluation order and side effects. The MBA forms mention their operands
-- more than once, so rewriting is only sound if every operand is evaluated
-- exactly once. Every non-literal admitted operand is hoisted, in
-- left-to-right order, into a fresh `local __lp_mba_*` binding inserted
-- before the enclosing statement (plain literal subtrees are left inline).
-- Function boundaries are arenas: hoists are scoped to a single function
-- body and their order matches the original left-to-right evaluation order.
-- A hoisted operand may move earlier within its statement; that is only
-- safe when nothing before it in the statement could observe or be affected
-- by the move. The pass therefore tracks impure events left to right (a
-- call, an index with a possible metamethod, a read or a write of a
-- global; locals and upvalues are raw) and, once the statement contains
-- one, refuses every candidate that would need to hoist a non-literal
-- operand (counted as skipped_order). Operands that fold to a compile-time
-- constant are inlined in place and may cross an impurity freely; an
-- operand that is a bare local read may change under the impurity (the
-- impurity may write it through an upvalue), so it does not either.
--
-- One rewrite per candidate, topmost first. The rewritten node's children
-- are emitted atomically (hoisted once or left inline) and are NOT
-- recursively rewritten, so no operand is ever evaluated twice. Sibling
-- subtrees outside a rewritten candidate are rewritten normally. The bnot
-- formula evaluates its operand exactly once, in place, so it needs no
-- hoist and moves nothing (it also never lands in skipped_order).
--
-- Refusals are the soundness boundary; every refused candidate is counted.
-- `skipped_operand` -- an operand is not provably int32;
-- `skipped_magnitude` -- a const operand is integer-valued but outside
-- int32; `skipped_dialect` -- the formula needs a bitwise operator the
-- host cannot spell (the plain Lua 5.1 source half, which re-prints the
-- parsed tree verbatim); refused outright. The VM half maps operators to
-- opcodes for every dialect and never lands here, and neither does the
-- bnot formula (-a - 1), which is pure arithmetic;
-- `skipped_shadow` -- the chunk binds or assigns `bit` anywhere, so a
-- `bit.*` call could mean something other than the bit table and is
-- refused outright (admission of bit-table calls as operands is silenced
-- by the same gate and lands in skipped_operand instead);
-- `skipped_order` -- an impurity precedes the candidate in its statement
-- and an admitted operand is not a compile-time constant;
-- `skipped_unsupported` -- an int32-range bit shift (<<, >>) has no exact
-- identity here and is counted, never approximated;
-- `skipped_budget` -- the per-apply rewrite budget (limits.max_rewrites)
-- ran out. `stats.targets` counts the candidates found and equals
-- `applied` plus the skipped_* counters.
--
-- What gets rewritten and what does not (stated, not hidden):
--   * a + b / a - b with both operands type I -> the add/sub identities.
--   * On trees carrying the Lua 5.1 bit-table calls, bit.bxor/bor/band
--     (exactly two arguments) and bit.bnot (one argument) -> the
--     bxor/bor/band/bnot identities. Variadic bit calls are not rewritten
--     (counted as skipped_operand).
--   * On trees carrying the dialect-native & | ~ operators (binary) and
--     unary ~ -> the same identities spelled with those operators. These
--     never arise in Lua 5.1 text; the VM half holds them only when a
--     pass synthesized them.
--   * Everywhere else that can spell an operator (the VM half, every
--     dialect), the rewritten formulas are emitted as raw bitwise
--     operators. The plain Lua 5.1 source half can spell none of them, so
--     every rewrite except bnot is refused there (skipped_dialect).
--   * bnot is always rewritten as -a - 1 (exact at any width >= 32).
--   * Bit shifts are not rewritten: their Lua 5.3/Luau 64-bit and LuaJIT
--     32-bit wrap semantics cannot be spelled exactly in double arithmetic
--     with a single floor() over a variable count, so they are refused,
--     not approximated (counted as skipped_unsupported when both operands
--     are provably int32).
--   * The emitted expressions spell raw operators (on the VM half these
--     become the bitwise opcodes, which is why the pass runs on that
--     half's compiler AST; the plain Lua 5.1 half prints what it parsed)
--     and introduce no new globals.
--
-- Interaction with --inline (phase 4a) and --unroll (phase 4b): inline
-- runs first, unroll second, mba third, in both build paths; the order is
-- fixed, not configurable. Unroll's trip analysis looks for constant
-- bounds, so a rewrite that ran before unroll could hide an unrollable
-- bound behind a bitwise identity; mba runs after it, on the post-unroll
-- program, and its output never re-triggers inline or unroll. An
-- unroll build followed by mba unrolls exactly what unroll unrolls; the
-- passes compose without special cases.
--
-- Tier boundaries: the pass runs on one AST at a time, once per build
-- half, so it can never rewrite across a --@vm boundary.
--
-- Off state: with the option unset (or false) tools.mba is never loaded,
-- and the build is byte-identical to the same build with mba = false.

local M = {}

M.limits = { max_rewrites = 512 }

------------------------------------------------------------
-- AST helpers (shared shape with tools/unroll.lua)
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

-- Collects names bound or assigned anywhere in the chunk (locals,
-- parameters, loop variables, assignment targets, closure upvalue writes).
-- Conservative by design: any binding or assignment of `bit` silences every
-- admission that relies on bit-table semantics (and one of `math` silences
-- the math.floor/math.ceil admissions). Emission never references either
-- global, so nothing else is affected.
local function collect_bindings(root)
    local bound = {}
    walk(root, function(node)
        local tag = node.tag
        if tag == "Local" then
            for _, name in ipairs(node.names) do bound[name] = true end
        elseif tag == "LocalFunction" then
            bound[node.name] = true
            for _, name in ipairs(node.fn and node.fn.params or {}) do bound[name] = true end
        elseif tag == "Function" then
            for _, name in ipairs(node.params) do bound[name] = true end
        elseif tag == "ForNum" then
            bound[node.name] = true
        elseif tag == "ForIn" then
            for _, name in ipairs(node.names) do bound[name] = true end
        elseif tag == "Assign" then
            for _, t in ipairs(node.targets) do
                if t.tag == "Var" then bound[t.name] = true end
            end
        end
        return false
    end)
    return bound
end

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

local function binary(op, left, right, line, col)
    return { tag = "Binary", op = op, left = left, right = right, line = line, col = col }
end

local function unary(op, x, line, col)
    return { tag = "Unary", op = op, x = x, line = line, col = col }
end

local INT32_MIN, INT32_MAX = -2147483648, 2147483647
local MAX_EXACT = 9007199254740992 -- 2^53

------------------------------------------------------------
-- constants
------------------------------------------------------------
-- Accepts a numeric literal, possibly through Paren wrappers and a
-- leading Unary -/+ . Everything else is not a compile-time constant
-- for this pass.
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

-- A constant integer, possibly built from constant subexpressions with
-- exact double arithmetic (used only to prove operand types; the folded
-- tree is never emitted). Returns an exact integer <= 2^53 in absolute
-- value, or nil.
local function const_integer(node)
    local v = const_number(node)
    if v ~= nil and v == math.floor(v) and math.abs(v) <= MAX_EXACT then
        return v
    end
    if type(node) ~= "table" or node.tag ~= "Binary" then return nil end
    local op = node.op
    if op ~= "+" and op ~= "-" and op ~= "*" and op ~= "/" and op ~= "%" and op ~= "^" then
        return nil
    end
    local a, b = const_integer(node.left), const_integer(node.right)
    if a == nil or b == nil then return nil end
    local r
    if op == "+" then r = a + b
    elseif op == "-" then r = a - b
    elseif op == "*" then r = a * b
    elseif op == "/" then
        if b == 0 then return nil end
        r = a / b
        if r ~= math.floor(r) then return nil end
    elseif op == "%" then
        if b == 0 then return nil end
        r = a % b
    else
        if b < 0 or b > 62 then return nil end
        r = a ^ b
        if r ~= math.floor(r) then return nil end
    end
    if math.abs(r) > MAX_EXACT then return nil end
    return r
end

local function int32_of(node)
    local v = const_integer(node)
    if v ~= nil and v >= INT32_MIN and v <= INT32_MAX then return v end
    return nil
end

------------------------------------------------------------
-- type inference (bottom-up); used by the rewrite decision
------------------------------------------------------------
-- Types: X = not provably a number, D = a number, not provably int32,
-- I = provably int32. The rewrite decision inspects the *original*
-- (unrewritten) children, so types are computed bottom-up on the tree the
-- author (or the inline/unroll passes) produced.
local T_X, T_D, T_I = 0, 1, 2

local function is_bit_call_name(name)
    return name == "bxor" or name == "band" or name == "bor" or name == "bnot"
        or name == "lshift" or name == "rshift"
end

-- Call nodes to the bit table (lua51 dialect), e.g. bit.bxor(a, b).
-- Returns (name, actual_arg_count) or nil.
local function bit_call(node)
    if node.tag ~= "Call" or node.self ~= nil then return nil end
    local fn = node.fn
    if type(fn) ~= "table" or fn.tag ~= "Index" then return nil end
    local base = fn.base
    if type(base) ~= "table" or base.tag ~= "Var" or base.name ~= "bit" then return nil end
    local key = fn.key
    if type(key) ~= "table" or key.tag ~= "Literal" or type(key.value) ~= "string" then return nil end
    if not is_bit_call_name(key.value) then return nil end
    return key.value, #node.args
end

-- math.floor / math.ceil with a single argument.
local function floor_call(node)
    if node.tag ~= "Call" or node.self ~= nil then return nil end
    local fn = node.fn
    if type(fn) ~= "table" or fn.tag ~= "Index" then return nil end
    local base = fn.base
    if type(base) ~= "table" or base.tag ~= "Var" or base.name ~= "math" then return nil end
    local key = fn.key
    if type(key) ~= "table" or key.tag ~= "Literal" or type(key.value) ~= "string" then return nil end
    if key.value ~= "floor" and key.value ~= "ceil" then return nil end
    if #node.args ~= 1 then return nil end
    return key.value
end

local classify
classify = function(node, gates)
    if type(node) ~= "table" then return T_X end
    local tag = node.tag
    if tag == "Literal" then
        if node.is_nil or type(node.value) ~= "number" then return T_X end
        if node.value == math.floor(node.value) and node.value >= INT32_MIN and node.value <= INT32_MAX then
            return T_I
        end
        return T_D
    elseif tag == "Paren" then
        return classify(node.x, gates)
    elseif tag == "Unary" then
        if node.op == "~" then
            return classify(node.x, gates) == T_I and T_I or T_D
        elseif node.op == "-" or node.op == "+" then
            -- Only constant negation is provably int32 (-(-2^31) is not).
            local v = int32_of(node)
            if v ~= nil then return T_I end
            if node.op == "+" and classify(node.x, gates) == T_I then return T_I end
            return T_D
        end
        return T_X -- not, #
    elseif tag == "Binary" then
        local op = node.op
        if op == "&" or op == "|" or op == "~" then
            if classify(node.left, gates) == T_I and classify(node.right, gates) == T_I then return T_I end
            return T_D
        end
        if op == "<<" or op == ">>" then return T_D end
        if op == "+" or op == "-" or op == "*" or op == "/" or op == "%" or op == "^" then
            return int32_of(node) ~= nil and T_I or T_D
        end
        return T_X -- comparisons, and/or, ..
    elseif tag == "Call" then
        if gates.bit_ok and bit_call(node) then return T_I end
        if gates.math_ok and floor_call(node) then
            return classify(node.args[1], gates) == T_I and T_I or T_D
        end
        return T_X
    end
    return T_X
end

------------------------------------------------------------
-- emission of the bit operations the identities need
------------------------------------------------------------
local function emit_bit(name, args, line, col)
    if name == "bnot" then
        return unary("~", args[1], line, col)
    end
    local op = ({ bxor = "~", band = "&", bor = "|" })[name]
    return binary(op, args[1], args[2], line, col)
end

-- add: bxor(a, b) + 2 * band(a, b)
local function emit_add_mba(a, b, line, col)
    return binary("+",
        emit_bit("bxor", { a, b }, line, col),
        binary("*", literal(2, line, col), emit_bit("band", { a, b }, line, col), line, col),
        line, col)
end

-- sub: bxor(a, b) - 2 * band(bnot(a), b)
local function emit_sub_mba(a, b, line, col)
    return binary("-",
        emit_bit("bxor", { a, b }, line, col),
        binary("*", literal(2, line, col),
            emit_bit("band", { emit_bit("bnot", { a }, line, col), b }, line, col),
            line, col),
        line, col)
end

-- bxor: a + b - 2 * band(a, b)
local function emit_bxor_mba(a, b, line, col)
    return binary("-",
        binary("+", a, b, line, col),
        binary("*", literal(2, line, col), emit_bit("band", { a, b }, line, col), line, col),
        line, col)
end

-- band: bor(a, b) - bxor(a, b)
local function emit_band_mba(a, b, line, col)
    return binary("-",
        emit_bit("bor", { a, b }, line, col),
        emit_bit("bxor", { a, b }, line, col),
        line, col)
end

-- bor: (a + b + bxor(a, b)) / 2
local function emit_bor_mba(a, b, line, col)
    return binary("/",
        binary("+", binary("+", a, b, line, col), emit_bit("bxor", { a, b }, line, col), line, col),
        literal(2, line, col),
        line, col)
end

-- bnot: -a - 1
local function emit_bnot_mba(a, line, col)
    return binary("-", unary("-", a, line, col), literal(1, line, col), line, col)
end

------------------------------------------------------------
-- the pass
------------------------------------------------------------
local function new_stats()
    return {
        targets = 0,
        applied = 0,
        skipped_operand = 0,
        skipped_magnitude = 0,
        skipped_dialect = 0,
        skipped_shadow = 0,
        skipped_order = 0,
        skipped_unsupported = 0,
        skipped_budget = 0,
        applied_add = 0,
        applied_sub = 0,
        applied_bxor = 0,
        applied_band = 0,
        applied_bor = 0,
        applied_bnot = 0,
    }
end

------------------------------------------------------------
-- mutable pass context (per apply() call)
------------------------------------------------------------
local function new_ctx(body, options)
    local limits = {}
    for key, value in pairs(M.limits) do limits[key] = value end
    if options and options.limits then
        for key, value in pairs(options.limits) do limits[key] = value end
    end
    local dialect = (options and options.dialect) or "lua51"
    -- Emission of bitwise operators: the VM compiler maps them to
    -- opcodes for every dialect and the sluavm runtime then carries the
    -- bit handlers, so the VM half passes native_bits = true. The plain
    -- Lua 5.1 source half cannot spell operators (the printer re-emits
    -- the parsed tree verbatim), so everything that needs one is refused
    -- and counted (skipped_dialect), except bnot whose -a - 1 formula is
    -- pure arithmetic.
    local native = options and options.native_bits
    if native == nil then native = (dialect ~= "lua51") end
    -- Admission gates: a chunk that binds or assigns `bit` anywhere could
    -- be binding something whose results are not int32, and one that binds
    -- or assigns `math` could bind a floor that returns floats. Conservative
    -- by design; such payloads are vanishingly rare. Emission never
    -- references either global, so only admission is affected.
    local bindings = collect_bindings(body)
    return {
        dialect = dialect,
        native = native,
        gates = { bit_ok = not bindings["bit"], math_ok = not bindings["math"] },
        used = collect_identifiers(body),
        limits = limits,
        stats = new_stats(),
        bound = {},      -- scope stack of name sets (persistent within a function body)
        in_stmt = 0,     -- > 0 while inside an outermost statement (poison is shared)
        poison = false,  -- anything impure seen so far in this statement arena
        hoists = {},     -- hoisted locals pending for the current statement
        rewrite_count = 0,
    }
end

local function push_scope(ctx, names)
    local set = {}
    for _, name in ipairs(names) do set[name] = true end
    ctx.bound[#ctx.bound + 1] = set
end

local function pop_scopes(ctx, depth)
    while #ctx.bound > depth do ctx.bound[#ctx.bound] = nil end
end

local function is_bound(ctx, name)
    for i = #ctx.bound, 1, -1 do
        if ctx.bound[i][name] then return true end
    end
    return false
end

-- An impurity event: a call, an index (a metamethod may run), or a read or
-- write of a global. Local/upvalue reads and writes are raw in every
-- dialect.
local function is_impurity(node, ctx)
    local tag = node.tag
    if tag == "Call" then return true end
    if tag == "Index" then return true end
    if tag == "Var" then return not is_bound(ctx, node.name) end
    return false
end

-- Prepend hoisted locals to a statement list.
local function prepend_hoists(list, hoists)
    if #hoists == 0 then return list end
    local out = {}
    for _, h in ipairs(hoists) do
        out[#out + 1] = { tag = "Local", names = { h.name }, values = { h.node }, line = h.line, col = h.col }
    end
    for i = 1, #list do out[#out + 1] = list[i] end
    return out
end

-- Admission assembly for one operand: literals inline, everything else
-- hoisted (locals or globals alike -- both are evaluated exactly once).
local function admit_operand(operand, ctx, line, col)
    if const_number(operand) ~= nil then
        return operand
    end
    local name = fresh(ctx.used, "__lp_mba")
    ctx.hoists[#ctx.hoists + 1] = { name = name, node = operand, line = line, col = col }
    return var_node(name, line, col)
end

local process_expr
local process_block
local process_stmt

-- Candidate detection and decision. Returns (replacement, result_type) or
-- nil when this node is not a candidate or refuses (stats bumped exactly
-- once per target).
local function try_rewrite(node, ctx)
    local tag = node.tag
    local line, col = node.line, node.col
    local stats = ctx.stats

    local kind
    if tag == "Binary" and (node.op == "+" or node.op == "-") then
        kind = node.op == "+" and "add" or "sub"
    elseif tag == "Binary" and (node.op == "&" or node.op == "|" or node.op == "~") then
        -- Native operators never appear in Lua 5.1 text; they reach the
        -- pass only on the VM half, where native_bits is on.
        kind = ({ ["&"] = "band", ["|"] = "bor", ["~"] = "bxor" })[node.op]
    elseif tag == "Unary" and node.op == "~" then
        kind = "bnot"
    elseif tag == "Binary" and (node.op == "<<" or node.op == ">>") then
        -- Never rewritten; counted only when both operands are provably
        -- int32 (the only shape MBA-adjacent machinery can see).
        if classify(node.left, ctx.gates) == T_I and classify(node.right, ctx.gates) == T_I then
            stats.targets = stats.targets + 1
            stats.skipped_unsupported = stats.skipped_unsupported + 1
        end
        return nil
    elseif tag == "Call" then
        local name, argc = bit_call(node)
        if name == "bxor" or name == "band" or name == "bor" then
            if argc ~= 2 then
                stats.targets = stats.targets + 1
                stats.skipped_operand = stats.skipped_operand + 1
                return nil
            end
            kind = name
        elseif name == "bnot" then
            if argc ~= 1 then
                stats.targets = stats.targets + 1
                stats.skipped_operand = stats.skipped_operand + 1
                return nil
            end
            kind = "bnot"
        elseif name == "lshift" or name == "rshift" then
            if argc == 2 and classify(node.args[1], ctx.gates) == T_I and classify(node.args[2], ctx.gates) == T_I then
                stats.targets = stats.targets + 1
                stats.skipped_unsupported = stats.skipped_unsupported + 1
            end
            return nil
        else
            return nil
        end
    else
        return nil
    end

    -- Emission gate: every formula except bnot's (-a - 1) needs to spell
    -- a bitwise operator. On a host that cannot (the Lua 5.1 plain source
    -- half printing verbatim), the rewrite is refused and counted. The
    -- VM half passes native_bits = true and never lands here.
    if kind ~= "bnot" and not ctx.native then
        stats.targets = stats.targets + 1
        stats.skipped_dialect = stats.skipped_dialect + 1
        return nil
    end

    -- Bit-call candidates rely on bit-table semantics; a chunk that binds
    -- or assigns `bit` anywhere could mean something else entirely (and a
    -- fake returning floats would corrupt the identities), so they are
    -- refused outright. Raw-operator and arithmetic candidates carry no
    -- such dependency and are unaffected.
    if tag == "Call" and not ctx.gates.bit_ok then
        stats.targets = stats.targets + 1
        stats.skipped_shadow = stats.skipped_shadow + 1
        return nil
    end

    local a, b
    if tag == "Unary" then
        a = node.x
    elseif tag == "Call" then
        a, b = node.args[1], node.args[2]
    else
        a, b = node.left, node.right
    end

    -- Operand types on the *original* children.
    if classify(a, ctx.gates) ~= T_I or (b ~= nil and classify(b, ctx.gates) ~= T_I) then
        local why = a
        if b ~= nil and classify(a, ctx.gates) == T_I then why = b end
        local v = const_number(why)
        stats.targets = stats.targets + 1
        if v ~= nil and v == math.floor(v) and not (v >= INT32_MIN and v <= INT32_MAX) then
            stats.skipped_magnitude = stats.skipped_magnitude + 1
        else
            stats.skipped_operand = stats.skipped_operand + 1
        end
        return nil
    end

    -- Order gate: admitting an operand hoists it (unless it is a plain
    -- literal subtree) ahead of the candidate, and the hoists are
    -- prepended to the enclosing statement. An operand that is not a
    -- compile-time constant may observe anything, including the effects
    -- of an impurity that already happened in this statement (or a local
    -- the impurity writes through an upvalue), so a candidate that needs
    -- to hoist such an operand is refused. Literals are inlined in place
    -- and may cross freely. The bnot formula evaluates its operand
    -- exactly once, in place, so it needs no hoist and is unaffected.
    if kind ~= "bnot" and ctx.poison then
        local function nonconst(e)
            return e ~= nil and const_number(e) == nil
        end
        if nonconst(a) or nonconst(b) then
            stats.targets = stats.targets + 1
            stats.skipped_order = stats.skipped_order + 1
            return nil
        end
    end

    if ctx.rewrite_count >= ctx.limits.max_rewrites then
        stats.targets = stats.targets + 1
        stats.skipped_budget = stats.skipped_budget + 1
        return nil
    end

    -- Emit: hoist non-literal operands, inline literals, atomically.
    -- bnot keeps its operand verbatim: the formula evaluates it exactly
    -- once, in place, so nothing moves.
    local ha = kind == "bnot" and a or admit_operand(a, ctx, line, col)
    local hb
    if b ~= nil then
        hb = kind == "bnot" and b or admit_operand(b, ctx, line, col)
    end

    local out
    if kind == "add" then
        out = emit_add_mba(ha, hb, line, col)
        stats.applied_add = stats.applied_add + 1
    elseif kind == "sub" then
        out = emit_sub_mba(ha, hb, line, col)
        stats.applied_sub = stats.applied_sub + 1
    elseif kind == "bxor" then
        out = emit_bxor_mba(ha, hb, line, col)
        stats.applied_bxor = stats.applied_bxor + 1
    elseif kind == "band" then
        out = emit_band_mba(ha, hb, line, col)
        stats.applied_band = stats.applied_band + 1
    elseif kind == "bor" then
        out = emit_bor_mba(ha, hb, line, col)
        stats.applied_bor = stats.applied_bor + 1
    else
        out = emit_bnot_mba(ha, line, col)
        stats.applied_bnot = stats.applied_bnot + 1
    end

    stats.targets = stats.targets + 1
    ctx.rewrite_count = ctx.rewrite_count + 1
    stats.applied = stats.applied + 1
    return out
end

process_expr = function(node, ctx)
    if type(node) ~= "table" then return node end

    -- Pre-order: a candidate is decided on the *unrewritten* children; its
    -- operands are emitted atomically and are not recursively rewritten.
    local candidate = try_rewrite(node, ctx)
    if candidate then return candidate end

    local tag = node.tag
    if tag == "Literal" or tag == "Vararg" then
        return node
    elseif tag == "Var" then
        if is_impurity(node, ctx) then ctx.poison = true end
        return node
    elseif tag == "Paren" then
        return { tag = "Paren", x = process_expr(node.x, ctx), line = node.line, col = node.col }
    elseif tag == "Unary" then
        return { tag = "Unary", op = node.op, x = process_expr(node.x, ctx), line = node.line, col = node.col }
    elseif tag == "Binary" then
        local l = process_expr(node.left, ctx)
        local r = process_expr(node.right, ctx)
        return { tag = "Binary", op = node.op, left = l, right = r, line = node.line, col = node.col }
    elseif tag == "Index" then
        local base = process_expr(node.base, ctx)
        local key = process_expr(node.key, ctx)
        ctx.poison = true
        return { tag = "Index", base = base, key = key, line = node.line, col = node.col }
    elseif tag == "Call" then
        local fn
        if node.self then
            -- a:b(c): evaluate the receiver once, then the key, then args
            local self_node = process_expr(node.self, ctx)
            local key = process_expr(node.fn.key, ctx)
            fn = { tag = "Index", base = self_node, key = key, line = node.fn.line, col = node.fn.col }
        else
            fn = process_expr(node.fn, ctx)
        end
        local args = {}
        for i, arg in ipairs(node.args) do args[i] = process_expr(arg, ctx) end
        ctx.poison = true
        return { tag = "Call", fn = fn, args = args, self = node.self and fn.base or nil, line = node.line, col = node.col }
    elseif tag == "Table" then
        -- Allocation is not user code; fields are visited in emitter order
        -- (key then value) so hoisting order matches evaluation order.
        local fields = {}
        for i, field in ipairs(node.fields) do
            local key, value = field.key, field.value
            if key ~= nil then key = process_expr(key, ctx) end
            value = process_expr(value, ctx)
            fields[i] = { key = key, value = value, array = field.array }
        end
        return { tag = "Table", fields = fields, line = node.line, col = node.col }
    elseif tag == "Function" then
        -- A closure creation is pure; its body is a separate arena
        -- (it executes later), with its own hoists and poison state.
        local depth = #ctx.bound
        push_scope(ctx, node.params)
        local saved_poison, saved_hoists = ctx.poison, ctx.hoists
        ctx.poison, ctx.hoists = false, {}
        local body = process_block(node.body, ctx)
        local hoists = ctx.hoists
        ctx.poison, ctx.hoists = saved_poison, saved_hoists
        pop_scopes(ctx, depth)
        local fn = { tag = "Function", params = node.params, vararg = node.vararg, vararg_slot = node.vararg_slot, body = prepend_hoists(body, hoists), line = node.line, col = node.col }
        return fn
    end
    -- Unknown tags are a loud build error, never a silent skip.
    error("mba: unknown expression node '" .. tostring(tag) .. "'", 0)
end

-- Process a block; bindings introduced inside it stay visible until the
-- block ends (repeat..until is handled inline by the Repeat case so the
-- condition sees the body's locals).
process_block = function(body, ctx)
    local depth = #ctx.bound
    local out = {}
    for _, stmt in ipairs(body or {}) do
        local parts = process_stmt(stmt, ctx)
        for i = 1, #parts do out[#out + 1] = parts[i] end
    end
    pop_scopes(ctx, depth)
    return out
end

-- One statement mapped in place order. Hoists are per statement (they are
-- prepended to the statement that produced them); poison is shared across
-- the whole outermost statement (anything impure seen anywhere in it
-- refuses every later candidate in it). Function bodies split both arenas.
process_stmt = function(stmt, ctx)
    local top = (ctx.in_stmt or 0) == 0
    ctx.in_stmt = ctx.in_stmt + 1
    local saved_hoists = ctx.hoists
    ctx.hoists = {}
    local saved_poison
    if top then
        saved_poison = ctx.poison
        ctx.poison = false
    end

    local tag = stmt.tag
    local out
    if tag == "Empty" or tag == "Break" or tag == "Label" or tag == "Goto"
        or tag == "Continue" then
        out = stmt
    elseif tag == "Local" then
        local values = {}
        for i, v in ipairs(stmt.values) do values[i] = process_expr(v, ctx) end
        out = { tag = "Local", names = stmt.names, attrs = stmt.attrs, values = values, line = stmt.line, col = stmt.col }
        push_scope(ctx, stmt.names) -- visible to the rest of the block
    elseif tag == "LocalFunction" then
        local fn_node = stmt.fn
        push_scope(ctx, { stmt.name }) -- the function's name persists for the block
        local depth = #ctx.bound
        push_scope(ctx, fn_node.params)
        local saved_poison2, saved_hoists2 = ctx.poison, ctx.hoists
        ctx.poison, ctx.hoists = false, {} -- hard arena: the body runs later
        local body = process_block(fn_node.body, ctx)
        pop_scopes(ctx, depth) -- params die at the end of the body
        local hoists = ctx.hoists
        ctx.poison, ctx.hoists = saved_poison2, saved_hoists2
        body = prepend_hoists(body, hoists)
        local fn = { tag = "Function", params = fn_node.params, vararg = fn_node.vararg, vararg_slot = fn_node.vararg_slot, name = fn_node.name, body = body, line = fn_node.line, col = fn_node.col }
        out = { tag = "LocalFunction", name = stmt.name, fn = fn, line = stmt.line, col = stmt.col }
    elseif tag == "Assign" then
        -- emitter order: targets (base + keys) first, then values
        local targets = {}
        for i, t in ipairs(stmt.targets) do
            if t.tag == "Var" then
                -- REFL/REFU/REFG build a reference cell; they do not read.
                -- Index targets go through process_expr, which both
                -- evaluates base+key and marks the impurity.
                targets[i] = t
            else
                targets[i] = process_expr(t, ctx)
            end
        end
        local values = {}
        for i, v in ipairs(stmt.values) do values[i] = process_expr(v, ctx) end
        out = { tag = "Assign", targets = targets, values = values, line = stmt.line, col = stmt.col }
    elseif tag == "CallStmt" then
        out = { tag = "CallStmt", call = process_expr(stmt.call, ctx), line = stmt.line, col = stmt.col }
    elseif tag == "Return" then
        local values = {}
        for i, v in ipairs(stmt.values) do values[i] = process_expr(v, ctx) end
        out = { tag = "Return", values = values, line = stmt.line, col = stmt.col }
    elseif tag == "If" then
        local branches = {}
        for i, branch in ipairs(stmt.branches) do
            local cond = process_expr(branch.cond, ctx)
            branches[i] = { cond = cond, body = process_block(branch.body, ctx) }
        end
        local other = process_block(stmt.other or {}, ctx)
        out = { tag = "If", branches = branches, other = other, line = stmt.line, col = stmt.col }
    elseif tag == "While" then
        local cond = process_expr(stmt.cond, ctx)
        out = { tag = "While", cond = cond, body = process_block(stmt.body, ctx), line = stmt.line, col = stmt.col }
    elseif tag == "Repeat" then
        -- The until condition sees the body's locals: process the body
        -- inline without popping, then the condition, then pop.
        local depth = #ctx.bound
        local out_body = {}
        for _, s in ipairs(stmt.body or {}) do
            local parts = process_stmt(s, ctx)
            for i = 1, #parts do out_body[#out_body + 1] = parts[i] end
        end
        local cond = process_expr(stmt.cond, ctx)
        pop_scopes(ctx, depth)
        out = { tag = "Repeat", body = out_body, cond = cond, line = stmt.line, col = stmt.col }
    elseif tag == "Do" then
        out = { tag = "Do", body = process_block(stmt.body, ctx), line = stmt.line, col = stmt.col }
    elseif tag == "ForNum" then
        local init = process_expr(stmt.init, ctx)
        local limit = process_expr(stmt.limit, ctx)
        local step = process_expr(stmt.step, ctx)
        local depth = #ctx.bound
        push_scope(ctx, { stmt.name })
        local body = process_block(stmt.body, ctx)
        pop_scopes(ctx, depth)
        out = { tag = "ForNum", name = stmt.name, init = init, limit = limit, step = step, body = body, line = stmt.line, col = stmt.col }
    elseif tag == "ForIn" then
        local values = {}
        for i, v in ipairs(stmt.values) do values[i] = process_expr(v, ctx) end
        local depth = #ctx.bound
        push_scope(ctx, stmt.names)
        local body = process_block(stmt.body, ctx)
        pop_scopes(ctx, depth)
        out = { tag = "ForIn", names = stmt.names, values = values, body = body, line = stmt.line, col = stmt.col }
    else
        error("mba: unknown statement node '" .. tostring(tag) .. "'", 0)
    end

    local hoists = ctx.hoists
    ctx.hoists = saved_hoists
    if top then
        ctx.poison = saved_poison
    end
    ctx.in_stmt = ctx.in_stmt - 1
    -- Hoisted locals are fresh bindings; later statements see them as
    -- locals (raw reads), not as unknown globals.
    if #hoists > 0 then
        local names = {}
        for i, h in ipairs(hoists) do names[i] = h.name end
        push_scope(ctx, names)
    end
    return prepend_hoists({ out }, hoists)
end

------------------------------------------------------------
-- entries
------------------------------------------------------------

-- AST entry: rewrite the chunk (in place) and return the stats table.
-- `options` may carry .dialect (default "lua51"), .native_bits (default:
-- dialect ~= "lua51"; the VM compiler passes native_bits = true on the
-- VM half for every dialect, the plain source half passes nothing) and
-- .limits.
function M.apply(body, options)
    local ctx = new_ctx(body, options)
    local rewritten = process_block(body, ctx)
    for i = #body, 1, -1 do body[i] = nil end
    for i = 1, #rewritten do body[i] = rewritten[i] end
    return ctx.stats
end

-- Source-level entry: parse Lua 5.1 source with the compiler's front end,
-- run the pass, print the program back. Used for --vm off builds and the
-- NONE/plain halves of tiered or selective builds. Lua 5.1 only (the
-- printer spells 5.1 back out). Any parse or print failure is a loud
-- build error. A leading shebang line is preserved.
function M.apply_to_source(source, options)
    if type(options) == "table" and options.dialect ~= nil and options.dialect ~= "lua51" then
        error("tools.mba: apply_to_source is Lua 5.1 only (dialect '" ..
            tostring(options.dialect) .. "')", 2)
    end
    local shebang = source:match("^(#![^\n]*)\n")
    local body = require("tools.luavm.compiler").parse(source, "lua51")
    local merged = {}
    if type(options) == "table" then
        for key, value in pairs(options) do merged[key] = value end
    end
    merged.dialect = "lua51"
    local stats = M.apply(body, merged)
    local text = require("tools.luaprint").print(body)
    if shebang then text = shebang .. "\n" .. text end
    return text, stats
end

return M
