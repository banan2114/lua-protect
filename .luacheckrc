-- luacheck: configuration for lua-protect (LuaJIT, Lua 5.1 API)
std = "luajit"

-- The codebase uses LuaJIT's global FFI primitives.
read_globals = {
    "ffi",
    "bit",
    "jit",
}

-- LuaJIT has 5.1 semantics: unpack/setfenv/getfenv are globals.
globals = {
}

-- Unused arguments are allowed (callback predicates).
unused_args = false

-- newproxy/module/loadstring/gcinfo may be absent in stock Lua.
allow_defined = true

ignore = {
    "212", -- unused argument
    "421", -- shadowing a local variable
    "422", -- shadowing an argument (stylish in this codebase, e.g. `local ok`)
}

-- Not our Lua: the CI action installs LuaJIT into .lua/, the example ships built
-- artifacts under examples/protected-app/dist, and out/ holds whatever
-- build-win.bat produced. luacheck was reading all of it (236 files, 799
-- warnings on a tree whose own sources are ~90).
exclude_files = {
    ".lua/**",
    "out/**",
    "examples/protected-app/dist/**",
}

-- Line length is unchecked: opcode tables and long error messages are harder
-- to read when wrapped at 120 columns. All other rules remain enabled.
max_line_length = false

-- Tests intentionally reuse names (`local dir = DIR .. "/x"` per case) and
-- replace builtins in place to verify detection. In libs/ and tools/ these
-- codes remain errors.
files = {
    ["tests/*.lua"] = {
        ignore = { "122", "431" },
    },
}
