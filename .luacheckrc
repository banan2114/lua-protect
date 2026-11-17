-- luacheck: настройки для lua-protect (LuaJIT, Lua 5.1 API)
std = "luajit"

-- Кодовая база использует глобальные FFI-штуки LuaJIT.
read_globals = {
    "ffi",
    "bit",
    "jit",
}

-- В LuaJIT 5.1-семантика: unpack/setfenv/getfenv — глобалы.
globals = {
}

-- Неиспользуемые аргументы допустимы (callback-предикаты перед вызовом).
unused_args = false

-- newproxy/module/loadstring/gcinfo/newproxy могут отсутствовать в обычном Lua.
allow_defined = true

ignore = {
    "212", -- unused argument
    "421", -- shadowing a local variable
    "422", -- shadowing an argument (stylish in this codebase, e.g. `local ok`)
}
