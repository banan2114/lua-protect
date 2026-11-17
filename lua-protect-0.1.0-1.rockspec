package = "lua-protect"
version = "0.1.0-1"

source = {
    url = "git://github.com/banan2114/lua-protect",
    tag = "v0.1.0",
}

description = {
    summary = "Anti-debug / anti-tamper library for embedded Lua (Windows x64, LuaJIT)",
    detailed = [[
        Detects debuggers, hooked Lua builtins and hooked native host functions
        by scanning PEB, debug registers, process/window blacklists and function
        prologues. Ships a configurable detection pipeline with fail-closed or
        fail-open semantics.

        Requires LuaJIT 2.1+ (FFI, jit.util) on Windows x64. On other platforms
        the modules load but every check reports "unsupported platform", which
        makes the rock installable anywhere for testing purposes.
    ]],
    homepage = "https://github.com/banan2114/lua-protect",
    license = "NOASSERTION", -- лицензия в репозитории не указана; определите перед публикацией
}

dependencies = {
    "lua >= 5.1, < 5.2", -- LuaJIT реализует семантику Lua 5.1
}

build = {
    type = "builtin",
    modules = {
        ["libs.protect"]  = "libs/protect.lua",
        ["libs.antidebug"] = "libs/antidebug.lua",
        ["libs.antihook"] = "libs/antihook.lua",
        ["libs.lua"]      = "libs/lua.lua",
        ["libs.integrity"] = "libs/integrity.lua",
    },
    -- main.lua и dummy.lua — уровень приложения, а не библиотеки; dev/hook.lua —
    -- внутренний инструмент, в пакет не входит.
}
