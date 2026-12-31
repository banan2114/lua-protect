package = "lua-protect"
version = "1.1.0-1"

source = {
    url = "git+https://github.com/banan2114/lua-protect.git",
    tag = "v1.1.0",
}

description = {
    summary = "Lua code protection: virtualizing builder, native key holder, host anti-debug",
    detailed = [[
        Two halves that work independently.

        tools/luaprotect.lua is the release builder: it compiles a Lua script into
        its own bytecode, hides the interpreter inside the artifact, can take the
        payload key from a native module and can bind the artifact to its host.
        Cross-platform, and the output stays an ordinary Lua file.

        libs/* is the host side on Windows x64: debugger detection, hook detection
        on the host's native Lua functions, self-integrity over the library's own
        bytecode.

        The native module (native/ox.c) is built per project, because its secret
        is not part of the distribution: see native/README.md and
        build-windows.bat. Requires LuaJIT 2.1+ (FFI, jit.util).
    ]],
    homepage = "https://github.com/banan2114/lua-protect",
    license = "MIT",
}

dependencies = {
    "lua >= 5.1, < 5.2", -- LuaJIT implements 5.1 semantics
}

build = {
    type = "builtin",
    modules = {
        ["libs.protect"] = "libs/protect.lua",
        ["libs.antidebug"] = "libs/antidebug.lua",
        ["libs.antihook"] = "libs/antihook.lua",
        ["libs.lua"] = "libs/lua.lua",
        ["libs.integrity"] = "libs/integrity.lua",

        ["tools.luaprotect"] = "tools/luaprotect.lua",
        ["tools.dialect"] = "tools/dialect.lua",
        ["tools.luaobfuscator"] = "tools/luaobfuscator.lua",
        ["tools.luaobfuscator.antitamper"] = "tools/luaobfuscator/antitamper.lua",
        ["tools.luaobfuscator.cff"] = "tools/luaobfuscator/cff.lua",
        ["tools.luaobfuscator.dirt"] = "tools/luaobfuscator/dirt.lua",
        ["tools.luaobfuscator.opaque"] = "tools/luaobfuscator/opaque.lua",
        ["tools.luaobfuscator.proxify"] = "tools/luaobfuscator/proxify.lua",
        ["tools.luaobfuscator.splitstrings"] = "tools/luaobfuscator/splitstrings.lua",
        ["tools.luaprint"] = "tools/luaprint.lua",
        ["tools.luaobfuscator.numbers"] = "tools/luaobfuscator/numbers.lua",
        ["tools.luaobfuscator.rename"] = "tools/luaobfuscator/rename.lua",
        ["tools.luavm"] = "tools/luavm.lua",
        ["tools.luavm.antiemu"] = "tools/luavm/antiemu.lua",
        ["tools.luavm.compiler"] = "tools/luavm/compiler.lua",
        ["tools.luavm.numeric"] = "tools/luavm/numeric.lua",
        ["tools.luavm.polish"] = "tools/luavm/polish.lua",
        ["tools.luavm.superops"] = "tools/luavm/superops.lua",
        ["tools.mba"] = "tools/mba.lua",
        ["tools.activate"] = "tools/activate.lua",
        ["tools.ai"] = "tools/ai.lua",
        ["tools.chacha"] = "tools/chacha.lua",
        ["tools.cover"] = "tools/cover.lua",
        ["tools.ed25519"] = "tools/ed25519.lua",
        ["tools.fuzz"] = "tools/fuzz.lua",
        ["tools.hostcheck"] = "tools/hostcheck.lua",
        ["tools.hwid"] = "tools/hwid.lua",
        ["tools.inline"] = "tools/inline.lua",
        ["tools.lexer"] = "tools/lexer.lua",
        ["tools.literals"] = "tools/literals.lua",
        ["tools.native"] = "tools/native.lua",
        ["tools.pdb"] = "tools/pdb.lua",
        ["tools.precheck"] = "tools/precheck.lua",
        ["tools.probes"] = "tools/probes.lua",
        ["tools.telemetry"] = "tools/telemetry.lua",
        ["tools.server"] = "tools/server.lua",
        ["tools.oracle"] = "tools/oracle.lua",
        ["tools.sha256"] = "tools/sha256.lua",
        ["tools.sha512"] = "tools/sha512.lua",
        ["tools.shape"] = "tools/shape.lua",
        ["tools.signatures"] = "tools/signatures.lua",
        ["tools.unroll"] = "tools/unroll.lua",
        ["tools.vmannotate"] = "tools/vmannotate.lua",
        ["tools.vmselect"] = "tools/vmselect.lua",
        ["tools.xtea"] = "tools/xtea.lua",
    },
    install = {
        -- `luaprotect game/script.lua -o dist/script.lua --preset max` after
        -- `luarocks install lua-protect`; the script calls the same CLI the
        -- checkout runs (tools/luaprotect.lua, M.cli).
        bin = { luaprotect = "bin/luaprotect.lua" },
    },
    -- Sources, not build products: the module is compiled in the user's project
    -- with that project's secret, so a prebuilt binary here would be useless and
    -- would leak one build's key material to everyone.
    copy_directories = { "docs", "native" },
}
