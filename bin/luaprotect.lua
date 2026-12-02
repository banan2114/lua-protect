#!/usr/bin/env luajit
-- The launcher `luarocks install` puts on PATH: the same CLI the checkout has,
-- with the version from the module (see tools/luaprotect.lua, M.cli).
local protect = require("tools.luaprotect")
protect.cli(arg)
