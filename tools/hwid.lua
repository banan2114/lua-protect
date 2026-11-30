-- Print the machine id the native key holder sees.
--
--   luajit tools/hwid.lua --lib ox.dll
--   luajit tools/hwid.lua --lib native/libox.so
--
-- Give the 32 hex characters to whoever issues the license:
--   luajit tools/native.lua issue --days 30 --hwid <hex> --tag <label>
--
-- The id is a hash of the machine's volume serial and computer name (Windows)
-- or of /etc/machine-id (elsewhere), truncated to 16 bytes. It changes when the
-- system disk is re-serialised or the machine is renamed.
local path = "native/libox.so"
for i = 1, #(arg or {}) do
    if arg[i] == "--lib" and arg[i + 1] then path = arg[i + 1] end
end

local ffi = require("ffi")
pcall(ffi.cdef, [[int ox_hwid(uint8_t *out); int ox_open(const uint8_t*, size_t, uint32_t, uint32_t*);]])
local ok, lib = pcall(ffi.load, path)
if not ok then
    io.stderr:write("cannot load " .. path .. ": " .. tostring(lib) .. "\n")
    io.stderr:write("pass the built module, e.g. --lib ox.dll\n")
    os.exit(1)
end

local buffer = ffi.new("uint8_t[16]")
if lib.ox_hwid(buffer) ~= 0 then
    io.stderr:write("ox_hwid failed\n")
    os.exit(1)
end
local bytes = ffi.string(buffer, 16)
print((bytes:gsub(".", function(c) return string.format("%02x", c:byte()) end)))
