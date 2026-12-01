-- Две стороны оракула ox_open/ox_step (docs/oracle.md).
--
--   luajit tools/oracle.lua log    <artifact.lua> [log]
--   luajit tools/oracle.lua replay <libox.so>    [log]
--
-- `log` запускает настоящий артефакт, но модуль отдаёт через прокси: каждый
-- ox_open/ox_step записывается (соль, __rd, ключ, токены). `replay` — новый
-- процесс, артефакта в нём нет: только модуль и числа из лога. Если ключи
-- совпали, оффлайн-обход состоит из двух чисел и вызова модуля, а не из
-- исполнения VM.
--
-- Это инструмент для документа и для проверки своими глазами, а не часть
-- защиты: он ничего не ломает и ничего не обходит, он показывает, что ключи —
-- чистая функция от (секрет модуля, соль, __rd, номер шага).
local ffi = require("ffi")

local DEFAULT_LOG = os.tmpname()

local function usage()
    io.stderr:write("usage: luajit tools/oracle.lua log <artifact.lua> [log]\n",
        "       luajit tools/oracle.lua replay <libox.so> [log]\n")
    os.exit(2)
end

local function log_pass(artifact, log_path)
    ffi.cdef[[
        int ox_open(const uint8_t*,size_t,uint32_t,uint32_t*);
        int ox_step(uint32_t,uint32_t*);
    ]]
    local real_load = ffi.load
    local log = {}
    package.loaded.ffi = setmetatable({
        load = function(name)
            local lib = real_load(name)
            return setmetatable({}, { __index = function(_, key)
                if key == "ox_open" then
                    return function(salt, len, extra, out)
                        local rc = lib.ox_open(salt, len, extra, out)
                        -- ffi.string, not salt[i]: indexing the cdata pointer
                        -- for a %02x format gives nil on this build
                        local hex = {}
                        local raw = ffi.string(salt, tonumber(len))
                        for i = 1, #raw do
                            hex[i] = string.format("%02x", raw:byte(i))
                        end
                        log.open = { salt = table.concat(hex), extra = tonumber(extra), key = out[0] }
                        return rc
                    end
                elseif key == "ox_step" then
                    return function(index, token)
                        local before = token[0]
                        local rc = lib.ox_step(index, token)
                        log[#log + 1] = { index = tonumber(index), token = tonumber(before),
                                          key = token[0] }
                        return rc
                    end
                end
                return lib[key]
            end })
        end,
    }, { __index = ffi })

    local chunk = assert(loadfile(artifact))
    chunk()

    local file = assert(io.open(log_path, "wb"))
    file:write(string.format("%s %d %d\n", log.open.salt, log.open.extra, log.open.key))
    for _, record in ipairs(log) do
        file:write(string.format("%d %d %d\n", record.index, record.token, record.key))
    end
    file:close()
    print(string.format("logged %d step(s) to %s", #log, log_path))
end

local function replay_pass(lib_path, log_path)
    ffi.cdef[[
        int ox_guard(void);
        int ox_open(const uint8_t*,size_t,uint32_t,uint32_t*);
        int ox_step(uint32_t,uint32_t*);
    ]]
    local lib = ffi.load(lib_path)
    local lines = {}
    for line in io.lines(log_path) do lines[#lines + 1] = line end
    local salt_hex, extra, key0 = (lines[1] or ""):match("(%x+) (%d+) (%d+)")
    if not salt_hex then
        io.stderr:write("the log has no header line: rerun `log`\n")
        os.exit(1)
    end
    local salt = ffi.new("uint8_t[?]", #salt_hex / 2)
    for i = 0, #salt_hex / 2 - 1 do
        salt[i] = tonumber(salt_hex:sub(i * 2 + 1, i * 2 + 2), 16)
    end

    if lib.ox_guard() ~= 0 then
        io.stderr:write("ox_guard refused: this shell is not clean, results would be noise\n")
        os.exit(1)
    end
    local out = ffi.new("uint32_t[1]")
    if lib.ox_open(salt, #salt_hex / 2, tonumber(extra), out) ~= 0 then
        io.stderr:write("ox_open refused: is the module built from the same secret?\n")
        os.exit(1)
    end
    print(string.format("open key: %d (artifact had %s) %s", out[0], key0,
        out[0] == tonumber(key0) and "MATCH" or "DIFF"))

    local token = ffi.new("uint32_t[1]")
    local same, total = 0, 0
    for i = 2, #lines do
        local index, tok, key = lines[i]:match("(%d+) (%d+) (%d+)")
        token[0] = tonumber(tok)
        lib.ox_step(tonumber(index), token)
        total = total + 1
        if token[0] == tonumber(key) then same = same + 1 end
    end
    print(string.format("replayed %d keys without running the artifact: %d match", total, same))
    if same ~= total then os.exit(1) end
end

local command, target, log_path = arg[1], arg[2], arg[3] or DEFAULT_LOG
if not target then usage() end
if command == "log" then log_pass(target, log_path)
elseif command == "replay" then replay_pass(target, log_path)
else usage() end
