-- Tamper-report endpoint: reference implementation of the LPREP1 contract.
--
-- When an artifact's sensors fire (the native guard refusing, the anti-reader
-- poll catching a foreign reader), it can say so: one line of text in, one
-- line out, the same shape as activation (tools/activate.lua, docs/activation.md):
--
--   in:  LPREP1 build=<salt hex> customer=<code|-> sensor=<id> hwid=<hex|-> now=<unix>
--   out: LPREP1 flagged | LPREP1 revoked | LPREP1 error=<word>
--
--   luajit tools/telemetry.lua handle --store reports.log < report.txt
--
-- The report is UNSIGNED on purpose: the client holds no secret worth signing
-- with (anything embedded can be lifted and forged), so a report is evidence
-- to accumulate, never a verdict by itself. The policy is thresholds, not
-- reflexes: one report flags, repetition revokes --
--
--   * the same build + machine tripping 3+ distinct sensors, or
--   * the same build appearing on 5+ distinct machines
--
-- -- means a leaked build being run everywhere, which a single confused
-- customer on a strange machine cannot look like. `handle` is what a real
-- deployment runs behind any HTTP transport; the store is one appended line
-- per report, so the log survives restarts and replays to the same state.

package.path = "./?.lua;" .. package.path

local M = {}

-- Distinct sensors on one machine before its reports stop being "flagged".
M.SENSOR_LIMIT = 3
-- Distinct machines one build may appear on before the build itself is revoked.
M.MACHINE_LIMIT = 5

local function die(message)
    io.stderr:write("telemetry: " .. tostring(message) .. "\n")
    os.exit(2)
end

-- One report line, as the artifact writes it. Fields are plain tokens; the
-- parser is strict about the ones the policy reads and ignores the rest of
-- the line, so a future field cannot break an older handler.
function M.encode(report)
    return string.format("LPREP1 build=%s customer=%s sensor=%s hwid=%s now=%s",
        tostring(report.build), tostring(report.customer or "-"),
        tostring(report.sensor), tostring(report.hwid or "-"),
        tostring(report.now or 0))
end

function M.parse(body)
    if type(body) ~= "string" then return nil, "not text" end
    local build, customer, sensor, hwid, now = body:match(
        "^LPREP1%s+build=(%x+)%s+customer=(%S+)%s+sensor=(%S+)%s+hwid=(%S+)%s+now=(%d+)")
    if not build then return nil, "malformed" end
    if hwid ~= "-" and not hwid:match("^%x+$") then return nil, "bad hwid" end
    return {
        build = build, customer = customer, sensor = sensor,
        hwid = hwid, now = tonumber(now) or 0,
    }
end

function M.new_store()
    return { builds = {} }
end

local function build_entry(store, build)
    local entry = store.builds[build]
    if not entry then
        entry = { machines = {}, revoked = false }
        store.builds[build] = entry
    end
    return entry
end

-- Fold one report into the store and answer what it adds up to. The world
-- does not change on the first report: a lone sensor trip is a strange
-- machine until it repeats, and revoking a paying customer's build over one
-- event costs more than the leak it prevents.
function M.record(store, report)
    local entry = build_entry(store, report.build)
    local machine = entry.machines[report.hwid]
    if not machine then
        machine = { sensors = {} }
        entry.machines[report.hwid] = machine
    end
    machine.sensors[report.sensor] = true

    local sensor_count, machine_count = 0, 0
    for _ in pairs(machine.sensors) do sensor_count = sensor_count + 1 end
    for _ in pairs(entry.machines) do machine_count = machine_count + 1 end

    if sensor_count >= M.SENSOR_LIMIT or machine_count >= M.MACHINE_LIMIT then
        entry.revoked = true
    end
    if entry.revoked then return "revoked" end
    return "flagged"
end

-- The endpoint: one report line in, one reply line out.
function M.handle(store, body)
    local report, err = M.parse(body)
    if not report then return "LPREP1 error=" .. tostring(err) end
    return "LPREP1 " .. M.record(store, report)
end

-- The store on disk is the reports themselves, one encoded line each. Loading
-- replays them through the same policy, so a restart cannot forget its way
-- back under a threshold.
function M.load_store(path)
    local store = M.new_store()
    local file = io.open(path, "rb")
    if not file then return store end
    for line in file:lines() do
        local report = M.parse(line)
        if report then M.record(store, report) end
    end
    file:close()
    return store
end

function M.append_store(path, report)
    local file, err = io.open(path, "ab")
    if not file then return nil, err end
    file:write(M.encode(report), "\n")
    file:close()
    return true
end

local function usage()
    io.write([[
usage: luajit tools/telemetry.lua <command> [options]

  handle            read one LPREP1 report line from stdin, write the reply
                    --store PATH      report log to load and append to
                                      (default: telemetry.log)
]])
end

local function main()
    local command = arg and arg[1]
    if command ~= "handle" then usage(); os.exit(command and 2 or 0) end
    local store_path = "telemetry.log"
    local i = 2
    while arg[i] do
        if arg[i] == "--store" and arg[i + 1] then
            store_path = arg[i + 1]
            i = i + 2
        else
            die("unknown option " .. tostring(arg[i]))
        end
    end
    local body = io.read("*a") or ""
    local report, err = M.parse(body)
    if not report then
        io.write("LPREP1 error=" .. tostring(err) .. "\n")
        os.exit(1)
    end
    local store = M.load_store(store_path)
    local reply = "LPREP1 " .. M.record(store, report)
    local ok, append_err = M.append_store(store_path, report)
    if not ok then die("cannot append to " .. store_path .. ": " .. tostring(append_err)) end
    io.write(reply .. "\n")
end

-- Library when required, CLI when run. The test in tests/telemetry.lua loads
-- the module; `main` above only fires as a script (arg[0] is this file).
local source = debug and debug.getinfo and debug.getinfo(1, "S").source or ""
if source:sub(1, 1) == "@" and arg and arg[0] == source:sub(2) then
    main()
end

return M
