-- Tests for tamper reports (--tamper-report): the LPREP1 protocol, the
-- accumulate-don't-reflex policy on the server side, and the artifact hook
-- that sends a report when a sensor fires.
package.path = "./?.lua;" .. package.path

local protect = require("tools.luaprotect")
local native = require("tools.native")
local telemetry = require("tools.telemetry")

local passed, failed, skipped = 0, 0, 0
local function test(name, fn)
    local ok, err = pcall(fn)
    if ok then
        passed = passed + 1
        print("ok   - " .. name)
    else
        failed = failed + 1
        print("FAIL - " .. name .. ": " .. tostring(err))
    end
end
local function skip(name, why)
    skipped = skipped + 1
    print("skip - " .. name .. " (" .. why .. ")")
end

local DIR = (os.tmpname()):gsub("[/\\][^/\\]*$", "") .. "/lua-protect-telemetry"
os.execute("rm -rf '" .. DIR .. "' && mkdir -p '" .. DIR .. "'")

local function sh(command)
    local ok = os.execute(command)
    return ok == 0 or ok == true
end
local COMPILER = (sh("cc --version >/dev/null 2>&1") and "cc")
    or (sh("gcc --version >/dev/null 2>&1") and "gcc") or nil

local function report(over)
    local r = { build = "1d93597598b9e49bbf", customer = "76d4f649",
        sensor = "reader1", hwid = "39cf774cc05710547a3dca050f6bff96",
        now = 1797930044 }
    for key, value in pairs(over or {}) do r[key] = value end
    return r
end

test("a report line round-trips through encode and parse", function()
    local line = telemetry.encode(report())
    local back = assert(telemetry.parse(line), "the encoded report does not parse")
    assert(back.build == "1d93597598b9e49bbf" and back.customer == "76d4f649"
        and back.sensor == "reader1" and back.now == 1797930044,
        "fields changed on the way through: " .. line)
    assert(telemetry.parse("LPREP1 build=zz customer=- sensor=x hwid=- now=1") == nil,
        "a non-hex build parsed")
    assert(telemetry.parse("hello") == nil, "garbage parsed as a report")
    assert(telemetry.parse("LPREP1 build=abc customer=- sensor=x hwid=nothex now=1") == nil,
        "a non-hex hwid parsed")
end)

test("one report flags, repetition revokes, nothing else does", function()
    local store = telemetry.new_store()
    assert(telemetry.record(store, report()) == "flagged", "the first report revoked")
    assert(telemetry.record(store, report()) == "flagged", "a repeat of one sensor revoked")
    assert(telemetry.record(store, report({ sensor = "guard-3" })) == "flagged",
        "two sensors on one machine revoked")
    assert(telemetry.record(store, report({ sensor = "emu2" })) == "revoked",
        "three distinct sensors on one machine did not revoke")
    assert(telemetry.record(store, report({ build = "aaaaaaaaaaaaaaaa" })) == "flagged",
        "revocation leaked across builds")
end)

test("a build spread over many machines revokes, a lone machine does not", function()
    local store = telemetry.new_store()
    for i = 1, telemetry.MACHINE_LIMIT - 1 do
        local reply = telemetry.record(store, report({
            build = "bbbbbbbbbbbbbbbb", hwid = string.format("%032x", i) }))
        assert(reply == "flagged", "machine " .. i .. " revoked early")
    end
    assert(telemetry.record(store, report({
        build = "bbbbbbbbbbbbbbbb",
        hwid = string.format("%032x", telemetry.MACHINE_LIMIT) })) == "revoked",
        "a build on many machines was not revoked")
end)

test("the store file replays to the same verdict", function()
    local path = DIR .. "/reports.log"
    local store = telemetry.new_store()
    telemetry.record(store, report({ sensor = "reader1" }))
    telemetry.record(store, report({ sensor = "guard-3" }))
    assert(telemetry.append_store(path, report({ sensor = "reader1" })))
    assert(telemetry.append_store(path, report({ sensor = "guard-3" })))
    local loaded = telemetry.load_store(path)
    assert(telemetry.record(loaded, report({ sensor = "reader1" })) == "flagged",
        "two replayed sensors already revoke")
    assert(telemetry.record(loaded, report({ sensor = "emu2" })) == "revoked",
        "the third sensor did not revoke after a reload")

    local reply = telemetry.handle(telemetry.new_store(), "not a report")
    assert(reply:match("^LPREP1 error="), "garbage got a verdict: " .. reply)
end)

test("tamper_report without an endpoint is refused at build time", function()
    local ok, err = pcall(protect.protect, "return 1", { tamper_report = true })
    assert(not ok and tostring(err):find("tamper_report needs --activate-url", 1, true),
        "a report with nowhere to go was accepted: " .. tostring(err))
end)

if not COMPILER then
    skip("the artifact reports a tripped sensor", "no C compiler")
else
    test("the artifact reports a tripped sensor, and only then", function()
        local work = DIR .. "/build"
        sh("mkdir -p '" .. work .. "'")
        local source_file = assert(io.open("native/ox.c", "rb"))
        local ox_c = source_file:read("*a")
        source_file:close()
        local f = assert(io.open(work .. "/ox.c", "wb")); f:write(ox_c); f:close()

        local reports = {}
        local artifact = protect.protect('print("tel", 6 * 7)', {
            preset = "balanced", seed = 11, anti_debug = false, anti_reader = true,
            native_lib = work .. "/libox.so", native_secret = "auto",
            native_secret_header = work .. "/ox_secret.h",
            activate_inc = work .. "/ox_build.inc",
            native_cc = COMPILER .. " -O2 -fPIC -shared -o '" .. work ..
                "/libox.so' '" .. work .. "/ox.c'",
            activate_url = "https://example.invalid/activate",
            tamper_report = true, customer = "alice",
        })
        local key_file = assert(io.open(work .. "/secret.key", "rb"))
        local secret = key_file:read("*a")
        key_file:close()
        assert(#secret == 32, "the auto secret is not 32 bytes")

        _G.__lp_activate = function(_, body)
            if body:sub(1, 6) == "LPREP1" then
                reports[#reports + 1] = body
                return nil
            end
            local fields = assert(native.parse_activation_request(body))
            local lease = native.issue_lease(secret, {
                tag = fields.tag, fingerprint = fields.fingerprint,
                hwid = fields.hwid, nonce = fields.nonce,
                expires = os.time() + 3600,
            })
            return native.activation_reply(lease)
        end

        local fn = assert(loadstring(artifact))
        fn()
        assert(#reports == 0, "a clean run reported: " .. tostring(reports[1]))

        local real_dump = string.dump
        _G.string.dump = function(target, ...) return real_dump(target, ...) end
        local ok_run = pcall(fn)
        _G.string.dump = real_dump
        _G.__lp_activate = nil
        assert(not ok_run, "a run under a foreign reader still worked")
        assert(#reports == 1, "the tripped sensor did not report")
        local parsed = assert(telemetry.parse(reports[1]), "the report does not parse")
        assert(parsed.sensor == "reader1", "wrong sensor: " .. parsed.sensor)
        assert(parsed.customer == "76d4f649", "wrong customer code: " .. parsed.customer)
        assert(#parsed.hwid == 32, "the hwid is not the module's 16 bytes in hex")
    end)
end

print(string.format("\n%d/%d telemetry tests passed, %d skipped",
    passed, passed + failed, skipped))
if failed > 0 then os.exit(1) end
