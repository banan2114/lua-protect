#!/usr/bin/env luajit
-- Activation server, reference implementation.
--
-- The artifact talks one line of text in, one line of text out (the contract is
-- in docs/activation.md, and the parsing helpers live in tools/native.lua, so
-- the artifact, this tool and the tests cannot drift apart). Anything that
-- speaks HTTP can wrap `handle`: read the body, pass it here, write the answer.
--
--   luajit tools/activate.lua handle --secret native/secret.key --days 1 < req.txt
--   luajit tools/activate.lua issue --request req.txt --days 1
--   luajit tools/activate.lua verify --reply reply.txt
--
-- `handle` is what a real deployment runs; `issue` mints a lease from fields
-- (for tests and for manual support cases); `verify` re-checks a reply with the
-- same rules the module applies.

package.path = "./?.lua;" .. package.path

local native = require("tools.native")

local function die(message)
    io.stderr:write("activate: " .. tostring(message) .. "\n")
    os.exit(2)
end

local function usage()
    io.write([[
usage: luajit tools/activate.lua <command> [options]

  handle            read one request line from stdin, write one reply line
                    --secret PATH     module secret (default native/secret.key)
                    --days N         lease length in days (default 1)
                    --expires T      lease expiry, unix time (overrides --days)
                    --not-before T   lease is not valid before this time
                    --grace N        skip leases, only echoed into the reply line
                                    (the artifact's grace is compiled into the
                                    module, see --activate-grace)
                    --nonce-log P    remember accepted nonces in P: a replayed
                                    request line answers "LPACT1 error=replay"
                    --nonce-window S how long a nonce is remembered (default 600)

  issue             same, but the request comes from flags or a file:
                    --request FILE   read the request line from a file
                    --hwid HEX --fp HEX --nonce HEX --tag HEX
                    --tag-label L    derive the tag from a product label

  verify            check a reply with the module's rules:
                    --reply FILE     file with the reply line
                    --lease HEX      or the lease itself
                    --hwid HEX --fp HEX --nonce HEX --tag HEX --grace N
                    --sign-key PATH  also check the Ed25519 signature

  keygen            write a fresh Ed25519 signer seed (32 bytes hex, 0600)
                    --out PATH      where to write it (default signer.key)
]])
end

local function read_file(path)
    local file, err = io.open(path, "rb")
    if not file then die("cannot read " .. tostring(path) .. ": " .. tostring(err)) end
    local text = file:read("*a")
    file:close()
    return text
end

local function write_out(text, path)
    if not path then
        io.write(text)
        if text:sub(-1) ~= "\n" then io.write("\n") end
        return
    end
    local file, err = io.open(path, "wb")
    if not file then die("cannot write " .. tostring(path) .. ": " .. tostring(err)) end
    file:write(text)
    file:close()
end

local function secret_from(argv)
    local path = argv.secret or "native/secret.key"
    local secret, err = native.read_secret(path)
    if not secret then die(err) end
    return secret
end

--- The Ed25519 signer, when --sign-key is given: builds that carry its public
--- half refuse leases without a signature, so the reply has to be sealed here.
local function signer_from(argv)
    if not argv["sign-key"] then return nil end
    local seed, err = native.read_signer(argv["sign-key"])
    if not seed then die(err) end
    return seed
end

--- Replay window for `handle`: the request line carries a nonce the module
--- draws for this run, so a captured line is only good once anyway (the next
--- run needs another nonce). Remembering the nonces closes the last hole: a
--- man in the middle who replays the pair during *the same* run would otherwise
--- still get one start out of it.
---
--- The store is one line per nonce ("<hex> <unix time>"), rewritten atomically.
--- It is a reference implementation: a deployment with several workers wants a
--- shared store instead of this file.
local function nonce_load(path, now, window)
    local seen, keep = {}, {}
    local file = io.open(path, "rb")
    if file then
        for line in file:lines() do
            local hex, stamp = line:match("^(%x+)%s+(%d+)")
            stamp = tonumber(stamp)
            if hex and stamp and stamp > now - window then
                seen[hex] = true
                keep[#keep + 1] = hex .. " " .. stamp
            end
        end
        file:close()
    end
    return seen, keep
end

local function nonce_store(path, keep, nonce, now)
    keep[#keep + 1] = nonce .. " " .. now
    local tmp = path .. ".tmp"
    local file, err = io.open(tmp, "wb")
    if not file then die("cannot write " .. tmp .. ": " .. tostring(err)) end
    file:write(table.concat(keep, "\n"), "\n")
    file:close()
    if not os.rename(tmp, path) then
        os.remove(tmp)
        die("cannot replace " .. path)
    end
end

--- Mint a reply line for one request table.
local function reply_for(secret, request, argv)
    local now = os.time()
    local expires = tonumber(argv.expires)
    if not expires then
        local days = tonumber(argv.days) or 1
        expires = now + math.floor(days * 86400)
    end
    local not_before = tonumber(argv["not-before"]) or 0
    local lease = native.issue_lease(secret, {
        tag = request.tag,
        fingerprint = request.fingerprint,
        hwid = request.hwid,
        nonce = request.nonce,
        expires = expires,
        not_before = not_before,
        signer = signer_from(argv),
    })
    return native.activation_reply(lease), lease
end

local function request_from_fields(argv)
    local tag
    if argv.tag then
        tag = native.unhex(argv.tag)
        if not tag or #tag ~= 8 then die("--tag expects 16 hex characters") end
    else
        tag = native.tag_for(argv["tag-label"])
    end
    local function field(name, len)
        local value = argv[name]
        if not value then return nil end
        local bytes = native.unhex(value)
        if not bytes or #bytes ~= len then
            die("--" .. name .. " expects " .. tostring(len * 2) .. " hex characters")
        end
        return bytes
    end
    return {
        tag = tag,
        hwid = field("hwid", 16) or native.machine_hwid(),
        fingerprint = field("fp", 8),
        nonce = field("nonce", 8) or string.rep("\0", 8),
        now = os.time(),
    }
end

local function main(argv)
    local command = argv[1]
    if not command or command == "-h" or command == "--help" then
        usage()
        return command and 0 or 2
    end
    local opts = {}
    local i = 2
    while i <= #argv do
        local a = argv[i]
        if a:sub(1, 2) ~= "--" then die("unexpected argument " .. a) end
        local name = a:sub(3)
        local value = argv[i + 1]
        if value == nil or value:sub(1, 2) == "--" then
            die(a .. " needs a value")
        end
        opts[name] = value
        i = i + 2
    end

    if command == "keygen" then
        local out = opts.out or "signer.key"
        local fh = io.open(out, "rb")
        if fh then
            fh:close()
            die(out .. " exists; refusing to overwrite a signing key")
        end
        local seed, err = native.write_signer(out)
        if not seed then die(err) end
        io.write("signer key written to ", out, "\n",
            "public half (put it in the build with --activate-sign-key ",
            out, "):\n  ", native.hex(native.signer_public(seed)), "\n")
        return 0
    end

    local secret = secret_from(opts)

    if command == "handle" then
        local text = opts.request and read_file(opts.request) or io.read("*a")
        local request, err = native.parse_activation_request(text)
        if not request then die(err) end
        if opts["nonce-log"] then
            local now = os.time()
            local window = tonumber(opts["nonce-window"]) or 600
            local seen, keep = nonce_load(opts["nonce-log"], now, window)
            local hex = native.hex(request.nonce)
            if seen[hex] then
                -- The artifact has no reply to parse, so it falls back to its
                -- cached lease: the replay buys nothing, not even one start.
                write_out(native.ACTIVATION_PREFIX .. " error=replay", opts.out)
                return 0
            end
            local reply = reply_for(secret, request, opts)
            nonce_store(opts["nonce-log"], keep, hex, now)
            write_out(reply, opts.out)
            return 0
        end
        local reply = reply_for(secret, request, opts)
        write_out(reply, opts.out)
        return 0
    end

    if command == "issue" then
        local request
        if opts.request then
            request = native.parse_activation_request(read_file(opts.request))
            if not request then die("request file is malformed") end
        else
            request = request_from_fields(opts)
            if not request.fingerprint then die("--fp is required (the build fingerprint)") end
        end
        local reply, lease = reply_for(secret, request, opts)
        if lease and opts.lease then write_out(native.hex(lease), opts.lease) end
        write_out(reply, opts.out)
        return 0
    end

    if command == "verify" then
        local text
        if opts.reply then text = read_file(opts.reply) else text = nil end
        local lease
        if opts.lease then
            lease = native.unhex(opts.lease)
        elseif text then
            lease = native.parse_activation_reply(text)
        end
        if not lease then die("nothing to verify: pass --reply or --lease") end
        local layout, err = native.inspect_lease(lease)
        if not layout then die(err) end
        local tag
        if opts.tag then tag = native.unhex(opts.tag) else tag = native.tag_for(opts["tag-label"]) end
        if not tag or #tag ~= 8 then die("bad tag") end
        local function bytes(name, len)
            if not opts[name] then return nil end
            local value = native.unhex(opts[name])
            if not value or #value ~= len then die("--" .. name .. " expects hex") end
            return value
        end
        local signer = signer_from(opts)
        local ok, reason = native.verify_lease(secret, lease, {
            tag = tag,
            fingerprint = bytes("fp", 8),
            hwid = bytes("hwid", 16),
            nonce = bytes("nonce", 8),
            grace = tonumber(opts.grace),
            signer_public = signer and native.signer_public(signer) or nil,
        })
        io.write(string.format("lease %s: expires %s, machine %s, nonce %s\n",
            ok and "ok" or "rejected",
            layout.expiry == 0 and "never" or os.date("%Y-%m-%d %H:%M", layout.expiry),
            native.hex(layout.hwid):sub(1, 8), native.hex(layout.nonce)))
        if not ok then
            io.stderr:write("activate: " .. tostring(reason) .. "\n")
            return 1
        end
        return 0
    end

    die("unknown command " .. command)
end

os.exit(main(arg) or 0)
