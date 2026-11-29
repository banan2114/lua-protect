-- Демо-приложение для проверки сборки lua-protect.
--
-- Запуск:  luajit app.lua ALPHA-2026
--          luajit app.lua --selftest
--
-- Внутри есть "база лицензий" и список платных возможностей. В защищённых
-- сборках (dist/*.lua) этих строк не должно быть видно простым поиском по
-- тексту файла, а код не должен читаться как исходник.

local LICENSE = {
    ["ALPHA-2026"] = "alpha",
    ["BETA-2026"] = "beta",
}

local FEATURES = {
    alpha = { "cloud-sync", "team-seats", "priority-support" },
    beta = { "cloud-sync" },
}

local function checksum(text)
    local sum = 0
    for i = 1, #text do
        sum = (sum * 31 + text:byte(i)) % 100003
    end
    return sum
end

local function normalize(key)
    return (key:gsub("%s+", "")):upper()
end

local function activate(key)
    local clean = normalize(key)
    local tier = LICENSE[clean]
    if not tier then
        return nil, "unknown key: " .. clean
    end
    local list = FEATURES[tier]
    return {
        tier = tier,
        id = checksum(clean),
        features = table.concat(list, ", "),
        count = #list,
    }
end

local function report(license)
    print("tier    : " .. license.tier)
    print("build id: " .. string.format("%06d", license.id))
    print("features: " .. license.features)
    return license.count
end

local function selftest()
    local license, err = activate("alpha-2026")
    assert(license, err)
    assert(license.tier == "alpha" and license.count == 3, "alpha tier is broken")
    assert(not activate("nope"), "an unknown key was accepted")
    local beta = assert(activate(" BETA-2026 "))
    assert(beta.count == 1, "beta tier is broken")
    print("selftest: ok")
    return true
end

local function main(argv)
    print("== lua-protect demo app ==")
    print("engine: " .. _VERSION)
    local key = tostring(argv[1] or "ALPHA-2026")
    if key == "--selftest" then
        return selftest() and 0 or 1
    end
    local license, err = activate(key)
    if not license then
        print("activation failed: " .. err)
        return 2
    end
    report(license)
    return 0
end

return main(arg or {})
