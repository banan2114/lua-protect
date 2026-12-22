/*
 * native/ox_lua.c — Standard Lua C API adapter for native/ox.c.
 *
 * Allows PUC Lua 5.2, 5.3, and 5.4 (including CfxLua) to load the native
 * hardening module via `require("ox")` or `package.loadlib(path, "luaopen_ox")`
 * without LuaJIT FFI.
 *
 * Build example (POSIX):
 *   cc -O2 -fPIC -shared -I/usr/include/lua5.4 \
 *      native/ox.c native/ox_lua.c -o native/ox.so
 */

#include <lua.h>
#include <lauxlib.h>
#include <stddef.h>
#include <stdint.h>

extern int ox_open(const unsigned char *salt, size_t n,
                   uint32_t digest, uint32_t *out);
extern uint32_t ox_abi(void);
extern uint32_t ox_build_expires(void);
extern int ox_hwid(unsigned char *out);
extern int ox_check(const unsigned char *token, size_t n,
                    const unsigned char *hwid, size_t hwid_n);
extern int ox_beat(uint32_t now);
extern int ox_activate(const unsigned char *lease, size_t n, uint32_t now,
                       const unsigned char *nonce, size_t nonce_n);
extern uint32_t ox_lease_until(void);
extern int ox_lease_lapsed(uint32_t now);
extern int ox_require_activation(void);
extern uint32_t ox_offline_limit(void);
extern uint32_t ox_activation_grace(void);

static int l_open(lua_State *L) {
    size_t sn = 0;
    const unsigned char *salt = (const unsigned char *)luaL_checklstring(L, 1, &sn);
    uint32_t digest = (uint32_t)luaL_checkinteger(L, 2);
    uint32_t out = 0;
    int rc = ox_open(salt, sn, digest, &out);
    if (rc != 0) {
        lua_pushnil(L);
        lua_pushinteger(L, rc);
        return 2;
    }
    lua_pushinteger(L, (lua_Integer)out);
    return 1;
}

static int l_abi(lua_State *L) {
    lua_pushinteger(L, (lua_Integer)ox_abi());
    return 1;
}

static int l_build_expires(lua_State *L) {
    lua_pushinteger(L, (lua_Integer)ox_build_expires());
    return 1;
}

static int l_hwid(lua_State *L) {
    unsigned char buf[16];
    int rc = ox_hwid(buf);
    if (rc != 0) {
        lua_pushnil(L);
        lua_pushinteger(L, rc);
        return 2;
    }
    lua_pushlstring(L, (const char *)buf, sizeof(buf));
    return 1;
}

static int l_check(lua_State *L) {
    size_t tn = 0, hn = 0;
    const unsigned char *tok = (const unsigned char *)luaL_checklstring(L, 1, &tn);
    const unsigned char *hwid = (const unsigned char *)luaL_optlstring(L, 2, NULL, &hn);
    lua_pushinteger(L, ox_check(tok, tn, hwid, hn));
    return 1;
}

static int l_beat(lua_State *L) {
    uint32_t now = (uint32_t)luaL_checkinteger(L, 1);
    lua_pushinteger(L, ox_beat(now));
    return 1;
}

static int l_activate(lua_State *L) {
    size_t ln = 0, nn = 0;
    const unsigned char *lease = (const unsigned char *)luaL_checklstring(L, 1, &ln);
    uint32_t now = (uint32_t)luaL_checkinteger(L, 2);
    const unsigned char *nonce = (const unsigned char *)luaL_optlstring(L, 3, NULL, &nn);
    lua_pushinteger(L, ox_activate(lease, ln, now, nonce, nn));
    return 1;
}

static int l_lease_until(lua_State *L) {
    lua_pushinteger(L, (lua_Integer)ox_lease_until());
    return 1;
}

static int l_lease_lapsed(lua_State *L) {
    uint32_t now = (uint32_t)luaL_checkinteger(L, 1);
    lua_pushinteger(L, ox_lease_lapsed(now));
    return 1;
}

static int l_require_activation(lua_State *L) {
    lua_pushinteger(L, ox_require_activation());
    return 1;
}

static int l_offline_limit(lua_State *L) {
    lua_pushinteger(L, (lua_Integer)ox_offline_limit());
    return 1;
}

static int l_activation_grace(lua_State *L) {
    lua_pushinteger(L, (lua_Integer)ox_activation_grace());
    return 1;
}

static const luaL_Reg ox_funcs[] = {
    { "open",               l_open },
    { "abi",                l_abi },
    { "build_expires",      l_build_expires },
    { "hwid",               l_hwid },
    { "check",              l_check },
    { "beat",               l_beat },
    { "activate",           l_activate },
    { "lease_until",        l_lease_until },
    { "lease_lapsed",       l_lease_lapsed },
    { "require_activation", l_require_activation },
    { "offline_limit",      l_offline_limit },
    { "activation_grace",   l_activation_grace },
    { NULL, NULL }
};

#if defined(_WIN32)
#define OX_LUA_EXPORT __declspec(dllexport)
#else
#define OX_LUA_EXPORT __attribute__((visibility("default")))
#endif

OX_LUA_EXPORT int luaopen_ox(lua_State *L) {
#if LUA_VERSION_NUM >= 502
    luaL_newlib(L, ox_funcs);
#else
    luaL_register(L, "ox", ox_funcs);
#endif
    return 1;
}
