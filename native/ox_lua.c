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

/*
 * -DOX_HAS_NAMES: this adapter is built for a module compiled with a per-build
 * export map (native/ox_names.h, drawn by --native-names or
 * `tools/native.lua names`). The header defines one macro per export -- ox_open
 * is `lp<hex>` -- so including it renames both this file's extern declarations
 * and the externs below at once, and OX_FIELD stringifies the same macro for
 * the Lua field. One map, one place: the fields, the symbols and the artifact
 * that calls them cannot drift apart.
 *
 * Plain builds (make native-lua) include nothing and keep today's field names,
 * which is what every existing lua5x artifact expects; the doc
 * (docs/native-module.md) spells the scoping out.
 *
 * luaopen_ox keeps its name in both builds: it is the entry point the Lua
 * loader and package.loadlib() look up by convention, and a renamed adapter
 * could not be loaded at all. Same exception as ox_abi (the version handshake).
 */
#ifdef OX_HAS_NAMES
#include "ox_names.h"
#define OX_STR_(x) #x
#define OX_STR(x) OX_STR_(x)
/* the map's alias, e.g. "lp3f2a..." */
#define OX_FIELD(sym) OX_STR(sym)
#else
#define OX_STR_(x) #x
#define OX_STR(x) OX_STR_(x)
/* today's field name: the symbol without its ox_ prefix ("open", "check") */
#define OX_FIELD(sym) (OX_STR(sym) + 3)
#endif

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

/* Field names: OX_FIELD(ox_open) is "open" in a plain build and the map's
 * lp<hex> alias in a named one. abi is the one field that keeps its name --
 * the handshake, same reason ox_abi does. */
static const luaL_Reg ox_funcs[] = {
    { OX_FIELD(ox_open),               l_open },
    { "abi",                           l_abi },
    { OX_FIELD(ox_build_expires),      l_build_expires },
    { OX_FIELD(ox_hwid),               l_hwid },
    { OX_FIELD(ox_check),              l_check },
    { OX_FIELD(ox_beat),               l_beat },
    { OX_FIELD(ox_activate),           l_activate },
    { OX_FIELD(ox_lease_until),        l_lease_until },
    { OX_FIELD(ox_lease_lapsed),       l_lease_lapsed },
    { OX_FIELD(ox_require_activation), l_require_activation },
    { OX_FIELD(ox_offline_limit),      l_offline_limit },
    { OX_FIELD(ox_activation_grace),   l_activation_grace },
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
