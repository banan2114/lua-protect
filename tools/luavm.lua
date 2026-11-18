#!/usr/bin/env luajit
-- Source-to-bytecode CLI and standalone Lua 5.1 VM emitter.
local compiler = require("tools.luavm.compiler")
local M = {}
local function read_compiler_source()
    local source = debug and debug.getinfo and debug.getinfo(1, "S").source or ""
    local path = source:sub(1, 1) == "@" and source:sub(2) or "tools/luavm.lua"
    local base = path:match("^(.*[/\\])") or "./"
    local file = io.open(base .. "luavm/compiler.lua", "rb")
    if not file then file = io.open("tools/luavm/compiler.lua", "rb") end
    if not file then return nil end
    local text = file:read("*a")
    file:close()
    return text
end
local embedded_compiler_source = read_compiler_source()

local function quote(s) return string.format("%q", s) end
local function serialize(v)
    local t=type(v)
    if t=="string" then return quote(v)
    elseif t=="number" then return string.format("%.17g",v)
    elseif t=="boolean" then return tostring(v)
    elseif t=="table" then
        local keys={}
        for k in pairs(v) do keys[#keys+1]=k end
        table.sort(keys,function(a,b)
            if type(a)==type(b) then return a<b end
            return type(a)<type(b)
        end)
        local xs={"{"}
        for i,k in ipairs(keys) do
            if i>1 then xs[#xs+1]="," end
            if type(k)=="number" then xs[#xs+1]="["..k.."]=" else xs[#xs+1]="["..quote(k).."]=" end
            xs[#xs+1]=serialize(v[k])
        end
        xs[#xs+1]="}"; return table.concat(xs)
    end
    error("cannot serialize "..t)
end

local handlers={
    CONST="push(__getconst(a))", NIL="push(nil)", GETG="push(__getglobal(__frame,__getconst(a)))", SETG="__frame.env[__getconst(a)] = pop()",
    GETL="push(__locals[a].v)", SETL="__locals[a].v = pop()", GETU="push(__up[a].v)", SETU="__up[a].v = pop()",
    REFL="push({k=1,c=__locals[a]})", REFU="push({k=1,c=__up[a]})", REFG="push({k=2,e=__frame.env,n=__getconst(a)})",
    REFT="local k, t = pop(), pop(); push({k=3,t=t,n=k})",
    ASSIGN="__assign(a,b)", INITLOCALS="__initlocals(a,b)", POP="pop()", DUP="push(__stack[__top])", SWAP="local x,y=pop(),pop(); push(x); push(y)",
    NEG="push(-pop())", NOT="push(not pop())", LEN="push(#pop())",
    ADD="local y,x=pop(),pop(); push(x+y)", SUB="local y,x=pop(),pop(); push(x-y)", MUL="local y,x=pop(),pop(); push(x*y)", DIV="local y,x=pop(),pop(); push(x/y)", MOD="local y,x=pop(),pop(); push(x%y)", POW="local y,x=pop(),pop(); push(x^y)", CONCAT="local y,x=pop(),pop(); push(x..y)",
    EQ="local y,x=pop(),pop(); push(x==y)", NE="local y,x=pop(),pop(); push(x~=y)", LT="local y,x=pop(),pop(); push(x<y)", GT="local y,x=pop(),pop(); push(x>y)", LE="local y,x=pop(),pop(); push(x<=y)", GE="local y,x=pop(),pop(); push(x>=y)",
    GETTABLE="local k,t=pop(),pop(); push(t[k])", NEWTABLE="push({})", SETTABLE_KEEP="local v,k=pop(),pop(); __stack[__top][k]=v", SETLISTM_KEEP="local vs=values(1); local k=pop(); local t=__stack[__top]; for i=1,vs.n do t[k+i-1]=vs[i] end",
    CLOSURE="push(__closure(a))", CALL1="__call(a,false)", CALLM="__call(a,true)", VARARG1="push(__varargs[1])", VARARGM="push({tag=__multi_tag,v=__varargs,n=__varargs.n})",
    JMP="__pc=a", JMPF="if not pop() then __pc=a end", JMPF_KEEP="if not __stack[__top] then __pc=a else pop() end", JMPTRUE_KEEP="if __stack[__top] then __pc=a else pop() end",
    FORINIT="__forinit(a,b,c)", FORTEST="if not __fortest(a,b,c) then __pc=d end", FORINC="__locals[a].v=__locals[a].v+__locals[b].v",
    ITERN="if not __itern(a,b,c,d,f) then __pc=e end", RETURN="return __return(a)",
}

local function emit(program, source_name, options)
    options=options or {}
    local debug_symbols=options.debug_symbols and true or false
    local dynamic_compiler=options.dynamic_compiler ~= false
    local seed=tonumber(options.seed)
    if not seed then seed=math.floor(os.time()+os.clock()*1000000) end
    seed=math.floor(math.abs(seed))%2147483647
    if seed==0 then seed=1 end
    local rng=seed
    local function rand(max) rng=(rng*48271)%2147483647; return (rng%max)+1 end

    local names={}
    for name in pairs(handlers) do names[#names+1]=name end
    for i=#names,2,-1 do local j=rand(i); names[i],names[j]=names[j],names[i] end
    local opid={}; for i,name in ipairs(names) do opid[name]=i end

    local function encode_code(s, proto_id)
        local out = {}
        for i = 1, #s do
            local key = (seed + proto_id * 29 + i * 13) % 256
            out[i] = string.char((s:byte(i) + key) % 256)
        end
        return table.concat(out)
    end

    local constants, const_index={},{}
    local function intern(v)
        local key=type(v)..":"..tostring(v)
        if const_index[key] then return const_index[key] end
        local i=#constants+1; constants[i]=v; const_index[key]=i; return i
    end
    local function put_u(out,value)
        value=math.floor(value)
        repeat
            local b=value%128; value=math.floor(value/128)
            if value>0 then b=b+128 end
            out[#out+1]=string.char(b)
        until value==0
    end
    local function encode_operand(out,value)
        if type(value)=="number" then
            out[#out+1]=string.char(1); put_u(out,value)
        elseif type(value)=="table" then
            out[#out+1]=string.char(2); put_u(out,#value)
            for _,v in ipairs(value) do put_u(out,v) end
        else error("unexpected VM operand "..type(value)) end
    end
    local function shuffled_proto(proto, proto_id)
        local code, lines = proto.code, proto.lines
        local n = #code
        if n < 2 or options.shuffle_blocks == false then return proto end

        local leaders = { [1] = true }
        local function add_target(target)
            if type(target) ~= "number" or target < 1 or target > n + 1 then
                error("invalid VM branch target " .. tostring(target))
            end
            if target <= n then leaders[target] = true end
        end
        for pc, ins in ipairs(code) do
            local op = ins[1]
            if op == "JMP" or op == "JMPF" or op == "JMPF_KEEP" or op == "JMPTRUE_KEEP" then
                add_target(ins[2]); if pc < n then leaders[pc + 1] = true end
            elseif op == "FORTEST" then
                add_target(ins[5]); if pc < n then leaders[pc + 1] = true end
            elseif op == "ITERN" then
                add_target(ins[6]); if pc < n then leaders[pc + 1] = true end
            elseif op == "RETURN" and pc < n then
                leaders[pc + 1] = true
            end
        end

        local starts = {}
        for pc in pairs(leaders) do starts[#starts + 1] = pc end
        table.sort(starts)
        local blocks = {}
        for i, start in ipairs(starts) do
            local finish = (starts[i + 1] or (n + 1)) - 1
            blocks[#blocks + 1] = { first = start, last = finish }
        end

        local state = (seed + proto_id * 104729) % 2147483647
        if state == 0 then state = 1 end
        local function random(limit)
            state = (state * 48271) % 2147483647
            return state % limit + 1
        end
        local order = {}
        for i, block in ipairs(blocks) do order[i] = block end
        -- The entry block is fixed at the first position; all other blocks move.
        for i = #order, 3, -1 do
            local j = random(i - 1) + 1
            order[i], order[j] = order[j], order[i]
        end

        local new_pc, needs_fallthrough_jump, cursor = {}, {}, 1
        for i, block in ipairs(order) do
            for pc = block.first, block.last do
                new_pc[pc] = cursor
                cursor = cursor + 1
            end
            local op = code[block.last][1]
            local has_fallthrough = op ~= "JMP" and op ~= "RETURN"
            local successor = block.last + 1
            local next_block = order[i + 1]
            local must_jump = has_fallthrough and successor <= n and
                (not next_block or next_block.first ~= successor)
            needs_fallthrough_jump[block] = must_jump
            if must_jump then cursor = cursor + 1 end
        end

        local function remap(target)
            if target == n + 1 then return cursor end
            local mapped = new_pc[target]
            if not mapped then error("invalid VM branch target " .. tostring(target)) end
            return mapped
        end
        local shuffled, shuffled_lines = {}, {}
        local function append(ins, line)
            shuffled[#shuffled + 1] = ins
            shuffled_lines[#shuffled] = line or 0
        end
        for _, block in ipairs(order) do
            for pc = block.first, block.last do
                local old, ins = code[pc], {}
                for j, value in ipairs(old) do ins[j] = value end
                local op = ins[1]
                if op == "JMP" or op == "JMPF" or op == "JMPF_KEEP" or op == "JMPTRUE_KEEP" then
                    ins[2] = remap(ins[2])
                elseif op == "FORTEST" then
                    ins[5] = remap(ins[5])
                elseif op == "ITERN" then
                    ins[6] = remap(ins[6])
                end
                append(ins, lines and lines[pc])
            end
            if needs_fallthrough_jump[block] then
                append({ "JMP", remap(block.last + 1) }, lines and lines[block.last])
            end
        end
        local copy = {}
        for key, value in pairs(proto) do copy[key] = value end
        copy.code, copy.lines = shuffled, shuffled_lines
        return copy
    end

    local prototypes={}
    for pi,original_proto in ipairs(program.protos) do
        local proto = shuffled_proto(original_proto, pi)
        local chunks,offsets={},{}
        for pc,ins in ipairs(proto.code) do
            offsets[pc]=1
            local op=ins[1]; local args={}
            for j=2,#ins do
                local v=ins[j]
                if (op=="CONST" and j==2) or ((op=="GETG" or op=="SETG" or op=="REFG") and j==2) then v=intern(v) end
                args[#args+1]=v
            end
            local record={string.char(opid[op],#args)}
            for _,v in ipairs(args) do encode_operand(record,v) end
            chunks[pc]=table.concat(record)
        end
        local pos=1
        for pc=1,#chunks do offsets[pc]=pos; pos=pos+#chunks[pc] end
        local up={}; for i,d in ipairs(proto.upvalues) do up[i]={d.kind=="local" and 1 or 2,d.index,debug_symbols and d.name or "(stripped)"} end
        local local_names=proto.local_names or {}
        if not debug_symbols then
            local_names={}
            for i=1,(proto.slots or 0) do local_names[i]="(stripped)" end
        end
        prototypes[pi]={code=encode_code(table.concat(chunks),pi),id=pi,offsets=offsets,lines=proto.lines,up=up,params=proto.params,local_names=local_names,linedefined=proto.linedefined or 0,lastlinedefined=proto.lastlinedefined or 0,vararg=proto.vararg and true or false,varslot=proto.vararg_slot or 0,slots=proto.slots or 0,name=source_name}
    end

    local function xor_encode(s,key)
        local out={}
        for i=1,#s do
            local b=(s:byte(i)+key+(i*17)%256)%256
            out[#out+1]=string.format("%02x",b)
        end
        return table.concat(out)
    end
    local encoded={}
    for i,v in ipairs(constants) do
        if type(v)=="string" then encoded[i]={__enc=xor_encode(v,(seed+i*13)%251+1)} else encoded[i]=v end
    end
    local const_src=serialize(encoded)
    local proto_src=serialize(prototypes)
    local opcode_src=dynamic_compiler and serialize(opid) or nil
    local compiler_src=embedded_compiler_source
    if dynamic_compiler and not compiler_src then error("cannot locate tools/luavm/compiler.lua for standalone dynamic compilation") end
    local max_steps=tonumber(options.max_steps) or 0
    if max_steps<0 then error("max_steps must be non-negative") end

    local dispatch={}
    table.sort(names,function(a,b) return opid[a]<opid[b] end)
    for _,name in ipairs(names) do
        dispatch[#dispatch+1]=string.format("%s op == %d then %s",#dispatch==0 and "if" or "elseif",opid[name],handlers[name])
    end
    dispatch[#dispatch+1]="else error('invalid VM opcode ' .. tostring(op)) end"
    local runtime=table.concat({
        "-- Generated by lua-protect custom VM; source: ",quote(source_name),"\n",
        "local __protos=",proto_src,"\nlocal __constants=",const_src,"\n",
        dynamic_compiler and ("local __opcodes="..opcode_src.."\n") or "",
        dynamic_compiler and ("local __compiler_source="..quote(compiler_src).."\n") or "",
        "local __max_steps=",tostring(math.floor(max_steps)),"\nlocal __seed=",tostring(seed),"\nlocal __debug_symbols=",tostring(debug_symbols),"\n",
        "local __unpack=unpack\nlocal function __pack(...) return {n=select('#',...),...} end\n",
        "local function __getconst(i) local v=__constants[i]; if type(v)=='table' and v.__enc then local s={}; local j=0; for n=1,#v.__enc,2 do j=j+1; local b=tonumber(v.__enc:sub(n,n+1),16); s[j]=string.char((b-((__seed+i*13)%251+1)-(j*17)%256)%256) end; v=table.concat(s); __constants[i]=v end; return v end\n",
        "local function __readu(s,p) local v,m=0,1; while true do local b=string.byte(s,p); if not b then error('truncated bytecode') end; p=p+1; v=v+(b%128)*m; if b<128 then return v,p end; m=m*128; if m>2147483648 then error('bad bytecode integer') end end end\n",
        "local function __decode(proto,pc,code) local p=proto.offsets[pc]; if not p then return nil end; local s=code; local op,n=string.byte(s,p,p+1); p=p+2; local a={}; for i=1,n do local tag=string.byte(s,p); p=p+1; if tag==1 then a[i],p=__readu(s,p) elseif tag==2 then local len; len,p=__readu(s,p); local xs={}; for j=1,len do xs[j],p=__readu(s,p) end; a[i]=xs else error('bad bytecode operand') end end; return op,a end\n",
        "local __decoded_cache=setmetatable({}, {__mode='k'}); local function __decode_all(proto) local cached=__decoded_cache[proto]; if cached then return cached end; local raw={}; for i=1,#proto.code do raw[i]=string.char((proto.code:byte(i)-((__seed+proto.id*29+i*13)%256))%256) end; local code=table.concat(raw); local out={}; local pc=1; while proto.offsets[pc] do local op,args=__decode(proto,pc,code); out[pc]={op,args}; pc=pc+1 end; __decoded_cache[proto]=out; return out end\n",
        "local __main_frames,__frame_map,__vm_functions={},setmetatable({}, {__mode='k'}),setmetatable({}, {__mode='k'}); local __host_getfenv,__host_setfenv=getfenv,setfenv; local __host_loadstring,__host_load,__host_loadfile=loadstring,load,loadfile; local __vm_loadstring,__vm_load,__vm_loadfile,__debug_proxy; local __host_debug=debug; local __global_env=getfenv(0)\n",
        "local function __getframes() local co=coroutine.running(); if not co then return __main_frames end; local frames=__frame_map[co]; if not frames then frames={}; __frame_map[co]=frames end; return frames end\n",
        "local function __vm_getfenv(x) if x==nil then x=1 end; if type(x)=='number' then if x==0 then return __global_env end; local frames=__getframes(); local f=frames[#frames-x+1]; if f then return f.env end; return __host_getfenv(0) elseif type(x)=='function' then local s=__vm_functions[x]; if s then return s.env end; return __host_getfenv(x) end; return __host_getfenv(x) end\n",
        "local function __vm_setfenv(x,env) if type(env)~='table' then error('table expected',2) end; if type(x)=='function' then local s=__vm_functions[x]; if s then s.env=env; return x end; return __host_setfenv(x,env) elseif type(x)=='number' and x>0 then local frames=__getframes(); local f=frames[#frames-x+1]; if not f then error('invalid stack level',2) end; f.env=env; if f.state then f.state.env=env elseif f.fn and __host_setfenv then pcall(__host_setfenv,f.fn,env) end; return f.fn end; return __host_setfenv(x,env) end\n",
        "local function __getglobal(frame,key) local v=frame.env[key]; if __host_getfenv and v==__host_getfenv then return __vm_getfenv elseif __host_setfenv and v==__host_setfenv then return __vm_setfenv elseif __host_loadstring and v==__host_loadstring then return __vm_loadstring elseif __host_load and v==__host_load then return __vm_load elseif __host_loadfile and v==__host_loadfile then return __vm_loadfile elseif __host_debug and key=='debug' and v==__host_debug then return __debug_proxy end; return v end\n",
        "local function __vm_debug_getinfo(subject,what,extra) local frame,state; if type(subject)=='thread' then local frames=__frame_map[subject] or {}; local level=what; what=extra; frame=frames[#frames-level+1]; if not frame then return nil end; state=frame.state elseif type(subject)=='number' then local frames=__getframes(); frame=frames[#frames-subject+1]; if not frame then return nil end; state=frame.state elseif type(subject)=='function' then state=__vm_functions[subject] end; if not state and not frame then return __host_debug.getinfo(subject,what,extra) end; local p=__protos[state and state.proto or frame.proto]; local info={source=p.name,short_src=p.name,what=(frame and frame.proto==1) and 'main' or 'Lua',linedefined=p.linedefined or 0,lastlinedefined=p.lastlinedefined or 0,currentline=frame and frame.line or -1,nups=#p.up,nparams=#p.params,isvararg=p.vararg and true or false,func=subject}; if type(what)=='string' and not what:find('S',1,true) then info.source=nil; info.short_src=nil; info.what=nil; info.linedefined=nil; info.lastlinedefined=nil end; if type(what)=='string' and not what:find('l',1,true) then info.currentline=nil end; if type(what)=='string' and not what:find('u',1,true) then info.nups=nil; info.nparams=nil; info.isvararg=nil end; if type(what)=='string' and not what:find('f',1,true) then info.func=nil end; return info end\n", 
        "local function __vm_debug_getupvalue(fn,n) local s=__vm_functions[fn]; if not s then return __host_debug.getupvalue(fn,n) end; local p=__protos[s.proto]; local d=p.up[n]; if not d then return nil end; return d[3],s.up[n] and s.up[n].v end\n",
        "local function __vm_debug_setupvalue(fn,n,value) local s=__vm_functions[fn]; if not s then return __host_debug.setupvalue(fn,n,value) end; local p=__protos[s.proto]; local d=p.up[n]; if not d then return nil end; if s.up[n] then s.up[n].v=value end; return d[3] end\n",
        "local function __vm_debug_getlocal(level,n,extra) local frames; if type(level)=='thread' then frames=__frame_map[level] or {}; level,n=n,extra else frames=__getframes() end; local f=frames[#frames-level+1]; if not f then return nil end; local name=__protos[f.proto].local_names[n]; if not name or name:sub(1,1)=='(' then return nil end; return name,f.locals[n] and f.locals[n].v end\n",
        "local function __vm_debug_setlocal(level,n,value,extra) local frames; if type(level)=='thread' then frames=__frame_map[level] or {}; level,n,value=n,value,extra else frames=__getframes() end; local f=frames[#frames-level+1]; if not f then return nil end; local name=__protos[f.proto].local_names[n]; if not name or name:sub(1,1)=='(' then return nil end; if f.locals[n] then f.locals[n].v=value end; return name end\n",
        "local function __vm_traceback(message,level,extra) local frames; if type(message)=='thread' then frames=__frame_map[message] or {}; message,level=level,extra else frames=__getframes() end; local out={}; if message~=nil then out[1]=tostring(message) end; out[#out+1]='stack traceback:'; local skip=tonumber(level) or 1; local first=#frames-skip+1; if first>#frames then first=#frames end; for i=first,1,-1 do local f=frames[i]; local p=__protos[f.proto]; out[#out+1]=string.format('\\n\\t%s:%d: in %s',p.name or 'source',f.line or 0,f.proto==1 and 'main chunk' or 'virtual function') end; return table.concat(out,'\\n') end\n",
        "if __host_debug then __debug_proxy={}; for k,v in pairs(__host_debug) do __debug_proxy[k]=v end; __debug_proxy.getinfo=__vm_debug_getinfo; __debug_proxy.getupvalue=__vm_debug_getupvalue; __debug_proxy.setupvalue=__vm_debug_setupvalue; __debug_proxy.getlocal=__vm_debug_getlocal; __debug_proxy.setlocal=__vm_debug_setlocal; __debug_proxy.traceback=__vm_traceback end\n",
        "local __run,__make_closure\n",
        "__run=function(__proto_id,__env,__up,__args,__budget,__fn,__state)\n",
        " local __frames=__getframes(); local __proto=__protos[__proto_id]; local __stack,__top,__pc={},0,1; local __instructions=__decode_all(__proto); local __locals={}; local __multi_tag={}; local __frame={env=__env,fn=__fn,state=__state,budget=__budget,proto=__proto_id,locals=__locals,pc=0,line=0}; __frames[#__frames+1]=__frame\n",
        " for i=1,__proto.slots do __locals[i]={v=nil} end\n",
        " for i=1,#__proto.params do __locals[__proto.params[i]].v=__args[i] end\n",
        " local __varargs={n=0}; if __proto.vararg then for i=#__proto.params+1,__args.n do __varargs.n=__varargs.n+1; __varargs[__varargs.n]=__args[i] end end\n",
        " if __proto.varslot>0 then __locals[__proto.varslot].v=__varargs end\n",
        " local function push(v) __top=__top+1; __stack[__top]=v end\n",
        " local function pop() local v=__stack[__top]; __stack[__top]=nil; __top=__top-1; return v end\n",
        " local function values(n) local x={n=n}; for i=n,1,-1 do x[i]=pop() end; if n>0 and type(x[n])=='table' and rawget(x[n],'tag')==__multi_tag then local m=x[n]; x[n]=nil; x.n=n-1+m.n; for j=1,m.n do x[n-1+j]=m.v[j] end end; return x end\n",
        " local function assign_ref(r,v) if r.k==1 then r.c.v=v elseif r.k==2 then r.e[r.n]=v else r.t[r.n]=v end end\n",
        " local function __assign(nt,ne) local vs=values(ne); local refs={}; for i=nt,1,-1 do refs[i]=pop() end; for i=1,nt do assign_ref(refs[i],vs[i]) end end\n",
        " local function __initlocals(slots,ne) local vs=values(ne); for i=1,#slots do __locals[slots[i]].v=vs[i] end end\n",
        " local function __call(n,multi) local args=values(n); local fn=pop(); local r=__pack(fn(__unpack(args,1,args.n))); if multi then push({tag=__multi_tag,v=r,n=r.n}) else push(r[1]) end end\n",
        " local function __closure(id) local p=__protos[id]; local up={}; for i,d in ipairs(p.up) do up[i]=d[1]==1 and __locals[d[2]] or __up[d[2]] end; return __make_closure(id,__frame.env,up,__budget) end\n",
        " local function __forinit(v,l,s) local step,limit,init=pop(),pop(),pop(); __locals[v].v=init; __locals[l].v=limit; __locals[s].v=step end\n",
        " local function __fortest(v,l,s) local x,limit,step=__locals[v].v,__locals[l].v,__locals[s].v; return step>=0 and x<=limit or step<0 and x>=limit end\n",
        " local function __itern(n,f,s,c,slots) local fn,state,ctrl=__locals[f].v,__locals[s].v,__locals[c].v; local r=__pack(fn(state,ctrl)); if r[1]==nil then return false end; __locals[c].v=r[1]; for i=1,n do __locals[slots[i]].v=r[i] end; return true end\n",
        " local function __return(n) local r=values(n); return __unpack(r,1,r.n) end\n",
        " local __prefix='__LUAVM_ERROR__'\n",
        " local __result=__pack(pcall(function() while true do\n",
        "  local pc=__pc; local ins=__instructions[pc]; if not ins then return nil end; local op,args=ins[1],ins[2]; local a,b,c,d,e,f=args[1],args[2],args[3],args[4],args[5],args[6]; __frame.pc=pc; __frame.line=__proto.lines[pc] or 0; __pc=pc+1\n",
        "  __budget.steps=__budget.steps+1; if __max_steps>0 and __budget.steps>__max_steps then error('instruction limit exceeded') end\n",
        "  ",table.concat(dispatch,"\n  "),"\n",
        " end end))\n",
        " __frames[#__frames]=nil\n",
        " if not __result[1] then local msg=tostring(__result[2]); if msg:sub(1,#__prefix)==__prefix then error(msg,0) end; local ln=__proto.lines[math.max(1,__pc-1)] or 1; error(__prefix..tostring(__proto.name or 'source')..':'..ln..': '..msg,0) end\n",
        " return __unpack(__result,2,__result.n)\nend\n",
        "__make_closure=function(id,env,up,budget) local state={env=env,up=up,proto=id}; local fn; fn=function(...) return __run(id,state.env,up,__pack(...),budget,fn,state) end; __vm_functions[fn]=state; return fn end\n",
        dynamic_compiler and "local __dynamic_compiler; if __host_loadstring then local chunk=__host_loadstring(__compiler_source,'@embedded-luavm-compiler'); if chunk then __dynamic_compiler=chunk() end end\n" or "",
        dynamic_compiler and "local function __writeu(out,v) v=math.floor(v); repeat local b=v%128; v=math.floor(v/128); if v>0 then b=b+128 end; out[#out+1]=string.char(b) until v==0 end\n" or "",
        dynamic_compiler and "local function __append_program(program,name) local base=#__protos; for i=1,#program.protos do __protos[base+i]={} end; local function addconst(v) local id=#__constants+1; if type(v)=='string' then local key=(__seed+id*13)%251+1; local x={}; for j=1,#v do x[j]=string.format('%02x',(v:byte(j)+key+(j*17)%256)%256) end; __constants[id]={__enc=table.concat(x)} else __constants[id]=v end; return id end; for pi,p in ipairs(program.protos) do local chunks,offsets={},{}; for pc,ins in ipairs(p.code) do local op=ins[1]; local id=__opcodes[op]; if not id then error('unsupported dynamic opcode '..tostring(op)) end; local args={}; for j=2,#ins do local v=ins[j]; if op=='CONST' and j==2 or (op=='GETG' or op=='SETG' or op=='REFG') and j==2 then v=addconst(v) elseif op=='CLOSURE' and j==2 then v=base+v end; args[#args+1]=v end; local r={string.char(id,#args)}; for _,v in ipairs(args) do if type(v)=='number' then r[#r+1]=string.char(1); __writeu(r,v) elseif type(v)=='table' then r[#r+1]=string.char(2); __writeu(r,#v); for _,x in ipairs(v) do __writeu(r,x) end else error('bad dynamic operand') end end; chunks[pc]=table.concat(r) end; local pos=1; for pc=1,#chunks do offsets[pc]=pos; pos=pos+#chunks[pc] end; local raw=table.concat(chunks); local cipher={}; for j=1,#raw do cipher[j]=string.char((raw:byte(j)+(__seed+(base+pi)*29+j*13)%256)%256) end; local up={}; for i,d in ipairs(p.upvalues) do up[i]={d.kind=='local' and 1 or 2,d.index,__debug_symbols and d.name or '(stripped)'} end; local local_names=p.local_names or {}; if not __debug_symbols then local_names={}; for i=1,(p.slots or 0) do local_names[i]='(stripped)' end end; __protos[base+pi]={code=table.concat(cipher),id=base+pi,offsets=offsets,lines=p.lines,up=up,params=p.params,local_names=local_names,linedefined=p.linedefined or 0,lastlinedefined=p.lastlinedefined or 0,vararg=p.vararg or false,varslot=p.vararg_slot or 0,slots=p.slots or 0,name=name} end; return base+1 end\n" or "",
        dynamic_compiler and "__vm_loadstring=function(src,name) if type(src)~='string' then return nil,'string expected' end; if not __dynamic_compiler then return nil,'dynamic compiler unavailable' end; local ok,p=pcall(__dynamic_compiler.compile,src); if not ok then return nil,p end; local good,id=pcall(__append_program,p,name or '=(loadstring)'); if not good then return nil,id end; local frames=__getframes(); local frame=frames[#frames]; return __make_closure(id,__global_env,{},frame and frame.budget or {steps=0}) end\n" or "",
        dynamic_compiler and "__vm_load=function(reader,name) if type(reader)=='string' then return __vm_loadstring(reader,name) end; if type(reader)~='function' then return nil,'reader function expected' end; local chunks={}; while true do local ok,x=pcall(reader); if not ok then return nil,x end; if x==nil then break end; if type(x)~='string' then return nil,'reader must return a string' end; chunks[#chunks+1]=x end; return __vm_loadstring(table.concat(chunks),name or '=(load)') end\n" or "",
        dynamic_compiler and "__vm_loadfile=function(path) if type(path)~='string' then return nil,'filename expected' end; local f,e=io.open(path,'rb'); if not f then return nil,e end; local src=f:read('*a'); f:close(); return __vm_loadstring(src,'@'..path) end\n" or "",
        (dynamic_compiler and "" or "local function __disabled_loader() return nil,'dynamic compilation disabled' end; __vm_loadstring=__disabled_loader; __vm_load=__disabled_loader; __vm_loadfile=__disabled_loader\n"),
        "local __prefix='__LUAVM_ERROR__'; local __env=getfenv(1); local __chunk_fn; if type(debug)=='table' and type(debug.getinfo)=='function' then local info=debug.getinfo(1,'f'); if info then __chunk_fn=info.func end end; local __budget={steps=0}; local __result=__pack(pcall(__run,1,__env,{}, {n=0},__budget,__chunk_fn)); if not __result[1] then local m=tostring(__result[2]); if m:sub(1,#__prefix)==__prefix then m=m:sub(#__prefix+1) end; error(m,0) end; return __unpack(__result,2,__result.n)\n",
    })
    return runtime
end

M.compile=compiler.compile
M.emit=emit
if ... == "tools.luavm" then return M end

local function usage()
    io.stderr:write("Usage: luajit tools/luavm.lua <input.lua> [-o output.lua] [--seed N] [--max-steps N] [--debug-symbols] [--no-dynamic-compiler] [--no-shuffle-blocks]\n")
end
local input,output,seed,max_steps
local debug_symbols,dynamic_compiler=false,true
local shuffle_blocks=true
local i=1
while i<=#arg do
    local a=arg[i]
    if a=="-o" or a=="--seed" or a=="--max-steps" then
        i=i+1; if not arg[i] then usage(); os.exit(2) end
        if a=="-o" then output=arg[i] elseif a=="--seed" then seed=tonumber(arg[i]); if not seed then usage(); os.exit(2) end else max_steps=tonumber(arg[i]); if not max_steps then usage(); os.exit(2) end end
    elseif a=="--debug-symbols" then debug_symbols=true
    elseif a=="--no-dynamic-compiler" then dynamic_compiler=false
    elseif a=="--no-shuffle-blocks" then shuffle_blocks=false
    elseif a=="-h" or a=="--help" then usage(); os.exit(0)
    elseif not input then input=a else usage(); os.exit(2) end
    i=i+1
end
if not input then usage(); os.exit(2) end
local f,err=io.open(input,"rb"); if not f then io.stderr:write(tostring(err),"\n"); os.exit(1) end
local source=f:read("*a"); f:close()
local ok,program=pcall(compiler.compile,source); if not ok then io.stderr:write(tostring(program),"\n"); os.exit(1) end
local generated_ok,generated=pcall(emit,program,input:gsub("\\","/"),{seed=seed,max_steps=max_steps,debug_symbols=debug_symbols,dynamic_compiler=dynamic_compiler,shuffle_blocks=shuffle_blocks})
if not generated_ok then io.stderr:write(tostring(generated),"\n"); os.exit(1) end
if output then local out,e=io.open(output,"wb"); if not out then io.stderr:write(tostring(e),"\n"); os.exit(1) end; out:write(generated); out:close() else io.write(generated) end
