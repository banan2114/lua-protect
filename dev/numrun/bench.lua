local ffi = require("ffi")
ffi.cdef [[
long ox_num(const int32_t *prog, size_t n, const double *pool, double *r, long limit);
]]
local lib = ffi.load("./libnum.so")
local N = 1000000
local ins = {
  {1,0,0,0}, {1,1,1,0}, {1,2,2,0}, {1,3,3,0},
  {6,4,1,3},  -- MOD r4 = r1 % r3
  {3,0,0,4},  -- ADD r0 = r0 + r4
  {7,1,1,1},  -- ADDI r1 = r1 + 1
  {8,1,2,4},  -- JLT r1 < r2 -> 4
  {11,0,0,0}, -- HALT
}
local prog = ffi.new("int32_t[?]", #ins * 4)
for i, t in ipairs(ins) do
  prog[(i-1)*4] = t[1]; prog[(i-1)*4+1] = t[2]
  prog[(i-1)*4+2] = t[3]; prog[(i-1)*4+3] = t[4]
end
local pool = ffi.new("double[?]", 4, {0, 1, N + 1, 7})
local regs = ffi.new("double[?]", 8)
local function once()
  for i = 0, 7 do regs[i] = 0 end
  return lib.ox_num(prog, #ins, pool, regs, 100000000)
end
local best, steps = math.huge, 0
for _ = 1, 5 do
  local t0 = os.clock(); steps = tonumber(once()); local dt = os.clock() - t0
  if dt < best then best = dt end
end
print(string.format("result %s (sum) in %d instructions", tostring(regs[0]), steps))
print(string.format("C: %.1f ms, %.1f M instr/s", best * 1000, steps / best / 1e6))
-- ceiling without call overhead: the same loop in plain LuaJIT
local t0 = os.clock()
local s = 0
for i = 1, N do s = s + i % 7 end
local dt = os.clock() - t0
print(string.format("plain LuaJIT: %.1f ms, result %s", dt * 1000, tostring(s)))
