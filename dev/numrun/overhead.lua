local ffi = require("ffi")
ffi.cdef [[ long ox_num(const int32_t *prog, size_t n, const double *pool, double *r, long limit); ]]
local lib = ffi.load("./libnum.so")
local prog = ffi.new("int32_t[?]", 4, {11,0,0,0})   -- HALT
local pool = ffi.new("double[?]", 1, {0})
local regs = ffi.new("double[?]", 8)
local M = 1000000
local best = math.huge
for _ = 1, 3 do
  local t0 = os.clock()
  for _ = 1, M do lib.ox_num(prog, 1, pool, regs, 100) end
  local dt = os.clock() - t0
  if dt < best then best = dt end
end
print(string.format("ffi call + HALT: %.3f ms total, %.1f ns per call", best * 1000, best / M * 1e9))
