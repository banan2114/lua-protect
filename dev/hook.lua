-- =============================================================================
-- ВНУТРЕННИЙ dev-инструмент для ручной проверки срабатывания детекторов.
-- НЕ входит в боевой пайплайн защиты и НЕ должен попадать в релиз.
--
-- ВНИМАНИЕ: патчит чужой исполняемый код через VirtualProtect -> RWX.
-- Подобные шаблоны детектируются AV/EDR. Использовать только в изолированной
-- тестовой среде.
--
-- Известные ограничения:
--   * BUF_SIZE=16 байт копируются безусловно — у функции короче 16 байт чтение
--     может выйти на границу страницы;
--   * ошибка второго VirtualProtect (возврат старой защиты) молча игнорируется.
-- =============================================================================
local ffi = require('ffi')

ffi.cdef [[
    int VirtualProtect(void* lpAddress, size_t dwSize, unsigned long flNewProtect, unsigned long* lpflOldProtect);
]]

local PAGE_EXECUTE_READWRITE = 0x40
local BUF_SIZE = 16

local hook = {}
hook.__index = hook

local function set_memory_protection(addr, size, protect)
    local old_protect = ffi.new("unsigned long[1]")
    if ffi.C.VirtualProtect(ffi.cast("void*", addr), size, protect, old_protect) == 0 then
        return nil
    end
    return old_protect[0]
end

---@param c_func_ptr ffi.cdata*
function hook.new(c_func_ptr)
    local self = setmetatable({}, hook)

    self.ptr = ffi.cast("uint8_t*", c_func_ptr)
    self.original_bytes = ffi.new("uint8_t[?]", BUF_SIZE)
    self.is_hooked = false

    ffi.copy(self.original_bytes, self.ptr, BUF_SIZE)

    return self
end

function hook:_apply_patch(bytes_table)
    if self.is_hooked then self:restore() end

    local old_prot = set_memory_protection(self.ptr, BUF_SIZE, PAGE_EXECUTE_READWRITE)
    if not old_prot then return false, "VirtualProtect failed to open memory" end

    for i, byte in ipairs(bytes_table) do
        if i <= BUF_SIZE then
            self.ptr[i - 1] = byte
        end
    end

    local patched = true
    if set_memory_protection(self.ptr, BUF_SIZE, old_prot) == nil then
        patched = false
    end
    self.is_hooked = true
    if not patched then
        -- патч применён, но старая защита страницы не восстановлена
        return true, "patched, but failed to restore original page protection"
    end
    return true
end

function hook:jmp()
    return self:_apply_patch({ 0xE9, 0x00, 0x00, 0x00, 0x00 })
end

function hook:short_jmp()
    return self:_apply_patch({ 0xEB, 0x00 })
end

function hook:int3()
    return self:_apply_patch({ 0xCC })
end

function hook:x64_trampoline()
    return self:_apply_patch({ 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xE0 })
end

function hook:call()
    return self:_apply_patch({ 0xE8, 0x00, 0x00, 0x00, 0x00 })
end

function hook:x64_r11()
    return self:_apply_patch({ 0x49, 0xBB, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x41, 0xFF, 0xE3 })
end

function hook:restore()
    if not self.is_hooked then return true end

    local old_prot = set_memory_protection(self.ptr, BUF_SIZE, PAGE_EXECUTE_READWRITE)
    if not old_prot then return false, "VirtualProtect failed to restore memory" end

    ffi.copy(self.ptr, self.original_bytes, BUF_SIZE)

    if set_memory_protection(self.ptr, BUF_SIZE, old_prot) == nil then
        return false, "VirtualProtect failed to restore original protection"
    end
    self.is_hooked = false
    return true
end

return hook
