/* Прототип численного блока для П2 (docs/audit-2026-12-02.md): плоская
   программа из четвёрок (op,a,b,c) и регистры в double. Ничего не знает про
   Lua — нужен только потолок скорости, чтобы решить, стоит ли уносить
   численные инструкции в модуль. */
#include <stdint.h>
#include <stddef.h>

enum { NOP=0, LOADK, MOV, ADD, SUB, MUL, MOD, ADDI, JLT, JLE, JMP, HALT };

long ox_num(const int32_t *prog, size_t n, const double *pool, double *r,
            long limit) {
    size_t pc = 0;
    long steps = 0;
    while (pc < n && steps < limit) {
        const int32_t *ins = prog + pc * 4;
        int32_t a = ins[1], b = ins[2], c = ins[3];
        steps++;
        switch (ins[0]) {
        case LOADK: r[a] = pool[b]; break;
        case MOV:   r[a] = r[b]; break;
        case ADD:   r[a] = r[b] + r[c]; break;
        case SUB:   r[a] = r[b] - r[c]; break;
        case MUL:   r[a] = r[b] * r[c]; break;
        case MOD: {
            double x = r[b], y = r[c];
            double q = (double)(long)(x / y);
            double m = x - q * y;
            if (m != 0 && ((m < 0) != (y < 0))) m += y;
            r[a] = m;
            break;
        }
        case ADDI:  r[a] = r[b] + (double)c; break;
        case JLT:   if (r[a] < r[b]) { pc = (size_t)c; continue; } break;
        case JLE:   if (r[a] <= r[b]) { pc = (size_t)c; continue; } break;
        case JMP:   pc = (size_t)a; continue;
        case HALT:  return steps;
        default:    return -1;
        }
        pc++;
    }
    return steps;
}
