/* Tuan C: hard negative cho detector CFF --- code VIET TAY co cau truc giong dispatcher. */
#include <stdint.h>
/* (1) may ao bytecode: vong lap + switch theo opcode (dispatcher THAT, hop phap) */
int vm_run(const uint8_t *code, int n){
    int acc = 0, pc = 0, steps = 0;
    while (pc < n && steps++ < 1000){
        switch (code[pc]){
            case 0: acc += 1; pc += 1; break;
            case 1: acc -= 1; pc += 1; break;
            case 2: acc *= 2; pc += 1; break;
            case 3: if (acc) pc += 2; else pc += 1; break;
            case 4: acc ^= 0x55; pc += 1; break;
            case 5: return acc;
            default: pc += 1; break;
        }
    }
    return acc;
}
/* (2) FSM viet tay dung hang trang thai 32-bit "ngau nhien" (giong CFF nhat co the) */
int proto_fsm(const int *ev, int n){
    uint32_t s = 0x7ae6462eu; int out = 0;
    for (int i = 0; i < n; i++){
        switch (s){
            case 0x7ae6462eu: if (ev[i] == 1) s = 0x1bf14bb9u; break;
            case 0x1bf14bb9u: if (ev[i] == 2) s = 0x39feefd0u; else if (ev[i] == 0) s = 0x7ae6462eu; break;
            case 0x39feefd0u: out++; s = 0x64f461d0u; break;
            case 0x64f461d0u: s = (ev[i] == 3) ? 0x7ae6462eu : 0x39feefd0u; break;
            default: s = 0x7ae6462eu; break;
        }
    }
    return out;
}
