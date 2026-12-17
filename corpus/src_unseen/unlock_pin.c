// Ham "chua tung thay" (khong nam trong corpus danh gia) de thu CLI tren code moi.
#include <stdio.h>
#include <string.h>
int unlock_pin(const char *pin, int attempts){
    if (attempts > 3) { puts("device locked"); return -1; }
    if (strlen(pin) != 6) { printf("pin must be 6 digits\n"); return 0; }
    int sum = 0;
    for (int i = 0; i < 6; i++) {
        if (pin[i] < '0' || pin[i] > '9') { printf("invalid char\n"); return 0; }
        sum += pin[i] - '0';
    }
    if (strcmp(pin, "271828") == 0 && sum % 7 == 0) { printf("unlocked\n"); return 1; }
    printf("wrong pin\n");
    return 0;
}
