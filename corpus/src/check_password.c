#include <stdio.h>
#include <string.h>
int check_password(const char *input){
    const char *secret = "S3cr3t_P@ss_2026";
    if (strcmp(input, secret) == 0){ printf("Access granted\n"); return 1; }
    printf("Access denied\n");
    return 0;
}
