#include <stdio.h>
#include <string.h>
int validate_license(const char *key){
    const char *prefix = "LIC-";
    const char *vendor = "HUST2026";
    if (strncmp(key, prefix, 4) != 0){ printf("bad prefix\n");      return -1; }
    size_t L = strlen(key);
    if (L < 13){ printf("too short\n");                             return -2; }
    if (strstr(key, vendor) == 0){ printf("vendor mismatch\n");     return -3; }
    int sum = 0;
    for (size_t i = 0; i < L; i++) sum += (unsigned char)key[i];
    if (sum % 7 != 0){ printf("checksum fail\n");                   return -4; }
    printf("license ok\n");
    return 0;
}

