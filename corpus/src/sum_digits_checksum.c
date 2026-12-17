unsigned int sum_digits_checksum(const unsigned char *buf, int len){
    unsigned int acc = 0;
    for (int i = 0; i < len; i++){
        acc += buf[i];
        acc = (acc << 1) | (acc >> 31);
    }
    return acc ^ 0x5A5A5A5Au;
}
