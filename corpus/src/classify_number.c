int classify_number(int n){
    int c = 0;
    if (n < 0)        c = 1;
    else if (n == 0)  c = 2;
    else              c = 3;
    if (n % 2 == 0)   c += 10;
    else              c += 20;
    if (n > 100 || n < -100) c += 100;
    return c;
}
