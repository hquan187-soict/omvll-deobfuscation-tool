int vending_fsm(const int *events, int n){
    int state = 0;      /* 0=idle 1=coin 2=dispense */
    int credit = 0;
    for (int i = 0; i < n; i++){
        int e = events[i];
        switch (state){
            case 0:
                if (e == 1){ credit += 25; state = 1; }
                break;
            case 1:
                if (e == 1){ credit += 25; if (credit >= 50) state = 2; }
                else if (e == 2){ state = 0; credit = 0; }
                break;
            case 2:
                state = 0; credit = 0;
                break;
            default:
                state = 0;
                break;
        }
    }
    return state * 1000 + credit;
}
