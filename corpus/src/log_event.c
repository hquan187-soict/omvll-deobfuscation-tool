#include <stdio.h>
void log_event(int level, const char *msg){
    const char *tag;
    switch (level){
        case 0: tag = "[DEBUG] "; break;
        case 1: tag = "[INFO] ";  break;
        case 2: tag = "[WARN] ";  break;
        case 3: tag = "[ERROR] "; break;
        default: tag = "[?] ";    break;
    }
    printf("%s%s\n", tag, msg);
}
