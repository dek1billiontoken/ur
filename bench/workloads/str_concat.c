#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    size_t cap = 64, len = 0;
    char *s = (char *)malloc(cap);
    if (!s) return 1;
    s[0] = '\0';
    for (int i = 0; i < 10000; i++) {
        if (len + 7 > cap) {
            cap *= 2;
            s = (char *)realloc(s, cap);
            if (!s) return 1;
        }
        memcpy(s + len, "abcdef", 6);
        len += 6;
        s[len] = '\0';
    }
    printf("%zu\n", len);
    free(s);
    return 0;
}
