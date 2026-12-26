#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *make_str(int doublings) {
    size_t len = 8;
    char *s = (char *)malloc(len + 1);
    memcpy(s, "abcdefgh", len + 1);
    for (int i = 0; i < doublings; i++) {
        char *n = (char *)malloc(len * 2 + 1);
        memcpy(n, s, len);
        memcpy(n + len, s, len);
        len *= 2;
        n[len] = '\0';
        free(s);
        s = n;
    }
    return s;
}

int main(void) {
    char *a = make_str(9);
    char *b = make_str(8);
    int64_t total = 0;
    for (int64_t i = 0; i < 500000; i++) {
        if ((i & 1) == 0) {
            total += (int64_t)strlen(a);
        } else {
            total += (int64_t)strlen(b);
        }
    }
    printf("%" PRId64 "\n", total);
    free(a);
    free(b);
    return 0;
}
