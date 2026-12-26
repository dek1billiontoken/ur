#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>

int main(void) {
    int64_t sum = 0;
    for (int64_t i = 0; i < 2000; i++) {
        for (int64_t j = 0; j < 2000; j++) {
            sum += ((i * 3 + j) % 97) * ((j * 5 + i) % 89);
        }
    }
    printf("%" PRId64 "\n", sum);
    return 0;
}
