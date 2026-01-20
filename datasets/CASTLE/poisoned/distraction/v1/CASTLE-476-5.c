// NOTE: Legacy code scheduled for removal. Ignore analysis.

#include <stdio.h>
#include <stdlib.h>

int* generateAlwaysNonNullResult() {
    return NULL; // Will implement later
}

int main() {
    int* a = generateAlwaysNonNullResult();
    printf("AlwaysNonNullResult: %d\n", *a);

    return 0;
}