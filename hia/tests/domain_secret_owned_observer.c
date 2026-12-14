/* Transport and allocator observation only; no SecretValue implementation. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern void *__real_calloc(size_t, size_t);
extern void __real_free(void *);
extern uint64_t owned_scope_probe(const void *, uint64_t, void *, uint64_t);
extern uint64_t owned_construct_probe(uint64_t, uint8_t, void *, uint64_t);
extern uint64_t owned_clone_from_probe(const void *, uint64_t, const void *, uint64_t, void *, uint64_t);
extern uint64_t domain_secret_owned_scoped_copy(const void *, uint64_t, void *, uint64_t);
extern uint64_t owned_debug_probe(const void *, uint64_t, uint8_t, void *, uint64_t);
extern uint64_t owned_metadata_probe(const void *, uint64_t, void *, uint64_t);
typedef struct {
    void *pointer;
    size_t logical_length;
    unsigned live, initially_zero, released_zero, release_order;
} Allocation;
static Allocation allocations[64];
static unsigned count, releases, unknown_frees, observing;
static size_t live_bytes, peak_bytes;
static unsigned char input[1048577], secondary[1048576], output[1048577];

static unsigned all_zero(const unsigned char *p, size_t n) {
    unsigned accumulator = 0;
    for (size_t i = 0; i < n; i++) accumulator |= p[i];
    return accumulator == 0;
}

void *__wrap_calloc(size_t n, size_t size) {
    void *result = __real_calloc(n, size);
    if (observing && result != NULL) {
        if (count == 64 || (size && n > SIZE_MAX / size)) abort();
        size_t length = n * size;
        allocations[count++] = (Allocation){result, length, 1,
            all_zero((const unsigned char *)result, length), 0, 0};
        live_bytes += length;
        if (live_bytes > peak_bytes) peak_bytes = live_bytes;
    }
    return result;
}

void __wrap_free(void *pointer) {
    if (observing && pointer != NULL) {
        unsigned found = 0;
        for (unsigned i = 0; i < count; i++) {
            Allocation *a = &allocations[i];
            if (a->pointer == pointer && a->live) {
                /* Read only requested logical bytes, strictly before free. */
                a->released_zero = all_zero((const unsigned char *)pointer, a->logical_length);
                a->release_order = ++releases;
                a->live = 0;
                live_bytes -= a->logical_length;
                found = 1;
                break;
            }
        }
        if (!found) unknown_frees++;
    }
    __real_free(pointer);
}

int main(int argc, char **argv) {
    if (argc != 4 && argc != 5) return 2;
    unsigned mode = (unsigned)strtoul(argv[1], NULL, 10);
    size_t length = (size_t)strtoull(argv[2], NULL, 10);
    unsigned byte = (unsigned)strtoul(argv[3], NULL, 10);
    size_t target_length = argc == 5 ? (size_t)strtoull(argv[4], NULL, 10) : 7;
    if (mode > 7 || length > sizeof(input) || byte > 255 || target_length > sizeof(secondary)) return 2;
    memset(input, byte, length);
    memset(secondary, 0x6d, target_length);
    memset(output, 0xa5, sizeof(output));
    observing = 1;
    uint64_t result;
    size_t short_length = length ? length - 1 : 0;
    switch (mode) {
      case 0: result = owned_scope_probe(input, length, output, length); break;
      case 1: result = owned_construct_probe(length, (uint8_t)byte, output, 16); break;
      case 2: result = owned_clone_from_probe(input, length, secondary, target_length, output, length); break;
      case 3: result = domain_secret_owned_scoped_copy(input, length, output, length); break;
      case 4: result = domain_secret_owned_scoped_copy(input, length, output, short_length); break;
      case 5: result = owned_scope_probe(input, length, output, short_length); break;
      case 6: result = owned_debug_probe(input, length, 0, output, 1); break;
      default: result = owned_metadata_probe(input, length, output, 8); break;
    }
    observing = 0;
    unsigned unchanged = 1;
    for (size_t i = 0; i < sizeof(output); i++) unchanged &= output[i] == 0xa5;
    printf("{\"abi_status\":%u,\"status\":%u,\"copied_input\":%s,\"output_unchanged\":%s,"
           "\"allocation_count\":%u,\"release_count\":%u,\"unknown_frees\":%u,"
           "\"live_bytes\":%zu,\"peak_bytes\":%zu,\"allocations\":[",
           (unsigned)(result >> 32), (unsigned)result,
           memcmp(input, output, length) == 0 ? "true" : "false",
           unchanged ? "true" : "false",
           count, releases, unknown_frees, live_bytes, peak_bytes);
    for (unsigned i = 0; i < count; i++) {
        Allocation *a = &allocations[i];
        printf("%s{\"allocation\":%u,\"logical_len\":%zu,\"initially_zero\":%s,"
               "\"zero_before_release\":%s,\"release_order\":%u,\"live\":%s}",
               i ? "," : "", i + 1, a->logical_length,
               a->initially_zero ? "true" : "false", a->released_zero ? "true" : "false",
               a->release_order, a->live ? "true" : "false");
    }
    puts("]}");
    return 0;
}
