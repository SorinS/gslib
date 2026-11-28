/* crypto/bignum/src/cpu.c: cpu.h's functions as ordinary external ones, for the
   library goose builds for the JIT. A JIT run's symbol table names every C
   function the package's externs do, and cpu.h's are static in each
   program's own C, which is where the JIT's code calls them. This copy
   only gives the table its addresses: native builds inline the header's. A
   separately compiled source does not see the runtime's types, so they are
   spelled here as the runtime spells them. */
#include <stdint.h>

typedef uint64_t gs_u64;
typedef uint32_t gs_u32;
typedef int64_t gs_i64;
typedef struct { uint8_t *data; int64_t len; } sl_u8;

#define GSLC_EXTERNAL 1
#include "cpu.h"
