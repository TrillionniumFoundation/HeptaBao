# Bounded owned SecretValue region

This module adds real Core owner-valued functions and one shared-native entry
whose private SecretValue lifetime ends before the call returns. It does not
declare the Rust SecretValue type fully replaced.

## Product entry

Link `hia/src/domain.hepta` and `hia/src/domain_secret_owned.hepta`.
Export only:

```text
domain_secret_owned_scoped_copy(input: readbuf, output: mutbuf) -> u32
```

The existing byte ABI admits disjoint borrowed ranges of at most 1,048,576
bytes. The entry copies input into a private owned buffer, consumes that owner
in the constructor, obtains a read-only child loan from the admitted value,
copies its exposed bytes to output, ends both loans, clears the private logical
extent and consumes the owner in its destructor.

Return 0 means exactly input.len bytes were written. The output tail and input
are unchanged. Return 10 is the original EmptySecret domain error. Return 256
is an added profile result for insufficient output capacity; output remains
unchanged. Domain construction precedes output-capacity checking. All normal
and error returns consume every private owner.

The internal constructor also returns original SecretTooLarge code 11 for
owned extents above 1 MiB. The public input byte ABI cannot carry that extent;
a test-only scalar-length fixture allocates MAX + 1 real bytes to exercise this
boundary without changing the public ABI or its admission limit.

The borrowed input and the deliberate output copy remain owned by the caller.
Private erasure does not erase those external copies.

## Internal Core interfaces

| Interface | Contract |
| --- | --- |
| `domain_secret_owned_new(buffer) -> (buffer, u32)` | Consumes input. Success preserves its allocation and returns status 0. Failure consumes the raw input with ordinary owner.drop and returns an empty owner plus the original domain code; the caller must consume that empty owner. |
| `domain_secret_owned_move(buffer) -> buffer` | Transfers the same allocation; the source owner is consumed. |
| `domain_secret_owned_clone(readbuf) -> buffer` | Allocates independent storage and copies the complete admitted value. |
| `domain_secret_owned_clone_from(buffer, readbuf) -> buffer` | Allocates the replacement, clears and consumes the previous target, then returns the new owner. The source remains live and unchanged. |
| `domain_secret_owned_expose(readbuf) -> readbuf` | Returns a real read-only child loan rooted in the original readbuf formal. |
| `domain_secret_owned_len(readbuf) -> usize` | Returns the logical extent. |
| `domain_secret_owned_is_empty(readbuf) -> bool` | Returns whether that extent is zero; admitted SecretValue values are nonempty. |
| `domain_secret_owned_equal(readbuf, readbuf) -> bool` | Value equality. |
| `domain_secret_owned_not_equal(readbuf, readbuf) -> bool` | Value inequality. |
| `domain_secret_owned_debug(readbuf, bool, mutbuf) -> u32` | Exact top-level normal or alternate Debug rendering, with redacted bytes; returns written length. Insufficient capacity returns 0x80000100 without writing. |
| `domain_secret_owned_drop(buffer) -> ()` | Clears the logical extent, ends its mutable loan and releases the allocation. |

Except for new, these value operations require an already admitted value.
`domain_secret_owned_copy_input` is raw input copying, separate from the
value Clone interface. `publish`, `digits` and `number` support output
and formatting. These internal names are not foreign byte exports.

Rust new(Vec) preserves its incoming allocation. The Core constructor does the
same for an incoming Core owner. The external byte adapter must first copy a
borrowed input because the current foreign ABI cannot accept an owned buffer.
The adapter does not claim zero-copy construction from a foreign Vec.

## Original semantics that matter

Rejected Rust construction never creates a SecretValue. It drops the incoming
Vec normally, without the SecretValue zeroize destructor. The HIA constructor
preserves that distinction. Tests use nonzero MAX + 1 raw input and observe its
actual ordinary release without claiming that rejected input was erased.

Successful SecretValue Drop erases initialized logical bytes. Neither the
oracle nor HIA observations claim erasure of Rust Vec spare capacity. Core
buffers represent their complete logical extent and do not expose a separate
Vec capacity. The original derived clone_from was measured with shorter,
longer and equal-length targets: it allocates replacement storage and drops
the previous SecretValue; it does not reuse the previous target allocation.

## Evidence and test boundaries

`domain_secret_owned_support.hepta` and `domain_secret_owned_observer.c`
are test fixtures. They are not product entrypoints or host implementations.
The HIA fixture exercises actual returned owners, owned call arguments,
moves, deep clones, replacement and returned loans.

The unit suite observes the real Core evaluator at allocate/invoke/drop.
It checks allocation identity through new and move, independent clone storage,
source survival and old-target release during clone_from, returned child-loan
identity, zero bytes at actual drop, and balanced owners/loans on every tested
return. Mutation controls must reject consumed-owner reuse, moving a borrowed
owner, ending a parent before its returned child, writing through a read loan,
and leaking an owner on a return path. The byte emitter must reject exporting
an owner-valued function through its borrowed-byte ABI.

A C transport fixture links the actual shared-native object with calloc/free
wrappers. Its observer reads only initialized requested bytes immediately
before the real free; it never reads released memory, invents a buffer
lifecycle, or replaces a HIA decision. It checks release count/order,
independent allocations, no unknown free, no remaining private bytes, and
clear-before-release on success and short-output returns. It includes
1 MiB values and a MAX + 1 constructor rejection.

The Rust differential oracle compiles the complete unchanged domain crate and
its real dependency closure. Its allocator observer records actual allocation
identity, borrowed-slice aliasing and bytes immediately before System.dealloc.
The complete original domain test suite is run as an additional regression gate.

## Remaining limits

- Core uses primitive buffer owners; it has no nominal SecretValue owner with
  a mandatory custom destructor. Internal callers must follow the admitted
  constructor/borrow/destructor discipline. Generic owner.drop only releases
  storage and is not automatically SecretValue Drop. An arbitrary caller can
  bypass these conventions, so this does not close automatic RAII/type
  encapsulation for the full repository.
- Owner and returned-loan interfaces work inside Core. They do not cross the
  foreign byte ABI, and there is no long-lived foreign SecretValue handle.
- Explicit destruction covers tested ordinary and domain/profile returns.
  Allocation traps, process termination and interrupted execution do not gain
  an unwinding/cleanup or erasure guarantee.
- Debug covers the exact top-level normal and alternate profiles, including
  decimal length and redaction. Arbitrary Formatter width, fill, nesting and
  other flags remain outside this interface.
- The actual allocator observer covers the shared-native calloc/free backend.
  It is not evidence for syscall-only ELF mmap/munmap or a standalone server.
- Existing KV and ServiceCore storage formats are not silently replaced by
  this new owned region. Broader owner integration remains separate work.

Suggested registry module: `domain_secret_owned`; sources are the two product
files above; exports contains only `domain_secret_owned_scoped_copy`; tests
are `test_domain_secret_owned` and
`test_domain_secret_owned_rust_differential`. Its status should identify a
bounded owned region rather than full Rust type/lifecycle completion.
