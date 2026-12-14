# JSON CLI qualification checkout-location repair

Candidate `efc9d5a9b10bfd0fc5ee0ee63e44c7f23c0aea32`, tree
`9867cf9a4b4f80c4ddb4bbb227342d7c4bf8ea9f`, completed all 578 tests with one
error. It was not published to main. The complete failed qualification and the
failing module's report/log are retained unchanged here.

The negative admission test cleared all environment variables and then called
`load_toolchain()` while constructing its explicit argument. In the relocated
clean checkout under `/tmp`, the default sibling path became
`/tmp/toolchain/Hepta`. The test raised a missing-toolchain error before it could
exercise the intended missing-compiler-admission refusal. The previous checkout
location had concealed this environment dependency.

The repair captures the selected, verified toolchain before clearing the
environment. It still removes every compiler/cold-report admission variable,
expects the same explicit-compiler error, verifies that compilation was never
called and requires that no output destination was published. The existing
destination test still verifies all bytes unchanged. No runtime code, parser
behavior, capacity, deadline or admission requirement was relaxed.

The failed result remains a failure. A later exact candidate must receive its
own full qualification before publication; this explanation is not a passing
replacement receipt.
