# Interrupted candidate qualification and recovery

Candidate `463fd72aacdc1f86fdf32a2ff52de4b7929f4369` was uploaded before its
first full qualification. The observed progress included a `test_cli.py`
worker error with zero completed tests. Before the worker log could be read,
the execution transport disconnected. After recovery, the task's tmpfs
directory was absent. The raw worker log and terminal report were not
recovered, so the worker failure's cause remains unknown. This attempt is not
counted as a pass and did not update remote main.

Workspace source files survived. Git objects previously relocated to tmpfs
were recovered from that exact remote candidate. Its tree remains
`35a765aa2318e34de12da32ff125ef693a9a74be`, equal to the tree checked before
the interruption. Recovery changes local repository custody, not candidate
source bytes or validation rules. The new complete qualification is recorded
separately and must pass before this candidate can update main.

Some completed per-module log archives and the 47,810,452-byte initial cold
failure archive had also been relocated to tmpfs and were lost. Their already
committed summary/failure evidence remains in GitHub; the unavailable archive
bytes are not represented as preserved or reconstructed. New unique source
and evidence outputs remain in the workspace. Temporary builds are
reproducible and are kept separately from those outputs.

The first complete run after recovery also failed: 437 completed tests and 18
worker/report errors, with no test assertion failures. Three retained worker
logs explicitly show `OSError: [Errno 28] No space left on device` while writing
qualification JSON after their tests completed. The other affected workers
produced missing or incomplete reports during this interval; their empty logs
do not independently prove a specific cause. The full failed aggregate and all
18 affected log observations are retained here. Their incomplete counts are
not combined with later runs to manufacture a passing suite.

A subsequent run uses the same candidate and unmodified qualifier, with
runtime outputs on a separate temporary filesystem. Exact completed worker
reports and logs are copied into a workspace file whose 32 MiB is allocated
before testing begins. Each retained frame includes a byte length and SHA256;
all frames are read back and checked. This changes output custody only. A
complete successful aggregate, exact source bindings and build admission are
still required independently.
