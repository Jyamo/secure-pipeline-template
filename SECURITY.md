# Security policy

This is a **reference implementation** for learning and demonstration, not a supported product.

## Intentionally vulnerable code

Code under `demo/vulnerable/` is **deliberately insecure**. It exists so the scanners have
something real to catch. Please don't report it. Any secrets in it are published example
values (such as AWS's documented `AKIAIOSFODNN7EXAMPLE`), not real credentials.

## Reporting a real problem

If you find a flaw in the pipeline itself (a workflow that leaks a token, a bypassable gate,
an unpinned action), please
[report it privately](https://github.com/Jyamo/secure-pipeline-template/security/advisories/new)
(**Security tab → Report a vulnerability**). Please don't open a public issue for it.

This is a personal project maintained on a best-effort basis. I aim to acknowledge a report
within 7 days.
