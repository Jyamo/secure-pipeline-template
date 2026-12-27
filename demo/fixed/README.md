# demo/fixed: the same app, every finding fixed

Compare with [`demo/vulnerable/`](../vulnerable/README.md). CI runs the **real gate** on this
folder, and it must pass.

| Finding in `vulnerable` | Fix here |
|---|---|
| SQL injection (f-string in a query) | Parameterized query; `test_app.py` proves a `' OR '1'='1` payload returns nothing |
| Hardcoded payment key | Read from the environment; nothing in the repo or image |
| `requests` 2.19.1 (CVE-2018-18074 and others) | `requests==2.34.2` |
| Container runs as root | `USER 10001`, plus a `HEALTHCHECK` |
| SSH open to `0.0.0.0/0` | `admin_cidr` variable, and Terraform rejects `0.0.0.0/0` |
| (new) base image drift | Base image pinned by digest, plus a patch layer for OS fixes released after that digest was built |

## Run the tests

```bash
pip install --require-hashes -r requirements.txt && python3 -m unittest -v
```

## Honest note on the patch layer

When I first scanned the pinned base image, Trivy found HIGH findings in `openssl` and `libzstd`
that already had Debian fixes. A digest pin freezes the image, bugs included, so the Dockerfile
upgrades packages on top. That layer trades some reproducibility for being patched. When the
upstream image is rebuilt, delete the layer.
