# Linux VM regression fixtures

Use `scripts/build-product.sh` to build this checkout. `test-http-fork.py` and
`linux-fork-init.c` exercise real guest execution, RAM CoW, transport recovery
and independent destruction. Pass the exact product binary to the test.

The earlier standalone KVM and direct VMM prototypes are retained in Git history.
They are not production build inputs. See `docs/product-build.md` for scope.
