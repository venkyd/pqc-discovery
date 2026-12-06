# Third-party notices

This repository is MIT licensed (see `LICENSE`). It includes one file from
another project, under that project's own licence:

| File | From | Licence |
| --- | --- | --- |
| `lab/k8s/vendor/cert-manager.crds.yaml` | cert-manager, Copyright The cert-manager Authors | Apache License 2.0 (the notice is at the top of the file) |

The lab also pulls container images at run time (see `lab/docker-compose.yml`
and `lab/k8s/manifests.yaml`). They are not part of this repository and carry
their own licences. Python dependencies are listed in `pyproject.toml`; Semgrep
is used as a separate program and is not redistributed here.
