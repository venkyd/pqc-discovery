# directory-client

Binds to the lab directory over LDAPS and trusts only the server certificate
pinned in `trust/directory.pem`. The lab's `up.sh` exports that certificate
from the running directory container; it is public and git-ignored.
