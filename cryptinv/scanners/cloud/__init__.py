"""Cloud key-management inventory (AWS, Azure, Google Cloud).

Each provider module imports its SDK lazily, so cryptinv works without them.
Install with:  pip install 'cryptinv[aws]'  /  '[azure]'  /  '[gcp]'  /  '[cloud]'
All calls are read-only (list/describe/get metadata); no key material is read.
"""
