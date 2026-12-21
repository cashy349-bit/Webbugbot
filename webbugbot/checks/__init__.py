"""Check modules register themselves on import."""
from . import (  # noqa: F401
    injection, access_auth, client_side, transport, files_logic,
    disclosure_infra, api_deser, dos_auto_privacy, config_supply, meta,
    graphql_jwt,
)
