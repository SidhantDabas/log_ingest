"""Parser registry used by the JSON pipeline."""

from log_ingest.core.parsers import bob_cali, coupling

PARSERS = {
    "bob_cali": bob_cali.parse,
    "coupling": coupling.parse,
}
