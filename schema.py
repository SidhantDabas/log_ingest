RUN_COLUMNS = (
    "run_id",
    "category",
    "product_serial",
    "station_id",
    "channel",
    "part_number",
    "module_type",
    "database_name",
    "started_at",
    "overall_status",
    "status_source",
    "source_file",
    "source_encoding",
    "parse_status",
)
STEP_COLUMNS = (
    "run_id",
    "step_index",
    "test_name_raw",
    "test_name_normalized",
    "step_status",
    "failure_reason_raw",
    "failure_reason_normalized",
    "duration_sec",
    "source_file",
)
STEP_EVIDENCE_COLUMNS = (
    "run_id",
    "step_index",
    "test_name",
    "log_evidence",
)
MEASUREMENT_COLUMNS = (
    "run_id",
    "step_index",
    "measurement_name",
    "measurement_name_raw",
    "value",
    "unit",
    "lower_limit",
    "upper_limit",
    "measurement_status",
    "source_file",
)
TEST_RESULT_COLUMNS = (
    "run_id",
    "step_index",
    "test_name",
    "subtest_name",
    "minimum",
    "maximum",
    "value",
    "unit",
    "result",
    "log_evidence",
)
ERROR_COLUMNS = ("source_file", "error")
