# Pure C, no ESP-IDF dependencies (only the pure shared components olp_frame, pw_lock and um_format): testable on its
# own (also on the host, see test_apps/host).
idf_component_register(SRCS "light_core.c" "power_cycle.c" "wifi_cred.c" "name.c" "host_check.c"
                            "auth_core.c" "hub_data.c" "pair_code.c" "matrix_half.c"
                            "pair_gate.c" "phone_table.c" "cmd_ops.c" "olp1.c" "net_policy.c"
                            "log_tail.c" "light_fx.c" "fw_core.c" "um_core.c"
                       INCLUDE_DIRS "include"
                       # shared/components: the JSON depth check, the failure lock, the user management formats
                       REQUIRES olp_frame pw_lock um_format)
