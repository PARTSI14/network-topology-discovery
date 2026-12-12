# Loaded by process_pcaps.sh on top of Zeek's default scripts.

# JSON output (both Splunk TA and Elastic integration expect it)
redef LogAscii::use_json = T;

# Keep the default epoch "ts" field: the Splunk TA and the Elastic Zeek pipelines both parse it.

# Internal address space of the CIC-IDS2017 victim network.
# Fills conn.log local_orig / local_resp, used later by the is_internal logic.
redef Site::local_nets += { 192.168.10.0/24, 172.16.0.0/16 };
