# Network egress policy

Target-controlled workloads default to zero external egress. No cloud metadata, internal service, registry, public target or control-plane access. A narrowly scoped local loopback channel may be used for disposable fixtures only. Any exception requires documented risk review, explicit authorization, destination allowlist, DNS/IP controls, logging and time limit. If egress cannot be denied technically, do not execute the workload.
