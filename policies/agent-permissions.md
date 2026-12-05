# Agent permission matrix

| Role | Read target | Write scratch | Write shared files | Change target | Approve/merge |
|---|---:|---:|---:|---:|---:|
| Parent | Yes | Yes | Yes | No by default | No |
| Scanner | Assigned read-only | Own only | No | No | No |
| Auditor | Assigned read-only | Own only | No | No | No |
| Infrastructure | Assigned read-only | Own only | No | No | No |
| Remediator | Assigned snapshot | Own only | No | Patch branch only after approval | No |
| Validator | Assigned read-only | Own only | No | No | No |
| Guardian | Approved telemetry only | Own only | No | No | No |

If platform cannot enforce this matrix, do not emulate it with prompt wording alone. Reduce to sequential tasks with one trusted parent and no target writes.
