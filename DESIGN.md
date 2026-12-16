# metoc design notes

These design notes explain why metoc keeps its ocsp report report sorted, small and free of runtime dependencies.

Covers ocsp report for TLS certificates. Out of scope: everything else.

- Reproducible output, ordered findings.
- Offline, no packages beyond the standard library.
- Intermediate certificates must be sent by the server; clients rarely fetch them, so this case is handled explicitly.
