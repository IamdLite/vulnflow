# Lab targets

**Intentionally vulnerable code. For local testing of VulnFlow only. Never deploy or install system-wide.**

`tinyarchive` is a tiny archive/config helper library written by the VulnFlow team as a
controlled target with three seeded weaknesses:

| Version | CWE-22 path traversal (zip slip) | CWE-78 OS command injection | CWE-502 unsafe deserialisation |
|---------|----------------------------------|-----------------------------|--------------------------------|
| v1.0    | vulnerable (`extract_all`)       | vulnerable (`checksum`)     | vulnerable (`load_manifest`)   |
| v1.1    | fixed                            | fixed                       | fixed                          |

v1.1 is used to show that a verified proof of concept stops reproducing after the fix (regression check).
