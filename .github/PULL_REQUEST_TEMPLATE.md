## Summary

<!-- What does this PR change and why? Link any related issue, e.g. "Closes #123". -->


## Type of change

<!-- Check all that apply. -->

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New test module (`modules/<name>.py`)
- [ ] Enhancement to an existing module
- [ ] Core engine (parser, registry, concurrency, reporter)
- [ ] Nuclei / fuzzing / discover integration
- [ ] Web dashboard (`web/`)
- [ ] CLI / launchers / install (`run.sh`, `netrik`, `install.sh`)
- [ ] Documentation only
- [ ] Other (describe below)


## Description of changes

<!-- Details of the implementation. For a new module, list the target port(s), protocol, and the checks it performs. -->


## Checklist

- [ ] **Detection/validation-only & non-destructive**: this change performs only safe, read-only checks (safe NSE scripts / read-only protocol queries). It adds **no** exploit payloads, DoS, `snmpset`/`CONFIG SET`/`DROP`/`INSERT`, container create/exec, printer print jobs, ICS writes, or LLMNR/NBT-NS/mDNS poisoning. Any credential testing stays opt-in (`--creds`).
- [ ] Python compiles cleanly: `python3 -m py_compile` passes on changed `.py` files.
- [ ] Shell scripts pass a syntax check: `bash -n` passes on changed `.sh` files (and on `run.sh` / `netrik` if touched).
- [ ] Tested end-to-end: `./run.sh -i examples/sample.gnmap --dry-run` runs without errors.
- [ ] For a new module: it subclasses `BaseModule` (or `NetworkModule`), sets the required class attributes (`name`, `ports`, `proto`), implements `run(self, service)`, returns `Finding` objects via `self.finding(...)`, and is auto-discovered (verified with `--list-modules`).
- [ ] Findings include the required fields where applicable: CWE, CVSS v3.1 (score + vector), steps to reproduce, impact, remediation, and `status` (Confirmed/Suspected).
- [ ] Documentation updated (README.md / CONTRIBUTING.md / config comments) where behavior or flags changed.
- [ ] No secrets, real client IPs/hostnames, credentials, or engagement data are committed.


## Additional notes

<!-- Anything reviewers should know: trade-offs, follow-ups, screenshots of the dashboard, etc. -->
