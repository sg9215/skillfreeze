# Contributing

Small, reviewable, tested changes.

Rules of the project (the test suite enforces the important ones):

1. **Zero dependencies.** Python 3.10+ standard library only. If a change
   needs an import outside the stdlib, it belongs in a different project.
2. **Fail closed.** Any state the tool cannot verify completely must end in
   a finding the user sees and a non-zero exit, never a silent pass.
3. **Read-only `check`.** The check path writes nothing (except the
   explicitly requested `--report DIR`).
4. **Untrusted stays untrusted.** Everything read from the audited library
   and every manifest field is untrusted input: validate, scrub, wrap - do
   not echo, follow, or execute.
5. **Stable finding codes.** SKFRZ-xxx codes are a public API; changing a
   code's meaning requires a major version bump and a CHANGELOG entry.
6. **Every bug fix ships with a regression test** that fails without the
   fix.

Workflow: fork, branch, tests green (`python3 -m unittest discover -s tests`),
then open a pull request describing the change and the evidence.

House style: single quotes, module-level constants in CAPS, findings built
via `finding()`, and no function longer than a screen.
