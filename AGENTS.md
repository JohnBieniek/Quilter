# Working on Quilter

- Never pad numbered labels with a leading zero.
- Read `security/STATUS.md` and `security/REMOTE-DEVELOPMENT.md` before changing or running this project.
- The user prohibits application builds, dependency installation and server execution on their PC. Development execution is authorized only in the private GitHub Codespace for `JohnBieniek/safety-work`.
- Keep application installation and execution inside the reviewed containers. Do not run project npm, pnpm, pip, uv, Flask, Vite or application tests directly on the Codespace host. Codex and the editor are remote development tools; they are separate from the application runtime.
- Use `security/remote_dev.py` from the exact remote checkout. Preserve its explicit Compose files, empty environment, sanitized configuration and non-root, read-only, internal-network controls. Never bypass a failed technical review or set an approval value by itself as a workaround.
- Stop the running services before editing executable application source, dependencies, runtime configuration or build recipes: Flask reload and Vite HMR execute changes immediately.
- Review changes and update only the corresponding reviewed-input hashes, commit, and pass the gate before starting again. Do not refresh historical evidence or advisory timestamps to make a failing check pass.
- Keep port access private and loopback-only. Never mount the Codespace home directory, Docker socket, GitHub tokens, Codex credentials or host configuration into the app. Use harmless sample data for checks.
- Distinguish static review, successful build, installed-artifact verification and behavioral tests. Report the exact scope and limitations; never claim absolute safety or silently dismiss a runtime failure.
