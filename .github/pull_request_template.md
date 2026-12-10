## Summary

<!-- What changed and why? -->

## Branch checklist

- [ ] Base branch is **`main`**
- [ ] Head branch is **`dev`** (or a topic branch already merged into `dev`)
- [ ] I did not commit directly to `main`

## Validation

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo test --workspace`
- [ ] `pnpm --dir web build`
- [ ] `pnpm --dir web i18n:check`

## Impact

<!-- Deployment steps, config or protocol changes, breaking changes, follow-ups. -->
