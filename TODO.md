# TODO

Open work for `instacks/useraccess`. Conventions and architecture live in **CLAUDE.md**; this file tracks only
what is still outstanding. Everything on the former production-readiness checklist that was marked done has
been dropped — git history is the record.

## Data integrity

- [ ] **Backup / restore story for the flat-file store.** No documented or scripted path today; a deployment
  has to roll its own. (Was deferred from the production-readiness pass.)
- [ ] **`Lock::exclusive()` serializes writers but does not scale.** Fine for the flat-file store; a
  high-concurrency deployment should move to a transactional backend. Documented, not solved.

## SCIM completeness

- [ ] **Bulk, sort and richer filtering.** Still unsupported and advertised as such in
  `ServiceProviderConfig`; filtering handles a single `attribute eq "value"` expression only. Filtering on
  custom attributes is also unsupported.

## Passkeys

- [ ] **Conditional mediation (passkey autofill) is not wired up.** The library side works as is (username-less
  request options); the demo would need `mediation: "conditional"` and `autocomplete="username webauthn"`.
- [ ] **Attestation is accepted, not evaluated.** Registration asks for `none`, accepts every format that needs no
  metadata service, and stores the trust path. Restricting authenticator models would need webauthn-lib's
  metadata-statement support (FIDO MDS) plus a policy.

## Tooling

- [ ] **No JS linter.** There is no ESLint or Prettier config, so nothing checks `demo/ui/js/`. Both JS files
  lack a final newline as a result. Adding one means a dev dependency and a CI job; decide whether demo-only
  JS earns that.
- [ ] **phpcs does not cover `demo/`** (nor does PHPStan). `php -l` is the only gate there. Related open call:
  whether `demo/` should be held to the same standard minus the hardcoded seed password.
- [ ] **4-space indentation is not enforced**, only the absence of tabs. `Generic.WhiteSpace.ScopeIndent`
  would cover it but has not been verified clean against the tree.

## Cleanups (low priority, no behavior change)

- [ ] **`demo/ui/js/useraccess.js` predates the JS standards** and breaks all of them: 17 fields assigned
  function expressions instead of methods, 22 `.then()` chains, 8 `var`s (four of them the `var data = {...}`
  / `var data = JSON.stringify(data)` shape that silently retypes the binding), 12 loose `==`, four
  `? true : false`, and repeated `getElementById` where a cached field exists. A rewrite, not a patch.
  `color-modes.js` is vendored from the Bootstrap docs — leave it alone.
- [ ] **Some `use` statements still carry a leading `\`** in older files of `tests/` and in `demo/api/index.php`.
  `phpcbf`-fixable, but it reformats `tests/` wholesale, so it stays review-time guidance rather than a sniff for now.
