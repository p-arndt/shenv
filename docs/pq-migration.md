# Post-quantum migration (planned)

Status: **planned, not started** (noted 2026-12-04). shenv already ships age
v1.4.0, but every key it creates and every file it seals is still plain X25519.
This page records why we want to move to age's hybrid post-quantum keys and why
it is a real piece of work, not a dependency bump.

## Why

- `env.shenv` lives in git forever, history included. That is the textbook
  "harvest now, decrypt later" case: whoever copies the ciphertext today can
  decrypt it once a cryptographically relevant quantum computer exists.
- 2026 brought sharply lower resource estimates for breaking 256-bit elliptic
  curves (Google, Oratomic), and industry targets have converged on ~2029.
  See [Filippo Valsorda: CRQC timeline](https://words.filippo.io/crqc-timeline/).
- age v1.4.0 is "post-quantum by default": `age-keygen` makes hybrid keys
  (ML-KEM-768 + X25519), the CLI warns on legacy keys, and future versions will
  refuse to encrypt to them. See [age pq-warning](https://age-encryption.org/pq-warning).
- The Go library only marks `GenerateX25519Identity` / `ParseX25519Recipient`
  deprecated; it does not warn at runtime, so shenv won't notice on its own.
- Ed25519 signatures are less urgent: forging needs a quantum computer at the
  time of the attack, it doesn't work retroactively. Moving them too
  (ML-DSA or a hybrid) can come later.

## What makes it expensive

1. **Team-wide flag day.** age won't mix PQ and non-PQ recipients in one file,
   so every member needs a new hybrid key before the first PQ seal. We need a
   migration command and a clear story for members who haven't migrated yet.
2. **Signing key changes.** `crypto.DeriveSigningKey` runs HKDF over
   `id.String()`. A `HybridIdentity` has a different string, so every verify key
   changes. Use a new derivation label (`shenv signing key v2`) and redistribute
   verify keys through the same trust path as today (`docs/security.md`).
3. **Identity and recipients format.** `identity` (key file, encrypted key,
   `whoami`) and `recipients` (`ParseX25519Recipient`, manifest checks) need to
   accept `AGE-SECRET-KEY-PQ-1…` / `age1pq1…`. Hybrid public keys are ~2 KB, so
   `recipients.shenv` becomes much less readable, and every recipient adds
   ~1 KB of header to `env.shenv`.
4. **Old ciphertext stays exposed.** Re-sealing only protects new commits; the
   X25519 blobs remain in git history. A real migration ends with **rotating
   the secrets**, not just re-encrypting them.

## Can't we just purge the old blobs from git history?

Yes, and it's worth doing after the migration, but it does **not** replace
rotating the secrets.

- Rewrite history so old `env.shenv` versions disappear, e.g. with
  [git filter-repo](https://github.com/newren/git-filter-repo):
  `git filter-repo --path env.shenv --invert-paths` (then re-add the current
  PQ-sealed file), and force-push. Every teammate has to re-clone or hard-reset.
- On GitHub that alone is not enough: forks, PR refs (`refs/pull/*`) and cached
  views keep the old commits. GitHub Support has to purge those.
- Above all, purging only helps against attackers who *haven't copied the repo
  yet*. "Harvest now, decrypt later" means anyone who already cloned, forked,
  backed up or mirrored it keeps the X25519 ciphertext forever.

So: purge history to shrink exposure, **rotate secrets** to actually make the
old ciphertext worthless.

## Rough plan

1. Read/accept hybrid identities and recipients alongside X25519 (no behavior
   change yet), plus tests.
2. `shenv` command to generate a hybrid key and print the new public/verify key.
3. Seal refuses to mix; once all recipients are PQ, seal to hybrid only.
4. Warn when sealing to X25519 recipients; later refuse.
5. Update `docs/security.md`, changelog `security` note, README.
6. Tell users to rotate secrets after their team has migrated, and optionally
   purge old `env.shenv` versions from history (see above).
