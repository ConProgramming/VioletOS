# Store versions, provenance and app changes

The Store's application page can browse up to eight recent GitHub releases from the
app's repository. A selectable release needs a compatible asset with its published
GitHub SHA-256 digest. The Store resolves the release's actual Git tag to a full
commit, including annotated tags, and checks the ref again before installing. It
checks asset length and SHA-256 before committing installation. The existing Get
and Update routes continue to support older releases without published digests
and Python source fallback.

Last Store install records the repository, release tag (or source fallback), source
commit when available, artifact length and digest. The receipt is local and belongs
to the Store; if something else installs the same package, the record is still only
the last installation performed by Store. The Store makes a GitHub release and
source association visible. This is integrity and provenance metadata from the
publisher, rather than a proof that a compiled binary was reproducibly built from
its tagged source or independently reviewed.

## Apps that require a fresh install

An optional GitHub release asset called `violet-install.json` can restrict updates
of an app whose installed executable or format is bound to credentials. For example:

```json
{
  "schema": 1,
  "package": "example",
  "update_policy": "fresh-install-only",
  "artifact_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}
```

Publish the descriptor in the same release as the selected ELF or VBDL asset and
replace the example digest with that artifact's actual SHA-256. Both the descriptor
and artifact must have the GitHub-provided published digests. The policy names the
derived package ID, and currently applies to one artifact digest. A mismatching,
missing, or invalid policy referenced by a release fails the installation.

The Store blocks a replacement when the selected policy requires fresh installation.
It also records a package update guard before the install commits and keeps it
until the package has been removed through Store or a new unprotected installation
takes an empty slot. The UI suppresses protected update actions. The existing
consent, VBDL chunk transaction and installation service remain responsible for
installation. Updates made by another installer require the same safeguards there;
this descriptor does not implement executable-bound key migration. Removing an
app through Store removes its app data.

## Reproducible Python changes

A publisher may add an optional GitHub release asset named `violet-change.json`
to the **same repository**. It describes one bounded, unambiguous textual
replacement on the pinned base revision's root-level `main.py`:

```json
{
  "schema": 1,
  "base_commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "base_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "result_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
  "before": "print('Checklist')",
  "after": "print('Checklist Plus')"
}
```

Use the actual git commit and both complete Violet Python payload digests, including
the normal shebang normalization and inherited VMF1 manifest trailer from the
base revision's `manifest.txt`, where present. GitHub supplies the descriptor's
separate SHA-256 and length. The change asset is shown beside regular releases.
Choose it and confirm the specific installation or replacement on the existing
application page.

The Store downloads the exact base source and manifest, checks the base payload
hash, applies one literal replacement (with exactly one match), and checks the
resulting payload hash. It executes no build script and changes no manifest
permissions while replaying. It then passes the resulting verified payload to
the existing installer and permission prompts. The receipt records both the
release's source commit and the change's pinned base commit. A mismatched base,
ambiguous replacement, invalid payload, or wrong result digest fails before an
installer command runs.

This first change format is limited to same-repository, single-file Python
replacements up to 64 KiB of metadata; arbitrary Git patches, multi-file builds,
third-party change discovery and credential migration need further design.
