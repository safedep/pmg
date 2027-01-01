# Trusting PMG

PMG exists to protect developers from malicious open source packages. This effectively means:

1. Open source packages are not *implicitly* trusted
2. PMG needs to be trusted to block malicious packages

The assertion in [2] cannot be *implicit*. If so, it breaks the entire security and trust model.

## Security Goals

- Adopt software supply chain security best practices so that PMG users can *verify* and only then trust PMG
- PMG is open source, built in public and reviewed by the community for verifiable source of truth
- Publish GitHub provenance for checksum-listed release archives and MSI assets
- Publish npm provenance for the launcher and platform packages
- Publish GitHub provenance for the container image of each stable release
- Develop multiple security layers to reduce dependence on any one control

GitHub and npm attestations describe build provenance.
They do not replace OS code signing.
The current release pipeline has no Apple Developer ID, notarization, or Authenticode signing step.
The Homebrew cask removes quarantine on macOS.

## Verified Installation

Zero-friction installation options are available in [README](../README.md). However, for more control, you can install PMG manually
after verifying the integrity of the PMG binary. Verified installations allow you to:

- Verify the integrity of the PMG binary and identify the exact source code that was used to build the binary
- Manually review the source code for trust
- Build your own binary from source or download a pre-built archive with verified source provenance

Installation channels have different verification properties.

| Channel | Verification behavior |
| --- | --- |
| Manual GitHub archive or MSI | The release workflow publishes build provenance. Verify the downloaded asset before extraction or installation. |
| `install.sh` or GitHub Action | The installer checks the archive checksum from the same release over TLS. It does not perform GitHub provenance verification. |
| npm | The publish workflow requests provenance. Use `npm audit signatures` explicitly to verify installed local dependencies. |
| Homebrew, mise, Chocolatey, or winget | Follow that channel's verification rules. A channel install is not evidence that the GitHub provenance command below ran. |
| GHCR image | The release workflow publishes build provenance for the image digest. Verify the tag, then pin the verified digest. |
| Source build | Review the source and build settings. Provenance verification does not establish byte-for-byte reproducibility. |

Buildx also adds minimal registry provenance to the image.
See [Docker build attestations](https://docs.docker.com/build/metadata/attestations/) for that format.

For a local source build, disable cgo as the release build does.
The example uses a POSIX shell.

```sh
CGO_ENABLED=0 go build -o ./bin/pmg ./main.go
```

### GitHub Release

`gh release verify` verifies a GitHub release attestation and prints asset digests.
It does not download or install the assets.
This release attestation is distinct from build provenance.

Set `RELEASE_TAG` to the release that you verify.
This example selects the latest release.
To verify an edge release, set `RELEASE_TAG` to its edge tag.
PMG does not publish edge tags to npm or as container image tags.

```sh
RELEASE_TAG=$(gh release view -R safedep/pmg --json tagName --jq .tagName)
gh release verify "$RELEASE_TAG" -R safedep/pmg
```

Download only the asset for your platform.
This example uses Linux x86-64.

```sh
gh release download "$RELEASE_TAG" -R safedep/pmg \
  -p pmg_Linux_x86_64.tar.gz --dir "./pmg-$RELEASE_TAG"
gh attestation verify "./pmg-$RELEASE_TAG/pmg_Linux_x86_64.tar.gz" \
  -R safedep/pmg --signer-workflow safedep/pmg/.github/workflows/goreleaser.yml \
  --source-ref "refs/tags/$RELEASE_TAG" --format json > "./pmg-$RELEASE_TAG/attestation.json"
```

Review the verified attestation's source commit and signer workflow.
Check out that exact commit before you review or rebuild the source.
The next step needs `jq`.

```sh
SOURCE_COMMIT=$(jq -r '.[0].verificationResult.signature.certificate.sourceRepositoryDigest' \
  "./pmg-$RELEASE_TAG/attestation.json")
gh repo clone safedep/pmg
git -C pmg checkout "$SOURCE_COMMIT"
```

A tag checkout alone does not bind the reviewed tree to the attestation.
You can add `--source-digest <reviewed-commit>` to require that commit during verification.
See the [GitHub CLI options](https://cli.github.com/manual/gh_attestation_verify).
Install only after verification succeeds.
The attested subject is the archive or MSI, not a separate extracted binary.

Other assets are `pmg_Linux_arm64.tar.gz`, the universal `pmg_Darwin_all.tar.gz`, `pmg_Windows_x86_64.zip`, and `pmg_Windows_x86_64.msi`.
Use the actual downloaded path for each verification command.

### Container Image

The release workflow pushes `ghcr.io/safedep/pmg` for each stable release.
No other workflow pushes the image.
`latest` points to the highest stable release.
A tag in the registry can move to a different image.
So verify the tag and then use the digest that the verification checked.
Images up to `v0.39.0` have no GitHub attestation.

```sh
RELEASE_TAG=$(gh release view -R safedep/pmg --json tagName --jq .tagName)
gh attestation verify "oci://ghcr.io/safedep/pmg:$RELEASE_TAG" \
  -R safedep/pmg --signer-workflow safedep/pmg/.github/workflows/goreleaser.yml \
  --source-ref "refs/tags/$RELEASE_TAG" --format json > "pmg-image-$RELEASE_TAG.json" &&
  jq -r '.[0].verificationResult.statement.subject[0].digest.sha256' "pmg-image-$RELEASE_TAG.json"
```

The `jq` command runs only when the verification passes.

Pin that digest, for example `FROM ghcr.io/safedep/pmg@sha256:<digest>`.

### npm Release

`@safedep/pmg` is a launcher.
An optional platform package contains the executable.
Check both package layers.
Run the real `npm` for each command in this section.
Do not run it through the PMG alias or shim. For example, call `npm` by its full path.
Dependency cooldown can hide a new release.
Set `VERSION` to the release you installed.
Without a version, `npm view` reads the `latest` dist-tag.

```sh
VERSION=0.34.0
npm view "@safedep/pmg@$VERSION" dist.attestations _npmUser
npm view "@safedep/pmg-linux-x64@$VERSION" dist.attestations _npmUser
```

Other suffixes are `linux-arm64`, `darwin-x64`, `darwin-arm64`, and `win32-x64`.
These commands inspect registry metadata without verifying it cryptographically.
The provenance predicate type should identify `https://slsa.dev/provenance/v1`.
The publisher metadata can identify `GitHub Actions`.

For a cryptographic check, use an empty scratch project and review the result for the launcher and installed platform dependency.

```sh
pmg_verify_dir=$(mktemp -d)
cd "$pmg_verify_dir"
npm init -y
npm install --ignore-scripts "@safedep/pmg@$VERSION"
npm audit signatures
```

[`npm audit signatures`](https://docs.npmjs.com/cli/v11/commands/npm-audit/#audit-signatures) checks registry signatures and published provenance.
It does not support global installs.

Navigate to the [npm package](https://www.npmjs.com/package/@safedep/pmg) to inspect its published provenance.

## Security Model

PMG aims to provide a multi-layered security model to avoid single point of trust or failure. PMG's security
model consists of the following layers:

1. Threat intelligence provides malware verdicts.
2. Dependency cooldown applies a default 2-day age window. CEL policy guardrails are planned.
3. The experimental sandbox provides opt-in containment on macOS and Linux. It is disabled by default. See [sandboxing](sandbox.md) for its enforcement scope and platform limits.

PMG currently uses SafeDep as its threat intelligence source.
When the analyzer fails, default mode allows the artifact through the malware check and reports it.
Paranoid mode blocks suspicious verdicts.
It also blocks most registry reads that PMG cannot identify.
It also blocks an artifact with HTTP 503 when the analyzer fails.
Other controls can still reject the request.
See [How PMG identifies a package](proxy-mode.md#how-pmg-identifies-a-package) and
[When the malware analysis fails](proxy-mode.md#when-the-malware-analysis-fails).

Use [SECURITY.md](../SECURITY.md) to report a vulnerability.

## Certificate Authority

PMG uses a MITM CA to inspect HTTPS package downloads. See [Certificate Authority](cert.md)
for how it works and how to persist and OS-trust the CA.
Go on macOS and Windows requires it.
The enforcing Linux proxy also requires a root-owned system CA.
