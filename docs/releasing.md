# Releasing

Releases are built by [GoReleaser](https://goreleaser.com) from [.goreleaser.yaml](../.goreleaser.yaml), run by [.github/workflows/release.yml](../.github/workflows/release.yml) when a `v*` tag is pushed.

## What a release produces

- `causewalk_<version>_<os>_<arch>.tar.gz` for linux and darwin, amd64 and arm64 (static, `CGO_ENABLED=0`, `-trimpath`, timestamps from the commit), each with `LICENSE` and `README.md`.
- `checksums.txt` (SHA-256).
- A GitHub Release with a changelog grouped by conventional-commit type (`feat`, `rule`, `fix`; `docs`, `test`, `ci`, `chore` are left out).
- A cask in `causewalk/homebrew-tap` (`brew install causewalk/tap/causewalk`). Prereleases (`v0.3.0-rc.1`) skip the tap.

`causewalk version` shows the tag, short commit and commit date. Builds via `go install …@vX.Y.Z` carry no ldflags; the version then comes from the module and VCS data Go embeds.

## One-time setup

1. Create the `causewalk/causewalk` and `causewalk/homebrew-tap` repositories (the tap needs a `main` branch, e.g. a README commit; GoReleaser writes `Casks/causewalk.rb`).
2. Create a fine-grained token with **Contents: read and write** on `causewalk/homebrew-tap` only, and store it as the `HOMEBREW_TAP_GITHUB_TOKEN` secret of `causewalk/causewalk`. The workflow's own `GITHUB_TOKEN` creates the release.

## Cutting a release

1. `main` is green in CI and `make check` passes locally.
2. Dry run: `goreleaser release --snapshot --clean --skip=publish`, then inspect `dist/`.
3. Tag and push: `git tag -a v0.3.0 -m "v0.3.0" && git push origin v0.3.0`. The workflow releases exactly the pushed tag (`GORELEASER_CURRENT_TAG`), so a final tag may share a commit with its release candidate; the workflow file is read from the tagged commit.
4. Check the release page and `brew install causewalk/tap/causewalk` on a clean machine.

## macOS signing

Binaries are not signed or notarized yet. The cask runs `xattr -dr com.apple.quarantine` on its own binary after install, the approach GoReleaser documents for unsigned binaries; users who download the archive directly must do the same or allow it in System Settings. Signing and notarization (Apple Developer ID) would remove the hook.
