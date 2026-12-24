#!/usr/bin/env bash
# Release helpers for .github/workflows/release.yml, kept here so they can be
# run and tested locally.
#
#   release-package.sh version                    workspace version of open-brski
#   release-package.sh check-tag <tag>            fail unless <tag> is v<version>
#   release-package.sh package <binary> <version> <target> <outdir>
#   release-package.sh sums <dir>                 write <dir>/SHA256SUMS
#   release-package.sh notes <version> <repo>     release notes on stdout
#
# package needs GNU tar (gtar on macOS) for a reproducible archive; it uses
# SOURCE_DATE_EPOCH as the timestamp of every entry.
set -euo pipefail
# Byte order for globs and tar --sort, whatever the caller's locale.
export LC_ALL=C

root=$(cd "$(dirname "$0")/.." && pwd)

die() { echo "release-package: $*" >&2; exit 1; }

version() {
    # Cargo resolves version.workspace, so no TOML parsing here.
    cargo metadata --no-deps --format-version 1 --manifest-path "$root/Cargo.toml" |
        jq -er '.packages[] | select(.name == "open-brski") | .version'
}

check_tag() {
    local tag=$1 v
    v=$(version)
    [ "$tag" = "v$v" ] || die "tag $tag does not match the workspace version $v"
    echo "tag $tag matches the workspace version"
}

gnu_tar() {
    local t
    for t in gtar tar; do
        if command -v "$t" >/dev/null && grep -q 'GNU tar' <<<"$("$t" --version 2>/dev/null)"; then
            echo "$t"
            return
        fi
    done
    die "GNU tar not found (macOS: brew install gnu-tar)"
}

package() {
    local binary=$1 version=$2 target=$3 outdir=$4 tar name stage
    [ -x "$binary" ] || die "$binary is not an executable"
    [ -n "${SOURCE_DATE_EPOCH:-}" ] || die "SOURCE_DATE_EPOCH is not set"
    tar=$(gnu_tar)
    name="open-brski-$version-$target"
    stage=$(mktemp -d)
    trap 'rm -rf "$stage"' RETURN

    mkdir -p "$stage/$name" "$outdir"
    install -m 0755 "$binary" "$stage/$name/open-brski"
    install -m 0644 "$root/README.md" "$root/LICENSE.md" "$root/Config.toml" "$stage/$name/"

    # Fixed order, owner, timestamps and no gzip name/time: the same inputs
    # give the same archive bytes.
    "$tar" --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
        --format=gnu -C "$stage" -cf - "$name" | gzip -9n > "$outdir/$name.tar.gz"
    echo "$outdir/$name.tar.gz"
}

sums() {
    local dir=$1 files
    cd "$dir"
    shopt -s nullglob
    files=(*.tar.gz *.cdx.json *.intoto.jsonl)
    [ ${#files[@]} -gt 0 ] || die "nothing to checksum in $dir"
    if command -v sha256sum >/dev/null; then
        sha256sum -- "${files[@]}" > SHA256SUMS
    else
        shasum -a 256 -- "${files[@]}" > SHA256SUMS
    fi
    cat SHA256SUMS
}

notes() {
    local v=$1 repo=$2
    cat <<NOTES
## Downloads

- **open-brski-$v-<target>.tar.gz**: the \`open-brski\` binary for Linux (x86_64 and aarch64, glibc) with README.md, LICENSE.md and an example Config.toml
- **open-brski-$v-<target>.cdx.json**: CycloneDX SBOM of the binary's crates for that target
- **open-brski-$v-<target>.intoto.jsonl**: build provenance (Sigstore bundle) of the archive and the SBOM
- **SHA256SUMS**: checksums (\`sha256sum -c SHA256SUMS --ignore-missing\`)

open-brski is a research prototype, not meant for production use.

## Verify a download

That the archive was built by this repository's release workflow from tag v$v:

\`\`\`sh
gh attestation verify open-brski-$v-x86_64-unknown-linux-gnu.tar.gz -R $repo
\`\`\`

Without GitHub's attestation API, with the attached bundle:

\`\`\`sh
gh attestation verify open-brski-$v-x86_64-unknown-linux-gnu.tar.gz -R $repo \\
  --bundle open-brski-$v-x86_64-unknown-linux-gnu.intoto.jsonl
\`\`\`

That the SBOM belongs to the archive:

\`\`\`sh
gh attestation verify open-brski-$v-x86_64-unknown-linux-gnu.tar.gz -R $repo \\
  --predicate-type https://cyclonedx.org/bom
\`\`\`
NOTES
}

cmd=${1:-}
[ -n "$cmd" ] && shift
case "$cmd" in
    version)   [ $# -eq 0 ] || die "usage: version"; version ;;
    check-tag) [ $# -eq 1 ] || die "usage: check-tag <tag>"; check_tag "$@" ;;
    package)   [ $# -eq 4 ] || die "usage: package <binary> <version> <target> <outdir>"; package "$@" ;;
    sums)      [ $# -eq 1 ] || die "usage: sums <dir>"; sums "$@" ;;
    notes)     [ $# -eq 2 ] || die "usage: notes <version> <repo>"; notes "$@" ;;
    *)         die "usage: version | check-tag | package | sums | notes" ;;
esac
