#!/bin/sh
set -eu

if [ "$(uname -s)" != Linux ] || [ "$(uname -m)" != x86_64 ]; then
    echo 'Build the Linux x64 package on Linux x64.' >&2
    exit 1
fi

repository=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
version=$(sed -n 's/^[[:space:]]*<Version>\([0-9.]*\)<\/Version>.*/\1/p' "$repository/Directory.Build.props")
test -n "$version"
output="$repository/artifacts/SaruKey_${version}_linux-x64.tar.gz"
mkdir -p "$repository/artifacts"
if [ -e "$output" ]; then
    echo "Package already exists: $output" >&2
    exit 1
fi

staging=$(mktemp -d "$repository/artifacts/linux-package.XXXXXX")
distribution="$staging/SaruKey-linux-x64"
mkdir -p "$distribution"
"${SARUKEY_DOTNET:-dotnet}" publish "$repository/src/SaruKey.Linux/SaruKey.Linux.csproj" -c Release -r linux-x64 \
    --self-contained true --artifacts-path "$staging/build" --packages "$staging/packages" -o "$distribution/app"
runtime_pack="$staging/packages/microsoft.netcore.app.runtime.linux-x64"
for pattern in LICENSE.TXT THIRD-PARTY-NOTICES.TXT; do
    notice=$(find "$runtime_pack" -iname "$pattern" -print -quit)
    test -n "$notice"
    cp "$notice" "$distribution/$pattern"
done
cp "$repository/installer/linux/"* "$distribution/"
cp "$repository/docs/linux.md" "$distribution/README.md"
tar --mode='go-w' -czf "$staging/package.tar.gz" -C "$staging" SaruKey-linux-x64
mv -n "$staging/package.tar.gz" "$output"
test ! -e "$staging/package.tar.gz"
printf '%s\n' "$output"
