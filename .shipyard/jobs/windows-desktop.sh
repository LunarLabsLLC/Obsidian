#!/usr/bin/env bash
set -euo pipefail

export CARGO_TERM_COLOR=always CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only RUSTUP_AUTO_INSTALL=0

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) ;;
  *)
    echo "the windows desktop job runs on the Windows runner" >&2
    exit 1
    ;;
esac

vswhere="/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe"
if [ ! -f "$vswhere" ]; then
  echo "vswhere is missing, so the MSVC linker cannot be located" >&2
  exit 1
fi

if ! link_list=$("$vswhere" -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find 'VC\Tools\MSVC\*\bin\Hostx64\x64\link.exe'); then
  echo "vswhere failed while looking for the MSVC linker" >&2
  exit 1
fi
link_list=$(printf '%s\n' "$link_list" | tr -d '\r')
link_exe=${link_list%%$'\n'*}
if [ -z "$link_exe" ]; then
  echo "MSVC link.exe was not found" >&2
  exit 1
fi

link_dir=$(dirname "$(cygpath -u "$link_exe")")
PATH="${link_dir}:${PATH}"
export PATH

linker_banner=$(link 2>&1 || true)
case "$linker_banner" in
  *Microsoft*Linker*) ;;
  *)
    echo "PATH resolves link to $(command -v link || true), not the MSVC linker" >&2
    printf '%s\n' "$linker_banner" >&2
    exit 1
    ;;
esac

command -v rustc >/dev/null
command -v cargo >/dev/null
command -v bun >/dev/null
command -v rustup >/dev/null
channel="$(tr -d '\r' < rust-toolchain.toml | sed -n 's/^channel = "\(.*\)"$/\1/p')"
rustup toolchain install "${channel}-x86_64-pc-windows-msvc" --profile minimal --no-self-update --no-update
rustc --version
cargo --version

. ./.shipyard/versions
bun_version=$(bun --version | tr -d '\r')
if [ "$bun_version" != "$BUN_VERSION" ]; then
  echo "bun ${bun_version} does not match pinned ${BUN_VERSION}" >&2
  exit 1
fi

(
  cd desktop
  bun install --frozen-lockfile
  bun run lint
  bun run typecheck
  bun run test
  bun run build
)

cargo test --locked --manifest-path Cargo.toml -p obsidian-keystore -j 1

(
  cd desktop/src-tauri
  cargo build --locked -j 1
  cargo test --locked -j 1
)
