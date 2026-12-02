#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
product=$(cat "$repo/PRODUCT")
[[ "$product" == "fork2" ]] || { echo 'Wrong product checkout' >&2; exit 1; }
[[ $(git -C "$repo" branch --show-current) == "sandbox_fork_native_staging" ]] || { echo 'Build from the product staging branch' >&2; exit 1; }
profile=${CH_PROFILE:-release}
case "$profile" in release) profile_args=(--release); artifact=release ;; dev) profile_args=(); artifact=debug ;; *) echo 'CH_PROFILE must be release or dev' >&2; exit 1 ;; esac
out=${CH_OUTPUT_ROOT:-$repo/build/$product}
mkdir -p "$out"
out=$(realpath "$out")
if [[ -f "$out/PRODUCT" && $(cat "$out/PRODUCT") != "$product" ]]; then
 echo 'Output directory belongs to another product' >&2; exit 1
fi
printf '%s\n' "$product" > "$out/PRODUCT"
# Never use a shared ambient CARGO_TARGET_DIR or install into service paths.
export CARGO_TARGET_DIR="$out/target"
target_args=()
artifact_prefix=
if [[ -n "${CH_TARGET_ARCH:-}" && "$CH_TARGET_ARCH" != "$(uname -m)" ]]; then
 case "$CH_TARGET_ARCH" in x86_64|aarch64) ;; *) echo 'Unsupported CH_TARGET_ARCH' >&2; exit 1 ;; esac
 target_args=(--target "$CH_TARGET_ARCH-unknown-linux-gnu")
 artifact_prefix="$CH_TARGET_ARCH-unknown-linux-gnu/"
fi
cargo build --locked --manifest-path "$repo/Cargo.toml" -p cloud-hypervisor "${profile_args[@]}" "${target_args[@]}"
mkdir -p "$out/bin"
cp "$out/target/$artifact_prefix$artifact/cloud-hypervisor" "$out/bin/cloud-hypervisor.tmp"
mv "$out/bin/cloud-hypervisor.tmp" "$out/bin/cloud-hypervisor"
python3 - "$repo" "$out" "$product" "$profile" <<'STAMP'
import hashlib,json,pathlib,subprocess,sys
repo,out,product,profile=sys.argv[1:];out=pathlib.Path(out)
def git(*args):return subprocess.check_output(['git','-C',repo,*args])
source_hash=hashlib.sha256()
for name in sorted(set(git('ls-files','-z','--cached','--others','--exclude-standard').split(b'\0'))):
 if not name: continue
 path=pathlib.Path(repo)/name.decode()
 if path.is_file():
  source_hash.update(name+b'\0');source_hash.update(hashlib.sha256(path.read_bytes()).digest())
manifest={'product':product,'source_files_sha256':source_hash.hexdigest(),'branch':git('branch','--show-current').decode().strip(),'commit':git('rev-parse','HEAD').decode().strip(),'tracked_diff_sha256':hashlib.sha256(git('diff','HEAD','--')).hexdigest(),'profile':profile,'binary_sha256':hashlib.sha256((out/'bin/cloud-hypervisor').read_bytes()).hexdigest(),'source':repo}
(out/'build.json').write_text(json.dumps(manifest,indent=2)+'\n')
print(out/'bin/cloud-hypervisor')
STAMP
