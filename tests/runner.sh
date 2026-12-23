# shellcheck shell=bash
# Sourced by the host runners: tests/go/run.sh, tests/container/run and
# tests/artifacts.sh.

# warn_untracked LABEL ROOT names the files a run will not see: the archive
# holds tracked files only. Once per invocation, however many runners it starts.
warn_untracked() {
  local label=$1 root=$2 untracked
  [ -z "${FARAMIR_UNTRACKED_WARNED:-}" ] || return 0
  untracked=$(git -C "$root" ls-files --others --exclude-standard)
  [ -n "$untracked" ] || return 0
  export FARAMIR_UNTRACKED_WARNED=1
  printf '%s: untracked files are not in the source this run uses. Stage them to include them:\n' "$label" >&2
  printf '%s\n' "$untracked" | sed 's/^/  /' >&2
}

# apply_formatted ROOT DIRECTORY writes each file under DIRECTORY over the
# tracked file of the same path, in place, so its owner and mode stay as they
# were. Nothing is written unless every path names a tracked regular file.
apply_formatted() {
  local root=$1 directory=$2 path
  local -a paths=()
  while IFS= read -r -d '' path; do
    path=${path#./}
    git -C "$root" ls-files --error-unmatch -- "$path" >/dev/null 2>&1 &&
      [ -f "$root/$path" ] && [ ! -L "$root/$path" ] || {
        printf 'tests: formatted output names a file that is not tracked: %s\n' "$path" >&2
        return 1
      }
    paths+=("$path")
  done < <(cd "$directory" && find . -type f -print0 | sort -z)
  for path in "${paths[@]}"; do
    cat "$directory/$path" > "$root/$path"
    printf 'formatted %s\n' "$path"
  done
}

# require_same_source LABEL ROOT REVISION STATE DIGEST exits 125 unless the
# checkout still has the commit, status and source archive the run copied: a
# result for source that has since changed describes nothing that is there.
require_same_source() {
  local label=$1 root=$2 revision=$3 state=$4 digest=$5 after
  after=$("$root/tests/source.sh" | sha256sum | cut -d ' ' -f1) || after=
  if [ "$(git -C "$root" rev-parse HEAD)" != "$revision" ] ||
    [ "$(git -C "$root" status --porcelain --untracked-files=all)" != "$state" ] ||
    [ "$after" != "$digest" ]; then
    printf '%s: source changed during the run; discarding the result\n' "$label" >&2
    exit 125
  fi
}

# go_image_version ROOT prints the Go release go.mod names. Every golang image
# tag comes from here, as a GO_VERSION build argument where a Dockerfile uses it.
go_image_version() {
  local root=$1 version
  [ -f "$root/go.mod" ] && [ ! -L "$root/go.mod" ] || {
    echo 'tests: go.mod must be a regular file' >&2; return 1
  }
  version=$(sed -n 's/^go \([0-9][0-9.]*\)$/\1/p' "$root/go.mod")
  [[ "$version" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || {
    echo 'tests: go.mod must name one numeric Go release' >&2; return 1
  }
  printf '%s\n' "$version"
}
go_node_version() {
  local root=$1 version
  [ -f "$root/.nvmrc" ] && [ ! -L "$root/.nvmrc" ] || {
    echo 'tests: Node version input must be a regular file' >&2; return 1
  }
  version=$(cat "$root/.nvmrc")
  [[ "$version" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
    echo 'tests: Node version must be pinned to a numeric release' >&2; return 1
  }
  printf '%s\n' "${version#v}"
}
# Docker-owned caches hold dependencies and compiler outputs, never test state.
# Go keys compiler entries by toolchain, inputs and build flags.
cache_volume() {
  local kind=$1 name=$2 expected
  expected="io.faramir.cache=$kind-v1"
  if [ -z "$(docker volume ls --filter "name=^$name$" --format '{{.Name}}')" ]; then
    docker volume create --label "$expected" "$name" >/dev/null
  fi
  [ "$(docker volume ls --filter "name=^$name$" --filter "label=$expected" --format '{{.Name}}')" = "$name" ] || {
    echo 'tests: cache volume exists without the expected ownership label; refusing to adopt it' >&2
    return 1
  }
}
go_cache_mounts() {
  local name
  for name in "${FARAMIR_GO_MODULE_CACHE:-faramir-go-modules}" "${FARAMIR_GO_BUILD_CACHE:-faramir-go-build}"; do
    [[ "$name" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || {
      printf 'tests: invalid Docker cache volume name: %s\n' "$name" >&2
      return 1
    }
  done
  cache_volume modules "${FARAMIR_GO_MODULE_CACHE:-faramir-go-modules}"
  cache_volume build "${FARAMIR_GO_BUILD_CACHE:-faramir-go-build}"
  # shellcheck disable=SC2034 # The host runners consume this shared argument array.
  GO_CACHE_MOUNTS=(
    --mount "type=volume,source=${FARAMIR_GO_MODULE_CACHE:-faramir-go-modules},target=/go/pkg/mod"
    --mount "type=volume,source=${FARAMIR_GO_BUILD_CACHE:-faramir-go-build},target=/cache"
  )
}
