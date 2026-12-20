#!/bin/sh
# This file is the same in every tool that releases this way: it is changed
# in shelter's repository first, https://github.com/rkivalin/shelter, and
# copied from there unchanged. A tool says what is its own in
# release/publish.conf and never changes this file.
#
# Builds a release of the package that Cargo.toml names and publishes it: a
# signed tag, a GitHub release with the archives and packages, and the
# container image if release/publish.conf names one. See "Releases" in
# AGENTS.md.
#
#   release/publish.sh [--out DIR] [--notes-file FILE] [--image NAME]
#                      [--platform LIST] [--builder NAME] [--network MODE]
#                      [--force]
#
#   --out DIR          build the release into DIR, with a draft of its notes,
#                      and publish nothing
#   --notes-file FILE  take the release notes from FILE instead of an editor
#   --image NAME       the image repository (default $<NAME>_IMAGE, <NAME>
#                      being the package's name in upper case with `-` as
#                      `_`, or the image in publish.conf); `docker login` to
#                      it first
#   --platform LIST    the platforms to build (default the platforms in
#                      publish.conf)
#   --builder NAME     the buildx builder, which needs to build for several
#                      platforms at once (default buildx's current one)
#   --network MODE     the network of the build's RUN steps (host where the
#                      default bridge has no way out)
#   --force            with --out, build from a tree with uncommitted changes
#
# The version is the base number, the first part of the version in
# Cargo.toml (N.0.0), and the build number, the count of commits: 1.240. A
# release is made from main as GitHub has it, once CI has passed on it. The
# build gets the version as <NAME>_VERSION and the commit as <NAME>_REVISION.
set -eu

ROOT=$( cd "$( dirname "$0" )/.." && pwd )
cd "$ROOT"

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

out='' notes_file='' image='' platform='' builder='' network=default force=0
while [ $# -gt 0 ]; do
  case $1 in
    --out | --notes-file | --image | --platform | --builder | --network )
      [ $# -ge 2 ] || die "$1 needs a value" ;;
  esac
  case $1 in
    --out ) out=$2; shift 2 ;;
    --notes-file ) notes_file=$2; shift 2 ;;
    --image ) image=$2; shift 2 ;;
    --platform ) platform=$2; shift 2 ;;
    --builder ) builder=$2; shift 2 ;;
    --network ) network=$2; shift 2 ;;
    --force ) force=1; shift ;;
    -h | --help ) sed -n '1d; /^#/!q; s/^# \{0,1\}//p' "$0"; exit 0 ;;
    * ) die "unknown argument: $1" ;;
  esac
done

# Prints the value of a key of the [package] table of Cargo.toml.
package() {
  sed -n '/^\[package\]/,/^\[/s/^'"$1"' = "\(.*\)"$/\1/p' Cargo.toml | head -n 1
}

name=$( package name )
printf '%s\n' "$name" | grep -Eq '^[A-Za-z][A-Za-z0-9_-]*$' ||
  die "Cargo.toml must name the package in [package], not '$name'"
upper=$( printf '%s\n' "$name" | tr a-z- A-Z_ )

conf=release/publish.conf
[ -f "$conf" ] || die "$conf is missing"
conf_image='' conf_platforms='' seen=''
while IFS= read -r line || [ -n "$line" ]; do
  case $line in
    '' | '#'* ) continue ;;
    *=* ) ;;
    * ) die "$conf: not a name=value line: $line" ;;
  esac
  key=${line%%=*} value=${line#*=}
  case $value in
    '' ) die "$conf: $key has no value" ;;
    *[[:space:]]* ) die "$conf: the value of $key has spaces in it" ;;
  esac
  case " $seen " in
    *" $key "* ) die "$conf sets $key twice" ;;
  esac
  seen="$seen $key"
  case $key in
    image ) conf_image=$value ;;
    platforms ) conf_platforms=$value ;;
    * ) die "$conf: unknown setting: $key" ;;
  esac
done <"$conf"
[ -n "$conf_platforms" ] || die "$conf sets no platforms"

[ -n "$image" ] || eval "image=\${${upper}_IMAGE:-}"
[ -n "$image" ] || image=$conf_image
[ -z "$image" ] || [ -n "$conf_image" ] || die "$conf names no image, so there is none to push to $image"
[ -n "$platform" ] || platform=$conf_platforms

crate=$( package version )
base=${crate%.0.0}
printf '%s\n' "$base" | grep -Eq '^[0-9]+$' ||
  die "the version in Cargo.toml must be N.0.0, N being the base number, not $crate"
build=$( git rev-list --count HEAD )
version=$base.$build
tag=v$version
head=$( git rev-parse HEAD )
short=$( git rev-parse --short HEAD )

if [ -n "$( git status --porcelain )" ]; then
  if [ -z "$out" ] || [ $force = 0 ]; then
    die "uncommitted changes: build $build would not be commit $short; commit first, or --out with --force"
  fi
fi
[ $force = 0 ] || [ -n "$out" ] || die "--force goes with --out only"

tagged=0
if git rev-parse --quiet --verify "refs/tags/$tag" >/dev/null; then
  [ "$( git rev-parse "$tag^{commit}" )" = "$head" ] || die "$tag names another commit than $short"
  tagged=1
fi

if [ -z "$out" ]; then
  for tool in gh jq gpg; do
    command -v "$tool" >/dev/null || die "publishing needs $tool"
  done
  [ "$( git symbolic-ref --quiet --short HEAD )" = main ] || die "a release is made from main"
  git fetch --quiet origin main
  [ "$( git rev-parse origin/main )" = "$head" ] ||
    die "$short is not what GitHub has as main: push it first, or pull"
  if gh release view "$tag" >/dev/null 2>&1; then
    die "$tag is published already"
  fi

  run=$( gh run list --workflow ci.yml --commit "$head" --limit 1 --json databaseId,status,conclusion,url )
  [ "$( printf '%s\n' "$run" | jq length )" -gt 0 ] || die "CI hasn't run on $short"
  if [ "$( printf '%s\n' "$run" | jq -r '.[0].status' )" != completed ]; then
    printf 'waiting for CI on %s: %s\n' "$short" "$( printf '%s\n' "$run" | jq -r '.[0].url' )"
    gh run watch "$( printf '%s\n' "$run" | jq -r '.[0].databaseId' )" --exit-status >/dev/null ||
      die "CI failed on $short"
  elif [ "$( printf '%s\n' "$run" | jq -r '.[0].conclusion' )" != success ]; then
    die "CI ended in $( printf '%s\n' "$run" | jq -r '.[0].conclusion' ) on $short: $( printf '%s\n' "$run" | jq -r '.[0].url' )"
  fi
fi

tmp=$( mktemp -d )
trap 'rm -rf "$tmp"' EXIT

# Lists the commits since the last release that an operator may care about,
# grouped by their type, for the release notes to start from.
draft() {
  previous=$( git describe --tags --abbrev=0 --match 'v[0-9]*' HEAD 2>/dev/null ) || previous=''
  for commit in $( git rev-list --reverse "${previous:+$previous..}HEAD" ); do
    subject=$( git log -1 --format=%s "$commit" )
    type=$( printf '%s\n' "$subject" | sed -n 's/^\([a-z]*\)\(([^)]*)\)\{0,1\}!\{0,1\}: .*/\1/p' )
    scope=$( printf '%s\n' "$subject" | sed -n 's/^[a-z]*(\([^)]*\)).*/\1/p' )
    summary=${subject#*: }
    if printf '%s\n' "$subject" | grep -Eq '^[a-z]+(\([^)]*\))?!: ' ||
      git log -1 --format=%b "$commit" | grep -Eq '^BREAKING[ -]CHANGE: '; then
      section=1
    else
      case $type in
        feat ) section=2 ;;
        fix ) section=3 ;;
        perf ) section=4 ;;
        * ) continue ;;
      esac
    fi
    printf '%s\t- %s%s (%s)\n' "$section" "${scope:+$scope: }" "$summary" "$( git rev-parse --short "$commit" )"
  done | sort -s -t "$( printf '\t' )" -k 1,1 | awk -F '\t' '
    $1 != last {
      if (last != "") print ""
      split("Upgrading Features Fixes Performance", titles, " ")
      print "## " titles[$1]
      print ""
      last = $1
    }
    { print $2 }'
}

notes=$tmp/notes.md
if [ -n "$notes_file" ]; then
  cp "$notes_file" "$notes"
elif [ $tagged = 1 ]; then
  git tag --list --format='%(contents:body)' "$tag" >"$notes"
elif [ -n "$out" ]; then
  draft >"$notes"
else
  draft >"$notes"
  [ -t 0 ] && [ -t 1 ] || die "no terminal for an editor: write the notes into a file and pass --notes-file"
  printf 'the release notes of %s: edit the draft; an empty file stops the release\n' "$version"
  ${VISUAL:-${EDITOR:-vi}} "$notes"
fi
grep -q '[^[:space:]]' "$notes" || [ -n "$out" ] || die "the release notes are empty"

if [ -n "$out" ]; then
  dist=$out
  if [ -e "$dist" ] && [ -n "$( ls -A "$dist" )" ]; then
    die "$dist is not empty"
  fi
else
  dist=$ROOT/target/dist/$version
  rm -rf "$dist"
fi
mkdir -p "$dist"

buildx() {
  docker buildx build "$ROOT" ${builder:+--builder "$builder"} --platform "$platform" --network "$network" \
    --build-arg "${upper}_VERSION=$version" --build-arg "${upper}_REVISION=$head" \
    --build-arg SOURCE_DATE_EPOCH="$( git log -1 --format=%ct HEAD )" "$@"
}

printf 'building %s %s (%s)\n' "$name" "$version" "$platform"
buildx --target dist --output "type=local,dest=$dist,platform-split=false"
( cd "$dist" && sha256sum -- * >SHA256SUMS )

if [ -n "$out" ]; then
  cp "$notes" "$dist/notes.md"
  printf 'done: %s\n' "$dist"
  exit 0
fi

key=$( git config user.signingkey ) || key=''
gpg --armor --detach-sign ${key:+--local-user "$key"} --output "$dist/SHA256SUMS.asc" "$dist/SHA256SUMS"

if [ $tagged = 0 ]; then
  { printf '%s %s\n\n' "$name" "$version"; cat "$notes"; } >"$tmp/message"
  git tag --sign --cleanup=verbatim --file "$tmp/message" "$tag" "$head"
fi
git push --quiet origin "refs/tags/$tag"

if [ -n "$image" ]; then
  printf 'pushing %s:%s\n' "$image" "$version"
  buildx --target image --tag "$image:$version" --tag "$image:$base" --tag "$image:latest" --push
fi

gh release create "$tag" --verify-tag --title "$name $version" --notes-file "$notes" "$dist"/*
printf 'done: %s %s\n' "$name" "$version"
