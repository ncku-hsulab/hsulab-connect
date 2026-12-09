#!/usr/bin/env bash
# Shared by the HsuLab repos. A record is usable only after its CI workflow finishes successfully.
set -euo pipefail

repo=$GITHUB_REPOSITORY
tree=$(git rev-parse 'HEAD^{tree}')
printf 'tree=%s\n' "$tree" >>"$GITHUB_OUTPUT"

decide() {
	printf 'mode=%s\n' "$1" >>"$GITHUB_OUTPUT"
	if [[ -n ${2:-} ]]; then
		printf 'run-url=%s\n' "$2" >>"$GITHUB_OUTPUT"
		printf 'CI %s for tree %s. See %s.\n' "$1" "$tree" "$2" >>"$GITHUB_STEP_SUMMARY"
	fi
}

if [[ $FORCE == true || ($FORCE == auto && $GITHUB_EVENT_NAME == workflow_dispatch) ]]; then
	decide test
	exit 0
fi

verified_run() {
	local id url ids
	ids=$(gh api "repos/$repo/actions/artifacts?name=ci-tree-${KIND:+$KIND-}$1&per_page=100" \
		--jq '.artifacts[] | select(.expired | not) | .workflow_run.id') || return 1
	for id in $ids; do
		[[ $id != "$GITHUB_RUN_ID" ]] || continue
		url=$(gh api "repos/$repo/actions/runs/$id" \
			--jq "select(.conclusion == \"success\" and .head_repository.full_name == \"$repo\" and (.path | split(\"@\")[0]) == \"$WORKFLOW\") | .html_url") ||
			continue
		if [[ -n $url ]]; then
			printf '%s\n' "$url"
			return 0
		fi
	done
	return 1
}

if url=$(verified_run "$tree"); then
	decide reuse "$url"
	exit 0
fi

docs_only() {
	local path seen=false
	while IFS= read -r -d '' path; do
		[[ $path =~ $DOCS && ! $path =~ $NOT_DOCS ]] || return 1
		seen=true
	done
	[[ $seen == true ]]
}

# Compare the tested merge tree to its actual base, even if the PR moves while this run is queued.
# For a multi-commit push the shallow checkout may lack the old tip. Use the compare API only for
# a forward comparison, below its 300-file limit. --no-renames checks both names of a rename.
base=
case $GITHUB_EVENT_NAME in
	pull_request) base=$(git rev-parse --verify 'HEAD^1' 2>/dev/null || true) ;;
	push)
		if [[ $GITHUB_REF == refs/heads/* ]]; then
			base=$(jq -r '.before // empty' "$GITHUB_EVENT_PATH")
		fi
		;;
esac
if [[ -n $DOCS && $base =~ ^[0-9a-f]{40}$ && $base != 0000000000000000000000000000000000000000 ]]; then
	paths=$(mktemp)
	trap 'rm -f "$paths"' EXIT
	base_tree=
	if base_tree=$(git rev-parse --verify "$base^{tree}" 2>/dev/null); then
		git diff --no-renames --name-only -z "$base" HEAD >"$paths"
	elif [[ $GITHUB_EVENT_NAME == push ]]; then
		if comparison=$(gh api "repos/$repo/compare/$base...$GITHUB_SHA?per_page=1"); then
			jq -j 'if .status == "ahead" and (.files | length) < 300 then
				.files[] | (.filename, (.previous_filename // empty)) + "\u0000" else empty end' \
				<<<"$comparison" >"$paths"
			base_tree=$(gh api "repos/$repo/git/commits/$base" --jq .tree.sha || true)
		fi
	fi
	if [[ $base_tree =~ ^[0-9a-f]{40}$ ]] && docs_only <"$paths" && url=$(verified_run "$base_tree"); then
		decide docs "$url"
		exit 0
	fi
fi

decide test
