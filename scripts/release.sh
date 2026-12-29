#!/usr/bin/env bash
set -euo pipefail

# 使い方:
#   scripts/release.sh "コミットメッセージ / PRタイトル"
#   scripts/release.sh --version v0.5.0 "コミットメッセージ / PRタイトル"
#   scripts/release.sh --dry-run "コミットメッセージ / PRタイトル"
#   scripts/release.sh --base master "コミットメッセージ / PRタイトル"
#
# 実行内容:
#   1. 差分ファイルをすべてコミット（未コミット変更がある場合）
#   2. 現在のブランチを origin へ push
#   3. デフォルトブランチ（自動判定 / --base 指定）への PR を作成（既存 PR があれば再利用）
#   4. PR をベースブランチへマージ
#   5. ローカルをベースブランチに切り替えて git pull
#   6. 最新コミットに指定バージョン（無指定ならパッチを 1 つ上げた vX.Y.Z）のタグを付与
#   7. タグを push
#   8. 自動生成リリースノート付きで latest リリースを作成

dry_run=false
base_branch=""
target_version=""
message=""

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run|-n)
      dry_run=true
      shift
      ;;
    --base|-b)
      if [ $# -lt 2 ]; then
        echo "エラー: $1 にはブランチ名を指定してください。" >&2
        exit 1
      fi
      base_branch="$2"
      shift 2
      ;;
    --version|-v)
      if [ $# -lt 2 ]; then
        echo "エラー: $1 にはバージョン（例: v0.5.0 または 0.5.0）を指定してください。" >&2
        exit 1
      fi
      target_version="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '3,18p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      if [ -z "$message" ]; then
        message="$1"
      else
        echo "エラー: 引数が多すぎます: $1" >&2
        exit 1
      fi
      shift
      ;;
  esac
done

run() {
  if [ "$dry_run" = true ]; then
    printf '[dry-run]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

command -v git >/dev/null 2>&1 || { echo "エラー: git が見つかりません。" >&2; exit 1; }
command -v gh >/dev/null 2>&1 || { echo "エラー: gh (GitHub CLI) が見つかりません。" >&2; exit 1; }

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

if [ -z "$base_branch" ]; then
  base_branch="$(gh repo view --json defaultBranchRef --jq .defaultBranchRef.name 2>/dev/null || true)"
fi
if [ -z "$base_branch" ]; then
  origin_head="$(git symbolic-ref --quiet --short refs/remotes/origin/HEAD 2>/dev/null || true)"
  base_branch="${origin_head#origin/}"
fi
if [ -z "$base_branch" ]; then
  base_branch="main"
fi

branch="$(git branch --show-current)"
if [ -z "$branch" ]; then
  echo "エラー: detached HEAD 状態では実行できません。" >&2
  exit 1
fi
if [ "$branch" = "$base_branch" ]; then
  echo "エラー: ${base_branch} ブランチ上では PR を作成できません。先に作業ブランチを作成してください。" >&2
  exit 1
fi

if [ "$dry_run" = false ]; then
  gh auth status >/dev/null
fi

has_changes=false
if [ -n "$(git status --porcelain)" ]; then
  has_changes=true
fi

if [ "$has_changes" = true ] && [ -z "$message" ]; then
  changed_files="$(git status --porcelain | awk '{print $NF}')"
  changed_count="$(printf '%s\n' "$changed_files" | grep -c . || true)"
  if [ "$changed_count" -eq 1 ]; then
    default_msg="Update ${changed_files}"
  elif [ "$changed_count" -le 3 ]; then
    default_msg="Update $(printf '%s' "$changed_files" | paste -sd ', ' -)"
  else
    default_msg="Update ${changed_count} files"
  fi
  if [ -t 0 ]; then
    printf 'コミットメッセージ [Enterで "%s"]: ' "$default_msg"
    read -r input_msg
    message="${input_msg:-$default_msg}"
  else
    message="$default_msg"
  fi
fi

if [ -z "$message" ]; then
  message="$(git log -1 --pretty=%s)"
fi

echo "== 対象ブランチ: $branch =="
if [ "$has_changes" = true ]; then
  echo "== 変更ファイル =="
  git status --short
  run git add -A
  run git commit -m "$message"
fi

echo "== push =="
run git push -u origin "$branch"

echo "== PR 作成 (base: $base_branch) =="
if [ "$dry_run" = true ]; then
  echo "[dry-run] gh pr create --base $base_branch --head $branch --title $(printf '%q' "$message") --body ''"
  pr_target="$branch"
else
  existing_pr="$(gh pr view "$branch" --json url --jq .url 2>/dev/null || true)"
  if [ -n "$existing_pr" ]; then
    pr_target="$existing_pr"
    echo "既存の PR を使用します: $pr_target"
  else
    pr_target="$(gh pr create --base "$base_branch" --head "$branch" --title "$message" --body "")"
    echo "PR を作成しました: $pr_target"
  fi
fi

echo "== PR マージ =="
run gh pr merge "$pr_target" --merge

echo "== $base_branch へ切り替え & pull =="
run git switch "$base_branch"
run git pull --ff-only origin "$base_branch"

echo "== タグ計算 =="
if [ "$dry_run" = false ]; then
  git fetch --tags origin
fi
latest_tag="$(git tag -l 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | head -n 1)"
if [ -n "$target_version" ]; then
  case "$target_version" in
    v*) next_tag="$target_version" ;;
    *)  next_tag="v${target_version}" ;;
  esac
  if [[ ! "$next_tag" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
    echo "エラー: 指定バージョンの形式が不正です（例: v0.5.0 または 0.5.0）: $target_version" >&2
    exit 1
  fi
  if git rev-parse -q --verify "refs/tags/$next_tag" >/dev/null; then
    echo "エラー: タグ $next_tag は既に存在します。" >&2
    exit 1
  fi
  echo "指定タグ: $next_tag（現在最新: ${latest_tag:-なし}）"
else
  if [ -z "$latest_tag" ]; then
    echo "エラー: 既存の vX.Y.Z タグが見つかりません。--version で指定してください。" >&2
    exit 1
  fi
  if [[ ! "$latest_tag" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
    echo "エラー: タグ形式を解釈できません: $latest_tag" >&2
    exit 1
  fi
  major="${BASH_REMATCH[1]}"
  minor="${BASH_REMATCH[2]}"
  patch="${BASH_REMATCH[3]}"
  next_tag="v${major}.${minor}.$((patch + 1))"
  echo "最新タグ: $latest_tag -> 次タグ: $next_tag"
fi

run git tag "$next_tag"
run git push origin "$next_tag"

echo "== GitHub Release 作成（自動生成ノート / latest）=="
run gh release create "$next_tag" --generate-notes --latest

echo "== 完了: $next_tag をリリースしました =="
