#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build maps/github.json, and the test upstream's tool list, from GitHub's MCP server's own tool snapshots
(pkg/github/__toolsnaps__ in a checkout of github/github-mcp-server). Run it again when the server's tools change,
read the diff, and pin again.

  python3 -I tools/make_github_map.py CHECKOUT maps/github.json tests/fixtures/github_tools.json
"""
import json
import os
import subprocess
import sys

# fields beyond owner and repo that name a place, by tool (the templates are the map's own syntax: maps.py)
SPECIAL = {
    # J4 item 1, the path-scoped tools against the server's code at the pinned commit. A write by the Git data API
    # (delete_file, push_files) or the contents API (create_or_update_file) acts at the path it names, which the server
    # checks (validateRelativePath): judged there. A read whose content can come from anywhere in the repo is judged at
    # the repo: get_file_contents returns a symlink's target's content (repositories_helper.go inspectRepositoryFile,
    # "dereferenced_target") and, for a path that isn't there, lists matching paths from the whole tree (matchFiles);
    # list_commits and get_file_blame return commits (messages, authors) of the whole repo, the path only filtering
    # them. A review comment's path only places it: the comment is the pull request's (add_comment_to_pending_review,
    # add_pull_request_review_comment), judged at the repo. (go-github v92 and pkg/raw refuse a ".." in any URL path,
    # so a path judged at its repo never reaches another.) A dependency, named (J18 generalist L6): the values that go
    # into a REST path unjudged (sha, tag, ref, branch, from_branch) are kept inside the repo only by that refusal of
    # go-github's, not by the map; a server built on a go-github that drops it needs this map audited again.
    "get_file_contents": ["github:{owner}/{repo}"],
    "get_file_blame": ["github:{owner}/{repo}"],
    "create_or_update_file": ["github:{owner}/{repo}/{+path}"],
    "delete_file": ["github:{owner}/{repo}/{+path}"],
    "add_comment_to_pending_review": ["github:{owner}/{repo}"],
    "add_pull_request_review_comment": ["github:{owner}/{repo}"],
    # J8 item 7: push_files writes each file at its path (a tree of those paths, committed to the branch), as
    # create_or_update_file and delete_file write theirs: judged at each path only, so a folder's entry admits a push
    # whose every file is inside it, and the repo is never one of its places
    "push_files": ["github:{owner}/{repo}/{+files[].path}"],
    "list_commits": ["github:{owner}/{repo}"],
    # the fork is made in organization, or with none in the login's own account (the config's account, else refused)
    "fork_repository": ["github:{owner}/{repo}", "github:{organization|@account}/{repo}"],
    "create_repository": ["github:{organization|@account}/{name}"],
    "create_issue": ["github:{owner}/{repo}", "github:{parent_owner?}/{parent_repo?}"],
    "issue_write": ["github:{owner}/{repo}", "github:{parent_owner?}/{parent_repo?}"],
    # issue_dependencies.go: related_owner and related_repo left out are owner and repo, each on its own (J3 item 1)
    "issue_dependency_write": ["github:{owner}/{repo}", "github:{related_owner|owner}/{related_repo|repo}"],
    "projects_write": ["github:{owner}", "github:{item_owner?}/{item_repo?}"],
    "projects_get": ["github:{owner}"],
    "projects_list": ["github:{owner}"],
    "get_team_members": ["github:{org}"],
    "get_teams": ["github:{user?}"],
    "list_gists": ["github:{username?}"],
    "list_starred_repositories": ["github:{username?}"],
    "list_org_repository_security_advisories": ["github:{org}"],
    "list_notifications": ["github:{owner?}/{repo?}"],
    "mark_all_notifications_read": ["github:{owner?}/{repo?}"],
    # discussions.go: with no repo, the owner's .github repository (J3 item 1)
    "list_discussion_categories": ["github:{owner}/{repo|=.github}"],
    "list_discussions": ["github:{owner}/{repo|=.github}"],
    "list_issue_fields": ["github:{owner}/{repo?}"],
    "list_issue_types": ["github:{owner}/{repo?}"],
    "ui_get": ["github:{owner}/{repo?}"],
    "discussion_comment_write": ["github:{owner}/{repo}"],
}
# path fields judged at their repo (above) that must still be plain paths (no empty, . or .. segment, nothing escaped),
# as they were when they named a place: the broker refuses one that isn't (J4 item 1)
PLAIN = {n: ["path"] for n in ("get_file_contents", "get_file_blame", "list_commits", "add_comment_to_pending_review",
                               "add_pull_request_review_comment")}
# methods that act on an ID, a node or the login's own account rather than the owner/repo the call names, from the
# server's own code at the pinned commit (J2 item 1). unless: the only values of the field whose place the call names;
# every other value (another method, another spelling, none) is judged as UNNAMED. keep: the call acts on its mapped
# destinations as well. Checked against pkg/github at the commit the map's source names.
UNNAMED = {
    # pullrequests.go: resolve_thread and unresolve_thread take threadId alone; owner, repo and pullNumber are unused
    "pull_request_review_write": {"unless": {"method": ["create", "submit_pending", "delete_pending"]},
                                  "why": "resolve_thread and unresolve_thread act on the thread its threadId names, "
                                         "wherever it is: owner and repo are unused"},
    # pullrequests_granular.go: resolveReviewThread by threadID alone
    "resolve_review_thread": {"why": "it acts on the thread its threadID names, wherever it is"},
    "unresolve_review_thread": {"why": "it acts on the thread its threadID names, wherever it is"},
    # discussions.go: update, delete, mark_answer and unmark_answer act by commentNodeID alone (add and reply check
    # owner/repo/discussionNumber)
    "discussion_comment_write": {"unless": {"method": ["add", "reply"]},
                                 "why": "update, delete, mark_answer and unmark_answer act on the comment its "
                                        "commentNodeID names, wherever it is: owner and repo are unused"},
    # issues.go: the sub-issue is named by sub_issue_id, an issue's ID in any repo (replace_parent moves it from its
    # old parent, wherever that is); remove and reprioritize act on this issue's own list of sub-issues
    "sub_issue_write": {"unless": {"method": ["remove", "reprioritize"]}, "keep": 1,
                        "why": "add names the sub-issue by sub_issue_id, which may be another repo's issue (and "
                               "replace_parent takes it from its old parent, wherever that is)"},
    "add_sub_issue": {"keep": 1, "why": "it names the sub-issue by sub_issue_id, which may be another repo's issue "
                                        "(and replace_parent takes it from its old parent, wherever that is)"},
    # projects_batch.go: update_project_items names each item in items[] (item_owner and item_repo, or a node ID),
    # anywhere; the map doesn't judge them (J3 item 6)
    "projects_write": {"unless": {"method": ["add_project_item", "update_project_item", "delete_project_item",
                                             "create_project_status_update", "create_project_view",
                                             "update_project_view", "delete_project_view", "create_project",
                                             "create_iteration_field"]}, "keep": 1,
                       "why": "update_project_items names its items in items[], which may be in other repos or "
                              "named by node ID"},
    # issues.go GetSubIssues and GetIssueParent (J22 generalist G-M1): get_sub_issues returns the sub-issues, titles and
    # bodies, which GitHub lets be in other repos; get_parent returns the parent issue's title, wherever it is. get,
    # get_comments and get_labels read this issue (get's parent and closing pull request references carry only a
    # title, a state and a link: README says so beside the fork network)
    "issue_read": {"unless": {"method": ["get", "get_comments", "get_labels"]}, "keep": 1,
                   "why": "get_sub_issues and get_parent return other issues, which may be in another repo"},
    # projects.go: get_project_status_update and get_project_view read a node by its ID; owner is dropped
    "projects_get": {"unless": {"method": ["get_project", "get_project_field", "get_project_item"]},
                     "why": "get_project_status_update and get_project_view read the node its ID names, wherever "
                            "it is: owner is unused"},
    # repositories.go 551-606: allow_symlink_write true writes a symbolic link itself, its content the link's new
    # target: what the link then reaches is no longer the path the call names (J4 item 1)
    "create_or_update_file": {"when_set": ["allow_symlink_write"], "keep": 1,
                              "why": "allow_symlink_write retargets a symbolic link, so where the link then reaches "
                                     "isn't the path the call names"},
    # pullrequests.go UpdatePullRequestBranch: the merge goes into the pull request's head branch, which for a pull
    # request from a fork is in the fork's repository, in another account the call doesn't name (J4 item 6)
    "update_pull_request_branch": {"keep": 1,
                                   "why": "it merges the base branch into the pull request's head branch, which for a "
                                          "pull request from a fork is in that fork, in another account the call "
                                          "doesn't name"},
}
# optional fields the server takes only together, or ignores when given only in part (J3 item 1; maps.py). Without an
# entry here, a template whose optional fields a call gives only in part is judged as UNNAMED. Checked against pkg/github
# at the pinned commit:
PARTIAL = {
    # notifications.go: an owner without a repo (or a repo without an owner) is ignored: the login's own notifications
    "list_notifications": "none",
    "mark_all_notifications_read": "none",
    # issues.go validateParentRepository, granular_issue_types.go: parent_owner and parent_repo must come together
    "create_issue": "refuse",
    "issue_write": "refuse",
    # projects.go, projects_resolver.go: item_owner and item_repo are required together where they are used
    "projects_write": "refuse",
}
# a field's value that changes where the call acts (ui_tools.go: issue_types reads the owner's organization's issue
# types and never looks at repo)
DEST_IF = {"ui_get": {"method": {"issue_types": ["github:{owner}"]}}}
# acting at the repository, organization or enterprise level its `level` field names: every place field the call gives
# is judged (an enterprise as github:enterprise:SLUG, never an account's name)
LEVELS = ["github:{owner?}/{repo?}", "github:{org?}", "github:enterprise:{enterprise?}"]
for _n in ("create_repository_ruleset", "custom_properties_read", "custom_properties_write", "repository_ruleset_read"):
    SPECIAL[_n] = LEVELS
    # rulesets.go, custom_properties.go: the repository level takes owner and repo together (one alone is refused);
    # the organization and enterprise levels never look at them
    PARTIAL[_n] = "none"
NOTES = {
    "create_pull_request": "head may name a branch in another fork (user:branch): judged on owner/repo, where the pull "
                           "request is opened",
    "assign_copilot_to_issue": "starts Copilot's coding agent, which GitHub bills (a premium request a session, and "
                               "Actions minutes): classed pay, refused on every call in v0",
    "assign_copilot_to_issue_with_intent": "starts Copilot's coding agent, which GitHub bills (a premium request a "
                                           "session, and Actions minutes): classed pay, refused on every call in v0",
    "request_copilot_review": "starts a Copilot code review, which GitHub bills (premium requests, and Actions minutes "
                              "from June 2026): classed pay, refused on every call in v0",
    # J8 item 7: how the path-judged writes are judged, said to the owner at pin and in status; a call names 20 places
    # at most (maps.MAX_EXPANDED)
    "push_files": "judged at each file's path, never at the repo: a to entry of a folder (github:OWNER/REPO/docs/* or "
                  "github:OWNER/REPO/docs) admits a push whose every file is inside it, and a push with any file "
                  "outside it is refused; the repo's own entry (github:OWNER/REPO) admits every path in the repo. Takes "
                  "20 files at most (each is a place); push more in several calls",
    "create_or_update_file": "judged at the path it writes: a folder's to entry admits it inside that folder only; the "
                             "repo's own entry admits every path in the repo",
    # J9 low GEN-L7: a search's query can name any repo or account the login can read (repo:OWNER/NAME, org:...),
    # which the call's fields don't show
    "search_issues": "its query can name any repo the login can read (repo:OWNER/NAME in the query), and the call "
                     "names no place of its own: list it only if every repo the login reads may be searched",
    "search_pull_requests": "its query can name any repo the login can read (repo:OWNER/NAME in the query), and the "
                            "call names no place of its own: list it only if every repo the login reads may be "
                            "searched",
    # J10 low GEN-L5: the other searches the same
    "search_code": "its query can name any repo the login can read (repo:OWNER/NAME in the query), and the call names "
                   "no place of its own: list it only if every repo the login reads may be searched",
    "search_commits": "its query can name any repo the login can read (repo:OWNER/NAME in the query), and the call "
                      "names no place of its own: list it only if every repo the login reads may be searched",
    "search_repositories": "its query can find any repo the login can read, private ones included, and the call "
                           "names no place of its own: list it only if every repo the login reads may be found",
    "search_users": "its query can find any account on GitHub, and the call names no place of its own",
    "delete_file": "judged at the path it deletes: a folder's to entry admits it inside that folder only; the repo's "
                   "own entry admits every path in the repo",
}
# tools that start work GitHub may bill (J4 item 9; GitHub's docs: Copilot coding agent "uses one premium request per
# session", docs.github.com/en/copilot ... premium requests, and Copilot code review consumes premium requests and, from
# 1 June 2026, Actions minutes, github.blog changelog 2026-04-27): class pay, refused on every call in v0
PAY = ("assign_copilot_to_issue", "assign_copilot_to_issue_with_intent", "request_copilot_review")
# fields that can name Copilot in a tool that isn't Copilot's own (J5 item 3), from the server's code at the pinned
# commit: create_pull_request and update_pull_request pass reviewers to RequestReviewers (pullrequests.go), where
# copilot-pull-request-reviewer[bot] starts the billed review request_copilot_review starts (copilot.go); an issue's
# assignees can name Copilot's coding agent (GitHub's changelog of 2025-12-03), as the alert tools' can name
# copilot-swe-agent[bot] (their own descriptions: it starts remediation, billed). A text that mentions @copilot on a
# pull request asks Copilot's coding agent to make changes (GitHub's docs, "make changes to an existing PR"; changelog
# 2026-03-24, any pull request): every body a tool posts is looked at. Such a call is class pay, refused in v0.
# J19 item 1: the served tools whose call can read, write or reveal a path inside its repo that the call doesn't name,
# from the pinned server's source (pkg/github/*.go at the map's commit): get_file_contents (a symbolic link's target;
# matchFiles over the tree), list_commits (the repo's commits, the path only filtering them), get_commit (detail stats
# or full_patch: every changed file's name, and its diff), pull_request_read (get_diff, get_files), merge_pull_request
# and update_pull_request_branch (write whatever the pull request or its base touches), fork_repository (every path),
# create_branch (a ref carrying the whole tree of a sha), push_files, create_or_update_file and delete_file (judged at
# their paths, and true anyway), add_comment_to_pending_review (judged at the repo since J4: kept so nothing asks less),
# search_code (content from anywhere), and the two that pay (refused on every call). Every other served tool is marked
# false: it reads or writes issues, comments, labels, releases, tags, branch names, pull requests' fields, teams or
# users, never a file (ui_get's methods: labels, assignees, milestones, issue_types, branches, issue_fields,
# reviewers). A hidden tool stays unmarked, and so counts as reaching (it is refused as unknown anyway). The daemon
# reads the marks from the pinned map: a call judged at a repo of a reaching tool asks when an ask entry lies inside.
REACHES_PATHS = ("add_comment_to_pending_review", "assign_copilot_to_issue", "create_branch", "create_or_update_file",
                 "delete_file", "fork_repository", "get_commit", "get_file_contents", "list_commits",
                 "merge_pull_request", "pull_request_read", "push_files", "request_copilot_review", "search_code",
                 "update_pull_request_branch")
PAY_LOGINS = {"create_pull_request": ("reviewers",), "update_pull_request": ("reviewers",),
              "request_pull_request_reviewers": ("reviewers",), "issue_write": ("assignees",),
              "update_issue_assignees": ("assignees",), "update_code_scanning_alert": ("assignees",),
              "update_dependabot_alert": ("assignees",), "update_secret_scanning_alert": ("assignee",)}
PAY_MENTIONS = ("add_comment_to_pending_review", "add_issue_comment", "add_pull_request_review_comment",
                "add_reply_to_pull_request_comment", "create_issue", "create_pull_request", "create_pull_request_review",
                "discussion_comment_write", "issue_artifact_write", "issue_write", "projects_write",
                "pull_request_artifact_write", "pull_request_review_write", "submit_pending_pull_request_review",
                "update_issue_body", "update_issue_comment", "update_pull_request", "update_pull_request_body")
for _n in ("create_repository_ruleset", "custom_properties_read", "custom_properties_write", "repository_ruleset_read"):
    NOTES[_n] = ("acts at the level its level field names: owner/repo (both), org, or enterprise "
                 "(github:enterprise:SLUG); every one the call gives is judged (an owner or a repo alone names "
                 "nothing: the server never acts on one alone), and a call that gives none names no place")
# names no place in its input (a search's place is in its query, a gist by its id, a notification by its thread)
NO_PLACE = ("get_me", "search_code", "search_commits", "search_issues", "search_orgs", "search_pull_requests",
            "search_repositories", "search_users", "get_gist", "create_gist", "update_gist",
            "get_global_security_advisory", "list_global_security_advisories", "get_notification_details",
            "dismiss_notification", "manage_notification_subscription", "resolve_review_thread",
            "unresolve_review_thread")
# what each of those acts on, when it acts at all: the login's own notifications, gists and profile, or a search's
# or GitHub's public advisories; resolve_review_thread and unresolve_review_thread are UNNAMED
# tools left out of the map: none now (the map hides a tool it doesn't name)
UNMAPPED = ()
# The tools served (J3 method change): those GitHub's server serves by default, run as DEPLOY.md runs it (stdio, no
# --toolsets: its default toolsets context, repos, issues, pull_requests and users), 46 at the pinned commit
# (pins/github-mcp-server.json, tools_default; test_github_binary.py checks the built program serves exactly these).
# Every other tool keeps its audited entry, hidden: an owner who adds a toolset audits its tools against the server's
# code and takes `hide` out of their entries (then pins again).
SERVED = ("add_comment_to_pending_review", "add_issue_comment", "add_reply_to_pull_request_comment",
          "assign_copilot_to_issue", "create_branch", "create_or_update_file", "create_pull_request",
          "create_repository", "delete_file", "fork_repository", "get_commit", "get_file_contents", "get_label",
          "get_latest_release", "get_me", "get_release_by_tag", "get_tag", "get_team_members", "get_teams",
          "issue_read", "issue_write", "list_branches", "list_commits", "list_issue_fields", "list_issue_types",
          "list_issues", "list_pull_requests", "list_releases", "list_repository_collaborators", "list_tags",
          "merge_pull_request", "pull_request_read", "pull_request_review_write", "push_files",
          "request_copilot_review", "search_code", "search_commits", "search_issues", "search_pull_requests",
          "search_repositories", "search_users", "sub_issue_write", "ui_get", "update_issue_comment",
          "update_pull_request", "update_pull_request_branch")


# Every input field of every tool that the map doesn't judge is listed in its entry's `known`: the fields that name no
# place, as the audits of the map at the pinned commit found them (J1 to J5), so a server upgraded with a new field is
# refused at pin until the map is audited again (J6 item 5). Building from another commit than the old map's source,
# each field the old map neither judged nor knew must be named here, after reading what it does in the server's code
# at the new commit (and, if it names a place, mapped in SPECIAL or the like instead): {tool: {field: why}}. A field
# missing from both stops the build.
AUDITED_NEW = {}


def klass(name, ro):
    if name.startswith(("delete_", "remove_")):
        return "delete"
    return "read" if ro else "write"


def main(checkout, map_out, fixture_out):
    snaps = os.path.join(checkout, "pkg", "github", "__toolsnaps__")
    rev = subprocess.run(["git", "-C", checkout, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    tools, entries = {}, {}
    for f in sorted(os.listdir(snaps)):
        with open(os.path.join(snaps, f)) as fh:
            j = json.load(fh)
        name = j["name"]
        schema = j.get("inputSchema") or {}
        props = schema.get("properties") or {}
        if not props and name in tools:
            continue                                     # a second snapshot of one tool's output form
        tools[name] = {k: j[k] for k in ("name", "description", "inputSchema", "annotations") if k in j}
        if name in UNMAPPED:
            continue
        ro = bool((j.get("annotations") or {}).get("readOnlyHint"))
        req = set(schema.get("required") or [])
        if name in SPECIAL:
            dest = SPECIAL[name]
        elif name in NO_PLACE:
            dest = []
        elif "owner" in props and "repo" in props:
            dest = ["github:{owner%s}/{repo%s}" % ("" if "owner" in req else "?", "" if "repo" in req else "?")]
        elif "owner" in props:
            dest = ["github:{owner%s}" % ("" if "owner" in req else "?")]
        else:
            dest = []
        e = {"class": "pay" if name in PAY else klass(name, ro), "dest": dest}
        if ro:
            e["outside"] = 1                             # what a read returns is someone's text
        if name in NOTES:
            e["note"] = NOTES[name]
        if name in UNNAMED:
            e["unnamed"] = UNNAMED[name]
        if name in PARTIAL:
            e["partial"] = PARTIAL[name]
        if name in DEST_IF:
            e["dest_if"] = DEST_IF[name]
        if name in PLAIN:
            e["plain"] = PLAIN[name]
        pay_if = {f: "login" for f in PAY_LOGINS.get(name, ()) if f in props}
        if name in PAY_MENTIONS and "body" in props:
            pay_if["body"] = "mention"
        if pay_if and name not in PAY:
            e["pay_if"] = pay_if
        if name not in SERVED:
            e["hide"] = 1                                # audited, not served by default: hidden (J3 method change)
        else:
            e["reaches_paths"] = name in REACHES_PATHS   # every served tool marked (J19 item 1)
        entries[name] = e
    # the fields each tool's entry doesn't judge: known, if the old map knew or judged them, or this build's audit
    # names them (AUDITED_NEW); a new one that's neither stops the build
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from trigpoint_broker.maps import ToolMap
    from trigpoint_broker.maps import schema_paths
    probe = ToolMap({"server": "github", "tools": entries})
    old = None
    if os.path.exists(map_out):
        with open(map_out) as f:
            old = json.load(f)
    import re
    got = re.search(r"\b[0-9a-f]{40}\b", (old or {}).get("source", ""))
    old_rev = got.group() if got else None
    unaudited = []
    def covered(f, judged):
        # judged: (places, selectors) as ToolMap.judged_paths gives them; a field under a selector isn't covered by
        # it (J7 item 8)
        places, sel = judged
        return f in sel or any(f == j or f.startswith(j + ".") or f.startswith(j + "[]") for j in places)
    for name, e in entries.items():
        judged = probe.judged_paths(name)
        known = [f for f in schema_paths(tools[name].get("inputSchema") or {}) if not covered(f, judged)]
        if old is not None and old_rev != rev:
            oe = (old.get("tools") or {}).get(name) or {}
            was_judged = ToolMap(dict(old, tools={name: oe})).judged_paths(name) if oe.get("class") else (set(), set())
            unaudited.extend("%s.%s" % (name, f) for f in known if f not in (oe.get("known") or []) and
                             not covered(f, was_judged) and f not in AUDITED_NEW.get(name, {}))
        if known:
            e["known"] = known
    if unaudited:
        raise SystemExit("fields the map at %s neither judged nor knew, not audited (AUDITED_NEW): %s" % (
            old_rev, ", ".join(sorted(unaudited))))
    m = {"server": "github", "hosts": ["api.github.com", "uploads.github.com"],
         "source": "github/github-mcp-server %s, pkg/github/__toolsnaps__ (tools/make_github_map.py)" % rev,
         "note": "Destinations from each tool's own input fields. Only the tools GitHub's server serves by default "
                 "are served; every other tool's entry is hidden until an owner audits it and takes hide out, and a "
                 "tool not named here is hidden.",
         "unmapped": "hide",
         "tools": dict(sorted(entries.items()))}
    with open(map_out, "w") as f:
        json.dump(m, f, indent=1, sort_keys=True)
        f.write("\n")
    with open(fixture_out, "w") as f:
        json.dump({"source": "github/github-mcp-server %s, pkg/github/__toolsnaps__ (MIT License: "
                             "github-mcp-server.LICENSE)" % rev, "tools": [tools[n] for n in sorted(tools)]}, f,
                  indent=1, sort_keys=True)
        f.write("\n")
    lost = sorted(n for n in set(PAY_LOGINS) | set(PAY_MENTIONS) if "pay_if" not in entries.get(n, {}))
    if lost:
        raise SystemExit("tools whose Copilot fields the snapshots don't have: %s" % ", ".join(lost))
    missing = sorted(set(SERVED) - set(entries))
    if missing:
        raise SystemExit("served tools the snapshots don't have: %s" % ", ".join(missing))
    print("%d tools, %d mapped, %d served" % (len(tools), len(entries), len(SERVED)))


if __name__ == "__main__":
    main(*sys.argv[1:4])
