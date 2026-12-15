"""Projeção de issues e PRs nos Projects v2 nativos."""

import json
import re

from .contracts import KINDS, ROOT, Invalid, read
from .git_state import load_tree
from .github import APPROVAL_PR, MANAGED, PARENT, GitHubError, marker

STATUS = {
    "AWAITING_APPROVAL": "Awaiting approval",
    "AWAITING_PROVISIONING": "Awaiting provisioning",
    "VERIFIED": "Verified",
    "BLOCKED": "Blocked",
    "DRIFT": "Drift",
    "FAILED": "Failed",
    "REVOKED": "Revoked",
    "EXPIRED": "Expired",
    "DEPENDENCY_RETIRED": "Blocked",
    "REJECTED": "Rejected",
}
COLORS = ("GRAY", "BLUE", "YELLOW", "RED", "GREEN", "PURPLE", "ORANGE", "PINK")


def classification(api, policy, config):
    root = f"repos/{policy['repository']}"
    groups = {"engineering": [], "operations": []}
    by_sha = {}
    _, decisions = load_tree(policy)
    approved = {i["request_sha256"] for i in decisions.values() if i["action"] == "approve"}
    for issue in api.pages(root + "/issues?state=all"):
        if "pull_request" in issue:
            continue
        managed = marker(issue, MANAGED)
        parent = marker(issue, PARENT)
        if managed or parent:
            if managed:
                lines = issue["body"].splitlines()
                kind = issue["title"].partition("]")[0][1:]
                project = issue["title"].split(" / ", 2)[0].split("] ", 1)[-1]
                if len(lines) < 2 or kind not in KINDS or project not in policy["projects"]:
                    raise Invalid("Apresentação do pedido canónico inválida")
                status = next(
                    (
                        STATUS[label["name"][9:]]
                        for label in issue["labels"]
                        if label["name"].startswith("pg-state:") and label["name"][9:] in STATUS
                    ),
                    "Awaiting approval",
                )
                if status == "Awaiting approval" and managed[1] in approved:
                    status = "Awaiting provisioning"
                values = {"Consumer": project, "Contract": kind, "Status": status}
                by_sha[managed[1]] = values
            else:
                project = parent[1]
                children = list(api.pages(f"{root}/issues/{issue['number']}/sub_issues"))
                complete = bool(children) and all(
                    c["state"] == "closed"
                    and c.get("state_reason") == "completed"
                    and marker(c, MANAGED)
                    and any(label["name"] == "pg-state:VERIFIED" for label in c["labels"])
                    for c in children
                )
                state = "closed" if complete else "open"
                if issue["state"] != state:
                    issue = api.send("PATCH", f"{root}/issues/{issue['number']}", {"state": state})
                values = {
                    "Consumer": project,
                    "Contract": "Portfolio",
                    "Status": "Done" if complete else "In Progress",
                }
            groups["operations"].append((issue, values))
        else:
            labels = {label["name"] for label in issue["labels"]}
            if issue["state"] == "closed":
                status = "Done"
            elif "blocked" in labels or any(
                i["state"] != "closed"
                for i in api.pages(f"{root}/issues/{issue['number']}/dependencies/blocked_by")
            ):
                status = "Blocked"
            else:
                status = "In Progress" if issue["assignees"] or "in progress" in labels else "Todo"
            area = config["engineering"]["areas"].get(str(issue["number"]), "General")
            groups["engineering"].append((issue, {"Area": area, "Status": status}))
    for pull in api.pages(root + "/pulls?state=all"):
        marker_value = (pull.get("body") or "").splitlines()[:1]

        match = re.fullmatch(APPROVAL_PR, marker_value[0]) if marker_value else None
        status = (
            "Done" if pull["state"] == "closed" else "Draft" if pull["draft"] else "Awaiting review"
        )
        if match and match[1] in by_sha:
            groups["operations"].append((pull, by_sha[match[1]] | {"Status": status}))
        else:
            groups["engineering"].append((pull, {"Area": "General", "Status": status}))
    return groups


def paged_graph(graph, query, owner_path, **params):
    cursor = None
    while True:
        response = graph.graphql(query, cursor=cursor, **params)
        for key in owner_path:
            response = response[key]
        yield from response["nodes"]
        if not response["pageInfo"]["hasNextPage"]:
            return
        cursor = response["pageInfo"]["endCursor"]


def details(graph, project):
    return graph.graphql(
        """
       query($id:ID!){node(id:$id){... on ProjectV2{id title number public readme url
       repositories(first:100){nodes{id}}
       views(first:100){nodes{id name layout filter groupByFields(first:20){
         nodes{... on ProjectV2Field{id} ... on ProjectV2SingleSelectField{id}}
       }}}
       fields(first:100){nodes{... on ProjectV2Field{id databaseId name}
          ... on ProjectV2SingleSelectField{id databaseId name options{id name color description}}}}
       }}}""",
        id=project,
    )["node"]


def ensure_project(graph, owner, repo_id, title, lane):
    user = graph.graphql("query($login:String!){user(login:$login){id}}", login=owner)["user"]["id"]
    marker_text = f"<!-- postgresql-manager-project:{lane} -->"
    matching = [
        p
        for p in paged_graph(
            graph,
            """
        query($owner:ID!,$cursor:String){node(id:$owner){... on User{
          projectsV2(first:100,after:$cursor){nodes{id title readme} pageInfo{hasNextPage endCursor}}
        }}}""",
            ("node", "projectsV2"),
            owner=user,
        )
        if p["title"] == title or marker_text in (p["readme"] or "")
    ]
    if len(matching) > 1:
        raise GitHubError("Mais de um Project com a mesma identidade")
    if matching:
        project = matching[0]["id"]
    else:
        project = graph.graphql(
            """
            mutation($owner:ID!,$title:String!){createProjectV2(input:{ownerId:$owner,title:$title})
            {projectV2{id}}}""",
            owner=user,
            title=title,
        )["createProjectV2"]["projectV2"]["id"]
    observed = details(graph, project)
    if observed["public"] or marker_text != observed["readme"] or title != observed["title"]:
        graph.graphql(
            """
            mutation($id:ID!,$title:String!,$readme:String!){
            updateProjectV2(input:{projectId:$id,title:$title,public:false,readme:$readme}){projectV2{id}}
            }""",
            id=project,
            title=title,
            readme=marker_text,
        )
    if repo_id not in {r["id"] for r in observed["repositories"]["nodes"]}:
        graph.graphql(
            """
            mutation($project:ID!,$repo:ID!){linkProjectV2ToRepository(input:{projectId:$project,repositoryId:$repo})
            {clientMutationId}}""",
            project=project,
            repo=repo_id,
        )
    return user, details(graph, project)


def fields(project):
    return {f["name"]: f for f in project["fields"]["nodes"] if f and "name" in f}


def ensure_field(graph, project, name, wanted):
    field = fields(project).get(name)
    if field and "options" not in field:
        raise GitHubError(f"Campo {name} existe com tipo diferente")
    existing = field["options"] if field else []
    missing = [v for v in wanted if v.casefold() not in {r["name"].casefold() for r in existing}]
    if not missing:
        return project
    options = existing + [
        {"name": value, "color": COLORS[i % len(COLORS)], "description": ""}
        for i, value in enumerate(missing, len(existing))
    ]
    if field:
        graph.graphql(
            """
            mutation($id:ID!,$options:[ProjectV2SingleSelectFieldOptionInput!]!){
            updateProjectV2Field(input:{fieldId:$id,singleSelectOptions:$options}){
            projectV2Field{... on ProjectV2SingleSelectField{id}}}}""",
            id=field["id"],
            options=options,
        )
    else:
        graph.graphql(
            """
            mutation($id:ID!,$name:String!,$options:[ProjectV2SingleSelectFieldOptionInput!]!){
            createProjectV2Field(input:{projectId:$id,name:$name,dataType:SINGLE_SELECT,singleSelectOptions:$options}){
            projectV2Field{... on ProjectV2SingleSelectField{id}}}}""",
            id=project["id"],
            name=name,
            options=options,
        )
    return details(graph, project["id"])


def ensure_view(graph, owner, project, view):
    by_name = fields(project)
    groups = [by_name[k] for k in view["group_by"]]
    existing = next((v for v in project["views"]["nodes"] if v["name"] == view["name"]), None)
    if existing is None:
        graph.send(
            "POST",
            f"users/{owner}/projectsV2/{project['number']}/views",
            {
                "name": view["name"],
                "layout": view["layout"],
                "filter": view["filter"],
                "group_by": [f["databaseId"] for f in groups],
                "visible_fields": [
                    f["databaseId"]
                    for k, f in by_name.items()
                    if k
                    in {"Title", "Status", "Milestone", "Area", "Consumer", "Contract", "Assignees"}
                ],
            },
            api_version="2026-03-10",
        )
    else:
        expected = [g["id"] for g in groups]
        if [g["id"] for g in existing["groupByFields"]["nodes"]] != expected:
            raise GitHubError(f"Vista {view['name']} precisa correção manual do agrupamento")
        layout = view["layout"].upper() + "_LAYOUT"
        if existing["layout"] != layout or (existing["filter"] or "") != view["filter"]:
            graph.graphql(
                """
              mutation($id:ID!,$layout:ProjectV2ViewLayout,$filter:String!){
              updateProjectV2View(input:{viewId:$id,layout:$layout,filter:$filter}){projectV2View{id}}}
            """,
                id=existing["id"],
                layout=layout,
                filter=view["filter"],
            )


def project_cards(graph, project):
    cards = paged_graph(
        graph,
        """
      query($id:ID!,$cursor:String){node(id:$id){... on ProjectV2{
         items(first:100,after:$cursor){nodes{id isArchived content{... on Issue{id}
                   ... on PullRequest{id}} fieldValues(first:40){nodes{
                   ... on ProjectV2ItemFieldSingleSelectValue{name field{... on ProjectV2SingleSelectField{name}}}
                }}} pageInfo{hasNextPage endCursor}}
      }}}""",
        ("node", "items"),
        id=project,
    )
    return {c["content"]["id"]: c for c in cards if (c.get("content") or {}).get("id")}


def sync_cards(graph, project, wanted):
    id_ = project["id"]
    cards = project_cards(graph, id_)
    available = fields(project)
    for issue, values in wanted:
        node = issue["node_id"]
        card = cards.get(node)
        if card is None:
            item = graph.graphql(
                """
                mutation($p:ID!,$i:ID!){addProjectV2ItemById(input:{projectId:$p,contentId:$i}){item{id}}}
                """,
                p=id_,
                i=node,
            )["addProjectV2ItemById"]["item"]["id"]
            observed = {}
        else:
            item = card["id"]
            if card["isArchived"]:
                graph.graphql(
                    """
                    mutation($p:ID!,$i:ID!){unarchiveProjectV2Item(input:{projectId:$p,itemId:$i}){clientMutationId}}
                    """,
                    p=id_,
                    i=item,
                )
            observed = {
                v["field"]["name"]: v["name"]
                for v in card["fieldValues"]["nodes"]
                if v.get("field")
            }
        for name, value in values.items():
            if observed.get(name, "").casefold() == value.casefold():
                continue
            field = available[name]
            option = next(
                o["id"] for o in field["options"] if o["name"].casefold() == value.casefold()
            )
            graph.graphql(
                """
                mutation($p:ID!,$i:ID!,$f:ID!,$o:String!){updateProjectV2ItemFieldValue(
                input:{projectId:$p,itemId:$i,fieldId:$f,value:{singleSelectOptionId:$o}}){projectV2Item{id}}}
                """,
                p=id_,
                i=item,
                f=field["id"],
                o=option,
            )
    seen = project_cards(graph, id_)
    for issue, values in wanted:
        card = seen.get(issue["node_id"])
        actual = (
            {
                v["field"]["name"]: v["name"].casefold()
                for v in card["fieldValues"]["nodes"]
                if v.get("field")
            }
            if card
            else {}
        )
        if (
            not card
            or card["isArchived"]
            or any(actual.get(k) != v.casefold() for k, v in values.items())
        ):
            raise GitHubError("Projeção GitHub Projects ainda não confirmada")


def sync_projects(api, graph, policy):
    config = read(ROOT / "policies/projects.json")
    grouped = classification(api, policy, config)
    repo_id = api.get(f"repos/{policy['repository']}")["node_id"]
    for lane, cards in grouped.items():
        spec = config[lane]
        _, project = ensure_project(graph, config["owner"], repo_id, spec["title"], lane)
        wanted = {
            "Status": sorted(
                {"Todo", "In Progress", "Done", "Awaiting review", "Draft", *STATUS.values()}
            )
        }
        if lane == "engineering":
            wanted["Area"] = sorted({"General", *spec["areas"].values()})
        else:
            wanted.update(
                Contract=[*KINDS, "Portfolio"],
                Consumer=sorted({"Unspecified", *policy["projects"]}),
            )
        for name, options in wanted.items():
            if options:
                project = ensure_field(graph, project, name, options)
        sync_cards(graph, project, cards)
        for view in spec["views"]:
            if set(view["group_by"]) <= set(fields(project)):
                ensure_view(graph, config["owner"], project, view)
        print(json.dumps({"project": project["url"], "cards": len(cards)}))
