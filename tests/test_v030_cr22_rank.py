"""
Judge tests for v0.3.0, CR-22, section "Rank" (R1 to R8).

The worst error is a principal with real access that ranks too low. Thus
these tests look for each way into the new last tier that the contract does
not allow.

No test calls Azure, Microsoft Graph or a model.

How the judge reads the contract (judge choices, for the builder):
- R2 "a read_only bucket with another basis": also the basis None and a
  basis that ARRI does not know keep the tier "other".
- R5: a NotActions entry that removes only a part of a wildcard is not
  tested. ARRI keeps such a wildcard, and thus the higher rank.
- R3 "the CLI role table": the roles of the last tier come after each role
  of the tier "other".
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parent / "fixtures" / "cr22" / "judge_support.py"
_NAME = "_arri_judge_cr22_support"
if _NAME in sys.modules:
    c22 = sys.modules[_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_NAME, _PATH)
    c22 = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = c22
    _spec.loader.exec_module(c22)

cs, js, pid = c22.cs, c22.js, c22.pid
S1, S2 = c22.S1, c22.S2
TIERS = ("change_access", "full_control", "limited_change_access", "other", "read_only")


def _block(*actions, data=(), but=()) -> dict:
    return {"actions": list(actions), "dataActions": list(data), "notActions": list(but)}


# The roles of the tests: the ID, the permissions, the bucket and the tier.
ROLES = {
    pid("c0"): ("judge-only-reads", _block("*/read"), "read_only", "read_only"),
    pid("c1"): ("judge-two-reads", _block("Microsoft.Compute/virtualMachines/read", "Microsoft.Storage/storageAccounts/read"), "read_only", "read_only"),
    pid("c2"): ("judge-read-and-support", _block("*/read", "Microsoft.Support/*"), "read_only", "other"),
    pid("c3"): ("judge-read-and-search", _block("*/read", "Microsoft.OperationalInsights/workspaces/search/action"), "read_only", "other"),
    pid("c4"): ("judge-read-and-data-read", _block("*/read", data=["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"]), "data_read", "other"),
    pid("c5"): ("judge-read-and-tags", _block("*/read", "Microsoft.Resources/tags/write"), "resource_control_narrow", "other"),
}


# R5: the packaged roles that only read, but can read a secret.
R5_PACKAGED = {
    "Azure Front Door Secret Reader",
    "Container Registry Connected Registry Reader",
    "Container Registry Credential Set Reader",
    "SSH PublicKeys Reader Role",
}
# R6: these roles, and the packaged roles with a wildcard read.
R6_PACKAGED = R5_PACKAGED | {
    "API Management Workspace Reader",
    "App Configuration Reader",
    "Azure Center for SAP solutions reader",
    "Azure File Sync Reader",
    "Azure Managed Redis Reader",
    "Azure impact-insight reader",
    "Connector Namespace Reader",
    "Container Apps Jobs Reader",
    "CrossConnectionReader",
    "Domain Services Reader",
    "Elastic SAN Reader",
    "Foundry Local Reader",
    "Landing Zone Account Reader",
    "Online Experimentation Reader",
    "PlayFab Reader",
    "Playwright Workspace Reader",
    "ProviderHub Reader",
    "Relationship Reader",
    "Template Spec Reader",
}


def _tenant():
    roles = {guid: cs.custom(name, block) for guid, (name, block, _, _) in ROLES.items()}
    return cs.CondTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two")], roles)


# ===========================================================================
# R1. The tier
# ===========================================================================


def test_r1_tier_constants() -> None:
    from arri import risk_model as rm

    assert rm.TIER_READ_ONLY == "read_only"
    assert tuple(rm.TIER_ORDER) == TIERS, rm.TIER_ORDER
    assert rm.TIER_LABELS["read_only"] == "read only", rm.TIER_LABELS
    assert list(rm.TIER_BUCKETS) == ["change_access", "full_control"], f"R1: TIER_BUCKETS changed: {rm.TIER_BUCKETS}"


# ===========================================================================
# R2. When an assignment gets the tier
# ===========================================================================


def test_r2_access_tier_with_one_argument_stays() -> None:
    from arri import risk_model as rm

    want = {"privilege_escalation": "change_access", "resource_control_broad": "full_control"}
    got = {b: rm.access_tier(b) for b in rm.CAPABILITY_BUCKETS}
    assert got == {b: want.get(b, "other") for b in rm.CAPABILITY_BUCKETS}, f"R2: {got}"


def test_r2_checked_tier_needs_the_bucket_and_the_basis() -> None:
    from arri import risk_model as rm

    for bucket in rm.CAPABILITY_BUCKETS:
        for basis in ("microsoft_rule", "microsoft_documented", "tool_judgment", "judge-unknown-basis", "", None):
            got = rm.checked_tier(bucket, None, basis)
            want = "read_only" if (bucket, basis) == ("read_only", "microsoft_rule") else rm.access_tier(bucket)
            assert got == want, f"R2: {bucket} with the basis {basis!r} gives {got}, not {want}"
        assert rm.checked_tier(bucket, None) == rm.access_tier(bucket), f"R2: {bucket} without a basis"


def test_r2_each_role_by_its_permissions(monkeypatch, tmp_path) -> None:
    t = _tenant()
    for i, guid in enumerate(ROLES, 1):
        t.add(c22.P(i), "User", ROLES[guid][0], js.sub_scope(S1), role_guid=guid)
    run = cs.scan(monkeypatch, tmp_path, t)
    for i, (name, _, bucket, tier) in enumerate(ROLES.values(), 1):
        a = cs.first_assignment(run, c22.P(i))
        assert (a["classification"], a["access_tier"]) == (bucket, tier), f"R2: {name}: {a}"


def test_r2_packaged_reader_roles_by_their_actions() -> None:
    """
    The judge reads the permissions of each packaged role without the ARRI
    classifier. A role with an action that does not end with /read, or with
    a data action, never gets the last tier.
    """
    from arri import risk_model as rm
    from arri.role_taxonomy_generator import explain_role_basis

    last, wrong = [], []
    for role in js.builtin_roles().values():
        blocks = role["permissions"]
        reads = all(a.lower().endswith("/read") for b in blocks for a in b.get("actions") or [])
        data = any(b.get("dataActions") for b in blocks)
        some = any(b.get("actions") for b in blocks)
        out = explain_role_basis(role)
        tier = rm.checked_tier(out["bucket"], None, out["basis"])
        if tier == "read_only":
            last.append(role["roleName"])
            # A NotActions entry can remove the other actions of a role.
            if data or not some or (not reads and not any(b.get("notActions") for b in blocks)):
                wrong.append(role["roleName"])
        elif reads and some and not data and role["roleName"] not in R6_PACKAGED:
            wrong.append(role["roleName"])
    assert not wrong, f"R2: the tier of these packaged roles is wrong: {wrong}"
    assert "Reader" in last and "Monitoring Reader" not in last, "R2: Reader or Monitoring Reader has the wrong tier"


def test_r2_tool_judgment_at_a_resource_is_above_reader_at_root(monkeypatch, tmp_path) -> None:
    t = cs.CondTenant([(S1, "judge-sub-one")])
    t.add(c22.P(1), "User", "Reader", "/", visible_in=[S1])
    t.add(c22.P(2), "User", "Monitoring Reader", js.sub_scope(S1, "rg-a", "Microsoft.KeyVault/vaults/kv-judge"))
    t.add(c22.P(3), "User", "UNKNOWN", js.sub_scope(S1, "rg-b"))
    run = cs.scan(monkeypatch, tmp_path, t)
    got = [(p["principal_id"], p["access_tier"], p["rank"]) for p in run.result["principals"]]
    assert got == [(c22.P(3), "other", 1), (c22.P(2), "other", 2), (c22.P(1), "read_only", 3)], f"R2: {got}"


def test_r2_an_unknown_role_is_never_read_only(monkeypatch, tmp_path) -> None:
    t = cs.CondTenant([(S1, "judge-sub-one")])
    t.add(c22.P(1), "User", "UNKNOWN", js.sub_scope(S1))
    a = cs.first_assignment(cs.scan(monkeypatch, tmp_path, t), c22.P(1))
    assert (a["classification"], a["access_tier"]) == ("custom_or_unknown", "other"), f"R2: {a}"


def test_r2_a_role_from_the_taxonomy_file_stays_other() -> None:
    """The file says read_only, but ARRI did not see the permissions."""
    from arri import main
    from arri import risk_model as rm

    records = [type("Record", (), {"role_name": "judge-file-role"})()]
    _, _, classes = main.build_runtime_taxonomy(records, [], {"judge-file-role": "read_only"})
    out = classes["judge-file-role"]
    assert (out["bucket"], out["classification_source"]) == ("read_only", "taxonomy_file"), out
    assert rm.checked_tier(out["bucket"], None, out["basis"]) == "other", f"R2: {out}"


def test_r2_a_scan_with_a_role_from_the_taxonomy_file(monkeypatch, tmp_path) -> None:
    """The definition of the role is not in the reply. Only the file knows its name."""
    from arri import main

    real = main.build_runtime_taxonomy

    def without_definitions(records, definitions, taxonomy):
        return real(records, [], taxonomy)

    monkeypatch.setattr(main, "build_runtime_taxonomy", without_definitions)
    t = cs.CondTenant([(S1, "judge-sub-one")])
    t.add(c22.P(1), "User", "Reader", js.sub_scope(S1))
    run = cs.scan(monkeypatch, tmp_path, t)
    a = cs.first_assignment(run, c22.P(1))
    assert (a["classification"], a["classification_source"]) == ("read_only", "taxonomy_file"), f"judge: {a}"
    assert a["access_tier"] == "other", f"R2: {a}"
    assert [r["access_tier"] for r in run.result["role_classifications"]] == ["other"], "R3: the role level"


# ===========================================================================
# R3. Where ARRI uses the tier
# ===========================================================================


def test_r3_a_principal_needs_the_tier_on_each_assignment(monkeypatch, tmp_path) -> None:
    t = cs.CondTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two")])
    # P1: only Reader. P2: Reader at a wide scope and one other role at a small scope.
    t.add(c22.P(1), "User", "Reader", js.sub_scope(S1))
    t.add(c22.P(1), "User", "Reader", js.sub_scope(S2))
    t.add(c22.P(2), "User", "Reader", "/", visible_in=[S1, S2])
    t.add(c22.P(2), "User", "Monitoring Reader", js.sub_scope(S1, "rg-a"))
    t.add(c22.P(3), "User", "Reader", js.sub_scope(S1))
    t.add(c22.P(3), "User", "Contributor", js.sub_scope(S1, "rg-a"))
    run = cs.scan(monkeypatch, tmp_path, t)
    got = {p["principal_id"]: (p["access_tier"], p["breadth"], p["spread"], p["rank"]) for p in run.result["principals"]}
    assert got == {
        c22.P(3): ("full_control", "resource_group", 1, 1),
        c22.P(2): ("other", "resource_group", 1, 2),
        c22.P(1): ("read_only", "subscription", 2, 3),
    }, f"R3: {got}"
    mixed = run.principal(c22.P(2))
    assert [a["role_name"] for a in mixed["assignments"]] == ["Monitoring Reader", "Reader"], "R3: the assignment order"
    assert mixed["access_summary"] == "Monitoring Reader at resource group scope", f"R3: {mixed['access_summary']}"
    assert run.principal(c22.P(1))["access_summary"] == "Reader at subscription scope on 2 scopes"


def test_r3_role_level_tier(monkeypatch, tmp_path) -> None:
    t = _tenant()
    for i, guid in enumerate(ROLES, 1):
        t.add(c22.P(i), "User", ROLES[guid][0], js.sub_scope(S1), role_guid=guid)
    want = {name: tier for name, _, _, tier in ROLES.values()}
    run = cs.scan(monkeypatch, tmp_path, t)
    for source, data, key in (("result", run.result, "role_name"), ("report", run.report, "role")):
        got = {r[key]: r["access_tier"] for r in data["role_classifications"]}
        assert got == want, f"R3: {source}: {got}"
    for name, tier in want.items():
        assert cs.explain(monkeypatch, t, name)["access_tier"] == tier, f"R3: explain_role of {name}"


def test_r3_cli_role_table_order(monkeypatch, tmp_path, capsys) -> None:
    """The role table gives the last tier after the tier "other"."""
    t = cs.CondTenant([(S1, "judge-sub-one")])
    for i, role in enumerate(("Reader", "Storage Blob Data Reader", "Owner", "Monitoring Reader"), 1):
        t.add(c22.P(i), "User", role, js.sub_scope(S1))
    out = js.run_cli_fake(monkeypatch, tmp_path, capsys, t, cs.graph_for(t)).out
    lines = [line for line in out.splitlines() if re.match(r"^(Reader|Storage Blob Data Reader|Owner|Monitoring Reader)\s{2,}", line)]
    roles = [re.split(r"\s{2,}", line)[0] for line in lines]
    assert sorted(roles) == ["Monitoring Reader", "Owner", "Reader", "Storage Blob Data Reader"], f"judge: {lines}"
    assert (roles[0], roles[-1]) == ("Owner", "Reader"), f"R3: the order of the role table is {roles}"


def test_r3_label_in_each_output(monkeypatch, tmp_path) -> None:
    run = js.run_demo_analysis(monkeypatch, tmp_path)
    last = [p["display_name"] for p in run.result["principals"] if p["access_tier"] == "read_only"]
    assert "demo-auditor" in last and "demo-reader" in last, f"R3: the demo: {last}"
    tail = [p["display_name"] for p in run.result["principals"]][-len(last):]
    assert tail == last, f"R3: the last tier is not at the end: {tail}"
    assert "demo-auditors" not in last, "R2: Monitoring Reader has a support-ticket action"
    text = js.joined(js.pdf_texts(monkeypatch, run.report_path))
    assert "read only" in text, "R3: the PDF does not show the label"


def test_r3_subscription_columns_do_not_change(monkeypatch, tmp_path) -> None:
    run = js.run_demo_analysis(monkeypatch, tmp_path)
    (prod,) = [s for s in run.result["subscriptions"] if s["id"] == S1]
    assert (prod["principal_count"], prod["change_access_principals"], prod["full_control_principals"]) == (13, 1, 3), prod


def test_r3_mcp_taxonomy_lists_the_tier_with_no_bucket() -> None:
    data = json.loads(cs.mcp(lambda c: c.read_resource("azure-rbac://taxonomy"))[0].text)
    assert [t["name"] for t in data["tiers"]] == list(TIERS), data["tiers"]
    assert data["tiers"][-1] == {"name": "read_only", "label": "read only", "bucket": None}, data["tiers"][-1]


# ===========================================================================
# R4. The texts
# ===========================================================================


def test_r4_ranking_text_is_exact(monkeypatch, tmp_path) -> None:
    from arri import risk_model

    assert risk_model.RANKING_BASIS_TEXT == cs.RANKING_TEXT, f"R4: {risk_model.RANKING_BASIS_TEXT}"
    run = js.run_demo_analysis(monkeypatch, tmp_path)
    assert run.report["metadata"]["ranking"]["basis_text"] == cs.RANKING_TEXT
    assert cs.RANKING_TEXT in js.joined(js.pdf_texts(monkeypatch, run.report_path)), "R4: the PDF"


def test_r4_mcp_texts_name_the_last_tier() -> None:
    from arri import mcp_server

    tools = {t.name: c22.flat(t.description or "") for t in cs.mcp(lambda c: c.list_tools())}
    texts = {"the server text": c22.flat(mcp_server.mcp.instructions or ""), "most_access": tools["azure_rbac_most_access"]}
    for label, text in texts.items():
        assert re.search(r"\bother\b.{0,160}\b(read[ -]only|only read|can read)\b", text, re.I), (
            f"R4: {label} does not give the read only tier after the tier other: {text}"
        )


def test_r4_readme_names_the_last_tier() -> None:
    section = re.search(r"(?ms)^## How ARRI ranks\n(.*?)(?=^## |\Z)", c22.readme())
    assert section, "R4: the README has no section 'How ARRI ranks'"
    (key1,) = [line for line in section.group(1).splitlines() if line.startswith("1. **Tier:**")]
    assert re.search(r"read[ -]only|only read", key1, re.I), f"R4: key 1 does not name the read only tier: {key1}"


@pytest.mark.parametrize("path", ["README.md", "src/arri"])
def test_r4_no_old_statement_stays(path) -> None:
    """The old text said that ARRI reads the assignments "as assigned"."""
    root = c22.ROOT / path
    files = [root] if root.is_file() else [p for p in root.rglob("*") if p.suffix in (".py", ".js", ".html")]
    old = [str(p.name) for p in files if "role assignments as assigned: it does not" in c22.flat(p.read_text(encoding="utf-8"))]
    assert not old, f"R4: the old ranking text is in {old}"


# ===========================================================================
# R5 to R7. A read that can return a secret
# ===========================================================================

DOCUMENTED_READS = [
    "microsoft.documentdb/databaseaccounts/readonlykeys/read",
    "microsoft.web/sites/functions/masterkey/read",
    "microsoft.web/sites/functions/token/read",
    "microsoft.web/sites/hostruntime/functions/keys/read",
    "microsoft.web/sites/hostruntime/host/_master/read",
    "microsoft.web/sites/publishxml/read",
    "microsoft.web/sites/config/web/connectionstrings/read",
    "microsoft.operationalinsights/workspaces/sharedkeys/read",
    "microsoft.operationalinsights/workspaces/listkeys/read",
    "microsoft.network/connections/sharedkey/read",
    "microsoft.logic/workflows/accesskeys/read",
    "microsoft.machinelearningservices/workspaces/listnotebookkeys/read",
    "microsoft.devtestlab/labs/secrets/read",
    "microsoft.insights/components/apikeys/read",
]
WORD_READS = [
    f"Microsoft.JudgeProvider/things/{part}/read"
    for part in (
        "adminKey", "SecretStore", "tokenInfo", "credentialSets", "adminPassword", "connectionStringList", "publishXml",
        "_master", "listAccountSas", "sas", "getSasUrl", "sasUrlList",
    )
] + ["Microsoft.JudgeProvider/getSas/things/read"]
WIDE_READS = [
    "Microsoft.DocumentDB/*/read",
    "Microsoft.Web/*/read",
    "Microsoft.Web/sites/*/read",
    "Microsoft.Compute/*/read",
    "Microsoft.Network/virtualNetworks/*/read",
    "Microsoft.JudgeProvider/things/*/parts/read",
    "Microsoft.JudgeProvider/thi*/read",
    "Microsoft.*/read",
    "*/workspaces/read",
    "*/workspaces/*/read",
    "*/*/read",
    "Microsoft.Authorization/roleAssignments/*/read",
    "Microsoft.Authorization/*/*/read",
]
PLAIN_READS = [
    "*/read",
    "Microsoft.Authorization/*/read",
    "Microsoft.Authorization/roleAssignments/read",
    "Microsoft.Compute/virtualMachines/read",
    "Microsoft.Storage/storageAccounts/read",
    "Microsoft.Web/sites/read",
    "Microsoft.DocumentDB/databaseAccounts/read",
    "Microsoft.JudgeProvider/sasquatches/read",
    "Microsoft.JudgeProvider/compass/read",
]
# R7: the word is in the provider name only.
PROVIDER_WORD_READS = [
    "Microsoft.KeyVault/vaults/read",
    "Microsoft.JudgeSecrets/things/read",
    "Microsoft.JudgeTokens/things/read",
    "Microsoft.JudgeCredentials/things/read",
    "Microsoft.JudgePassword/things/read",
    "Microsoft.JudgeSas/things/read",
    "Microsoft.JudgeSasUrl/things/read",
]


def _basis(*actions, but=()) -> dict:
    from arri.role_taxonomy_generator import explain_role_basis

    return explain_role_basis(cs.custom("judge-role", _block(*actions, but=but)))


def _check_r5(out: dict, action: str) -> None:
    from arri import risk_model as rm

    got = (out["bucket"], out["basis"], out["source"], out["trigger"].lower())
    assert got == ("read_only", "tool_judgment", None, action.lower()), f"R5: {action}: {out}"
    assert rm.checked_tier(out["bucket"], None, out["basis"]) == "other", f"R5: {action}: {out}"


@pytest.mark.parametrize("action", DOCUMENTED_READS + WORD_READS)
def test_r5_a_read_that_can_return_a_secret(action) -> None:
    _check_r5(_basis(action), action)
    # The trigger is that action, also behind harmless reads and behind */read.
    _check_r5(_basis("*/read", "Microsoft.Compute/virtualMachines/read", action), action)
    _check_r5(_basis("*/read", action.upper()), action)


def _check_last(*actions, but=()) -> None:
    from arri import risk_model as rm

    out = _basis(*actions, but=but)
    assert (out["bucket"], out["basis"]) == ("read_only", "microsoft_rule"), f"{actions}: {out}"
    assert rm.checked_tier(out["bucket"], None, out["basis"]) == "read_only", f"{actions}: {out}"


@pytest.mark.parametrize("action", PLAIN_READS)
def test_r5_an_other_read_stays_in_the_last_tier(action) -> None:
    _check_last(action)
    _check_last(action.upper())


@pytest.mark.parametrize("action", WIDE_READS)
def test_r6_a_wildcard_read_is_not_in_the_last_tier(action) -> None:
    _check_r5(_basis(action), action)
    _check_r5(_basis("*/read", "Microsoft.Authorization/*/read", action), action)


def test_r6_the_two_wildcards_that_stay_in_the_last_tier() -> None:
    _check_last("*/read", "Microsoft.Authorization/*/read", "Microsoft.Compute/virtualMachines/read")
    # The NotActions entry removes the other wildcard.
    _check_last("Microsoft.Compute/disks/read", "Microsoft.Web/*/read", but=["Microsoft.Web/*"])


def _wider(action: str) -> list[str]:
    """Each wildcard that has * in place of one or more path parts, and includes the operation."""
    parts = action.split("/")[:-1]
    found = {"/".join([*parts[:a], "*", *parts[b:], "read"]) for a in range(len(parts)) for b in range(a + 1, len(parts) + 1)}
    return sorted(found - {"*/read", "microsoft.authorization/*/read"})


@pytest.mark.parametrize("action", DOCUMENTED_READS)
def test_r6_a_wildcard_never_has_a_lower_tier_than_its_operation(action) -> None:
    from arri import risk_model as rm

    def place(*actions) -> int:
        out = _basis(*actions)
        return rm.TIER_ORDER.index(rm.checked_tier(out["bucket"], None, out["basis"]))

    exact = place(action)
    low = [w for w in _wider(action) if place(w) > exact or place("*/read", w) > exact]
    assert not low, f"R6: these wildcards have a lower tier than {action}: {low}"


@pytest.mark.parametrize("action", PROVIDER_WORD_READS)
def test_r7_a_word_in_the_provider_name_does_not_count(action) -> None:
    _check_last(action)


@pytest.mark.parametrize("action", ["Microsoft.KeyVault/vaults/secrets/read", "Microsoft.KeyVault/vaults/keys/read", "Microsoft.JudgeSas/listSas/read"])
def test_r7_a_word_after_the_provider_name_counts(action) -> None:
    _check_r5(_basis("Microsoft.KeyVault/vaults/read", action), action)


def test_r5_only_the_actions_that_stay_count() -> None:
    key = "Microsoft.OperationalInsights/workspaces/sharedKeys/read"
    assert _basis("Microsoft.Compute/virtualMachines/read", key, but=[key])["basis"] == "microsoft_rule", "R5: the NotActions entry"
    assert _basis("*/read", but=[key])["basis"] == "microsoft_rule", "R5: */read with a NotActions entry"


def test_r6_the_packaged_roles() -> None:
    """The judge finds the roles that only read without the ARRI classifier."""
    from arri import risk_model as rm
    from arri.role_taxonomy_generator import explain_role_basis

    tiers = {}
    for role in js.builtin_roles().values():
        blocks = role["permissions"]
        out = explain_role_basis(role)
        reads = all(a.lower().endswith("/read") for b in blocks for a in b.get("actions") or [])
        if out["bucket"] == "read_only" and reads:
            tiers[role["roleName"]] = rm.checked_tier(out["bucket"], None, out["basis"])
    moved = {name for name, tier in tiers.items() if tier == "other"}
    assert len(R6_PACKAGED) == 23, "judge: the list of the contract has 23 roles"
    assert moved == R6_PACKAGED, f"R6: {sorted(moved ^ R6_PACKAGED)}"
    last = [name for name, tier in tiers.items() if tier == "read_only"]
    assert len(last) == 45 and "Reader" in last, f"R6: {len(last)} packaged roles have the tier read only"


def _secret_tenant():
    """Reader at wide scopes, and roles that can read a secret at small scopes."""
    secret, wide, plain = pid("d0"), pid("d1"), pid("d2")
    t = cs.CondTenant(
        [(S1, "judge-sub-one")],
        {
            secret: cs.custom("judge-cosmos-keys", _block("*/read", "Microsoft.DocumentDB/databaseAccounts/readonlykeys/read")),
            wide: cs.custom("judge-web-reads", _block("Microsoft.Web/*/read")),
            plain: cs.custom("judge-compute-reads", _block("Microsoft.Compute/virtualMachines/read")),
        },
    )
    t.add(c22.P(1), "User", "Reader", js.mg_scope("judge-mg"), visible_in=[S1])
    t.add(c22.P(2), "User", "judge-cosmos-keys", js.sub_scope(S1, "rg-a"), role_guid=secret)
    t.add(c22.P(3), "User", "judge-web-reads", js.mg_scope("judge-mg"), visible_in=[S1], role_guid=wide)
    t.add(c22.P(4), "User", "judge-compute-reads", js.mg_scope("judge-mg"), visible_in=[S1], role_guid=plain)
    t.add(c22.P(5), "User", "Reader", js.sub_scope(S1, "rg-a"))
    t.add(c22.P(6), "User", "SSH PublicKeys Reader Role", js.sub_scope(S1, "rg-a"))
    return t


def test_r5_rank_at_a_management_group_and_a_resource_group(monkeypatch, tmp_path) -> None:
    """A role that can read a secret on one resource group ranks above Reader on a management group."""
    run = cs.scan(monkeypatch, tmp_path, _secret_tenant())
    want = {
        c22.P(3): ("other", "management_group", 1),
        c22.P(2): ("other", "resource_group", 2),
        c22.P(6): ("other", "resource_group", 2),
        c22.P(1): ("read_only", "management_group", 4),
        c22.P(4): ("read_only", "management_group", 4),
        c22.P(5): ("read_only", "resource_group", 6),
    }
    got = {p["principal_id"]: (p["access_tier"], p["breadth"], p["rank"]) for p in run.result["principals"]}
    assert got == want, f"R5: {got}"
    saved = {p["id"]: (p["access_tier"], p["breadth"], p["rank"]) for p in run.report["principals"]}
    assert saved == want, f"R5: the report: {saved}"


def test_r6_rank_of_a_wildcard_and_of_its_operation(monkeypatch, tmp_path) -> None:
    """At the same scope, the two roles have the same rank. At a wider scope, the wildcard is above."""
    exact, wide, reader = pid("d3"), pid("d4"), pid("d5")
    roles = {
        exact: cs.custom("judge-exact", _block("Microsoft.Cdn/profiles/secrets/read")),
        wide: cs.custom("judge-wide", _block("Microsoft.Cdn/*/read")),
        reader: cs.custom("judge-reader", _block("*/read", "Microsoft.Authorization/*/read")),
    }
    t = cs.CondTenant([(S1, "judge-sub-one")], roles)
    t.add(c22.P(1), "User", "judge-exact", js.sub_scope(S1, "rg-a"), role_guid=exact)
    t.add(c22.P(2), "User", "judge-wide", js.sub_scope(S1, "rg-a"), role_guid=wide)
    t.add(c22.P(3), "User", "judge-wide", js.mg_scope("judge-mg"), visible_in=[S1], role_guid=wide)
    t.add(c22.P(4), "User", "judge-reader", js.mg_scope("judge-mg"), visible_in=[S1], role_guid=reader)
    run = cs.scan(monkeypatch, tmp_path, t)
    got = {p["principal_id"]: (p["access_tier"], p["rank"]) for p in run.result["principals"]}
    assert got == {
        c22.P(3): ("other", 1),
        c22.P(1): ("other", 2),
        c22.P(2): ("other", 2),
        c22.P(4): ("read_only", 4),
    }, f"R6: {got}"


def test_r5_explain_role_gives_the_action(monkeypatch) -> None:
    out = cs.explain(monkeypatch, _secret_tenant(), "judge-cosmos-keys")
    assert (out["access_tier"], out["basis"]) == ("other", "tool_judgment"), out
    assert "readonlykeys" in json.dumps(out).lower()


def test_r5_readme_tells_the_limit_of_reader() -> None:
    parts = [c22.flat(p) for p in re.split(r"\n(?=- )|\n\n", c22.readme())]
    hits = [p for p in parts if "`*/read`" in p and re.search(r"\bkeys?\b", p) and re.search(r"not test", p) and "Reader" in p]
    assert hits, "R5: Known limits does not say that */read also matches operations that read keys"


def test_r8_readme_tells_the_rule_of_the_wildcards_and_of_the_words() -> None:
    text = c22.flat(c22.readme())
    sentences = re.split(r"(?<=[.:]) ", text)
    wild = [x for x in sentences if re.search(r"wildcard", x, re.I) and re.search(r"\bread", x, re.I) and re.search(r"\bother\b|\bsecret", x, re.I)]
    assert wild, "R8: no sentence of the README tells the rule of the wildcard reads (R6)"
    assert re.search(r"\bwords?\b.{0,200}\bmiss\b|\bmiss\b.{0,200}\bwords?\b", text, re.I), "R8: the README does not say that the words can miss a read"
