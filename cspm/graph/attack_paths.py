"""Build a resource graph and find attack paths from internet to sensitive resources."""

from __future__ import annotations

from typing import Any

import networkx as nx  # type: ignore[import-untyped]
from pydantic import BaseModel, Field

from cspm.models import Resource

# ── constants ───────────────────────────────────────────────────────────
INTERNET_NODE: str = "internet"

SENSITIVE_TAGS: set[str] = {
    "confidential", "pii", "phi", "pci", "secret",
    "restricted", "customer-pii", "customer-data", "sensitive",
}

SENSITIVE_TYPES: set[str] = {"rds_instance"}

EDGE_RISK: dict[str, float] = {
    "exposed-to": 3.0,
    "member-of": 1.0,
    "assumes-role": 2.5,
    "can-access": 2.0,
}


# ── pydantic models ────────────────────────────────────────────────────
class AttackPathNode(BaseModel):
    id: str
    type: str
    name: str
    reason: str


class AttackPath(BaseModel):
    """Single attack path from internet to a sensitive target."""

    path: list[str]
    nodes: list[AttackPathNode] = Field(default_factory=list)
    edges: list[dict[str, str]]
    risk_score: float
    target: str
    target_type: str
    summary: str = ""
    break_the_chain: str = ""


class AttackPathReport(BaseModel):
    """Collection of ranked attack paths."""

    paths: list[AttackPath] = Field(default_factory=list)
    node_count: int = 0
    edge_count: int = 0


# ── helpers ─────────────────────────────────────────────────────────────
def _is_publicly_exposed(resource: Resource) -> bool:
    cfg: dict[str, Any] = resource.config
    if cfg.get("has_public_ip"):
        return True
    if cfg.get("publicly_accessible"):
        return True
    ingress: list[dict[str, Any]] = cfg.get("ingress_rules", [])
    for rule in ingress:
        if rule.get("cidr") in {"0.0.0.0/0", "::/0"}:
            return True
    return False


def _is_sensitive(resource: Resource) -> bool:
    if resource.type in SENSITIVE_TYPES:
        return True
    if resource.config.get("is_sensitive") is True:
        return True
    tags_lower: dict[str, str] = {
        k.lower(): str(v).lower() for k, v in resource.tags.items()
    }
    for val in tags_lower.values():
        if val in SENSITIVE_TAGS or "sensitive" in val:
            return True
    for key in ("dataclassification", "data-classification", "data_classification", "classification", "data"):
        val = tags_lower.get(key, "")
        if val in SENSITIVE_TAGS or "sensitive" in val:
            return True
    return False


def _has_misconfiguration(resource: Resource) -> bool:
    cfg: dict[str, Any] = resource.config
    if cfg.get("has_admin_policy"):
        return True
    if cfg.get("has_service_wildcard_policy"):
        return True
    if cfg.get("trust_wildcard_principal"):
        return True
    if cfg.get("has_public_ip"):
        return True
    if cfg.get("publicly_accessible"):
        return True
    if cfg.get("public_access_block_enabled") is False:
        return True
    if cfg.get("has_active_access_key") and (cfg.get("has_admin_policy") or cfg.get("has_service_wildcard_policy")):
        return True
    ingress: list[dict[str, Any]] = cfg.get("ingress_rules", [])
    for rule in ingress:
        if rule.get("cidr") in {"0.0.0.0/0", "::/0"}:
            return True
    return False


# ── graph builder ───────────────────────────────────────────────────────
def build_graph(resources: list[Resource]) -> nx.DiGraph:
    """Build a directed graph of resources and their relationships."""
    g: nx.DiGraph = nx.DiGraph()
    by_id: dict[str, Resource] = {r.id: r for r in resources}
    by_name: dict[str, Resource] = {r.name: r for r in resources}
    by_short_id: dict[str, Resource] = {r.id.split("/")[-1]: r for r in resources}

    # Add internet node
    g.add_node(INTERNET_NODE, rtype="internet", name="internet", sensitive=False, misconfigured=False)

    # Add resource nodes
    for r in resources:
        g.add_node(
            r.id,
            rtype=r.type,
            name=r.name,
            sensitive=_is_sensitive(r),
            misconfigured=_has_misconfiguration(r),
        )

    # Build edges
    for r in resources:
        cfg: dict[str, Any] = r.config

        # Internet -> publicly exposed resources
        if _is_publicly_exposed(r):
            g.add_edge(INTERNET_NODE, r.id, relation="exposed-to")

        # Security group -> EC2/RDS that uses it
        if r.type == "ec2_instance":
            is_exposed_via_sg = False
            for sg_ref in cfg.get("security_groups", []):
                sg_res = by_id.get(sg_ref) or by_short_id.get(sg_ref) or by_name.get(sg_ref)
                if sg_res:
                    g.add_edge(sg_res.id, r.id, relation="member-of")
                    if _is_publicly_exposed(sg_res):
                        g.add_edge(INTERNET_NODE, sg_res.id, relation="exposed-to")
                        is_exposed_via_sg = True
            # Exposed EC2: Internet -> exposed EC2 directly if public IP or open SG
            if cfg.get("has_public_ip") or is_exposed_via_sg:
                g.add_edge(INTERNET_NODE, r.id, relation="exposed-to")

        # EC2 -> IAM role it assumes
        if r.type == "ec2_instance" and cfg.get("iam_role"):
            role_ref: str = cfg["iam_role"]
            role_res = by_id.get(role_ref) or by_name.get(role_ref) or by_short_id.get(role_ref.split("/")[-1])
            if role_res:
                g.add_edge(r.id, role_res.id, relation="assumes-role")

        # IAM role -> accessible resources
        if r.type == "iam_role":
            for target_id in cfg.get("accessible_resources", []):
                if target_id in by_id:
                    g.add_edge(r.id, target_id, relation="can-access")
            # Admin policy -> can access everything sensitive
            if cfg.get("has_admin_policy"):
                for other in resources:
                    if _is_sensitive(other) and other.id != r.id:
                        g.add_edge(r.id, other.id, relation="can-access")
            elif cfg.get("has_service_wildcard_policy"):
                for other in resources:
                    if other.type == "s3_bucket" and _is_sensitive(other) and other.id != r.id:
                        g.add_edge(r.id, other.id, relation="can-access")

        # Leaked IAM user keys -> reachable S3 buckets / EC2
        if r.type == "iam_user":
            for target_id in cfg.get("accessible_resources", []):
                if target_id in by_id:
                    g.add_edge(r.id, target_id, relation="can-access")
            has_wildcard = cfg.get("has_admin_policy") or cfg.get("has_service_wildcard_policy")
            if cfg.get("has_active_access_key") and has_wildcard:
                g.add_edge(INTERNET_NODE, r.id, relation="exposed-to")
                for other in resources:
                    if other.id == r.id:
                        continue
                    if other.type == "s3_bucket" and _is_sensitive(other):
                        g.add_edge(r.id, other.id, relation="can-access")
                    elif other.type == "ec2_instance":
                        g.add_edge(r.id, other.id, relation="can-access")
                        # Mark reachable EC2 as sensitive target for attack path discovery
                        g.nodes[other.id]["sensitive"] = True
                    elif cfg.get("has_admin_policy") and _is_sensitive(other):
                        g.add_edge(r.id, other.id, relation="can-access")

        # Publicly accessible RDS -> internet edge
        if r.type == "rds_instance" and cfg.get("publicly_accessible"):
            g.add_edge(INTERNET_NODE, r.id, relation="exposed-to")

    return g


def _score_path(g: nx.DiGraph, path: list[str]) -> float:
    """Score a path: sum of edge risk × number of misconfigured nodes."""
    edge_sum: float = 0.0
    misconfig_count: int = 0
    for u, v in zip(path[:-1], path[1:]):
        rel: str = g.edges[u, v].get("relation", "unknown")
        edge_sum += EDGE_RISK.get(rel, 1.0)
    for node in path[1:]:  # skip internet
        if g.nodes[node].get("misconfigured"):
            misconfig_count += 1
    # Higher edge risk + more misconfigurations = higher total risk
    return round(edge_sum * max(misconfig_count, 1), 2)


from collections import Counter


def _node_reason(nid: str, by_id: dict[str, Resource]) -> str:
    if nid == INTERNET_NODE:
        return "Public internet source"
    r = by_id.get(nid)
    if not r:
        return "Resource in network path"
    cfg = r.config
    if r.type == "security_group":
        ingress = cfg.get("ingress_rules", [])
        for rule in ingress:
            if rule.get("cidr") in {"0.0.0.0/0", "::/0"}:
                port = rule.get("port")
                if port == 22:
                    return "open to the internet on port 22 (SSH)"
                if port == 3389:
                    return "open to the internet on port 3389 (RDP)"
                if port == -1 or (rule.get("from_port") == 0 and rule.get("to_port") == 65535):
                    return "open to the internet on all ports"
                if port in {3306, 5432, 1433, 1521, 27017}:
                    return f"open to the internet on database port {port}"
        return "open to unrestricted traffic from the internet"
    if r.type == "ec2_instance":
        if cfg.get("has_public_ip"):
            return "public IP exposed to the internet"
        return "internal compute server"
    if r.type == "iam_user":
        if cfg.get("has_active_access_key") and (cfg.get("has_admin_policy") or cfg.get("has_service_wildcard_policy")):
            return "if this IAM user's keys leak, wildcard policies expose cloud resources"
        if cfg.get("has_admin_policy"):
            return "has full admin rights"
        if cfg.get("has_service_wildcard_policy"):
            return "has service-wide wildcard permissions"
        return "IAM user with elevated access"
    if r.type == "iam_role":
        if cfg.get("has_admin_policy"):
            return "has full admin rights"
        if cfg.get("trust_wildcard_principal"):
            return "trust policy allows any external account to assume role"
        if cfg.get("has_service_wildcard_policy"):
            return "has service-wide wildcard permissions"
        return "IAM role with elevated access"
    if r.type == "rds_instance":
        if cfg.get("publicly_accessible"):
            return "database is publicly accessible from internet"
        return "contains sensitive corporate data"
    if r.type == "s3_bucket":
        if cfg.get("public_access_block_enabled") is False:
            return "public access block disabled on bucket"
        return "contains confidential customer and business data"
    return "resource in attack path"


def _get_node_fix(r: Resource) -> str:
    if r.type == "security_group":
        return f"Remove unrestricted 0.0.0.0/0 ingress rules from security group '{r.name}'."
    if r.type == "iam_user":
        return f"Rotate or deactivate access keys for '{r.name}' and remove wildcard permissions."
    if r.type == "iam_role":
        return f"Detach AdministratorAccess from '{r.name}' and enforce least privilege."
    if r.type == "ec2_instance":
        return f"Remove public IP from instance '{r.name}' and move it to a private subnet."
    if r.type == "rds_instance":
        return f"Disable public accessibility on database '{r.name}'."
    if r.type == "s3_bucket":
        return f"Enable Block Public Access on S3 bucket '{r.name}'."
    return f"Restrict permissions and network access on '{r.name}'."


def _generate_path_summary(nodes: list[AttackPathNode]) -> str:
    if len(nodes) <= 1:
        return "Direct access from the internet."
    target = nodes[-1]
    # Leaked-key path: Internet -> IAM user -> resource
    if len(nodes) >= 3 and nodes[1].type == "iam_user":
        return f"If {nodes[1].name}'s keys leak, attackers can reach and compromise {target.name}."
    hop_names = [n.name for n in nodes[1:-1]]
    if len(hop_names) == 1:
        return f"Attackers can breach {hop_names[0]} to access sensitive data in {target.name}."
    elif len(hop_names) >= 2:
        return f"Attackers can penetrate {hop_names[0]} to escalate access through {', '.join(hop_names[1:])} and compromise {target.name}."
    return f"Attackers on the internet can reach and compromise {target.name}."


def find_attack_paths(resources: list[Resource]) -> AttackPathReport:
    """Find and rank attack paths from internet to sensitive resources."""
    g: nx.DiGraph = build_graph(resources)
    by_id: dict[str, Resource] = {r.id: r for r in resources}
    sensitive_nodes: list[str] = [
        n for n, d in g.nodes(data=True) if d.get("sensitive")
    ]

    raw_paths_found: list[list[str]] = []
    for target in sensitive_nodes:
        try:
            for raw_path in nx.all_simple_paths(g, INTERNET_NODE, target, cutoff=10):
                # Must pass through at least one misconfigured node
                has_misconfig: bool = any(
                    g.nodes[n].get("misconfigured") for n in raw_path[1:-1]
                )
                if not has_misconfig:
                    continue
                raw_paths_found.append(list(raw_path))
        except nx.NetworkXError:
            continue

    # Count node frequencies across all paths to find top choke points
    choke_counter: Counter[str] = Counter()
    for p in raw_paths_found:
        for node_id in p[1:-1]:
            choke_counter[node_id] += 1

    paths: list[AttackPath] = []
    for raw_path in raw_paths_found:
        target = raw_path[-1]
        edges: list[dict[str, str]] = [
            {
                "from": u,
                "to": v,
                "relation": g.edges[u, v].get("relation", "unknown"),
            }
            for u, v in zip(raw_path[:-1], raw_path[1:])
        ]

        node_objects: list[AttackPathNode] = []
        for nid in raw_path:
            if nid == INTERNET_NODE:
                node_objects.append(
                    AttackPathNode(
                        id="internet",
                        type="internet",
                        name="Internet",
                        reason="Public internet source",
                    )
                )
            else:
                res = by_id.get(nid)
                ntype = res.type if res else g.nodes[nid].get("rtype", "unknown")
                nname = res.name if res else g.nodes[nid].get("name", nid)
                reason = _node_reason(nid, by_id)
                node_objects.append(
                    AttackPathNode(
                        id=nid,
                        type=ntype,
                        name=nname,
                        reason=reason,
                    )
                )

        summary = _generate_path_summary(node_objects)

        # Single fix that breaks the most paths for this chain
        inner_nodes = raw_path[1:-1]
        best_node_id = max(inner_nodes, key=lambda n: choke_counter[n]) if inner_nodes else None
        if best_node_id and best_node_id in by_id:
            break_the_chain = _get_node_fix(by_id[best_node_id])
        else:
            break_the_chain = "Restrict inbound network traffic and enforce least-privilege IAM policies."

        paths.append(
            AttackPath(
                path=list(raw_path),
                nodes=node_objects,
                edges=edges,
                risk_score=_score_path(g, list(raw_path)),
                target=target,
                target_type=g.nodes[target].get("rtype", "unknown"),
                summary=summary,
                break_the_chain=break_the_chain,
            )
        )

    paths.sort(key=lambda p: p.risk_score, reverse=True)
    return AttackPathReport(
        paths=paths,
        node_count=g.number_of_nodes(),
        edge_count=g.number_of_edges(),
    )
