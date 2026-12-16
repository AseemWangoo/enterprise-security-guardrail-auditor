"""Network rules: security group ingress open to the internet."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from guardrail_auditor.parsers.models import Resource
from guardrail_auditor.rules.helpers import OPEN_CIDRS, as_list, possible_items
from guardrail_auditor.rules.registry import Check, ScanContext, Severity, register

SG_TYPES = (
    "aws_security_group",
    "aws_security_group_rule",
    "aws_vpc_security_group_ingress_rule",
    "AWS::EC2::SecurityGroup",
    "AWS::EC2::SecurityGroupIngress",
)
DB_PORTS = (1433, 1521, 3306, 5432, 6379, 27017)


@dataclass(frozen=True)
class IngressRule:
    from_port: int
    to_port: int
    cidrs: tuple[str, ...]

    @property
    def all_ports(self) -> bool:
        return self.from_port <= 0 and self.to_port >= 65535


def _to_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value)
    return None


def _make_rule(
    from_port: Any, to_port: Any, protocol: Any, cidrs: Iterable[Any]
) -> IngressRule | None:
    proto = str(protocol).strip().lower() if protocol is not None else ""
    cidr_tuple = tuple(str(c).strip() for c in cidrs if isinstance(c, str))
    if proto in {"-1", "all"}:
        return IngressRule(0, 65535, cidr_tuple)
    if proto in {"icmp", "1", "icmpv6", "58"}:
        return None
    start, end = _to_int(from_port), _to_int(to_port)
    if start is None and end is None:
        return None
    start = end if start is None else start
    end = start if end is None else end
    assert start is not None and end is not None  # noqa: S101 - narrowed above
    return IngressRule(start, end, cidr_tuple)


def ingress_rules(resource: Resource) -> list[IngressRule]:
    """Extract ingress rules from any supported security group resource shape."""
    props = resource.properties
    rules: list[IngressRule | None] = []
    if resource.type == "aws_security_group":
        for blk in as_list(props.get("ingress")):
            if isinstance(blk, dict):
                cidrs = as_list(blk.get("cidr_blocks")) + as_list(blk.get("ipv6_cidr_blocks"))
                rules.append(
                    _make_rule(blk.get("from_port"), blk.get("to_port"), blk.get("protocol"), cidrs)
                )
    elif resource.type == "aws_security_group_rule":
        if props.get("type") == "ingress":
            cidrs = as_list(props.get("cidr_blocks")) + as_list(props.get("ipv6_cidr_blocks"))
            rules.append(
                _make_rule(
                    props.get("from_port"), props.get("to_port"), props.get("protocol"), cidrs
                )
            )
    elif resource.type == "aws_vpc_security_group_ingress_rule":
        cidrs = as_list(props.get("cidr_ipv4")) + as_list(props.get("cidr_ipv6"))
        rules.append(
            _make_rule(
                props.get("from_port"), props.get("to_port"), props.get("ip_protocol"), cidrs
            )
        )
    elif resource.type == "AWS::EC2::SecurityGroup":
        for blk in possible_items(props.get("SecurityGroupIngress")):
            if isinstance(blk, dict):
                cidrs = possible_items(blk.get("CidrIp")) + possible_items(blk.get("CidrIpv6"))
                rules.append(
                    _make_rule(blk.get("FromPort"), blk.get("ToPort"), blk.get("IpProtocol"), cidrs)
                )
    elif resource.type == "AWS::EC2::SecurityGroupIngress":
        cidrs = possible_items(props.get("CidrIp")) + possible_items(props.get("CidrIpv6"))
        rules.append(
            _make_rule(props.get("FromPort"), props.get("ToPort"), props.get("IpProtocol"), cidrs)
        )
    return [r for r in rules if r is not None]


def _open_ports_check(ports: tuple[int, ...], label: str, flag_all_ports: bool = False) -> Check:
    def check(resource: Resource, ctx: ScanContext) -> list[str]:
        messages: list[str] = []
        for rule in ingress_rules(resource):
            open_cidrs = sorted(c for c in rule.cidrs if c in OPEN_CIDRS)
            if not open_cidrs:
                continue
            world = ", ".join(open_cidrs)
            if flag_all_ports and rule.all_ports:
                messages.append(f"All ports (0-65535) are open to {world}")
                continue
            hits = [p for p in ports if rule.from_port <= p <= rule.to_port]
            if hits:
                port_list = ", ".join(str(p) for p in hits)
                messages.append(
                    f"Ingress {rule.from_port}-{rule.to_port} is open to {world} "
                    f"({label} port {port_list})"
                )
        return messages

    return check


register(
    id="GA-NET-001",
    title="SSH (port 22) open to the internet",
    severity=Severity.CRITICAL,
    resource_types=SG_TYPES,
    description="A security group allows inbound SSH from 0.0.0.0/0 or ::/0.",
    remediation="Restrict port 22 to a bastion or corporate CIDR, or remove it and use AWS "
    "Systems Manager Session Manager instead of SSH.",
    frameworks=("CIS AWS 5.2", "SOC2 CC6.6", "NIST SC-7"),
)(_open_ports_check((22,), "SSH"))

register(
    id="GA-NET-002",
    title="RDP (port 3389) or all ports open to the internet",
    severity=Severity.HIGH,
    resource_types=SG_TYPES,
    description="A security group allows inbound RDP, or every port, from 0.0.0.0/0 or ::/0.",
    remediation="Remove world-open RDP / all-port rules; allow only the specific ports needed "
    "from known CIDRs or other security groups.",
    frameworks=("CIS AWS 5.3", "SOC2 CC6.6", "NIST SC-7"),
)(_open_ports_check((3389,), "RDP", flag_all_ports=True))

register(
    id="GA-NET-003",
    title="Database port open to the internet",
    severity=Severity.HIGH,
    resource_types=SG_TYPES,
    description="A security group exposes a database port (MySQL, PostgreSQL, SQL Server, "
    "Oracle, Redis, MongoDB) to 0.0.0.0/0 or ::/0.",
    remediation="Allow database ports only from application security groups inside the VPC; "
    "never from the internet.",
    frameworks=("CIS AWS 5.2", "SOC2 CC6.6", "PCI-DSS 1.3"),
)(_open_ports_check(DB_PORTS, "database"))
