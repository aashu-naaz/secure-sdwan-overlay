import json
import time
from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class TransportLink:
    name: str
    wan_type: str  # e.g., "MPLS" or "Broadband-Internet"
    latency_ms: float
    jitter_ms: float
    packet_loss_pct: float
    ipsec_enabled: bool = True
    tunnel_status: str = "UP"


@dataclass
class BranchRouter:
    site_id: str
    site_name: str
    corporate_subnet: str
    guest_subnet: str
    links: Dict[str, TransportLink] = field(default_factory=dict)
    firewall_rules: List[dict] = field(default_factory=list)
    active_corp_path: str = ""
    active_guest_path: str = ""


class SDWANController:
    """
    Centralized SD-WAN Controller handling:
    1. Automated Zero-Touch Branch Provisioning
    2. IPsec Tunnel Enforcement & Stateful Firewall / Guest Segmentation
    3. Application-Aware Dynamic Path Selection under Link Degradation
    """

    def __init__(self, hub_ip: str = "203.0.113.1"):
        self.hub_ip = hub_ip
        self.branches: Dict[str, BranchRouter] = {}
        # SLA Thresholds for business-critical corporate traffic (Voice/ERP)
        self.sla_policy = {
            "max_latency_ms": 50.0,
            "max_jitter_ms": 15.0,
            "max_loss_pct": 1.0,
        }

    def provision_new_branch(
        self, site_id: str, site_name: str, corp_subnet: str, guest_subnet: str
    ) -> BranchRouter:
        """Automates onboarding of a new branch site with IPsec tunnels & security policies."""
        print(f"\n[CONTROLLER] Onboarding new branch site: {site_name} ({site_id})...")

        # 1. Configure dual WAN transports with mandatory IPsec encryption
        mpls_link = TransportLink(
            name="WAN1-MPLS",
            wan_type="MPLS",
            latency_ms=18.0,
            jitter_ms=2.5,
            packet_loss_pct=0.05,
            ipsec_enabled=True,
        )
        inet_link = TransportLink(
            name="WAN2-INET",
            wan_type="Broadband-Internet",
            latency_ms=32.0,
            jitter_ms=5.0,
            packet_loss_pct=0.20,
            ipsec_enabled=True,
        )

        # 2. Enforce stateful firewall & strict guest traffic segmentation
        security_policies = [
            {
                "rule_id": 10,
                "name": "ALLOW-CORP-TO-HUB-IPSEC",
                "src_zone": corp_subnet,
                "dst_zone": "10.0.0.0/8",
                "action": "PERMIT_ENCRYPTED",
                "stateful": True,
            },
            {
                "rule_id": 20,
                "name": "ISOLATE-GUEST-FROM-CORP",
                "src_zone": guest_subnet,
                "dst_zone": "10.0.0.0/8",
                "action": "DENY_LOG",
                "stateful": True,
            },
            {
                "rule_id": 30,
                "name": "GUEST-DIRECT-INTERNET-ONLY",
                "src_zone": guest_subnet,
                "dst_zone": "0.0.0.0/0",
                "action": "PERMIT_NAT_WAN2",
                "stateful": True,
            },
        ]

        branch = BranchRouter(
            site_id=site_id,
            site_name=site_name,
            corporate_subnet=corp_subnet,
            guest_subnet=guest_subnet,
            links={"WAN1-MPLS": mpls_link, "WAN2-INET": inet_link},
            firewall_rules=security_policies,
        )

        self.branches[site_id] = branch
        self.evaluate_dynamic_routing(site_id)
        print(f"[CONTROLLER] {site_name} provisioned successfully with IPsec & stateful firewall.")
        return branch

    def _meets_sla(self, link: TransportLink) -> bool:
        return (
            link.tunnel_status == "UP"
            and link.ipsec_enabled
            and link.latency_ms <= self.sla_policy["max_latency_ms"]
            and link.jitter_ms <= self.sla_policy["max_jitter_ms"]
            and link.packet_loss_pct <= self.sla_policy["max_loss_pct"]
        )

    def evaluate_dynamic_routing(self, site_id: str):
        """Selects optimal transport path based on real-time link telemetry and SLA policies."""
        branch = self.branches[site_id]
        wan1 = branch.links["WAN1-MPLS"]
        wan2 = branch.links["WAN2-INET"]

        # Corporate traffic prefers WAN1-MPLS if SLA-compliant; fails over to WAN2-INET
        if self._meets_sla(wan1):
            new_corp_path = "WAN1-MPLS (IPsec AES-256)"
        elif self._meets_sla(wan2):
            new_corp_path = "WAN2-INET (IPsec AES-256 Failover)"
        else:
            # Pick whichever link has lower packet loss if both degrade
            best = wan1 if wan1.packet_loss_pct <= wan2.packet_loss_pct else wan2
            new_corp_path = f"{best.name} (Degraded Best-Effort IPsec)"

        # Guest traffic is pinned to Broadband Internet (WAN2) and blocked from Corporate VRF
        new_guest_path = "WAN2-INET (Direct Local Breakout - Isolated VRF)"

        if branch.active_corp_path and branch.active_corp_path != new_corp_path:
            print(
                f"[POLICY ENGINE] SLA Breach on {branch.site_name}! "
                f"Rerouting Corporate Traffic: {branch.active_corp_path} ---> {new_corp_path}"
            )

        branch.active_corp_path = new_corp_path
        branch.active_guest_path = new_guest_path

    def inject_link_degradation(
        self, site_id: str, link_name: str, latency_ms: float, jitter_ms: float, loss_pct: float
    ):
        """Simulates brownout / link degradation on a WAN circuit."""
        branch = self.branches[site_id]
        link = branch.links[link_name]
        print(
            f"\n[TELEMETRY ALERT] Simulating degradation on {branch.site_name} -> {link_name} "
            f"(Latency: {latency_ms}ms, Jitter: {jitter_ms}ms, Loss: {loss_pct}%)"
        )
        link.latency_ms = latency_ms
        link.jitter_ms = jitter_ms
        link.packet_loss_pct = loss_pct
        self.evaluate_dynamic_routing(site_id)

    def print_status_report(self):
        print("\n" + "=" * 72)
        print("SD-WAN CONTROLLER TOPOLOGY & POLICY ENFORCEMENT REPORT")
        print("=" * 72)
        for site_id, b in self.branches.items():
            print(f"Site: {b.site_name} ({site_id})")
            print(f"  Corporate Subnet : {b.corporate_subnet} -> Active Path: {b.active_corp_path}")
            print(f"  Guest Subnet     : {b.guest_subnet} -> Active Path: {b.active_guest_path}")
            for lname, l in b.links.items():
                print(
                    f"    * {lname:<10} | IPsec: {l.ipsec_enabled} | "
                    f"Latency: {l.latency_ms:>5.1f}ms | Jitter: {l.jitter_ms:>4.1f}ms | Loss: {l.packet_loss_pct:>4.2f}%"
                )
            print("  Enforced Stateful Security Rules:")
            for r in b.firewall_rules:
                print(f"    - [{r['rule_id']}] {r['name']}: {r['src_zone']} -> {r['dst_zone']} ({r['action']})")
        print("=" * 72)


if __name__ == "__main__":
    controller = SDWANController(hub_ip="203.0.113.1")

    # 1. Automated onboarding of Branch-1 and Branch-2
    controller.provision_new_branch("BR-01", "Mumbai-HQ-Branch", "10.10.1.0/24", "172.16.10.0/24")
    controller.provision_new_branch("BR-02", "Pune-Regional-Office", "10.10.2.0/24", "172.16.20.0/24")
    controller.print_status_report()

    # 2. Simulate MPLS link degradation at Branch-2 and verify automatic traffic steering
    time.sleep(0.5)
    controller.inject_link_degradation(
        site_id="BR-02", link_name="WAN1-MPLS", latency_ms=145.0, jitter_ms=38.0, loss_pct=4.5
    )
    controller.print_status_report()
