# secure-sdwan-overlay
Python-automated multi-site SD-WAN overlay with IPsec encryption, stateful firewall policies, guest traffic segmentation, and dynamic SLA-based path selection
# Build a Secure SD-WAN Overlay with Automated Policy Enforcement

A centralized Software-Defined WAN (**SD-WAN**) simulation and automation framework built in Python for **Software Defined Networking**. It models multi-site branch onboarding, mandatory IPsec tunnel encryption, stateful firewall segmentation between Corporate and Guest traffic, and SLA-driven dynamic path selection.

---

## Multi-Site SD-WAN Topology

```text
                       +-----------------------------------+
                       |    Centralized SD-WAN Controller  |
                       |  (Zero-Touch Provisioning & SLA)  |
                       +-----------------+-----------------+
                                         | Control Plane (TLS)
                 +-----------------------+-----------------------+
                 |                                               |
                 v                                               v
+---------------------------------+             +---------------------------------+
|   Branch 1: Mumbai-HQ (BR-01)   |             |  Branch 2: Pune-Office (BR-02)  |
|  Corp: 10.10.1.0/24             |             |  Corp: 10.10.2.0/24             |
|  Guest: 172.16.10.0/24 (VRF)    |             |  Guest: 172.16.20.0/24 (VRF)    |
+-------+-----------------+-------+             +-------+-----------------+-------+
        |                 |                             |                 |
   [WAN1-MPLS]       [WAN2-INET]                   [WAN1-MPLS]       [WAN2-INET]
   (IPsec VPN)       (IPsec VPN)                   (IPsec VPN)       (IPsec VPN)
        |                 |                             |                 |
        +--------+--------+                             +--------+--------+
                 |                                               |
                 +---------------------->+<----------------------+
                                         |
                                         v
                       +-----------------------------------+
                       |       Enterprise Data Center      |
                       |         Hub (203.0.113.1)         |
                       +-----------------------------------+
