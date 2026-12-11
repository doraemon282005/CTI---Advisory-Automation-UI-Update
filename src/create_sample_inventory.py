"""Generate a starter Application_Inventory workbook when no inventory exists."""
from __future__ import annotations

import sys
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill

HEADERS = [
    "Application Name",
    "Vendor",
    "Telecom Domain / Role",
    "Keywords / Aliases",
    "In-House Version / Deployment",
    "Criticality",
]

SAMPLE_ROWS = [
    ["Cisco IOS XR", "Cisco", "IP Core / Backbone Routing", "IOS XR, ASR 9000, NCS 5500", "7.9.2", "Critical"],
    ["Juniper Junos OS", "Juniper", "Edge / Peering Routing", "Junos, Junos OS Evolved, MX Series, SRX", "22.4R3", "Critical"],
    ["Ericsson Cloud Core", "Ericsson", "Packet Core (5GC/EPC)", "Ericsson Packet Core, Cloud Packet Core, PCC, PCG", "1.20", "Critical"],
    ["Nokia NetAct", "Nokia", "OSS / Network Management", "NetAct, Nokia OSS", "22", "High"],
    ["Oracle Database", "Oracle", "BSS / Billing Data", "Oracle DB, Oracle Database Server", "19c", "Critical"],
    ["Red Hat Enterprise Linux", "Red Hat", "Server OS", "RHEL, Red Hat Linux", "8.8; 9.2", "High"],
    ["VMware vCloud NFV", "VMware", "NFV Infrastructure", "vCloud NFV, VMware ESXi, vCenter Server, NSX", "4.0", "Critical"],
    ["F5 BIG-IP", "F5", "Load Balancing / Gi-LAN", "BIG-IP, BIG-IP LTM, TMUI, iControl", "16.1.4", "Critical"],
    ["Palo Alto PAN-OS", "Palo Alto Networks", "Perimeter Firewall", "PAN-OS, GlobalProtect, Panorama", "10.2.9", "Critical"],
    ["Kamailio / OpenSIPS", "Open Source", "VoIP / IMS SIP Proxy", "Kamailio, OpenSIPS, SIP proxy", "5.7", "High"],
    ["Kubernetes / OpenShift", "Red Hat", "Cloud-Native Platform", "Kubernetes, OpenShift, kubelet, kube-apiserver", "1.28; 4.14", "High"],
    ["Apache Kafka", "Apache", "Event Streaming / Mediation", "Kafka, Kafka Connect", "3.6", "Medium"],
    ["PostgreSQL", "PostgreSQL", "OSS Database", "Postgres, PostgreSQL Server", "15.4", "Medium"],
    ["NGINX Plus", "F5", "API Gateway / Web Tier", "NGINX, nginx ingress, NGINX Plus", "R30", "High"],
]


def generate_inventory(output_path) -> Path:
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    wb = Workbook()
    ws = wb.active
    ws.title = "Application_Inventory"
    ws.append(HEADERS)
    for row in SAMPLE_ROWS:
        ws.append(row)
    header_fill = PatternFill("solid", fgColor="1B365D")
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF", name="Arial")
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    for col, width in zip("ABCDEF", (30, 22, 30, 50, 26, 12)):
        ws.column_dimensions[col].width = width
    ws.freeze_panes = "A2"
    wb.save(output)
    return output


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).resolve().parent.parent / "inventory.xlsx")
    print("Sample inventory written to %s" % generate_inventory(target))
