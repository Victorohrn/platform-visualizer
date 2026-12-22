import {
  AppWindow, Boxes, Brackets, Cloud, Container, Cpu, Database, EthernetPort, FolderArchive, Globe, HardDrive, Layers, Link2,
  LogIn, MonitorSmartphone, Network, Package, Radio, Router, Server, ShieldCheck, Split, Terminal, Waypoints, type LucideIcon,
} from 'lucide-react';
import type { Kind } from '../shared/model.ts';

export const KIND_ICONS: Record<Kind, LucideIcon> = {
  dns_record: Link2, load_balancer: Split, ingress: LogIn, tunnel: Waypoints, service: Boxes, app: AppWindow, workload: Layers,
  container: Container, function: Brackets, database: Database, storage: FolderArchive, resource: Package, process: Terminal,
  cluster: Cpu, hypervisor: HardDrive, vm: Server, server: Server, device: MonitorSmartphone,
  firewall: ShieldCheck, router: Router, switch: EthernetPort, access_point: Radio, vpn: ShieldCheck, subnet: Network, vpc: Cloud, network: Network,
  external: Globe, internet: Globe,
};
