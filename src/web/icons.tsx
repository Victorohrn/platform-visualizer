import {
  AppWindow, Bot, Boxes, Brackets, Building2, Cloud, Container, Cpu, Database, EthernetPort, FolderArchive, Globe, HardDrive, IdCard, Layers, Link2,
  LogIn, MonitorSmartphone, Network, Package, Radio, Router, Server, ShieldCheck, Split, Terminal, User, Users, Waypoints, type LucideIcon,
} from 'lucide-react';
import type { IdentityKind } from '../shared/access.ts';
import type { Kind } from '../shared/model.ts';

export const KIND_ICONS: Record<Kind, LucideIcon> = {
  dns_record: Link2, load_balancer: Split, ingress: LogIn, tunnel: Waypoints, service: Boxes, app: AppWindow, workload: Layers,
  container: Container, function: Brackets, database: Database, storage: FolderArchive, resource: Package, process: Terminal,
  cluster: Cpu, hypervisor: HardDrive, vm: Server, server: Server, device: MonitorSmartphone,
  firewall: ShieldCheck, router: Router, switch: EthernetPort, access_point: Radio, vpn: ShieldCheck, subnet: Network, vpc: Cloud, network: Network,
  external: Globe, internet: Globe,
};

export const IDENTITY_ICONS: Record<IdentityKind, LucideIcon> = { user: User, group: Users, role: IdCard, service: Bot, outside: Building2, anyone: Globe };
