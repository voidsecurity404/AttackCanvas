<script lang="ts" module>
  // One icon set for the whole app (Lucide, ISC). Imported one by one so the
  // bundle holds only these.
  import LayoutDashboard from "@lucide/svelte/icons/layout-dashboard";
  import ShieldAlert from "@lucide/svelte/icons/shield-alert";
  import Waypoints from "@lucide/svelte/icons/waypoints";
  import Table2 from "@lucide/svelte/icons/table-2";
  import Images from "@lucide/svelte/icons/images";
  import Target from "@lucide/svelte/icons/target";
  import History from "@lucide/svelte/icons/history";
  import Folder from "@lucide/svelte/icons/folder";
  import Bell from "@lucide/svelte/icons/bell";
  import Timer from "@lucide/svelte/icons/timer";
  import Settings from "@lucide/svelte/icons/settings";
  import Download from "@lucide/svelte/icons/download";
  import GitCompare from "@lucide/svelte/icons/git-compare";
  import Search from "@lucide/svelte/icons/search";
  import Play from "@lucide/svelte/icons/play";
  import Square from "@lucide/svelte/icons/square";
  import X from "@lucide/svelte/icons/x";
  import Plus from "@lucide/svelte/icons/plus";
  import Minus from "@lucide/svelte/icons/minus";
  import Maximize from "@lucide/svelte/icons/maximize";
  import RefreshCw from "@lucide/svelte/icons/refresh-cw";
  import ChevronDown from "@lucide/svelte/icons/chevron-down";
  import ChevronRight from "@lucide/svelte/icons/chevron-right";
  import CircleCheck from "@lucide/svelte/icons/circle-check";
  import CircleX from "@lucide/svelte/icons/circle-x";
  import Info from "@lucide/svelte/icons/info";
  import TriangleAlert from "@lucide/svelte/icons/triangle-alert";
  import Command from "@lucide/svelte/icons/command";
  import Languages from "@lucide/svelte/icons/languages";
  import Route from "@lucide/svelte/icons/route";
  import ExternalLink from "@lucide/svelte/icons/external-link";
  import FileText from "@lucide/svelte/icons/file-text";
  import Crosshair from "@lucide/svelte/icons/crosshair";
  import FlaskConical from "@lucide/svelte/icons/flask-conical";
  import Pencil from "@lucide/svelte/icons/pencil";
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import Send from "@lucide/svelte/icons/send";
  import Check from "@lucide/svelte/icons/check";
  import Star from "@lucide/svelte/icons/star";
  import Bug from "@lucide/svelte/icons/bug";
  import Camera from "@lucide/svelte/icons/camera";
  import ArrowUp from "@lucide/svelte/icons/arrow-up";
  import ArrowDown from "@lucide/svelte/icons/arrow-down";
  import Radar from "@lucide/svelte/icons/radar";
  import Eye from "@lucide/svelte/icons/eye";
  import Sparkles from "@lucide/svelte/icons/sparkles";

  const ICONS = {
    overview: LayoutDashboard, findings: ShieldAlert, graph: Waypoints, table: Table2, gallery: Images,
    risk: Target, history: History, projects: Folder, monitor: Bell, sources: Timer, settings: Settings,
    download: Download, compare: GitCompare, search: Search, play: Play, stop: Square, close: X, plus: Plus,
    minus: Minus, fit: Maximize, refresh: RefreshCw, down: ChevronDown, right: ChevronRight, ok: CircleCheck,
    error: CircleX, info: Info, warn: TriangleAlert, command: Command, lang: Languages, path: Route,
    open: ExternalLink, file: FileText, aim: Crosshair, demo: FlaskConical, edit: Pencil, trash: Trash2,
    send: Send, check: Check, star: Star, bug: Bug, camera: Camera, asc: ArrowUp, desc: ArrowDown,
    logo: Radar, eye: Eye, ai: Sparkles,
  } as const;
  export type IconName = keyof typeof ICONS;
</script>

<script lang="ts">
  let { name, size = 16 }: { name: IconName; size?: number } = $props();
  const Glyph = $derived(ICONS[name]);
</script>

<Glyph {size} strokeWidth={1.9} aria-hidden="true" class="icon" />
