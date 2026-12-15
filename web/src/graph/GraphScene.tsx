import { useEffect, useRef } from "react";
import * as THREE from "three";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";
import type { FindingSummary, GraphEdge, GraphNode } from "./types";
import { severityColor } from "./types";

export type GraphSceneProps = {
  graphKey: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  colorFor: Map<string, string>;
  selectedId: string | null;
  hoveredId: string | null;
  highlightIds: Set<string>;
  findingsByNode: Map<string, FindingSummary>;
  hubIds: Set<string>;
  resetSignal: number;
  reducedMotion: boolean;
  onHover: (id: string | null) => void;
  onSelect: (id: string | null) => void;
  onWebGLError: () => void;
};

type NodeVisual = {
  node: GraphNode;
  sprite: THREE.Sprite;
  material: THREE.SpriteMaterial;
  ring: THREE.Sprite | null;
  ringMaterial: THREE.SpriteMaterial | null;
  ringOpacity: number;
  baseScale: number;
  baseOpacity: number;
  baseColor: THREE.Color;
  worldPos: THREE.Vector3;
};

type EdgeRange = {
  edge: GraphEdge;
  offset: number;
  count: number;
};

type FlyState = {
  fromPos: THREE.Vector3;
  toPos: THREE.Vector3;
  fromTarget: THREE.Vector3;
  toTarget: THREE.Vector3;
  start: number;
  duration: number;
};

type SceneRuntime = {
  renderer: THREE.WebGLRenderer;
  scene: THREE.Scene;
  camera: THREE.PerspectiveCamera;
  controls: OrbitControls;
  graphGroup: THREE.Group;
  starPoints: THREE.Points;
  starGeometry: THREE.BufferGeometry;
  starMaterial: THREE.PointsMaterial;
  orbTexture: THREE.CanvasTexture;
  ringTexture: THREE.CanvasTexture;
  labelLayer: HTMLDivElement;
  labels: Map<string, HTMLDivElement>;
  nodes: NodeVisual[];
  nodeById: Map<string, NodeVisual>;
  edges: EdgeRange[];
  lineGeometry: THREE.BufferGeometry | null;
  lineMaterial: THREE.LineBasicMaterial | null;
  lineColors: Float32Array | null;
  fitPosition: THREE.Vector3;
  fitTarget: THREE.Vector3;
  hasFit: boolean;
  fly: FlyState | null;
  lastHoverId: string | null;
  pointerDown: { x: number; y: number } | null;
  width: number;
  height: number;
  frame: number;
  resizeObserver: ResizeObserver;
  cleanup: () => void;
};

const EDGE_EXTRACTED = new THREE.Color("#7c93d6");
const EDGE_INFERRED = new THREE.Color("#b48bd6");
const EDGE_HIGHLIGHT: Record<string, THREE.Color> = {
  contains: new THREE.Color("#c4b5fd"),
  imports: new THREE.Color("#67e8f9"),
  calls: new THREE.Color("#fbbf24"),
};
const WHITE = new THREE.Color("#ffffff");
const tempVec = new THREE.Vector3();
const tempColor = new THREE.Color();

function createOrbTexture(): THREE.CanvasTexture {
  const canvas = document.createElement("canvas");
  canvas.width = 128;
  canvas.height = 128;
  const ctx = canvas.getContext("2d");
  if (ctx) {
    const gradient = ctx.createRadialGradient(64, 64, 0, 64, 64, 64);
    gradient.addColorStop(0, "rgba(255,255,255,1)");
    gradient.addColorStop(0.16, "rgba(255,255,255,0.98)");
    gradient.addColorStop(0.3, "rgba(255,255,255,0.72)");
    gradient.addColorStop(0.52, "rgba(255,255,255,0.24)");
    gradient.addColorStop(0.78, "rgba(255,255,255,0.06)");
    gradient.addColorStop(1, "rgba(255,255,255,0)");
    ctx.fillStyle = gradient;
    ctx.fillRect(0, 0, 128, 128);
  }
  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  return texture;
}

function createRingTexture(): THREE.CanvasTexture {
  const canvas = document.createElement("canvas");
  canvas.width = 128;
  canvas.height = 128;
  const ctx = canvas.getContext("2d");
  if (ctx) {
    ctx.strokeStyle = "rgba(255,255,255,0.95)";
    ctx.lineWidth = 5;
    ctx.shadowColor = "rgba(255,255,255,0.9)";
    ctx.shadowBlur = 12;
    ctx.beginPath();
    ctx.arc(64, 64, 52, 0, Math.PI * 2);
    ctx.stroke();
  }
  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  return texture;
}

function createStarfield(): { points: THREE.Points; geometry: THREE.BufferGeometry; material: THREE.PointsMaterial } {
  const count = 540;
  const positions = new Float32Array(count * 3);
  let seed = 1337;
  const random = () => {
    seed = (seed * 16807) % 2147483647;
    return (seed - 1) / 2147483646;
  };
  for (let i = 0; i < count; i += 1) {
    const theta = random() * Math.PI * 2;
    const phi = Math.acos(2 * random() - 1);
    const radius = 105 + random() * 100;
    positions[i * 3] = radius * Math.sin(phi) * Math.cos(theta);
    positions[i * 3 + 1] = radius * Math.cos(phi) * 0.75;
    positions[i * 3 + 2] = radius * Math.sin(phi) * Math.sin(theta);
  }
  const geometry = new THREE.BufferGeometry();
  geometry.setAttribute("position", new THREE.Float32BufferAttribute(positions, 3));
  const material = new THREE.PointsMaterial({
    color: 0x8ea3d6,
    size: 1.05,
    sizeAttenuation: true,
    transparent: true,
    opacity: 0.42,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });
  return { points: new THREE.Points(geometry, material), geometry, material };
}

function nodeSize(node: GraphNode): number {
  const degree = node.degree || 0;
  switch (node.kind) {
    case "subsystem":
      return 3.4 + Math.min(3, Math.sqrt(Math.max(1, degree)) * 0.34 + 0.45);
    case "module":
      return 1.15 + Math.min(1.6, Math.log2(1 + (node.lines ?? 20) / 80) * 0.46 + degree * 0.04);
    case "manifest":
    case "doc":
      return 1.02 + Math.min(0.9, degree * 0.055);
    case "hotspot":
      return 1.55;
    default:
      return 0.62 + Math.min(0.75, degree * 0.065);
  }
}

function clearGraph(runtime: SceneRuntime) {
  for (const visual of runtime.nodes) {
    runtime.graphGroup.remove(visual.sprite);
    visual.material.dispose();
    if (visual.ring) {
      runtime.graphGroup.remove(visual.ring);
      visual.ringMaterial?.dispose();
    }
  }
  runtime.nodes = [];
  runtime.nodeById.clear();
  runtime.edges = [];
  if (runtime.lineGeometry) {
    runtime.lineGeometry.dispose();
  }
  if (runtime.lineMaterial) {
    runtime.lineMaterial.dispose();
  }
  runtime.lineGeometry = null;
  runtime.lineMaterial = null;
  runtime.lineColors = null;
  while (runtime.graphGroup.children.length > 0) {
    runtime.graphGroup.remove(runtime.graphGroup.children[0]);
  }
  for (const element of runtime.labels.values()) element.remove();
  runtime.labels.clear();
}

function computeFit(runtime: SceneRuntime, nodes: GraphNode[]): { position: THREE.Vector3; target: THREE.Vector3 } {
  if (nodes.length === 0) {
    return { position: new THREE.Vector3(42, 32, 66), target: new THREE.Vector3(0, 0, 0) };
  }
  const box = new THREE.Box3();
  for (const node of nodes) {
    box.expandByPoint(tempVec.set(node.position[0], node.position[1], node.position[2]));
  }
  const target = box.getCenter(new THREE.Vector3());
  const direction = new THREE.Vector3(0.38, 0.46, 1).normalize();
  const forward = direction.clone().negate();
  const worldUp = new THREE.Vector3(0, 1, 0);
  const right = new THREE.Vector3().crossVectors(forward, worldUp);
  if (right.lengthSq() < 0.0001) right.set(1, 0, 0);
  right.normalize();
  const up = new THREE.Vector3().crossVectors(right, forward).normalize();
  let halfWidth = 5;
  let halfHeight = 5;
  let halfDepth = 0;
  for (const node of nodes) {
    tempVec.set(node.position[0], node.position[1], node.position[2]).sub(target);
    halfWidth = Math.max(halfWidth, Math.abs(tempVec.dot(right)) + 4);
    halfHeight = Math.max(halfHeight, Math.abs(tempVec.dot(up)) + 4);
    halfDepth = Math.max(halfDepth, Math.abs(tempVec.dot(direction)));
  }
  // Leave breathing room on the right for the insights/detail glass panel by
  // shifting the camera target slightly along the screen-right axis.
  const panelShift = halfWidth * 0.12;
  target.addScaledVector(right, panelShift);
  halfWidth += panelShift;
  const tanHalfFov = Math.tan(THREE.MathUtils.degToRad(runtime.camera.fov / 2));
  const aspect = Math.max(runtime.camera.aspect, 0.55);
  const verticalDistance = halfHeight / tanHalfFov + halfDepth;
  const horizontalDistance = halfWidth / (tanHalfFov * aspect) + halfDepth;
  const distance = Math.max(verticalDistance, horizontalDistance, 20) * 0.88 + 2;
  const position = target.clone().addScaledVector(direction, distance);
  return { position, target };
}

function flyTo(runtime: SceneRuntime, position: THREE.Vector3, target: THREE.Vector3, reducedMotion: boolean, duration = 720) {
  if (reducedMotion) {
    runtime.camera.position.copy(position);
    runtime.controls.target.copy(target);
    runtime.controls.update();
    runtime.fly = null;
    return;
  }
  runtime.fly = {
    fromPos: runtime.camera.position.clone(),
    toPos: position.clone(),
    fromTarget: runtime.controls.target.clone(),
    toTarget: target.clone(),
    start: performance.now(),
    duration,
  };
}

function pickNode(runtime: SceneRuntime, clientX: number, clientY: number): string | null {
  const rect = runtime.renderer.domElement.getBoundingClientRect();
  if (rect.width === 0 || rect.height === 0) return null;
  const px = clientX - rect.left;
  const py = clientY - rect.top;
  const halfFovTan = Math.tan(THREE.MathUtils.degToRad(runtime.camera.fov / 2));
  let bestId: string | null = null;
  let bestScore = Number.POSITIVE_INFINITY;
  for (const visual of runtime.nodes) {
    tempVec.copy(visual.worldPos).project(runtime.camera);
    if (tempVec.z < -1 || tempVec.z > 1) continue;
    const sx = (tempVec.x * 0.5 + 0.5) * rect.width;
    const sy = (-tempVec.y * 0.5 + 0.5) * rect.height;
    const distance = Math.hypot(px - sx, py - sy);
    const depth = runtime.camera.position.distanceTo(visual.worldPos);
    const pxPerWorld = rect.height / (2 * halfFovTan * Math.max(depth, 0.1));
    const radius = Math.max(7, visual.sprite.scale.x * 0.5 * pxPerWorld) + (visual.node.kind === "subsystem" ? 8 : 4);
    if (distance <= radius) {
      const score = distance / radius;
      if (score < bestScore) {
        bestScore = score;
        bestId = visual.node.id;
      }
    }
  }
  return bestId;
}

function applyAppearance(runtime: SceneRuntime, props: GraphSceneProps) {
  const { selectedId, hoveredId, highlightIds, findingsByNode, hubIds } = props;
  const neighbors = new Set<string>();
  if (selectedId) {
    neighbors.add(selectedId);
    for (const range of runtime.edges) {
      if (range.edge.source === selectedId) neighbors.add(range.edge.target);
      if (range.edge.target === selectedId) neighbors.add(range.edge.source);
    }
  }

  for (const visual of runtime.nodes) {
    const { node, material, sprite, baseScale, baseColor } = visual;
    const summary = findingsByNode.get(node.id);
    let scale = baseScale;
    let opacity = visual.baseOpacity;
    material.color.copy(baseColor);
    // Affected nodes shift from their subsystem color toward finding severity
    // and grow slightly, so hotspots stand out before anything is selected.
    if (summary) {
      tempColor.set(severityColor(summary.maxSeverity));
      material.color.lerp(tempColor, 0.72);
      scale *= 1 + Math.min(0.24, 0.04 * summary.count);
    }
    if (selectedId) {
      if (node.id === selectedId) {
        material.color.lerp(WHITE, 0.35);
        scale *= 1.35;
        opacity = 1;
      } else if (neighbors.has(node.id)) {
        scale *= 1.06;
        opacity = 1;
      } else {
        opacity *= 0.24;
      }
    } else if (hoveredId === node.id) {
      material.color.lerp(WHITE, 0.22);
      scale *= 1.2;
      opacity = 1;
    }
    if (highlightIds.size > 0) {
      if (highlightIds.has(node.id)) {
        material.color.lerp(WHITE, 0.2);
        scale *= 1.28;
        opacity = 1;
      } else {
        opacity *= 0.13;
      }
    }
    material.opacity = opacity;
    sprite.scale.setScalar(scale);

    if (visual.ring && visual.ringMaterial) {
      if (summary) {
        visual.ring.visible = true;
        visual.ringMaterial.color.set(severityColor(summary.maxSeverity));
        const ringScale = node.kind === "subsystem" ? baseScale * 1.8 : baseScale * 2.75;
        visual.ring.scale.setScalar(ringScale);
        const baseRing = summary.maxSeverity === "critical" || summary.maxSeverity === "high" ? 0.76 : 0.56;
        const faded = selectedId && node.id !== selectedId && !neighbors.has(node.id);
        visual.ringOpacity = faded ? baseRing * 0.35 : baseRing;
        visual.ringMaterial.opacity = visual.ringOpacity;
        if (highlightIds.size > 0 && !highlightIds.has(node.id)) visual.ringMaterial.opacity *= 0.2;
      } else {
        visual.ring.visible = false;
      }
    }
  }

  // Labels: subsystems plus selected, hovered, hubs, and a few search matches.
  const desired = new Map<string, { text: string; className: string }>();
  for (const visual of runtime.nodes) {
    if (visual.node.kind === "subsystem") {
      desired.set(visual.node.id, { text: visual.node.label, className: "fg-label fg-label-subsystem" });
    }
  }
  for (const id of hubIds) {
    const visual = runtime.nodeById.get(id);
    if (visual && visual.node.kind !== "subsystem") {
      desired.set(id, { text: visual.node.label, className: "fg-label fg-label-hub" });
    }
  }
  let matchCount = 0;
  for (const id of highlightIds) {
    if (matchCount >= 8) break;
    const visual = runtime.nodeById.get(id);
    if (!visual || desired.has(id)) continue;
    desired.set(id, { text: visual.node.label, className: "fg-label fg-label-match" });
    matchCount += 1;
  }
  if (hoveredId) {
    const visual = runtime.nodeById.get(hoveredId);
    if (visual) desired.set(hoveredId, { text: visual.node.label, className: "fg-label fg-label-hover" });
  }
  if (selectedId) {
    const visual = runtime.nodeById.get(selectedId);
    if (visual) desired.set(selectedId, { text: visual.node.label, className: "fg-label fg-label-selected" });
  }
  for (const [id, element] of runtime.labels) {
    if (!desired.has(id)) {
      element.remove();
      runtime.labels.delete(id);
    }
  }
  for (const [id, spec] of desired) {
    let element = runtime.labels.get(id);
    if (!element) {
      element = document.createElement("div");
      element.style.opacity = "0";
      runtime.labelLayer.appendChild(element);
      runtime.labels.set(id, element);
    }
    if (element.textContent !== spec.text) element.textContent = spec.text;
    if (element.className !== spec.className) element.className = spec.className;
  }

  // Edge colors encode provenance, emphasis, and relation highlights.
  if (runtime.lineGeometry && runtime.lineColors) {
    const colors = runtime.lineColors;
    const anyHighlight = highlightIds.size > 0;
    for (const range of runtime.edges) {
      const edge = range.edge;
      const connectedToSelected = !!selectedId && (edge.source === selectedId || edge.target === selectedId);
      const connectedToHover = !!hoveredId && (edge.source === hoveredId || edge.target === hoveredId);
      const connectedToHighlight = anyHighlight && (highlightIds.has(edge.source) || highlightIds.has(edge.target));
      tempColor.copy(edge.provenance === "EXTRACTED" ? EDGE_EXTRACTED : EDGE_INFERRED);
      let intensity = edge.provenance === "EXTRACTED" ? 0.8 : 0.46;
      if (edge.relation === "contains") intensity *= 0.55;
      let highlighted = false;
      if (selectedId) {
        if (connectedToSelected) {
          tempColor.copy(EDGE_HIGHLIGHT[edge.relation] ?? EDGE_HIGHLIGHT.imports);
          intensity = 0.95;
          highlighted = true;
        } else {
          intensity *= 0.08;
        }
      } else if (hoveredId && connectedToHover) {
        tempColor.copy(EDGE_HIGHLIGHT[edge.relation] ?? EDGE_HIGHLIGHT.imports);
        intensity = 0.75;
        highlighted = true;
      }
      if (anyHighlight && !highlighted) {
        if (connectedToHighlight) {
          tempColor.copy(EDGE_HIGHLIGHT[edge.relation] ?? EDGE_HIGHLIGHT.imports);
          intensity = 0.85;
        } else {
          intensity *= 0.14;
        }
      }
      const r = tempColor.r * intensity;
      const g = tempColor.g * intensity;
      const b = tempColor.b * intensity;
      for (let i = range.offset; i < range.offset + range.count; i += 3) {
        colors[i] = r;
        colors[i + 1] = g;
        colors[i + 2] = b;
      }
    }
    const attribute = runtime.lineGeometry.getAttribute("color") as THREE.BufferAttribute | undefined;
    if (attribute) attribute.needsUpdate = true;
  }
}

export function GraphScene(props: GraphSceneProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const runtimeRef = useRef<SceneRuntime | null>(null);
  const latestRef = useRef(props);
  latestRef.current = props;
  const lastResetRef = useRef(0);
  const lastGraphKeyRef = useRef<string>("");

  // Initialize renderer, camera, controls, pointers, labels and animation loop once.
  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: "high-performance" });
    } catch {
      latestRef.current.onWebGLError();
      return;
    }
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setClearColor(0x000000, 0);
    renderer.domElement.className = "fg-canvas";
    renderer.domElement.setAttribute("aria-hidden", "true");
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(45, 1, 0.1, 2000);
    camera.position.set(34, 40, 78);
    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.075;
    controls.rotateSpeed = 0.65;
    controls.zoomSpeed = 0.85;
    controls.panSpeed = 0.7;
    controls.minDistance = 7;
    controls.maxDistance = 320;
    controls.target.set(0, 0, 0);

    const graphGroup = new THREE.Group();
    scene.add(graphGroup);
    const stars = createStarfield();
    scene.add(stars.points);

    const labelLayer = document.createElement("div");
    labelLayer.className = "fg-label-layer";
    container.appendChild(labelLayer);

    const width = Math.max(container.clientWidth, 320);
    const height = Math.max(container.clientHeight, 320);
    const runtime: SceneRuntime = {
      renderer,
      scene,
      camera,
      controls,
      graphGroup,
      starPoints: stars.points,
      starGeometry: stars.geometry,
      starMaterial: stars.material,
      orbTexture: createOrbTexture(),
      ringTexture: createRingTexture(),
      labelLayer,
      labels: new Map(),
      nodes: [],
      nodeById: new Map(),
      edges: [],
      lineGeometry: null,
      lineMaterial: null,
      lineColors: null,
      fitPosition: new THREE.Vector3(42, 32, 66),
      fitTarget: new THREE.Vector3(0, 0, 0),
      hasFit: false,
      fly: null,
      lastHoverId: null,
      pointerDown: null,
      width,
      height,
      frame: 0,
      resizeObserver: new ResizeObserver(() => undefined),
      cleanup: () => undefined,
    };
    runtimeRef.current = runtime;

    const resize = () => {
      const nextWidth = Math.max(container.clientWidth, 1);
      const nextHeight = Math.max(container.clientHeight, 1);
      runtime.width = nextWidth;
      runtime.height = nextHeight;
      camera.aspect = nextWidth / nextHeight;
      camera.updateProjectionMatrix();
      renderer.setSize(nextWidth, nextHeight, false);
    };
    resize();
    const resizeObserver = new ResizeObserver(resize);
    resizeObserver.observe(container);
    runtime.resizeObserver = resizeObserver;
    controls.addEventListener("start", () => {
      runtime.fly = null;
    });

    const emitHover = (id: string | null) => {
      if (runtime.lastHoverId === id) return;
      runtime.lastHoverId = id;
      latestRef.current.onHover(id);
    };
    const onPointerMove = (event: PointerEvent) => {
      if (event.pointerType === "touch") return;
      if (event.buttons !== 0) {
        renderer.domElement.style.cursor = "grabbing";
        if (runtime.lastHoverId !== null) emitHover(null);
        return;
      }
      const id = pickNode(runtime, event.clientX, event.clientY);
      renderer.domElement.style.cursor = id ? "pointer" : "grab";
      emitHover(id);
    };
    const onPointerLeave = () => {
      renderer.domElement.style.cursor = "grab";
      emitHover(null);
    };
    const onPointerDown = (event: PointerEvent) => {
      runtime.pointerDown = { x: event.clientX, y: event.clientY };
      renderer.domElement.style.cursor = "grabbing";
    };
    const onPointerUp = (event: PointerEvent) => {
      const down = runtime.pointerDown;
      runtime.pointerDown = null;
      if (!down) return;
      const moved = Math.hypot(event.clientX - down.x, event.clientY - down.y);
      if (moved > 6 || event.button !== 0) {
        renderer.domElement.style.cursor = "grab";
        return;
      }
      const id = pickNode(runtime, event.clientX, event.clientY);
      renderer.domElement.style.cursor = id ? "pointer" : "grab";
      latestRef.current.onSelect(id);
      if (event.pointerType !== "touch") emitHover(id);
    };
    renderer.domElement.addEventListener("pointermove", onPointerMove);
    renderer.domElement.addEventListener("pointerleave", onPointerLeave);
    renderer.domElement.addEventListener("pointerdown", onPointerDown);
    renderer.domElement.addEventListener("pointerup", onPointerUp);

    let lastFrame = performance.now();
    const animate = (now: number) => {
      runtime.frame = window.requestAnimationFrame(animate);
      const delta = Math.min(Math.max((now - lastFrame) / 1000, 0), 0.1);
      lastFrame = now;
      const reducedMotion = latestRef.current.reducedMotion;

      if (runtime.fly) {
        const fly = runtime.fly;
        const progress = Math.min(1, (performance.now() - fly.start) / fly.duration);
        const eased = progress < 0.5 ? 4 * progress * progress * progress : 1 - Math.pow(-2 * progress + 2, 3) / 2;
        camera.position.lerpVectors(fly.fromPos, fly.toPos, eased);
        controls.target.lerpVectors(fly.fromTarget, fly.toTarget, eased);
        if (progress >= 1) runtime.fly = null;
      }
      controls.update();

      if (!reducedMotion) {
        runtime.starPoints.rotation.y += delta * 0.008;
        const time = performance.now() / 1000;
        for (let i = 0; i < runtime.nodes.length; i += 1) {
          const visual = runtime.nodes[i];
          if (visual.ring && visual.ringMaterial && visual.ring.visible) {
            visual.ringMaterial.opacity = visual.ringOpacity * (0.78 + 0.22 * Math.sin(time * 2.1 + i * 0.7));
          }
        }
      }

      const cameraDistance = camera.position.distanceTo(controls.target);
      for (const [id, element] of runtime.labels) {
        const visual = runtime.nodeById.get(id);
        if (!visual) {
          element.style.opacity = "0";
          continue;
        }
        tempVec.copy(visual.worldPos).project(camera);
        if (tempVec.z < -1 || tempVec.z > 1 || tempVec.x < -1.15 || tempVec.x > 1.15 || tempVec.y < -1.15 || tempVec.y > 1.15) {
          element.style.opacity = "0";
          continue;
        }
        const x = (tempVec.x * 0.5 + 0.5) * runtime.width;
        const y = (-tempVec.y * 0.5 + 0.5) * runtime.height;
        element.style.transform = `translate(-50%, -50%) translate3d(${x}px, ${y}px, 0)`;
        const hideHubLabel = element.classList.contains("fg-label-hub") && cameraDistance > 135;
        element.style.opacity = hideHubLabel ? "0" : "1";
      }

      renderer.render(scene, camera);
    };
    runtime.frame = window.requestAnimationFrame(animate);

    runtime.cleanup = () => {
      window.cancelAnimationFrame(runtime.frame);
      resizeObserver.disconnect();
      renderer.domElement.removeEventListener("pointermove", onPointerMove);
      renderer.domElement.removeEventListener("pointerleave", onPointerLeave);
      renderer.domElement.removeEventListener("pointerdown", onPointerDown);
      renderer.domElement.removeEventListener("pointerup", onPointerUp);
      clearGraph(runtime);
      stars.geometry.dispose();
      stars.material.dispose();
      runtime.orbTexture.dispose();
      runtime.ringTexture.dispose();
      controls.dispose();
      renderer.dispose();
      renderer.domElement.remove();
      labelLayer.remove();
    };

    return () => {
      runtime.cleanup();
      if (runtimeRef.current === runtime) runtimeRef.current = null;
    };
  }, []);

  // Rebuild graph objects when visible nodes/edges change.
  useEffect(() => {
    const runtime = runtimeRef.current;
    if (!runtime) return;
    clearGraph(runtime);
    const { nodes, edges, colorFor, findingsByNode } = latestRef.current;

    for (const node of nodes) {
      const position = new THREE.Vector3(node.position[0], node.position[1], node.position[2]);
      const baseColor = new THREE.Color(colorFor.get(node.subsystem) ?? "#94a3b8");
      const baseScale = nodeSize(node);
      const baseOpacity = node.kind === "symbol" ? 0.88 : node.kind === "doc" ? 0.86 : 0.96;
      const material = new THREE.SpriteMaterial({
        map: runtime.orbTexture,
        color: baseColor.clone(),
        transparent: true,
        opacity: baseOpacity,
        depthWrite: false,
        blending: THREE.AdditiveBlending,
      });
      const sprite = new THREE.Sprite(material);
      sprite.position.copy(position);
      sprite.scale.setScalar(baseScale);
      runtime.graphGroup.add(sprite);

      let ring: THREE.Sprite | null = null;
      let ringMaterial: THREE.SpriteMaterial | null = null;
      if (findingsByNode.has(node.id)) {
        ringMaterial = new THREE.SpriteMaterial({
          map: runtime.ringTexture,
          color: 0xffffff,
          transparent: true,
          opacity: 0.7,
          depthWrite: false,
          blending: THREE.AdditiveBlending,
        });
        ring = new THREE.Sprite(ringMaterial);
        ring.position.copy(position);
        ring.scale.setScalar(baseScale * 3);
        runtime.graphGroup.add(ring);
      }

      const visual: NodeVisual = {
        node,
        sprite,
        material,
        ring,
        ringMaterial,
        ringOpacity: 0.7,
        baseScale,
        baseOpacity,
        baseColor,
        worldPos: position,
      };
      runtime.nodes.push(visual);
      runtime.nodeById.set(node.id, visual);
    }

    const positions: number[] = [];
    const ranges: EdgeRange[] = [];
    const segments = 6;
    for (const edge of edges) {
      const sourceVisual = runtime.nodeById.get(edge.source);
      const targetVisual = runtime.nodeById.get(edge.target);
      if (!sourceVisual || !targetVisual) continue;
      const start = sourceVisual.worldPos;
      const end = targetVisual.worldPos;
      const direction = tempVec.copy(end).sub(start);
      const length = direction.length();
      if (length < 0.001) continue;
      const mid = new THREE.Vector3().addVectors(start, end).multiplyScalar(0.5);
      const perp = new THREE.Vector3().crossVectors(direction, new THREE.Vector3(0, 1, 0));
      if (perp.lengthSq() < 0.0001) perp.crossVectors(direction, new THREE.Vector3(1, 0, 0));
      perp.normalize();
      const bend = edge.relation === "contains" ? 0.055 : 0.11;
      const control = mid.clone().addScaledVector(perp, length * bend);
      const offset = positions.length;
      const verticesPerEdge = segments * 2;
      let previous = new THREE.Vector3();
      for (let s = 0; s <= segments; s += 1) {
        const t = s / segments;
        const inv = 1 - t;
        const point = new THREE.Vector3(
          inv * inv * start.x + 2 * inv * t * control.x + t * t * end.x,
          inv * inv * start.y + 2 * inv * t * control.y + t * t * end.y,
          inv * inv * start.z + 2 * inv * t * control.z + t * t * end.z,
        );
        if (s > 0) {
          positions.push(previous.x, previous.y, previous.z, point.x, point.y, point.z);
        }
        previous = point;
      }
      ranges.push({ edge, offset, count: verticesPerEdge * 3 });
    }

    if (positions.length > 0) {
      const geometry = new THREE.BufferGeometry();
      geometry.setAttribute("position", new THREE.Float32BufferAttribute(positions, 3));
      const colors = new Float32Array(positions.length);
      const colorAttr = new THREE.Float32BufferAttribute(colors, 3);
      geometry.setAttribute("color", colorAttr);
      const material = new THREE.LineBasicMaterial({
        vertexColors: true,
        transparent: true,
        opacity: 0.95,
        depthWrite: false,
        blending: THREE.AdditiveBlending,
      });
      const lines = new THREE.LineSegments(geometry, material);
      runtime.graphGroup.add(lines);
      runtime.lineGeometry = geometry;
      runtime.lineMaterial = material;
      runtime.lineColors = colorAttr.array as Float32Array;
    }
    runtime.edges = ranges;
    applyAppearance(runtime, latestRef.current);
  }, [props.nodes, props.edges, props.colorFor, props.findingsByNode]);

  // Fit the camera when the repository/graph changes.
  useEffect(() => {
    const runtime = runtimeRef.current;
    if (!runtime) return;
    const fit = computeFit(runtime, latestRef.current.nodes);
    runtime.fitPosition.copy(fit.position);
    runtime.fitTarget.copy(fit.target);
    runtime.hasFit = true;
    runtime.camera.position.copy(fit.position);
    runtime.controls.target.copy(fit.target);
    runtime.controls.update();
    runtime.fly = null;
    lastGraphKeyRef.current = props.graphKey;
    lastResetRef.current = props.resetSignal;
  }, [props.graphKey]);

  // Update emphasis, labels, and edge colors.
  useEffect(() => {
    const runtime = runtimeRef.current;
    if (!runtime) return;
    applyAppearance(runtime, latestRef.current);
  }, [props.selectedId, props.hoveredId, props.highlightIds, props.findingsByNode, props.hubIds, props.graphKey, props.reducedMotion]);

  // Fly the camera toward a selected node.
  useEffect(() => {
    const runtime = runtimeRef.current;
    if (!runtime || !runtime.hasFit || !props.selectedId) return;
    const visual = runtime.nodeById.get(props.selectedId);
    if (!visual) return;
    const direction = runtime.camera.position.clone().sub(runtime.controls.target);
    if (direction.lengthSq() < 0.0001) direction.set(0.4, 0.36, 1);
    direction.normalize();
    const targetDistance = visual.node.kind === "subsystem" ? 42 : visual.node.kind === "module" || visual.node.kind === "manifest" || visual.node.kind === "doc" ? 24 : 17;
    const position = visual.worldPos.clone().addScaledVector(direction, targetDistance);
    flyTo(runtime, position, visual.worldPos.clone(), latestRef.current.reducedMotion, 680);
  }, [props.selectedId, props.graphKey]);

  // Reset view button.
  useEffect(() => {
    const runtime = runtimeRef.current;
    if (!runtime || !runtime.hasFit) return;
    if (props.resetSignal <= lastResetRef.current) return;
    lastResetRef.current = props.resetSignal;
    flyTo(runtime, runtime.fitPosition, runtime.fitTarget, latestRef.current.reducedMotion, 720);
  }, [props.resetSignal]);

  return <div ref={mountRef} className="fg-canvas-host" />;
}
