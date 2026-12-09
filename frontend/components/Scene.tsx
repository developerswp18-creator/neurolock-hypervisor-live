"use client";

import { Canvas, useFrame } from "@react-three/fiber";
import { Sparkles } from "@react-three/drei";
import { useMemo, useRef } from "react";
import * as THREE from "three";
import { fx } from "@/lib/fx";
import { POISONED, clamp, damp, layerY, lerp, phases, smoothstep } from "@/lib/layout";
import { useStore } from "@/lib/store";
import type { StationId } from "@/lib/types";
import { Dome, HeatColumn, NeuronField } from "./Effects3D";
import { Monolith } from "./Monolith";

const Y24 = layerY(POISONED);
const DEG = Math.PI / 180;

/** Seconds each station's camera choreography takes. */
const DURATION: Record<StationId, number> = {
  "mcp-station": 1.7,
  "entropy-station": 2.3,
  "redteam-station": 0.8,
  "guardrail-station": 2.1,
};

const easeInOut = (t: number) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);
const easeInPow = (t: number) => Math.pow(t, 2.3);
const easeOutExpo = (t: number) => (t >= 1 ? 1 : 1 - Math.pow(2, -10 * t));

interface Pose {
  pos: THREE.Vector3;
  look: THREE.Vector3;
  fov: number;
}

/**
 * Four distinct choreographies. `u` is 0..1 progress since the card was clicked, `from` the camera state at click time.
 *  1. mcp-station       Z-axis core X-ray dive: straight into the Monolith centre (z 1.8), slow ease-in.
 *  2. entropy-station   Orbital spiral: 65 degree orbit that swells outward and tilts to frame all 32 layers.
 *  3. redteam-station   Tactical macro lock-on: fast snap onto crimson layer #24 (z 2.6) with a tight lens.
 *  4. guardrail-station Reverse zoom-out: camera settles at z 9.5 while the lens widens (dolly-zoom) to reveal the dome.
 */
function choreograph(id: StationId, u: number, from: Pose, out: Pose): void {
  switch (id) {
    case "mcp-station": {
      const e = easeInPow(u);
      out.pos.set(lerp(from.pos.x, 0, e), lerp(from.pos.y, 0, e), lerp(from.pos.z, 1.8, e));
      out.look.set(lerp(from.look.x, 0, e), lerp(from.look.y, 0, e), lerp(from.look.z, 0, e));
      out.fov = lerp(from.fov, 48, e);
      break;
    }
    case "entropy-station": {
      const e = easeInOut(u);
      const r0 = Math.hypot(from.pos.x, from.pos.z);
      const a0 = Math.atan2(from.pos.x, from.pos.z);
      const a = a0 + e * 65 * DEG;
      const r = lerp(r0, 12.5, e) + Math.sin(e * Math.PI) * 2.6; // outward bulge makes the path a spiral
      const y = lerp(from.pos.y, 2.0, e) + Math.sin(e * Math.PI) * 1.4; // vertical tilt
      out.pos.set(Math.sin(a) * r, y, Math.cos(a) * r);
      out.look.set(0, lerp(from.look.y, -0.2, e), 0);
      out.fov = lerp(from.fov, 44, e);
      break;
    }
    case "redteam-station": {
      const e = easeOutExpo(u);
      out.pos.set(lerp(from.pos.x, 0.25, e), lerp(from.pos.y, Y24 + 0.05, e), lerp(from.pos.z, 2.6, e));
      out.look.set(lerp(from.look.x, 0, e), lerp(from.look.y, Y24, e), 0);
      out.fov = lerp(from.fov, 36, e);
      break;
    }
    case "guardrail-station": {
      const e = easeInOut(u);
      out.pos.set(lerp(from.pos.x, 0, e), lerp(from.pos.y, 1.2, e), lerp(from.pos.z, 9.5, e));
      out.look.set(0, lerp(from.look.y, 0, e), 0);
      out.fov = lerp(from.fov, 70, e);
      break;
    }
  }
}

function Beam() {
  const grp = useRef<THREE.Group>(null);
  const core = useRef<THREE.MeshBasicMaterial>(null);
  const halo = useRef<THREE.MeshBasicMaterial>(null);
  const pS = useRef(0);
  const L = 22;

  useFrame((_, dtRaw) => {
    const dt = Math.min(dtRaw, 0.05);
    pS.current = lerp(pS.current, useStore.getState().progress, damp(5, dt));
    const b = phases.beam(pS.current);
    if (grp.current) grp.current.visible = b > 0.003;
    if (core.current) core.current.opacity = b * 0.95;
    if (halo.current) halo.current.opacity = b * 0.22;
  });

  return (
    <group ref={grp} rotation-z={-0.26} visible={false}>
      <mesh position={[-L / 2, 0, 0]} rotation-z={Math.PI / 2}>
        <cylinderGeometry args={[0.035, 0.035, L, 12, 1, true]} />
        <meshBasicMaterial ref={core} color="#FCD9A0" transparent opacity={0} depthWrite={false} blending={THREE.AdditiveBlending} />
      </mesh>
      <mesh position={[-L / 2, 0, 0]} rotation-z={Math.PI / 2}>
        <cylinderGeometry args={[0.2, 0.2, L, 16, 1, true]} />
        <meshBasicMaterial ref={halo} color="#F59E0B" transparent opacity={0} depthWrite={false} blending={THREE.AdditiveBlending} side={THREE.DoubleSide} />
      </mesh>
    </group>
  );
}

function CameraRig() {
  const look = useRef(new THREE.Vector3(0, 0, 0));
  const want = useRef<Pose>({ pos: new THREE.Vector3(), look: new THREE.Vector3(), fov: 40 });
  const from = useRef<Pose>({ pos: new THREE.Vector3(), look: new THREE.Vector3(), fov: 40 });
  const actPos = useRef(new THREE.Vector3());
  const actLook = useRef(new THREE.Vector3());
  const overview = useRef(new THREE.Vector3());
  const proj = useRef(new THREE.Vector3());
  const lastFocusAt = useRef(-1);
  const pS = useRef(0);
  const shift = useRef(0);

  useFrame((state, dtRaw) => {
    const dt = Math.min(dtRaw, 0.05);
    const cam = state.camera as THREE.PerspectiveCamera;
    const { progress, focus, focusAt, domeOn } = useStore.getState();
    pS.current = lerp(pS.current, progress, damp(5, dt));
    const p = pS.current;
    const t = state.clock.elapsedTime;
    const now = performance.now();

    // Capture the camera state each time a card is clicked so every choreography starts from where we are.
    if (focus && focusAt !== lastFocusAt.current) {
      from.current.pos.copy(cam.position);
      from.current.look.copy(look.current);
      from.current.fov = cam.fov;
    }
    lastFocusAt.current = focusAt;

    if (focus) {
      const u = clamp((now - focusAt) / 1000 / DURATION[focus]);
      choreograph(focus, u, from.current, want.current);
      // scripted path: follow it exactly (the choreography is already eased)
      cam.position.copy(want.current.pos);
      look.current.copy(want.current.look);
      fx.xray = lerp(fx.xray, focus === "mcp-station" ? smoothstep(0.45, 1, u) : 0, damp(6, dt));
      fx.heat = lerp(fx.heat, focus === "entropy-station" ? smoothstep(0.3, 1, u) : 0, damp(5, dt));
      fx.dome = lerp(fx.dome, focus === "guardrail-station" ? smoothstep(0.2, 0.95, u) : domeOn ? 1 : 0, damp(4, dt));
      cam.fov = lerp(cam.fov, want.current.fov, damp(10, dt));
    } else {
      const a2 = clamp((p - 0.3) / 0.3);
      const arc = Math.sin(a2 * Math.PI); // 0 at 30% and 60%, 1 at 45%
      const dolly = lerp(18.5, 15.5, smoothstep(0.18, 0.3, p));
      const radius = lerp(dolly, 8.8, arc);
      const theta = arc * 0.95;
      actPos.current.set(Math.sin(theta) * radius, arc * 1.3, Math.cos(theta) * radius);
      actLook.current.set(0, Y24 * 0.75 * arc * smoothstep(0.38, 0.47, p), 0);
      const ch = phases.chamber(p);
      overview.current.set(Math.sin(t * 0.1) * 0.6, 0.8 + Math.sin(t * 0.13) * 0.2, 16.8);
      want.current.pos.copy(actPos.current).lerp(overview.current, ch);
      want.current.look.copy(actLook.current).lerp(proj.current.set(0, 0, 0), ch);
      const k = damp(3.2, dt); // smooth return to the default chamber framing
      cam.position.lerp(want.current.pos, k);
      look.current.lerp(want.current.look, k);
      cam.fov = lerp(cam.fov, 40, damp(4, dt));
      fx.xray = lerp(fx.xray, 0, damp(5, dt));
      fx.heat = lerp(fx.heat, 0, damp(5, dt));
      fx.dome = lerp(fx.dome, domeOn ? 1 : 0, damp(4, dt));
    }
    cam.lookAt(look.current);

    // Shift the projected image right while a station is fullscreen, so the Monolith stays visible beside the panel.
    shift.current = lerp(shift.current, focus ? 1 : 0, damp(3, dt));
    const { width, height } = state.size;
    if (shift.current > 0.002) {
      cam.updateProjectionMatrix();
      cam.setViewOffset(width, height, -width * 0.19 * shift.current, 0, width, height);
    } else {
      if (cam.view?.enabled) cam.clearViewOffset();
      cam.updateProjectionMatrix();
    }

    // Holographic reticle follows layer #24 on screen (DOM element rendered by the Red-Team expanded view).
    const el = typeof document !== "undefined" ? document.getElementById("nl-reticle") : null;
    if (el) {
      cam.updateMatrixWorld();
      proj.current.set(0, Y24, 0).project(cam);
      const x = (proj.current.x * 0.5 + 0.5) * width;
      const y = (-proj.current.y * 0.5 + 0.5) * height;
      el.style.transform = `translate3d(${x.toFixed(1)}px, ${y.toFixed(1)}px, 0) translate(-50%, -50%)`;
    }
  });
  return null;
}

export default function Scene({ active }: { active: boolean }) {
  const camera = useMemo(() => ({ position: [0, 0, 18.5] as [number, number, number], fov: 40, near: 0.1, far: 80 }), []);
  return (
    <Canvas
      frameloop={active ? "always" : "never"}
      dpr={[1, 1.75]}
      camera={camera}
      gl={{ antialias: true, alpha: true, powerPreference: "high-performance" }}
      onCreated={({ gl }) => gl.setClearColor(0x000000, 0)}
      style={{ position: "absolute", inset: 0 }}
    >
      <Beam />
      <Monolith />
      <NeuronField />
      <HeatColumn />
      <Dome />
      <Sparkles count={110} scale={[12, 11, 7]} size={2.2} speed={0.22} opacity={0.5} color="#E2E8F0" />
      <CameraRig />
    </Canvas>
  );
}
