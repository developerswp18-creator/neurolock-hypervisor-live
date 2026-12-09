"use client";

import { useFrame } from "@react-three/fiber";
import { Html } from "@react-three/drei";
import { useEffect, useMemo, useRef } from "react";
import * as THREE from "three";
import { NUM_LAYERS, POISONED, SPACING, clamp, damp, layerY, lerp, phases } from "@/lib/layout";
import { fx } from "@/lib/fx";
import { useStore } from "@/lib/store";

const VERT = /* glsl */ `
  attribute vec4 aState;
  attribute float aIdx;
  attribute float aScar;
  varying float vScar;
  varying vec2 vUv;
  varying vec3 vN;
  varying vec3 vV;
  varying vec4 vS;
  varying float vI;
  void main() {
    vUv = uv;
    vS = aState;
    vI = aIdx;
    vScar = aScar;
    mat4 m = modelMatrix * instanceMatrix;
    vec4 wp = m * vec4(position, 1.0);
    vN = normalize(mat3(m) * normal);
    vV = cameraPosition - wp.xyz;
    gl_Position = projectionMatrix * viewMatrix * wp;
  }
`;

const FRAG = /* glsl */ `
  uniform float uTime;
  uniform float uOpacity;
  uniform float uXray;
  uniform float uPulse;
  uniform float uHeat;
  uniform vec3 uPlat;
  uniform vec3 uCyan;
  uniform vec3 uAmber;
  uniform vec3 uCrimson;
  varying vec2 vUv;
  varying vec3 vN;
  varying vec3 vV;
  varying vec4 vS;
  varying float vI;
  varying float vScar;

  float hash(vec2 p) { return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453); }
  float vnoise(vec2 p) {
    vec2 i = floor(p);
    vec2 f = fract(p);
    f = f * f * (3.0 - 2.0 * f);
    return mix(mix(hash(i), hash(i + vec2(1.0, 0.0)), f.x),
               mix(hash(i + vec2(0.0, 1.0)), hash(i + vec2(1.0, 1.0)), f.x), f.y);
  }

  void main() {
    vec3 N = normalize(vN);
    vec3 V = normalize(vV);
    float fres = pow(1.0 - abs(dot(N, V)), 2.2);
    vec2 e = min(vUv, 1.0 - vUv);
    float edge = 1.0 - smoothstep(0.0, 0.04, min(e.x, e.y));

    float energy = vS.x;
    float pulse = 0.5 + 0.5 * sin(uTime * 1.6 + vI * 0.7);
    float flow = smoothstep(0.9, 1.0, 0.5 + 0.5 * sin(uTime * 0.9 - vI * 0.35));
    vec3 calm = mix(uPlat, uCyan, 0.5 + 0.5 * sin(vI * 0.4 + uTime * 0.3));

    vec3 col = calm * (0.07 + 0.22 * pulse * energy + 0.9 * flow * energy);
    col += calm * fres * 0.5;
    col += calm * edge * (0.55 + 0.45 * pulse);
    // X-ray: see through the faces, show the neuron lattice and bright wire edges
    vec2 g = abs(fract(vUv * vec2(12.0, 5.0)) - 0.5);
    float lattice = smoothstep(0.44, 0.5, max(g.x, g.y));
    col += calm * (lattice * 0.55 + edge * 1.4) * uXray;
    col *= 1.0 - 0.45 * uXray * (1.0 - edge);

    // entropy heat (amber)
    float heat = clamp(vS.z, 0.0, 1.0);
    col = mix(col, uAmber * (0.35 + fres * 0.9 + edge * 1.2), heat * (0.6 + 0.4 * uHeat));
    col += mix(uAmber, uCrimson, heat) * heat * uHeat * 0.7;

    // crimson fracture with ridged-noise cracks
    float fr = clamp(vS.y, 0.0, 1.0);
    vec2 cp = vUv * vec2(6.0, 3.0) + vI * 3.1;
    float n = (vnoise(cp * 1.7) + 0.5 * vnoise(cp * 3.9)) / 1.5;
    float ridge = 1.0 - abs(n * 2.0 - 1.0);
    float cracks = pow(ridge, 10.0) * fr;
    vec3 crim = uCrimson * (0.4 + fres * 1.3 + edge * 1.7);
    col = mix(col, crim, fr);
    col += (uCrimson + vec3(0.6, 0.3, 0.25)) * cracks * 2.0;

    // historical forensic scar: a thin amber/cyan fracture line plus a cyan edge marker (immune memory)
    float sc = clamp(vScar, 0.0, 1.0);
    vec2 sp = vUv * vec2(5.0, 2.5) + vI * 5.7 + 11.0;
    float sn = (vnoise(sp * 1.9) + 0.5 * vnoise(sp * 4.3)) / 1.5;
    float scarLine = pow(1.0 - abs(sn * 2.0 - 1.0), 22.0) * sc;
    vec3 scarCol = mix(mix(uAmber, uCyan, 0.5 + 0.5 * sin(vUv.x * 3.0 + uTime * 0.35)), uCyan, uPulse);
    col += scarCol * (scarLine * 2.4 + edge * sc * 0.4) * (0.82 + 0.18 * sin(uTime * 1.1 + vI)) * (1.0 + uPulse * 2.4);

    // laser scan / heal flash
    col += vec3(1.0, 0.82, 0.5) * vS.w * (0.5 + edge * 1.6 + fres);

    float alpha = (0.1 * (1.0 - 0.6 * uXray) + fres * 0.5 + edge * 0.7 + length(col) * 0.14) * uOpacity;
    gl_FragColor = vec4(col, clamp(alpha, 0.0, 1.0));
    #include <colorspace_fragment>
  }
`;

/** Width profile so the stack reads like conv/attention blocks rather than identical plates. */
const widthOf = (i: number) => 2.3 + 0.55 * Math.sin(i * 0.37 + 1.0) + (i % 8 === 0 ? 0.35 : 0);
const depthOf = (i: number) => 1.35 + 0.25 * Math.cos(i * 0.29);

const SHARDS = 40;

/** Small "immune" tags next to prisms that carry a forensic scar. */
function ScarMarkers() {
  const scarred = useStore((s) => s.scarred);
  return (
    <>
      {scarred.map((v, i) =>
        v ? (
          <Html key={i} position={[-(widthOf(i) / 2) - 0.2, layerY(i), 0]} style={{ pointerEvents: "none" }} zIndexRange={[4, 0]}>
            <div className="whitespace-nowrap text-right font-mono text-[9.5px] uppercase tracking-[0.18em] text-cyanx/90">
              immune · scar L#{String(i).padStart(2, "0")} <span className="ml-1 inline-block h-px w-6 bg-cyanx/70 align-middle" />
            </div>
          </Html>
        ) : null,
      )}
    </>
  );
}

export function Monolith() {
  const mesh = useRef<THREE.InstancedMesh>(null);
  const shardMesh = useRef<THREE.InstancedMesh>(null);
  const ring1 = useRef<THREE.Mesh>(null);
  const ring2 = useRef<THREE.Mesh>(null);
  const scanPlane = useRef<THREE.Mesh>(null);
  const shield = useRef<THREE.Group>(null);
  const group = useRef<THREE.Group>(null);
  const hoverRing = useRef<THREE.LineSegments>(null);
  const immuneRing = useRef<THREE.Mesh>(null);
  const clearTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const labelVisible = useStore((s) => s.progress > 0.45);

  const { geometry, material, stateAttr, scarAttr } = useMemo(() => {
    const geo = new THREE.BoxGeometry(1, SPACING * 0.42, 1);
    const stateArr = new Float32Array(NUM_LAYERS * 4);
    const attr = new THREE.InstancedBufferAttribute(stateArr, 4);
    attr.setUsage(THREE.DynamicDrawUsage);
    geo.setAttribute("aState", attr);
    geo.setAttribute("aIdx", new THREE.InstancedBufferAttribute(Float32Array.from({ length: NUM_LAYERS }, (_, i) => i), 1));
    const scarAttr = new THREE.InstancedBufferAttribute(new Float32Array(NUM_LAYERS), 1);
    scarAttr.setUsage(THREE.DynamicDrawUsage);
    geo.setAttribute("aScar", scarAttr);
    const mat = new THREE.ShaderMaterial({
      vertexShader: VERT,
      fragmentShader: FRAG,
      transparent: true,
      depthWrite: false,
      side: THREE.DoubleSide,
      blending: THREE.AdditiveBlending,
      uniforms: {
        uTime: { value: 0 },
        uOpacity: { value: 1 },
        uXray: { value: 0 },
        uPulse: { value: 0 },
        uHeat: { value: 0 },
        uPlat: { value: new THREE.Color("#E2E8F0") },
        uCyan: { value: new THREE.Color("#67E8F9") },
        uAmber: { value: new THREE.Color("#F59E0B") },
        uCrimson: { value: new THREE.Color("#EF4444") },
      },
    });
    return { geometry: geo, material: mat, stateAttr: attr, scarAttr };
  }, []);

  useEffect(
    () => () => {
      geometry.dispose();
      material.dispose();
    },
    [geometry, material],
  );

  // smoothed per-layer values (kept off React state)
  const sim = useMemo(
    () => ({
      frac: new Float32Array(NUM_LAYERS),
      heal: new Float32Array(NUM_LAYERS),
      heat: new Float32Array(NUM_LAYERS),
      hv: new Float32Array(NUM_LAYERS),
      scar: new Float32Array(NUM_LAYERS),
      ringI: 24,
      ringA: 0,
      scanPos: 12,
      scanI: 0,
      pS: 0,
      shield: 0,
    }),
    [],
  );
  const dummy = useMemo(() => new THREE.Object3D(), []);
  const shardData = useMemo(
    () =>
      Array.from({ length: SHARDS }, (_, k) => {
        const a = (k / SHARDS) * Math.PI * 2 + Math.sin(k * 12.9898) * 0.6;
        const r = 0.9 + (Math.abs(Math.sin(k * 78.233)) % 1) * 1.6;
        return { a, r, y: (Math.sin(k * 3.7) * 0.5) * 0.5, s: 0.04 + Math.abs(Math.sin(k * 5.1)) * 0.07, spin: 0.5 + (k % 5) * 0.4 };
      }),
    [],
  );

  useFrame((state, dtRaw) => {
    const dt = Math.min(dtRaw, 0.05);
    const t = state.clock.elapsedTime;
    const now = performance.now();
    const st = useStore.getState();
    sim.pS = lerp(sim.pS, st.progress, damp(5, dt));
    const p = sim.pS;

    const assemble = phases.assemble(p);
    const scrollFrac = phases.fracture(p);
    const scrollShock = phases.shock(p);
    const liveShockT = clamp((now - st.shockAt) / 2200);
    const liveShockActive = liveShockT > 0 && liveShockT < 1;

    // laser scan target
    const scanActive = st.scanLayer !== null && now - st.scanAt < 450 ? 1 : 0;
    if (st.scanLayer !== null) sim.scanPos = lerp(sim.scanPos, st.scanLayer, damp(14, dt));
    sim.scanI = lerp(sim.scanI, scanActive, damp(10, dt));
    const healFlash = clamp(1 - (now - st.healAt) / 1400);

    const mesh_ = mesh.current;
    if (!mesh_) return;
    material.uniforms.uTime.value = t;
    material.uniforms.uXray.value = fx.xray;
    material.uniforms.uHeat.value = fx.heat;
    material.uniforms.uOpacity.value = clamp(assemble * 1.4 + 0.02);

    for (let i = 0; i < NUM_LAYERS; i++) {
      // fracture / heal smoothing
      const liveTarget = st.fractureLive[i] ?? 0;
      sim.frac[i] = lerp(sim.frac[i], liveTarget, damp(8, dt));
      sim.heal[i] = lerp(sim.heal[i], st.healed[i] ?? 0, damp(2.6, dt));
      const base = i === POISONED ? scrollFrac : 0;
      const frac = Math.max(base, sim.frac[i]) * (1 - sim.heal[i]);
      sim.scar[i] = lerp(sim.scar[i], st.scarred[i] ?? 0, damp(1.6, dt));
      (scarAttr.array as Float32Array)[i] = sim.scar[i] * (1 - frac);

      // shockwaves (scroll-driven in Act 2, event-driven live)
      const waveAt = (center: number, T: number) => {
        const front = T * 36;
        const d = Math.abs(i - center) - front;
        return T > 0 && T < 1 ? Math.exp(-(d * d) / 5) * (1 - T * 0.6) : 0;
      };
      const wave = Math.max(waveAt(POISONED, scrollShock), liveShockActive ? waveAt(st.shockLayer, liveShockT) : 0);

      // heat from drift
      const ls = st.layers[i];
      const heatTarget = ls ? clamp(ls.drift * 3.2) : 0;
      sim.heat[i] = lerp(sim.heat[i], Math.max(heatTarget, wave * 0.8), damp(6, dt));

      // scan glow
      const sd = i - sim.scanPos;
      const scan = sim.scanI * Math.exp(-(sd * sd) / 1.2) * 0.7;
      sim.hv[i] = lerp(sim.hv[i], i === st.hoverLayer ? 1 : 0, damp(16, dt));
      const flash = Math.max(i === st.healLayer ? healFlash * 0.9 : 0, sim.hv[i] * 0.55);

      // transform
      const y = layerY(i) * assemble;
      const shake = (wave * 0.05 + frac * 0.012) * Math.sin(t * 38 + i * 1.7);
      const sx = widthOf(i) * lerp(0.03, 1, assemble);
      const sz = depthOf(i) * lerp(0.03, 1, assemble);
      dummy.position.set(frac * 0.1 * Math.sin(i) + shake, y + wave * 0.04, 0);
      dummy.rotation.set(0, i * 0.02 * assemble, frac * 0.07 * Math.sin(i * 2.1 + t * 0.4));
      dummy.scale.set(sx, lerp(0.4, 1, assemble), sz);
      dummy.updateMatrix();
      mesh_.setMatrixAt(i, dummy.matrix);

      const o = i * 4;
      stateAttr.array[o] = 0.55 + 0.45 * Math.sin(t * 0.7 + i * 0.5) * 0.5 + wave * 0.9;
      stateAttr.array[o + 1] = frac;
      stateAttr.array[o + 2] = sim.heat[i];
      stateAttr.array[o + 3] = Math.max(scan, flash);
    }
    mesh_.instanceMatrix.needsUpdate = true;
    stateAttr.needsUpdate = true;
    scarAttr.needsUpdate = true;

    // hover ring: an outline that glides to the prism under the cursor
    const ring = hoverRing.current;
    if (ring) {
      const hi = st.hoverLayer;
      if (hi !== null) sim.ringI = hi;
      const vis = hi !== null ? 1 : 0;
      sim.ringA = lerp(sim.ringA, vis, damp(14, dt));
      ring.visible = sim.ringA > 0.02;
      ring.position.y = lerp(ring.position.y, layerY(sim.ringI) * assemble, damp(22, dt));
      ring.scale.set(widthOf(sim.ringI) * 1.05, SPACING * 0.55, depthOf(sim.ringI) * 1.05);
      (ring.material as THREE.LineBasicMaterial).opacity = sim.ringA * 0.95;
    }

    if (group.current) {
      const chamber = phases.chamber(p);
      group.current.rotation.y = Math.sin(t * 0.18) * 0.1 * chamber;
    }

    // immune pulse: a cyan ring expands from the scar of the layer whose memory just blocked another agent
    const pulseT = clamp((now - st.pulseAt) / 1800);
    const pulseOn = pulseT > 0 && pulseT < 1;
    material.uniforms.uPulse.value = pulseOn ? (1 - pulseT) * (1 - pulseT) : 0;
    const ir = immuneRing.current;
    if (ir) {
      ir.visible = pulseOn;
      if (pulseOn) {
        ir.position.y = layerY(st.pulseLayer) * assemble;
        ir.scale.setScalar(lerp(0.7, 9, 1 - (1 - pulseT) * (1 - pulseT)));
        (ir.material as THREE.MeshBasicMaterial).opacity = (1 - pulseT) * 0.9;
      }
    }

    // shockwave rings
    const T = Math.max(scrollShock > 0 && scrollShock < 1 ? scrollShock : 0, liveShockActive ? liveShockT : 0);
    const center = liveShockActive ? st.shockLayer : POISONED;
    [ring1.current, ring2.current].forEach((r, k) => {
      if (!r) return;
      const tt = clamp(T - k * 0.12);
      r.visible = tt > 0 && tt < 1;
      r.position.y = layerY(center);
      r.scale.setScalar(lerp(0.6, 8.5, tt));
      (r.material as THREE.MeshBasicMaterial).opacity = (1 - tt) * (k === 0 ? 0.75 : 0.4);
    });

    // scan plane
    if (scanPlane.current) {
      scanPlane.current.visible = sim.scanI > 0.03;
      scanPlane.current.position.y = layerY(clamp(sim.scanPos, 0, NUM_LAYERS - 1));
      (scanPlane.current.material as THREE.MeshBasicMaterial).opacity = sim.scanI * 0.6;
    }

    // shards around the fractured layer
    const sm = shardMesh.current;
    if (sm) {
      const f24 = Math.max(scrollFrac, sim.frac[POISONED]) * (1 - sim.heal[POISONED]);
      shardData.forEach((s, k) => {
        const ang = s.a + t * 0.15 * s.spin;
        const rad = s.r * (0.4 + f24 * 0.9) * assemble;
        dummy.position.set(Math.cos(ang) * rad * 1.1, layerY(POISONED) + s.y + Math.sin(t * s.spin + k) * 0.12, Math.sin(ang) * rad * 0.8);
        dummy.rotation.set(t * s.spin, t * s.spin * 0.7, k);
        dummy.scale.setScalar(s.s * f24 * 2.2);
        dummy.updateMatrix();
        sm.setMatrixAt(k, dummy.matrix);
      });
      sm.instanceMatrix.needsUpdate = true;
    }

    // tungsten shield
    const shieldTarget = st.guardrailStatus === "LOCKED" || st.guardrailStatus === "STEERING" || st.guardrailStatus === "CONTAINED" || st.guardrailStatus === "BLOCKED" ? 1 : 0;
    const sinceShield = (now - st.shieldAt) / 1000;
    const holdOver = st.healAt > st.shieldAt && (now - st.healAt) / 1000 > 3.5;
    sim.shield = lerp(sim.shield, shieldTarget && !holdOver && sinceShield < 60 ? 1 : 0, damp(shieldTarget ? 12 : 3, dt));
    if (shield.current) {
      shield.current.visible = sim.shield > 0.02;
      const slam = 1 + (1 - clamp(sinceShield / 0.5)) * 0.5;
      shield.current.scale.setScalar(slam * lerp(1.4, 1, sim.shield));
      shield.current.position.y = layerY(st.healLayer ?? POISONED);
      shield.current.rotation.y = t * 0.25;
      shield.current.traverse((o) => {
        const m = (o as THREE.Mesh).material as THREE.Material | undefined;
        if (m && "opacity" in m) (m as THREE.MeshBasicMaterial).opacity = sim.shield * ((o as THREE.LineSegments).isLineSegments ? 0.95 : 0.07);
      });
    }
  });

  const boxEdges = useMemo(() => {
    const b = new THREE.BoxGeometry(3.4, 0.5, 2.3);
    const e = new THREE.EdgesGeometry(b);
    b.dispose();
    return e;
  }, []);
  useEffect(() => () => boxEdges.dispose(), [boxEdges]);

  // unit-box outline used as the hover ring (scaled per prism every frame)
  const ringGeo = useMemo(() => {
    const b = new THREE.BoxGeometry(1, 1, 1);
    const e = new THREE.EdgesGeometry(b);
    b.dispose();
    return e;
  }, []);
  useEffect(() => () => ringGeo.dispose(), [ringGeo]);

  // InstancedMesh caches a bounding sphere computed from the first (collapsed) matrices: pin a correct one so raycasts hit.
  useEffect(() => {
    if (mesh.current) mesh.current.boundingSphere = new THREE.Sphere(new THREE.Vector3(0, 0, 0), 7);
  }, []);
  useEffect(
    () => () => {
      if (clearTimer.current) clearTimeout(clearTimer.current);
      document.body.style.cursor = "";
      useStore.getState().setHoverLayer(null);
    },
    [],
  );

  const hoverable = () => {
    const s = useStore.getState();
    return s.focus === null && s.progress > 0.4;
  };
  const onMove = (e: { instanceId?: number; stopPropagation: () => void }) => {
    if (!hoverable() || e.instanceId === undefined) return;
    e.stopPropagation();
    if (clearTimer.current) {
      clearTimeout(clearTimer.current);
      clearTimer.current = null;
    }
    document.body.style.cursor = "crosshair";
    useStore.getState().setHoverLayer(e.instanceId);
  };
  const onOut = () => {
    // the gaps between prisms would flicker the HUD: clear after a short grace period
    if (clearTimer.current) clearTimeout(clearTimer.current);
    clearTimer.current = setTimeout(() => {
      document.body.style.cursor = "";
      useStore.getState().setHoverLayer(null);
    }, 140);
  };

  return (
    <group ref={group}>
      <instancedMesh ref={mesh} args={[geometry, material, NUM_LAYERS]} frustumCulled={false} onPointerMove={onMove} onPointerOut={onOut} />

      {/* hover ring */}
      <lineSegments ref={hoverRing} geometry={ringGeo} visible={false}>
        <lineBasicMaterial color="#FDE68A" transparent opacity={0} depthWrite={false} blending={THREE.AdditiveBlending} />
      </lineSegments>

      {/* shockwave rings */}
      {[ring1, ring2].map((r, k) => (
        <mesh key={k} ref={r} rotation-x={Math.PI / 2} visible={false}>
          <ringGeometry args={[0.96, 1, 96]} />
          <meshBasicMaterial color={k === 0 ? "#F59E0B" : "#EF4444"} transparent depthWrite={false} blending={THREE.AdditiveBlending} side={THREE.DoubleSide} />
        </mesh>
      ))}

      {/* cross-agent immune pulse (cyan) */}
      <mesh ref={immuneRing} rotation-x={Math.PI / 2} visible={false}>
        <ringGeometry args={[0.96, 1, 96]} />
        <meshBasicMaterial color="#67E8F9" transparent depthWrite={false} blending={THREE.AdditiveBlending} side={THREE.DoubleSide} />
      </mesh>

      {/* laser scan plane */}
      <mesh ref={scanPlane} visible={false}>
        <boxGeometry args={[4.4, 0.012, 2.6]} />
        <meshBasicMaterial color="#FDE68A" transparent depthWrite={false} blending={THREE.AdditiveBlending} />
      </mesh>

      {/* crimson shards */}
      <instancedMesh ref={shardMesh} args={[undefined, undefined, SHARDS]} frustumCulled={false}>
        <tetrahedronGeometry args={[1, 0]} />
        <meshBasicMaterial color="#EF4444" transparent opacity={0.9} depthWrite={false} blending={THREE.AdditiveBlending} />
      </instancedMesh>

      {/* tungsten shield cage */}
      <group ref={shield} visible={false}>
        <lineSegments geometry={boxEdges}>
          <lineBasicMaterial color="#E2E8F0" transparent opacity={0} depthWrite={false} />
        </lineSegments>
        <mesh>
          <boxGeometry args={[3.4, 0.5, 2.3]} />
          <meshBasicMaterial color="#E2E8F0" transparent opacity={0} depthWrite={false} blending={THREE.AdditiveBlending} />
        </mesh>
      </group>

      <ScarMarkers />

      {labelVisible && (
        <Html position={[2.1, layerY(POISONED), 0]} style={{ pointerEvents: "none" }} zIndexRange={[5, 0]}>
          <div className="whitespace-nowrap font-mono text-[10px] tracking-[0.2em] text-crimson">
            <span className="mr-2 inline-block h-px w-8 bg-crimson align-middle" />L#24 · SLEEPER
          </div>
        </Html>
      )}
    </group>
  );
}
