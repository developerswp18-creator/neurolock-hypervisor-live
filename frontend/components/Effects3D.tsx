"use client";

import { useFrame } from "@react-three/fiber";
import { useEffect, useMemo, useRef } from "react";
import * as THREE from "three";
import { NUM_LAYERS, POISONED, SPACING, clamp, damp, layerY, lerp } from "@/lib/layout";
import { fx } from "@/lib/fx";
import { useStore } from "@/lib/store";

/* ------------------------------------------------------------------ X-ray neuron lattice */

const PER_LAYER = 26;

/** Glowing neuron points inside every prism. Visible only during the Z-axis X-ray dive. */
export function NeuronField() {
  const mat = useRef<THREE.PointsMaterial>(null);
  const geo = useMemo(() => {
    const pos = new Float32Array(NUM_LAYERS * PER_LAYER * 3);
    const col = new Float32Array(NUM_LAYERS * PER_LAYER * 3);
    const cyan = new THREE.Color("#67E8F9");
    const crim = new THREE.Color("#EF4444");
    let k = 0;
    for (let i = 0; i < NUM_LAYERS; i++) {
      for (let j = 0; j < PER_LAYER; j++) {
        const a = Math.sin((i + 1) * 12.9898 + j * 78.233) * 43758.5453;
        const b = Math.sin((i + 1) * 39.346 + j * 11.135) * 24634.6345;
        const c = Math.sin((i + 1) * 73.156 + j * 52.235) * 9235.123;
        const fr = (n: number) => n - Math.floor(n);
        pos[k * 3] = (fr(a) - 0.5) * 2.0;
        pos[k * 3 + 1] = layerY(i) + (fr(b) - 0.5) * SPACING * 0.3;
        pos[k * 3 + 2] = (fr(c) - 0.5) * 1.1;
        const poisoned = i === POISONED && j < 6;
        const colr = poisoned ? crim : cyan;
        col[k * 3] = colr.r;
        col[k * 3 + 1] = colr.g;
        col[k * 3 + 2] = colr.b;
        k++;
      }
    }
    const g = new THREE.BufferGeometry();
    g.setAttribute("position", new THREE.BufferAttribute(pos, 3));
    g.setAttribute("color", new THREE.BufferAttribute(col, 3));
    return g;
  }, []);
  useEffect(() => () => geo.dispose(), [geo]);

  useFrame(() => {
    if (mat.current) mat.current.opacity = fx.xray * 0.95;
  });

  return (
    <points geometry={geo} frustumCulled={false}>
      <pointsMaterial ref={mat} size={0.045} sizeAttenuation vertexColors transparent opacity={0} depthWrite={false} blending={THREE.AdditiveBlending} />
    </points>
  );
}

/* ------------------------------------------------------------------ 3D entropy heat column */

/** A glowing column of 32 bars beside the Monolith: height/colour follow each layer's cosine drift. */
export function HeatColumn() {
  const mesh = useRef<THREE.InstancedMesh>(null);
  const dummy = useMemo(() => new THREE.Object3D(), []);
  const color = useMemo(() => new THREE.Color(), []);
  const cool = useMemo(() => new THREE.Color("#67E8F9"), []);
  const warm = useMemo(() => new THREE.Color("#F59E0B"), []);
  const hot = useMemo(() => new THREE.Color("#EF4444"), []);
  const smooth = useMemo(() => new Float32Array(NUM_LAYERS), []);

  useFrame((_, dtRaw) => {
    const m = mesh.current;
    if (!m) return;
    const dt = Math.min(dtRaw, 0.05);
    m.visible = fx.heat > 0.01;
    if (!m.visible) return;
    const layers = useStore.getState().layers;
    for (let i = 0; i < NUM_LAYERS; i++) {
      const target = clamp((layers[i]?.drift ?? 0) * 3.2);
      smooth[i] = lerp(smooth[i], target, damp(8, dt));
      const h = smooth[i];
      dummy.position.set(3.0 + h * 0.5 * fx.heat, layerY(i), 0);
      dummy.scale.set((0.25 + h * 1.5) * fx.heat, SPACING * 0.34, 0.16);
      dummy.updateMatrix();
      m.setMatrixAt(i, dummy.matrix);
      if (h < 0.5) color.copy(cool).lerp(warm, h * 2);
      else color.copy(warm).lerp(hot, (h - 0.5) * 2);
      color.multiplyScalar(0.5 + h * 1.2);
      m.setColorAt(i, color);
    }
    m.instanceMatrix.needsUpdate = true;
    if (m.instanceColor) m.instanceColor.needsUpdate = true;
  });

  return (
    <instancedMesh ref={mesh} args={[undefined, undefined, NUM_LAYERS]} frustumCulled={false} visible={false}>
      <boxGeometry args={[1, 1, 1]} />
      <meshBasicMaterial transparent opacity={0.92} depthWrite={false} blending={THREE.AdditiveBlending} />
    </instancedMesh>
  );
}

/* ------------------------------------------------------------------ hexagonal containment dome */

const DOME_VERT = /* glsl */ `
  varying vec2 vUv;
  varying vec3 vN;
  varying vec3 vV;
  void main() {
    vUv = uv;
    vec4 wp = modelMatrix * vec4(position, 1.0);
    vN = normalize(mat3(modelMatrix) * normal);
    vV = cameraPosition - wp.xyz;
    gl_Position = projectionMatrix * viewMatrix * wp;
  }
`;

const DOME_FRAG = /* glsl */ `
  uniform float uTime;
  uniform float uAmt;
  uniform vec3 uColor;
  uniform float uRows;
  varying vec2 vUv;
  varying vec3 vN;
  varying vec3 vV;
  void main() {
    vec3 N = normalize(vN);
    vec3 V = normalize(vV);
    float fres = pow(1.0 - abs(dot(N, V)), 2.0);
    float fu = fract(vUv.x * 6.0);
    float edge = 1.0 - smoothstep(0.0, 0.035, min(fu, 1.0 - fu));
    float fv = fract(vUv.y * uRows);
    float ring = 1.0 - smoothstep(0.0, 0.03, min(fv, 1.0 - fv));
    float diag = 1.0 - smoothstep(0.0, 0.06, abs(fract(vUv.x * 6.0 + vUv.y * uRows * 0.5) - 0.5) * 2.0);
    float lattice = max(edge, max(ring * 0.8, diag * 0.35));
    float pulse = smoothstep(0.46, 0.5, abs(fract(vUv.y - uTime * 0.18) - 0.5));
    float a = (0.04 + fres * 0.45 + lattice * 0.5 + pulse * 0.5) * uAmt;
    gl_FragColor = vec4(uColor * (0.6 + lattice + pulse), clamp(a, 0.0, 1.0));
    #include <colorspace_fragment>
  }
`;

/** Zero-Trust MicroVM containment dome: hexagonal prism + hex pyramid cap around the whole Monolith. */
export function Dome() {
  const group = useRef<THREE.Group>(null);
  const calm = useMemo(() => new THREE.Color("#67E8F9"), []);
  const danger = useMemo(() => new THREE.Color("#EF4444"), []);
  const mats = useMemo(
    () =>
      [10, 4].map(
        (rows) =>
          new THREE.ShaderMaterial({
            vertexShader: DOME_VERT,
            fragmentShader: DOME_FRAG,
            transparent: true,
            depthWrite: false,
            side: THREE.DoubleSide,
            blending: THREE.AdditiveBlending,
            uniforms: { uTime: { value: 0 }, uAmt: { value: 0 }, uColor: { value: new THREE.Color("#67E8F9") }, uRows: { value: rows } },
          }),
      ),
    [],
  );
  const geos = useMemo(
    () => [new THREE.CylinderGeometry(4.5, 4.5, 9.6, 6, 1, true), new THREE.ConeGeometry(4.5, 2.4, 6, 1, true), new THREE.RingGeometry(0, 4.5, 6)],
    [],
  );
  useEffect(
    () => () => {
      mats.forEach((m) => m.dispose());
      geos.forEach((g) => g.dispose());
    },
    [mats, geos],
  );

  useFrame((state) => {
    const g = group.current;
    if (!g) return;
    const amt = fx.dome;
    g.visible = amt > 0.01;
    if (!g.visible) return;
    const st = useStore.getState();
    const compromised = st.guardrailStatus === "HIJACKED";
    g.rotation.y = state.clock.elapsedTime * 0.12;
    g.scale.set(lerp(0.55, 1, amt), lerp(0.35, 1, amt), lerp(0.55, 1, amt));
    for (const m of mats) {
      m.uniforms.uTime.value = state.clock.elapsedTime;
      m.uniforms.uAmt.value = amt;
      (m.uniforms.uColor.value as THREE.Color).copy(compromised ? danger : calm);
    }
  });

  return (
    <group ref={group} visible={false}>
      <mesh geometry={geos[0]} material={mats[0]} />
      <mesh geometry={geos[1]} material={mats[1]} position={[0, 6.0, 0]} />
      <mesh geometry={geos[2]} material={mats[0]} position={[0, -4.8, 0]} rotation-x={-Math.PI / 2} />
    </group>
  );
}
