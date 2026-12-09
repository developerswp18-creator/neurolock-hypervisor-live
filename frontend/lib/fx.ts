/** Mutable per-frame effect values shared between the camera rig and the 3D scene (read inside useFrame only). */
export const fx = {
  /** 0..1 X-ray look: faces turn transparent, neuron lattice appears */
  xray: 0,
  /** 0..1 3D entropy heat column + stronger heat tint */
  heat: 0,
  /** 0..1 hexagonal MicroVM containment dome */
  dome: 0,
};
