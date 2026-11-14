// ARACHNE AR-8 field simulator. Every part of the robotic spider is procedural three.js geometry (no images, video
// or model files) and every animated property is a pure function of ONE playhead t in [0, 25) seconds, so the scrub
// rail works in both directions. The page's static SVG hero stays in place unless WebGL works and reduced motion is
// not requested; any failure here leaves that fallback untouched.
// The scene follows the page theme (html[data-theme], toggled by the shared <head> script): on the dark ground the
// lights drop, the web and stage rings turn to faint additive aqua, the floor shadow becomes an aqua glow and the
// coral/aqua parts are pushed to emissive, all switched live on the 'arachne-themechange' event (no scene rebuild).
import * as THREE from 'three';
import { RoomEnvironment } from 'three/addons/RoomEnvironment.js';
import { mergeGeometries } from 'three/addons/BufferGeometryUtils.js';

const sim = document.getElementById('top');
const canvas = document.getElementById('stage');
const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

function webglOK() {
  try { const c = document.createElement('canvas'); return !!(c.getContext('webgl2') || c.getContext('webgl')); }
  catch (e) { return false; }
}

if (sim && canvas && !reduce && webglOK()) {
  try { start(); } catch (e) { console.warn('AR-8: 3D unavailable, keeping the static hero.', e); sim.classList.remove('is-3d'); }
}

function start() {
  const LOOP = 25;
  const TAU = Math.PI * 2;
  const COL = { ink: 0x0e3a3d, mid: 0x5d8284, line: 0xd3e8e7, coral: 0xff5a3c, teal: 0x0f9d8a, aqua: 0x46c9bf };

  // ---------------------------------------------------------------- keyframes (per property, smoothstep, scrub-safe)
  const ss = (x) => (x <= 0 ? 0 : x >= 1 ? 1 : x * x * (3 - 2 * x));
  const clamp01 = (x) => (x < 0 ? 0 : x > 1 ? 1 : x);
  function ev(k, t) {
    if (t <= k[0][0]) return k[0][1];
    for (let i = 1; i < k.length; i++) {
      if (t <= k[i][0]) { const a = k[i - 1], b = k[i]; return a[1] + (b[1] - a[1]) * ss((t - a[0]) / (b[0] - a[0])); }
    }
    return k[k.length - 1][1];
  }
  const HERO_AZ = 0.62 + TAU;
  const TR = {
    drop:   [[0, 9], [2.7, 0], [24.15, 0], [25, 9]],
    curl:   [[0, 1], [1.9, 1], [3.2, 0], [24.1, 0], [24.9, 1]],
    thread: [[0, 1], [3.0, 1], [3.8, 0], [23.6, 0], [24.1, 1]],
    ring:   [[3, 0], [5.8, 1], [21.8, 1], [23.4, 0]],
    link:   [[3.2, 0], [4.4, 1], [6.6, 1], [7.4, 0]],
    lens:   [[4.4, 0], [6.2, 1], [9.4, 1], [10.6, 0]],
    track:  [[7, 0], [7.6, 1], [10.6, 1], [11.2, 0]],
    abd:    [[7, 0], [9, 1], [15, 1], [16.5, 0]],
    ceph:   [[7.6, 0], [9.6, 0.5], [11, 1], [15.4, 1], [16.5, 0]],
    scan:   [[7.4, 0], [10.6, 1]],
    core:   [[11, 0], [12.6, 1], [15.2, 1], [16.3, 0]],
    legx:   [[12.2, 0], [14.4, 1], [15.6, 1], [16.6, 0]],
    spin:   [[16, 0], [17.4, 1], [20.2, 1], [21.2, 0]],
    spool:  [[16.9, 0], [19.6, 1], [20.3, 1], [21.3, 0]],
    expl:   [[20, 0], [20.8, 1], [21.3, 1], [22.2, 0]],
    gait:   [[0, 0.3], [2.4, 1], [3.6, 0.25], [11, 0.25], [12, 0.7], [16, 0.7], [17, 0.25]],
    az:     [[0, 0.62], [3, 0.55], [5.2, 0.16], [7, 0.16], [8.6, -0.55], [11, -0.75], [12.4, 0.95], [16, 1.15],
             [17.4, 2.05], [20, 2.25], [22, HERO_AZ]],
    el:     [[0, 0.3], [3, 0.24], [5.2, 0.1], [7, 0.1], [8.6, 0.66], [11, 0.58], [12.4, 0.3], [16, 0.32],
             [17.4, 0.2], [20, 0.26], [21, 0.4], [22, 0.3]],
    dist:   [[0, 23], [3, 18.5], [5.2, 8.4], [7, 8.4], [8.6, 16.5], [11, 16], [12.4, 16.5], [16, 16], [17.4, 15.5],
             [20, 16], [21, 24], [22, 17.5], [24, 17.5], [25, 23]],
    ty:     [[0, 1.9], [3, 0.7], [5.2, 0.55], [7, 0.55], [8.6, 0.5], [11, 0.7], [12.4, 1.1], [16, 0.9], [17.4, 1.6],
             [20, 1.7], [21, 0.9], [22, 0.75], [24, 0.75], [25, 1.9]],
    tz:     [[0, 0], [3, 0.2], [5.2, 1.7], [7, 1.7], [8.6, -0.4], [11, 0], [16, 0], [17.4, -2.5], [20, -2.7], [21, 0]],
  };
  const GATE_T = [12.6, 13.3, 14.0, 14.7, 15.4];

  // ---------------------------------------------------------------- renderer, scene, camera
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: 'high-performance' });
  renderer.setClearColor(0x000000, 0);
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.75));
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.toneMapping = THREE.NeutralToneMapping;
  renderer.toneMappingExposure = 1.0;
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = THREE.PCFSoftShadowMap;

  const scene = new THREE.Scene();
  const pmrem = new THREE.PMREMGenerator(renderer);
  scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environmentIntensity = 0.45;
  pmrem.dispose();

  const camera = new THREE.PerspectiveCamera(26, 1, 0.1, 200);

  const key = new THREE.DirectionalLight(0xffffff, 2.3);
  key.position.set(5, 13, 7);
  key.castShadow = true;
  key.shadow.mapSize.set(1024, 1024);
  Object.assign(key.shadow.camera, { left: -8, right: 8, top: 8, bottom: -8, near: 1, far: 40 });
  key.shadow.bias = -0.0004; key.shadow.normalBias = 0.02;
  scene.add(key);
  const fill = new THREE.DirectionalLight(COL.aqua, 1.0); fill.position.set(-7, 3, -4); scene.add(fill);
  const hemi = new THREE.HemisphereLight(0xffffff, 0xcfe7e4, 0.55); scene.add(hemi);
  const rimLight = new THREE.DirectionalLight(COL.coral, 0); rimLight.position.set(6, 2.5, -7); scene.add(rimLight);

  // ---------------------------------------------------------------- materials
  const M = {
    ceramic: new THREE.MeshPhysicalMaterial({ color: 0xf4f9f8, roughness: 0.36, clearcoat: 0.8, clearcoatRoughness: 0.25 }),
    shell: new THREE.MeshStandardMaterial({ color: 0x1b4245, roughness: 0.55, metalness: 0.25 }),
    collar: new THREE.MeshStandardMaterial({ color: 0x10292b, roughness: 0.3, metalness: 0.7 }),
    aqua: new THREE.MeshStandardMaterial({ color: COL.aqua, emissive: COL.aqua, emissiveIntensity: 0.35, roughness: 0.3 }),
    teal: new THREE.MeshPhysicalMaterial({ color: COL.teal, emissive: 0x0a6f62, emissiveIntensity: 0.55, roughness: 0.08, clearcoat: 1 }),
    coral: new THREE.MeshStandardMaterial({ color: COL.coral, roughness: 0.35, metalness: 0.25, emissive: COL.coral, emissiveIntensity: 0.18 }),
    lens: new THREE.MeshPhysicalMaterial({ color: 0x04080a, roughness: 0.03, metalness: 0.1, clearcoat: 1, clearcoatRoughness: 0.02 }),
    core: new THREE.MeshStandardMaterial({ color: COL.aqua, emissive: COL.aqua, emissiveIntensity: 1.2 }),
    cell: new THREE.MeshStandardMaterial({ color: 0xffffff, roughness: 0.4, emissive: 0x000000 }),
    dew: new THREE.MeshPhysicalMaterial({ color: 0xe6fbf8, roughness: 0.02, clearcoat: 1, transparent: true, opacity: 0.85 }),
    glass: fresnelGlass(),
  };

  function fresnelGlass() {
    const m = new THREE.MeshPhysicalMaterial({ color: 0xe9f6f5, roughness: 0.1, clearcoat: 1, clearcoatRoughness: 0.05,
      transparent: true, side: THREE.DoubleSide, depthWrite: false });
    m.onBeforeCompile = (sh) => {
      sh.fragmentShader = sh.fragmentShader.replace('#include <dithering_fragment>',
        '#include <dithering_fragment>\n' +
        '  float arFr = pow(1.0 - abs(dot(normalize(vViewPosition), normalize(normal))), 2.2);\n' +
        '  gl_FragColor.a = mix(0.32, 0.96, arFr);');
    };
    return m;
  }

  function gearGeo(rIn, rRoot, rOut, teeth, depth) {
    const s = new THREE.Shape();
    const n = teeth * 4;
    for (let i = 0; i <= n; i++) {
      const a = (i / n) * TAU, r = (i % 4 === 1 || i % 4 === 2) ? rOut : rRoot;
      if (i === 0) s.moveTo(Math.cos(a) * r, Math.sin(a) * r); else s.lineTo(Math.cos(a) * r, Math.sin(a) * r);
    }
    const hole = new THREE.Path(); hole.absarc(0, 0, rIn, 0, TAU, true); s.holes.push(hole);
    const g = new THREE.ExtrudeGeometry(s, { depth, bevelEnabled: false, curveSegments: 20 });
    g.translate(0, 0, -depth / 2);
    return g;
  }
  const mesh = (g, m, shadow = true) => { const o = new THREE.Mesh(g, m); o.castShadow = shadow; return o; };

  // ---------------------------------------------------------------- the machine
  const rig = new THREE.Group(); scene.add(rig);           // drop-in offset
  const spider = new THREE.Group(); rig.add(spider);        // body frame: +z is forward (optics), -z the spinneret

  const CEPH_C = new THREE.Vector3(0, 0, 0.95), CEPH_S = new THREE.Vector3(0.9, 0.68, 1.0);
  const ABD_C = new THREE.Vector3(0, 0.2, -1.35), ABD_S = new THREE.Vector3(1.15, 0.95, 1.45);

  // (1) carapace: two plates of hinged glass petals with ceramic frames, opening like a flower
  function buildPlate(N, center, scale) {
    const plate = new THREE.Group(); plate.position.copy(center); plate.scale.copy(scale);
    const petals = [];
    const d = TAU / N;
    for (let i = 0; i < N; i++) {
      const ph0 = i * d + 0.02, len = d - 0.04, phm = ph0 + len / 2;
      const hx = -Math.cos(phm), hz = Math.sin(phm);
      const shell = new THREE.SphereGeometry(1, 9, 8, ph0, len, 0.12, Math.PI / 2 - 0.12).translate(-hx, 0, -hz);
      const band = new THREE.SphereGeometry(1.006, 9, 1, ph0, len, Math.PI / 2 - 0.14, 0.14);
      const spine = new THREE.SphereGeometry(1.008, 1, 8, phm - 0.035, 0.07, 0.12, Math.PI / 2 - 0.12);
      const tip = new THREE.SphereGeometry(1.008, 9, 1, ph0, len, 0.12, 0.08);
      const frame = mergeGeometries([band.toNonIndexed(), spine.toNonIndexed(), tip.toNonIndexed()]).translate(-hx, 0, -hz);
      const piv = new THREE.Group(); piv.position.set(hx, 0, hz);
      const g = mesh(shell, M.glass, false); g.renderOrder = 2;
      piv.add(g, mesh(frame, M.ceramic));
      piv.userData.axis = new THREE.Vector3(Math.sin(phm), 0, Math.cos(phm));
      plate.add(piv); petals.push(piv);
    }
    plate.add(mesh(new THREE.SphereGeometry(0.985, 28, 10, 0, TAU, Math.PI / 2, Math.PI / 2), M.shell));
    const floor = mesh(new THREE.CircleGeometry(0.97, 32).rotateX(-Math.PI / 2), M.shell, false); floor.position.y = -0.02; plate.add(floor);
    const rim = mesh(new THREE.TorusGeometry(1.0, 0.03, 6, 56).rotateX(Math.PI / 2), M.collar); plate.add(rim);
    const crown = mesh(new THREE.SphereGeometry(1.01, 16, 2, 0, TAU, 0, 0.12), M.ceramic); plate.add(crown);
    return { plate, petals, crown };
  }
  const ceph = buildPlate(7, CEPH_C, CEPH_S);
  const abd = buildPlate(9, ABD_C, ABD_S);
  spider.add(ceph.plate, abd.plate);
  const pedicel = mesh(new THREE.CylinderGeometry(0.22, 0.28, 0.7, 14).rotateX(Math.PI / 2), M.collar);
  pedicel.position.set(0, 0.02, -0.1); spider.add(pedicel);

  // advisory matrix inside the abdomen: one cube per advisory, scanned, flagged coral, then fixed
  const cells = [];
  for (let ix = 0; ix < 6; ix++) for (let iz = 0; iz < 9; iz++) {
    const x = (ix - 2.5) * 0.19, z = (iz - 4) * 0.2;
    if ((x / 0.95) ** 2 + (z / 1.2) ** 2 < 0.78) cells.push([x, z]);
  }
  const FLAG = new Set([5, 13, 22, 27]);
  const matrix = new THREE.InstancedMesh(new THREE.BoxGeometry(0.13, 0.13, 0.15), M.cell, cells.length);
  matrix.position.set(ABD_C.x, ABD_C.y + 0.06, ABD_C.z);
  { const m4 = new THREE.Matrix4(), c = new THREE.Color(0x9fd6cf);
    cells.forEach((p, i) => { m4.makeTranslation(p[0], 0, p[1]); matrix.setMatrixAt(i, m4); matrix.setColorAt(i, c); }); }
  spider.add(matrix);

  // (2) jumping-spider optics: 2 big + 6 small glossy lenses, coral rims, unscrewing gear rings on the big pair
  const optics = new THREE.Group(); optics.position.copy(CEPH_C); spider.add(optics);
  const EYES = [[0.27, 0.22, 1, 0.235], [-0.27, 0.22, 1, 0.235], [0.72, 0.36, 0.72, 0.115], [-0.72, 0.36, 0.72, 0.115],
                [0.5, 0.62, 0.66, 0.095], [-0.5, 0.62, 0.66, 0.095], [0.3, 0.8, 0.48, 0.08], [-0.3, 0.8, 0.48, 0.08]];
  const eyeMeshes = [], lensRings = [];
  const eyeG = new THREE.SphereGeometry(1, 28, 18);
  const irisG = new THREE.CircleGeometry(0.32, 20);
  const gearRingG = gearGeo(1.04, 1.22, 1.36, 20, 0.22);
  for (const [dx, dy, dz, r] of EYES) {
    const dir = new THREE.Vector3(dx, dy, dz).normalize();
    const pos = new THREE.Vector3(dir.x * CEPH_S.x, dir.y * CEPH_S.y, dir.z * CEPH_S.z).multiplyScalar(1.0);
    const mount = new THREE.Group(); mount.position.copy(pos); optics.add(mount);
    mount.lookAt(new THREE.Vector3().copy(pos).addScaledVector(dir, 2).add(optics.position));   // +z faces out
    const eye = mesh(eyeG, M.lens); eye.scale.setScalar(r); mount.add(eye); eyeMeshes.push(eye);
    const iris = new THREE.Mesh(irisG, M.aqua); iris.position.z = 1.001; eye.add(iris);
    iris.scale.setScalar(r > 0.2 ? 1 : 0.6);
    const rim = mesh(new THREE.TorusGeometry(r * 1.03, r * 0.11, 8, 36), M.coral); rim.position.z = r * 0.32; mount.add(rim);
    if (r > 0.2) {
      const ring = new THREE.Group(); mount.add(ring);
      const gm = mesh(gearRingG, M.ceramic); gm.scale.set(r, r, r); ring.add(gm);
      const band = mesh(new THREE.TorusGeometry(r * 1.2, r * 0.05, 6, 36), M.collar); band.position.z = r * 0.12; ring.add(band);
      ring.position.z = r * 0.3; lensRings.push(ring);
    }
  }
  const opticsAnchor = new THREE.Object3D(); opticsAnchor.position.set(0, 0.25, 1.05); optics.add(opticsAnchor);

  // (3) reactor core: aqua column, coral gear, ceramic caps and four pistons; lifts out spinning
  const core = new THREE.Group(); core.position.set(CEPH_C.x, 0.0, CEPH_C.z); spider.add(core);
  const coreSpin = new THREE.Group(); core.add(coreSpin);
  coreSpin.add(mesh(new THREE.CylinderGeometry(0.15, 0.15, 0.52, 20), M.core, false));
  const coreGear = mesh(gearGeo(0.17, 0.3, 0.38, 16, 0.08).rotateX(Math.PI / 2), M.coral); coreGear.position.y = 0.04; coreSpin.add(coreGear);
  const capG = mergeGeometries([
    new THREE.CylinderGeometry(0.27, 0.3, 0.07, 24).translate(0, 0.28, 0),
    new THREE.CylinderGeometry(0.3, 0.27, 0.07, 24).translate(0, -0.22, 0),
  ]);
  coreSpin.add(mesh(capG, M.ceramic));
  const coreRing = mesh(new THREE.TorusGeometry(0.33, 0.018, 6, 40).rotateX(Math.PI / 2), M.aqua); coreRing.position.y = 0.15; coreSpin.add(coreRing);
  const pistons = [];
  const pistonG = new THREE.CylinderGeometry(0.03, 0.03, 0.38, 8);
  const pistonHeadG = new THREE.CylinderGeometry(0.055, 0.055, 0.07, 10);
  for (let k = 0; k < 4; k++) {
    const a = (k / 4) * TAU + Math.PI / 4;
    const p = new THREE.Group(); p.position.set(Math.cos(a) * 0.22, 0, Math.sin(a) * 0.22);
    p.add(mesh(pistonG, M.collar));
    const h = mesh(pistonHeadG, M.teal); h.position.y = 0.2; p.add(h);
    coreSpin.add(p); pistons.push(p);
  }

  // (4) eight legs, 22 links each, four InstancedMeshes (sleeve, collar, aqua ring, teal window)
  const LEGS = 8, LINKS = 22, NI = LEGS * LINKS, LINK_L = 0.152;
  const sleeveI = new THREE.InstancedMesh(new THREE.CylinderGeometry(1, 0.86, 1, 12, 1).rotateX(Math.PI / 2), M.ceramic, NI);
  const collarI = new THREE.InstancedMesh(new THREE.CylinderGeometry(1, 1, 1, 12, 1).rotateX(Math.PI / 2), M.collar, NI);
  const ringI = new THREE.InstancedMesh(new THREE.TorusGeometry(1, 0.14, 6, 16), M.aqua, NI);
  const windowI = new THREE.InstancedMesh(new THREE.BoxGeometry(1, 1, 1), M.teal, NI);
  for (const im of [sleeveI, collarI, ringI, windowI]) {
    im.castShadow = true; im.instanceMatrix.setUsage(THREE.DynamicDrawUsage); im.frustumCulled = false; spider.add(im);
  }
  const LEG_AZ = [0.5, 1.12, 1.78, 2.42];
  const PITCH0 = 0.78;
  const PROF = new Float32Array(LINKS);
  const RAD = new Float32Array(LINKS);
  for (let i = 0; i < LINKS; i++) {
    PROF[i] = i < 7 ? 0.03 : i < 11 ? 0.36 : 0.056;
    RAD[i] = 0.082 * (1 - 0.6 * (i / (LINKS - 1)));
  }
  const _q = new THREE.Quaternion(), _qb = new THREE.Quaternion(), _p = new THREE.Vector3(), _f = new THREE.Vector3();
  const _v = new THREE.Vector3(), _u = new THREE.Vector3(), _s = new THREE.Vector3(), _m = new THREE.Matrix4();
  const AX_X = new THREE.Vector3(1, 0, 0), AX_Y = new THREE.Vector3(0, 1, 0), AX_Z = new THREE.Vector3(0, 0, 1);
  const legAnchor = new THREE.Vector3();
  let restTipY = 0;

  function poseLegs(t, gait, curl, e, legx, write) {
    let minY = 1e9;
    for (let l = 0; l < LEGS; l++) {
      const side = l < 4 ? 1 : -1, k = l % 4;
      const az = side * LEG_AZ[k];
      const ph = t * 5.2 + k * 1.7 + (side > 0 ? 0 : Math.PI);
      const wave = Math.sin(ph) * gait;
      const sx = Math.sin(az), cz = Math.cos(az);
      const sep = l === 0 ? legx : 0;
      _p.set(CEPH_C.x + sx * 0.8, -0.04 + sep * 0.7, CEPH_C.z + cz * 0.72);
      _p.x += sx * (e * 1.5 + sep * 0.9); _p.z += cz * (e * 1.5 + sep * 0.9);
      _q.setFromAxisAngle(AX_Y, az + side * 0.09 * Math.sin(ph + 1.2) * gait);
      _qb.setFromAxisAngle(AX_X, -PITCH0 - curl * 0.35); _q.multiply(_qb);
      for (let i = 0; i < LINKS; i++) {
        const knee = i >= 7 && i < 11 ? 1 : 0;
        const bend = PROF[i] + knee * wave * 0.05 + curl * 0.13;
        _qb.setFromAxisAngle(AX_X, bend); _q.multiply(_qb);
        _f.copy(AX_Z).applyQuaternion(_q);
        const gap = 1 + e * 0.5 + (sep > 0 ? ss(sep * 1.6 - (i / (LINKS - 1)) * 0.6) * 0.95 : 0);
        if (write) {
          const r = RAD[i], idx = l * LINKS + i;
          _v.copy(_p).addScaledVector(_f, LINK_L * 0.5);                      // link mid
          _s.set(r, r, LINK_L * 0.74); _m.compose(_v, _q, _s); sleeveI.setMatrixAt(idx, _m);
          _v.copy(_p).addScaledVector(_f, LINK_L * 0.06);
          _s.set(r * 1.2, r * 1.2, LINK_L * 0.2); _m.compose(_v, _q, _s); collarI.setMatrixAt(idx, _m);
          _v.copy(_p).addScaledVector(_f, LINK_L * 0.72);
          _s.set(r * 1.02, r * 1.02, r * 1.02); _m.compose(_v, _q, _s); ringI.setMatrixAt(idx, _m);
          _u.copy(AX_Y).applyQuaternion(_q);
          _v.copy(_p).addScaledVector(_f, LINK_L * 0.45).addScaledVector(_u, r * 0.9);
          _s.set(r * 0.62, r * 0.3, LINK_L * 0.34); _m.compose(_v, _q, _s); windowI.setMatrixAt(idx, _m);
          if (l === 0 && i === 12) legAnchor.copy(_p);
        }
        _p.addScaledVector(_f, LINK_L * gap);
      }
      if (_p.y < minY) minY = _p.y;
    }
    if (write) for (const im of [sleeveI, collarI, ringI, windowI]) im.instanceMatrix.needsUpdate = true;
    return minY;
  }
  restTipY = poseLegs(0, 0, 0, 0, 0, false);
  const BODY_H = -restTipY + 0.02;                     // body-centre height that puts the resting feet on the floor

  // (5) spinneret: telescoping sleeves and hinged flaps at the abdomen's rear
  const spinneret = new THREE.Group(); spinneret.position.set(0, 0.05, ABD_C.z - ABD_S.z + 0.08);
  spinneret.rotation.x = -0.28; spider.add(spinneret);
  const sleeves = [];
  [[0.21, 0.3, M.ceramic], [0.16, 0.3, M.collar], [0.115, 0.28, M.ceramic]].forEach(([r, len, mat], k) => {
    const s = new THREE.Group(); spinneret.add(s);
    const g = mesh(new THREE.CylinderGeometry(r, r * 1.05, len, 18, 1, true).rotateX(Math.PI / 2).translate(0, 0, -len / 2), mat);
    s.add(g);
    const lip = mesh(new THREE.TorusGeometry(r, 0.018, 6, 24), k === 2 ? M.coral : M.aqua); lip.position.z = -len; s.add(lip);
    sleeves.push(s);
  });
  const flaps = [];
  for (let k = 0; k < 5; k++) {
    const a = (k / 5) * TAU;
    const piv = new THREE.Group(); piv.position.set(Math.cos(a) * 0.24, Math.sin(a) * 0.24, -0.02);
    piv.rotation.z = a; spinneret.add(piv);
    const f = mesh(new THREE.BoxGeometry(0.035, 0.16, 0.32).translate(0, 0, -0.16), M.ceramic); piv.add(f);
    flaps.push(piv);
  }
  const spinTip = new THREE.Object3D(); sleeves[2].add(spinTip); spinTip.position.z = -0.3;

  // silk thread (preallocated polyline), dew-drop beads, and the glowing PR tag it carries
  const SILK_N = 64;
  const silkPos = new Float32Array(SILK_N * 3);
  const silkGeo = new THREE.BufferGeometry(); silkGeo.setAttribute('position', new THREE.BufferAttribute(silkPos, 3).setUsage(THREE.DynamicDrawUsage));
  const silk = new THREE.Line(silkGeo, new THREE.LineBasicMaterial({ color: 0x2f6f6b, transparent: true, opacity: 0.95 }));
  silk.frustumCulled = false; scene.add(silk);
  const BEAD_S = [0.16, 0.33, 0.5, 0.66, 0.82];
  function silkAt(tip, s, t, out) {     // the spooled thread rises from the spinneret back toward the web
    return out.set(tip.x + Math.sin(s * 5 + t * 1.4) * 0.3 * s, tip.y - s * 0.5 + s * s * 3.0, tip.z - s * 3.2);
  }
  const beads = new THREE.InstancedMesh(new THREE.SphereGeometry(0.06, 14, 10), M.dew, BEAD_S.length);
  beads.frustumCulled = false; scene.add(beads);
  const tagCanvas = document.createElement('canvas'); tagCanvas.width = 256; tagCanvas.height = 112;
  { const g = tagCanvas.getContext('2d');
    g.fillStyle = '#ff5a3c'; g.beginPath(); g.roundRect ? g.roundRect(4, 4, 248, 104, 18) : g.rect(4, 4, 248, 104); g.fill();
    g.fillStyle = '#ffffff'; g.font = '700 46px ui-monospace, Menlo, Consolas, monospace'; g.textBaseline = 'middle';
    g.fillText('PR #142', 22, 46);
    g.font = '600 17px ui-monospace, Menlo, Consolas, monospace'; g.fillText('5/5 GATES · EVIDENCE', 22, 86); }
  const tagTex = new THREE.CanvasTexture(tagCanvas); tagTex.colorSpace = THREE.SRGBColorSpace;
  const tag = new THREE.Mesh(new THREE.PlaneGeometry(0.96, 0.42), new THREE.MeshBasicMaterial({ map: tagTex, transparent: true, toneMapped: false, side: THREE.DoubleSide }));
  scene.add(tag);

  // drop-in thread from above
  const dropPos = new Float32Array(6);
  const dropGeo = new THREE.BufferGeometry(); dropGeo.setAttribute('position', new THREE.BufferAttribute(dropPos, 3).setUsage(THREE.DynamicDrawUsage));
  const dropMat = new THREE.LineBasicMaterial({ color: 0x5e9b97, transparent: true, opacity: 1 });
  const dropLine = new THREE.Line(dropGeo, dropMat); dropLine.frustumCulled = false; scene.add(dropLine);
  const abdTop = new THREE.Object3D(); abdTop.position.set(0, ABD_C.y + ABD_S.y, ABD_C.z); spider.add(abdTop);
  const carapaceAnchor = new THREE.Object3D(); carapaceAnchor.position.set(0.55, ABD_C.y + ABD_S.y * 0.8, ABD_C.z - 0.2); spider.add(carapaceAnchor);

  // (6) silk web behind the machine + floor stage rings and repo node ring
  const web = new THREE.Group(); web.position.set(0, 3.6, -8.5); scene.add(web);
  const webMat = new THREE.LineBasicMaterial({ color: 0x8dbab6, transparent: true, opacity: 0.55 });
  const ringMat = new THREE.MeshBasicMaterial({ color: 0x9cc8c3, transparent: true, opacity: 0.75 });
  { const pts = [], R = 7.2, NR = 16, rad = [];
    for (let i = 0; i < NR; i++) rad.push((i / NR) * TAU + Math.sin(i * 2.3) * 0.06);
    for (const a of rad) pts.push(0, 0, 0, Math.cos(a) * R, Math.sin(a) * R, 0);
    let r = 0.7;
    for (let turn = 0; turn < 22; turn++) for (let i = 0; i < NR; i++) {
      const a0 = rad[i], a1 = rad[(i + 1) % NR], r0 = r, r1 = r + 0.26 / NR;
      pts.push(Math.cos(a0) * r0, Math.sin(a0) * r0, 0, Math.cos(a1) * r1, Math.sin(a1) * r1, 0); r = r1;
    }
    for (let i = 0; i < NR; i++) {
      const a0 = rad[i], a1 = rad[(i + 1) % NR];
      pts.push(Math.cos(a0) * R, Math.sin(a0) * R, 0, Math.cos(a1) * R, Math.sin(a1) * R, 0);
    }
    pts.push(-R * 0.9, R * 0.5, 0, -16, 14, -2, R * 0.95, R * 0.4, 0, 16, 14, -2, 0, -R, 0, 0, -3.6, 4);
    const g = new THREE.BufferGeometry(); g.setAttribute('position', new THREE.Float32BufferAttribute(pts, 3));
    web.add(new THREE.LineSegments(g, webMat)); }

  const stage = new THREE.Group(); scene.add(stage);
  { const parts = [];
    for (const [r, w] of [[2.7, 0.012], [3.7, 0.02], [5.0, 0.012], [6.6, 0.01]]) parts.push(new THREE.RingGeometry(r, r + w, 128).rotateX(-Math.PI / 2));
    for (let i = 0; i < 72; i++) {
      const a = (i / 72) * TAU, long = i % 6 === 0;
      parts.push(new THREE.PlaneGeometry(0.012, long ? 0.3 : 0.14).rotateX(-Math.PI / 2).translate(0, 0, 5.0 + (long ? 0.15 : 0.07)).rotateY(a));
    }
    const g = mergeGeometries(parts.map((p) => p.toNonIndexed()));
    const m = new THREE.Mesh(g, ringMat);
    m.position.y = 0.003; stage.add(m); }
  const NODES = 12;
  const nodeMat = new THREE.MeshStandardMaterial({ color: 0xffffff, roughness: 0.4 });
  const nodes = new THREE.InstancedMesh(new THREE.CylinderGeometry(0.11, 0.11, 0.05, 16), nodeMat, NODES);
  { const m4 = new THREE.Matrix4(), c = new THREE.Color(0xc9dfdd);
    for (let i = 0; i < NODES; i++) { const a = (i / NODES) * TAU + 0.26; m4.makeTranslation(Math.sin(a) * 3.7, 0.03, Math.cos(a) * 3.7); nodes.setMatrixAt(i, m4); nodes.setColorAt(i, c); } }
  stage.add(nodes);
  const repo = new THREE.Group(); repo.position.set(Math.sin(0.26) * 3.7, 0.0, Math.cos(0.26) * 3.7); stage.add(repo);
  const repoHub = mesh(new THREE.CylinderGeometry(0.2, 0.24, 0.12, 6), M.coral); repoHub.position.y = 0.06; repo.add(repoHub);
  const linkPos = new Float32Array(6);
  const linkGeo = new THREE.BufferGeometry(); linkGeo.setAttribute('position', new THREE.BufferAttribute(linkPos, 3).setUsage(THREE.DynamicDrawUsage));
  const linkMat = new THREE.LineBasicMaterial({ color: COL.coral, transparent: true, opacity: 0 });
  const linkLine = new THREE.Line(linkGeo, linkMat); linkLine.frustumCulled = false; scene.add(linkLine);

  // (7) soft floor shadow: shadow-catcher plane + a soft contact blob
  const floor = new THREE.Mesh(new THREE.PlaneGeometry(40, 40).rotateX(-Math.PI / 2), new THREE.ShadowMaterial({ color: 0x0e3a3d, opacity: 0.16 }));
  floor.receiveShadow = true; scene.add(floor);
  const blobCanvas = document.createElement('canvas'); blobCanvas.width = blobCanvas.height = 128;
  const blobTex = new THREE.CanvasTexture(blobCanvas);
  function drawBlob(dark) {     // light: a soft ink contact shadow; dark: an aqua pool of light under the machine
    const g = blobCanvas.getContext('2d'), gr = g.createRadialGradient(64, 64, 4, 64, 64, 62);
    const rgb = dark ? '70,201,191' : '14,58,61', a = dark ? [0.34, 0.1] : [0.42, 0.12];
    gr.addColorStop(0, 'rgba(' + rgb + ',' + a[0] + ')'); gr.addColorStop(0.55, 'rgba(' + rgb + ',' + a[1] + ')'); gr.addColorStop(1, 'rgba(' + rgb + ',0)');
    g.clearRect(0, 0, 128, 128); g.fillStyle = gr; g.fillRect(0, 0, 128, 128); blobTex.needsUpdate = true;
  }
  const blob = new THREE.Mesh(new THREE.PlaneGeometry(1, 1).rotateX(-Math.PI / 2), new THREE.MeshBasicMaterial({ map: blobTex, transparent: true, depthWrite: false }));
  blob.position.y = 0.004; blob.renderOrder = -1; scene.add(blob);

  // ---------------------------------------------------------------- theme (light paper / dark ground), switched live
  const THEME = {
    light: { env: 0.45, exposure: 1.0, key: 2.3, keyC: 0xffffff, fill: 1.0, hemiS: 0xffffff, hemiG: 0xcfe7e4, hemi: 0.55, rim: 0,
      web: 0x8dbab6, webA: 0.55, ring: 0x9cc8c3, ringA: 0.75, add: false, nodeOff: 0xc9dfdd, cell: 0xa7dbd4, silk: 0x2f6f6b, drop: 0x5e9b97,
      shadow: 0x0e3a3d, shadowA: 0.16, glass: 0xe9f6f5, glassE: 0x000000, ceramic: 0xf4f9f8,
      aquaE: 0.35, coralE: 0.18, tealE: 0.55, core: 1.0, nodeE: 0x000000,
      shellC: 0x1b4245, shellE: 0x000000, collarE: 0x000000 },
    dark: { env: 0.3, exposure: 1.12, key: 1.7, keyC: 0xe6f4f3, fill: 2.4, hemiS: 0x9fd6cf, hemiG: 0x050c0d, hemi: 0.3, rim: 2.2,
      web: 0x46c9bf, webA: 0.26, ring: 0x46c9bf, ringA: 0.42, add: true, nodeOff: 0x1c3a3c, cell: 0x1f5a56, silk: 0x7fe3d8, drop: 0x46c9bf,
      shadow: 0x000000, shadowA: 0.45, glass: 0x8fd9d0, glassE: 0x0d4a45, ceramic: 0xe6f1f0,
      aquaE: 1.25, coralE: 0.75, tealE: 1.1, core: 1.7, nodeE: 0x0a2a28,
      // the dark shell would vanish into the dark ground: a lifted base tone + faint aqua self-light so it reads
      shellC: 0x2c6266, shellE: 0x0b3436, collarE: 0x0f4f4a },
  };
  let coreGlow = 1;
  function applyTheme(dark) {
    const T = dark ? THEME.dark : THEME.light;
    scene.environmentIntensity = T.env; renderer.toneMappingExposure = T.exposure;
    key.intensity = T.key; key.color.setHex(T.keyC); fill.intensity = T.fill;
    hemi.color.setHex(T.hemiS); hemi.groundColor.setHex(T.hemiG); hemi.intensity = T.hemi; rimLight.intensity = T.rim;
    for (const [m, c, a] of [[webMat, T.web, T.webA], [ringMat, T.ring, T.ringA]]) {
      m.color.setHex(c); m.opacity = a; m.blending = T.add ? THREE.AdditiveBlending : THREE.NormalBlending; m.needsUpdate = true;
    }
    C_OFF.setHex(T.nodeOff); C_BASE.setHex(T.cell); nodeMat.emissive.setHex(T.nodeE);
    silk.material.color.setHex(T.silk); dropMat.color.setHex(T.drop);
    floor.material.color.setHex(T.shadow); floor.material.opacity = T.shadowA;
    M.glass.color.setHex(T.glass); M.glass.emissive.setHex(T.glassE); M.ceramic.color.setHex(T.ceramic);
    M.shell.color.setHex(T.shellC); M.shell.emissive.setHex(T.shellE); M.collar.emissive.setHex(T.collarE);
    M.aqua.emissiveIntensity = T.aquaE; M.coral.emissiveIntensity = T.coralE; M.teal.emissiveIntensity = T.tealE; coreGlow = T.core;
    blob.material.blending = T.add ? THREE.AdditiveBlending : THREE.NormalBlending; blob.material.needsUpdate = true;
    drawBlob(dark);
  }
  const pageDark = () => (window.arachneTheme ? window.arachneTheme.isDark()
    : document.documentElement.getAttribute('data-scheme') === 'dark');

  // ---------------------------------------------------------------- HUD wiring
  const $ = (id) => document.getElementById(id);
  const modeEl = $('mode'), statusEl = $('status'), scrub = $('scrub'), playBtn = $('play');
  const pipeEls = Array.from(document.querySelectorAll('#pipeline li'));
  const gateEls = Array.from(document.querySelectorAll('#gates li'));
  const gatesN = $('gates-n');
  const ADV = [
    ['GHSA-j8r2-6x86-q33q', 'pypi', 'requests', '2.30.0', '2.31.0', 'Proxy-Authorization header leaked on redirect'],
    ['GHSA-c2qf-rxjj-qqgw', 'npm', 'semver', '7.5.1', '7.5.2', 'ReDoS in range parsing'],
    ['GHSA-jfh8-c2jp-5v3q', 'maven', 'log4j-core', '2.14.1', '2.17.1', 'JNDI lookup remote code execution'],
    ['GHSA-r9hx-vwmv-q579', 'pypi', 'setuptools', '65.5.0', '65.5.1', 'ReDoS in package_index'],
    ['GHSA-qppj-fm5r-hxr3', 'go', 'golang.org/x/net', '0.15.0', '0.17.0', 'HTTP/2 rapid reset denial of service'],
  ];
  const advEls = ['adv-id', 'adv-eco', 'adv-name', 'adv-from', 'adv-to', 'adv-note'].map($);
  const feedN = $('feed-n');
  const jumpBtns = Array.from(document.querySelectorAll('[data-jump]'));

  const labelsBox = $('labels'), leaders = $('leaders');
  const SVGNS = 'http://www.w3.org/2000/svg';
  const LBL = [
    { n: '01', text: 'OPTICS · 8 LENSES', dx: -150, dy: -86 },
    { n: '02', text: 'CARAPACE · 16 PETALS', dx: 70, dy: -96 },
    { n: '03', text: 'REACTOR CORE', dx: 92, dy: -40 },
    { n: '04', text: 'LEG L1 · 22 LINKS', dx: 70, dy: 52 },
    { n: '05', text: 'SPINNERET', dx: -170, dy: 40 },
    { n: '06', text: 'SILK → PR #142', dx: 40, dy: -64 },
  ];
  for (const L of LBL) {
    const d = document.createElement('div'); d.className = 'lbl';
    const i = document.createElement('i'); i.textContent = L.n; d.append(i, document.createTextNode(L.text));
    labelsBox.append(d); L.el = d;
    L.line = document.createElementNS(SVGNS, 'line'); L.dot = document.createElementNS(SVGNS, 'circle'); L.dot.setAttribute('r', '3');
    leaders.append(L.line, L.dot); L.w = 0; L.on = true; L.pos = new THREE.Vector3();
  }

  // ---------------------------------------------------------------- state & controls
  const params = new URLSearchParams(location.search);
  let t = Math.min(Math.max(parseFloat(params.get('t')) || 0, 0), LOOP - 0.001);
  let playing = params.get('pause') !== '1';
  let scrubbing = false;
  const flags = { labels: true, exploded: false, web: true, turntable: false };
  let explodeT = 0, turnAz = 0;
  let userAz = 0, userEl = 0, tgtAz = 0, tgtEl = 0;
  let W = 1, H = 1;

  function setPlaying(p) {
    playing = p; playBtn.textContent = p ? 'II' : '▶'; playBtn.setAttribute('aria-label', p ? 'Pause tour' : 'Play tour');
  }
  setPlaying(playing);
  playBtn.addEventListener('click', () => setPlaying(!playing));
  document.addEventListener('keydown', (ev2) => {
    if (ev2.code !== 'Space' || ev2.altKey || ev2.ctrlKey || ev2.metaKey) return;
    const tag2 = ev2.target && ev2.target.tagName;
    if (tag2 === 'BUTTON' || tag2 === 'A' || tag2 === 'TEXTAREA' || (tag2 === 'INPUT' && ev2.target !== scrub)) return;
    if (sim.getBoundingClientRect().bottom < window.innerHeight * 0.4) return;   // hero scrolled away: let Space scroll
    ev2.preventDefault(); setPlaying(!playing);
  });
  scrub.addEventListener('input', () => { scrubbing = true; t = parseFloat(scrub.value) % LOOP; });
  scrub.addEventListener('change', () => { scrubbing = false; });
  scrub.addEventListener('pointerup', () => { scrubbing = false; });
  for (const b of jumpBtns) b.addEventListener('click', () => { t = parseFloat(b.dataset.jump); userAz = tgtAz = 0; userEl = tgtEl = 0; });
  for (const b of document.querySelectorAll('[data-toggle]')) {
    b.addEventListener('click', () => {
      const k = b.dataset.toggle; flags[k] = !flags[k];
      b.classList.toggle('on', flags[k]); b.setAttribute('aria-pressed', String(flags[k]));
      if (k === 'labels') sim.classList.toggle('labels-off', !flags.labels);
      if (k === 'web') web.visible = flags.web;
    });
  }
  let drag = null;
  canvas.addEventListener('pointerdown', (e2) => {
    drag = { x: e2.clientX, y: e2.clientY, id: e2.pointerId }; canvas.setPointerCapture(e2.pointerId); canvas.classList.add('dragging');
  });
  canvas.addEventListener('pointermove', (e2) => {
    if (!drag || e2.pointerId !== drag.id) return;
    tgtAz -= (e2.clientX - drag.x) * 0.0065; tgtEl += (e2.clientY - drag.y) * 0.0045;
    tgtEl = Math.max(-0.25, Math.min(0.9, tgtEl)); drag.x = e2.clientX; drag.y = e2.clientY;
  });
  const endDrag = () => { drag = null; canvas.classList.remove('dragging'); };
  canvas.addEventListener('pointerup', endDrag); canvas.addEventListener('pointercancel', endDrag);
  canvas.addEventListener('dblclick', () => { tgtAz = 0; tgtEl = 0; });

  function resize() {
    W = sim.clientWidth || window.innerWidth; H = sim.clientHeight || window.innerHeight;
    renderer.setSize(W, H, false);
    camera.aspect = W / H;
    if (W > 820) camera.setViewOffset(W, H, -W * 0.06, H * 0.01, W, H);
    else camera.setViewOffset(W, H, 0, H * 0.1, W, H);
    camera.updateProjectionMatrix();
  }
  window.addEventListener('resize', resize);

  // ---------------------------------------------------------------- per-frame pose (pure function of t)
  const _w = new THREE.Vector3(), _tip = new THREE.Vector3(), _c = new THREE.Color(), _t2 = new THREE.Vector3();
  const C_BASE = new THREE.Color(0xa7dbd4), C_SCAN = new THREE.Color(0x46c9bf), C_FLAG = new THREE.Color(0xff5a3c), C_FIX = new THREE.Color(0x0f9d8a);
  const C_OFF = new THREE.Color(0xc9dfdd), C_ON = new THREE.Color(0x0f9d8a);
  const _m4 = new THREE.Matrix4();
  applyTheme(pageDark());     // C_BASE / C_OFF above are read every frame, so the theme can retint them in place
  window.addEventListener('arachne-themechange', () => { applyTheme(pageDark()); prev = 0; schedule(); });

  function pose(t, idle) {
    const e = Math.max(ev(TR.expl, t), explodeT);
    const curl = ev(TR.curl, t), gait = ev(TR.gait, t);
    const drop = ev(TR.drop, t);
    rig.position.y = BODY_H + drop + Math.sin(t * 2.4) * 0.025 * (1 - curl);
    spider.rotation.z = Math.sin(t * 1.3) * 0.05 * curl;
    spider.rotation.y = Math.sin(t * 0.9) * 0.18 * curl;

    // carapace petals
    const abdOpen = ev(TR.abd, t) + e * 0.45, cephOpen = ev(TR.ceph, t) + e * 0.35;
    for (const p of abd.petals) p.quaternion.setFromAxisAngle(p.userData.axis, abdOpen * 1.2);
    for (const p of ceph.petals) p.quaternion.setFromAxisAngle(p.userData.axis, cephOpen * 1.15);
    abd.crown.position.y = abdOpen * 0.35; ceph.crown.position.y = cephOpen * 0.4;
    abd.plate.position.set(ABD_C.x, ABD_C.y + e * 0.9, ABD_C.z - e * 0.9);
    ceph.plate.position.set(CEPH_C.x, CEPH_C.y + e * 0.35, CEPH_C.z);
    matrix.position.set(ABD_C.x, ABD_C.y + 0.06 + e * 0.9, ABD_C.z - e * 0.9);

    // matrix scan: a sweep line crosses the cells, flags four advisories, which turn teal once the fix verifies
    const scan = ev(TR.scan, t), sweepZ = -1.0 + scan * 2.2, scanning = t > 7.2 && t < 11;
    const fixed = t >= GATE_T[4] && t < 24.1, flagged = t >= 8 && t < 24.1;
    for (let i = 0; i < cells.length; i++) {
      const z = cells[i][1];
      if (FLAG.has(i) && flagged && z < sweepZ + 0.3) _c.copy(fixed ? C_FIX : C_FLAG);
      else if (scanning && Math.abs(z - sweepZ) < 0.16) _c.copy(C_SCAN);
      else _c.copy(C_BASE);
      matrix.setColorAt(i, _c);
    }
    matrix.instanceColor.needsUpdate = true;

    // optics: lens rings unscrew, eyes track
    const lens = ev(TR.lens, t) + e * 0.5, track = ev(TR.track, t);
    optics.position.set(CEPH_C.x, CEPH_C.y, CEPH_C.z + e * 1.1);
    for (const r of lensRings) { r.position.z = 0.07 + lens * 0.55; r.rotation.z = lens * 4.2; }
    const ey = track * 0.38 * Math.sin(t * 2.1), ex = track * 0.18 * Math.sin(t * 3.3 + 1);
    for (const m of eyeMeshes) { m.rotation.y = ey; m.rotation.x = ex; }

    // reactor core lifts out spinning
    const lift = ev(TR.core, t);
    core.position.set(CEPH_C.x, lift * 2.1 + e * 2.6, CEPH_C.z);
    coreSpin.rotation.y = t * 1.6 + lift * t * 1.4;
    for (let k = 0; k < 4; k++) pistons[k].position.y = Math.sin(t * 7 + k * 1.57) * 0.07 * (0.3 + lift);
    M.core.emissiveIntensity = (1.0 + lift * 0.7 + Math.sin(t * 6) * 0.15) * coreGlow;

    // legs
    poseLegs(t, gait, curl, e, ev(TR.legx, t), true);

    // spinneret
    const so = ev(TR.spin, t) + e * 0.6;
    spinneret.position.set(0, 0.05 + e * 0.9, ABD_C.z - ABD_S.z + 0.08 - e * 1.9);
    for (let k = 0; k < 3; k++) sleeves[k].position.z = -so * 0.27 * (k + 1);
    for (let k = 0; k < flaps.length; k++) { flaps[k].rotation.set(0, 0, (k / flaps.length) * TAU); flaps[k].rotateY(-so * 0.8); }

    // stage: repo node ring lights and the repo link
    const ring = ev(TR.ring, t);
    for (let i = 0; i < NODES; i++) { _c.copy(C_OFF).lerp(C_ON, clamp01(ring * NODES - i)); nodes.setColorAt(i, _c); }
    nodes.instanceColor.needsUpdate = true;
    repoHub.scale.setScalar(1 + ev(TR.link, t) * 0.25 * (1 + Math.sin(t * 9)));

    web.rotation.y = Math.sin(idle * 0.35) * 0.05; web.rotation.x = Math.sin(idle * 0.27) * 0.025;
    web.position.y = 3.6 + Math.sin(idle * 0.5) * 0.06;

    scene.updateMatrixWorld();

    // world-space silk: drop thread, repo link, spool thread + beads + PR tag
    abdTop.getWorldPosition(_w);
    const th = ev(TR.thread, t);
    dropPos[0] = _w.x; dropPos[1] = 40; dropPos[2] = _w.z; dropPos[3] = _w.x; dropPos[4] = _w.y; dropPos[5] = _w.z;
    dropGeo.attributes.position.needsUpdate = true; dropMat.opacity = th; dropLine.visible = th > 0.01;

    const lk = ev(TR.link, t);
    optics.getWorldPosition(_t2);
    linkPos[0] = repo.position.x; linkPos[1] = 0.12; linkPos[2] = repo.position.z;
    linkPos[3] = _t2.x; linkPos[4] = _t2.y - 0.2; linkPos[5] = _t2.z + 0.6;
    linkGeo.attributes.position.needsUpdate = true; linkMat.opacity = lk; linkLine.visible = lk > 0.01;

    const spool = ev(TR.spool, t);
    spinTip.getWorldPosition(_tip);
    const n = Math.max(2, Math.round(spool * (SILK_N - 1)) + 1);
    for (let i = 0; i < SILK_N; i++) {
      silkAt(_tip, (Math.min(i, n - 1) / (SILK_N - 1)) * spool, t, _v);
      silkPos[i * 3] = _v.x; silkPos[i * 3 + 1] = _v.y; silkPos[i * 3 + 2] = _v.z;
    }
    silkGeo.attributes.position.needsUpdate = true; silkGeo.setDrawRange(0, n); silk.visible = spool > 0.005;
    for (let b = 0; b < BEAD_S.length; b++) {
      const s = BEAD_S[b] * spool, vis = clamp01((spool - BEAD_S[b]) * 6);
      silkAt(_tip, s, t, _v); _v.y -= 0.03;
      _s.setScalar(0.4 + vis * 0.6 * (BEAD_S[b] < 0.6 ? 1 : 0.8));
      if (vis <= 0) _s.setScalar(0.0001);
      _m4.compose(_v, _q.identity(), _s); beads.setMatrixAt(b, _m4);
    }
    beads.instanceMatrix.needsUpdate = true; beads.visible = spool > 0.05;
    const tagS = ss(spool * 2.2 - 0.3);
    tag.visible = tagS > 0.01; tag.scale.setScalar(Math.max(tagS, 0.001));
    silkAt(_tip, spool, t, tag.position); tag.position.y += 0.3;

    blob.position.set(spider.position.x, 0.004, -0.2);
    const bs = 4.6 / (1 + drop * 0.25); blob.scale.set(bs, 1, bs * 1.25); blob.material.opacity = 1 / (1 + drop * 0.6);

    // label anchors (world positions)
    optics.localToWorld(LBL[0].pos.copy(opticsAnchor.position));
    carapaceAnchor.getWorldPosition(LBL[1].pos);
    core.getWorldPosition(LBL[2].pos); LBL[2].pos.y += 0.3;
    spider.localToWorld(LBL[3].pos.copy(legAnchor));
    spinneret.getWorldPosition(LBL[4].pos);
    LBL[5].pos.copy(tag.position); LBL[5].on = tagS > 0.3;
    return e;
  }

  function placeCamera(t, idle, dt) {
    const k = 1 - Math.pow(0.0025, dt);                                   // frame-rate independent damping
    userAz += (tgtAz - userAz) * k; userEl += (tgtEl - userEl) * k;
    if (flags.turntable) turnAz += dt * 0.25;
    const az = ev(TR.az, t) + userAz + turnAz, el = Math.max(-0.1, Math.min(1.25, ev(TR.el, t) + userEl));
    let dist = ev(TR.dist, t);
    const aspect = W / H;
    if (aspect < 1.25) dist *= Math.min(2.3, 1.25 / aspect);
    _t2.set(0, ev(TR.ty, t), ev(TR.tz, t));
    camera.position.set(_t2.x + dist * Math.cos(el) * Math.sin(az), _t2.y + dist * Math.sin(el), _t2.z + dist * Math.cos(el) * Math.cos(az));
    camera.lookAt(_t2);
    tag.quaternion.copy(camera.quaternion);
  }

  // ---------------------------------------------------------------- HUD (writes only on change)
  const last = { mode: '', pipe: '', gates: '', adv: -1, status: '', jump: -1 };
  const PHASES = [[3, 'DROP-IN'], [7, 'CONNECT'], [11, 'SCAN'], [16, 'FIX'], [20, 'PR'], [22, 'TEARDOWN'], [25, 'HOLD']];
  function phaseOf(t) { for (const [end, name] of PHASES) if (t < end) return name; return 'HOLD'; }
  function modeOf(t) {
    if (t < 3) return 'DEPLOYING'; if (t < 4.6) return 'LINKING REPO'; if (t < 7) return 'REPO CONNECTED';
    if (t < 11) return 'SCANNING'; if (t < 12.4) return 'RESOLVING'; if (t < GATE_T[4]) return 'VERIFYING FIX';
    if (t < 17.4) return 'FIX VERIFIED'; if (t < 19.6) return 'SPOOLING PR'; if (t < 20) return 'PR OPENED';
    if (t < 22) return 'TEARDOWN'; if (t < 24.1) return 'PR OPENED'; return 'REDEPLOYING';
  }
  function hud(t, e) {
    const mode = modeOf(t);
    if (mode !== last.mode) { modeEl.textContent = mode; last.mode = mode; }
    const steps = [[3, 7], [7, 11], [11, 16], [16, 22]];
    let pipe = '';
    for (const [a, b] of steps) pipe += t < a || t >= 24.1 ? '0' : t < b ? 'A' : 'D';
    if (pipe !== last.pipe) {
      pipeEls.forEach((li, i) => { li.classList.toggle('active', pipe[i] === 'A'); li.classList.toggle('done', pipe[i] === 'D'); });
      last.pipe = pipe;
    }
    let gates = '', npass = 0;
    for (let i = 0; i < 5; i++) {
      const pass = t >= GATE_T[i] && t < 24.1, run = !pass && t >= 11 && t < 24.1 && (i === 0 || t >= GATE_T[i - 1]);
      gates += pass ? 'P' : run ? 'R' : '-'; if (pass) npass++;
    }
    if (gates !== last.gates) {
      gateEls.forEach((li, i) => {
        li.classList.toggle('pass', gates[i] === 'P'); li.classList.toggle('run', gates[i] === 'R');
        li.lastElementChild.textContent = gates[i] === 'P' ? 'PASS' : gates[i] === 'R' ? 'RUN' : 'WAIT';
      });
      gatesN.textContent = npass + ' / 5'; last.gates = gates;
    }
    const adv = t >= 11 && t < 24.1 ? 0 : t >= 7 && t < 11 ? Math.floor((t - 7) / 0.8) % 5 : Math.floor(t / 2.5) % 5;
    if (adv !== last.adv) {
      ADV[adv].forEach((v, i) => { advEls[i].textContent = v; });
      feedN.textContent = '0' + (adv + 1) + ' / 05'; last.adv = adv;
    }
    const ph = phaseOf(t);
    let detail = 'DRAG TO ORBIT · SPACE TO PAUSE';
    if (ph === 'CONNECT') detail = 'REPO acme/payments-api · READ-ONLY TOKEN';
    else if (ph === 'SCAN') detail = 'MATCHING ' + ADV[adv][2] + ' ' + ADV[adv][3] + ' AGAINST ADVISORIES';
    else if (ph === 'FIX') detail = 'requests 2.30.0 → 2.31.0 · GATES ' + npass + '/5';
    else if (ph === 'PR') detail = 'PR #142 · PLAN + GATES + DIFF ATTACHED';
    else if (ph === 'TEARDOWN') detail = 'FULL TEARDOWN · 8 LEGS × 22 LINKS · 16 PETALS';
    const sec = t.toFixed(2).padStart(5, '0');
    const status = 'T+' + sec + ' S · ' + ph + ' · ' + detail + (playing ? '' : ' · PAUSED') + (e > 0.5 && ph !== 'TEARDOWN' ? ' · EXPLODED' : '');
    if (status !== last.status) { statusEl.textContent = status; last.status = status; }
    if (!scrubbing) scrub.value = t.toFixed(2);
    scrub.style.setProperty('--p', ((t / LOOP) * 100).toFixed(2) + '%');
    let j = -1, best = 1e9;
    jumpBtns.forEach((b, i) => { const d = Math.abs(parseFloat(b.dataset.jump) - t); if (d < 1.2 && d < best) { best = d; j = i; } });
    if (j !== last.jump) { jumpBtns.forEach((b, i) => b.classList.toggle('cur', i === j)); last.jump = j; }
  }

  function labels() {
    if (!flags.labels || W <= 820) return;
    for (const L of LBL) {
      _v.copy(L.pos).project(camera);
      const vis = L.on && _v.z < 1 && _v.x > -1.1 && _v.x < 1.1 && _v.y > -1.1 && _v.y < 1.1;
      if (vis !== L.shown) { L.el.style.display = vis ? '' : 'none'; L.line.style.display = vis ? '' : 'none'; L.dot.style.display = vis ? '' : 'none'; L.shown = vis; }
      if (!vis) continue;
      const x = (_v.x * 0.5 + 0.5) * W, y = (-_v.y * 0.5 + 0.5) * H;
      const lx = x + L.dx, ly = Math.max(84, Math.min(H - 150, y + L.dy));
      if (!L.w) L.w = L.el.offsetWidth || 120;
      let bx = L.dx < 0 ? lx - L.w : lx;
      bx = Math.max(W * 0.3, Math.min(W - 312 - L.w, bx));
      L.el.style.transform = 'translate(' + bx.toFixed(1) + 'px,' + (ly - 11).toFixed(1) + 'px)';
      L.line.setAttribute('x1', x.toFixed(1)); L.line.setAttribute('y1', y.toFixed(1));
      L.line.setAttribute('x2', (L.dx < 0 ? bx + L.w : bx).toFixed(1)); L.line.setAttribute('y2', ly.toFixed(1));
      L.dot.setAttribute('cx', x.toFixed(1)); L.dot.setAttribute('cy', y.toFixed(1));
    }
  }

  // ---------------------------------------------------------------- loop (paused when hidden or scrolled away)
  let raf = 0, prev = 0, idle = 0, onScreen = true;
  function frame(now) {
    raf = 0;
    const dt = prev ? Math.min((now - prev) / 1000, 0.1) : 0.016; prev = now;
    idle += dt;
    if (playing && !scrubbing) { t += dt; if (t >= LOOP) t -= LOOP; }
    explodeT += ((flags.exploded ? 1 : 0) - explodeT) * (1 - Math.pow(0.02, dt));
    const e = pose(t, idle);
    placeCamera(t, idle, dt);
    renderer.render(scene, camera);
    hud(t, e);
    labels();
    schedule();
  }
  function schedule() { if (!raf && !document.hidden && onScreen) raf = requestAnimationFrame(frame); }
  document.addEventListener('visibilitychange', () => { prev = 0; schedule(); });
  if ('IntersectionObserver' in window) {
    new IntersectionObserver((ents) => { onScreen = ents[0].isIntersecting; prev = 0; schedule(); }).observe(sim);
  }

  resize();
  sim.classList.add('is-3d');
  resize();
  pose(t, 0); placeCamera(t, 0, 0.016); renderer.render(scene, camera);   // throws here (-> fallback) if the GPU path fails
  window.__ar8 = { get t() { return t; }, set t(v) { t = ((v % LOOP) + LOOP) % LOOP; }, info: renderer.info };
  schedule();
}
