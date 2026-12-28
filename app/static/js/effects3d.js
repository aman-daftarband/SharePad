/**
 * SharePad 3D Effects:
 * - Three.js WebGL interactive encrypted vault & particle field on hero
 * - Pointer-driven 3D perspective tilt for .tilt-3d cards & .mockup-3d
 * - Scroll reveal animations
 */
(() => {
  const prefersReduced =
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function initHero3D() {
    const canvas = document.getElementById("hero-3d-canvas");
    if (!canvas || !window.THREE || prefersReduced) return;

    const renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(45, 1, 0.1, 100);
    camera.position.set(0, 0, 7.5);

    const group = new THREE.Group();
    scene.add(group);

    // Outer wireframe encrypted icosahedron
    const icoGeo = new THREE.IcosahedronGeometry(2.1, 1);
    const icoMat = new THREE.MeshBasicMaterial({
      color: 0x6366f1,
      wireframe: true,
      transparent: true,
      opacity: 0.32,
    });
    const outerMesh = new THREE.Mesh(icoGeo, icoMat);
    group.add(outerMesh);

    // Inner glowing octahedron core
    const coreGeo = new THREE.OctahedronGeometry(1.05, 0);
    const coreMat = new THREE.MeshBasicMaterial({
      color: 0xa855f7,
      wireframe: true,
      transparent: true,
      opacity: 0.45,
    });
    const coreMesh = new THREE.Mesh(coreGeo, coreMat);
    group.add(coreMesh);

    // Orbiting particles
    const count = 160;
    const positions = new Float32Array(count * 3);
    for (let i = 0; i < count; i++) {
      const r = 2.6 + Math.random() * 2.8;
      const theta = Math.random() * Math.PI * 2;
      const phi = Math.acos(2 * Math.random() - 1);
      positions[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      positions[i * 3 + 1] = r * Math.sin(phi) * Math.sin(theta);
      positions[i * 3 + 2] = r * Math.cos(phi);
    }
    const partGeo = new THREE.BufferGeometry();
    partGeo.setAttribute("position", new THREE.BufferAttribute(positions, 3));
    const partMat = new THREE.PointsMaterial({
      color: 0x8b5cf6,
      size: 0.055,
      transparent: true,
      opacity: 0.75,
    });
    const particles = new THREE.Points(partGeo, partMat);
    group.add(particles);

    let mouseX = 0;
    let mouseY = 0;
    window.addEventListener("mousemove", (e) => {
      mouseX = (e.clientX / window.innerWidth - 0.5) * 2;
      mouseY = (e.clientY / window.innerHeight - 0.5) * 2;
    });

    function resize() {
      const parent = canvas.parentElement;
      if (!parent) return;
      const w = parent.clientWidth;
      const h = parent.clientHeight;
      renderer.setSize(w, h, false);
      camera.aspect = w / Math.max(h, 1);
      camera.updateProjectionMatrix();
    }
    resize();
    window.addEventListener("resize", resize);

    function animate() {
      requestAnimationFrame(animate);
      outerMesh.rotation.y += 0.0025;
      outerMesh.rotation.x += 0.0012;
      coreMesh.rotation.y -= 0.004;
      coreMesh.rotation.z += 0.002;
      particles.rotation.y += 0.001;
      group.rotation.y += (mouseX * 0.35 - group.rotation.y) * 0.05;
      group.rotation.x += (mouseY * 0.2 - group.rotation.x) * 0.05;
      renderer.render(scene, camera);
    }
    animate();
  }

  function initTiltCards() {
    if (prefersReduced) return;
    document.addEventListener("mousemove", (e) => {
      const card = e.target.closest(".tilt-3d, .mockup-3d");
      if (!card) return;
      const rect = card.getBoundingClientRect();
      const x = (e.clientX - rect.left) / rect.width - 0.5;
      const y = (e.clientY - rect.top) / rect.height - 0.5;
      const maxDeg = card.classList.contains("mockup-3d") ? 7 : 6;
      card.style.transform = `perspective(1000px) rotateX(${(-y * maxDeg).toFixed(2)}deg) rotateY(${(x * maxDeg).toFixed(2)}deg) translateY(-3px)`;
    });
    document.addEventListener(
      "mouseleave",
      (e) => {
        const card = e.target.closest && e.target.closest(".tilt-3d, .mockup-3d");
        if (card) card.style.transform = "";
      },
      true
    );
  }

  function initReveal() {
    const els = document.querySelectorAll(".reveal");
    if (!("IntersectionObserver" in window)) {
      els.forEach((el) => el.classList.add("visible"));
      return;
    }
    const obs = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("visible");
            obs.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.1 }
    );
    els.forEach((el) => obs.observe(el));
  }

  document.addEventListener("DOMContentLoaded", () => {
    initHero3D();
    initTiltCards();
    initReveal();
  });
})();
