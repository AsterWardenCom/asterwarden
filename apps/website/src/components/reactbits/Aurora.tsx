import React, { useEffect, useRef } from 'react';
import { Color, Mesh, Program, Renderer, Triangle } from 'ogl';

const VERT = `#version 300 es
in vec2 position;
void main() {
  gl_Position = vec4(position, 0.0, 1.0);
}
`;

const FRAG = `#version 300 es
precision highp float;

uniform float uTime;
uniform float uAmplitude;
uniform vec3 uColorStops[3];
uniform vec2 uResolution;
uniform float uBlend;

out vec4 fragColor;

vec3 permute(vec3 x) {
  return mod(((x * 34.0) + 1.0) * x, 289.0);
}

float snoise(vec2 v) {
  const vec4 C = vec4(
    0.211324865405187, 0.366025403784439,
    -0.577350269189626, 0.024390243902439
  );
  vec2 i  = floor(v + dot(v, C.yy));
  vec2 x0 = v - i + dot(i, C.xx);
  vec2 i1 = (x0.x > x0.y) ? vec2(1.0, 0.0) : vec2(0.0, 1.0);
  vec4 x12 = x0.xyxy + C.xxzz;
  x12.xy -= i1;
  i = mod(i, 289.0);
  vec3 p = permute(permute(i.y + vec3(0.0, i1.y, 1.0)) + i.x + vec3(0.0, i1.x, 1.0));
  vec3 m = max(0.5 - vec3(dot(x0, x0), dot(x12.xy, x12.xy), dot(x12.zw, x12.zw)), 0.0);
  m = m * m;
  m = m * m;
  vec3 x = 2.0 * fract(p * C.www) - 1.0;
  vec3 h = abs(x) - 0.5;
  vec3 ox = floor(x + 0.5);
  vec3 a0 = x - ox;
  m *= 1.79284291400159 - 0.85373472095314 * (a0 * a0 + h * h);
  vec3 g;
  g.x  = a0.x  * x0.x  + h.x  * x0.y;
  g.yz = a0.yz * x12.xz + h.yz * x12.yw;
  return 130.0 * dot(m, g);
}

void main() {
  vec2 uv = gl_FragCoord.xy / uResolution;
  vec3 c0 = uColorStops[0];
  vec3 c1 = uColorStops[1];
  vec3 c2 = uColorStops[2];
  vec3 rampColor = uv.x < 0.5
    ? mix(c0, c1, uv.x * 2.0)
    : mix(c1, c2, (uv.x - 0.5) * 2.0);

  float height = snoise(vec2(uv.x * 2.0 + uTime * 0.1, uTime * 0.25)) * 0.5 * uAmplitude;
  height = exp(height);
  height = (uv.y * 2.0 - height + 0.2);
  float intensity = 0.6 * height;

  float midPoint = 0.22;
  float auroraAlpha = smoothstep(midPoint - uBlend * 0.5, midPoint + uBlend * 0.5, intensity);
  vec3 auroraColor = intensity * rampColor;
  fragColor = vec4(auroraColor * auroraAlpha, auroraAlpha);
}
`;

interface AuroraProps {
  colorStops?: [string, string, string];
  amplitude?: number;
  blend?: number;
  speed?: number;
  className?: string;
}

/**
 * React Bits WebGL Aurora shader background (powered by OGL)
 * Respects prefers-reduced-motion and falls back gracefully if WebGL2 is unavailable.
 */
export const Aurora: React.FC<AuroraProps> = ({
  colorStops = ['#1d4ed8', '#06b6d4', '#4f46e5'],
  amplitude = 1.05,
  blend = 0.55,
  speed = 0.55,
  className = '',
}) => {
  const ctnRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const ctn = ctnRef.current;
    if (!ctn) return;

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    let renderer: Renderer | null = null;
    let rafId = 0;

    try {
      renderer = new Renderer({ alpha: true, premultipliedAlpha: true, antialias: true });
      const gl = renderer.gl;
      gl.clearColor(0, 0, 0, 0);
      gl.enable(gl.BLEND);
      gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
      gl.canvas.style.width = '100%';
      gl.canvas.style.height = '100%';
      gl.canvas.style.display = 'block';

      const colorStopsArray = colorStops.map((hex) => {
        const c = new Color(hex);
        return [c.r, c.g, c.b];
      });

      const geometry = new Triangle(gl);
      if (geometry.attributes.uv) delete geometry.attributes.uv;

      const program = new Program(gl, {
        vertex: VERT,
        fragment: FRAG,
        uniforms: {
          uTime: { value: 1.5 },
          uAmplitude: { value: amplitude },
          uColorStops: { value: colorStopsArray },
          uResolution: { value: [ctn.offsetWidth || 1280, ctn.offsetHeight || 560] },
          uBlend: { value: blend },
        },
      });

      const mesh = new Mesh(gl, { geometry, program });
      ctn.appendChild(gl.canvas);

      const resize = () => {
        if (!ctn || !renderer) return;
        const w = ctn.offsetWidth || 1280;
        const h = ctn.offsetHeight || 560;
        renderer.setSize(w, h);
        program.uniforms.uResolution.value = [w, h];
        if (reducedMotion) renderer.render({ scene: mesh });
      };

      window.addEventListener('resize', resize);
      resize();

      if (reducedMotion) {
        renderer.render({ scene: mesh });
      } else {
        const update = (t: number) => {
          rafId = requestAnimationFrame(update);
          program.uniforms.uTime.value = t * 0.001 * speed;
          renderer?.render({ scene: mesh });
        };
        rafId = requestAnimationFrame(update);
      }

      return () => {
        cancelAnimationFrame(rafId);
        window.removeEventListener('resize', resize);
        if (gl.canvas.parentNode === ctn) ctn.removeChild(gl.canvas);
        gl.getExtension('WEBGL_lose_context')?.loseContext();
      };
    } catch {
      // Fallback CSS gradient remains visible
      return undefined;
    }
  }, [amplitude, blend, speed, colorStops[0], colorStops[1], colorStops[2]]);

  return (
    <div
      ref={ctnRef}
      aria-hidden="true"
      className={`pointer-events-none select-none overflow-hidden ${className}`}
      style={{
        background:
          'radial-gradient(ellipse 80% 55% at 50% -10%, rgba(37, 99, 235, 0.28), transparent 70%), radial-gradient(ellipse 55% 45% at 85% 5%, rgba(6, 182, 212, 0.16), transparent 65%)',
      }}
    />
  );
};
