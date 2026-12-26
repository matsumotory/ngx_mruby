// WebGL 2 in the few forms that the machine needs: programs whose uniforms
// are set by name, triangles, textures, and surfaces to draw into.
import { VERTEX } from './mesh.js';

export function context(canvas) {
  const gl = canvas.getContext('webgl2', { antialias: true, alpha: false, powerPreference: 'high-performance' });
  if (!gl) throw new Error('this browser has no WebGL 2');
  return gl;
}

// ---- Programs, in two steps: `compile` only starts the work, so that the
// browser prepares several shaders side by side, and `link` waits for it. ----

const HEAD = /* glsl */`#version 300 es
precision highp float;
precision highp int;
`;

export function compile(gl, vertex, fragment) {
  const program = gl.createProgram();
  const shaders = [[gl.VERTEX_SHADER, vertex], [gl.FRAGMENT_SHADER, fragment]].map(([type, text]) => {
    const shader = gl.createShader(type);
    gl.shaderSource(shader, HEAD + text);
    gl.compileShader(shader);
    gl.attachShader(program, shader);
    return shader;
  });
  gl.linkProgram(program);
  return { program, shaders };
}

/** Resolves when the programs are prepared, without stopping the page. */
export async function prepared(gl, programs) {
  const parallel = gl.getExtension('KHR_parallel_shader_compile');
  const isDone = ({ program }) => gl.getProgramParameter(program, parallel.COMPLETION_STATUS_KHR);
  while (parallel && !programs.every(isDone)) await new Promise((resolve) => setTimeout(resolve, 16));
}

/**
 * The finished program. use({ name: value }) selects it and sets uniforms: a
 * number, a list of numbers, or a texture for a sampler. A value stays until
 * the next one, but the textures of all programs share the same places, so
 * each use names all textures of its program.
 */
export function link(gl, { program, shaders }) {
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
    throw new Error([...shaders.map((s) => gl.getShaderInfoLog(s)), gl.getProgramInfoLog(program)].join('\n'));
  }
  shaders.forEach((shader) => gl.deleteShader(shader));
  const set = {};
  let units = 0;
  gl.useProgram(program);
  for (let i = 0; i < gl.getProgramParameter(program, gl.ACTIVE_UNIFORMS); i++) {
    const { name, type } = gl.getActiveUniform(program, i), at = gl.getUniformLocation(program, name);
    if (type === gl.SAMPLER_2D) {
      const unit = units++;
      gl.uniform1i(at, unit);
      set[name] = (texture) => {
        gl.activeTexture(gl.TEXTURE0 + unit);
        gl.bindTexture(gl.TEXTURE_2D, texture);
      };
    } else {
      set[name.replace('[0]', '')] = {
        [gl.INT]: (v) => gl.uniform1i(at, v),
        [gl.FLOAT]: (v) => gl.uniform1f(at, v),
        [gl.FLOAT_VEC2]: (v) => gl.uniform2fv(at, v),
        [gl.FLOAT_VEC3]: (v) => gl.uniform3fv(at, v),
        [gl.FLOAT_VEC4]: (v) => gl.uniform4fv(at, v),
        [gl.FLOAT_MAT4]: (v) => gl.uniformMatrix4fv(at, false, v),
      }[type];
    }
  }
  return {
    use(values) {
      gl.useProgram(program);
      // A uniform that the shader does not use has no setter.
      for (const name in values) set[name]?.(values[name]);
    },
  };
}

// ---- Vertices ----

/** The triangles of a Mesh. Its attributes are those of mesh.js, VERTEX. */
export function meshArray(gl, { vertices, indices }) {
  const array = gl.createVertexArray(), stride = 4 * VERTEX;
  let offset = 0;
  gl.bindVertexArray(array);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, vertices, gl.STATIC_DRAW);
  gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, indices, gl.STATIC_DRAW);
  [3, 3, 2, 4].forEach((size, location) => {
    gl.enableVertexAttribArray(location);
    gl.vertexAttribPointer(location, size, gl.FLOAT, false, stride, offset);
    offset += 4 * size;
  });
  gl.bindVertexArray(null);
  return { bind: () => gl.bindVertexArray(array), length: indices.length };
}

/**
 * The numbers 0 to 3 at the location 0, for a shader that places its corners
 * by their number alone. gl_VertexID would do without an array, but where
 * WebGL runs on desktop OpenGL, a draw without one at the location 0 is slow,
 * and Firefox warns of it.
 */
export function cornerArray(gl) {
  const array = gl.createVertexArray();
  gl.bindVertexArray(array);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([0, 1, 2, 3]), gl.STATIC_DRAW);
  gl.enableVertexAttribArray(0);
  gl.vertexAttribPointer(0, 1, gl.FLOAT, false, 0, 0);
  gl.bindVertexArray(null);
  return { bind: () => gl.bindVertexArray(array) };
}

// ---- Textures and surfaces ----

function bound(gl, filters) {
  const texture = gl.createTexture();
  gl.bindTexture(gl.TEXTURE_2D, texture);
  for (const [name, value] of [
    [gl.TEXTURE_MIN_FILTER, filters[0]], [gl.TEXTURE_MAG_FILTER, filters[1]],
    [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE],
  ]) gl.texParameteri(gl.TEXTURE_2D, name, value);
  return texture;
}

/** An empty texture. `soft` mixes neighbors; `levels` keeps smaller copies, for `shrink`. */
export function emptyTexture(gl, format, width, height, { soft = false, levels = false } = {}) {
  const mag = soft ? gl.LINEAR : gl.NEAREST;
  const texture = bound(gl, [levels ? gl.LINEAR_MIPMAP_LINEAR : mag, mag]);
  const count = levels ? Math.floor(Math.log2(Math.max(width, height))) + 1 : 1;
  gl.texStorage2D(gl.TEXTURE_2D, count, format, width, height);
  return texture;
}

/** Makes the smaller copies of a texture again. */
export function shrink(gl, texture) {
  gl.activeTexture(gl.TEXTURE0);
  gl.bindTexture(gl.TEXTURE_2D, texture);
  gl.generateMipmap(gl.TEXTURE_2D);
}

/** The texture of a canvas, readable also where it lies aslant */
export function pictureTexture(gl, canvas, format) {
  const texture = bound(gl, [gl.LINEAR_MIPMAP_LINEAR, gl.LINEAR]);
  gl.texImage2D(gl.TEXTURE_2D, 0, format, gl.RGBA, gl.UNSIGNED_BYTE, canvas);
  gl.generateMipmap(gl.TEXTURE_2D);
  const filter = gl.getExtension('EXT_texture_filter_anisotropic');
  if (filter) gl.texParameterf(gl.TEXTURE_2D, filter.TEXTURE_MAX_ANISOTROPY_EXT, 8);
  return texture;
}

/**
 * A surface to draw into, with the textures that take its colors and either
 * a texture that takes its depths or, by format, a depth buffer of its own
 */
export function surface(gl, width, height, { colors = [], depthTexture, depthFormat }) {
  const framebuffer = gl.createFramebuffer(), targets = colors.map((_, i) => gl.COLOR_ATTACHMENT0 + i);
  const depths = depthFormat && gl.createRenderbuffer();
  gl.bindFramebuffer(gl.FRAMEBUFFER, framebuffer);
  colors.forEach((texture, i) =>
    gl.framebufferTexture2D(gl.FRAMEBUFFER, targets[i], gl.TEXTURE_2D, texture, 0));
  gl.drawBuffers(targets.length ? targets : [gl.NONE]);
  if (depthTexture) {
    gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.TEXTURE_2D, depthTexture, 0);
  }
  if (depths) {
    gl.bindRenderbuffer(gl.RENDERBUFFER, depths);
    gl.renderbufferStorage(gl.RENDERBUFFER, depthFormat, width, height);
    gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.RENDERBUFFER, depths);
  }
  gl.bindFramebuffer(gl.FRAMEBUFFER, null);
  return {
    bind() {
      gl.bindFramebuffer(gl.FRAMEBUFFER, framebuffer);
      gl.viewport(0, 0, width, height);
    },
    /** Gives the memory back, but for the textures. */
    dispose() {
      gl.deleteFramebuffer(framebuffer);
      if (depths) gl.deleteRenderbuffer(depths);
    },
  };
}
