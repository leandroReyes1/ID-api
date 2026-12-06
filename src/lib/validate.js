// Validador de esquemas mínimo y sin dependencias.
//
//   const loginSchema = {
//     identifier: s.string({ min: 1, max: 254, trim: true }),
//     password:   s.string({ min: 1, max: 200 }),
//     remember:   s.boolean({ optional: true }),
//   };
//   const data = validate(loginSchema, req.body);   // lanza AppError 400 VALIDATION_ERROR
//
// - Solo conserva los campos definidos en el esquema (descarta el resto).
// - Reporta TODOS los errores a la vez: details = [{ field, message }].

import { AppError } from './errors.js';

const make = (type, check) => (opts = {}) => ({ type, optional: Boolean(opts.optional), nullable: Boolean(opts.nullable), opts, check });

export const s = {
  string: make('string', (v, o) => {
    if (typeof v !== 'string') return 'debe ser texto';
    const value = o.trim ? v.trim() : v;
    if (o.min !== undefined && value.length < o.min) return o.min === 1 ? 'es obligatorio' : `debe tener al menos ${o.min} caracteres`;
    if (o.max !== undefined && value.length > o.max) return `debe tener como máximo ${o.max} caracteres`;
    if (o.pattern && !o.pattern.test(value)) return o.patternMessage || 'tiene un formato inválido';
    return { value };
  }),
  email: make('email', (v) => {
    if (typeof v !== 'string') return 'debe ser texto';
    const value = v.trim().toLowerCase();
    if (value.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) return 'no es un correo válido';
    return { value };
  }),
  number: make('number', (v, o) => {
    const n = typeof v === 'string' && v.trim() !== '' ? Number(v) : v;
    if (typeof n !== 'number' || !Number.isFinite(n)) return 'debe ser un número';
    if (o.int && !Number.isInteger(n)) return 'debe ser un número entero';
    if (o.min !== undefined && n < o.min) return `debe ser mayor o igual a ${o.min}`;
    if (o.max !== undefined && n > o.max) return `debe ser menor o igual a ${o.max}`;
    return { value: n };
  }),
  boolean: make('boolean', (v) => {
    if (typeof v !== 'boolean') return 'debe ser verdadero o falso';
    return { value: v };
  }),
  enum: make('enum', (v, o) => (o.values.includes(v) ? { value: v } : `debe ser uno de: ${o.values.join(', ')}`)),
  array: make('array', (v, o) => {
    if (!Array.isArray(v)) return 'debe ser una lista';
    if (o.max !== undefined && v.length > o.max) return `admite como máximo ${o.max} elementos`;
    const out = [];
    for (let i = 0; i < v.length; i += 1) {
      const item = o.of ? validateField(o.of, v[i]) : { value: v[i] };
      if (item.error) return `elemento ${i + 1}: ${item.error}`;
      out.push(item.value);
    }
    return { value: out };
  }),
  object: make('object', (v, o) => {
    if (typeof v !== 'object' || v === null || Array.isArray(v)) return 'debe ser un objeto';
    if (!o.shape) return { value: v };
    const result = runSchema(o.shape, v);
    if (result.errors.length) return result.errors.map((e) => `${e.field}: ${e.message}`).join('; ');
    return { value: result.data };
  }),
};

function validateField(def, value) {
  // "" → null en campos que se pueden vaciar (ej. quitar el cliente o la URL de reset)
  if (value === '' && def.opts.emptyAsNull) return { value: null };
  if (value === undefined || value === null || value === '') {
    if (value === null && def.nullable) return { value: null };
    if (def.optional) return { skip: true };
    return { error: 'es obligatorio' };
  }
  const res = def.check(value, def.opts);
  if (typeof res === 'string') return { error: res };
  return { value: res.value };
}

function runSchema(schema, input) {
  const data = {};
  const errors = [];
  const source = input && typeof input === 'object' ? input : {};
  for (const [field, def] of Object.entries(schema)) {
    const res = validateField(def, source[field]);
    if (res.error) errors.push({ field, message: res.error });
    else if (!res.skip) data[field] = res.value;
  }
  return { data, errors };
}

export function validate(schema, input) {
  const { data, errors } = runSchema(schema, input);
  if (errors.length) {
    throw new AppError(400, 'VALIDATION_ERROR', `Datos inválidos: ${errors.map((e) => `${e.field} ${e.message}`).join('; ')}`, errors);
  }
  return data;
}

// Middleware: valida req.body y lo reemplaza por la versión limpia
export const validateBody = (schema) => (req, res, next) => {
  req.body = validate(schema, req.body);
  next();
};
