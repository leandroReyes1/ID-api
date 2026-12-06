import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { s, validate } from '../../src/lib/validate.js';
import { AppError } from '../../src/lib/errors.js';

const fails = (schema, input) => {
  try {
    validate(schema, input);
  } catch (error) {
    assert.ok(error instanceof AppError);
    assert.equal(error.status, 400);
    assert.equal(error.code, 'VALIDATION_ERROR');
    return error;
  }
  assert.fail('debía lanzar VALIDATION_ERROR');
};

describe('validate()', () => {
  test('acepta datos válidos y descarta campos no definidos', () => {
    const data = validate({ name: s.string({ min: 1 }) }, { name: 'ok', admin: true, extra: 'x' });
    assert.deepEqual(data, { name: 'ok' });
  });

  test('reporta TODOS los errores a la vez', () => {
    const error = fails({ a: s.string({ min: 1 }), b: s.number() }, {});
    assert.equal(error.details.length, 2);
    assert.deepEqual(error.details.map((d) => d.field).sort(), ['a', 'b']);
  });

  test('string: trim, mínimo, máximo y patrón', () => {
    assert.equal(validate({ v: s.string({ trim: true }) }, { v: '  hola  ' }).v, 'hola');
    fails({ v: s.string({ min: 3 }) }, { v: 'ab' });
    fails({ v: s.string({ max: 3 }) }, { v: 'abcd' });
    fails({ v: s.string({ pattern: /^[a-z]+$/ }) }, { v: 'ABC' });
    fails({ v: s.string() }, { v: 123 });
  });

  test('string vacío no cuenta como presente salvo que sea opcional', () => {
    fails({ v: s.string({ min: 1 }) }, { v: '' });
    assert.deepEqual(validate({ v: s.string({ optional: true }) }, { v: '' }), {});
  });

  test('emptyAsNull convierte "" en null (para poder vaciar un campo)', () => {
    const schema = { v: s.string({ optional: true, nullable: true, emptyAsNull: true }) };
    assert.deepEqual(validate(schema, { v: '' }), { v: null });
    assert.deepEqual(validate(schema, {}), {});
  });

  test('email: normaliza a minúsculas y rechaza formatos inválidos', () => {
    assert.equal(validate({ e: s.email() }, { e: '  Ana@Correo.COM ' }).e, 'ana@correo.com');
    fails({ e: s.email() }, { e: 'no-es-correo' });
    fails({ e: s.email() }, { e: 'a@b' });
  });

  test('number: acepta números en texto, valida entero y rangos', () => {
    assert.equal(validate({ n: s.number({ int: true }) }, { n: '24' }).n, 24);
    fails({ n: s.number({ int: true }) }, { n: 1.5 });
    fails({ n: s.number({ min: 1 }) }, { n: 0 });
    fails({ n: s.number({ max: 10 }) }, { n: 11 });
    fails({ n: s.number() }, { n: 'abc' });
  });

  test('boolean y enum', () => {
    assert.equal(validate({ b: s.boolean() }, { b: false }).b, false);
    fails({ b: s.boolean() }, { b: 'true' });
    assert.equal(validate({ e: s.enum({ values: ['a', 'b'] }) }, { e: 'a' }).e, 'a');
    fails({ e: s.enum({ values: ['a', 'b'] }) }, { e: 'c' });
  });

  test('array: valida cada elemento y el máximo', () => {
    const schema = { l: s.array({ of: s.string({ min: 1 }), max: 2 }) };
    assert.deepEqual(validate(schema, { l: ['a', 'b'] }).l, ['a', 'b']);
    fails(schema, { l: ['a', ''] });
    fails(schema, { l: ['a', 'b', 'c'] });
    fails(schema, { l: 'no-lista' });
  });

  test('object: valida la forma anidada', () => {
    const schema = { o: s.object({ shape: { url: s.string({ min: 1 }) } }) };
    assert.deepEqual(validate(schema, { o: { url: 'x', basura: 1 } }).o, { url: 'x' });
    fails(schema, { o: {} });
    fails(schema, { o: 'texto' });
  });

  test('un cuerpo ausente o inválido produce errores, no excepciones raras', () => {
    fails({ a: s.string({ min: 1 }) }, undefined);
    fails({ a: s.string({ min: 1 }) }, null);
    fails({ a: s.string({ min: 1 }) }, 'texto');
  });
});
