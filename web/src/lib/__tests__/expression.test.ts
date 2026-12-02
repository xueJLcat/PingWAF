import { describe, expect, it } from 'vitest'

import {
  REQUEST_FIELDS,
  RESPONSE_FIELDS,
  buildExpression,
  parseExpression,
} from '../expression'

describe('expression field sets', () => {
  it('leaves mixed and grouped expressions in the raw editor', () => {
    const a = 'http.host eq "alpha.test"'
    const b = 'http.request.method eq "GET"'
    const c = 'http.host eq "beta.test"'
    for (const expression of [a + ' and ' + b + ' or ' + c, a + ' or ' + b + ' and ' + c,
      '(' + a + ' or ' + b + ') and ' + c]) expect(parseExpression(expression)).toBeNull()
    const flat = 'http.host eq "alpha and beta" or http.request.method eq "GET"'
    const parsed = parseExpression(flat)!
    expect(parsed.conditions).toHaveLength(2)
    expect(buildExpression(parsed.conditions, parsed.combinator)).toBe(flat)
  })
  it('splits fields by direction', () => {
    expect(REQUEST_FIELDS.map((f) => f.value)).toContain('http.request.uri.path')
    expect(REQUEST_FIELDS.map((f) => f.value)).not.toContain('http.response.status')
    expect(RESPONSE_FIELDS.map((f) => f.value)).toEqual(['http.response.status'])
  })

  it('builds a response-status condition', () => {
    expect(buildExpression([{ field: 'http.response.status', operator: 'eq', value: '404' }], 'and')).toBe(
      'http.response.status eq "404"',
    )
  })

  it('indexes a header field and round-trips it', () => {
    const built = buildExpression(
      [
        {
          field: 'http.request.headers',
          headerName: 'x-api-key',
          operator: 'contains',
          value: 'secret',
        },
      ],
      'and',
    )
    expect(built).toBe('http.request.headers["x-api-key"] contains "secret"')
    expect(parseExpression(built)?.conditions[0]).toEqual({
      field: 'http.request.headers',
      headerName: 'x-api-key',
      operator: 'contains',
      value: 'secret',
    })
  })

  it('drops a header condition without a header name instead of emitting a dead expression', () => {
    expect(
      buildExpression(
        [
          {
            field: 'http.request.headers',
            operator: 'contains',
            value: 'secret',
          },
        ],
        'and',
      ),
    ).toBe('')
  })
})

describe('parseExpression with a nullish stored value', () => {
  // Regression: the control plane returned `condition_expr: null` for a rule
  // with no condition, and the editor calls this during render.
  it('returns null instead of throwing for null/undefined', () => {
    expect(parseExpression(null)).toBeNull()
    expect(parseExpression(undefined)).toBeNull()
    expect(parseExpression('')).toBeNull()
    expect(parseExpression('   ')).toBeNull()
  })
})
