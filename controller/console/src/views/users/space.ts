// Go strings.TrimSpace delegates to unicode.IsSpace (Unicode White_Space).
// U+0085 is included; U+FEFF and U+180E are not whitespace in Go.
const space = /[\t-\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/
export function trimGoSpace(value: string) {
  let start = 0, end = value.length
  while (start < end && space.test(value[start]!)) start++
  while (end > start && space.test(value[end - 1]!)) end--
  return value.slice(start, end)
}
