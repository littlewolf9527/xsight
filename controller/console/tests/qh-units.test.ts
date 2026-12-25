import { expect, it } from 'vitest'
import { connectionTime, listenerBody, listenerForm, listenerRecords, listenerValidation, records,
  rejectedSender, runtimeIP, sourceActive, sourceBody, sourceForm, sourceValidation, usesSender } from '../src/views/flow/data'
import type { FlowStatus, Listener, Source } from '../src/views/flow/data'
const listener: Listener = { id: 7, node_id: 'flow-b', listen_address: ':2055', protocol_mode: 'ipfix',
  description: ' d ', enabled: false }
const source: Source = { id: 9, listener_id: 7, name: 'router', device_ip: '192.0.2.1/32', sample_mode: 'auto',
  sample_rate: 0, description: ' x ', enabled: false, sender_ip: '198.51.100.9', verify_sender: true }
it('G-units listener new excludes enabled; edit four keys excludes node_id W1 W2', () => {
  const form = { ...listenerForm('flow-b', listener), listen_address: ' :6343 ' }
  expect(listenerBody(form)).toEqual({ node_id: 'flow-b', listen_address: ':6343',
    protocol_mode: 'ipfix', description: ' d ' })
  expect(listenerBody(form, listener)).toEqual({ listen_address: ':6343', protocol_mode: 'ipfix',
    description: ' d ', enabled: false })
})
it('G-units source new/edit eight keys, trim only form, non-force rate W3 W5', () => {
  const form = { ...sourceForm(source), name: ' router ', device_ip: ' 192.0.2.1 ', sample_rate: 0 }
  expect(sourceBody(form, 7)).toEqual({ listener_id: 7, name: 'router', device_ip: '192.0.2.1',
    sender_ip: '198.51.100.9', verify_sender: true,
    sample_mode: 'auto', sample_rate: 0, description: ' x ' })
  expect(sourceBody(form, 7, source)).toEqual({ name: 'router', device_ip: '192.0.2.1',
    sender_ip: '198.51.100.9', verify_sender: true,
    sample_mode: 'auto', sample_rate: 0, description: ' x ', enabled: false })
  expect(sourceBody({ ...form, sample_mode: 'none', sample_rate: 27 }, 7, source).sample_rate).toBe(27)
})
it('G-units refill strips both prefixes and restores rate zero to 1000 W3 W6', () => {
  expect(sourceForm(source)).toEqual({ name: 'router', device_ip: '192.0.2.1', sample_mode: 'auto',
    sender_ip: '198.51.100.9', verify_sender: true, sample_rate: 1000, description: ' x ', enabled: false })
  expect(sourceForm({ ...source, device_ip: '2001:db8::1/128' }).device_ip).toBe('2001:db8::1')
  expect(sourceForm()).toEqual({ name: '', device_ip: '', sample_mode: 'auto', sample_rate: 1000,
    sender_ip: '', verify_sender: true,
    description: '', enabled: true })
  expect(listenerForm('new')).toEqual({ node_id: 'new', listen_address: '', protocol_mode: 'auto',
    description: '', enabled: true })
})
it('G-units new CIDR is preserved for backend 400', () => {
  expect(sourceBody({ ...sourceForm(), name: 'router', device_ip: ' 192.0.2.1/32 ' }, 7).device_ip)
    .toBe('192.0.2.1/32')
})
it('G-units toggle retains listener original text and complete four keys W4 W30', () => {
  const row = { ...listener, listen_address: ' :2055' }
  expect(listenerBody({ ...listenerForm('ignored'), toggle: true, enabled: true }, row))
    .toEqual({ listen_address: ' :2055', protocol_mode: 'ipfix', description: ' d ', enabled: true })
})
it.each([' ', ' router '])('G-units toggle source original text %j, zero and leaves sender settings out W4 W28 W30', name => {
  const row = { ...source, name }
  expect(sourceBody({ ...sourceForm(), toggle: true, enabled: true }, 999, row))
    .toEqual({ name, device_ip: '192.0.2.1', sample_mode: 'auto', sample_rate: 0,
      description: ' x ', enabled: true })
  expect(sourceBody({ ...sourceForm(), toggle: true }, 7, { ...row, device_ip: '2001:db8::1/128' }).device_ip)
    .toBe('2001:db8::1')
})
it('G-units required validation order; no approximate address validation', () => {
  expect(listenerValidation({ ...listenerForm('b'), listen_address: ' ' })).toBe('flow.needAddress')
  expect(listenerValidation({ ...listenerForm('b'), listen_address: '16343' })).toBe('')
  expect(sourceValidation(sourceForm())).toBe('flow.needName')
  expect(sourceValidation({ ...sourceForm(), name: 'router', device_ip: ' ' })).toBe('flow.needIP')
  expect(sourceValidation({ ...sourceForm(), name: 'router', device_ip: 'invalid' })).toBe('')
})
it.each([
  ['192.0.2.1/32', '192.0.2.1'], ['2001:db8::1/128', '2001:db8::1'],
  ['::ffff:192.0.2.1/128', '192.0.2.1'], ['::FFFF:192.0.2.1', '192.0.2.1'],
  ['::192.0.2.1/128', '::c000:201'], ['2001:db8::c000:201/128', '2001:db8::c000:201'],
  ['::0.0.0.2/128', '::2'], ['::1.0.0.0/128', '::100:0'], ['::0.0.0.0/128', '::'],
])('G-units runtime source %s -> %s W7 W26 W31', (ip, reported) => {
  expect(runtimeIP(ip)).toBe(reported)
  expect(sourceActive({ ...source, enabled: true, device_ip: ip }, { ...listener, enabled: true }, { online: true,
    source_statuses: [{ device_ip: reported, active: true }] })).toBe(true)
})
it('G-units runtime exact address matching and unknown/false distinction W7', () => {
  const status: FlowStatus = { online: true, listener_statuses: [
    { listen_addr: '0.0.0.0:2055', records_decoded: 55 }, { listen_addr: ':2055', records_decoded: 99 },
  ], source_statuses: [{ device_ip: '192.0.2.10', active: true }, { device_ip: '192.0.2.1', active: false }] }
  expect(listenerRecords(listener, status)).toBe(99)
  expect(listenerRecords({ ...listener, listen_address: ':205' }, status)).toBeUndefined()
  expect(listenerRecords(listener, { online: false,
    listener_statuses: [{ listen_addr: '0.0.0.0:2055', records_decoded: 55 }] })).toBeUndefined()
  const live = { ...source, enabled: true }, open = { ...listener, enabled: true }
  expect(sourceActive(live, open, status)).toBe(false)
  // Without a listener address the entry cannot belong to a disabled listener or source.
  expect(sourceActive(source, open, status)).toBeUndefined()
  expect(sourceActive(live, listener, status)).toBeUndefined()
  expect(sourceActive(live, open, { online: true,
    source_statuses: [{ device_ip: '192.0.2.10', active: true }] })).toBeUndefined()
})
it.each([[undefined, '—'], [999, '999'], [1000, '1.0K'], [18432117, '18.4M']] as const)(
  'G-units record abbreviation %s -> %s', (input, expected) => expect(records(input)).toBe(expected))
it.each([[59, '59s'], [61, '1m'], [10800, '3h 0m'], [274320, '3d 4h 12m']] as const)(
  'G-units connection duration %s -> %s', (input, expected) => expect(connectionTime(input)).toBe(expected))

const sflow: Listener = { ...listener, protocol_mode: 'sflow', enabled: true }
const strict: Source = { ...source, enabled: true, sender_ip: '', verify_sender: true }
const dropped = (listen_addr: string | undefined, last_mismatch_ip: string) =>
  ({ listen_addr, device_ip: '192.0.2.1', active: false, sender_mismatch: 3, last_mismatch_ip })
it('G-units sender check defaults on for new sources and keeps an existing choice', () => {
  expect(sourceForm().verify_sender).toBe(true)
  expect(sourceForm({ ...source, verify_sender: false }).verify_sender).toBe(false)
  expect(sourceBody({ ...sourceForm({ ...source, verify_sender: false, sender_ip: '' }), name: 'n' }, 7, source))
    .toMatchObject({ verify_sender: false, sender_ip: '198.51.100.9' })
  expect(sourceBody({ ...sourceForm(), sender_ip: 'x', verify_sender: false }, 7).sender_ip).toBe('')
  expect(sourceBody({ ...sourceForm(), sender_ip: ' 198.51.100.8 ' }, 7).sender_ip).toBe('198.51.100.8')
})
it('G-units rejected sender is matched per listener', () => {
  const other = { ...sflow, id: 8, listen_address: ':16343' }
  const status: FlowStatus = { online: true, source_statuses: [dropped(':16343', '198.51.100.2'),
    dropped(':2055', '198.51.100.3')] }
  expect(rejectedSender(strict, sflow, status)).toBe('198.51.100.3')
  expect(rejectedSender(strict, other, status)).toBe('198.51.100.2')
})
it('G-units status without listener address is used only when unambiguous', () => {
  const one: FlowStatus = { online: true, source_statuses: [dropped(undefined, '198.51.100.2')] }
  expect(rejectedSender(strict, sflow, one)).toBe('198.51.100.2')
  const two = { online: true, source_statuses: [...one.source_statuses!, dropped(undefined, '198.51.100.3')] }
  expect(rejectedSender(strict, sflow, two)).toBe('')
  const elsewhere = { online: true, source_statuses: [dropped(':9', '198.51.100.2')] }
  expect(rejectedSender(strict, sflow, elsewhere)).toBe('')
})
it('G-units rejected sender hides once accepted, unverified or disabled', () => {
  const status: FlowStatus = { online: true, source_statuses: [dropped(':2055', '198.51.100.2')] }
  expect(rejectedSender({ ...strict, sender_ip: '198.51.100.2' }, sflow, status)).toBe('')
  expect(rejectedSender({ ...strict, verify_sender: false }, sflow, status)).toBe('')
  expect(rejectedSender({ ...strict, enabled: false }, sflow, status)).toBe('')
})
it.each([['auto', true], ['sflow', true], ['netflow', false], ['ipfix', false]])(
  'G-units sender settings on %s listeners: %s', (protocol_mode, shown) =>
    expect(usesSender({ ...sflow, protocol_mode })).toBe(shown))
