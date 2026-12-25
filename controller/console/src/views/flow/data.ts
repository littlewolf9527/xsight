import { request } from '../../api/client'

export interface Listener {
  id: number
  node_id: string
  listen_address: string
  protocol_mode: string
  description: string
  enabled: boolean
}
export interface Source {
  id: number
  listener_id: number
  name: string
  device_ip: string
  sender_ip: string
  verify_sender: boolean
  sample_mode: string
  sample_rate: number
  description: string
  enabled: boolean
}
export interface FlowNode { id: string; mode: string; online: boolean }
export interface FlowStatus {
  online: boolean
  uptime_seconds?: number
  flow_metrics?: { decode_errors: number; unknown_exporter: number; template_misses: number }
  listener_statuses?: { listen_addr: string; records_decoded: number }[]
  source_statuses?: { listen_addr?: string; device_ip: string; active: boolean; sender_mismatch?: number
    last_mismatch_ip?: string }[]
}
export interface Detail { listener: Listener; sources: Source[] }
export type ListenerForm = Omit<Listener, 'id'> & { toggle?: boolean }
export type SourceForm = Omit<Source, 'id' | 'listener_id'> & { toggle?: boolean }
export const withoutPrefix = (ip: string) => ip.replace(/\/\d+$/, '')
export const rawError = (error: unknown) => error instanceof Error ? error.message : String(error)
export function listenerForm(node: string, row?: Listener): ListenerForm {
  return { node_id: node, listen_address: row?.listen_address ?? '', protocol_mode: row?.protocol_mode ?? 'auto',
    description: row?.description ?? '', enabled: row?.enabled ?? true }
}
export function sourceForm(row?: Source): SourceForm {
  return { name: row?.name ?? '', device_ip: withoutPrefix(row?.device_ip ?? ''),
    sender_ip: withoutPrefix(row?.sender_ip ?? ''), verify_sender: row?.verify_sender ?? true,
    sample_mode: row?.sample_mode ?? 'auto', sample_rate: row?.sample_rate || 1000,
    description: row?.description ?? '', enabled: row?.enabled ?? true }
}
export function listenerBody(form: ListenerForm, row?: Listener) {
  const fields = { listen_address: form.toggle ? row!.listen_address : form.listen_address.trim(),
    protocol_mode: form.toggle ? row!.protocol_mode : form.protocol_mode,
    description: form.toggle ? row!.description : form.description }
  return row ? { ...fields, enabled: form.enabled } : { node_id: form.node_id, ...fields }
}
export function sourceBody(form: SourceForm, listenerId: number, row?: Source) {
  const fields = { name: form.toggle ? row!.name : form.name.trim(),
    device_ip: form.toggle ? withoutPrefix(row!.device_ip) : form.device_ip.trim(),
    // The API keeps omitted sender settings, so a toggle cannot undo another admin's change.
    ...(form.toggle ? {} : { verify_sender: form.verify_sender,
      // The input is hidden while verification is off; do not submit its draft.
      sender_ip: form.verify_sender ? form.sender_ip.trim() : withoutPrefix(row?.sender_ip ?? '') }),
    sample_mode: form.toggle ? row!.sample_mode : form.sample_mode,
    sample_rate: form.toggle ? row!.sample_rate : form.sample_rate,
    description: form.toggle ? row!.description : form.description }
  return row ? { ...fields, enabled: form.enabled } : { listener_id: listenerId, ...fields }
}
export function listenerValidation(form: ListenerForm) {
  return form.listen_address.trim() ? '' : 'flow.needAddress'
}
export function sourceValidation(form: SourceForm) {
  if (!form.name.trim()) return 'flow.needName'
  return form.device_ip.trim() ? '' : 'flow.needIP'
}
export function listenerRecords(row: Listener, status?: FlowStatus) {
  return status?.listener_statuses?.find(s => s.listen_addr === row.listen_address)?.records_decoded
}
export function runtimeIP(raw: string) {
  const ip = withoutPrefix(raw)
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip)
  if (mapped) return mapped[1]!
  const compatible = /^::(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip)
  if (!compatible) return ip
  const h = Number(compatible[1]) * 256 + Number(compatible[2])
  const l = Number(compatible[3]) * 256 + Number(compatible[4])
  if (!h) return l ? '::' + l.toString(16) : '::'
  return '::' + h.toString(16) + ':' + l.toString(16)
}
// One device may export to several listeners. Nodes that predate listen_addr are matched only when unambiguous.
const byDevice = new WeakMap<object, Map<string, NonNullable<FlowStatus['source_statuses']>>>()
function sourceStatus(row: Source, listener: Listener, status?: FlowStatus) {
  const all = status?.source_statuses
  if (!all) return
  let index = byDevice.get(all)
  if (!index) {
    index = new Map()
    for (const s of all) index.set(s.device_ip, [...index.get(s.device_ip) ?? [], s])
    byDevice.set(all, index)
  }
  const same = index.get(runtimeIP(row.device_ip)) ?? []
  return same.find(s => s.listen_addr === listener.listen_address)
    ?? (same.length === 1 && !same[0]!.listen_addr && listener.enabled && row.enabled ? same[0] : undefined)
}
export const sourceActive = (row: Source, listener: Listener, status?: FlowStatus) =>
  sourceStatus(row, listener, status)?.active
// Only sFlow carries an agent address of its own; NetFlow / IPFIX are always matched by UDP source.
export const usesSender = (listener: Listener) => !['netflow', 'ipfix'].includes(listener.protocol_mode)
// The address to offer: the last rejected sender, unless the saved settings already accept it.
export function rejectedSender(row: Source, listener: Listener, status?: FlowStatus) {
  const found = sourceStatus(row, listener, status)
  if (!row.enabled || !row.verify_sender || !found?.sender_mismatch || !found.last_mismatch_ip) return ''
  return found.last_mismatch_ip === runtimeIP(row.sender_ip || row.device_ip) ? '' : found.last_mismatch_ip
}
export function records(value: number | undefined) {
  if (value === undefined) return '—'
  if (value >= 1e6) return (value / 1e6).toFixed(1) + 'M'
  if (value >= 1e3) return (value / 1e3).toFixed(1) + 'K'
  return String(value)
}
export function connectionTime(seconds: number) {
  const minutes = Math.floor(seconds / 60)
  const days = Math.floor(minutes / 1440), hours = Math.floor(minutes % 1440 / 60)
  if (days) return `${days}d ${hours}h ${minutes % 60}m`
  if (hours) return `${hours}h ${minutes % 60}m`
  return minutes ? `${minutes}m` : `${seconds}s`
}
export function saveListener(form: ListenerForm, row?: Listener) {
  return request(row ? `/api/flow-listeners/${row.id}` : '/api/flow-listeners', {
    method: row ? 'PUT' : 'POST', body: JSON.stringify(listenerBody(form, row)),
  })
}
export function saveSource(form: SourceForm, listenerId: number, row?: Source) {
  return request(row ? `/api/flow-sources/${row.id}` : '/api/flow-sources', {
    method: row ? 'PUT' : 'POST', body: JSON.stringify(sourceBody(form, listenerId, row)),
  })
}
export const deleteListener = (id: number) => request(`/api/flow-listeners/${id}`, { method: 'DELETE' })
export const deleteSource = (id: number) => request(`/api/flow-sources/${id}`, { method: 'DELETE' })
