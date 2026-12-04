'use client'

import { useEffect, useMemo, useRef, useState } from 'react'
import {
  VECTOR_COLORS,
  type MatrixCell,
  type TelemetryEvent,
  type TelemetryPersona,
  type TelemetryVector,
  type VectorId,
} from './types'
import styles from './findings.module.css'

type Props = {
  events: TelemetryEvent[]
  personas: TelemetryPersona[]
  vectors: TelemetryVector[]
  /** Exact port × vector totals. Omit it to count the buildings from `events` instead. */
  matrix?: MatrixCell[]
  days: string[]
  selectedDay: string | null
  selectedEventId: string | null
  selectedActor: string | null
  activeVector: VectorId | 'all'
  activePort: number | null
  onSelectEvent: (ev: TelemetryEvent | null) => void
  onSelectPortVector: (port: number, vector: VectorId) => void
}

type ViewMode = 'city' | 'spatial'
type Vec3 = [number, number, number]

type ProjectedPoint = {
  x: number
  y: number
  depth: number
  scale: number
}

// Right-handed architectural camera presets (yaw around Y, pitch elevation above horizon)
const PRESETS = {
  city: { yaw: -0.52, pitch: 0.56, dist: 15.8 },
  street: { yaw: -0.34, pitch: 0.24, dist: 14.5 },
  top: { yaw: 0.0, pitch: 1.46, dist: 16.2 },
}

function projectPoint(
  p: Vec3,
  yaw: number,
  pitch: number,
  dist: number,
  cx: number,
  cy: number,
  fov: number,
): ProjectedPoint {
  const cyaw = Math.cos(yaw)
  const syaw = Math.sin(yaw)
  const cp = Math.cos(pitch)
  const sp = Math.sin(pitch)

  // Rotate around Y (vertical axis)
  const x1 = p[0] * cyaw + p[2] * syaw
  const z1 = -p[0] * syaw + p[2] * cyaw

  // Elevate camera above +Z looking toward origin (-Z)
  const camY = p[1] * cp - z1 * sp
  const camZ = p[1] * sp + z1 * cp

  // Positive depth is distance in front of camera; +Z (front) and +Y (rooftops) are closer!
  const depth = Math.max(1.5, dist - camZ)
  const scale = fov / depth

  return {
    x: cx + x1 * scale,
    y: cy - camY * scale,
    depth,
    scale,
  }
}

function formatShortDate(isoDay: string): string {
  const d = new Date(isoDay + 'T00:00:00Z')
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' })
}

function vectorHeight(vec: VectorId, bytes: number, status: number): number {
  const tierMap: Record<VectorId, number> = {
    tool_hijack: 3.6,
    mcp_probe: 3.15,
    openwebui_rce: 2.75,
    comfyui_probe: 2.15,
    canary_fingerprint: 1.75,
    llm_inference: 1.25,
    ai_discovery: 0.65,
    cred_harvest: 0.4,
    web_recon: 0.25,
  }
  const base = tierMap[vec] ?? 0.6
  const byteBonus = Math.min(0.65, Math.log10(Math.max(1, bytes)) * 0.14)
  const rejectBonus = status === 413 ? 0.55 : 0
  return base + byteBonus + rejectBonus
}

// Signed 2D cross product to cull back-facing quad polygons
function isFrontFacing(pts: ProjectedPoint[]): boolean {
  if (pts.length < 3) return true
  const ax = pts[1].x - pts[0].x
  const ay = pts[1].y - pts[0].y
  const bx = pts[2].x - pts[1].x
  const by = pts[2].y - pts[1].y
  return ax * by - ay * bx < 0
}

export function ThreatLandscape3D({
  events,
  personas,
  vectors,
  matrix: exactMatrix,
  days,
  selectedDay,
  selectedEventId,
  selectedActor,
  activeVector,
  activePort,
  onSelectEvent,
  onSelectPortVector,
}: Props) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const wrapRef = useRef<HTMLDivElement | null>(null)

  const sampled = !exactMatrix
  const matrix = useMemo(() => {
    if (exactMatrix) return exactMatrix
    const cells = new Map<string, MatrixCell>()
    for (const ev of events) {
      const key = `${ev.port}|${ev.vector}`
      const cell = cells.get(key)
      if (cell) cell.count++
      else cells.set(key, { port: ev.port, vector: ev.vector, count: 1 })
    }
    return [...cells.values()]
  }, [exactMatrix, events])

  const [mode, setMode] = useState<ViewMode>('city')
  const [autoOrbit, setAutoOrbit] = useState(false)
  const [isDark, setIsDark] = useState(false)
  const [hoveredInfo, setHoveredInfo] = useState<{
    x: number
    y: number
    title: string
    subtitle: string
    detail: string
  } | null>(null)

  const camRef = useRef({
    yaw: PRESETS.city.yaw,
    pitch: PRESETS.city.pitch,
    dist: PRESETS.city.dist,
    targetYaw: PRESETS.city.yaw,
    targetPitch: PRESETS.city.pitch,
    targetDist: PRESETS.city.dist,
  })
  const dragRef = useRef<{ active: boolean; moved: boolean; lx: number; ly: number }>({
    active: false,
    moved: false,
    lx: 0,
    ly: 0,
  })
  const hitNodesRef = useRef<
    Array<{
      kind: 'event' | 'pillar'
      x: number
      y: number
      r: number
      depth: number
      event?: TelemetryEvent
      port?: number
      vector?: VectorId
      count?: number
    }>
  >([])

  useEffect(() => {
    const check = () => {
      const root = document.documentElement
      const dark =
        root.classList.contains('dark') ||
        root.getAttribute('data-theme') === 'dark' ||
        root.style.colorScheme === 'dark'
      setIsDark(dark)
    }
    check()
    const obs = new MutationObserver(check)
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ['class', 'data-theme', 'style'] })
    return () => obs.disconnect()
  }, [])

  const portIndexMap = useMemo(() => {
    const m = new Map<number, number>()
    personas.forEach((p, i) => m.set(p.port, i))
    return m
  }, [personas])

  const aiVectors = useMemo(() => vectors.filter(v => v.isAi), [vectors])

  const timeBounds = useMemo(() => {
    if (selectedDay) {
      const start = Date.parse(`${selectedDay}T00:00:00Z`)
      return { min: start, max: start + 24 * 3600_000 }
    }
    if (!events.length) return { min: 0, max: 1 }
    let min = Infinity
    let max = -Infinity
    for (const ev of events) {
      const t = Date.parse(ev.time)
      if (t < min) min = t
      if (t > max) max = t
    }
    if (max <= min) max = min + 3600_000
    return { min, max }
  }, [events, selectedDay])

  // Cap plotted scatter points for crisp 60fps while preserving all high-tier events
  const plottedEvents = useMemo(() => {
    if (events.length <= 450) return events
    const step = events.length / 450
    return Array.from({ length: 450 }, (_, i) => events[Math.floor(i * step)])
  }, [events])

  const spatialNodes = useMemo(() => {
    const nPorts = Math.max(1, personas.length - 1)
    return plottedEvents.map((ev, idx) => {
      const pi = portIndexMap.get(ev.port) ?? 0
      const xNorm = (pi / nPorts) * 2 - 1
      const t = Date.parse(ev.time)
      const zNorm = ((t - timeBounds.min) / (timeBounds.max - timeBounds.min)) * 2 - 1
      const jitterX = (((idx * 37) % 11) - 5) * 0.04
      const jitterZ = (((idx * 53) % 11) - 5) * 0.03
      const pos: Vec3 = [
        xNorm * 5.2 + jitterX,
        vectorHeight(ev.vector, ev.bytes, ev.status),
        zNorm * 4.2 + jitterZ,
      ]
      return { ev, pos }
    })
  }, [plottedEvents, personas.length, portIndexMap, timeBounds])

  useEffect(() => {
    const canvas = canvasRef.current
    const wrap = wrapRef.current
    if (!canvas || !wrap) return

    let rafId = 0
    let width = wrap.clientWidth || 760
    let height = wrap.clientHeight || 460

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2)
      width = wrap.clientWidth || 760
      height = wrap.clientHeight || 460
      canvas.width = Math.round(width * dpr)
      canvas.height = Math.round(height * dpr)
      const ctx = canvas.getContext('2d')
      if (ctx) ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    }
    resize()
    const ro = new ResizeObserver(resize)
    ro.observe(wrap)

    const palette = isDark
      ? {
          bg: '#14110D',
          groundFill: 'rgba(36, 31, 24, 0.55)',
          grid: 'rgba(232, 220, 196, 0.12)',
          gridStrong: 'rgba(232, 220, 196, 0.30)',
          axis: '#E8DCC4',
          label: '#B8A88E',
          accent: '#E07A47',
          stem: 'rgba(232, 220, 196, 0.2)',
          edge: 'rgba(20, 17, 13, 0.72)',
          floorBand: 'rgba(255, 255, 255, 0.16)',
          highlight: '#FFFFFF',
        }
      : {
          bg: '#F2E8D0',
          groundFill: 'rgba(220, 208, 184, 0.48)',
          grid: 'rgba(61, 46, 27, 0.12)',
          gridStrong: 'rgba(61, 46, 27, 0.34)',
          axis: '#3D2E1B',
          label: '#5C4A33',
          accent: '#B85825',
          stem: 'rgba(61, 46, 27, 0.22)',
          edge: 'rgba(61, 46, 27, 0.55)',
          floorBand: 'rgba(242, 232, 208, 0.35)',
          highlight: '#1E150B',
        }

    const render = () => {
      const ctx = canvas.getContext('2d')
      if (!ctx) return

      const cam = camRef.current
      if (autoOrbit && !dragRef.current.active && !selectedEventId) {
        cam.targetYaw += 0.002
      }
      cam.yaw += (cam.targetYaw - cam.yaw) * 0.14
      cam.pitch += (cam.targetPitch - cam.pitch) * 0.14
      cam.dist += (cam.targetDist - cam.dist) * 0.14

      ctx.fillStyle = palette.bg
      ctx.fillRect(0, 0, width, height)

      const cx = width * 0.5
      const cy = height * 0.56
      const fov = Math.min(width, height) * 1.08
      const proj = (p: Vec3) => projectPoint(p, cam.yaw, cam.pitch, cam.dist, cx, cy, fov)

      const xHalf = 5.7
      const zHalf = 4.6

      // City base slab (ground plane)
      const groundCorners: Vec3[] = [
        [-xHalf, 0, -zHalf],
        [xHalf, 0, -zHalf],
        [xHalf, 0, zHalf],
        [-xHalf, 0, zHalf],
      ]
      const pg = groundCorners.map(proj)
      ctx.fillStyle = palette.groundFill
      ctx.beginPath()
      ctx.moveTo(pg[0].x, pg[0].y)
      for (let i = 1; i < 4; i++) ctx.lineTo(pg[i].x, pg[i].y)
      ctx.closePath()
      ctx.fill()
      ctx.strokeStyle = palette.gridStrong
      ctx.lineWidth = 1.25
      ctx.stroke()

      // Street grid lines (X = ports)
      ctx.lineWidth = 1
      for (let i = 0; i < personas.length; i++) {
        const x = ((i / Math.max(1, personas.length - 1)) * 2 - 1) * 5.2
        const a = proj([x, 0, -zHalf])
        const b = proj([x, 0, zHalf])
        ctx.strokeStyle = activePort === personas[i].port ? palette.accent : palette.grid
        ctx.beginPath()
        ctx.moveTo(a.x, a.y)
        ctx.lineTo(b.x, b.y)
        ctx.stroke()
      }

      // Cross-street lines (Z = vectors in city mode, or days/hours in spatial mode)
      const zLabels =
        mode === 'city'
          ? aiVectors.map(v => v.short.toUpperCase())
          : selectedDay
            ? ['00:00', '06:00', '12:00', '18:00', '23:59']
            : days.map(formatShortDate)

      for (let i = 0; i < zLabels.length; i++) {
        const z = ((i / Math.max(1, zLabels.length - 1)) * 2 - 1) * 4.2
        const a = proj([-xHalf, 0, z])
        const b = proj([xHalf, 0, z])
        ctx.strokeStyle = palette.grid
        ctx.beginPath()
        ctx.moveTo(a.x, a.y)
        ctx.lineTo(b.x, b.y)
        ctx.stroke()
      }

      // Port labels along the FRONT edge (+zHalf)
      ctx.font = '700 10px ui-monospace, SFMono-Regular, Menlo, monospace'
      ctx.textAlign = 'center'
      for (let i = 0; i < personas.length; i++) {
        const p = personas[i]
        const x = ((i / Math.max(1, personas.length - 1)) * 2 - 1) * 5.2
        const lbl = proj([x, 0, zHalf + 0.55])
        ctx.fillStyle = activePort === p.port ? palette.accent : palette.label
        ctx.fillText(`:${p.port}`, lbl.x, lbl.y + 3)
      }

      // Z-axis labels along the RIGHT edge (+xHalf)
      ctx.textAlign = 'left'
      for (let i = 0; i < zLabels.length; i++) {
        const z = ((i / Math.max(1, zLabels.length - 1)) * 2 - 1) * 4.2
        const lbl = proj([xHalf + 0.3, 0, z])
        const isActiveVec = mode === 'city' && activeVector === aiVectors[i]?.id
        ctx.fillStyle = isActiveVec ? palette.accent : palette.label
        ctx.fillText(zLabels[i], lbl.x, lbl.y + 3)
      }

      const hits: typeof hitNodesRef.current = []

      if (mode === 'city') {
        // 3D Cityscape Buildings: (Port × AI Vector) extruded skyscrapers
        const vecIndex = new Map(aiVectors.map((v, i) => [v.id, i]))
        const visibleMatrix = matrix.filter(
          m =>
            vecIndex.has(m.vector) &&
            portIndexMap.has(m.port) &&
            (activeVector === 'all' || m.vector === activeVector) &&
            (activePort === null || m.port === activePort),
        )
        const maxCount = Math.max(1, ...visibleMatrix.map(m => m.count))
        const maxLog = Math.log10(maxCount + 1)

        const buildings = visibleMatrix
          .map(m => {
            const pi = portIndexMap.get(m.port)!
            const vi = vecIndex.get(m.vector)!
            const x = ((pi / Math.max(1, personas.length - 1)) * 2 - 1) * 5.2
            const z = ((vi / Math.max(1, aiVectors.length - 1)) * 2 - 1) * 4.2
            const h = Math.max(0.32, (Math.log10(m.count + 1) / maxLog) * 4.2)
            const center = proj([x, h * 0.4, z])
            return { ...m, x, z, h, depth: center.depth }
          })
          // Painter's algorithm: farthest buildings first
          .sort((a, b) => b.depth - a.depth)

        const hw = 0.36
        const hd = 0.38

        for (const b of buildings) {
          const colSpec = VECTOR_COLORS[b.vector]
          const baseColor = isDark ? colSpec.dark : colSpec.light

          // 8 corners of the building prism
          const b0 = proj([b.x - hw, 0, b.z - hd]) // back-left
          const b1 = proj([b.x + hw, 0, b.z - hd]) // back-right
          const b2 = proj([b.x + hw, 0, b.z + hd]) // front-right
          const b3 = proj([b.x - hw, 0, b.z + hd]) // front-left

          const t0 = proj([b.x - hw, b.h, b.z - hd])
          const t1 = proj([b.x + hw, b.h, b.z - hd])
          const t2 = proj([b.x + hw, b.h, b.z + hd])
          const t3 = proj([b.x - hw, b.h, b.z + hd])

          // Subtle ground footprint shadow
          ctx.fillStyle = palette.edge
          ctx.globalAlpha = 0.22
          ctx.beginPath()
          ctx.moveTo(b0.x, b0.y)
          ctx.lineTo(b1.x, b1.y)
          ctx.lineTo(b2.x, b2.y)
          ctx.lineTo(b3.x, b3.y)
          ctx.closePath()
          ctx.fill()
          ctx.globalAlpha = 1

          // 4 side walls with directional shading (front brighter, right medium, left/back darker)
          const walls: Array<{ pts: ProjectedPoint[]; shade: number; floorA: Vec3; floorB: Vec3 }> = [
            { pts: [b3, b2, t2, t3], shade: 0.88, floorA: [b.x - hw, 0, b.z + hd], floorB: [b.x + hw, 0, b.z + hd] }, // front (+Z)
            { pts: [b2, b1, t1, t2], shade: 0.68, floorA: [b.x + hw, 0, b.z + hd], floorB: [b.x + hw, 0, b.z - hd] }, // right (+X)
            { pts: [b1, b0, t0, t1], shade: 0.56, floorA: [b.x + hw, 0, b.z - hd], floorB: [b.x - hw, 0, b.z - hd] }, // back (-Z)
            { pts: [b0, b3, t3, t0], shade: 0.74, floorA: [b.x - hw, 0, b.z - hd], floorB: [b.x - hw, 0, b.z + hd] }, // left (-X)
          ]

          for (const wall of walls) {
            if (!isFrontFacing(wall.pts)) continue
            ctx.fillStyle = baseColor
            ctx.globalAlpha = wall.shade
            ctx.beginPath()
            ctx.moveTo(wall.pts[0].x, wall.pts[0].y)
            for (let i = 1; i < 4; i++) ctx.lineTo(wall.pts[i].x, wall.pts[i].y)
            ctx.closePath()
            ctx.fill()

            // Architectural floor-level horizontal bands on taller buildings
            const stories = Math.floor(b.h / 0.7)
            if (stories >= 1) {
              ctx.strokeStyle = palette.floorBand
              ctx.lineWidth = 0.75
              ctx.globalAlpha = 0.65
              for (let s = 1; s <= stories; s++) {
                const fy = s * 0.7
                if (fy >= b.h - 0.15) break
                const fa = proj([wall.floorA[0], fy, wall.floorA[2]])
                const fb = proj([wall.floorB[0], fy, wall.floorB[2]])
                ctx.beginPath()
                ctx.moveTo(fa.x, fa.y)
                ctx.lineTo(fb.x, fb.y)
                ctx.stroke()
              }
            }

            ctx.globalAlpha = 1
            ctx.strokeStyle = palette.edge
            ctx.lineWidth = 0.9
            ctx.beginPath()
            ctx.moveTo(wall.pts[0].x, wall.pts[0].y)
            for (let i = 1; i < 4; i++) ctx.lineTo(wall.pts[i].x, wall.pts[i].y)
            ctx.closePath()
            ctx.stroke()
          }

          // Rooftop cap (brightest face)
          const roof = [t0, t1, t2, t3]
          ctx.fillStyle = baseColor
          ctx.globalAlpha = 1
          ctx.beginPath()
          ctx.moveTo(roof[0].x, roof[0].y)
          for (let i = 1; i < 4; i++) ctx.lineTo(roof[i].x, roof[i].y)
          ctx.closePath()
          ctx.fill()
          ctx.strokeStyle = palette.highlight
          ctx.globalAlpha = 0.45
          ctx.lineWidth = 1
          ctx.stroke()
          ctx.globalAlpha = 1

          const roofCenter = proj([b.x, b.h + 0.14, b.z])
          ctx.fillStyle = palette.axis
          ctx.font = '700 10px ui-monospace, SFMono-Regular, Menlo, monospace'
          ctx.textAlign = 'center'
          ctx.fillText(String(b.count), roofCenter.x, roofCenter.y)

          hits.push({
            kind: 'pillar',
            x: roofCenter.x,
            y: roofCenter.y + 8,
            r: 20,
            depth: b.depth,
            port: b.port,
            vector: b.vector,
            count: b.count,
          })
        }
      } else {
        // Spatial 3D Event Scatter + Actor Trajectory Arcs
        const focusActor =
          selectedActor ||
          (selectedEventId ? events.find(e => e.id === selectedEventId)?.actor ?? null : null)

        if (focusActor) {
          const actorPts = spatialNodes.filter(n => n.ev.actor === focusActor)
          if (actorPts.length > 1) {
            ctx.strokeStyle = palette.accent
            ctx.lineWidth = 1.8
            ctx.beginPath()
            for (let i = 0; i < actorPts.length - 1; i++) {
              const pA = proj(actorPts[i].pos)
              const pB = proj(actorPts[i + 1].pos)
              const mid3: Vec3 = [
                (actorPts[i].pos[0] + actorPts[i + 1].pos[0]) * 0.5,
                Math.max(actorPts[i].pos[1], actorPts[i + 1].pos[1]) + 0.65,
                (actorPts[i].pos[2] + actorPts[i + 1].pos[2]) * 0.5,
              ]
              const pMid = proj(mid3)
              ctx.moveTo(pA.x, pA.y)
              ctx.quadraticCurveTo(pMid.x, pMid.y, pB.x, pB.y)
            }
            ctx.stroke()
          }
        }

        const projectedNodes = spatialNodes
          .map(n => ({ ...n, top: proj(n.pos), floor: proj([n.pos[0], 0, n.pos[2]]) }))
          .sort((a, b) => b.top.depth - a.top.depth)

        for (const item of projectedNodes) {
          const { ev, top, floor } = item
          const isSelected = ev.id === selectedEventId
          const isActorMatch = focusActor ? ev.actor === focusActor : true
          const colSpec = VECTOR_COLORS[ev.vector]
          const color = isDark ? colSpec.dark : colSpec.light
          const alpha = isSelected ? 1 : focusActor ? (isActorMatch ? 0.96 : 0.16) : 0.88

          ctx.strokeStyle = isSelected ? palette.accent : palette.stem
          ctx.globalAlpha = isSelected ? 0.9 : alpha * 0.5
          ctx.lineWidth = isSelected ? 1.6 : 0.85
          ctx.beginPath()
          ctx.moveTo(floor.x, floor.y)
          ctx.lineTo(top.x, top.y)
          ctx.stroke()

          const baseR =
            ev.vector === 'tool_hijack' || ev.vector === 'mcp_probe' || ev.vector === 'openwebui_rce' ? 4.8 : 3.5
          const r = Math.max(2.4, Math.min(8.5, baseR * (top.scale / 48)))

          ctx.globalAlpha = alpha
          ctx.fillStyle = color
          if (ev.vector === 'tool_hijack' || ev.vector === 'mcp_probe') {
            ctx.beginPath()
            ctx.moveTo(top.x, top.y - r * 1.25)
            ctx.lineTo(top.x + r * 1.15, top.y)
            ctx.lineTo(top.x, top.y + r * 1.25)
            ctx.lineTo(top.x - r * 1.15, top.y)
            ctx.closePath()
            ctx.fill()
          } else {
            ctx.fillRect(top.x - r, top.y - r, r * 2, r * 2)
          }

          if (isSelected) {
            ctx.strokeStyle = palette.highlight
            ctx.lineWidth = 2
            ctx.strokeRect(top.x - r - 3, top.y - r - 3, (r + 3) * 2, (r + 3) * 2)
          }

          hits.push({ kind: 'event', x: top.x, y: top.y, r: Math.max(10, r + 5), depth: top.depth, event: ev })
        }
        ctx.globalAlpha = 1
      }

      hitNodesRef.current = hits
      rafId = requestAnimationFrame(render)
    }

    rafId = requestAnimationFrame(render)
    return () => {
      cancelAnimationFrame(rafId)
      ro.disconnect()
    }
  }, [
    aiVectors,
    activePort,
    activeVector,
    autoOrbit,
    days,
    events,
    isDark,
    matrix,
    mode,
    personas,
    portIndexMap,
    selectedActor,
    selectedDay,
    selectedEventId,
    spatialNodes,
  ])

  const findHit = (clientX: number, clientY: number) => {
    const canvas = canvasRef.current
    if (!canvas) return null
    const rect = canvas.getBoundingClientRect()
    const x = clientX - rect.left
    const y = clientY - rect.top
    let best: (typeof hitNodesRef.current)[number] | null = null
    let bestScore = Infinity
    for (const h of hitNodesRef.current) {
      const d = Math.hypot(h.x - x, h.y - y)
      if (d <= h.r) {
        // Prefer closer to camera when overlapping
        const score = d + h.depth * 0.2
        if (score < bestScore) {
          bestScore = score
          best = h
        }
      }
    }
    return best ? { hit: best, x, y } : null
  }

  const handlePointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    e.currentTarget.setPointerCapture(e.pointerId)
    dragRef.current = { active: true, moved: false, lx: e.clientX, ly: e.clientY }
  }

  const handlePointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (dragRef.current.active) {
      const dx = e.clientX - dragRef.current.lx
      const dy = e.clientY - dragRef.current.ly
      if (Math.abs(dx) > 2 || Math.abs(dy) > 2) {
        dragRef.current.moved = true
        setAutoOrbit(false)
      }
      dragRef.current.lx = e.clientX
      dragRef.current.ly = e.clientY
      camRef.current.targetYaw -= dx * 0.0085
      camRef.current.targetPitch = Math.max(0.12, Math.min(1.5, camRef.current.targetPitch + dy * 0.0075))
      setHoveredInfo(null)
      return
    }
    const found = findHit(e.clientX, e.clientY)
    if (!found) {
      setHoveredInfo(null)
      return
    }
    if (found.hit.kind === 'event' && found.hit.event) {
      const ev = found.hit.event
      setHoveredInfo({
        x: found.x,
        y: found.y,
        title: `${ev.actor} · :${ev.port} ${ev.persona}`,
        subtitle: `${VECTOR_COLORS[ev.vector].short} · ${ev.method} ${ev.route} → ${ev.status}`,
        detail: ev.promptPreview
          ? `Prompt: "${ev.promptPreview.slice(0, 90)}"`
          : ev.toolNames.length
            ? `Tools: ${ev.toolNames.join(', ')}`
            : ev.mcpMethod
              ? `MCP JSON-RPC: ${ev.mcpMethod}`
              : ev.signature,
      })
    } else if (found.hit.kind === 'pillar' && found.hit.port && found.hit.vector) {
      const pName = personas.find(p => p.port === found.hit.port)?.name ?? `Port ${found.hit.port}`
      setHoveredInfo({
        x: found.x,
        y: found.y,
        title: `:${found.hit.port} ${pName} × ${VECTOR_COLORS[found.hit.vector].short}`,
        subtitle: `${(found.hit.count ?? 0).toLocaleString('en-US')} ${sampled ? 'matching published requests' : 'requests'}${selectedDay ? ` on ${selectedDay}` : ''}`,
        detail: 'Click building to filter request logs & inspect raw payloads below',
      })
    }
  }

  const handlePointerUp = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const wasMoved = dragRef.current.moved
    dragRef.current.active = false
    if (!wasMoved) {
      const found = findHit(e.clientX, e.clientY)
      if (!found) {
        onSelectEvent(null)
      } else if (found.hit.kind === 'event' && found.hit.event) {
        setAutoOrbit(false)
        onSelectEvent(found.hit.event)
      } else if (found.hit.kind === 'pillar' && found.hit.port && found.hit.vector) {
        onSelectPortVector(found.hit.port, found.hit.vector)
      }
    }
  }

  const handleWheel = (e: React.WheelEvent<HTMLCanvasElement>) => {
    e.preventDefault()
    camRef.current.targetDist = Math.max(8.5, Math.min(26, camRef.current.targetDist + e.deltaY * 0.012))
  }

  const applyPreset = (key: keyof typeof PRESETS) => {
    setAutoOrbit(false)
    camRef.current.targetYaw = PRESETS[key].yaw
    camRef.current.targetPitch = PRESETS[key].pitch
    camRef.current.targetDist = PRESETS[key].dist
  }

  return (
    <div className={styles.stageWrap}>
      <div className={styles.stageToolbar}>
        <div className={styles.stageModeGroup} role="group" aria-label="3D view mode">
          <button
            type="button"
            className={styles.ctrlBtn}
            aria-pressed={mode === 'city'}
            onClick={() => setMode('city')}
          >
            3D Cityscape (Buildings)
          </button>
          <button
            type="button"
            className={styles.ctrlBtn}
            aria-pressed={mode === 'spatial'}
            onClick={() => setMode('spatial')}
          >
            3D Timeline Scatter
          </button>
        </div>

        <div className={styles.stageCamGroup} role="group" aria-label="Camera presets">
          <button type="button" className={styles.ctrlBtn} onClick={() => applyPreset('city')}>
            City View
          </button>
          <button type="button" className={styles.ctrlBtn} onClick={() => applyPreset('street')}>
            Street Level
          </button>
          <button type="button" className={styles.ctrlBtn} onClick={() => applyPreset('top')}>
            Aerial Map
          </button>
          <button
            type="button"
            className={styles.ctrlBtn}
            aria-pressed={autoOrbit}
            onClick={() => setAutoOrbit(v => !v)}
          >
            {autoOrbit ? 'Orbit: On' : 'Orbit: Off'}
          </button>
        </div>
      </div>

      <div ref={wrapRef} className={styles.canvasBox}>
        <canvas
          ref={canvasRef}
          className={styles.canvas}
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerLeave={() => {
            dragRef.current.active = false
            setHoveredInfo(null)
          }}
          onWheel={handleWheel}
          aria-label="Interactive 3D cityscape of AttackBox AI honeypot traffic"
        />

        <div className={styles.canvasHud}>
          <span>
            DRAG TO ORBIT · SCROLL TO ZOOM · CLICK{' '}
            {mode === 'city' ? 'ANY BUILDING TO FILTER RAW LOGS' : 'ANY NODE TO INSPECT PAYLOAD'}
          </span>
          <span>
            {selectedDay ? `${selectedDay} UTC` : `ALL ${days.length} DAYS`} ·{' '}
            {mode === 'city'
              ? `${matrix.filter(m => aiVectors.some(v => v.id === m.vector)).length} BUILDINGS · ${sampled ? 'MATCHING PUBLISHED REQUESTS' : 'ALL OUTSIDE REQUESTS'}`
              : `${plottedEvents.length} / ${events.length} EVENTS`}
          </span>
        </div>

        {hoveredInfo && (
          <div
            className={styles.tooltip}
            style={{
              left: Math.min(Math.max(12, hoveredInfo.x + 14), 520),
              top: Math.max(12, hoveredInfo.y - 68),
            }}
          >
            <div className={styles.tooltipTitle}>{hoveredInfo.title}</div>
            <div className={styles.tooltipSub}>{hoveredInfo.subtitle}</div>
            <div className={styles.tooltipDetail}>{hoveredInfo.detail}</div>
          </div>
        )}
      </div>
    </div>
  )
}
