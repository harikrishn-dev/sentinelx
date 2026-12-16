import React, { useEffect, useRef } from 'react'
import cytoscape from 'cytoscape'

interface Props {
  nodes: any[]
  edges: any[]
  layoutName: string
  onSelectNode: (nodeData: any) => void
  onSelectEdge: (edgeData: any) => void
}

export const CytoscapeGraph: React.FC<Props> = ({
  nodes,
  edges,
  layoutName,
  onSelectNode,
  onSelectEdge,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null)
  const cyRef = useRef<cytoscape.Core | null>(null)

  useEffect(() => {
    if (!containerRef.current) return
    if (cyRef.current) {
      cyRef.current.destroy()
      cyRef.current = null
    }

    const cy = cytoscape({
      container: containerRef.current,
      elements: [...nodes, ...edges],
      style: [
        {
          selector: 'node',
          style: {
            'background-color': 'data(color)',
            label: 'data(label)',
            color: '#e2e8f0',
            'font-size': '10px',
            'text-valign': 'bottom',
            'text-margin-y': 6,
            'text-background-color': '#070b14',
            'text-background-opacity': 0.85,
            'text-background-padding': '2px',
            width: 'mapData(degree, 1, 10, 26, 48)',
            height: 'mapData(degree, 1, 10, 26, 48)',
            'border-width': 2,
            'border-color': '#0f172a',
          },
        },
        {
          selector: 'node[node_type = "alert"]',
          style: {
            shape: 'diamond',
            'border-color': '#fecaca',
            'border-width': 2.5,
          },
        },
        {
          selector: 'node[node_type = "case"]',
          style: {
            shape: 'hexagon',
            'border-color': '#fbcfe8',
            'border-width': 3,
          },
        },
        {
          selector: 'node:selected',
          style: {
            'border-color': '#ffffff',
            'border-width': 3.5,
          },
        },
        {
          selector: 'edge',
          style: {
            width: 1.8,
            'line-color': '#475569',
            'target-arrow-color': '#64748b',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            label: 'data(label)',
            'font-size': '8px',
            color: '#94a3b8',
            'text-rotation': 'autorotate',
            'text-background-color': '#070b14',
            'text-background-opacity': 0.8,
            'text-background-padding': '1px',
          },
        },
        {
          selector: 'edge:selected',
          style: {
            'line-color': '#38bdf8',
            'target-arrow-color': '#38bdf8',
            width: 3,
          },
        },
      ],
      layout: {
        name: layoutName,
        animate: false,
        padding: 36,
      } as any,
    })

    cy.on('tap', 'node', (evt) => {
      onSelectNode(evt.target.data())
    })
    cy.on('tap', 'edge', (evt) => {
      onSelectEdge(evt.target.data())
    })

    cyRef.current = cy
    return () => {
      cy.destroy()
      cyRef.current = null
    }
  }, [nodes, edges, layoutName])

  return (
    <div
      ref={containerRef}
      className="w-full h-[540px] rounded-xl bg-[#070b14] border border-slate-800"
    />
  )
}
